"""Each read of an AdmissionView equals the read of the canonical tables at its head.

Real blocks on the mock engine open, change and close rule offers, clauses,
approval requests, rule-change requests and retractable transfers. At each
head, the view built from the module globals answers as the tables answer, and
a view keeps the answers of its head after the next block.
"""
import copy
import json
import threading
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace
from unittest.mock import patch

import pytest

import chain_state
import db
import tau_defs
from bls_keys import FAR_FUTURE, SK_ALICE, SK_BOB, SK_CAROL, SK_MALLORY, pubkey_hex, sign_payload
from consensus import admission
from consensus.admission_view import AdmissionView
from consensus.approvals import (
    STATUS_CANCELLED,
    STATUS_EXECUTED,
    STATUS_FAILED,
    STATUS_OPEN,
    ApprovalRequestEntry,
    ApprovalRequestLifecycleManager,
    RuleChangeRequestEntry,
    parse_approval_request,
)
from consensus.facade import TipAdmissionView
from consensus.governance import ConsensusLifecycleManager
from consensus.retractable import RetractableBook, RetractableEntry, parse_retractable_transfer
from consensus.rule_offers import (
    STATUS_ACCEPTED,
    STATUS_OFFERED,
    STATUS_REJECTED,
    OfferEntry,
    RuleOffer,
    RuleOfferLifecycleManager,
)

from consensus import sender_policy

from test_authority_chain_apply import SET, SLOT, Wired, _body, _req, _tx
from test_reorg_deep_chain import ADDR2, BASE_TS, FUNDED_ACCOUNT, _tx as transfer
from test_retractable_reorg import SENDER, RetractableReorgTestCase, park, retract
from test_rule_change_release import _vote
from test_rule_change_requests import _cancel_tx

ALICE = FUNDED_ACCOUNT
BOB = pubkey_hex(SK_BOB)
CAROL = pubkey_hex(SK_CAROL)
MALLORY = pubkey_hex(SK_MALLORY)
NOBODY = pubkey_hex(0x5EED)
OFFER_TEXT = "always ( o5[t]:bv[24] = { #x000003 }:bv[24] )."
OTHER_OFFER_TEXT = "always ( o5[t]:bv[24] = { #x000004 }:bv[24] )."
ADDRESSES = (ALICE, BOB, CAROL, MALLORY, SENDER, ADDR2, NOBODY,
             ALICE.upper(), SENDER.upper(), " " + ALICE)
ROLES = ("out", "in", "all", "other")
UNKNOWN_ID = "ee" * 32


def _offer_tx(recipient, text, seq):
    return sign_payload({
        "tx_type": "rule_offer", "sender_pubkey": ALICE, "sequence_number": seq,
        "recipient_pubkey": recipient, "rule_text": text, "expire_at_height": 400,
        "expiration_time": FAR_FUTURE, "fee_limit": "10",
    }, SK_ALICE)


def _offer_id(recipient, text):
    return RuleOffer(offerer_pubkey=ALICE, recipient_pubkey=recipient,
                     rule_text=text, expire_at_height=400).offer_id_hex


def _decide_tx(sk, actor, offer_id, seq, *, text=None):
    tx = {
        "tx_type": "rule_offer_accept" if text else "rule_offer_reject",
        "sender_pubkey": actor, "sequence_number": seq, "offer_id": offer_id,
        "expire_at_height": 400, "expiration_time": FAR_FUTURE, "fee_limit": "10",
    }
    if text:
        tx["rule_text"] = text
    return sign_payload(tx, sk)


def _approval_tx(seq):
    return sign_payload({
        "tx_type": "approval_request", "sender_pubkey": ALICE, "sequence_number": seq,
        "recipient_pubkey": CAROL, "amount": "50", "expire_at_height": 400,
        "approvers": {"18": BOB, "19": CAROL}, "custom_inputs": {"26": "rent"},
        "expiration_time": FAR_FUTURE, "fee_limit": "10",
    }, SK_ALICE)


def _hex_of(tx):
    return parse_retractable_transfer(tx).retractable_id.hex()


def view_now():
    """The view of the current head, built from the module globals and the head row."""
    head = db.get_canonical_head()
    return AdmissionView.build(
        head["block_hash"], head["header"]["block_number"], head["header"]["timestamp"],
        chain_state._balances, chain_state._sequence_numbers, chain_state._lifecycle_manager,
        chain_state._application_rules_state, chain_state._consensus_rules_state,
        chain_state._active_consensus_id,
    )


def _by(rows, *keys):
    return sorted(rows, key=lambda r: tuple(r[k] for k in keys))


def _facade_answers(tip, ids):
    """Each read of the facade, over the probe arguments, as plain data."""
    out = {name: getattr(tip, name) for name in (
        "eligibility_mode", "next_block_height", "current_consensus_rules",
        "host_contract", "approval_slots_active", "shared_rule_budget", "tip_timestamp",
    )}
    out["active_validators"] = sorted(tip.active_validators)
    out["open_retractable_count"] = tip.open_retractable_count()
    for offer_id in ids["offers"]:
        out[f"offer state {offer_id}"] = tip.get_offer_lifecycle_state(offer_id)
        out[f"offer {offer_id}"] = tip.get_offer(offer_id)
    for rid in ids["requests"]:
        out[f"request {rid}"] = tip.get_approval_request(rid)
        out[f"rule change {rid}"] = tip.get_rule_change_request(rid)
    for rid in ids["retractables"]:
        out[f"retractable {rid}"] = tip.get_retractable(bytes.fromhex(rid))
    for addr in ADDRESSES + ids["substrings"]:
        out[f"for approver {addr}"] = tip.open_requests_for_approver(addr)
    for addr in ADDRESSES:
        out[f"offers to {addr}"] = tip.pending_offers_for_recipient(addr)
        out[f"offers from {addr}"] = tip.pending_offers_for_offerer(addr)
        out[f"requests of {addr}"] = tip.open_requests_for_sender(addr)
        out[f"naming {addr}"] = tip.open_requests_naming(addr)
        out[f"rule changes naming {addr}"] = tip.open_rule_changes_naming(addr)
        out[f"parks of {addr}"] = tip.open_retractable_count_for_sender(addr)
        out[f"escrow out {addr}"] = tip.escrowed_out(addr)
        out[f"escrow in {addr}"] = tip.escrowed_in(addr)
        for stream in ids["streams"]:
            out[f"clause {addr} {stream}"] = tip.clause_for(addr, stream)
    for uid in ids["updates"]:
        out[f"update {uid}"] = tip.get_update_lifecycle_state(uid)
        out[f"pending {uid}"] = tip.is_update_pending(uid)
        for voter in ADDRESSES:
            out[f"vote {uid} {voter}"] = tip.has_duplicate_vote(uid, voter)
    return out


def _view_answers(view, ids):
    """Each method of the view and each read of the facade over it, as plain data."""
    out = {
        "offers": view.offers(), "clauses": view.clauses(),
        "approval_requests": view.approval_requests(),
        "rule_change_requests": view.rule_change_requests(),
        "rules_state": view.rules_state(),
        "audit": admission._tip_effective_spec_texts(view),
    }
    for addr in ADDRESSES:
        out[f"balance {addr}"] = view.balance_view(addr)
        out[f"sequence {addr}"] = view.sequence(addr)
        for role in ROLES:
            out[f"retractables {addr} {role}"] = view.open_retractables(addr, role)
    out["facade"] = _facade_answers(TipAdmissionView(view), ids)
    return copy.deepcopy(out)


class TestViewReadsOverRealBlocks(RetractableReorgTestCase):
    """Every head of one chain, with the authority evaluators and the approval slots on."""

    def setUp(self):
        super().setUp()
        self.wired = Wired()
        self.addCleanup(self.clear_evaluators)
        self.enterContext(patch.object(chain_state, "_genesis_approval_slots_active", True))
        chain_state._lifecycle_manager.activate_approval_slots()

    def clear_evaluators(self):
        for pool in self.wired.evs:
            sender_policy.set_evaluator(pool, None)

    def chain(self):
        """Blocks on genesis, oldest first, and the ids that the probes use."""
        fund = transfer(ALICE, 0, [[ALICE, BOB, "1000"], [ALICE, CAROL, "1000"],
                                   [ALICE, MALLORY, "1000"], [ALICE, SENDER, "1000"]])
        offer = _offer_tx(MALLORY, OFFER_TEXT, 1)
        other_offer = _offer_tx(CAROL, OTHER_OFFER_TEXT, 2)
        approval = _approval_tx(3)
        approval_id = parse_approval_request(approval).request_id
        install_r1 = _req(SET[1], 1, 0, seq=4)
        r2 = _req(SET[2], 2, 0, seq=5, approvers={SLOT[1]: BOB})
        r3 = _req(SET[3], 3, 0, seq=6, approvers={SLOT[2]: CAROL})
        by_height = park(0, at_height=50)
        by_time = park(1, at_time=BASE_TS + 1000)
        offer_id = _offer_id(MALLORY, OFFER_TEXT)
        other_offer_id = _offer_id(CAROL, OTHER_OFFER_TEXT)
        specs = [
            (1, [fund]),
            (2, [offer, other_offer, approval, _tx(install_r1, tx_id="r1"), by_height, by_time]),
            (3, [_decide_tx(SK_MALLORY, MALLORY, offer_id, 0, text=OFFER_TEXT),
                 _vote(approval_id, sk=SK_BOB, voter=BOB, seq=0),
                 _tx(r2, tx_id="r2")]),
            (4, [retract(_hex_of(by_height), 2),
                 _vote(approval_id, sk=SK_CAROL, voter=CAROL, seq=0),
                 _vote(r2.request_id, sk=SK_BOB, voter=BOB, seq=1),
                 _decide_tx(SK_CAROL, CAROL, other_offer_id, 1)]),
            # R3 needs R2 first.
            (5, [_tx(r3, tx_id="r3")]),
            (6, [_cancel_tx(r3.request_id, seq=7, tx_id="cancel-r3")]),
            (7, []),
        ]
        ids = {
            "offers": [offer_id, other_offer_id, offer_id.upper(), UNKNOWN_ID, "nothex"],
            "requests": [approval_id.hex(), r2.request_id.hex(), r3.request_id.hex(),
                         install_r1.request_id.hex(), approval_id.hex().upper(), UNKNOWN_ID],
            "retractables": [_hex_of(by_height), _hex_of(by_time), UNKNOWN_ID],
            "substrings": (BOB[:40], '"18"', CAROL[10:60].upper()),
            "streams": sorted({5, *(tau_defs.authority_index(n) for n in range(1, 5))}),
            "updates": [UNKNOWN_ID],
        }
        named = {"approval": approval_id, "r2": r2.request_id, "r3": r3.request_id,
                 "offer": offer_id, "other_offer": other_offer_id,
                 "by_height": _hex_of(by_height), "by_time": _hex_of(by_time)}
        return self.blocks(self.genesis_hash, specs), ids, named

    def walk(self):
        """(view, ids, named) at genesis and after each block, with the tables checked."""
        blocks, ids, named = self.chain()
        views = [view_now()]
        self.assertViewEqualsTables(views[0], ids)
        for blk in blocks:
            self.adopt([blk])
            views.append(view_now())
            self.assertViewEqualsTables(views[-1], ids)
        return views, ids, named

    def assertViewEqualsTables(self, view, ids):
        # The table side reads with no published view, as before the start.
        with patch.object(chain_state, "_admission_view", None):
            self._assertViewEqualsTables(view, ids)

    def _assertViewEqualsTables(self, view, ids):
        self.assertEqual(_by(view.offers(), "offer_id"), _by(db.load_rule_offers(), "offer_id"))
        self.assertEqual(
            view.clauses(), _by(db.load_rule_clauses(), "acceptor_pubkey", "target_stream"))
        self.assertEqual(view.approval_requests(), db.load_approval_requests())
        self.assertEqual(view.rule_change_requests(), db.load_rule_change_requests())
        self.assertEqual(view.rules_state(), chain_state.get_committed_rules_state())
        for addr in ADDRESSES:
            self.assertEqual(view.balance_view(addr), chain_state.get_committed_balance_view(addr))
            self.assertEqual(view.sequence(addr), chain_state.get_committed_sequence_number(addr))
            for role in ROLES:
                self.assertEqual(view.open_retractables(addr, role),
                                 db.get_open_retractables(addr, role), (addr, role))
        self.assertEqual(sorted(admission._tip_effective_spec_texts(view)),
                         sorted(admission._tip_effective_spec_texts()))
        with_view = _facade_answers(TipAdmissionView(view), ids)
        tables = _facade_answers(TipAdmissionView(), ids)
        for key in tables:
            self.assertEqual(with_view[key], tables[key], key)

    # -- tests -----------------------------------------------------------------

    def test_each_head_opens_changes_and_closes_each_row_type(self):
        views, _ids, named = self.walk()
        at = {n: TipAdmissionView(v) for n, v in enumerate(views)}
        approval = named["approval"].hex()
        self.assertEqual(at[2].get_offer_lifecycle_state(named["offer"]), STATUS_OFFERED)
        self.assertEqual(at[3].get_offer_lifecycle_state(named["offer"]), STATUS_ACCEPTED)
        self.assertEqual(at[4].get_offer_lifecycle_state(named["other_offer"]), STATUS_REJECTED)
        self.assertIsNone(at[2].clause_for(MALLORY, 5))
        self.assertIsNotNone(at[3].clause_for(MALLORY, 5))
        self.assertEqual(at[2].get_approval_request(approval)["voted"], {})
        self.assertEqual(at[3].get_approval_request(approval)["voted"], {18: BOB})
        self.assertEqual(at[3].get_approval_request(approval)["status"], STATUS_OPEN)
        # The mock replay blocks the parked transfer, so the request fails.
        self.assertEqual(at[4].get_approval_request(approval)["status"], STATUS_FAILED)
        self.assertEqual(at[3].get_rule_change_request(named["r2"].hex())["status"], STATUS_OPEN)
        self.assertEqual(at[4].get_rule_change_request(named["r2"].hex())["status"],
                         STATUS_EXECUTED)
        self.assertIsNone(at[4].get_rule_change_request(named["r3"].hex()))
        self.assertEqual(at[5].get_rule_change_request(named["r3"].hex())["status"], STATUS_OPEN)
        self.assertEqual(at[6].get_rule_change_request(named["r3"].hex())["status"],
                         STATUS_CANCELLED)
        self.assertEqual(at[5].open_rule_changes_naming(CAROL)[0]["request_id"],
                         named["r3"].hex())
        self.assertEqual(at[6].open_rule_changes_naming(CAROL), [])
        self.assertEqual(at[4].clause_for(ALICE, tau_defs.authority_index(2)), _body(2, 0))
        self.assertEqual(at[3].open_retractable_count_for_sender(SENDER), 2)
        self.assertEqual(at[4].open_retractable_count_for_sender(SENDER), 1)
        self.assertIsNone(at[4].get_retractable(bytes.fromhex(named["by_height"])))
        self.assertIsNotNone(at[4].get_retractable(bytes.fromhex(named["by_time"])))

    def test_the_three_counts_keep_the_answer_of_the_table(self):
        views, _ids, _named = self.walk()
        open_head = TipAdmissionView(views[3])
        lm = views[3].lifecycle_manager
        book = lm.approval_requests

        # The approver count matches a substring of the JSON text; the manager
        # matches the exact value.
        part = BOB[:40]
        exact = sum(1 for e in book.open_requests.values() if part in e.approvers.values()) \
            + sum(1 for e in book.open_rule_changes().values() if part in e.approvers.values())
        self.assertEqual(open_head.open_requests_for_approver(part), 2)
        self.assertEqual(exact, 0)
        self.assertEqual(open_head.open_requests_for_approver('"18"'), 2)

        # The sender count lowercases its key but does not strip it.
        padded = " " + ALICE
        self.assertEqual(open_head.open_requests_for_sender(ALICE), 2)
        self.assertEqual(open_head.open_requests_for_sender(padded), 0)
        self.assertEqual(book.pending_count_for_sender(padded), 2)

        # The park count takes its key as it is, with no lowercase.
        retractables = lm.retractable_transfers
        self.assertEqual(open_head.open_retractable_count_for_sender(SENDER.upper()), 0)
        self.assertEqual(retractables.open_count_for_sender(SENDER.upper().lower()), 2)

    def test_an_old_view_keeps_the_answers_of_its_head(self):
        blocks, ids, _named = self.chain()
        views, recorded = [], []
        for blk in blocks:
            self.adopt([blk])
            views.append(view_now())
            recorded.append(_view_answers(views[-1], ids))
        for n, view in enumerate(views[:-1]):
            self.assertIsNot(view.lifecycle_manager, chain_state._lifecycle_manager)
            self.assertNotEqual(recorded[n], recorded[n + 1])
            self.assertEqual(_view_answers(view, ids), recorded[n], f"view of block {n + 1}")

    def test_a_change_of_each_returned_object_leaves_the_manager_and_the_view(self):
        views, ids, named = self.walk()
        view = views[3]
        lm = view.lifecycle_manager
        before = _view_answers(view, ids)
        meta = lm.consensus_meta_hash()
        rows = (lm.rule_offers.snapshot_offers(), lm.rule_offers.snapshot_clauses(),
                lm.approval_requests.snapshot_requests(),
                lm.approval_requests.snapshot_rule_change_requests(),
                lm.retractable_transfers.snapshot_rows())

        tip = TipAdmissionView(view)
        returned = [
            view.offers(), view.clauses(), view.approval_requests(),
            view.rule_change_requests(), view.open_retractables(SENDER, "all"),
            tip.get_offer(named["offer"]), tip.get_approval_request(named["approval"].hex()),
            tip.get_rule_change_request(named["r2"].hex()),
            tip.get_retractable(bytes.fromhex(named["by_time"])),
            tip.open_requests_naming(BOB), tip.open_rule_changes_naming(BOB),
        ]
        for obj in returned:
            self.assertTrue(obj, "each probe returns a row at this head")
            for item in (obj if isinstance(obj, list) else [obj]):
                for key, value in list(item.items()):
                    if isinstance(value, (dict, list)):
                        value.clear()
                    item[key] = "changed"
            if isinstance(obj, list):
                obj.append({"changed": True})
        for mapping in (view.balances, view.sequences):
            with self.assertRaises(TypeError):
                mapping[ALICE] = 1

        self.assertEqual(lm.consensus_meta_hash(), meta)
        self.assertEqual(
            (lm.rule_offers.snapshot_offers(), lm.rule_offers.snapshot_clauses(),
             lm.approval_requests.snapshot_requests(),
             lm.approval_requests.snapshot_rule_change_requests(),
             lm.retractable_transfers.snapshot_rows()),
            rows)
        self.assertEqual(_view_answers(view, ids), before)

    def test_the_audit_reads_the_clauses_of_its_view(self):
        views, _ids, _named = self.walk()
        old = admission._tip_effective_spec_texts(views[2])
        now = admission._tip_effective_spec_texts()
        self.assertNotEqual(sorted(label for label, _ in old), sorted(label for label, _ in now))
        self.assertEqual(sorted(old), sorted(admission._tip_effective_spec_texts(views[2])))
        clause_labels = {label for label, _ in old if label.startswith(("clause_", "authority_"))}
        self.assertEqual(len(clause_labels), len(views[2].clauses()))


def test_the_clause_plan_writes_the_rows_of_snapshot_clauses():
    lm = ConsensusLifecycleManager()
    lm.rule_offers.accepted_clauses[(BOB, 5)] = "b"
    lm.rule_offers.accepted_clauses[(ALICE, 7)] = "a"
    assert lm.rule_offers.clause_plan().full_rows() == lm.rule_offers.snapshot_clauses() == [
        {"acceptor_pubkey": ALICE, "target_stream": 7, "clause_body": "a"},
        {"acceptor_pubkey": BOB, "target_stream": 5, "clause_body": "b"},
    ]


def _open_books():
    """A manager with open, resolved and closed rows in each book, with no block."""
    lm = ConsensusLifecycleManager(active_validators=[BOB])
    book = lm.approval_requests
    book.open_requests = {
        # One approver with two slots counts as one request.
        b"\x03" * 32: ApprovalRequestEntry(ALICE, CAROL, 5, 400, {18: BOB, 19: BOB}),
        b"\x02" * 32: ApprovalRequestEntry(ALICE, CAROL, 6, 400, {18: CAROL, 19: BOB}),
        b"\x01" * 32: ApprovalRequestEntry(MALLORY, CAROL, 7, 400, {18: CAROL}),
        b"\x04" * 32: ApprovalRequestEntry(ALICE, CAROL, 8, 400, {18: BOB}),
    }
    # The table holds an id that is in both books as resolved.
    book.resolved = {b"\x04" * 32}
    book.rule_change_requests = {
        bytes([n]) * 32: RuleChangeRequestEntry(ALICE, 1, 1, "b", "", {18: BOB}, 1, 400, status)
        for n, status in ((9, STATUS_OPEN), (8, STATUS_OPEN), (7, STATUS_CANCELLED))
    }
    offers = lm.rule_offers
    offers.offered = {bytes([n]) * 32: OfferEntry(ALICE, BOB, 400) for n in (1, 2, 3)}
    offers.offered[b"\x04" * 32] = OfferEntry(CAROL, ALICE, 400)
    offers.resolved = {b"\x02" * 32}
    offers.terminal_status = {b"\x03" * 32: STATUS_REJECTED}
    lm.retractable_transfers.submit(RetractableEntry(SENDER, BOB, 11, 0, 0, 50))
    lm.retractable_transfers.submit(RetractableEntry(SENDER, SENDER, 13, 1, 1, 40))
    return lm


def _view_of(lm):
    return AdmissionView.build("head-hash", 3, 0, {}, {}, lm, "", "", "")


def _counts(tip, addresses):
    return {
        (name, addr): getattr(tip, name)(addr) for addr in addresses for name in (
            "open_requests_for_sender", "open_requests_for_approver",
            "open_requests_naming", "open_rule_changes_naming",
            "pending_offers_for_recipient", "pending_offers_for_offerer",
            "open_retractable_count_for_sender", "escrowed_out", "escrowed_in")
    }


ODD_TARGETS = ("", "1", "18", '"18"', '"18":"', '","19":"' + BOB[:4], BOB[-4:] + '"', BOB[1:],
               BOB + "0", BOB + "\n", BOB[:40].upper(), "g" * 96, "{}", "é")


@pytest.mark.usefixtures("isolated_chain_state")
@pytest.mark.parametrize("extra_approver", [None, "bob", BOB.upper(), BOB + CAROL, 'a"18"'])
def test_each_count_of_a_view_equals_the_table_for_odd_books_and_targets(
        temp_database, extra_approver):
    lm = _open_books()
    if extra_approver is not None:
        lm.approval_requests.open_requests[b"\x05" * 32] = ApprovalRequestEntry(
            MALLORY, CAROL, 9, 400, {18: extra_approver, 20: CAROL})
    with db._db_lock, db._db_conn:
        cur = db._db_conn.cursor()
        _write_rows(cur, "approval_requests_v1", lm.approval_requests.snapshot_requests())
        _write_rows(cur, "rule_change_requests_v1",
                    lm.approval_requests.snapshot_rule_change_requests())
        _write_rows(cur, "rule_offers_v1", lm.rule_offers.snapshot_offers())
        _write_rows(cur, "retractable_transfers_v1", lm.retractable_transfers.snapshot_rows())

    addresses = ADDRESSES + ODD_TARGETS
    with_view = _counts(TipAdmissionView(_view_of(lm)), addresses)
    assert with_view == _counts(TipAdmissionView(), addresses)
    if extra_approver is None:
        assert with_view["open_requests_for_approver", BOB] == 4
        assert with_view["open_requests_for_sender", ALICE] == 4
        assert with_view["pending_offers_for_recipient", BOB] == 1
        assert with_view["pending_offers_for_offerer", ALICE] == 1
        assert with_view["escrowed_out", SENDER] == 24
        assert [r["request_id"][:2] for r in with_view["open_requests_naming", CAROL]] \
            == ["01", "02"]
        assert [r["request_id"][:2] for r in with_view["open_rule_changes_naming", BOB]] \
            == ["08", "09"]
        assert with_view["open_requests_for_approver", ""] == 5


def _write_rows(cur, table, rows):
    for row in rows:
        # Quoted, because the column name "escape" is an SQL keyword.
        columns = ", ".join(f'"{name}"' for name in row)
        cur.execute(
            f"INSERT OR REPLACE INTO {table} ({columns}) "
            f"VALUES ({', '.join('?' * len(row))})", tuple(row.values()))


def test_a_count_with_a_view_builds_no_row_and_no_json_text():
    def refuse(*_args, **_kwargs):
        raise AssertionError("a count built a row or a JSON text")

    tip = TipAdmissionView(_view_of(_open_books()))
    with patch.object(ApprovalRequestLifecycleManager, "_request_row", refuse), \
            patch.object(ApprovalRequestLifecycleManager, "_rule_change_row", refuse), \
            patch.object(RuleOfferLifecycleManager, "_open_offer_row", refuse), \
            patch.object(RetractableBook, "_row", refuse), \
            patch.object(json, "dumps", refuse):
        assert tip.open_requests_for_sender(ALICE) == 4
        assert tip.open_requests_for_approver(BOB) == 4
        assert tip.open_requests_for_approver(NOBODY) == 0
        assert tip.pending_offers_for_recipient(BOB) == 1
        assert tip.pending_offers_for_offerer(ALICE) == 1
        assert tip.open_retractable_count_for_sender(SENDER) == 2
        assert (tip.escrowed_out(SENDER), tip.escrowed_in(SENDER)) == (24, 13)
        assert tip.open_requests_naming(NOBODY) == []
        assert tip.open_rule_changes_naming(NOBODY) == []


def test_each_view_builds_its_own_indexes_one_time():
    lm = _open_books()
    next_lm = copy.deepcopy(lm)
    next_lm.approval_requests.resolve(b"\x03" * 32, STATUS_FAILED)
    del next_lm.rule_offers.offered[b"\x01" * 32]
    old, new = TipAdmissionView(_view_of(lm)), TipAdmissionView(_view_of(next_lm))

    with patch.object(ApprovalRequestLifecycleManager, "open_transfer_requests", autospec=True,
                      side_effect=ApprovalRequestLifecycleManager.open_transfer_requests) as reads, \
            patch.object(RuleOfferLifecycleManager, "pending_offers", autospec=True,
                         side_effect=RuleOfferLifecycleManager.pending_offers) as offer_reads:
        for _ in range(3):
            for tip, requests, offers in ((old, 4, 1), (new, 3, 0)):
                assert tip.open_requests_for_sender(ALICE) == requests
                assert tip.open_requests_for_approver(BOB) == requests
                assert tip.pending_offers_for_recipient(BOB) == offers
                assert tip.pending_offers_for_offerer(ALICE) == offers
    assert [c.args[0] for c in reads.call_args_list] == [
        lm.approval_requests, next_lm.approval_requests]
    assert [c.args[0] for c in offer_reads.call_args_list] == [
        lm.rule_offers, next_lm.rule_offers]


def test_two_threads_at_the_first_use_get_the_same_counts():
    tip = TipAdmissionView(_view_of(_open_books()))
    both_build = threading.Barrier(2, timeout=30)
    read = ApprovalRequestLifecycleManager.open_transfer_requests

    def wait_and_read(book):
        both_build.wait()
        return read(book)

    with patch.object(ApprovalRequestLifecycleManager, "open_transfer_requests", wait_and_read), \
            ThreadPoolExecutor(2) as pool:
        counts = list(pool.map(tip.open_requests_for_approver, (BOB, BOB)))
    assert counts == [4, 4]
    assert tip.open_requests_for_approver(BOB) == 4


@pytest.mark.usefixtures("isolated_chain_state")
def test_the_governance_reads_of_a_view_equal_the_tables(temp_database):
    """Pending, scheduled and archived updates and votes, with one pending update
    that has no payload: the table has no row for it, and the view agrees.
    One update is scheduled and archived, so the order of the reads counts."""
    lm = ConsensusLifecycleManager(active_validators=[BOB])
    with_payload, scheduled, archived, bare, two_books = (
        bytes([n]) * 32 for n in (1, 2, 3, 4, 6))
    lm.pending_updates = {with_payload, bare}
    lm.scheduled_updates = [(9, scheduled), (9, two_books)]
    lm.archival_updates = {archived, two_books}
    for uid in (with_payload, scheduled, two_books):
        lm.update_payloads[uid] = SimpleNamespace(
            rule_revisions=["always (o1[t] = 0)."], activate_at_height=9,
            host_contract_patch=None, proposer_pubkey=BOB)
    lm.votes = {with_payload: {bytes.fromhex(BOB)}, scheduled: {bytes.fromhex(CAROL)}}
    chain_state._lifecycle_manager = lm
    chain_state._balances.clear()
    chain_state._sequence_numbers.clear()
    chain_state.commit_state_to_db("head-hash", 3)

    view = AdmissionView.build("head-hash", 3, 0, {}, {}, lm, "", "", "")
    tip, table = TipAdmissionView(view), TipAdmissionView()
    for uid in (with_payload, scheduled, archived, bare, two_books, b"\x05" * 32):
        assert tip.get_update_lifecycle_state(uid.hex()) == \
            table.get_update_lifecycle_state(uid.hex())
        for voter in (BOB, CAROL, BOB.upper()):
            assert tip.has_duplicate_vote(uid.hex(), voter) == \
                table.has_duplicate_vote(uid.hex(), voter)
    assert tip.get_update_lifecycle_state(with_payload.hex()) == "pending"
    assert tip.get_update_lifecycle_state(bare.hex()) is None
    assert tip.get_update_lifecycle_state(scheduled.hex()) == "approved-and-scheduled"
    assert tip.get_update_lifecycle_state(two_books.hex()) == "archived"
    assert tip.has_duplicate_vote(with_payload.hex(), BOB) is True


def test_an_empty_view_reads_no_head():
    view = AdmissionView.build("", 0, 0, {}, {}, None, "", "", "")
    tip = TipAdmissionView(view)
    assert (view.offers(), view.clauses(), view.approval_requests(),
            view.rule_change_requests(), view.open_retractables(ALICE)) == ([], [], [], [], [])
    assert view.balance_view(ALICE) == (0, False)
    assert view.sequence(ALICE) == 0
    assert view.rules_state() == ""
    assert tip.next_block_height == 1
    assert tip.tip_timestamp == 0
    assert tip.approval_slots_active is False
    assert tip.shared_rule_budget is None
    assert tip.get_offer(UNKNOWN_ID) is None
    assert tip.get_approval_request(UNKNOWN_ID) is None
    assert tip.get_rule_change_request(UNKNOWN_ID) is None
    assert tip.get_retractable(bytes(32)) is None
    assert tip.clause_for(ALICE, 5) is None
    assert tip.open_requests_for_approver(ALICE) == 0
    assert tip.open_requests_for_sender(ALICE) == 0
    assert tip.open_requests_naming(ALICE) == []
    assert tip.open_rule_changes_naming(ALICE) == []
    assert tip.open_retractable_count_for_sender(ALICE) == 0
    assert (tip.escrowed_out(ALICE), tip.escrowed_in(ALICE)) == (0, 0)
    assert tip.open_retractable_count() == 0
    assert tip.get_update_lifecycle_state(UNKNOWN_ID) is None
    assert tip.has_duplicate_vote(UNKNOWN_ID, ALICE) is False
    assert tip.pending_offers_for_recipient(ALICE) == 0
    assert tip.pending_offers_for_offerer(ALICE) == 0
    assert tip.get_retractable("not bytes") is None
    assert admission._tip_effective_spec_texts(view)[:2] == [
        ("consensus_rules", ""), ("application_rules", "")]


def test_a_malformed_stored_row_reads_as_the_table_read_does():
    from consensus import facade

    assert facade._row_bytes_id("nothex") is None
    assert facade._row_bytes_id("AB" * 32) is None
    assert facade._int_map("not json") == {}
    assert facade._int_map('{"x": 1, "18": "b"}') == {18: "b"}
    assert facade._names_approver("not json", BOB) is False
    assert facade._names_approver('["list"]', BOB) is False
    request = dict.fromkeys(facade._APPROVAL_REQUEST_COLUMNS, None)
    request.update(declined_json="not json", approvers_json="[1]")
    assert facade._approval_request_answer(request)["declined"] == []
    assert facade._approval_request_answer(request)["approvers"] == {}
    change = dict.fromkeys(facade._RULE_CHANGE_COLUMNS, None)
    change.update(kind=1, part=1, declined_json="not json")
    assert facade._rule_change_answer(change)["declined"] == []


@pytest.mark.usefixtures("isolated_chain_state")
def test_the_facade_reads_the_rules_and_the_head_of_its_view(temp_database):
    chain_state._application_rules_state = "memory rules"
    view = AdmissionView.build("h", 7, 1234, {}, {}, None, " view rules ", "consensus", "")
    tip = TipAdmissionView(view)
    assert tip.current_consensus_rules == "view rules"
    assert (tip.next_block_height, tip.tip_timestamp) == (8, 1234)


def test_the_view_copies_the_dicts_of_the_builder():
    balances, sequences = {ALICE: 5}, {ALICE: 2}
    view = AdmissionView.build("h", 1, 7, balances, sequences, None, "", "", "")
    balances[ALICE], sequences[ALICE] = 0, 9
    balances.clear()
    assert (view.balances[ALICE], view.sequence(ALICE)) == (5, 2)
    assert json.dumps(dict(view.balances)) == json.dumps({ALICE: 5})
