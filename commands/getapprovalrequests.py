"""List approval requests involving an address — the approver's inbox.

Answers "what needs my signature, and what am I waiting on?". THIS IS WHERE THE
TIER SCOPING SHOWS UP: a request declares only the approvers its amount actually
requires, so an approver whose vote a given amount does not need never sees it.
An account with nothing to sign gets an empty `incoming`, and that emptiness is
the feature working, not a failure.

Reads the persisted tables (the same view every node has at this tip) and
additionally surfaces requests still sitting in the local mempool, so a wallet
can show a just-submitted request before it is mined.

Anybody can name any account as an approver, so the list has no bound. The
answer is one page: `incoming` first, then `outgoing`, and `next` names the
place where the next page starts.
"""
import json

import api_response
import db
import tau_defs
from consensus.approvals import (
    APPROVAL_TX_TYPES,
    RULE_CHANGE_TX_TYPES,
    STATUS_NAMES,
    STATUS_OPEN,
    ApprovalShapeError,
    _normalize_pubkey,
)

_CMD = "getapprovalrequests"
_ROLES = ("in", "out", "all")
_USAGE = (f"Usage: {_CMD} <address> [in|out|all] [after=<next>] "
          "[sender=<address>] [known]")

# A page stays far below the WebSocket answer limit (server.py), also with the
# waiting transactions beside it.
PAGE_ROWS = 50
PAGE_BYTES = 400_000
MEMPOOL_ROWS = 100

_SECTIONS = ("in", "out")


def _inactive_response():
    return api_response.error_response(
        _CMD,
        "Co-signature approvals are not active on this chain.",
        "FEATURE_INACTIVE",
    )


def _row_view(row: dict) -> dict:
    """One request, as a client wants to see it."""
    approvers = row.get("approvers") or {}
    voted = row.get("voted") or {}
    declined = set(row.get("declined") or [])
    return {
        "request_type": "transfer",
        "request_id": row["request_id"],
        "sender_pubkey": row["sender_pubkey"],
        "recipient_pubkey": row["recipient_pubkey"],
        "amount": row["amount"],
        "expire_at_height": row["expire_at_height"],
        "created_height": int(row.get("created_height") or 0),
        "status": STATUS_NAMES.get(int(row.get("status", 0)), "unknown"),
        # slot -> {approver, state}. `state` is what a bot polls on: "awaiting"
        # means this slot is the one still holding the transfer up.
        "approvers": {
            str(slot): {
                "pubkey": pubkey,
                "state": ("approved" if int(slot) in {int(k) for k in voted}
                          else "declined" if int(slot) in declined
                          else "awaiting"),
            }
            for slot, pubkey in sorted(approvers.items())
        },
        # Sender-supplied data: a 2FA code, a comment to a partner. PUBLIC --
        # anything here is readable by everyone, which is why the CLI warns
        # before putting a one-time code in it.
        "custom_inputs": {str(k): v for k, v in sorted((row.get("custom_inputs") or {}).items())},
    }


def _kind_names() -> dict:
    names = {
        tau_defs.RULE_CHANGE_KIND_SET_POLICY: "set_policy",
        tau_defs.RULE_CHANGE_KIND_REVOKE_POLICY: "revoke_policy",
        tau_defs.RULE_CHANGE_KIND_ACCEPT_OFFER: "accept_offer",
    }
    for level in range(1, tau_defs.MAX_AUTHORITY_LEVELS + 1):
        suffix = "" if level == 1 else f"_r{level}"
        names[tau_defs.authority_kind("set", level)] = f"set_guard{suffix}"
        names[tau_defs.authority_kind("revoke", level)] = f"revoke_guard{suffix}"
    return names


KIND_NAMES = _kind_names()


def delay_value(text):
    """A stored delay as clients see it: int, "never", or None for none."""
    if not text:
        return None
    return text if text == tau_defs.ESCAPE_NEVER else int(text)


def _judge(row: dict, kind: int):
    """(judge_status, judges) at the tip; (None, []) once the request is resolved."""
    from commands.getapprovalslots import judge_views
    from consensus import sender_policy
    from consensus.facade import TipAdmissionView

    if int(row.get("status", 0)) != STATUS_OPEN:
        return None, []
    choice = sender_policy.rule_change_judges(
        TipAdmissionView().clause_for, row["sender_pubkey"], kind,
        int(row["part"]),
    )
    return choice.status, judge_views(choice.judges)[0]


def _rule_change_view(row: dict) -> dict:
    """One rule-change request, as a client wants to see it."""
    from consensus import sender_policy
    from consensus.facade import TipAdmissionView
    from consensus.serialization import compute_rule_change_body_hash

    approvers = row.get("approvers") or {}
    voted = {int(k) for k in (row.get("voted") or {})}
    declined = {int(d) for d in (row.get("declined") or [])}
    kind = int(row["kind"])
    created = int(row.get("created_height", 0))
    delay = None
    if int(row.get("status", 0)) == STATUS_OPEN:
        delay = sender_policy.escape_delay(
            TipAdmissionView().clause_for, row["sender_pubkey"], kind,
            int(row["part"]))
    eligible = delay is not None
    is_open = int(row.get("status", 0)) == STATUS_OPEN
    judge_status, judges = _judge(row, kind)
    return {
        "request_type": "rule_change",
        "request_id": row["request_id"],
        "sender": row["sender_pubkey"],
        "sender_pubkey": row["sender_pubkey"],
        "kind": kind,
        "kind_name": KIND_NAMES.get(kind, "unknown"),
        "part": int(row["part"]) if tau_defs.kind_target(kind)[0] == 0 else None,
        "chain": int(row["part"]) if tau_defs.kind_target(kind)[0] else None,
        # Kind 3 shows the exact raw offered text; kinds 1 and 4 the normalized body.
        "body": row.get("body", ""),
        "body_hash": compute_rule_change_body_hash(row.get("body", "")).hex(),
        "offer_id": row.get("offer_id", ""),
        "approvers": {
            str(slot): {
                "pubkey": pubkey,
                "state": ("approved" if int(slot) in voted
                          else "declined" if int(slot) in declined
                          else "awaiting"),
            }
            for slot, pubkey in sorted(approvers.items())
        },
        "voted": sorted(voted),
        "declined": sorted(declined),
        "ready": bool(row.get("ready")),
        "created_height": created,
        "target_level": tau_defs.kind_target(kind)[0],
        "escape_eligible": eligible,
        "judge_status": judge_status,
        "judges": judges,
        "escape_blocks": delay_value(row.get("escape")),
        "escape_delay_blocks": delay,
        "escape_height": created + delay if eligible else None,
        "expire_at_height": int(row.get("expire_at_height", 0)),
        "status": STATUS_NAMES.get(int(row.get("status", 0)), "unknown"),
        "failure_reason": row.get("failure_reason") or None,
        # A ready request keeps its cause while it waits, but it has not ended.
        "end_reason": None if is_open else (row.get("end_reason") or None),
    }


def request_view(row: dict) -> dict:
    return _rule_change_view(row) if "kind" in row else _row_view(row)


def _mempool_requests(address: str, keep_sender=None) -> list:
    """Requests and votes from or about this address, queued but not yet mined.

    `keep_sender`, when given, decides on the sender of each row that names this
    address as an approver. The own requests and votes of the address stay.
    """
    pending = []
    try:
        payloads = db.get_mempool_txs()
    except Exception:
        return pending
    for blob in payloads or []:
        text = blob if isinstance(blob, str) else ""
        if text.startswith("json:"):
            text = text[len("json:"):]
        try:
            tx = json.loads(text)
        except Exception:
            continue
        if not isinstance(tx, dict) or tx.get("tx_type") not in (
            APPROVAL_TX_TYPES | RULE_CHANGE_TX_TYPES
        ):
            continue
        sender = str(tx.get("sender_pubkey", "")).lower()
        approvers = {str(v).lower() for v in (tx.get("approvers") or {}).values()}
        if sender != address and keep_sender is not None and not keep_sender(sender):
            continue
        if address == sender or address in approvers:
            pending.append({
                "tx_type": tx.get("tx_type"),
                "sender_pubkey": tx.get("sender_pubkey"),
                "request_id": tx.get("request_id"),
                "amount": tx.get("amount"),
                "approve": tx.get("approve"),
                **({"kind": tx.get("kind")} if "kind" in tx else {}),
                **({"part": tx.get("part")} if "part" in tx else {}),
                **({"chain": tx.get("chain")} if "chain" in tx else {}),
            })
    return pending


class _ParamsError(ValueError):
    pass


def _cursor(section: int, key: tuple) -> str:
    height, request_id = key
    return f"{_SECTIONS[section]}.{height}.{request_id}"


def _parse_cursor(text: str, role: str) -> tuple:
    fields = text.split(".")
    if len(fields) != 3 or fields[0] not in _SECTIONS:
        raise _ParamsError("after must be the `next` value of an earlier page")
    section = _SECTIONS.index(fields[0])
    if role != "all" and fields[0] != role:
        raise _ParamsError(f"after names the list `{fields[0]}`, not `{role}`")
    height, request_id = fields[1:]
    if not height.isdigit() or not height.isascii() \
            or len(request_id) != 64 \
            or any(c not in "0123456789abcdef" for c in request_id):
        raise _ParamsError("after must be the `next` value of an earlier page")
    return (section, (int(height), request_id))


def _parse_options(tokens: list) -> dict:
    opts = {"role": None, "after": None, "sender": None, "known": False}
    for token in tokens:
        lowered = token.lower()
        name, sep, value = token.partition("=")
        if not sep and lowered in _ROLES and opts["role"] is None:
            opts["role"] = lowered
        elif not sep and lowered == "known" and not opts["known"]:
            opts["known"] = True
        elif sep and name.lower() == "after" and opts["after"] is None:
            opts["after"] = value
        elif sep and name.lower() == "sender" and opts["sender"] is None:
            try:
                opts["sender"] = _normalize_pubkey(value)
            except ApprovalShapeError as exc:
                raise _ParamsError(f"sender: {exc}") from exc
        else:
            raise _ParamsError(f"unknown or repeated option {token!r}. {_USAGE}")
    opts["role"] = opts["role"] or "all"
    if opts["after"] is not None:
        opts["after"] = _parse_cursor(opts["after"], opts["role"])
    return opts


def _entries(section: int, keys: list, keep_sender=None) -> list:
    """((section, (start height, request id)), is_rule_change) for each kept key."""
    return [
        ((section, (height, request_id)), is_rule_change)
        for height, request_id, sender, is_rule_change in keys
        if keep_sender is None or keep_sender(sender)
    ]


def execute(raw_command: str, container):
    parts = raw_command.split()
    if len(parts) < 2:
        return api_response.error_response(_CMD, _USAGE, "INVALID_PARAMS")

    try:
        address = _normalize_pubkey(parts[1])
    except ApprovalShapeError as exc:
        return api_response.error_response(_CMD, str(exc), "INVALID_PARAMS")

    try:
        opts = _parse_options(parts[2:])
    except _ParamsError as exc:
        return api_response.error_response(_CMD, str(exc), "INVALID_PARAMS")
    role = opts["role"]

    from consensus.facade import TipAdmissionView

    tip = TipAdmissionView()
    if not tip.approval_slots_active:
        return _inactive_response()

    known = tip.senders_approved_by(address) if opts["known"] else None

    def keep_sender(sender: str) -> bool:
        if opts["sender"] is not None and sender != opts["sender"]:
            return False
        return known is None or sender in known

    # The keys carry no request body, so a page reads only its own full rows.
    entries = []
    if role in ("in", "all"):
        entries += _entries(0, tip.request_keys_naming(address), keep_sender)
    if role in ("out", "all"):
        entries += _entries(1, tip.request_keys_sent_by(address))
    entries.sort(key=lambda entry: entry[0])
    if opts["after"] is not None:
        entries = [entry for entry in entries if entry[0] > opts["after"]]

    lists = ([], [])
    used_bytes = 0
    last = None
    more = False
    for place, is_rule_change in entries:
        used_rows = len(lists[0]) + len(lists[1])
        if used_rows >= PAGE_ROWS:
            more = True
            break
        request_id = place[1][1]
        row = (tip.get_rule_change_request(request_id) if is_rule_change
               else tip.get_approval_request(request_id))
        if not row:
            continue
        view = request_view(row)
        size = len(json.dumps(view, separators=(",", ":")))
        if used_rows and used_bytes + size > PAGE_BYTES:
            more = True
            break
        lists[place[0]].append(view)
        used_bytes += size
        last = place

    mempool = _mempool_requests(
        address, keep_sender if (opts["sender"] or known is not None) else None)
    data = {
        "address": address,
        "mempool": mempool[:MEMPOOL_ROWS],
        "mempool_more": len(mempool) > MEMPOOL_ROWS,
    }
    if role in ("in", "all"):
        # Requests awaiting THIS account's signature. Empty means nothing needs
        # you, which for an amount below the sender's first tier is correct.
        data["incoming"] = lists[0]
    if role in ("out", "all"):
        data["outgoing"] = lists[1]
    data["more"] = more
    data["next"] = _cursor(*last) if more else None
    return api_response.success_response(_CMD, data)
