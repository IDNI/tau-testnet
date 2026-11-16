#!/usr/bin/env python3
"""End-to-end rule-change guard on REAL running nodes with the native Tau engine.

tests/test_rule_change_*.py mock the engine; this drives two live nodes. Node A
mines and is driven through its RPC port and the `tau-testnet policy` CLI; node B
runs the same validator key (as in scripts/e2e_authority.py) and receives A's
blocks through NetworkService._ingest_blocks, so it replays every guard, park,
vote, release and cancel on its own.

SCENARIOS (asserted on admission verdicts and request terminal statuses, never
on net balances)
    1. The owner installs "any change needs co-signer X" as a guard with
       `policy guard set` (no guard yet, so it executes in its own block).
    2. A thief holding the same key submits the neutral o5 revoke and a
       permissive op-0 o5 rule directly: both refused RULE_CHANGE_NEEDS_APPROVAL.
    3. The thief requests a policy revoke: it parks. X approves through the real
       TOTP bot (a valid code for that request, delivered to the bot in-process,
       then a poll casts the vote): the request executes and the o5 clause is gone.
    4. The thief requests a permissive policy and the owner cancels it with
       rule_change_cancel: CANCELLED, and a later approval cannot execute it.
    5. Authority chain: with R1 "any change needs X" installed, the thief requests
       R2 ("Y and Z", kind 6) approved by X, then replaces R1 (kind 4), which R2
       now judges: X's vote no longer counts, Y alone is not enough, Y and Z
       together execute it. getapprovalslots follows the judging level.
    6. Policy parts: yuri sets part 2 with no guard (it executes in its own
       block), installs the per-part guard template with `policy guard set`
       (xavier part 1, zoe part 2, alice account-wide), then changes part 1
       and part 2 (the second through `policy change request --part`). Each
       change releases only with its own approver plus the account-wide one.
       A transfer must pass both parts and the refusal names the part;
       `policy parts` shows both bodies.
    7. A lender's lock on zoe, who has no rule yet: an account-wide guard on
       slot 22 (the shipped wallet template), part 1 with its own R1 (xavier)
       and rule, neither ever releasing by time, and part 2 with its own R1
       (yuri) and a rule with a 4-block delay. A change to a part needs both
       judges; of one open change to each part, part 2's is written at its
       escape height and part 1's stays open; a delay the guard cannot hold
       is refused; `guard show`, `policy parts`, `approval slots` and
       `--preview` report chains, judges and delays.
    8. Node B ends with the same clause registry, authority rules with their
       chains and delays, policy parts, request statuses, roots and state hash
       as node A.
The only time escape mined here is the 4-block one.

USAGE
    python scripts/e2e_rule_changes.py provision --dir .local/e2e-rule-changes
    python scripts/e2e_rule_changes.py run --dir .local/e2e-rule-changes

`provision` exports the working tree twice (nodeA, nodeB), writes keys.json and a
genesis with approval slots active from block 0. `run` starts both nodes on free
local ports, drives the scenarios, and stops exactly the processes it started.
The nodes run the installed Tau engine. TAU_NATIVE_PATH names the folder of
another one, for example of a local tau-lang build.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
sys.path.insert(0, REPO)
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(REPO, "tests"))

import e2e_authority as base  # noqa: E402
from engine_env import engine_env  # noqa: E402

base.NETWORK_ID = "tau-e2e-rule-changes"
ACTORS = ("miner", "alice", "xavier", "yuri", "zoe")
FAILED: list[str] = []

SPEND_LIMIT = ("always ( (i1[t]:bv[24] > { #x001388 }:bv[24]) ? "
               "( o5[t]:bv[24] = { #x000000 }:bv[24] ) : "
               "( o5[t]:bv[24] = { #x000001 }:bv[24] ) ).")
NEUTRAL = "always ( (o5[t]:bv[24] = { #x000001 }:bv[24]) )."
PERMISSIVE = ("always ( (i1[t]:bv[24] > { #x7fffff }:bv[24]) ? "
              "( o5[t]:bv[24] = { #x000000 }:bv[24] ) : "
              "( o5[t]:bv[24] = { #x000001 }:bv[24] ) ).")
OWN_POLICY_INDEX = "5"


def say(msg=""):
    print(f"[e2e] {msg}", flush=True)


def check(label, condition, detail=""):
    if condition:
        say(f"  PASS  {label}")
    else:
        FAILED.append(label)
        say(f"  FAIL  {label} {str(detail)[:400]}")
    return bool(condition)


def guard_text(cosigner_pk):
    return ("always ( (i18[t]:bv[384] = { #x%s }:bv[384]) ? "
            "(o5[t]:bv[24] = { #x000001 }:bv[24]) : "
            "(o5[t]:bv[24] = { #x000000 }:bv[24]) )." % cosigner_pk)


# --------------------------------------------------------------------------- #
# provisioning
# --------------------------------------------------------------------------- #

def _export_env():
    """Keep the export from recursing into .local/ when --dir lives there."""
    exclude = os.path.join(tempfile.mkdtemp(prefix="e2e-excl-"), "excludes")
    with open(exclude, "w") as fh:
        fh.write(".local/\n")
    os.environ.update({
        "GIT_CONFIG_COUNT": "1",
        "GIT_CONFIG_KEY_0": "core.excludesFile",
        "GIT_CONFIG_VALUE_0": exclude,
    })


def provision(root: str) -> int:
    root = os.path.abspath(root)
    if os.path.exists(root):
        shutil.rmtree(root)
    os.makedirs(root)
    _export_env()
    base.ACTORS = ACTORS
    keys = base.make_keys()
    with open(os.path.join(root, "keys.json"), "w") as fh:
        json.dump({n: {"sk": format(k["sk"], "064x"), "pk": k["pk"]}
                   for n, k in keys.items()}, fh, indent=2)

    tree_a, tree_b = os.path.join(root, "nodeA"), os.path.join(root, "nodeB")
    say(f"Exporting the working tree into {tree_a} and {tree_b}")
    base.export_worktree(REPO, tree_a)
    base.export_worktree(REPO, tree_b)
    os.makedirs(os.path.join(tree_a, "data"), exist_ok=True)
    os.makedirs(os.path.join(tree_b, "data"), exist_ok=True)
    cmd = [base.PYTHON, "scripts/gen_genesis.py", "--base-fee", str(base.BASE_FEE),
           "--network-id", base.NETWORK_ID, "--approval-slots",
           "--validator-privkey", format(keys["miner"]["sk"], "064x"),
           "--out", "data/genesis.json"]
    for name in ("alice", "xavier", "yuri", "zoe"):
        cmd += ["--account", f"{keys[name]['pk']}:1000000"]
    subprocess.run(cmd, cwd=tree_a, check=True, capture_output=True)
    shutil.copy2(os.path.join(tree_a, "data", "genesis.json"),
                 os.path.join(tree_b, "data", "genesis.json"))
    say("Provisioned: approval slots active from genesis, one validator.")
    return 0


# --------------------------------------------------------------------------- #
# driving
# --------------------------------------------------------------------------- #

_TAKEN: list[int] = []


def _port_block():
    import socket
    while True:
        start = base.free_port()
        if any(abs(start - t) < 32 for t in _TAKEN):
            continue
        ok = True
        for port in range(start, start + 16):
            with socket.socket() as sock:
                try:
                    sock.bind(("127.0.0.1", port))
                except OSError:
                    ok = False
                    break
        if ok:
            _TAKEN.append(start)
            return start


class Rig:
    def __init__(self, root):
        self.root = root
        raw = json.load(open(os.path.join(root, "keys.json")))
        self.keys = {n: {"sk": int(k["sk"], 16), "pk": k["pk"]} for n, k in raw.items()}
        self.pk = {n: k["pk"] for n, k in self.keys.items()}
        self.tree_a = os.path.join(root, "nodeA")
        self.tree_b = os.path.join(root, "nodeB")
        # A node's websocket server probes upward from its RPC port, so each
        # node's ports sit in their own block of 16.
        ports = [_port_block() for _ in range(2)]
        self.a = base.Node("A", self.tree_a, self.keys, "miner", wrapper=True,
                           rpc_port=ports[0], p2p_port=ports[0] + 8)
        self.b = base.Node("B", self.tree_b, self.keys, "miner", wrapper=True,
                           rpc_port=ports[1], p2p_port=ports[1] + 8)
        self.chain = base.Chain(self.keys)
        self.rids: dict[str, str] = {}

    # -- transactions ---------------------------------------------------------

    def send(self, who, payload, fee_limit="10000"):
        seq = int(self.a.rpc(f"getsequence {self.pk[who]}")["data"]["sequence_number"])
        tip = int(self.a.rpc(f"getsequence {self.pk[who]}")["data"].get("tip_height") or 0)
        payload.update({
            "sender_pubkey": self.pk[who], "sequence_number": seq,
            "expiration_time": int(time.time()) + 3600,
            "fee_limit": fee_limit,
        })
        payload.setdefault("expire_at_height", tip + 1000)
        from consensus.tx_signing import genesis_hash_from_network, signing_digest
        genesis_hash = genesis_hash_from_network(self.a.rpc("getnetwork").get("data"))
        digest = signing_digest(payload, genesis_hash)
        payload["signature"] = base._bls().Sign(self.keys[who]["sk"], digest).hex()
        return self.a.rpc("sendtx '" + json.dumps(payload, separators=(",", ":")) + "'")

    def mine_even_if_empty(self):
        """A time escape counts blocks, and an empty mempool makes none."""
        out = self.a.rpc("createblock allow-empty")
        self.chain.mined()
        return out

    def mine(self):
        out = self.a.mine()
        self.chain.mined()
        return out

    def settle(self, predicate, what, tries=6):
        """Mine until `predicate()` holds: bounded, and asserts on chain state."""
        for _ in range(tries):
            self.mine()
            if predicate():
                return True
        say(f"  (timed out waiting for {what})")
        return predicate()

    # -- reads ----------------------------------------------------------------

    def request(self, rid, node=None):
        res = (node or self.a).rpc(f"getapprovalrequest {rid}")
        return res["data"] if res.get("status") == "ok" else None

    def status(self, rid, node=None):
        return (self.request(rid, node) or {}).get("status")

    def offers(self, who, node=None):
        return (node or self.a).rpc(f"getruleoffers {self.pk[who]} all")["data"]

    def has_policy(self, who, node=None):
        return any(str(c["target_stream"]) == OWN_POLICY_INDEX
                   for c in self.offers(who, node)["accepted_clauses"])

    def policy_parts(self, who, node=None):
        return {p["part"]: p["body"] for p in self.offers(who, node)["policy_parts"]}

    def part_delays(self, who, node=None):
        return {p["part"]: p["escape_blocks"]
                for p in self.offers(who, node)["policy_parts"]}

    def authority_rules(self, who, node=None):
        rules = self.offers(who, node).get("authority_rules") or []
        return sorted(
            ({key: r[key] for key in ("chain", "level", "body", "escape_blocks")}
             for r in rules), key=lambda r: (r["chain"], r["level"]))

    def guard(self, who, node=None):
        return next((r["body"] for r in self.authority_rules(who, node)
                     if (r["chain"], r["level"]) == (0, 1)), None)

    def cast_vote(self, who, rid):
        from tau_testnet_cli import tx as cli_tx
        vote = cli_tx.build_transfer_vote_tx(
            sender_pubkey=self.pk[who], sequence_number=0,
            expiration_time=int(time.time()) + 3600,
            expire_at_height=self.a.height() + 500, request_id=rid, approve=True)
        return self.send(who, vote, fee_limit="0")

    def rule_change_id(self, payload):
        from consensus.approvals import parse_rule_change_request
        return parse_rule_change_request(payload).request_id.hex()

    def request_payload(self, kind, text="", approvers=None, *, who="alice", part=1):
        from tau_testnet_cli import tx as cli_tx
        tip = int(self.a.rpc(f"getsequence {self.pk[who]}")["data"]["tip_height"])
        return cli_tx.build_rule_change_request_tx(
            sender_pubkey=self.pk[who], sequence_number=0,
            expiration_time=int(time.time()) + 3600,
            expire_at_height=tip + 2 * 1000, kind=kind, rule_text=text,
            approvers=approvers or {}, part=part)

    def cli(self, *args):
        env = engine_env(os.environ, self.tree_a)
        proc = subprocess.run(
            [base.PYTHON, "-m", "tau_testnet_cli", "--port", str(self.a.rpc_port),
             "--timeout", "120", *args],
            cwd=self.tree_a, env=env, capture_output=True, text=True, timeout=300)
        return proc


# --------------------------------------------------------------------------- #
# scenarios
# --------------------------------------------------------------------------- #

def scenario_setup(rig):
    say("Alice installs an ordinary o5 policy directly (no guard yet)")
    res = rig.send("alice", {"tx_type": "user_tx", "operations": {"0": SPEND_LIMIT}})
    check("an op-0 o5 policy is admitted while no guard exists", base.ok(res), res)
    rig.settle(lambda: rig.has_policy("alice"), "the policy to register")
    check("the policy is registered as alice's own clause", rig.has_policy("alice"))


def scenario_set_guard(rig):
    say("1. Alice sets the guard 'any change needs X' with `policy guard set`")
    proc = rig.cli(
        "policy", "guard", "set", "--privkey", format(rig.keys["alice"]["sk"], "064x"),
        "--body", guard_text(rig.pk["xavier"]), "--approver", f"18={rig.pk['xavier']}")
    check("the CLI submits the guard request", proc.returncode == 0,
          proc.stdout[-300:] + proc.stderr[-300:])
    rid = next((line.split(":", 1)[1].strip() for line in proc.stdout.splitlines()
                if line.startswith("request id:")), None)
    check("the CLI prints the request id", bool(rid), proc.stdout)
    rig.rids["guard"] = rid
    rig.settle(lambda: rig.status(rid) == "executed", "the guard request to execute")
    check("a guard set with no guard yet executes in its own block",
          rig.status(rid) == "executed", rig.request(rid))
    guard = rig.guard("alice") or ""
    check("the guard is registered and names X", rig.pk["xavier"] in guard, rig.offers("alice"))
    check("alice's own policy is untouched", rig.has_policy("alice"))
    shown = rig.cli("policy", "guard", "show", "--privkey",
                    format(rig.keys["alice"]["sk"], "064x"))
    check("`policy guard show` prints the guard", "i18" in shown.stdout, shown.stdout)


def scenario_direct_doors(rig):
    say("2. The thief tries both direct doors")
    before = rig.offers("alice")["accepted_clauses"]
    revoke = rig.send("alice", {"tx_type": "user_tx", "operations": {"0": NEUTRAL}})
    check("the neutral o5 revoke is refused RULE_CHANGE_NEEDS_APPROVAL",
          base.err(revoke).get("code") == "RULE_CHANGE_NEEDS_APPROVAL", revoke)
    permissive = rig.send("alice", {"tx_type": "user_tx", "operations": {"0": PERMISSIVE}})
    check("a permissive op-0 o5 rule is refused RULE_CHANGE_NEEDS_APPROVAL",
          base.err(permissive).get("code") == "RULE_CHANGE_NEEDS_APPROVAL", permissive)
    rig.mine()
    check("alice's policy is unchanged", rig.offers("alice")["accepted_clauses"] == before)


def scenario_revoke_with_cosigner(rig, totp_dir):
    say("3. The thief requests a revoke; X approves through the TOTP bot")
    approvers = {"18": rig.pk["xavier"]}
    payload = rig.request_payload(2, approvers=approvers)
    res = rig.send("alice", payload)
    rid = rig.rule_change_id(payload)
    check("the kind-2 request is admitted", base.ok(res), res)
    rig.rids["revoke"] = rid
    rig.settle(lambda: rig.request(rid) is not None, "the request to be mined")
    row = rig.request(rid) or {}
    check("the request parks: open, not ready",
          row.get("status") == "open" and row.get("ready") is False, row)
    check("the request reads as a policy revoke",
          row.get("request_type") == "rule_change" and row.get("kind") == 2, row)
    check("the policy is still there while it parks", rig.has_policy("alice"))

    from approval_bot_common import NodeClient, Signer
    from approval_bot_totp import EnrollmentStore, TotpBot, totp_at

    store = EnrollmentStore(totp_dir)
    secret = store.enroll(rig.pk["alice"])
    bot = TotpBot(NodeClient("127.0.0.1", rig.a.rpc_port), Signer(
        format(rig.keys["xavier"]["sk"], "064x")), poll_seconds=0.1, store=store)
    check("the bot sees the request and, with no code, casts no vote", bot.tick() == 0)
    ok_wrong, _ = bot.submit_code(rid, "000000" if totp_at(secret, time.time()) != "000000"
                                  else "000001")
    check("a wrong code is refused by the bot", ok_wrong is False)
    check("still no vote after a wrong code", bot.tick() == 0)
    accepted, detail = bot.submit_code(rid, totp_at(secret, int(time.time())))
    check("a valid code for this request is accepted", accepted, detail)
    check("the next poll casts the vote", bot.tick() == 1)
    rig.settle(lambda: rig.status(rid) == "executed", "the revoke to execute")
    check("the revoke executes after X's vote", rig.status(rid) == "executed",
          rig.request(rid))
    check("the o5 clause is gone", not rig.has_policy("alice"))
    check("the guard is still in force", bool(rig.guard("alice")))


def scenario_cancel(rig):
    say("4. The thief requests a permissive policy; the owner cancels it")
    payload = rig.request_payload(1, PERMISSIVE, {"18": rig.pk["xavier"]})
    res = rig.send("alice", payload)
    rid = rig.rule_change_id(payload)
    check("the kind-1 request is admitted", base.ok(res), res)
    rig.rids["permissive"] = rid
    rig.settle(lambda: rig.request(rid) is not None, "the request to be mined")
    check("the permissive request parks", rig.status(rid) == "open", rig.request(rid))

    proc = rig.cli("policy", "change", "cancel",
                   "--privkey", format(rig.keys["alice"]["sk"], "064x"),
                   "--request-id", rid)
    check("the owner's cancel is submitted", proc.returncode == 0,
          proc.stdout[-300:] + proc.stderr[-300:])
    rig.settle(lambda: rig.status(rid) == "cancelled", "the cancel to land")
    check("the request ends CANCELLED", rig.status(rid) == "cancelled", rig.request(rid))

    from tau_testnet_cli import tx as cli_tx
    vote = cli_tx.build_transfer_vote_tx(
        sender_pubkey=rig.pk["xavier"], sequence_number=0,
        expiration_time=int(time.time()) + 3600, expire_at_height=rig.a.height() + 500,
        request_id=rid, approve=True)
    rig.send("xavier", vote, fee_limit="0")
    for _ in range(2):
        rig.mine()
    check("a later approval does not execute it", rig.status(rid) == "cancelled",
          rig.request(rid))
    check("the permissive policy never lands", not rig.has_policy("alice"))


def two_of_two_text(first, second):
    return ("always ( ((i18[t]:bv[384] = { #x%s }:bv[384]) && "
            "(i19[t]:bv[384] = { #x%s }:bv[384])) ? "
            "(o5[t]:bv[24] = { #x000001 }:bv[24]) : "
            "(o5[t]:bv[24] = { #x000000 }:bv[24]) )." % (first, second))


def scenario_authority_chain(rig):
    say("5. A second authority level judges the changes to the one below it")
    pk = rig.pk
    payload = rig.request_payload(6, two_of_two_text(pk["yuri"], pk["zoe"]),
                                  {"18": pk["xavier"]})
    res = rig.send("alice", payload)
    r2_id = rig.rule_change_id(payload)
    check("the kind-6 request (set R2) is admitted", base.ok(res), res)
    rig.rids["set R2"] = r2_id
    rig.settle(lambda: rig.request(r2_id) is not None, "the R2 request to be mined")
    row = rig.request(r2_id) or {}
    check("the R2 request parks, judged by R1",
          row.get("status") == "open" and [j["level"] for j in row.get("judges") or []] == [1], row)
    check("the kind-6 row reports no escape height", row.get("escape_height") is None, row)
    res = rig.cast_vote("xavier", r2_id)
    check("X's vote on the R2 request is admitted", base.ok(res), res)
    rig.settle(lambda: rig.status(r2_id) == "executed", "the R2 request to execute")
    check("the R2 request executes after X's vote", rig.status(r2_id) == "executed",
          rig.request(r2_id))
    levels = [r["level"] for r in rig.authority_rules("alice")]
    check("authority_rules lists levels 1 and 2", levels == [1, 2], rig.offers("alice"))

    replacement = guard_text(pk["yuri"])
    payload = rig.request_payload(
        4, replacement, {"18": pk["yuri"], "19": pk["zoe"], "20": pk["xavier"]})
    res = rig.send("alice", payload)
    r1_id = rig.rule_change_id(payload)
    check("the kind-4 request (replace R1) is admitted", base.ok(res), res)
    rig.rids["replace R1"] = r1_id
    rig.settle(lambda: rig.request(r1_id) is not None, "the R1 request to be mined")
    row = rig.request(r1_id) or {}
    check("the R1 replacement is judged by R2",
          row.get("status") == "open" and [j["level"] for j in row.get("judges") or []] == [2], row)

    rig.cast_vote("xavier", r1_id)
    for _ in range(2):
        rig.mine()
    check("X's vote does not release a change R2 judges", rig.status(r1_id) == "open",
          rig.request(r1_id))
    rig.cast_vote("yuri", r1_id)
    for _ in range(2):
        rig.mine()
    check("Y alone does not release it", rig.status(r1_id) == "open", rig.request(r1_id))
    rig.cast_vote("zoe", r1_id)
    rig.settle(lambda: rig.status(r1_id) == "executed", "the R1 replacement to execute")
    check("Y and Z together execute it", rig.status(r1_id) == "executed", rig.request(r1_id))
    guard = rig.guard("alice") or ""
    check("R1 now holds the replacement body",
          pk["yuri"] in guard and pk["xavier"] not in guard, guard)

    slots = rig.a.rpc(f"getapprovalslots {pk['alice']} --kind 4")["data"]
    check("getapprovalslots --kind 4 returns R2's slots",
          slots.get("slots") == {"18": pk["yuri"], "19": pk["zoe"]}, slots)
    check("getapprovalslots --kind 4 reports judge level 2",
          [j["level"] for j in slots.get("judges") or []] == [2], slots)


PART_1_CAP, PART_2_CAP, PART_2_NEW_CAP = 1000, 200, 300


def cap_text(limit):
    return ("always ( (i1[t]:bv[24] > { #x%06x }:bv[24]) ? "
            "( o5[t]:bv[24] = { #x000000 }:bv[24] ) : "
            "( o5[t]:bv[24] = { #x000001 }:bv[24] ) )." % limit)


def per_part_guard_text(first, second, third):
    from wallet_templates import shipped_guard_templates
    text = shipped_guard_templates()[
        "Guard: one approver per policy part, plus an account-wide one"]
    for placeholder, key in (("a" * 96, first), ("b" * 96, second), ("c" * 96, third)):
        assert placeholder in text
        text = text.replace(placeholder, key)
    return text


def open_after_votes(rig, rid, what, voters):
    for who in voters:
        res = rig.cast_vote(who, rid)
        check(f"{who}'s vote on the {what} request is admitted", base.ok(res), res)
    for _ in range(2):
        rig.mine()
    check(f"the {what} request stays open without its own approver",
          rig.status(rid) == "open", rig.request(rid))


def scenario_policy_parts(rig):
    say("6. Policy parts: one approver per part, plus an account-wide one")
    pk = rig.pk
    approvers = {"18": pk["xavier"], "19": pk["zoe"], "20": pk["alice"]}
    yuri_key = format(rig.keys["yuri"]["sk"], "064x")

    payload = rig.request_payload(1, cap_text(PART_2_CAP), who="yuri", part=2)
    res = rig.send("yuri", payload)
    rid = rig.rule_change_id(payload)
    check("a part 2 request with no guard is admitted", base.ok(res), res)
    rig.rids["part 2 set, no guard"] = rid
    rig.settle(lambda: rig.status(rid) == "executed", "the part 2 request to execute")
    check("a part 2 set with no guard executes in its own block",
          rig.status(rid) == "executed", rig.request(rid))
    parts = rig.policy_parts("yuri")
    check("getruleoffers shows part 2 and no part 1", sorted(parts) == [2], parts)
    check("no part-1 clause is registered", not rig.has_policy("yuri"))
    first_part_2 = parts.get(2)

    proc = rig.cli("policy", "guard", "set", "--privkey", yuri_key,
                   "--body", per_part_guard_text(pk["xavier"], pk["zoe"], pk["alice"]),
                   "--approver", f"18={pk['xavier']}", "--approver", f"19={pk['zoe']}",
                   "--approver", f"20={pk['alice']}")
    check("the CLI submits the per-part guard", proc.returncode == 0,
          proc.stdout[-300:] + proc.stderr[-300:])
    guard_rid = next((line.split(":", 1)[1].strip() for line in proc.stdout.splitlines()
                      if line.startswith("request id:")), None)
    check("the CLI prints the guard request id", bool(guard_rid), proc.stdout)
    rig.rids["part guard"] = guard_rid
    rig.settle(lambda: rig.status(guard_rid) == "executed", "the guard to execute")
    check("the per-part guard executes", rig.status(guard_rid) == "executed",
          rig.request(guard_rid))
    check("the guard is registered", bool(rig.guard("yuri")), rig.offers("yuri"))

    payload = rig.request_payload(1, cap_text(PART_1_CAP), approvers, who="yuri", part=1)
    res = rig.send("yuri", payload)
    rid = rig.rule_change_id(payload)
    check("the part 1 request is admitted", base.ok(res), res)
    rig.rids["part 1 set"] = rid
    rig.settle(lambda: rig.request(rid) is not None, "the part 1 request to be mined")
    row = rig.request(rid) or {}
    check("the part 1 request parks and names part 1",
          row.get("status") == "open" and row.get("part") == 1, row)
    open_after_votes(rig, rid, "part 1", ("zoe", "alice"))
    res = rig.cast_vote("xavier", rid)
    check("xavier's vote on the part 1 request is admitted", base.ok(res), res)
    rig.settle(lambda: rig.status(rid) == "executed", "the part 1 request to execute")
    check("xavier's vote executes the part 1 request", rig.status(rid) == "executed",
          rig.request(rid))
    parts = rig.policy_parts("yuri")
    first_part_1 = parts.get(1)
    check("part 1 holds its cap", sorted(parts) == [1, 2] and "0003e8" in parts[1].lower(),
          parts)
    check("part 2's body is unchanged by a part 1 change", parts.get(2) == first_part_2,
          parts)

    proc = rig.cli("policy", "change", "request", "--kind", "set", "--part", "2",
                   "--privkey", yuri_key, "--body", cap_text(PART_2_NEW_CAP),
                   "--approver", f"18={pk['xavier']}", "--approver", f"19={pk['zoe']}",
                   "--approver", f"20={pk['alice']}")
    check("the CLI submits a part 2 request", proc.returncode == 0,
          proc.stdout[-300:] + proc.stderr[-300:])
    rid = next((line.split(":", 1)[1].strip() for line in proc.stdout.splitlines()
                if line.startswith("request id:")), None)
    check("the CLI prints the part 2 request id", bool(rid), proc.stdout)
    rig.rids["part 2 set"] = rid
    rig.settle(lambda: rig.request(rid) is not None, "the part 2 request to be mined")
    row = rig.request(rid) or {}
    check("the part 2 request parks and names part 2",
          row.get("status") == "open" and row.get("part") == 2, row)
    open_after_votes(rig, rid, "part 2", ("xavier", "alice"))
    res = rig.cast_vote("zoe", rid)
    check("zoe's vote on the part 2 request is admitted", base.ok(res), res)
    rig.settle(lambda: rig.status(rid) == "executed", "the part 2 request to execute")
    check("zoe's vote executes the part 2 request", rig.status(rid) == "executed",
          rig.request(rid))
    parts = rig.policy_parts("yuri")
    check("part 2 holds the new cap", "00012c" in parts.get(2, "").lower(), parts)
    check("part 2 changed", parts.get(2) != first_part_2, parts)
    check("part 1's body is unchanged by a part 2 change", parts.get(1) == first_part_1,
          parts)

    check("a transfer of 100 passes both parts",
          base.verdict(rig.chain, rig.a, "yuri", 100) == "allowed")
    refused = rig.chain.transfer(rig.a, "yuri", base.fresh_address("part"), 500,
                                 fee_limit="1")
    message = base.err(refused).get("message", "")
    check("a transfer of 500 is refused by the sender's own policy",
          base.blocked_by_policy(refused), refused)
    check("the refusal names part 2", message.rstrip().endswith("in policy part 2"),
          message)

    shown = rig.cli("policy", "parts", pk["yuri"])
    check("`policy parts` prints parts 1 and 2",
          shown.returncode == 0 and f"part 1 for {pk['yuri']}" in shown.stdout
          and f"part 2 for {pk['yuri']}" in shown.stdout, shown.stdout + shown.stderr)
    listed = rig.cli("policy", "parts", pk["yuri"], "--json")
    try:
        body = json.loads(listed.stdout)
        data = body.get("data", body)
        got = {p["part"]: p["body"] for p in data["parts"]}
    except Exception:
        got = None
    check("`policy parts --json` lists both bodies", got == rig.policy_parts("yuri"),
          (got, listed.stdout[-300:]))


def slot_text(slot, key):
    return ("always ( (i%d[t]:bv[384] = { #x%s }:bv[384]) ? "
            "(o5[t]:bv[24] = { #x000001 }:bv[24]) : "
            "(o5[t]:bv[24] = { #x000000 }:bv[24]) )." % (slot, key))


def account_guard_text(key):
    from wallet_templates import shipped_guard_templates
    text = shipped_guard_templates()["Guard: account-wide co-signer on slot 22"]
    assert "a" * 96 in text
    return text.replace("a" * 96, key)


def scenario_part_chains(rig):
    say("7. A lender's lock: a chain per part beside an account-wide guard")
    pk = rig.pk
    zoe = ("--privkey", format(rig.keys["zoe"]["sk"], "064x"))
    who = {18: "xavier", 19: "yuri", 22: "alice"}

    def approve(*slots):
        return [arg for slot in slots
                for arg in ("--approver", f"{slot}={pk[who[slot]]}")]

    def submit(label, *args):
        proc = rig.cli("policy", *args)
        rid = next((line.split(":", 1)[1].strip() for line in proc.stdout.splitlines()
                    if line.startswith("request id:")), None)
        check(f"the CLI submits the {label} request", proc.returncode == 0 and rid,
              proc.stdout[-300:] + proc.stderr[-300:])
        rig.rids[label] = rid
        rig.settle(lambda: rig.request(rid) is not None, f"the {label} request")
        return rid

    def vote(rid, name):
        proc = rig.cli("approval", "approve", rid, "--privkey",
                       format(rig.keys[name]["sk"], "064x"))
        check(f"{name}'s `approval approve` is submitted", proc.returncode == 0,
              proc.stdout[-300:] + proc.stderr[-300:])
        for _ in range(2):
            rig.mine()
        return rig.status(rid)

    def judges(row):
        return [j["name"] for j in row.get("judges") or []]

    rid = submit("account-wide guard", "guard", "set", *zoe,
                 "--body", account_guard_text(pk["alice"]), *approve(22))
    check("a first account-wide guard is written at once",
          rig.status(rid) == "executed", rig.request(rid))

    rid = submit("part 1 R1", "guard", "set", *zoe, "--part", "1", "--level", "1",
                 "--escape", "never", "--body", slot_text(18, pk["xavier"]), *approve(22))
    row = rig.request(rid)
    check("part 1's R1 is judged by the account-wide R1 alone",
          row["status"] == "open" and judges(row) == ["account-wide R1"], row)
    check("the account-wide approver releases part 1's R1",
          vote(rid, "alice") == "executed", rig.request(rid))

    rid = submit("part 1 rule", "change", "request", *zoe, "--kind", "set",
                 "--part", "1", "--escape", "never", "--body", cap_text(PART_1_CAP),
                 *approve(18, 22))
    row = rig.request(rid)
    check("part 1's rule is judged by both rules",
          judges(row) == ["part 1 R1", "account-wide R1"], row)
    check("part 1's approver alone does not release it",
          vote(rid, "xavier") == "open", rig.request(rid))
    check("both approvers release it", vote(rid, "alice") == "executed",
          rig.request(rid))

    rid = submit("part 2 R1", "guard", "set", *zoe, "--part", "2", "--level", "1",
                 "--body", slot_text(19, pk["yuri"]), *approve(22))
    check("the account-wide approver releases part 2's R1",
          vote(rid, "alice") == "executed", rig.request(rid))
    rid = submit("part 2 by part 1", "change", "request", *zoe, "--kind", "set",
                 "--part", "2", "--body", cap_text(PART_2_NEW_CAP), *approve(18, 19, 22))
    vote(rid, "xavier")
    check("part 1's approver does not release a change to part 2",
          vote(rid, "alice") == "open", rig.request(rid))
    rig.cli("policy", "change", "cancel", *zoe, "--request-id", rid)
    rig.settle(lambda: rig.status(rid) == "cancelled", "the cancel")
    check("the change to part 2 ends cancelled", rig.status(rid) == "cancelled",
          rig.request(rid))

    rid = submit("part 2 rule", "change", "request", *zoe, "--kind", "set",
                 "--part", "2", "--escape", "4", "--body", cap_text(PART_2_CAP),
                 *approve(19, 22))
    vote(rid, "yuri")
    check("both approvers release part 2's rule", vote(rid, "alice") == "executed",
          rig.request(rid))
    delays = rig.part_delays("zoe")
    check("the registered delays are never and 4", delays == {1: "never", 2: 4}, delays)

    fast = submit("part 2 by time", "change", "request", *zoe, "--kind", "set",
                  "--part", "2", "--body", cap_text(PART_2_NEW_CAP), *approve(19, 22))
    escape_height = rig.request(fast).get("escape_height")
    slow = submit("part 1 open", "change", "request", *zoe, "--kind", "set",
                  "--part", "1", "--body", cap_text(PART_2_CAP), *approve(18, 22))
    written_at = None
    for _ in range(8):
        if rig.status(fast) == "executed":
            written_at = rig.a.height()
            break
        rig.mine_even_if_empty()
    check("part 2's change is written at its escape height",
          written_at == escape_height,
          (written_at, escape_height, rig.a.height(), rig.status(fast)))
    for _ in range(3):
        rig.mine_even_if_empty()
    check("the chain is well past part 2's escape height",
          rig.a.height() >= escape_height + 3, (rig.a.height(), escape_height))
    row = rig.request(slow)
    check("part 1's change is open with a null escape height",
          row["status"] == "open" and row["escape_height"] is None, row)
    proc = rig.cli("policy", "change", "cancel", *zoe, "--request-id", slow)
    check("the owner cancels it", proc.returncode == 0, proc.stdout + proc.stderr)
    rig.settle(lambda: rig.status(slow) == "cancelled", "the cancel")
    check("part 1's change ends cancelled", rig.status(slow) == "cancelled",
          rig.request(slow))

    refused = rig.cli("policy", "change", "request", *zoe, "--kind", "set",
                      "--part", "2", "--escape", "5000", "--body", cap_text(PART_2_CAP),
                      *approve(19, 22))
    said = refused.stdout + refused.stderr
    check("a delay the guard cannot hold is refused at admission, naming the guard",
          refused.returncode != 0 and "raise part 2 R1 first" in said, said[-400:])

    preview = rig.cli("policy", "change", "request", *zoe, "--kind", "set",
                      "--part", "1", "--body", cap_text(PART_2_CAP), *approve(18, 22),
                      "--preview")
    check("--preview names both judges and the delay",
          preview.returncode == 0
          and "judged by: part 1 R1, account-wide R1" in preview.stdout
          and "delay in force: never" in preview.stdout,
          preview.stdout + preview.stderr)

    shown = rig.cli("policy", "guard", "show", pk["zoe"]).stdout
    check("`policy guard show` lists all three chains",
          all(head in shown for head in (
              f"R1 for {pk['zoe']}", f"part 1 R1 for {pk['zoe']}",
              f"part 2 R1 for {pk['zoe']}")), shown)
    check("`policy guard show` prints each delay",
          shown.count("escape delay: never") == 1
          and shown.count("escape delay: 1000 blocks") == 2, shown)
    listed = rig.cli("policy", "parts", pk["zoe"]).stdout
    check("`policy parts` prints each part's delay",
          "escape delay: never" in listed and "escape delay: 4 blocks" in listed, listed)
    for flags, name in ((("--kind", "1", "--part", "2"), "part 2 R1"),
                        (("--kind", "4", "--chain", "1"), "part 1 R1")):
        proc = rig.cli("approval", "slots", pk["zoe"], *flags)
        check(f"`approval slots {' '.join(flags)}` names both judges",
              name in proc.stdout and "account-wide R1" in proc.stdout,
              proc.stdout + proc.stderr)

    over = rig.chain.transfer(rig.a, "zoe", base.fresh_address("lock"), 500,
                              fee_limit="1")
    message = base.err(over).get("message", "")
    check("a transfer above part 2's cap is refused and names it",
          base.blocked_by_policy(over) and message.rstrip().endswith("in policy part 2"),
          over)


def scenario_follower(rig):
    say("8. Node B replays A's blocks and agrees")
    rig.mine()
    moved = base.relay(rig.a, rig.b)
    check("B ingests A's blocks", rig.b.head()["block_hash"] == rig.a.head()["block_hash"],
          moved)
    check("same state hash at the head",
          rig.a.head()["header"]["state_hash"] == rig.b.head()["header"]["state_hash"])
    check("same height", rig.a.height() == rig.b.height() and rig.a.height() > 0)
    check("same accepted clauses",
          rig.offers("alice", rig.a)["accepted_clauses"]
          == rig.offers("alice", rig.b)["accepted_clauses"])
    check("same authority rules",
          rig.authority_rules("alice", rig.a) == rig.authority_rules("alice", rig.b)
          and len(rig.authority_rules("alice", rig.b)) == 2,
          (rig.authority_rules("alice", rig.a), rig.authority_rules("alice", rig.b)))
    check("same policy parts for yuri",
          rig.policy_parts("yuri", rig.a) == rig.policy_parts("yuri", rig.b)
          and sorted(rig.policy_parts("yuri", rig.b)) == [1, 2],
          (rig.policy_parts("yuri", rig.a), rig.policy_parts("yuri", rig.b)))
    zoe_rules = rig.authority_rules("zoe", rig.a)
    check("same authority rules for zoe, with chains and delays",
          zoe_rules == rig.authority_rules("zoe", rig.b)
          and [(r["chain"], r["level"]) for r in zoe_rules] == [(0, 1), (1, 1), (2, 1)],
          (zoe_rules, rig.authority_rules("zoe", rig.b)))
    check("same policy parts and delays for zoe",
          rig.policy_parts("zoe", rig.a) == rig.policy_parts("zoe", rig.b)
          and rig.part_delays("zoe", rig.a) == rig.part_delays("zoe", rig.b)
          == {1: "never", 2: 4},
          (rig.part_delays("zoe", rig.a), rig.part_delays("zoe", rig.b)))
    check("same guard", rig.guard("alice", rig.a) == rig.guard("alice", rig.b)
          and bool(rig.guard("alice", rig.b)))
    for name, rid in sorted(rig.rids.items()):
        check(f"same status for the {name} request",
              rig.status(rid, rig.a) == rig.status(rid, rig.b) is not None,
              (rig.status(rid, rig.a), rig.status(rid, rig.b)))
    ra, rb = rig.a.probe("registry"), rig.b.probe("registry")
    check("same approval_requests_root", ra["approval_requests_root"]
          == rb["approval_requests_root"] and bool(ra["approval_requests_root"]), (ra, rb))
    check("same rule_clauses_root", ra["rule_clauses_root"] == rb["rule_clauses_root"])
    say(f"  statuses: { {n: rig.status(r) for n, r in rig.rids.items()} }")
    say(f"  approval_requests_root: {ra['approval_requests_root']}")


def run(root: str) -> int:
    root = os.path.abspath(root)
    rig = Rig(root)
    nodes = [rig.a, rig.b]
    totp_dir = os.path.join(root, "totp")
    t0 = time.time()
    try:
        rig.a.start()
        say(f"node A pid={rig.a.proc.pid} rpc={rig.a.rpc_port} p2p={rig.a.p2p_port}")
        if not check("node A becomes ready", rig.a.wait_ready(timeout=420),
                     rig.a.log()[-600:]):
            return 1
        rig.b.start()
        say(f"node B pid={rig.b.proc.pid} rpc={rig.b.rpc_port} p2p={rig.b.p2p_port}")
        if not check("node B becomes ready", rig.b.wait_ready(timeout=420),
                     rig.b.log()[-600:]):
            return 1
        rig.mine()
        scenario_setup(rig)
        scenario_set_guard(rig)
        scenario_direct_doors(rig)
        scenario_revoke_with_cosigner(rig, totp_dir)
        scenario_cancel(rig)
        scenario_authority_chain(rig)
        scenario_policy_parts(rig)
        scenario_part_chains(rig)
        scenario_follower(rig)
    except Exception:
        import traceback
        check("the run completed", False, traceback.format_exc()[-1500:])
    finally:
        for node in nodes:
            try:
                code = node.stop()
                say(f"stopped node {node.name} (exit {code})")
            except Exception as exc:
                say(f"could not stop node {node.name}: {exc!r}")
    say("")
    say(f"{len(FAILED)} check(s) failed in {time.time() - t0:.0f}s" if FAILED
        else f"All checks passed in {time.time() - t0:.0f}s.")
    for name in FAILED:
        say(f"  - {name}")
    return 1 if FAILED else 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("mode", choices=["provision", "run"])
    parser.add_argument("--dir", default=os.path.join(REPO, ".local", "e2e-rule-changes"))
    args = parser.parse_args(argv)
    return provision(args.dir) if args.mode == "provision" else run(args.dir)


if __name__ == "__main__":
    raise SystemExit(main())
