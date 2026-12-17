#!/usr/bin/env python3
"""Step 6: the worker-backed authority on real, disposable nodes.

Everything runs against processes this script starts and owns: two nodes (A and
B, both validators of a genesis made here), each in its own exported tree with
its own data/, database, identity, ports and logs. Nothing reads or writes any
other node's state, and cleanup stops exactly the processes started here.

    python scripts/e2e_authority.py run --dir <scratch>/e2e
    python scripts/e2e_authority.py unpatched --dir <scratch>/e2e-main --ref main

`run` drives the fifteen-step acceptance sequence with every o5 policy written
as the sender's own per-account clause (four authors, revocation, restart and
journal rebuild with the registry populated); `unpatched` reproduces the
original incident on a tree without the fix, for the before/after record. Both
write `report.json` in --dir. Node A runs through scripts/e2e_authority_node.py
-- the production server with failures injectable from outside.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import signal
import socket
import sqlite3
import subprocess
import sys
import time

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO)

NATIVE = os.environ.get(
    "TAU_NATIVE_PATH",
    "/Users/ak/idni/tau-lang/build-Release/bindings/python/nanobind")
PYTHON = os.environ.get("TAU_E2E_PYTHON", sys.executable)
NETWORK_ID = "tau-e2e-authority"
BASE_FEE = 10
ACTORS = ("minerA", "minerB", "alice", "bob", "carol", "dave", "erin", "inf")

RESULTS = []
EVIDENCE = {}


def say(msg=""):
    print(msg, flush=True)


def check(step, label, cond, detail=""):
    RESULTS.append({"step": step, "check": label, "ok": bool(cond),
                    "detail": detail if isinstance(detail, (str, int, float, bool, type(None)))
                    else json.dumps(detail, default=str)[:800]})
    say(f"  [{'PASS' if cond else 'FAIL'}] ({step}) {label}"
        + (f" -- {str(detail)[:300]}" if detail not in ("", None) else ""))
    return bool(cond)


# --- keys, rules, transactions ---------------------------------------------------

def _bls():
    from py_ecc.bls import G2Basic
    return G2Basic


def make_keys():
    bls = _bls()
    keys = {}
    for name in ACTORS:
        sk = bls.KeyGen(hashlib.sha256(f"e2e-authority-{name}".encode()).digest())
        keys[name] = {"sk": sk, "pk": bls.SkToPk(sk).hex()}
    return keys


def pin_rule(pk):
    """An o5 rule guarded on the sender's key: a clause is evaluated for its
    author only, so the registry refuses a body that mentions i12."""
    return ("always ( (i12[t]:bv[384] = { #x%s }:bv[384]) ? "
            "( o5[t]:bv[24] = { #x000001 }:bv[24] ) : "
            "( o5[t]:bv[24] = { #x000001 }:bv[24] ) )." % pk)


def incident_rule(pk):
    """An unparenthesized implication on an i12 comparison: `pk` is blocked."""
    return ("always ( i12[t]:bv[384] = { #x%s }:bv[384] -> "
            "( o5[t]:bv[24] = { #x000000 }:bv[24] ) )." % pk)


def spend_limit_clause(limit):
    """Blocks a transfer of more than `limit`; allows everything else."""
    return ("always ( (i1[t]:bv[24] > { #x%06x }:bv[24]) ? "
            "( o5[t]:bv[24] = { #x000000 }:bv[24] ) : "
            "( o5[t]:bv[24] = { #x000001 }:bv[24] ) )." % limit)


def block_all_clause():
    """An unparenthesized implication on an input comparison: every transfer
    with a positive amount is blocked."""
    return ("always ( i1[t]:bv[24] > { #x000000 }:bv[24] -> "
            "( o5[t]:bv[24] = { #x000000 }:bv[24] ) ).")


REVOKE_CLAUSE = "always ( (o5[t]:bv[24] = { #x000001 }:bv[24]) )."


def history_policy_guarded(pk, previous="00005a"):
    return ("always ( (i12[t]:bv[384] = { #x%s }:bv[384]) ? "
            "((i1[t-1]:bv[24] = { #x%s }:bv[24]) ? (o5[t]:bv[24] = { #x000000 }:bv[24]) "
            ": (o5[t]:bv[24] = { #x000001 }:bv[24])) "
            ": (o5[t]:bv[24] = { #x000001 }:bv[24]) )." % (pk, previous))


def history_policy_total(previous="00005a"):
    """Blocked right after a step whose amount was 90 (0x5a): reads `[t-1]`."""
    return ("always ( (i1[t-1]:bv[24] = { #x%s }:bv[24]) ? (o5[t]:bv[24] = { #x000000 }:bv[24]) "
            ": (o5[t]:bv[24] = { #x000001 }:bv[24]) )." % previous)


def sender_fee(pk, amount_expr):
    """A fee rule fenced to `pk`'s own key: the account pays `amount_expr` as a custom fee."""
    return ("always ( (i12[t]:bv[384] = { #x%s }:bv[384]) -> "
            "(o8[t]:bv[24] = %s) )." % (pk, amount_expr))


def fee_for(who, amount):
    """What the base fee and the two `sender_fee` rules charge `who` for a transfer."""
    return BASE_FEE + {"dave": amount, "carol": amount & 0x3f}.get(who, 0)


def fresh_address(tag):
    bls = _bls()
    return bls.SkToPk(bls.KeyGen(hashlib.sha256(f"e2e-addr-{tag}".encode()).digest())).hex()


# --- trees ------------------------------------------------------------------------

def export_worktree(src, dst):
    """Tracked and untracked-not-ignored files: exactly the working tree."""
    out = subprocess.run(["git", "-C", src, "ls-files", "-co", "--exclude-standard", "-z"],
                         check=True, capture_output=True).stdout.decode()
    for rel in filter(None, out.split("\0")):
        s = os.path.join(src, rel)
        if not os.path.isfile(s):
            continue
        d = os.path.join(dst, rel)
        os.makedirs(os.path.dirname(d), exist_ok=True)
        shutil.copy2(s, d)


def export_ref(ref, dst):
    os.makedirs(dst, exist_ok=True)
    subprocess.run(f"git -C {REPO} archive {ref} | tar -x -C {dst}", shell=True, check=True)


def make_genesis(tree, keys, *, validators, accounts):
    cmd = [PYTHON, "scripts/gen_genesis.py", "--base-fee", str(BASE_FEE),
           "--network-id", NETWORK_ID, "--out", "data/genesis.json"]
    for name in validators:
        cmd += ["--validator-privkey", format(keys[name]["sk"], "064x")]
    for name, balance in accounts.items():
        cmd += ["--account", f"{keys[name]['pk']}:{balance}"]
    os.makedirs(os.path.join(tree, "data"), exist_ok=True)
    subprocess.run(cmd, cwd=tree, check=True, capture_output=True)


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


# --- a node this script owns ------------------------------------------------------

class Node:
    def __init__(self, name, tree, keys, miner, *, wrapper, bootstrap=None,
                 rpc_port=None, p2p_port=None):
        self.name, self.tree, self.keys, self.miner = name, tree, keys, miner
        self.wrapper = wrapper
        self.bootstrap = bootstrap or []
        self.rpc_port = rpc_port or free_port()
        self.p2p_port = p2p_port or free_port()
        self.control = os.path.join(tree, "e2e-control")
        os.makedirs(self.control, exist_ok=True)
        self.proc = None
        self.log_path = os.path.join(tree, "node.log")
        self.peer_id = None
        self._rid = 0
        self.extra_env = {}

    # process -----------------------------------------------------------------

    def env(self):
        env = dict(os.environ)
        env.update({
            "TAU_ENV": "production", "TAU_FORCE_TEST": "0",
            "TAU_MINER_PRIVKEY": format(self.keys[self.miner]["sk"], "064x"),
            "TAU_MINER_PUBKEY": self.keys[self.miner]["pk"],
            "TAU_MINING_ENABLED": "false",
            "TAU_NETWORK_ID": NETWORK_ID,
            "TAU_NETWORK_LISTEN": f"/ip4/127.0.0.1/tcp/{self.p2p_port}",
            "TAU_BOOTSTRAP_PEERS": json.dumps(self.bootstrap),
            "TAU_DHT_BOOTSTRAP": "[]",
            "TAU_PORT": str(self.rpc_port),
            "TAU_DB_PATH": os.path.join(self.tree, "data", "node.db"),
            "TAU_LOG_LEVEL": "INFO",
            "TAU_E2E_CONTROL": self.control,
            "PYTHONPATH": NATIVE,
            "PYTHONUNBUFFERED": "1",
        })
        env.pop("TAU_REBUILD_JOURNAL", None)
        env.update(self.extra_env)
        return env

    def start(self, **extra_env):
        self.extra_env = dict(extra_env)
        entry = (["scripts/e2e_authority_node.py"] if self.wrapper else ["server.py"])
        self._log = open(self.log_path, "a")
        self._log.write(f"\n===== start {time.strftime('%H:%M:%S')} env={extra_env} =====\n")
        self._log.flush()
        self.proc = subprocess.Popen([PYTHON] + entry, cwd=self.tree, env=self.env(),
                                     stdout=self._log, stderr=subprocess.STDOUT,
                                     start_new_session=True)
        return self

    def stop(self, timeout=30):
        if self.proc is None:
            return None
        if self.proc.poll() is None:
            self.proc.send_signal(signal.SIGTERM)
            try:
                self.proc.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                # our own process group only: the node and the workers it spawned
                os.killpg(self.proc.pid, signal.SIGKILL)
                self.proc.wait(timeout=10)
        code = self.proc.returncode
        self.proc = None
        self._log.close()
        return code

    def alive(self):
        return self.proc is not None and self.proc.poll() is None

    def wait_ready(self, timeout=420):
        deadline = time.time() + timeout
        while time.time() < deadline:
            if not self.alive():
                return False
            try:
                if self.rpc("gettimestamp", timeout=5).get("status") == "ok":
                    self.peer_id = self._peer_id()
                    return True
            except Exception:
                pass
            time.sleep(1.0)
        return False

    def wait_exit(self, timeout=420):
        try:
            return self.proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            return None

    def _peer_id(self):
        for line in reversed(self.log().splitlines()):
            if "Network identity ready peer_id=" in line:
                return line.split("peer_id=")[1].split()[0]
        return None

    def log(self):
        try:
            return open(self.log_path, errors="replace").read()
        except FileNotFoundError:
            return ""

    def log_since(self, mark):
        return self.log()[mark:]

    def log_mark(self):
        return len(self.log())

    def crash_dumps(self):
        d = os.path.join(self.tree, "logs")
        return sorted(f for f in os.listdir(d) if f.startswith("tau_crash_")) \
            if os.path.isdir(d) else []

    # rpc ---------------------------------------------------------------------

    def rpc(self, cmd, timeout=180):
        s = socket.create_connection(("127.0.0.1", self.rpc_port), timeout=timeout)
        try:
            s.sendall((cmd + "\r\n").encode())
            s.shutdown(socket.SHUT_WR)
            chunks = []
            while True:
                b = s.recv(65536)
                if not b:
                    break
                chunks.append(b)
            return json.loads(b"".join(chunks).decode(errors="replace").strip())
        finally:
            s.close()

    def head(self):
        """The CANONICAL head -- not the newest stored block, which after a
        received fork or a refused block is a different thing."""
        with self.db() as c:
            row = c.execute("SELECT value FROM chain_state WHERE key = "
                            "'canonical_head_hash'").fetchone()
            data = c.execute("SELECT block_data FROM blocks WHERE block_hash = ?",
                             (row[0],)).fetchone() if row else None
        return json.loads(data[0]) if data else {"block_hash": None, "header": {}}

    def height(self):
        return int(self.head()["header"]["block_number"])

    def balance(self, who):
        return int(self.rpc(f"getbalance {self.keys[who]['pk']}")["data"]["balance"])

    def balance_of(self, pk):
        return int(self.rpc(f"getbalance {pk}")["data"]["balance"])

    def mine(self, attempts=20):
        for _ in range(attempts):
            res = self.rpc("createblock")
            if res.get("status") == "ok":
                return res["data"]
            code = (res.get("error") or {}).get("code")
            if code != "MINING_BUSY":
                return res
            time.sleep(1.0)
        return res

    # probes --------------------------------------------------------------------

    def arm(self, marker):
        open(os.path.join(self.control, marker), "w").close()

    def probe(self, name, timeout=120, **args):
        self._rid += 1
        rid = f"{int(time.time()*1000)}-{self._rid}"
        tmp = os.path.join(self.control, f".cmd-{rid}")
        with open(tmp, "w") as fh:
            json.dump({"probe": name, "args": args}, fh)
        os.replace(tmp, os.path.join(self.control, f"cmd-{rid}.json"))
        res = os.path.join(self.control, f"res-{rid}.json")
        deadline = time.time() + timeout
        while time.time() < deadline:
            if os.path.exists(res):
                with open(res) as fh:
                    out = json.load(fh)
                os.remove(res)
                if not out.get("ok"):
                    raise RuntimeError(out.get("trace") or out.get("error"))
                return out["result"]
            time.sleep(0.2)
        raise TimeoutError(f"probe {name} on {self.name} timed out")

    # durable state, read-only ----------------------------------------------------

    def db(self):
        path = os.path.join(self.tree, "data", "node.db")
        return sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=10)

    def journal(self):
        with self.db() as c:
            return c.execute("SELECT seq, kind, rule_text, inputs, target, outcome, "
                             "result_fp, link FROM tau_journal_v1 ORDER BY seq").fetchall()

    def commits(self):
        with self.db() as c:
            return c.execute("SELECT execution_id, tip, journal_head, plan_json "
                             "FROM block_commits_v1 ORDER BY rowid").fetchall()


class Chain:
    """Signing and submission, with sequence numbers tracked per sender."""

    def __init__(self, keys):
        self.keys = keys
        from consensus.tx_signing import genesis_hash_from_network, signing_digest
        self._digest = signing_digest
        self._genesis_hash_of = genesis_hash_from_network
        self.pending = {}

    def signed(self, node, who, ops, fee_limit="5000", seq=None, tx_type="user_tx", **extra):
        pk = self.keys[who]["pk"]
        seq_data = node.rpc(f"getsequence {pk}")["data"]
        if seq is None:
            seq = int(seq_data["sequence_number"]) + self.pending.get(who, 0)
        payload = {"tx_type": tx_type, "sender_pubkey": pk, "sequence_number": seq,
                   "expiration_time": int(time.time()) + 3600,
                   "expire_at_height": int(seq_data.get("tip_height") or 0) + 1000,
                   "fee_limit": fee_limit, **extra}
        if ops is not None:
            payload["operations"] = ops
        genesis_hash = self._genesis_hash_of(node.rpc("getnetwork").get("data"))
        digest = self._digest(payload, genesis_hash)
        payload["signature"] = _bls().Sign(self.keys[who]["sk"], digest).hex()
        return payload

    def send(self, node, who, ops, **kw):
        payload = self.signed(node, who, ops, **kw)
        res = node.rpc("sendtx '" + json.dumps(payload, separators=(",", ":")) + "'")
        if res.get("status") == "ok":
            self.pending[who] = self.pending.get(who, 0) + 1
        return res

    def mined(self):
        self.pending.clear()

    def transfer(self, node, who, to_pk, amount, **kw):
        return self.send(node, who, {"1": [[self.keys[who]["pk"], to_pk, str(amount)]]}, **kw)


def ok(res):
    return res.get("status") == "ok"


def err(res):
    return (res.get("error") or {})


def tx_hash(res):
    return (res.get("data") or {}).get("tx_hash")


def block_txs(node):
    """The transactions of the canonical head block."""
    return node.head().get("tx_ids") or []


def semantic_journal(rows):
    """What an execution MEANT: independent of links and runtime identities."""
    return [(kind, rule, inputs, target, outcome, fp)
            for (_seq, kind, rule, inputs, target, outcome, fp, _link) in rows]


def canonical_chain(node):
    """The source node's canonical blocks, genesis excluded, oldest first --
    read from its database, the way its sync server would serve them."""
    with node.db() as c:
        row = c.execute("SELECT value FROM chain_state WHERE key = 'canonical_head_hash'").fetchone()
        blocks = {h: json.loads(d) for h, d in
                  c.execute("SELECT block_hash, block_data FROM blocks").fetchall()}
    chain, cur = [], row[0] if row else None
    while cur in blocks and int(blocks[cur]["header"]["block_number"]) > 0:
        chain.append(blocks[cur])
        cur = blocks[cur]["header"]["previous_hash"]
    return list(reversed(chain))


def relay(src, dst):
    """Deliver src's blocks that dst lacks, through dst's own network ingestion.

    The libp2p transport between two local node processes does not complete a
    security handshake on this host (pre-existing: local main does the same), so
    the harness carries the blocks -- and hands them to exactly the function the
    node's sync path calls with them, NetworkService._ingest_blocks.
    """
    have = {b["block_hash"] for b in canonical_chain(dst)}
    missing = [b for b in canonical_chain(src) if b["block_hash"] not in have]
    if not missing:
        return {"ingested": 0, "seconds": 0.0}
    return dst.probe("ingest", blocks=missing, peer=f"relay-{src.name}", timeout=600)


def fee_probe(chain, node, who, to_pk, amount=1):
    """The fee admission quotes `who` for a transfer of `amount`:
    FEE_LIMIT_TOO_LOW carries it."""
    res = chain.transfer(node, who, to_pk, amount, fee_limit="1")
    return int((err(res).get("details") or {}).get("required_fee", -1))


QUOTE_AMOUNTS = {"dave": 7, "carol": 90, "alice": 1}
EXPECTED_QUOTES = {who: fee_for(who, amount) for who, amount in QUOTE_AMOUNTS.items()}


def quotes(chain, node, to_pk):
    return {who: fee_probe(chain, node, who, to_pk, amount)
            for who, amount in QUOTE_AMOUNTS.items()}


def step_amounts(rows):
    """The i1 of every committed evaluator step, in journal order."""
    out = []
    for (_seq, kind, _rule, inputs, _target, _outcome, _fp, _link) in rows:
        if kind == "step":
            out.append(str((json.loads(inputs or "{}")).get("i1")))
    return out


def blocked_by_policy(res):
    return (not ok(res) and err(res).get("code") == "TX_REJECTED"
            and "own policy clause blocked" in err(res).get("message", ""))


def verdict(chain, node, who, amount):
    """"allowed" / "blocked" for a transfer of `amount` from `who`, asked with a
    fee limit too low to queue: nothing is queued, charged or sequenced."""
    res = chain.transfer(node, who, fresh_address("verdict"), amount, fee_limit="1")
    if blocked_by_policy(res):
        return "blocked"
    return "allowed" if err(res).get("code") == "FEE_LIMIT_TOO_LOW" else f"other:{res}"


def clause_texts(node, who):
    """The author's registered clause bodies, as the node reports them."""
    rows = node.rpc(f"getruleoffers {node.keys[who]['pk']}")["data"]["accepted_clauses"]
    return [r["clause_body"] for r in rows]


def registry_view(node, authors):
    return {who: clause_texts(node, who) for who in authors}


def spec_units(node):
    return node.rpc("gettaustate")["data"]["rules_state"].count("always")


def node_workers(node, grace=0.0, prefix="tau_"):
    """Worker processes whose command line lives in this node's tree; waits up
    to `grace` seconds for them to leave."""
    deadline = time.time() + grace
    while True:
        out = subprocess.run(["pgrep", "-fl", os.path.join(node.tree, prefix)],
                             capture_output=True, text=True).stdout.splitlines()
        found = [line.split(None, 1)[1].rsplit("/", 1)[-1] + f" pid {line.split()[0]}"
                 for line in out]
        if not found or time.time() >= deadline:
            return found
        time.sleep(0.5)


CLAUSE_AUTHORS = ("alice", "bob", "dave", "erin")


def verdict_table(chain, node):
    """The verdict of every author's clause at the boundary, plus an author with
    no clause."""
    return {
        "alice 5": verdict(chain, node, "alice", 5),
        "alice 20001": verdict(chain, node, "alice", 20001),
        "bob 5": verdict(chain, node, "bob", 5),
        "dave 90": verdict(chain, node, "dave", 90),
        "dave 501": verdict(chain, node, "dave", 501),
        "carol 70000": verdict(chain, node, "carol", 70000),
    }


# --- the run ------------------------------------------------------------------------

def run(args):
    root = os.path.abspath(args.dir)
    if os.path.exists(root):
        shutil.rmtree(root)
    os.makedirs(root)
    keys = make_keys()
    chain = Chain(keys)
    nodes = []
    t0 = time.time()
    try:
        _run(root, keys, chain, nodes, args)
    except Exception as exc:
        import traceback
        check("harness", "the run completed", False, traceback.format_exc()[-1500:])
    finally:
        for n in nodes:
            try:
                n.stop()
            except Exception:
                pass
        summary = {
            "passed": sum(1 for r in RESULTS if r["ok"]),
            "failed": [r for r in RESULTS if not r["ok"]],
            "checks": RESULTS, "evidence": EVIDENCE,
            "seconds": round(time.time() - t0, 1),
        }
        with open(os.path.join(root, "report.json"), "w") as fh:
            json.dump(summary, fh, indent=2, default=str)
        say(f"\n{summary['passed']} passed, {len(summary['failed'])} failed "
            f"in {summary['seconds']}s -> {os.path.join(root, 'report.json')}")
    return 0 if not [r for r in RESULTS if not r["ok"]] else 1


def _mine(chain, node):
    out = node.mine()
    chain.mined()
    return out


def _run(root, keys, chain, nodes, args):
    pk = {n: keys[n]["pk"] for n in keys}
    accounts = {"alice": 100000, "bob": 100000, "carol": 100000, "dave": 100000,
                "erin": 100000, "inf": 1}

    # ---------------------------------------------------------------- 1, 2
    say("== 1-2: fresh nodes, native Tau, no journal; genesis initializes it ==")
    tree_a, tree_b = os.path.join(root, "nodeA"), os.path.join(root, "nodeB")
    export_worktree(REPO, tree_a)
    # ONE validator. B runs the same validator key: a second instance of it,
    # eligible whenever A is -- which is what lets a competing block for the
    # same height arrive from the network while A's own candidate is pending.
    make_genesis(tree_a, keys, validators=("minerA",), accounts=accounts)
    export_worktree(REPO, tree_b)
    os.makedirs(os.path.join(tree_b, "data"), exist_ok=True)
    shutil.copy2(os.path.join(tree_a, "data", "genesis.json"),
                 os.path.join(tree_b, "data", "genesis.json"))
    check(1, "node A starts with no database at all",
          not os.path.exists(os.path.join(tree_a, "data", "node.db")))
    a = Node("A", tree_a, keys, "minerA", wrapper=True)
    nodes.append(a)
    a.start()
    check(1, "node A becomes ready", a.wait_ready(), a.log()[-800:] if not a.alive() else "")
    check(1, "the worker-backed authority is serving (native: mock cannot mine)",
          "Authoritative evaluator ready (ACTIVE)" in a.log())
    journal, commits = a.journal(), a.commits()
    check(2, "genesis committed its rules as the first journal entries", len(journal) > 0,
          f"{len(journal)} entries")
    check(2, "one commit record, for genesis",
          len(commits) == 1 and str(commits[0][0]).startswith("genesis:"),
          commits[0][0] if commits else None)
    check(2, "the record names the journal's head", bool(commits) and commits[0][2] == journal[-1][7])
    EVIDENCE["genesis"] = {"journal_entries": len(journal), "record": commits[0][:3] if commits else None}

    b = Node("B", tree_b, keys, "minerA", wrapper=True)
    nodes.append(b)
    b.start()
    check(1, "node B (a second instance of the validator) becomes ready", b.wait_ready())
    dumps_a0, dumps_b0 = a.crash_dumps(), b.crash_dumps()

    def follow(label):
        r = relay(a, b)
        EVIDENCE.setdefault("relay", []).append({label: r})
        ok_ = b.head()["block_hash"] == a.head()["block_hash"] and \
            b.head()["header"]["state_hash"] == a.head()["header"]["state_hash"]
        check(11, f"B committed A's blocks through ingestion, no local artifact ({label})",
              ok_, r)
        return ok_

    # ---------------------------------------------------------------- 3, 4
    say("== 3-4: o5 policies are per-account clauses; three authors, one verdict each ==")
    units0 = spec_units(a)
    r = chain.send(a, "alice", {"0": pin_rule(pk["alice"])})
    check(3, "an o5 rule guarded on i12 is refused: a clause carries no sender guard",
          not ok(r) and err(r).get("code") == "CLAUSE_SHAPE", r)
    r = chain.send(a, "alice", {"0": spend_limit_clause(20000)})
    check(3, "alice's spend-limit clause admitted", ok(r), r)
    _mine(chain, a)
    check(3, "and included", tx_hash(r) in block_txs(a))
    check(3, "registered as alice's own clause",
          len(clause_texts(a, "alice")) == 1 and "#x004e20" in clause_texts(a, "alice")[0].lower(),
          clause_texts(a, "alice"))
    rule = block_all_clause()
    EVIDENCE["incident_rule"] = rule
    r = chain.send(a, "bob", {"0": rule})
    check(4, "bob's blocking clause (unparenthesized implication): sendtx accepted", ok(r), r)
    height0 = a.height()
    _mine(chain, a)
    check(4, "included in a durable block",
          tx_hash(r) in block_txs(a) and a.height() == height0 + 1)
    check(4, "the block has a commit record naming it", a.commits()[-1][1] == a.head()["block_hash"])
    check(4, "registered as bob's clause", len(clause_texts(a, "bob")) == 1, clause_texts(a, "bob"))
    r = chain.send(a, "dave", {"0": spend_limit_clause(500)})
    check(4, "a third author (dave) registers a clause", ok(r), r)
    _mine(chain, a)
    check(4, "and it is included", tx_hash(r) in block_txs(a))
    check(4, "three authors, three clauses, each under its own key",
          {w: len(clause_texts(a, w)) for w in ("alice", "bob", "dave", "carol")}
          == {"alice": 1, "bob": 1, "dave": 1, "carol": 0},
          registry_view(a, ("alice", "bob", "dave", "carol")))
    check(4, "the shared interpreter accumulated none of them",
          rule not in a.rpc("gettaustate")["data"]["rules_state"]
          and spec_units(a) == units0, (units0, spec_units(a)))
    r_bob = chain.transfer(a, "bob", pk["alice"], 5)
    check(4, "policy verdict: bob is blocked by his own clause", blocked_by_policy(r_bob), r_bob)
    r_carol = chain.transfer(a, "carol", pk["alice"], 5)
    check(4, "policy verdict: carol, with no clause, is allowed", ok(r_carol), r_carol)
    check(4, "alice: below her limit allowed, above it blocked",
          (verdict(chain, a, "alice", 5), verdict(chain, a, "alice", 20001))
          == ("allowed", "blocked"))
    check(4, "dave: 90 allowed, 501 blocked",
          (verdict(chain, a, "dave", 90), verdict(chain, a, "dave", 501))
          == ("allowed", "blocked"))
    _mine(chain, a)
    check(4, "the node keeps mining: carol's transfer lands", tx_hash(r_carol) in block_txs(a))
    check(4, "no crash artifact from the clause sequence", a.crash_dumps() == dumps_a0,
          a.crash_dumps())
    check(4, "the node evaluates clauses in policy worker processes",
          len(node_workers(a, prefix="tau_policy_worker")) > 0,
          node_workers(a, prefix="tau_policy_worker"))
    follow("after the clauses")

    # ---------------------------------------------------------------- 5, 6, 7
    say("== 5-7: A/B/C/D -- B steps the evaluator and allocates, then is rejected ==")
    r = chain.send(a, "dave", {"0": sender_fee(pk["dave"], "i1[t]:bv[24]")})
    r_c = chain.send(a, "carol", {"0": sender_fee(
        pk["carol"], "(i1[t]:bv[24] & { #x00003f }:bv[24])")})
    check(5, "sender fee rules admitted", ok(r) and ok(r_c), [r, r_c])
    _mine(chain, a)
    check(5, "and included", {tx_hash(r), tx_hash(r_c)} <= set(block_txs(a)))
    new_addr, x_addr = fresh_address("abcd-new"), fresh_address("abcd-x")
    carol0, dave0, erin0 = a.balance("carol"), a.balance("dave"), a.balance("erin")
    journal0 = a.journal()
    # B is affordable at the head and not after A: carol's two transfers share a block.
    ta = chain.transfer(a, "carol", x_addr, 60000, fee_limit="100")
    # getsequence already counts the mempool, so the tracked pending count is not added.
    tb = chain.transfer(a, "carol", new_addr, 50000, fee_limit="100",
                        seq=int(a.rpc(f"getsequence {pk['carol']}")["data"]["sequence_number"]))
    tc_ = chain.transfer(a, "dave", new_addr, 90, fee_limit="200")
    td = chain.transfer(a, "erin", pk["alice"], 1, fee_limit="60")
    check(5, "A, B, C, D all admitted at the committed head",
          all(ok(x) for x in (ta, tb, tc_, td)), [ta, tb, tc_, td])
    _mine(chain, a)
    txs = block_txs(a)
    check(5, "the block carries A, C, D -- and not B",
          sorted(txs) == sorted([tx_hash(ta), tx_hash(tc_), tx_hash(td)]),
          {"block": txs, "A": tx_hash(ta), "B": tx_hash(tb), "C": tx_hash(tc_), "D": tx_hash(td)})
    status_b = a.rpc(f"gettxstatus {tx_hash(tb)}")["data"]
    check(5, "B was rejected at apply, for want of funds once A had landed",
          status_b.get("status") == "rejected"
          and "insufficient" in str(status_b.get("detail")), status_b)
    paid = carol0 - a.balance("carol")
    check(6, "B left nothing: carol paid A's amount and fee, and B moved nothing",
          paid == 60000 + fee_for("carol", 60000),
          {"paid": paid, "A_only": 60000 + fee_for("carol", 60000)})
    check(6, "each fee matches its own transaction's amount: dave 90 + 10 + 90",
          dave0 - a.balance("dave") == 90 + fee_for("dave", 90),
          dave0 - a.balance("dave"))
    check(6, "and nobody else pays a custom fee: erin 1 + 10",
          erin0 - a.balance("erin") == 1 + BASE_FEE, erin0 - a.balance("erin"))
    check(6, "the new address holds C's transfer only", a.balance_of(new_addr) == 90,
          a.balance_of(new_addr))
    check(6, "and A's went where it was sent", a.balance_of(x_addr) == 60000,
          a.balance_of(x_addr))
    amounts = step_amounts(a.journal()[len(journal0):])
    EVIDENCE["committed_step_amounts"] = amounts
    check(6, "the committed journal holds the steps of A, C and D and none of B's",
          "50000" not in amounts and {"60000", "90", "1"} <= set(amounts), amounts)
    with a.db() as c:
        bound = [k for (k,) in c.execute("SELECT key FROM tau_shrink_ids").fetchall()
                 if new_addr in k]
    check(6, "the allocator published the new address exactly once", len(bound) == 1, bound)
    check(7, "no crash artifact for the deterministic rejection", a.crash_dumps() == dumps_a0)
    # A RULE the engine refuses outright: i1 is typed bv[24] by the builtin
    # rules, this one types it bv[16]. It is refused where apply would refuse
    # it -- in an evaluator carrying the committed type history -- and nothing
    # on the node treats that as a crash.
    clash = chain.send(a, "erin", {"0": "always ( o13[t]:bv[16] = i1[t]:bv[16] )."})
    check(7, "a rule the engine refuses is rejected at admission, with its reason",
          not ok(clash) and err(clash).get("code") == "TX_REJECTED"
          and "i1" in err(clash).get("message", ""), clash)
    check(7, "and leaves no crash artifact", a.crash_dumps() == dumps_a0, a.crash_dumps())
    follow("after A/B/C/D")

    # ---------------------------------------------------------------- 8
    say("== 8: restart; the evaluator continues where it was ==")
    before = quotes(chain, a, pk["bob"])
    check(8, "admission quotes each sender from its own amount: dave 10 + 7, carol 10 + 26, alice 10",
          before == EXPECTED_QUOTES, before)
    journal_before = a.journal()
    registry_before = registry_view(a, CLAUSE_AUTHORS)
    verdicts_before = verdict_table(chain, a)
    check(8, "before the restart: every clause judges as registered",
          verdicts_before == {"alice 5": "allowed", "alice 20001": "blocked",
                              "bob 5": "blocked", "dave 90": "allowed",
                              "dave 501": "blocked", "carol 70000": "allowed"},
          verdicts_before)
    a.stop()
    check(8, "the node's worker processes exit with it", node_workers(a, 15) == [], node_workers(a))
    a.start()
    check(8, "A restarts", a.wait_ready())
    check(8, "the authority was rebuilt from the committed journal",
          "authoritative evaluator reconstructed from" in a.log().split("===== start")[-1])
    check(8, "the restart left the committed journal as it was",
          a.journal()[:len(journal_before)] == journal_before)
    check(8, "the same quotes after restart: the fee rule came back with the journal",
          quotes(chain, a, pk["bob"]) == before)
    dave0, carol0 = a.balance("dave"), a.balance("carol")
    chain.transfer(a, "dave", pk["alice"], 2)
    chain.transfer(a, "carol", pk["alice"], 70)
    mark = a.log_mark()
    _mine(chain, a)
    check(8, "the reconstructed authority charges by each tx's own amount: dave 2 + 10 + 2",
          dave0 - a.balance("dave") == 2 + fee_for("dave", 2), dave0 - a.balance("dave"))
    check(8, "and carol 70 + 10 + 6",
          carol0 - a.balance("carol") == 70 + fee_for("carol", 70), carol0 - a.balance("carol"))
    r_bob = chain.transfer(a, "bob", pk["alice"], 5)
    check(8, "the clause registry survives restart: bob still blocked",
          blocked_by_policy(r_bob), r_bob)
    check(8, "every author's clause is as before the restart",
          registry_view(a, CLAUSE_AUTHORS) == registry_before)
    check(8, "and every verdict is as before the restart",
          verdict_table(chain, a) == verdicts_before)

    # ---------------------------------------------------------------- 9
    say("== 9: the promoted worker is reused, not replayed ==")
    since = a.log_since(mark)
    check(9, "the first block after restart ran on the lent authority",
          "runs on the authoritative worker (lent)" in since)
    check(9, "and committed its own evaluation", "reuses its own evaluation" in since)
    mark = a.log_mark()
    for _ in range(2):
        chain.transfer(a, "erin", pk["alice"], 1)
        _mine(chain, a)
    since = a.log_since(mark)
    check(9, "two more blocks: two loans, no reconstruction",
          since.count("runs on the authoritative worker (lent)") == 2
          and "authoritative evaluator reconstructed" not in since,
          {"lent": since.count("runs on the authoritative worker (lent)")})
    follow("after the restart")

    # ---------------------------------------------------------------- 10
    say("== 10: promotion fails after the durable commit ==")
    a.arm("fail_promotion")
    height0 = a.height()
    r = chain.transfer(a, "erin", pk["alice"], 7)
    mark = a.log_mark()
    _mine(chain, a)
    check(10, "the block is committed anyway",
          a.height() == height0 + 1 and tx_hash(r) in block_txs(a))
    check(10, "the injected failure is what happened",
          "injected promotion failure" in a.log_since(mark))
    snap = a.probe("snapshot")
    check(10, "and nothing is served", snap["state"] == "UNAVAILABLE", snap["state"])
    check(10, "admission still answers from the committed journal: the same quotes",
          quotes(chain, a, pk["bob"]) == EXPECTED_QUOTES)
    dave0 = a.balance("dave")
    chain.transfer(a, "dave", pk["alice"], 1)
    mark = a.log_mark()
    _mine(chain, a)
    since = a.log_since(mark)
    check(10, "the next block is built from the journal, not the lost worker",
          "runs on the authoritative worker (lent)" not in since and a.height() == height0 + 2)
    check(10, "and charges by the tx's own amount: dave pays 1 + 10 + 1",
          dave0 - a.balance("dave") == 1 + fee_for("dave", 1), dave0 - a.balance("dave"))
    journal_before = a.journal()
    registry_before, verdicts_before = registry_view(a, CLAUSE_AUTHORS), verdict_table(chain, a)
    a.stop()
    check(10, "the node's worker processes exit with it", node_workers(a, 15) == [], node_workers(a))
    a.start()
    check(10, "restart after the failure", a.wait_ready())
    check(10, "the registry and every verdict survive the recovery restart",
          registry_view(a, CLAUSE_AUTHORS) == registry_before
          and verdict_table(chain, a) == verdicts_before, verdict_table(chain, a))
    check(10, "the restart left the committed journal as it was",
          a.journal()[:len(journal_before)] == journal_before)
    check(10, "the same quotes after restart",
          quotes(chain, a, pk["bob"]) == EXPECTED_QUOTES)
    plan = json.loads(a.commits()[-1][3] or "{}")
    EVIDENCE["plan_after_recovery"] = plan
    r = chain.send(a, "erin", {"0": block_all_clause()})
    check(3, "a fourth author (erin) registers a clause after the recovery replanned "
             f"(i12 {'interned' if 12 in plan.get('interned', []) else 'plain'})",
          ok(r), {"plan": plan, "res": r})
    _mine(chain, a)
    check(3, "included", tx_hash(r) in block_txs(a))
    r_erin = chain.transfer(a, "erin", pk["alice"], 1)
    r_alice = chain.transfer(a, "alice", pk["erin"], 1)
    check(3, "and it means what it says: erin blocked, alice allowed",
          blocked_by_policy(r_erin) and ok(r_alice), [r_erin, r_alice])
    _mine(chain, a)
    # Revocation: the neutral clause removes the author's clause.
    check(3, "before revocation bob is blocked", verdict(chain, a, "bob", 5) == "blocked")
    r = chain.send(a, "bob", {"0": REVOKE_CLAUSE})
    check(3, "bob revokes his clause with the neutral clause: admitted", ok(r), r)
    _mine(chain, a)
    check(3, "included, and bob's clause is gone", tx_hash(r) in block_txs(a)
          and clause_texts(a, "bob") == [], clause_texts(a, "bob"))
    check(3, "bob can transfer again; the other authors' clauses are untouched",
          verdict_table(chain, a) == {
              "alice 5": "allowed", "alice 20001": "blocked", "bob 5": "allowed",
              "dave 90": "allowed", "dave 501": "blocked", "carol 70000": "allowed"}
          and verdict(chain, a, "erin", 5) == "blocked", verdict_table(chain, a))
    r = chain.send(a, "bob", {"0": REVOKE_CLAUSE})
    check(3, "revoking again, with no clause registered, is refused at admission or at apply",
          not ok(r) or (_mine(chain, a) and
                        a.rpc(f"gettxstatus {tx_hash(r)}")["data"].get("status") == "rejected"), r)
    chain.mined()
    check(3, "no crash artifact at any point", a.crash_dumps() == dumps_a0, a.crash_dumps())
    follow("after the promotion failure")

    # ---------------------------------------------------------------- 11, 12 + lending
    say("== 11-12: a competing block arrives while the authority is lent ==")
    follow("before the competing block")
    parent = a.head()["block_hash"]
    a.arm("hold_next_block")
    chain.transfer(a, "alice", pk["carol"], 2)
    a.rpc("createblock")
    held = json.load(open(os.path.join(a.control, "held.json")))
    check("lend", "candidate X was built and held", held.get("block") is not None, held)
    snap = a.probe("snapshot")
    check("lend", "X's artifact is pending on the LENT authority",
          snap["state"] == "LENT" and snap["pending_key"] == held.get("key"), snap)
    requests_before = snap["pending_worker_requests"]
    chain.mined()
    ry = chain.transfer(b, "carol", pk["alice"], 3)     # erin is blocked by now
    check(11, "a transaction submitted to B", ok(ry), ry)
    y = _mine(chain, b)
    check(11, "B builds Y on the same parent",
          y.get("block_hash") is not None and b.head()["header"]["previous_hash"] == parent, y)
    got = relay(b, a)
    EVIDENCE["relay_Y"] = got
    check(11, "A commits Y -- received, no local artifact, authority lent elsewhere",
          a.head()["block_hash"] == y.get("block_hash"), got)
    since = a.log()
    snap = a.probe("snapshot")
    check("lend", "the lent worker was never touched while Y was processed",
          snap["pending_worker_requests"] == requests_before, snap)
    check("lend", "A is served by Y's own worker, not the lent one",
          snap["state"] == "ACTIVE" and snap["serving_worker"] != snap["pending_worker"], snap)
    check("lend", "X's artifact is still pending, bound to X", snap["pending_key"] == held.get("key"))
    ver = a.probe("verify_held")
    EVIDENCE["stale_artifact"] = ver
    check(12, "X's artifact is refused against the moved parent",
          ver.get("claimed") and ver.get("refusal"), ver)
    check(12, "returning it leaves the authority serving", ver.get("state_after") == "ACTIVE", ver)
    check(12, "and its worker is gone", ver.get("worker_alive_after_dispose") is False, ver)
    _mine(chain, a)
    follow("after the competing block")

    # ---------------------------------------------------------------- 13
    say("== 13: reprocessing a committed block ==")
    for node in (a, b):
        rep = node.probe("reprocess_head")
        EVIDENCE[f"reprocess_{node.name}"] = rep
        check(13, f"{node.name}: re-delivered head changes nothing, directly or via ingestion",
              rep["unchanged"], rep)

    # ---------------------------------------------------------------- 14 + migration
    say("== 14: rebuild the journal explicitly from the stored blocks ==")
    registry_a, verdicts_a = registry_view(a, CLAUSE_AUTHORS), verdict_table(chain, a)
    check(13, "B holds the same registry and verdicts as A: clauses travel with the blocks",
          registry_view(b, CLAUSE_AUTHORS) == registry_a
          and verdict_table(chain, b) == verdicts_a, verdict_table(chain, b))
    b.stop()
    head_a, journal_a = a.head(), a.journal()
    quote_a = quotes(chain, a, pk["bob"])
    check(14, "node B's worker processes exit with it", node_workers(b, 15) == [], node_workers(b))
    tree_r = os.path.join(root, "nodeR")
    shutil.copytree(tree_b, tree_r, ignore=shutil.ignore_patterns("e2e-control", "node.log", "logs"))
    db_r = os.path.join(tree_r, "data", "node.db")
    with sqlite3.connect(db_r) as c:
        c.execute("DELETE FROM tau_journal_v1")
        c.execute("DELETE FROM block_commits_v1")
    rn = Node("R", tree_r, keys, "minerA", wrapper=True)
    nodes.append(rn)
    rn.start()
    code = rn.wait_exit(timeout=300)
    rn.proc = None
    check("migration", "a chain without a journal refuses to start without the flag",
          code not in (None, 0) and "TAU_REBUILD_JOURNAL=1" in rn.log(), code)
    started = time.time()
    rn.start(TAU_REBUILD_JOURNAL="1")
    check(14, "with TAU_REBUILD_JOURNAL=1 it rebuilds and starts", rn.wait_ready(timeout=900))
    EVIDENCE["rebuild_seconds"] = round(time.time() - started, 1)
    head_r = rn.head()
    check(14, "same head, same state hash",
          head_r["block_hash"] == head_a["block_hash"]
          and head_r["header"]["state_hash"] == head_a["header"]["state_hash"])
    journal_r = rn.journal()
    check(14, "the rebuilt journal means what A's means, entry for entry",
          semantic_journal(journal_r) == semantic_journal(journal_a),
          {"A": len(journal_a), "rebuilt": len(journal_r)})
    check(14, "the rebuilt node holds the same clause registry and the same verdicts",
          registry_view(rn, CLAUSE_AUTHORS) == registry_a
          and verdict_table(chain, rn) == verdicts_a, verdict_table(chain, rn))
    EVIDENCE["rebuild_links_identical"] = [x[7] for x in journal_r] == [x[7] for x in journal_a]
    check(14, "the rebuilt evaluator quotes every sender identically",
          quote_a == EXPECTED_QUOTES and quotes(chain, rn, pk["bob"]) == quote_a, quote_a)
    rn.stop()
    before = rn.journal()
    rn.start(TAU_REBUILD_JOURNAL="1")
    check("migration", "restart with =1 on a complete journal", rn.wait_ready())
    check("migration", "does nothing destructive",
          rn.journal() == before and "nothing to rebuild" in rn.log().split("===== start")[-1])
    rn.stop()
    with sqlite3.connect(db_r) as c:
        c.execute("DELETE FROM block_commits_v1")
    before = rn.journal()
    rn.start(TAU_REBUILD_JOURNAL="1")
    code = rn.wait_exit(timeout=300)
    rn.proc = None
    check("migration", "a journal no record describes: refused even with =1",
          code not in (None, 0) and "TAU_REBUILD_JOURNAL=discard" in rn.log().split("===== start")[-1],
          code)
    check("migration", "and left exactly as it was", rn.journal() == before)
    rn.start(TAU_REBUILD_JOURNAL="discard")
    check("migration", "=discard replaces it", rn.wait_ready(timeout=900))
    check("migration", "with the same history", semantic_journal(rn.journal())
          == semantic_journal(journal_a) and rn.head()["block_hash"] == head_a["block_hash"])
    rn.stop()
    a.stop()
    check(14, "no worker process of any node outlives its node",
          not (node_workers(a, 15) or node_workers(b, 15) or node_workers(rn, 15)),
          [node_workers(a), node_workers(b), node_workers(rn)])
    check(7, "no crash artifact on any node",
          a.crash_dumps() == dumps_a0 and b.crash_dumps() == dumps_b0 and not rn.crash_dumps(),
          [a.crash_dumps(), b.crash_dumps(), rn.crash_dumps()])

    # ---------------------------------------------------------------- 15
    step15(root, keys, chain, nodes, patched=True)


def step15(root, keys, chain, nodes, *, patched):
    """A `[t-1]` o5 policy on a chain of its own. A patched tree refuses it at
    admission; an unpatched one admits it, and then the admission requests of
    unrelated senders become the policy's history."""
    say("== 15: a rule reading another step is refused ==" if patched
        else "== 15: admission requests cannot influence one another ==")
    pk = {n: keys[n]["pk"] for n in keys}
    tag = "15" if patched else "15-unpatched"
    tree = os.path.join(root, "nodeC" if patched else "nodeC-unpatched")
    if patched:
        export_worktree(REPO, tree)
    else:
        export_ref("main", tree)
    make_genesis(tree, keys, validators=("minerA",),
                 accounts={"dave": 100000, "erin": 100000, "alice": 100000, "inf": 90})
    node = Node("C", tree, keys, "minerA", wrapper=patched)
    nodes.append(node)
    node.start()
    check(tag, "a fresh node for the policy", node.wait_ready())
    chain.pending.clear()
    r = chain.send(node, "dave", {"0": history_policy_total() if patched else history_policy_guarded(pk["dave"])})
    if patched:
        check(tag, "dave's [t-1] policy is refused at admission, with its reason",
              not ok(r) and err(r).get("code") == "TEMPORAL_REFERENCE", r)
        rt = chain.transfer(node, "erin", pk["alice"], 1)
        check(tag, "a transfer is still admitted", ok(rt), rt)
        _mine(chain, node)
        check(tag, "and included: the refused rule left nothing behind",
              tx_hash(rt) in block_txs(node))
        check(tag, "no crash artifact", not node.crash_dumps())
        node.stop()
        check(tag, "the node's worker processes exit with it", node_workers(node, 15) == [],
              node_workers(node))
        return
    check(tag, "dave's [t-1] policy admitted", ok(r), r)
    _mine(chain, node)
    check(tag, "and included", tx_hash(r) in block_txs(node))
    chain.transfer(node, "erin", pk["alice"], 1)
    _mine(chain, node)                                  # history now ends at 1
    for _ in range(3):
        rinf = chain.transfer(node, "inf", fresh_address("elsewhere"), 90)
    check(tag, "influencers reach the Tau step (amount 90) and are refused after it",
          err(rinf).get("code") == "INSUFFICIENT_FUNDS", rinf)
    rd = chain.transfer(node, "dave", fresh_address("dave-target"), 5)
    EVIDENCE["unpatched_step15"] = rd
    check(tag, "UNPATCHED: dave is falsely refused -- the influencers' 90 became his [t-1]",
          not ok(rd) and "user policy" in err(rd).get("message", ""), rd)
    node.stop()


def unpatched(args):
    """The incident on a tree without the fix: the before of the before/after."""
    root = os.path.abspath(args.dir)
    if os.path.exists(root):
        shutil.rmtree(root)
    os.makedirs(root)
    keys = make_keys()
    chain = Chain(keys)
    nodes = []
    tree = os.path.join(root, "node")
    export_ref(args.ref, tree)
    make_genesis(tree, keys, validators=("minerA",),
                 accounts={"alice": 100000, "bob": 100000, "carol": 100000})
    node = Node("U", tree, keys, "minerA", wrapper=False)
    nodes.append(node)
    t0 = time.time()
    try:
        node.start()
        check("u", "unpatched node becomes ready", node.wait_ready())
        dumps0 = node.crash_dumps()
        r = chain.send(node, "alice", {"0": pin_rule(keys["alice"]["pk"])})
        check("u", "pin rule admitted", ok(r), r)
        _mine(chain, node)
        check("u", "pin rule included", tx_hash(r) in block_txs(node))
        r = chain.send(node, "bob", {"0": incident_rule(keys["bob"]["pk"])})
        check("u", "incident rule: sendtx says ok", ok(r), r)
        mark = node.log_mark()
        _mine(chain, node)
        time.sleep(1.0)
        check("u", "incident rule NOT included", tx_hash(r) not in block_txs(node),
              block_txs(node))
        since = node.log_since(mark)
        EVIDENCE["unpatched_apply_log"] = [l for l in since.splitlines()
                                           if "REJECT" in l.upper() or "Incompatible" in l][:5]
        check("u", "rejected during apply", "REJECTED" in since.upper(),
              EVIDENCE["unpatched_apply_log"])
        check("u", "a crash artifact appeared", len(node.crash_dumps()) > len(dumps0),
              node.crash_dumps())
        r_bob = chain.transfer(node, "bob", keys["alice"]["pk"], 5)
        check("u", "and bob is NOT blocked: the policy never took effect", ok(r_bob), r_bob)
        node.stop()
        step15(root, keys, chain, nodes, patched=False)
    except Exception:
        import traceback
        check("harness", "the run completed", False, traceback.format_exc()[-1500:])
    finally:
        for n in nodes:
            try:
                n.stop()
            except Exception:
                pass
        summary = {"passed": sum(1 for r in RESULTS if r["ok"]),
                   "failed": [r for r in RESULTS if not r["ok"]], "checks": RESULTS,
                   "evidence": EVIDENCE, "seconds": round(time.time() - t0, 1)}
        with open(os.path.join(root, "report.json"), "w") as fh:
            json.dump(summary, fh, indent=2, default=str)
        say(f"\n{summary['passed']} passed, {len(summary['failed'])} failed")
    return 0 if not summary["failed"] else 1


def main():
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = p.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    r.add_argument("--dir", required=True)
    u = sub.add_parser("unpatched")
    u.add_argument("--dir", required=True)
    u.add_argument("--ref", default="main")
    args = p.parse_args()
    return run(args) if args.cmd == "run" else unpatched(args)


if __name__ == "__main__":
    sys.exit(main())
