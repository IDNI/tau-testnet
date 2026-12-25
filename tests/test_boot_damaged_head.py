"""Boot guards for a damaged head row and for a database file in use."""
import ctypes
import importlib
import json
import os
import resource
import select
import signal
import socket
import subprocess
import sys
import threading

import pytest

import chain_state
import config
import db
from commands import createblock

GENESIS = "data/genesis.json"
REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CHILD_SECONDS = 60

# The child opens the database the way the node does and holds it open until
# its stdin closes.
_OPEN_DB = """
import sys
import config, db
config.set_database_path(sys.argv[1])
db.init_db()
print("open", flush=True)
sys.stdin.read()
"""


def _bound_child():
    ctypes.CDLL(None, use_errno=True).prctl(1, signal.SIGKILL)  # PR_SET_PDEATHSIG
    resource.setrlimit(resource.RLIMIT_CPU, (CHILD_SECONDS, CHILD_SECONDS))
    resource.setrlimit(resource.RLIMIT_AS, (1 << 30, 1 << 30))


_SERVER_MAIN = """
import sys
sys.argv = ["server.py"]
import server
server.main()
"""


def _free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def _open_in_child(path, script=_OPEN_DB, env=None):
    return subprocess.Popen(
        [sys.executable, "-c", script, path], cwd=REPO, env=env,
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        text=True, preexec_fn=_bound_child)


def _hold(path):
    holder = _open_in_child(path)
    ready, _, _ = select.select([holder.stdout], [], [], CHILD_SECONDS)
    assert ready and holder.stdout.readline() == "open\n", _stop(holder)
    return holder


def _stop(proc):
    if proc.poll() is None:
        proc.kill()
    return proc.communicate(timeout=CHILD_SECONDS)


def _run_to_end(proc):
    try:
        out, err = proc.communicate(input="", timeout=CHILD_SECONDS)
    finally:
        _stop(proc)
    return proc.returncode, out, err


@pytest.mark.skipif(sys.platform != "linux", reason="the bound uses prctl")
def test_a_second_node_process_on_one_database_file_is_refused(tmp_path):
    path = str(tmp_path / "node.sqlite")
    holder = _hold(path)
    try:
        rc, out, err = _run_to_end(_open_in_child(path))
        assert rc != 0, (out, err)
        assert "in use by another node process" in err, err
    finally:
        _stop(holder)
    # The kernel frees the lock of a process that dies.
    rc, out, err = _run_to_end(_open_in_child(path))
    assert rc == 0 and out == "open\n", (out, err)


@pytest.mark.skipif(sys.platform != "linux", reason="the bound uses prctl")
def test_the_server_start_on_a_database_in_use_gives_one_error_line(tmp_path):
    path = str(tmp_path / "node.sqlite")
    # If the lock fails, the child must not use a network or a busy port.
    env = dict(os.environ, TAU_DB_PATH=path, TAU_DATA_DIR=str(tmp_path / "data"),
               TAU_HOST="127.0.0.1", TAU_PORT=str(_free_port()),
               TAU_NETWORK_LISTEN="/ip4/127.0.0.1/tcp/0",
               TAU_BOOTSTRAP_PEERS="[]", TAU_DHT_BOOTSTRAP="[]",
               TAU_NETWORK_ISOLATED="true")
    holder = _hold(path)
    try:
        rc, out, err = _run_to_end(_open_in_child(path, _SERVER_MAIN, env))
    finally:
        _stop(holder)
    assert rc == 1, (out, err)
    assert "Traceback" not in err, err
    lines = [line for line in err.splitlines() if "CRITICAL" in line]
    assert len(lines) == 1, err
    assert f"Database {path} is in use by another node process" in lines[0]
    # The start stops before the watchdog writes into the data folder.
    assert not (tmp_path / "data").exists()


@pytest.mark.skipif(sys.platform != "linux", reason="the bound uses prctl")
def test_one_process_moves_its_lock_to_the_new_database(tmp_path, monkeypatch):
    first, second = str(tmp_path / "a.sqlite"), str(tmp_path / "b.sqlite")
    db.take_node_lock(first)
    with monkeypatch.context() as patch:
        patch.setattr(db.fcntl, "flock",
                      lambda *_a: pytest.fail("the held lock was taken again"))
        db.take_node_lock(first)
    db.take_node_lock(second)
    rc, out, err = _run_to_end(_open_in_child(first))
    assert rc == 0 and out == "open\n", (out, err)
    holder = _hold(first)
    try:
        with pytest.raises(db.DatabaseError, match="in use by another node"):
            db.take_node_lock(first)
    finally:
        _stop(holder)


def test_a_reload_of_the_db_module_keeps_the_lock_of_the_process(tmp_path):
    path = str(tmp_path / "node.sqlite")
    db.take_node_lock(path)
    conn = db._db_conn
    importlib.reload(db)
    db._db_conn = conn
    db.take_node_lock(path)


def _open_lock_files(lock_path):
    fds = os.listdir("/proc/self/fd")
    return sum(1 for fd in fds
               if os.path.realpath(f"/proc/self/fd/{fd}") == lock_path)


@pytest.mark.skipif(sys.platform != "linux", reason="the count reads /proc")
def test_two_threads_that_take_one_new_lock_at_once_both_succeed(tmp_path):
    # A race shows only in some rounds, so each round takes a new path.
    for round_ in range(200):
        path = os.path.realpath(str(tmp_path / f"node{round_}.sqlite"))
        barrier = threading.Barrier(2)
        errors = []

        def take():
            barrier.wait()
            try:
                db.take_node_lock(path)
            except Exception as exc:  # noqa: BLE001 - the test counts each error
                errors.append(exc)

        threads = [threading.Thread(target=take) for _ in range(2)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(CHILD_SECONDS)
        assert errors == [], (round_, errors)
        assert db._node_lock_path == path
        assert _open_lock_files(path + ".lock") == 1, round_


def test_a_lock_file_that_cannot_be_made_stops_the_start(tmp_path):
    (tmp_path / "file").write_text("")
    path = str(tmp_path / "file" / "node.sqlite")
    with pytest.raises(db.DatabaseError, match="Failed to open the lock"):
        db.take_node_lock(path)


def _head_hash():
    return db.get_chain_state_value("canonical_head_hash", "")


@pytest.fixture
def chain_at_block_1(node_state, monkeypatch):
    # The genesis validator makes block 1, so a replay accepts it.
    with open("data/test_miner.key", encoding="utf-8") as f:
        monkeypatch.setattr(config, "MINER_PRIVKEY", f.read().strip())
    chain_state.load_genesis(GENESIS)
    createblock.create_block_from_mempool(allow_empty=True)
    assert db.get_canonical_head_block()["header"]["block_number"] == 1


def _set_head_json(change):
    """Replace the JSON of the head row by `change(block)`. Return its hash column."""
    head = _head_hash()
    with db._db_lock:
        (data,) = db._db_conn.execute(
            "SELECT block_data FROM blocks WHERE block_hash = ?", (head,)).fetchone()
        block = json.loads(data)
        block = change(block)
        db._db_conn.execute("UPDATE blocks SET block_data = ? WHERE block_hash = ?",
                            (json.dumps(block), head))
        db._db_conn.commit()
    return head


def _set_head_column(new_hash):
    """Give the head row another hash column. Its JSON keeps the real hash."""
    head = _head_hash()
    with db._db_lock:
        for sql in ("UPDATE blocks SET block_hash = ? WHERE block_hash = ?",
                    "UPDATE canonical_heights SET block_hash = ? WHERE block_hash = ?",
                    "UPDATE chain_state SET value = ? WHERE value = ?"):
            db._db_conn.execute(sql, (new_hash, head))
        db._db_conn.commit()
    return new_hash


UNREADABLE_HEAD = "FATAL: Canonical head is missing or unreadable"


def _boot_error():
    try:
        chain_state.initialize_persistent_state(GENESIS)
    except ValueError as exc:
        return str(exc)
    return ""


@pytest.mark.parametrize("damaged", ["json", "column", "not_an_object"])
def test_a_head_row_whose_json_hash_differs_from_its_column_stops_the_boot(
        chain_at_block_1, damaged):
    if damaged == "json":
        head = _set_head_json(lambda block: dict(block, block_hash="cd" * 32))
    elif damaged == "not_an_object":
        head = _set_head_json(lambda block: [])
    else:
        head = _set_head_column("cd" * 32)
    error = _boot_error()
    # A rebuild never commits a head hash that names no block row.
    assert db.get_block_by_hash(_head_hash()) is not None, _head_hash()
    assert _head_hash() == head
    assert UNREADABLE_HEAD in error, error


def test_a_head_row_json_with_no_block_hash_stops_the_boot(chain_at_block_1):
    head = _set_head_json(lambda block: {k: v for k, v in block.items() if k != "block_hash"})
    with pytest.raises(ValueError, match=UNREADABLE_HEAD):
        chain_state.initialize_persistent_state(GENESIS)
    assert _head_hash() == head


def test_the_startup_check_commits_no_head_without_a_readable_row(
        chain_at_block_1, monkeypatch):
    head = _set_head_json(lambda block: dict(block, block_hash="cd" * 32))
    # The genesis check stops first, so skip it to reach the startup check.
    monkeypatch.setattr(chain_state, "load_genesis", lambda *a, **k: None)
    with pytest.raises(ValueError, match=UNREADABLE_HEAD):
        chain_state.initialize_persistent_state(GENESIS)
    assert _head_hash() == head
