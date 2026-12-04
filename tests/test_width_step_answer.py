"""A width step answers the client with ADMISSION_UNAVAILABLE before the node re-execs."""
import json
import os
import shutil
import tempfile
import threading
import time
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest
import trio
import trio_websocket

import api_response
import chain_state
import config
import db
import server
import tau_admission
import tau_manager
import tau_shrink as ts
from bls_keys import SK_ALICE, pubkey_hex, sign_payload
from commands import sendtx

SENDER = pubkey_hex(SK_ALICE)


def _overflow():
    return ts.ShrinkWidthOverflow("id 255 exceeds bv[8]", required_id=255)


@pytest.fixture
def events(monkeypatch):
    log = []

    def _handler(exc):
        log.append(("reexec", exc))

    monkeypatch.setattr(tau_manager, "tau_test_mode", False)
    monkeypatch.delenv("TAU_NO_WIDTH_REEXEC", raising=False)
    # The transport runs the deferred re-exec, never the timer.
    monkeypatch.setattr(tau_manager, "WIDTH_REEXEC_GRACE", 3600.0, raising=False)
    monkeypatch.setattr(tau_manager, "_handle_width_overflow", _handler)
    yield log
    tau_manager.reset_deferred_width_reexec()


# --- sendtx ---

class _Session:
    def __init__(self, exc):
        self.exc = exc

    def apply_rule(self, *a, **k):
        raise self.exc

    def evaluate(self, *a, **k):
        raise self.exc

    def dispose(self):
        pass


@pytest.fixture
def chain(monkeypatch):
    tmpdir = tempfile.mkdtemp()
    original = config.STRING_DB_PATH
    config.set_database_path(os.path.join(tmpdir, "width_step.sqlite"))
    if db._db_conn:
        db._db_conn.close()
    db._db_conn = None
    chain_state._balances.clear()
    chain_state._sequence_numbers.clear()
    db.init_db()
    chain_state.load_genesis("data/genesis.json")
    db.clear_mempool()
    monkeypatch.setattr(sendtx, "validate_bls_pubkey", lambda *_: None)
    monkeypatch.setattr(tau_manager, "is_force_test_enabled", lambda: False)
    yield
    if db._db_conn:
        db._db_conn.close()
    db._db_conn = None
    shutil.rmtree(tmpdir, ignore_errors=True)
    config.set_database_path(original)


def test_sendtx_answers_admission_unavailable_before_the_reexec(chain, events):
    overflow = _overflow()
    context = tau_admission.AdmissionContext(
        _Session(overflow), anchor={}, plan=SimpleNamespace(width=8),
        label="admission", deadline=None, release=None)
    chain_state._balances[SENDER] = 100000
    tx = sign_payload({
        "sender_pubkey": SENDER,
        "sequence_number": chain_state.get_sequence_number(SENDER),
        "expiration_time": int(time.time()) + 1000,
        "expire_at_height": 5000,
        "operations": {"20": "custom_data"},
        "fee_limit": "1000",
    }, SK_ALICE)

    with patch("tau_admission.enabled", return_value=True), \
            patch("tau_admission.open_context", return_value=context):
        result = sendtx.queue_transaction(json.dumps(tx), propagate=False)

    assert result["ok"] is False
    assert result["code"] == "ADMISSION_UNAVAILABLE"
    assert db.count_mempool_txs() == 0
    assert events == []
    tau_manager.run_deferred_width_reexec()
    assert events == [("reexec", overflow)]


# --- the transports ---

def _unavailable_handler():
    def _execute(raw_command, container):
        tau_manager.defer_width_reexec(_overflow())
        return api_response.error_response(
            "sendtx", "Transaction validation is temporarily unavailable; please resubmit.",
            "ADMISSION_UNAVAILABLE")

    handler = MagicMock()
    handler.execute.side_effect = _execute
    return handler


def _tcp_conn(events, name, line, shutdown_error=None, send_error=None):
    conn = MagicMock()
    conn.recv.side_effect = [line, b""]

    def _sendall(data):
        if send_error is not None:
            events.append((f"send failed {name}", data))
            raise send_error
        events.append((f"sent {name}", data))

    conn.sendall.side_effect = _sendall

    def _shutdown(how):
        events.append((f"shutdown {name}", how))
        if shutdown_error is not None:
            raise shutdown_error

    conn.shutdown.side_effect = _shutdown
    return conn


def _getbalance_handler():
    handler = MagicMock()
    handler.execute.return_value = api_response.success_response("getbalance", {"balance": "1"})
    return handler


def test_tcp_sends_the_answer_before_the_reexec(events):
    container = MagicMock()
    container.command_handlers = {"sendtx": _unavailable_handler()}

    server.handle_client(_tcp_conn(events, "A", b"sendtx {}\n"), ("127.0.0.1", 1234), container)

    assert [kind for kind, _ in events] == ["sent A", "shutdown A", "reexec"]
    assert b"ADMISSION_UNAVAILABLE" in events[0][1]


def test_a_failed_tcp_shutdown_still_reexecs(events):
    container = MagicMock()
    container.command_handlers = {"sendtx": _unavailable_handler()}
    conn = _tcp_conn(events, "A", b"sendtx {}\n", shutdown_error=OSError("not connected"))

    server.handle_client(conn, ("127.0.0.1", 1234), container)

    assert [kind for kind, _ in events] == ["sent A", "shutdown A", "reexec"]


def test_another_client_answer_does_not_run_the_reexec(events):
    container = MagicMock()
    container.command_handlers = {"getbalance": _getbalance_handler()}

    def _execute(raw_command, _container):
        tau_manager.defer_width_reexec(_overflow())
        # Client B gets its answer while client A still builds its own.
        other = threading.Thread(target=server.handle_client, args=(
            _tcp_conn(events, "B", b"getbalance x\n"), ("127.0.0.1", 1235), container))
        other.start()
        other.join(5)
        return api_response.error_response("sendtx", "unavailable", "ADMISSION_UNAVAILABLE")

    container.command_handlers["sendtx"] = MagicMock(execute=MagicMock(side_effect=_execute))

    server.handle_client(_tcp_conn(events, "A", b"sendtx {}\n"), ("127.0.0.1", 1234), container)

    assert [kind for kind, _ in events] == ["sent B", "sent A", "shutdown A", "reexec"]


def _two_owners(events, b_send_error=None):
    """Clients A and B both hit the overflow. A sends and ends before B answers."""
    a_deferred, b_deferred, a_done = threading.Event(), threading.Event(), threading.Event()

    def _handler(mine, other, wait_for):
        def _execute(raw_command, _container):
            tau_manager.defer_width_reexec(_overflow())
            mine.set()
            assert other.wait(5) and wait_for.wait(5)
            return api_response.error_response("sendtx", "unavailable", "ADMISSION_UNAVAILABLE")
        return MagicMock(execute=MagicMock(side_effect=_execute))

    always = threading.Event()
    always.set()
    a_container = MagicMock(command_handlers={"sendtx": _handler(a_deferred, b_deferred, always)})
    b_container = MagicMock(command_handlers={"sendtx": _handler(b_deferred, a_deferred, a_done)})

    def _client_a():
        server.handle_client(_tcp_conn(events, "A", b"sendtx {}\n"), ("127.0.0.1", 1234), a_container)
        a_done.set()

    threads = [threading.Thread(target=_client_a),
               threading.Thread(target=server.handle_client, args=(
                   _tcp_conn(events, "B", b"sendtx {}\n", send_error=b_send_error),
                   ("127.0.0.1", 1235), b_container))]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(10)
    return [kind for kind, _ in events if not kind.startswith("shutdown")]


def test_the_last_owner_runs_the_reexec_after_its_send(events):
    assert _two_owners(events) == ["sent A", "sent B", "reexec"]


def test_an_owner_whose_send_fails_gives_its_claim_back(events):
    assert _two_owners(events, b_send_error=BrokenPipeError()) == [
        "sent A", "send failed B", "reexec"]


def test_the_timer_reexecs_when_an_owner_never_gives_its_claim_back(events, monkeypatch):
    monkeypatch.setattr(tau_manager, "WIDTH_REEXEC_GRACE", 1.0, raising=False)
    # An owner without a transport (gossip) never gives its claim back.
    tau_manager.defer_width_reexec(_overflow())
    container = MagicMock(command_handlers={"sendtx": _unavailable_handler()})
    client = threading.Thread(target=server.handle_client, args=(
        _tcp_conn(events, "A", b"sendtx {}\n"), ("127.0.0.1", 1234), container))
    client.start()
    client.join(5)

    assert [kind for kind, _ in events] == ["sent A", "shutdown A"]
    deadline = time.monotonic() + 5
    while len(events) < 3 and time.monotonic() < deadline:
        time.sleep(0.01)
    assert [kind for kind, _ in events] == ["sent A", "shutdown A", "reexec"]


def test_a_claim_outside_a_command_does_not_leak_into_the_next_command(events):
    container = MagicMock()
    container.command_handlers = {"getbalance": _getbalance_handler()}
    # A caller without a transport, for example gossip, defers here.
    tau_manager.defer_width_reexec(_overflow())

    server.handle_client(_tcp_conn(events, "B", b"getbalance x\n"), ("127.0.0.1", 1235), container)

    assert [kind for kind, _ in events] == ["sent B"]


def test_a_claim_does_not_leak_into_the_next_command_of_the_thread(events):
    container = MagicMock()
    container.command_handlers = {"sendtx": _unavailable_handler(),
                                  "getbalance": _getbalance_handler()}
    server._process_owing_reexec("sendtx {}", container, "A")

    assert server._process_owing_reexec("getbalance x", container, "A")[2] is False


@pytest.mark.trio
async def test_websocket_sends_the_answer_and_closes_before_the_reexec(
        events, nursery, monkeypatch):
    container = MagicMock()
    container.settings.env = "test"
    container.command_handlers = {"sendtx": _unavailable_handler()}
    aclose = trio_websocket.WebSocketConnection.aclose

    async def _aclose(self, *args, **kwargs):
        events.append(("closed", None))
        await aclose(self, *args, **kwargs)

    monkeypatch.setattr(trio_websocket.WebSocketConnection, "aclose", _aclose)

    async def _serve(request):
        request.server_container = container
        await server.websocket_handler(request)

    listener = await nursery.start(trio_websocket.serve_websocket, _serve, "127.0.0.1", 0, None)
    async with trio_websocket.open_websocket_url(f"ws://127.0.0.1:{listener.port}") as ws:
        await ws.send_message("sendtx {}")
        answer = await ws.get_message()
        assert json.loads(answer)["error"]["code"] == "ADMISSION_UNAVAILABLE"
        with trio.fail_after(5):
            while "reexec" not in [kind for kind, _ in events]:
                await trio.sleep(0.01)
        # serve_websocket closes the connection again after the handler returns.
        assert [kind for kind, _ in events][:2] == ["closed", "reexec"]
        with trio.fail_after(5), pytest.raises(trio_websocket.ConnectionClosed):
            await ws.get_message()


@pytest.mark.trio
async def test_a_failed_websocket_close_still_reexecs(events, nursery, monkeypatch):
    container = MagicMock()
    container.settings.env = "test"
    container.command_handlers = {"sendtx": _unavailable_handler()}
    aclose = trio_websocket.WebSocketConnection.aclose

    async def _aclose(self, *args, **kwargs):
        if not events:
            events.append(("close failed", None))
            raise RuntimeError("the stream is broken")
        await aclose(self, *args, **kwargs)

    monkeypatch.setattr(trio_websocket.WebSocketConnection, "aclose", _aclose)

    async def _serve(request):
        request.server_container = container
        await server.websocket_handler(request)

    listener = await nursery.start(trio_websocket.serve_websocket, _serve, "127.0.0.1", 0, None)
    async with trio_websocket.open_websocket_url(f"ws://127.0.0.1:{listener.port}") as ws:
        await ws.send_message("sendtx {}")
        assert json.loads(await ws.get_message())["error"]["code"] == "ADMISSION_UNAVAILABLE"
        with trio.fail_after(5):
            while "reexec" not in [kind for kind, _ in events]:
                await trio.sleep(0.01)
    assert [kind for kind, _ in events][:2] == ["close failed", "reexec"]


def _close_never_completes(events, monkeypatch):
    """The first close, the one of the server, waits for ever."""
    aclose = trio_websocket.WebSocketConnection.aclose

    async def _aclose(self, *args, **kwargs):
        if not events:
            events.append(("closing", trio.current_time()))
            await trio.sleep_forever()
        await aclose(self, *args, **kwargs)

    monkeypatch.setattr(trio_websocket.WebSocketConnection, "aclose", _aclose)


@pytest.mark.trio
async def test_a_close_that_never_completes_still_reexecs(events, nursery, monkeypatch, caplog):
    caplog.set_level("INFO", logger=server.logger.name)
    container = MagicMock()
    container.settings.env = "test"
    container.command_handlers = {"sendtx": _unavailable_handler()}
    _close_never_completes(events, monkeypatch)

    async def _serve(request):
        request.server_container = container
        await server.websocket_handler(request)

    listener = await nursery.start(trio_websocket.serve_websocket, _serve, "127.0.0.1", 0, None)
    async with trio_websocket.open_websocket_url(f"ws://127.0.0.1:{listener.port}") as ws:
        await ws.send_message("sendtx {}")
        assert json.loads(await ws.get_message())["error"]["code"] == "ADMISSION_UNAVAILABLE"
        with trio.fail_after(5):
            while "reexec" not in [kind for kind, _ in events]:
                await trio.sleep(0.01)
        reexec_at = trio.current_time()
    assert [kind for kind, _ in events][:2] == ["closing", "reexec"]
    waited = reexec_at - events[0][1]
    assert 0.9 <= waited < 3, waited
    assert "did not answer the close" in caplog.text


@pytest.mark.trio
async def test_a_cancel_during_the_close_still_gives_the_claim_back(
        events, nursery, monkeypatch):
    container = MagicMock()
    container.settings.env = "test"
    container.command_handlers = {"sendtx": _unavailable_handler()}
    _close_never_completes(events, monkeypatch)
    server_scope = trio.CancelScope()

    async def _serve(request):
        request.server_container = container
        await server.websocket_handler(request)

    async def _run_server(*, task_status=trio.TASK_STATUS_IGNORED):
        # Stands for a stop of the WebSocket server.
        with server_scope:
            await trio_websocket.serve_websocket(
                _serve, "127.0.0.1", 0, None, task_status=task_status)

    listener = await nursery.start(_run_server)
    ws = await trio_websocket.connect_websocket_url(nursery, f"ws://127.0.0.1:{listener.port}")
    await ws.send_message("sendtx {}")
    assert json.loads(await ws.get_message())["error"]["code"] == "ADMISSION_UNAVAILABLE"
    with trio.fail_after(5):
        while not events:
            await trio.sleep(0.01)
    server_scope.cancel()
    # Before the close wait of one second ends: the cancel gave the claim back.
    with trio.fail_after(0.5):
        while "reexec" not in [kind for kind, _ in events]:
            await trio.sleep(0.01)
    assert [kind for kind, _ in events][:2] == ["closing", "reexec"]
    with trio.move_on_after(2):
        await ws.aclose()


@pytest.mark.trio
async def test_a_websocket_answer_without_a_claim_does_not_run_the_reexec(events, nursery):
    container = MagicMock()
    container.settings.env = "test"
    container.command_handlers = {"getbalance": _getbalance_handler()}
    tau_manager.defer_width_reexec(_overflow())

    async def _serve(request):
        request.server_container = container
        await server.websocket_handler(request)

    listener = await nursery.start(trio_websocket.serve_websocket, _serve, "127.0.0.1", 0, None)
    async with trio_websocket.open_websocket_url(f"ws://127.0.0.1:{listener.port}") as ws:
        # The second answer proves that the first command is done.
        for _ in range(2):
            await ws.send_message("getbalance x")
            assert json.loads(await ws.get_message())["status"] == "ok"
    assert events == []
