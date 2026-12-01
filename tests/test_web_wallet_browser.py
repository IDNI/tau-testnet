"""The web wallet signs a transfer in headless Chrome, and a local node accepts it.

The test runs with no network access. Chrome gets the CDN libraries of
web-wallet/index.html from the pinned copies in tests/web_wallet_vendor/.
"""
from __future__ import annotations

import base64
import functools
import http.server
import json
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time
import urllib.request
from pathlib import Path
from urllib.parse import unquote, urlsplit

import pytest
import trio
import trio_websocket

from scripts.gen import generate_bls12_381_keypair

REPO = Path(__file__).resolve().parent.parent
WEB_WALLET = REPO / "web-wallet"
VENDOR = Path(__file__).resolve().parent / "web_wallet_vendor"
CHROME_NAMES = ("chrome", "google-chrome", "google-chrome-stable", "chromium", "chromium-browser")
LOOPBACK = ("127.0.0.1", "localhost")
# The fonts are cosmetic. An empty style sheet keeps the page offline.
EMPTY_CSS_HOSTS = ("fonts.googleapis.com",)
AMOUNT = 1234
STEP_TIMEOUT = 120


def _find_chrome() -> str | None:
    for name in CHROME_NAMES:
        path = shutil.which(name)
        if path:
            return path
    return None


def _free_port_pair() -> int:
    """Return a port P with P and P + 1 free: the node puts its WebSocket on P + 1."""
    for _ in range(50):
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        if port >= 65535:
            continue
        with socket.socket() as s:
            try:
                s.bind(("127.0.0.1", port + 1))
            except OSError:
                continue
        return port
    raise RuntimeError("no free port pair on 127.0.0.1")


def _stop_group(proc: subprocess.Popen | None) -> None:
    if proc is None or proc.poll() is not None:
        return
    try:
        os.killpg(proc.pid, signal.SIGTERM)
        proc.wait(timeout=30)
    except subprocess.TimeoutExpired:
        os.killpg(proc.pid, signal.SIGKILL)
        proc.wait(timeout=15)
    except ProcessLookupError:
        pass


def _vendor_file(url: str) -> Path | None:
    parts = urlsplit(url)
    path = (VENDOR / parts.hostname / unquote(parts.path).lstrip("/")).resolve()
    if VENDOR.resolve() not in path.parents or not path.is_file():
        return None
    return path


def _content_type(path: Path) -> str:
    if path.suffix == ".css":
        return "text/css"
    # esm.sh serves its module stubs with no file suffix.
    return "application/javascript"


class _QuietHandler(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *args):
        pass


class _Cdp:
    """A small Chrome DevTools Protocol client for one page target."""

    def __init__(self, ws):
        self.ws = ws
        self.timeout = STEP_TIMEOUT
        self.closed = False
        self.next_id = 0
        self.waiters: dict[int, tuple[trio.Event, dict]] = {}
        self.exceptions: list[str] = []
        self.blocked: list[str] = []
        self.served: list[str] = []

    async def send(self, method: str, **params):
        if self.closed:
            raise ConnectionError(f"{method}: the CDP connection is closed")
        self.next_id += 1
        msg_id = self.next_id
        event = trio.Event()
        slot: dict = {}
        self.waiters[msg_id] = (event, slot)
        try:
            with trio.move_on_after(self.timeout):
                await self.ws.send_message(json.dumps({"id": msg_id, "method": method, "params": params}))
                await event.wait()
        finally:
            self.waiters.pop(msg_id, None)
        if not event.is_set():
            raise TimeoutError(f"{method}: no CDP answer in {self.timeout} s")
        if slot.get("closed"):
            raise ConnectionError(f"{method}: the CDP connection closed before the answer")
        if "error" in slot:
            raise RuntimeError(f"{method}: {slot['error']}")
        return slot.get("result", {})

    async def evaluate(self, expr: str):
        result = await self.send("Runtime.evaluate", expression=expr, awaitPromise=True, returnByValue=True)
        if "exceptionDetails" in result:
            raise RuntimeError(f"evaluate failed: {expr}: {result['exceptionDetails']}")
        return result["result"].get("value")

    async def reader(self, nursery):
        try:
            async for raw in _messages(self.ws):
                self._dispatch(json.loads(raw), nursery)
        finally:
            self.closed = True
            for event, slot in self.waiters.values():
                slot["closed"] = True
                event.set()

    def _dispatch(self, msg, nursery):
        if "id" in msg:
            waiter = self.waiters.get(msg["id"])
            if waiter is not None:
                waiter[1].update(msg)
                waiter[0].set()
        elif msg.get("method") == "Fetch.requestPaused":
            nursery.start_soon(self._route, msg["params"])
        elif msg.get("method") == "Runtime.exceptionThrown":
            details = msg["params"]["exceptionDetails"]
            self.exceptions.append(str(details.get("exception", {}).get("description") or details.get("text")))

    async def _route(self, params):
        request_id = params["requestId"]
        url = params["request"]["url"]
        host = urlsplit(url).hostname
        if host in LOOPBACK:
            await self.send("Fetch.continueRequest", requestId=request_id)
            return
        headers = [{"name": "Access-Control-Allow-Origin", "value": "*"}]
        if host in EMPTY_CSS_HOSTS:
            await self.send(
                "Fetch.fulfillRequest", requestId=request_id, responseCode=200,
                responseHeaders=headers + [{"name": "Content-Type", "value": "text/css"}], body="",
            )
            return
        path = _vendor_file(url)
        if path is None:
            self.blocked.append(url)
            await self.send("Fetch.failRequest", requestId=request_id, errorReason="BlockedByClient")
            return
        self.served.append(url)
        await self.send(
            "Fetch.fulfillRequest", requestId=request_id, responseCode=200,
            responseHeaders=headers + [{"name": "Content-Type", "value": _content_type(path)}],
            body=base64.b64encode(path.read_bytes()).decode("ascii"),
        )


async def _messages(ws):
    while True:
        try:
            yield await ws.get_message()
        except trio_websocket.ConnectionClosed:
            return


async def _wait_for(what: str, check, timeout: float = STEP_TIMEOUT):
    with trio.move_on_after(timeout):
        while True:
            value = await check()
            if value:
                return value
            await trio.sleep(0.25)
    raise AssertionError(f"timeout: {what}")


async def _rpc(port: int, line: str) -> dict:
    stream = await trio.open_tcp_stream("127.0.0.1", port)
    async with stream:
        await stream.send_all(line.encode() + b"\n")
        data = b""
        while not data.endswith(b"\n"):
            chunk = await stream.receive_some(65536)
            if not chunk:
                break
            data += chunk
    return json.loads(data)


async def _port_open(port: int) -> bool:
    try:
        stream = await trio.open_tcp_stream("127.0.0.1", port)
    except OSError:
        return False
    await stream.aclose()
    return True


def _make_genesis(tmp: Path, miner_sk: str, wallet_pk: str) -> None:
    (tmp / "data").mkdir()
    subprocess.run(
        [sys.executable, "scripts/gen_genesis.py", "--validator-privkey", miner_sk,
         "--account", f"{wallet_pk}:1000000", "--out", str(tmp / "data" / "genesis.json")],
        cwd=REPO, check=True, capture_output=True, timeout=300,
    )


def _node_env(tmp: Path, port: int, miner_sk: str, miner_pk: str) -> dict:
    (tmp / "miner.key").write_text(miner_sk)
    (tmp / "miner.pub").write_text(miner_pk)
    env = dict(os.environ)
    for name in ("TAU_WS_CERT_PATH", "TAU_WS_KEY_PATH", "TAU_MINER_PRIVKEY", "TAU_MINER_PUBKEY"):
        env.pop(name, None)
    env.update({
        "TAU_ENV": "test",
        "TAU_FORCE_TEST": "1",
        "TAU_HOST": "127.0.0.1",
        "TAU_PORT": str(port),
        "TAU_DB_PATH": str(tmp / "node.db"),
        "TAU_PROGRAM_FILE": str(REPO / "genesis.tau"),
        "TAU_NETWORK_LISTEN": "/ip4/127.0.0.1/tcp/0",
        "TAU_BOOTSTRAP_PEERS": "[]",
        "TAU_DHT_BOOTSTRAP": "[]",
        "TAU_MINER_PRIVKEY_PATH": str(tmp / "miner.key"),
        "TAU_MINER_PUBKEY_PATH": str(tmp / "miner.pub"),
        "PYTHONUNBUFFERED": "1",
    })
    return env


def _start_chrome(chrome: str, profile: Path, log) -> subprocess.Popen:
    return subprocess.Popen(
        [chrome, "--headless=new", "--no-first-run", "--no-default-browser-check", "--disable-gpu",
         "--disable-background-networking", "--disable-component-update", "--disable-sync",
         # A request that the test does not answer cannot reach a real host.
         "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1",
         f"--user-data-dir={profile}", "--remote-debugging-port=0",
         "--remote-debugging-address=127.0.0.1", "about:blank"],
        stdout=log, stderr=subprocess.STDOUT, start_new_session=True,
    )


async def _page_ws_url(profile: Path, chrome_proc: subprocess.Popen) -> str:
    port_file = profile / "DevToolsActivePort"

    async def ready():
        assert chrome_proc.poll() is None, "Chrome exited at start"
        return port_file.is_file() and port_file.read_text().strip()

    await _wait_for("Chrome DevTools port", ready, timeout=60)
    port = port_file.read_text().split("\n")[0]
    with urllib.request.urlopen(f"http://127.0.0.1:{port}/json/list", timeout=10) as resp:
        targets = json.load(resp)
    return next(t["webSocketDebuggerUrl"] for t in targets if t["type"] == "page")


def _log_has(text: str) -> str:
    return (
        "[...document.querySelectorAll('#logs .log-entry')]"
        f".some(d => d.textContent.includes({json.dumps(text)}))"
    )


@pytest.mark.trio
@pytest.mark.skipif(_find_chrome() is None, reason=f"no Chrome on PATH (looked for {', '.join(CHROME_NAMES)})")
async def test_web_wallet_sends_a_transfer_that_a_local_node_accepts(tmp_path):
    chrome = _find_chrome()
    version = subprocess.run([chrome, "--version"], capture_output=True, text=True, timeout=60).stdout.strip()
    print(f"chrome: {chrome} ({version})")
    _, miner_sk, miner_pk = generate_bls12_381_keypair()
    _, wallet_sk, wallet_pk = generate_bls12_381_keypair()
    _make_genesis(tmp_path, miner_sk, wallet_pk)
    port = _free_port_pair()
    ws_port = port + 1

    node = chrome_proc = httpd = cdp = None
    node_log = open(tmp_path / "node.log", "wb")
    chrome_log = open(tmp_path / "chrome.log", "wb")
    page_log: list[str] = []
    try:
        node = subprocess.Popen(
            [sys.executable, str(REPO / "server.py"), "--ephemeral-identity"],
            cwd=tmp_path, env=_node_env(tmp_path, port, miner_sk, miner_pk),
            stdout=node_log, stderr=subprocess.STDOUT, start_new_session=True,
        )

        async def node_up():
            assert node.poll() is None, "the node exited at start"
            return await _port_open(port) and await _port_open(ws_port)

        await _wait_for("node RPC and WebSocket ports", node_up)

        httpd = http.server.ThreadingHTTPServer(
            ("127.0.0.1", 0), functools.partial(_QuietHandler, directory=str(WEB_WALLET)))
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        page_url = f"http://127.0.0.1:{httpd.server_address[1]}/index.html"

        profile = tmp_path / "chrome-profile"
        chrome_proc = _start_chrome(chrome, profile, chrome_log)
        ws_url = await _page_ws_url(profile, chrome_proc)

        async with trio_websocket.open_websocket_url(ws_url, max_message_size=64 * 1024 * 1024) as ws:
            async with trio.open_nursery() as nursery:
                cdp = _Cdp(ws)
                nursery.start_soon(cdp.reader, nursery)
                try:
                    await cdp.send("Runtime.enable")
                    await cdp.send("Fetch.enable", patterns=[{"urlPattern": "*"}])
                    nav = await cdp.send("Page.navigate", url=page_url)
                    assert "errorText" not in nav, nav

                    async def check(expr):
                        return await cdp.evaluate(expr)

                    await _wait_for("page script ran", lambda: check(_log_has("Web Wallet initialized.")))
                    await cdp.evaluate(
                        "document.getElementById('host').value = '127.0.0.1';"
                        f"document.getElementById('port').value = '{ws_port}';"
                        "document.getElementById('btn-connect').click()")
                    await _wait_for("getnetwork answer", lambda: check(_log_has("Network ")))
                    await cdp.evaluate(
                        "document.getElementById('btn-import').click();"
                        f"document.getElementById('import-sk').value = {json.dumps(wallet_sk)};"
                        "document.getElementById('btn-confirm-import').click()")
                    await _wait_for("key imported", lambda: check(_log_has("Key Imported.")))
                    await _wait_for("sequence known", lambda: check(
                        "/^\\d+$/.test(document.getElementById('stat-sequence').textContent.trim())"))
                    await cdp.evaluate(
                        f"document.getElementById('tx-recipient').value = {json.dumps(miner_pk)};"
                        f"document.getElementById('tx-amount').value = '{AMOUNT}';"
                        "document.getElementById('btn-send').click()")
                    await _wait_for("confirm dialog", lambda: check(
                        "document.getElementById('confirmModal').classList.contains('show')"))
                    await cdp.evaluate("document.getElementById('btn-confirm-action').click()")
                    await _wait_for("node answer to sendtx", lambda: check(
                        f"{_log_has('SUCCESS:')} || {_log_has('FAILURE:')}"))
                finally:
                    # Keep the first error of the test.
                    try:
                        page_log[:] = await cdp.evaluate(
                            "[...document.querySelectorAll('#logs .log-entry')].map(d => d.textContent)") or []
                    except (ConnectionError, TimeoutError, RuntimeError, trio_websocket.ConnectionClosed) as exc:
                        print(f"no page log: {exc!r}")
                    nursery.cancel_scope.cancel()

        for line in page_log:
            print(f"page log: {line}")
        assert not cdp.exceptions, cdp.exceptions
        assert not cdp.blocked, f"requests with no local copy: {cdp.blocked}"
        assert any("esm.sh/@noble/curves" in url for url in cdp.served)

        sent = [line for line in page_log if "SEND: sendtx" in line]
        assert len(sent) == 1, sent
        assert json.dumps([wallet_pk, miner_pk, str(AMOUNT)]).replace(" ", "") in sent[0]
        success = [m for line in page_log if (m := re.search(r"SUCCESS: .*tx=([0-9a-f]{64})", line))]
        assert success, "the node did not accept the transfer"
        tx_hash = success[0].group(1)

        async def tx_known():
            status = await _rpc(port, f"gettxstatus {tx_hash}")
            return status["status"] == "ok" and status["data"]["status"] in ("queued", "confirmed")

        await _wait_for("transfer known to the node", tx_known, timeout=30)
    except BaseException:
        node_log.flush()
        print("node log tail:\n" + (tmp_path / "node.log").read_text(errors="replace")[-4000:])
        print("page log:\n" + "\n".join(page_log))
        if cdp is not None:
            print(f"page exceptions: {cdp.exceptions}\nblocked: {cdp.blocked}\nserved: {cdp.served}")
        raise
    finally:
        _stop_group(chrome_proc)
        _stop_group(node)
        if httpd is not None:
            httpd.shutdown()
            httpd.server_close()
        node_log.close()
        chrome_log.close()


class _FakeCdpSocket:
    """A CDP WebSocket that never answers.

    With close_after_request, it closes after the first request. With block_write, a write never ends.
    """

    def __init__(self, close_after_request: bool, block_write: bool):
        self.close_after_request = close_after_request
        self.block_write = block_write
        self.sent: list[dict] = []
        self.request_seen = trio.Event()

    async def send_message(self, text: str):
        self.sent.append(json.loads(text))
        self.request_seen.set()
        if self.block_write:
            await trio.sleep_forever()

    async def get_message(self):
        if self.close_after_request:
            await self.request_seen.wait()
            raise trio_websocket.ConnectionClosed(None)
        await trio.sleep_forever()


async def _send_on_fake_socket(close_after_request: bool, block_write: bool = False) -> Exception | None:
    ws = _FakeCdpSocket(close_after_request, block_write)
    cdp = _Cdp(ws)
    cdp.timeout = 1
    error = None
    # The outer limit fails the test when the call waits for ever.
    with trio.fail_after(10):
        async with trio.open_nursery() as nursery:
            nursery.start_soon(cdp.reader, nursery)
            try:
                await cdp.send("Runtime.enable")
            except Exception as exc:
                error = exc
            nursery.cancel_scope.cancel()
    assert ws.sent == [{"id": 1, "method": "Runtime.enable", "params": {}}]
    return error


@pytest.mark.trio
async def test_cdp_call_fails_when_the_connection_closes_after_the_request():
    error = await _send_on_fake_socket(close_after_request=True)
    assert isinstance(error, ConnectionError), repr(error)
    assert "closed before the answer" in str(error)


@pytest.mark.trio
async def test_cdp_call_fails_when_no_answer_comes_in_its_time_limit():
    error = await _send_on_fake_socket(close_after_request=False)
    assert isinstance(error, TimeoutError), repr(error)
    assert "no CDP answer in 1 s" in str(error)


@pytest.mark.trio
async def test_cdp_call_fails_when_the_request_write_blocks():
    error = await _send_on_fake_socket(close_after_request=False, block_write=True)
    assert isinstance(error, TimeoutError), repr(error)
    assert "no CDP answer in 1 s" in str(error)
