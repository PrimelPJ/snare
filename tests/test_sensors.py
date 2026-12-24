"""End to end: start each sensor on a free port, attack it, check what was logged."""

import asyncio
import base64
import json
import os

import aiohttp
import asyncssh
from aiohttp.test_utils import TestClient, TestServer

from snare.dashboard import Dashboard
from snare.events import LOGIN_ATTEMPT, EventBus
from snare.sensors.common import ConnectionLimiter
from snare.sensors.http import build_app
from snare.sensors.ssh import load_host_key, start_ssh
from snare.sensors.telnet import start_telnet, strip_telnet
from snare.simulate import simulate
from snare.stats import Stats


def logins(bus):
    out = []
    while not bus._queue.empty():
        e = bus._queue.get_nowait()
        if e.kind == LOGIN_ATTEMPT:
            out.append(e)
    return out


async def test_ssh_logs_password_and_never_lets_in(tmp_path):
    bus = EventBus()
    acceptor = await start_ssh(bus, "127.0.0.1", 0, tmp_path / "key", ConnectionLimiter())
    port = acceptor.sockets[0].getsockname()[1]
    try:
        await asyncssh.connect("127.0.0.1", port, username="root", password="hunter2",
                               known_hosts=None, preferred_auth="password")
        raise AssertionError("login should never succeed")
    except asyncssh.PermissionDenied:
        pass
    finally:
        acceptor.close()
    got = logins(bus)
    assert [(e.username, e.password) for e in got] == [("root", "hunter2")]
    assert got[0].client.startswith("SSH-2.0-")


async def test_ssh_host_key_is_reused(tmp_path):
    bus = EventBus()
    a = await start_ssh(bus, "127.0.0.1", 0, tmp_path / "key", ConnectionLimiter())
    first = (tmp_path / "key").read_bytes()
    a.close()
    b = await start_ssh(bus, "127.0.0.1", 0, tmp_path / "key", ConnectionLimiter())
    b.close()
    assert (tmp_path / "key").read_bytes() == first


def test_strip_telnet_negotiation():
    raw = bytes([255, 251, 1, 255, 253, 3]) + b"root" + bytes([255, 250, 24, 0, 255, 240]) + b"\r"
    assert strip_telnet(raw) == b"root\r"


async def test_telnet_logs_credentials():
    bus = EventBus()
    server = await start_telnet(bus, "127.0.0.1", 0, ConnectionLimiter())
    port = server.sockets[0].getsockname()[1]
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    writer.write(b"root\r\nxc3511\r\nadmin\r\nadmin\r\n")
    await writer.drain()
    out = b""
    try:
        while out.count(b"Login incorrect") < 2:
            chunk = await asyncio.wait_for(reader.read(1024), 5)
            if not chunk:
                break
            out += chunk
    finally:
        writer.close()
        server.close()
    assert [(e.username, e.password) for e in logins(bus)] == [("root", "xc3511"), ("admin", "admin")]


async def test_http_form_and_basic_auth():
    bus = EventBus()
    async with TestClient(TestServer(build_app(bus, 80))) as client:
        r = await client.post("/login", data={"username": "admin", "password": "pw1"})
        assert r.status == 401
        auth = base64.b64encode(b"bob:pw2").decode()
        r = await client.get("/.env", headers={"Authorization": f"Basic {auth}"})
        assert r.status == 200 and r.headers["Server"].startswith("lighttpd")
    assert [(e.username, e.password) for e in logins(bus)] == [("admin", "pw1"), ("bob", "pw2")]


def test_connection_limiter():
    lim = ConnectionLimiter(per_ip=2, total=3)
    assert lim.acquire("a") and lim.acquire("a") and not lim.acquire("a")
    assert lim.acquire("b") and not lim.acquire("c")  # total cap
    lim.release("a")
    assert lim.acquire("c") and lim.open_total == 3


async def test_dashboard_streams_events_over_websocket():
    bus = EventBus()
    dash = Dashboard(Stats(), (51.0, -114.0), "test", token="s3cret")
    bus.subscribe(dash.on_event)
    bus_task = asyncio.create_task(bus.run())
    async with TestClient(TestServer(dash.app())) as client:
        assert (await client.get("/")).status == 401
        assert (await client.get("/?token=s3cret")).status == 200
        ws = await client.ws_connect("/ws?token=s3cret")
        hello = json.loads((await ws.receive()).data)
        assert hello["type"] == "hello" and hello["home"]["name"] == "test"
        await simulate(bus, rate=1000, seed=1, limit=5)
        await bus.drain()
        msgs = [json.loads((await ws.receive(timeout=2)).data) for _ in range(5)]
        assert all(m["type"] == "event" and m["event"]["lat"] is not None for m in msgs)
        await ws.close()
    bus_task.cancel()


async def test_dashboard_rejects_non_ascii_token_with_401():
    dash = Dashboard(Stats(), (51.0, -114.0), "test", token="s3cret")
    async with TestClient(TestServer(dash.app())) as client:
        assert (await client.get("/api/stats", params={"token": "séc"})).status == 401
        assert (await client.get("/api/stats", params={"token": "wrong"})).status == 401
        assert (await client.get("/api/stats", params={"token": "s3cret"})).status == 200


async def test_telnet_drops_client_that_only_sends_blank_lines():
    bus = EventBus()
    limiter = ConnectionLimiter()
    server = await start_telnet(bus, "127.0.0.1", 0, limiter)
    port = server.sockets[0].getsockname()[1]
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    try:
        writer.write(b"\r\n" * 50)
        await writer.drain()
        # The server must hang up on its own; reading to EOF proves it did.
        await asyncio.wait_for(reader.read(), 5)
        await asyncio.sleep(0.1)
        assert limiter.open_total == 0
        assert logins(bus) == []
    finally:
        writer.close()
        server.close()


async def test_telnet_drops_client_that_drips_bytes_forever(monkeypatch):
    from snare.sensors import telnet

    # Each byte arrives well inside READ_TIMEOUT, so only a limit on the whole
    # session can end this connection.
    monkeypatch.setattr(telnet, "SESSION_TIMEOUT", 1.0, raising=False)
    bus = EventBus()
    limiter = ConnectionLimiter()
    server = await start_telnet(bus, "127.0.0.1", 0, limiter)
    port = server.sockets[0].getsockname()[1]
    reader, writer = await asyncio.open_connection("127.0.0.1", port)

    async def drip():
        try:
            for _ in range(40):
                writer.write(b"a")
                await writer.drain()
                await asyncio.sleep(0.2)
        except ConnectionError:
            pass

    dripper = asyncio.create_task(drip())
    try:
        await asyncio.wait_for(reader.read(), 4)  # EOF means the server hung up
        await asyncio.sleep(0.1)
        assert limiter.open_total == 0
        assert logins(bus) == []
    finally:
        dripper.cancel()
        writer.close()
        server.close()


class _FakeWS:
    def __init__(self, on_send=None):
        self.sent = []
        self._on_send = on_send

    async def send_str(self, msg):
        await asyncio.sleep(0)
        if self._on_send:
            self._on_send()
        self.sent.append(msg)


async def test_dashboard_broadcast_survives_clients_changing_during_send():
    from snare.events import Event

    dash = Dashboard(Stats(), (51.0, -114.0), "test")
    late = _FakeWS()
    first = _FakeWS(on_send=lambda: dash.clients.add(late))
    second = _FakeWS()
    dash.clients.update({first, second})

    await dash.on_event(Event("ssh", LOGIN_ATTEMPT, "203.0.113.9", 4000, 22, username="u", password="p"))

    # Everyone who was connected when the event arrived gets it.
    assert len(first.sent) == 1 and len(second.sent) == 1
    # A browser that joined mid-broadcast is kept for later events.
    assert late in dash.clients


class _StuckWS:
    async def send_str(self, msg):
        await asyncio.Event().wait()  # a browser that stopped reading


async def test_stats_pusher_drops_a_stuck_client_and_keeps_serving_the_rest(monkeypatch):
    from snare import dashboard

    real_sleep = asyncio.sleep
    monkeypatch.setattr(dashboard.asyncio, "sleep", lambda _s: real_sleep(0.01))
    monkeypatch.setattr(dashboard, "SEND_TIMEOUT", 0.05)

    dash = Dashboard(Stats(), (51.0, -114.0), "test")
    stuck, good = _StuckWS(), _FakeWS()
    dash.clients.update({stuck, good})

    task = asyncio.create_task(dash.stats_pusher())
    try:
        for _ in range(100):
            if stuck not in dash.clients and len(good.sent) >= 2:
                break
            await real_sleep(0.05)
    finally:
        task.cancel()
    assert stuck not in dash.clients
    assert good in dash.clients and len(good.sent) >= 2
    assert not task.done() or task.cancelled()


def test_host_key_is_never_group_or_world_readable(tmp_path, monkeypatch):
    # chmod after the write would hide the bug, so turn it off: the file has
    # to be private from the moment it is created.
    monkeypatch.setattr("pathlib.Path.chmod", lambda self, mode: None)
    old = os.umask(0o022)
    try:
        path = tmp_path / "keys" / "host_key"
        key = load_host_key(path)
    finally:
        os.umask(old)
    assert path.stat().st_mode & 0o777 == 0o600
    # A second call reads the same key back.
    assert load_host_key(path).export_public_key() == key.export_public_key()


async def test_http_bad_bodies_get_the_normal_page_not_a_leaky_error():
    bus = EventBus()
    async with TestClient(TestServer(build_app(bus, 80))) as client:
        broken = await client.post(
            "/login",
            data=b"--x\r\ngarbage",
            headers={"Content-Type": "multipart/form-data; boundary=x"},
        )
        too_big = await client.post("/login", data={"username": "a", "password": "b" * 20_000})
        for r in (broken, too_big):
            assert r.status == 200
            assert r.headers["Server"] == "lighttpd/1.4.59"
    # Both requests are still logged as plain requests.
    assert [e.path for e in bus._queue._queue] == ["/login", "/login"]


async def test_telnet_keeps_spaces_in_credentials():
    # Bots send passwords with real spaces. They are part of the credential and
    # must be logged as typed, not trimmed.
    bus = EventBus()
    server = await start_telnet(bus, "127.0.0.1", 0, ConnectionLimiter())
    port = server.sockets[0].getsockname()[1]
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    writer.write(b"root\r\n pass word \r\n")
    await writer.drain()
    out = b""
    try:
        while out.count(b"Login incorrect") < 1:
            chunk = await asyncio.wait_for(reader.read(1024), 5)
            if not chunk:
                break
            out += chunk
    finally:
        writer.close()
        server.close()
    assert [(e.username, e.password) for e in logins(bus)] == [("root", " pass word ")]
