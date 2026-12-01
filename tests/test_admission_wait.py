"""Tests for bounded admission wait-and-forward, lease preservation, DNS backoff, and handoff upgrades."""
from contextlib import nullcontext
import json
import os
from pathlib import Path
import socket
import socketserver
import threading
import time
from types import SimpleNamespace

import pytest

from controlled_dev_machine.degraded_egress import RelayConfig, serve
from controlled_dev_machine.dns_gateway import DohClient, DohEndpoint, _LEASE_EXPIRY_GRACE_SECONDS
import controlled_dev_machine.egress_handoff as handoff_mod
from controlled_dev_machine.exit_monitor import atomic_json, probe, publish_lease, validate_exit_config
import controlled_dev_machine.handoff_routes as routes_mod


class _DummyParent(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self):
        self.connections = 0
        self.lock = threading.Lock()
        super().__init__(("127.0.0.1", 0), self._handler())

    def _handler(self):
        parent = self

        class Handler(socketserver.BaseRequestHandler):
            def handle(self):
                with parent.lock:
                    parent.connections += 1
                data = b""
                while b"\r\n\r\n" not in data:
                    chunk = self.request.recv(1024)
                    if not chunk:
                        return
                    data += chunk
                self.request.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                while True:
                    chunk = self.request.recv(4096)
                    if not chunk:
                        break
                    self.request.sendall(chunk)

        return Handler


def _write_lease(path: Path, parent_port: int, *, ok=True, wrong_exit=False,
                 reason="any-probe-matched", age=0.0, ttl=15.0):
    now = time.monotonic() - age
    value = {
        "schema_version": 1,
        "ok": ok,
        "expected_exit": "198.51.100.87",
        "observed_exit": "198.51.100.87" if ok else None,
        "parent_host": "127.0.0.1",
        "parent_port": parent_port,
        "boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
        "checked_monotonic": now,
        "expires_monotonic": now + ttl,
        "reason": reason if not ok else "any-probe-matched",
        "probes": ([{"ok": False, "observed": "203.0.113.99"}] if wrong_exit
                   else ([{"ok": False, "error": "curl-exit-28"}] if not ok else [])),
    }
    atomic_json(path, value)
    return value


def _connect_relay(port: int, target="93.184.216.34:443", timeout=5.0):
    sock = socket.create_connection(("127.0.0.1", port), timeout=timeout)
    sock.settimeout(timeout)
    sock.sendall(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n".encode("ascii"))
    return sock


def _read_status(sock: socket.socket) -> bytes:
    buf = b""
    while b"\r\n\r\n" not in buf:
        chunk = sock.recv(1024)
        if not chunk:
            break
        buf += chunk
    return buf


@pytest.mark.parametrize("initial_state", ["probe-failed", "expired"])
def test_new_connection_waits_and_admits_when_fresh_lease_arrives(tmp_path, initial_state):
    lease_path = tmp_path / "lease.json"
    audit_path = tmp_path / "audit.jsonl"
    with _DummyParent() as parent:
        pt = threading.Thread(target=parent.serve_forever, daemon=True)
        pt.start()
        cfg = RelayConfig(
            audit_path=audit_path,
            expected_exit="198.51.100.87",
            exit_lease=lease_path,
            upstream_host="127.0.0.1",
            upstream_port=parent.server_address[1],
            gateway_source="127.0.0.1",
            dns_source="127.0.0.2",
            admission_wait_seconds=3.0,
            max_sessions=8,
        )
        with serve(cfg, ("127.0.0.1", 0)) as relay:
            rt = threading.Thread(target=relay.serve_forever, daemon=True)
            rt.start()
            if initial_state == "probe-failed":
                _write_lease(lease_path, parent.server_address[1], ok=False, reason="probe-failed")
            else:
                _write_lease(lease_path, parent.server_address[1], ok=True, age=0.0, ttl=0.05)
                time.sleep(0.08)

            responses = []

            def worker():
                with _connect_relay(relay.server_address[1]) as s:
                    resp = _read_status(s)
                    responses.append(resp)
                    if b"200 Connection Established" in resp:
                        s.sendall(b"ping")
                        assert s.recv(4) == b"ping"

            t = threading.Thread(target=worker)
            t.start()
            time.sleep(0.35)
            # Zero upstream connections while waiting for verification!
            assert parent.connections == 0
            _write_lease(lease_path, parent.server_address[1], ok=True)
            t.join(3.0)
            assert not t.is_alive()
            assert len(responses) == 1 and b"200 Connection Established" in responses[0]
            assert parent.connections == 1
            records = [json.loads(line) for line in audit_path.read_text().splitlines()]
            allow = next(r for r in records if r["result"] == "allow")
            assert allow["waited_seconds"] > 0
            relay.shutdown()
        parent.shutdown()


@pytest.mark.parametrize("revoke_kind", ["exit-mismatch", "runtime-not-ready", "missing", "corrupt"])
def test_waiting_connection_rejects_immediately_on_revocation(tmp_path, revoke_kind):
    lease_path = tmp_path / "lease.json"
    audit_path = tmp_path / "audit.jsonl"
    with _DummyParent() as parent:
        pt = threading.Thread(target=parent.serve_forever, daemon=True)
        pt.start()
        cfg = RelayConfig(
            audit_path=audit_path,
            expected_exit="198.51.100.87",
            exit_lease=lease_path,
            upstream_host="127.0.0.1",
            upstream_port=parent.server_address[1],
            gateway_source="127.0.0.1",
            dns_source="127.0.0.2",
            admission_wait_seconds=5.0,
            max_sessions=8,
        )
        with serve(cfg, ("127.0.0.1", 0)) as relay:
            rt = threading.Thread(target=relay.serve_forever, daemon=True)
            rt.start()
            _write_lease(lease_path, parent.server_address[1], ok=False, reason="probe-failed")
            responses = []
            t0 = time.monotonic()

            def worker():
                with _connect_relay(relay.server_address[1]) as s:
                    responses.append(_read_status(s))

            t = threading.Thread(target=worker)
            t.start()
            time.sleep(0.25)
            if revoke_kind == "exit-mismatch":
                _write_lease(lease_path, parent.server_address[1], ok=False, wrong_exit=True, reason="exit-mismatch")
            elif revoke_kind == "runtime-not-ready":
                _write_lease(lease_path, parent.server_address[1], ok=False, reason="runtime-not-ready")
            elif revoke_kind == "missing":
                lease_path.unlink()
            else:
                lease_path.write_text("{broken")
            t.join(2.0)
            elapsed = time.monotonic() - t0
            assert not t.is_alive()
            assert elapsed < 1.5
            assert b"503 Service Unavailable" in responses[0]
            assert parent.connections == 0
            relay.shutdown()
        parent.shutdown()


def test_waiting_connection_times_out_and_wait_slots_are_bounded(tmp_path):
    lease_path = tmp_path / "lease.json"
    audit_path = tmp_path / "audit.jsonl"
    with _DummyParent() as parent:
        pt = threading.Thread(target=parent.serve_forever, daemon=True)
        pt.start()
        cfg = RelayConfig(
            audit_path=audit_path,
            expected_exit="198.51.100.87",
            exit_lease=lease_path,
            upstream_host="127.0.0.1",
            upstream_port=parent.server_address[1],
            gateway_source="127.0.0.1",
            dns_source="127.0.0.2",
            admission_wait_seconds=0.6,
            max_sessions=2,  # wait_slots = max(1, 2 // 2) = 1
        )
        with serve(cfg, ("127.0.0.1", 0)) as relay:
            rt = threading.Thread(target=relay.serve_forever, daemon=True)
            rt.start()
            _write_lease(lease_path, parent.server_address[1], ok=False, reason="probe-failed")
            first_resp = []

            def first():
                with _connect_relay(relay.server_address[1]) as s:
                    first_resp.append(_read_status(s))

            t = threading.Thread(target=first)
            t.start()
            time.sleep(0.15)
            # Second concurrent waiter exceeds wait_slots=1 and is rejected immediately
            t0 = time.monotonic()
            with _connect_relay(relay.server_address[1]) as s2:
                resp2 = _read_status(s2)
            assert b"503 Service Unavailable" in resp2
            assert time.monotonic() - t0 < 0.3
            t.join(2.0)
            assert b"503 Service Unavailable" in first_resp[0]
            assert parent.connections == 0
            records = [json.loads(line) for line in audit_path.read_text().splitlines()]
            assert any(r["reason"] == "exit-lease-wait-limit" for r in records)
            assert any(r["reason"] == "exit-lease-invalid" for r in records)
            relay.shutdown()
        parent.shutdown()


def test_publish_lease_preserves_unexpired_valid_lease_without_extending(tmp_path):
    lease_path = tmp_path / "lease.json"
    boot_id = "boot-test-1"
    valid = {
        "schema_version": 1, "ok": True, "parent_host": "192.0.2.10", "parent_port": 18080,
        "expected_exit": "198.51.100.87", "observed_exit": "198.51.100.87", "boot_id": boot_id,
        "checked_monotonic": 100.0, "expires_monotonic": 115.0, "reason": "any-probe-matched",
        "probes": [{"ok": True, "observed": "198.51.100.87"}],
    }
    publish_lease(lease_path, valid, now=100.0)
    # Pure timeout while lease still has 10s left -> preserve without extending!
    timeout_rec = dict(valid, ok=False, observed_exit=None, checked_monotonic=105.0,
                       expires_monotonic=120.0, reason="probe-failed",
                       probes=[{"ok": False, "error": "curl-exit-28"}])
    res = publish_lease(lease_path, timeout_rec, now=105.0)
    assert res["lease_preserved"] is True
    assert res["lease_expires_monotonic"] == 115.0
    on_disk = json.loads(lease_path.read_text())
    assert on_disk["ok"] is True and on_disk["expires_monotonic"] == 115.0

    # Confirmed exit-mismatch ALWAYS overwrites immediately even while valid lease is unexpired!
    mismatch = dict(timeout_rec, reason="exit-mismatch",
                    probes=[{"ok": False, "observed": "203.0.113.99"}])
    publish_lease(lease_path, mismatch, now=106.0)
    on_disk = json.loads(lease_path.read_text())
    assert on_disk["ok"] is False and on_disk["reason"] == "exit-mismatch"

    # Re-seed valid lease, then expire it -> probe-failed must now overwrite!
    publish_lease(lease_path, valid, now=100.0)
    res_exp = publish_lease(lease_path, timeout_rec, now=116.0)
    assert not res_exp.get("lease_preserved")
    on_disk = json.loads(lease_path.read_text())
    assert on_disk["ok"] is False and on_disk["reason"] == "probe-failed"


def test_probe_uses_configured_probe_timeout_for_connect_timeout(monkeypatch):
    seen = []

    def fake_run(cmd, **kwargs):
        seen.append(cmd)
        return SimpleNamespace(returncode=0, stdout="198.51.100.87\n", stderr="")

    monkeypatch.setattr("controlled_dev_machine.exit_monitor.subprocess.run", fake_run)
    cfg = validate_exit_config({
        "parent_proxy": "http://192.0.2.10:18080",
        "expected_exit": "198.51.100.87",
        "probe_urls": ["https://probe.example/ip"],
        "probe_timeout": 10.0,
    })
    out = probe(cfg, "https://probe.example/ip")
    assert out["ok"] is True
    cmd = seen[0]
    assert cmd[cmd.index("--connect-timeout") + 1] == "10.0"
    assert cmd[cmd.index("--max-time") + 1] == "10.0"


def test_dns_gateway_grace_and_doh_retry_backoff(monkeypatch):
    assert _LEASE_EXPIRY_GRACE_SECONDS == 180
    sleeps = []
    attempts = 0
    monkeypatch.setattr("controlled_dev_machine.dns_gateway.time.sleep", sleeps.append)
    client = DohClient(DohEndpoint("127.0.0.1", 8080, "1.1.1.1", "cloudflare-dns.com", "/dns-query"))

    def flaky(_packet):
        nonlocal attempts
        attempts += 1
        if attempts < 3:
            raise OSError("transient 503")
        return b"ok", {}

    monkeypatch.setattr(client, "_query_once", flaky)
    body, _ = client.query(b"\x00" * 16)
    assert body == b"ok"
    assert attempts == 3
    assert sleeps == [0.5, 1.0]


def test_handoff_supersedes_prior_table_and_supports_split_egress_dns(tmp_path, monkeypatch):
    private = tmp_path / "private"
    state = private / "control"
    release = tmp_path / "release"
    (private / "configs").mkdir(parents=True)
    (state / "config").mkdir(parents=True)
    (state / "audit/egress").mkdir(parents=True)
    (state / "exit-control").mkdir(parents=True)
    release.mkdir()
    rev = "a" * 40
    image = "sha256:" + "b" * 64
    (release / "RELEASE.json").write_text(json.dumps({"commit": rev}))
    pin = {"expected_exit": "198.51.100.87", "parent_host": "192.0.2.10", "parent_port": 18080}
    (state / "config/exit-monitor.json").write_text(json.dumps(dict(pin, probe_urls=["https://probe.example/ip"])))

    project = "test"
    def mk(name, ip, extra=None):
        nets = {"upstream": {"IPAddress": ip}}
        if extra:
            nets.update(extra)
        return {"Id": name + "-id", "Name": "/" + name, "Image": image,
                "Config": {"Labels": {"com.docker.compose.project": project}},
                "State": {"Running": True, "Pid": os.getpid(), "StartedAt": "2026-12-01T00:00:00Z"},
                "NetworkSettings": {"Networks": nets}}

    objects = {
        "test-target-1": mk("test-target-1", "172.31.1.24"),
        "test-gateway-1": mk("test-gateway-1", "172.31.1.23"),
        "test-dns-1": mk("test-dns-1", "172.31.1.22"),
        "test-egress-1": mk("test-egress-1", "172.31.1.30", {"external": {"IPAddress": "172.22.0.3"}}),
        "test-egress-dns-1": mk("test-egress-dns-1", "172.31.1.31", {"external": {"IPAddress": "172.22.0.4"}}),
        "test-capacity-web-20261105": mk("test-capacity-web-20261105", "172.31.1.33"),
        "test-capacity-dns-20261105": mk("test-capacity-dns-20261105", "172.31.1.34"),
    }
    prior = private / "configs/egress-capacity-hotfix-20261105.json"
    prior.write_text(json.dumps(dict(
        pin, applied=True, route_active=True, stage="active",
        table="cdm_egress_resume_20261105", image=image,
        new_containers={"web": {"id": "test-capacity-web-20261105-id"},
                        "dns": {"id": "test-capacity-dns-20261105-id"}},
    )))

    def run(args, **kwargs):
        args = [str(x) for x in args]
        op = args[3:]
        code, out = 0, ""
        if op[:2] == ["image", "inspect"]:
            out = json.dumps([{"Id": image, "Config": {"Labels": {"cdm.source_digest": rev}}}])
        elif op[0] == "inspect":
            sel = next((v for k, v in objects.items() if op[1] in (k, v["Id"])), None)
            if sel is None:
                code = 1
            else:
                out = json.dumps([sel])
        elif op[:2] == ["network", "inspect"]:
            out = json.dumps([{"Internal": op[2] == "upstream", "EnableIPv6": False,
                "IPAM": {"Config": [{"Subnet": "172.31.1.0/24"}]},
                "Containers": {k: {"IPv4Address": v["NetworkSettings"]["Networks"]["upstream"]["IPAddress"] + "/24"}
                               for k, v in objects.items()}}])
        elif op[0] == "create":
            name = op[op.index("--name") + 1]
            addr = op[op.index("--ip") + 1]
            objects[name] = mk(name, addr)
        elif op[0] == "exec":
            if op[4] == handoff_mod.IP_PROBE:
                out = pin["expected_exit"] + "\n"
            else:
                addr, target = op[-2:]
                is_dns = "-dns-1-id" in op[1]
                allowed = is_dns and addr == "172.31.1.35" and target == "1.1.1.1:443"
                out = "HTTP/1.1 " + ("200" if allowed else "403") + "\n"
        return SimpleNamespace(returncode=code, stdout=out, stderr="")

    nft_inputs = []
    def nft(args, **kwargs):
        if kwargs.get("input"):
            nft_inputs.append(kwargs["input"])
        if "cdm_egress_resume_20261202" in args and "list" in args:
            return SimpleNamespace(returncode=1, stdout="", stderr="")
        if "cdm_egress_resume_20261105" in args and "list" in args:
            return SimpleNamespace(returncode=0, stdout="table ip cdm_egress_resume_20261105 {}\n", stderr="")
        return SimpleNamespace(returncode=0, stdout="baseline\n", stderr="")

    monkeypatch.setattr(handoff_mod.subprocess, "run", nft)
    monkeypatch.setattr(socket, "getaddrinfo",
                        lambda *a, **kw: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("8.8.8.8", 443))])
    app = SimpleNamespace(private=private, state=state, project=project,
                          docker=["docker", "--context", "rootless"],
                          config={"exit": pin}, run=run, lock=lambda: nullcontext())
    report = handoff_mod.handoff(app, image, "20261202", release)
    assert report["route_active"] is True
    assert report["original_destinations"] == {"gateway": "172.31.1.30", "dns": "172.31.1.31"}
    assert report["superseded_tables"] == ["cdm_egress_resume_20261105"]
    # Prior receipt marked superseded while staying applied for future retirement
    prior_after = json.loads(prior.read_text())
    assert prior_after["applied"] is True and prior_after["route_active"] is False
    assert prior_after["superseded_by"] == "20261202"
    # Atomic nft script deletes old table and routes dns via .31, gateway via .30
    assert any("delete table ip cdm_egress_resume_20261105" in s and "ip daddr 172.31.1.31" in s for s in nft_inputs)
    assert any("delete table ip cdm_egress_resume_20261105" in s and "ip daddr 172.31.1.30" in s for s in nft_inputs)
