"""Configuration-driven exact-exit verification; one matching probe suffices; wrong exits revoke access."""
from __future__ import annotations

import concurrent.futures
from datetime import datetime, timezone
import ipaddress
import json
import math
import os
from pathlib import Path
import subprocess
import time
import urllib.parse
import uuid


def validate_exit_config(config: dict) -> dict:
    result = dict(config)
    expected = result.get("expected_exit")
    if not isinstance(expected, str) or str(ipaddress.IPv4Address(expected)) != expected:
        raise ValueError("expected_exit must be one canonical IPv4 address, not a range")
    parent = urllib.parse.urlsplit(result.get("parent_proxy", ""))
    if parent.scheme != "http" or parent.username or parent.password or not parent.hostname or not parent.port:
        raise ValueError("parent_proxy must be an explicit credential-free HTTP parent")
    if parent.path not in ("", "/") or parent.query or parent.fragment:
        raise ValueError("parent_proxy must not contain a path, query or fragment")
    ipaddress.IPv4Address(parent.hostname)
    endpoints = result.get("probe_urls")
    if not isinstance(endpoints, list) or not endpoints or len(endpoints) > 4:
        raise ValueError("one to four explicit HTTPS exit probes are required")
    for endpoint in endpoints:
        parsed = urllib.parse.urlsplit(endpoint)
        if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password or parsed.fragment:
            raise ValueError("exit probes must be credential-free HTTPS URLs")
    for key, default, upper in (("lease_seconds", 15.0, 15.0), ("probe_timeout", 8.0, 12.0),
                                ("interval_seconds", 2.0, 5.0)):
        value = result.get(key, default)
        if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) or not 0 < value <= upper:
            raise ValueError(f"invalid {key}")
        result[key] = float(value)
    result["parent_host"], result["parent_port"] = parent.hostname, parent.port
    return result


def probe(config: dict, endpoint: str) -> dict:
    started = time.monotonic()
    result = subprocess.run(
        ["curl", "-4", "--fail", "--silent", "--show-error", "--proxy", config["parent_proxy"],
         "--noproxy", "", "--connect-timeout", str(config["probe_timeout"]),
         "--max-time", str(config["probe_timeout"]), endpoint],
        capture_output=True, text=True, timeout=config["probe_timeout"] + 2,
    )
    if result.returncode:
        return {"endpoint": endpoint, "ok": False, "error": f"curl-exit-{result.returncode}",
                "seconds": round(time.monotonic() - started, 3)}
    try:
        text = result.stdout.strip()
        if len(text) > 4096:
            raise ValueError("oversized reply")
        if text.startswith("{"):
            text = json.loads(text)["ip"]
        observed = str(ipaddress.IPv4Address(text))
    except (ValueError, KeyError, TypeError):
        return {"endpoint": endpoint, "ok": False, "error": "invalid-ipv4-reply"}
    return {"endpoint": endpoint, "ok": observed == config["expected_exit"], "observed": observed,
            "seconds": round(time.monotonic() - started, 3)}


def atomic_json(path: Path, value: dict, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp-" + uuid.uuid4().hex)
    try:
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
        with os.fdopen(fd, "w") as stream:
            os.fchmod(stream.fileno(), mode)
            json.dump(value, stream, sort_keys=True)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    finally:
        temporary.unlink(missing_ok=True)


def publish_lease(lease_path: Path, record: dict, *, now: float | None = None) -> dict:
    """Persist lease updates without clobbering an unexpired valid lease on pure timeouts.

    Confirmed mismatches, readiness failures, or any non-timeout denial always
    overwrite immediately. Pure probe-failed rounds never extend an existing
    lease's deadline; they only leave an intact unexpired lease in place.
    """
    if record.get("ok") is True or record.get("reason") != "probe-failed":
        atomic_json(lease_path, record)
        return record
    probes = record.get("probes")
    expected = record.get("expected_exit")
    if (not isinstance(probes, list) or not probes
            or not all(isinstance(p, dict) and p.get("ok") is False
                       and p.get("observed") is None
                       and isinstance(p.get("error"), str)
                       and p["error"] and p["error"] != "invalid-ipv4-reply"
                       for p in probes)):
        atomic_json(lease_path, record)
        return record
    current_now = time.monotonic() if now is None else now
    try:
        raw = lease_path.read_text()
        if len(raw) <= 4096:
            existing = json.loads(raw)
            checked = existing["checked_monotonic"]
            expires = existing["expires_monotonic"]
            if (type(existing["schema_version"]) is int and existing["schema_version"] == 1
                    and existing.get("ok") is True
                    and existing.get("expected_exit") == expected
                    and existing.get("observed_exit") == expected
                    and existing.get("parent_host") == record.get("parent_host")
                    and existing.get("parent_port") == record.get("parent_port")
                    and existing.get("boot_id") == record.get("boot_id")
                    and type(checked) in (float, int) and type(expires) in (float, int)
                    and math.isfinite(checked) and math.isfinite(expires)
                    and 0 < expires - checked <= 15.0
                    and checked <= current_now < expires):
                return dict(record, lease_preserved=True, lease_expires_monotonic=expires)
    except (OSError, ValueError, KeyError, TypeError):
        pass
    atomic_json(lease_path, record)
    return record


def refresh(config: dict, *, probe_fn=probe, publish=None, boot_id: str | None = None) -> dict:
    config = validate_exit_config(config)
    if boot_id is None:
        boot_id = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    results = []
    matched = False
    wrong_exit = False
    round_id = uuid.uuid4().hex

    def record(ok: bool) -> dict:
        now = time.monotonic()
        return {"schema_version": 1, "ok": ok, "parent_host": config["parent_host"],
                "parent_port": config["parent_port"], "expected_exit": config["expected_exit"],
                "observed_exit": config["expected_exit"] if ok else None, "boot_id": boot_id,
                "checked_monotonic": now, "expires_monotonic": now + config["lease_seconds"],
                "checked_at": datetime.now(timezone.utc).isoformat(), "round_id": round_id,
                "probe_policy": "any-match",
                "reason": "any-probe-matched" if ok else ("exit-mismatch" if wrong_exit else "probe-failed"),
                "probes": list(results)}

    if config.get("readiness_path"):
        try:
            ready = json.loads(Path(config["readiness_path"]).read_text())
            if ready.get("ok") is not True or ready.get("config_sha256") != config.get("required_config_sha256"):
                raise ValueError("runtime not ready")
        except (OSError, ValueError, TypeError):
            result = record(False)
            result["reason"] = "runtime-not-ready"
            if publish is not None:
                publish(result)
            return result
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(config["probe_urls"])) as pool:
        pending = {pool.submit(probe_fn, config, url): url for url in config["probe_urls"]}
        for future in concurrent.futures.as_completed(pending):
            try:
                result = future.result()
            except Exception as error:
                result = {"endpoint": pending[future], "ok": False, "error": type(error).__name__}
            valid = result.get("ok") is True and result.get("observed") == config["expected_exit"]
            results.append(result)
            matched = matched or valid
            if result.get("observed") not in (None, config["expected_exit"]):
                wrong_exit = True
                # A confirmed mismatch overrides every successful sibling immediately.
                if publish is not None:
                    publish(record(False))
            # A timeout is uncertainty: wait for siblings before deciding this round.
            # Publish success only after the round settles, so a slow mismatch cannot
            # briefly issue a valid lease from the same round.
    final = record(matched and not wrong_exit)
    if publish is not None:
        publish(final)
    return final


def main(argv=None) -> int:
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", required=True, type=Path)
    parser.add_argument("--once", action="store_true")
    args = parser.parse_args(argv)
    config = validate_exit_config(json.loads(args.config.read_text()))
    lease = Path(config["exit_lease"])
    while True:
        published_result: list[dict] = []
        def _publish(record: dict) -> None:
            published_result.clear()
            published_result.append(publish_lease(lease, record))
        try:
            value = refresh(config, publish=_publish)
        except Exception:
            lease.unlink(missing_ok=True)
            raise
        logged = published_result[-1] if published_result else value
        print(json.dumps(logged, sort_keys=True), flush=True)
        if args.once:
            return 0 if value["ok"] else 1
        sleep_seconds = config["interval_seconds"] if value["ok"] else min(config["interval_seconds"], 1.0)
        time.sleep(sleep_seconds)


if __name__ == "__main__":
    raise SystemExit(main())
