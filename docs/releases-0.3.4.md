# 0.3.4 — eliminate jitter amplification without weakening exact-exit enforcement

## Root causes addressed
On lossy dual-hop uplinks (e.g. evening peak packet loss between 4090b/4090a and DMIT),
transient probe timeouts were amplified into local 503 and DNS `SERVFAIL` storms:

1. `exit_monitor.py` hardcoded `--connect-timeout 4` even when `probe_timeout` was `8.0`,
   killing valid 4–8s handshakes and immediately overwriting unexpired 15s leases with `probe-failed`.
2. `degraded_egress.py` rejected new connections in 4ms during transient `probe-failed`/`expired`
   windows instead of waiting briefly for a fresh verified lease.
3. `dns_gateway.py` retried immediately (0ms backoff) with a 60s fallback grace.

## Changes
- **`exit_monitor.py`**: Align curl `--connect-timeout` with `probe_timeout` (default 8s, max 12s).
  On pure `probe-failed` rounds (no wrong IP, readiness intact), preserve an existing unexpired
  15s lease without extending its deadline and retry after 1s. Confirmed `exit-mismatch` and
  `runtime-not-ready` still overwrite and revoke immediately.
- **`degraded_egress.py`**: Add bounded `admission_wait_seconds` (0..30s; production defaults
  12s web, 6s DNS) with a bounded waiter semaphore. New connections arriving during `probe-failed`
  or `expired` wait before dialing upstream until a fresh valid lease appears; `revoked` rejects
  immediately with 503. Zero unverified connections ever touch the upstream proxy. Established
  connection uncertainty grace defaults to 600s (within the existing 0..900s bound).
- **`dns_gateway.py`**: Increase validated-record fallback grace to 180s and add brief backoff
  (`0.5s`, `1.0s`) on same-path DoH retries.
- **`egress_handoff.py` & `handoff_routes.py`**: Support split `egress-1`/`egress-dns-1`
  topologies and atomic replacement of superseded `cdm_egress_resume_*` nftables tables without
  restarting `target-1` or disrupting existing conntrack sessions.
