
## Environment finding (2026-11-12)
- pilot-real, pilot-dir, ping-probe: collected on an unstable test bed
  (ping with 25 ms delay each way: avg 75 ms, max 357 ms, mdev 47 ms).
  Spurious retransmissions and held ACKs seen. NOT for results.
- Fix: 6 vCPUs, Virtual Machine Platform off on the host. Ping after 3 warm-up
  pings: avg 51.4 ms, max 58.4 ms, sd 1.13 ms.
- dir-v2 (80 runs, directional, 3% loss): 0 errors, no 1548/999 retransmissions,
  no retransmission without a recorded netem drop (client or server capture).
  35 drops across 80 runs, 32 runs with at least one drop.
  Valid dataset for pipeline testing and descriptive counts only.
- Environment: kernel 6.16.8+kali-amd64, 6 vCPUs, 1970 MB RAM, tsc clocksource,
  cubic, tcp_recovery=1 (RACK on), SACK on, tcp_early_retrans=3,
  OpenSSL 3.6.5, TShark 4.6.9, Python 3.14.8,
  git commit 14dc4f0bec51308bd6159ed04d2a74333342592a.
- Open: -num_tickets decision, handshake/post-handshake tagging, Ctrl+C test,
  manifest schema rollout, warm-up pings and environment gate.
- Manifest schema (analysis/schemas/run_manifest.schema.json): 290 of 292 manifests valid.
  Two legacy runs (one pilot, one standin-test) lack schema_version, network_evidence and
  full tls_validation; they predate the current runner. Excluded from analysis, left unedited.
