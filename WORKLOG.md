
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
- Ping gate (experiment/ping_gate.py): max 60 ms, sd 2.5 ms, 3 warm-up pings, 40 pings per run.
  gate-rate: 2 of 48 failed (62.1 and 60.1 ms max), both 3% loss runs with no spurious retransmissions.
- gatetest, gate-rate: gate pings were counted in netem_stats (drops not usable). Test data only.
- Fix: reset_netem() after the gate. Runs made after this commit have clean netem_stats.
- envtest, envtest2, envtest3, gatetest, gate-rate, resettest: test data, not for results.
- dir-v2 predates the gate, so its netem_stats are unaffected.
- Interrupt test: SIGINT at +0.1/0.5/1.0/1.5 s after capture start and SIGTERM at +0.5 s all leave no
  namespaces or tcpdump processes and write status=interrupted. Before the fix, an interrupt during
  cap.stop() skipped teardown. inttest*, cap? runs are test data.
- resettest (X25519, direct, 3% loss): status=completed, netem_counters_reset=True, netem_stats 10 pkt
  client->server and 8 pkt server->client (18 total, handshake only). Gate pings no longer counted.
  Runs made after the reset commit have clean netem_stats. resettest is test data.
- Direction check (dir-v2, 3% loss, netem counters): client_to_server 48 runs -> c2s drops=25, s2c drops=0;
  server_to_client 48 runs -> c2s drops=0, s2c drops=21. Loss is applied only in the intended direction.
  PCAP-based confirmation of direction is still with Person 3 (capture-point deduplication).

## Status note (December 2026)

This file's November environment and pilot notes are historical records, not the
final campaign report. The final campaign status and analysis limitations are
summarized in the root README and the December update in `experiment/WORKLOG.md`.
Use each final run's manifest and the final batch inventories as the authoritative
source for per-run environment, status, and evidence. Do not use pilot datasets
as final research results.


## Post-approval repository hardening (2026-12-04)

Applied a read-only-evidence hardening pass to the repository working tree, with the original repository backed up separately. No experiment campaign, network namespace run, or TShark batch analysis was run. Changes include fail-closed PCAP/tcpdump shutdown validation; fatal-run status propagation; all-four-interface offload readback; untracked-file-aware Git cleanliness and source-tree fingerprint provenance; independent aggregation exclusion reasons and rejection of completed manifests containing runner errors; no-overwrite protections, source/output path separation, and import-safe entry points for analysis/report scripts; dynamic reporting of endpoint-level TShark exceptions; and the missing `jsonschema` report dependency. Added mocked/static regression coverage. Validation: `python -m compileall -q experiment tls analysis scripts report tests` passed; `python -m pytest -q -k 'not real_openssl_handshake_on_loopback'` passed 102 tests (2 local OpenSSL loopback integration tests deselected). Regenerated the final aggregation/report from the retained evidence only: 120 included runs, one environment-gate exclusion, and 24 conditions. No experiment or packet-dissection batch was rerun. Original uploaded archives and evidence files remain untouched.
