# WORKLOG: Person 1 (experiment infrastructure and orchestration)

Branch: `feature/experiment-runner`
Date: 2026-11-07

## Tasks completed
- Configuration loading and validation (`config.py`), including explicit errors for invalid run configs.
- Experiment matrix generation (`matrix.py`): 16 primary cells (C1-C4 x 0/1/3/5% loss) and 8 directional
  cells (C1-C4 x client_to_server / server_to_client at 3%), with deterministic run IDs and a seeded run order.
- Per-run virtual network (`network.py`): fresh client / router / server namespaces, veth links, MTU/MSS,
  `tc netem` delay and random loss, offloads disabled, evidence recorded (netem stats, TCP sysctls).
- Packet capture at both endpoints (`capture.py`) with tcpdump.
- Orchestrator (`runner.py`): run directory, manifest, adapter call, cleanup, resume support.
- Subprocess wrapper with dry-run mode (`process.py`).
- Environment checks (`environment_check.py`), including a real netns + netem capability probe.
- Mock TLS adapter (`mock_adapter.py`) so the orchestrator works without Person 2's code.
- CLI scripts: `check_environment.py`, `run_one.py`, `run_matrix.py`, `verify_netem.py`.

## Files created / modified
- `experiment/`: `__init__.py`, `config.py`, `matrix.py`, `network.py`, `capture.py`, `process.py`,
  `runner.py`, `environment_check.py`, `mock_adapter.py`, `README.md`, `WORKLOG.md`
- `scripts/`: `_bootstrap.py`, `check_environment.py`, `run_one.py`, `run_matrix.py`, `verify_netem.py`
- `configs/`: `experiment.yaml`, `primary_matrix.yaml`, `directional_loss.yaml`
- `tests/`: `conftest.py`, `test_experiment_matrix.py`, `test_experiment_runner.py`
- Shared root files (confirm with the integration owner): `requirements.txt`, `pytest.ini`, `.gitignore`

## Tests run and results
- Unit tests: 32 passed (Windows, Python 3.14, and Kali Linux).
- Dry-run of the primary and directional matrices prints the planned commands and executes nothing.
- Baseline run on Kali (VirtualBox VM, network_mode=netns, mock adapter): status `completed`,
  capture_status `complete`, `client.pcap` and `server.pcap` created, no namespaces left behind.
- `scripts/verify_netem.py --loss 5 --packets 2000`: PASS for `both`, `client_to_server` and
  `server_to_client`. Loss appeared only in the configured direction.
- Environment: [Kali Linux 2025.4 (Debian), kernel: fill in output of `uname -r`]

## Problems encountered
- `signal.SIGKILL` does not exist on Windows, which broke process cleanup in tests there. Fixed with a getattr fallback.
- Bug in `capture.py`: after a capture-ready timeout the process handle was used after being cleared, hiding the real error. Fixed.
- `platform.platform()` can start a subprocess, which broke the "dry-run executes nothing" guarantee. Replaced with `platform.system()`/`release()`.
- A dry run reported status `dry_run` even when an error had occurred. It now reports `error` in that case.
- GitHub rejected password authentication on Kali. Fixed by using an SSH key.

## Decisions made
- Impairment is applied on a middle router namespace, not on the endpoints. A sender's capture is taken after its egress
  qdisc, so netem on the endpoint would hide dropped packets from the sender's PCAP.
- Fresh namespaces for every run, so TCP metrics never carry over between runs.
- `loss_rate_percent` is applied independently in each direction for `both`; RTT is split evenly across the two directions.
- Deterministic run IDs and seeded shuffled order, so matrices can be resumed and runs are not ordered by condition.
- Manifest status: `completed` means the run executed (a failed TLS handshake is still `completed` and is recorded in
  `tls_validation`); `error` means infrastructure, adapter or capture failure.
- Raw run directories are never overwritten.

## Remaining work
- Integrate Person 2's real adapter (set `adapter: tls.adapter:execute_handshake`) and run a baseline with real traffic (Day 4).
- Controlled-loss pilot at 1%, 3%, 5% in both directions (Day 5).
- Repeated runs, cleanup after errors, reproducible config logging (Day 6).
- Open the pull request into `integration` once the branch exists.
- Agree the `run_config["network"]` block and fixed artifact filenames with Person 2 (documented in `experiment/README.md`).

## Update 2026-11-12: integration with Person 2 and first real pilot

### Done
- Stand-in OpenSSL adapter (`experiment/openssl_standin_adapter.py`) so runs with real packets were possible before the real adapter landed.
- Integrated Person 2's adapter (`tls.adapter:execute_handshake`) with network namespaces after they added `run_config["network"]` support and `tls/version_info.py`.
- Runner now expects `client.keys` (the adapter's key log name) instead of `tls.keys`.
- Capture fix: tcpdump now runs with `--immediate-mode`, and the runner reads tcpdump's exit summary (captured / received by filter / dropped). A capture that lost packets marks the run `error` (`capture_incomplete`) and the counts are saved under `network_evidence.capture_stats`.
- Pilot run `pilot-real`: 16 primary cells x 2 repeats = 32 runs.

### Results
- 32 of 32 runs completed, handshake completed and validation passed on every run, no namespaces left behind.
- HelloRetryRequest observed on every C2 and C4 run and on no C1 or C3 run.
- Both captures complete on every run. At 0% loss client and server packet counts match (C1 15, C2 17, C3 17, C4 19).
- Runs with loss show extra packets (retransmissions) and some client/server count differences, as expected.
- `scripts/verify_netem.py` PASS for both-direction and one-direction loss.

### Problems found and fixed
- Person 2's adapter initially ran on the host loopback, not in the namespaces; fixed by them.
- `tls/version_info.py` was missing from GitHub; added by Person 2.
- client.pcap was empty on the first stand-in run (16 packets received by filter, 0 captured) because libpcap buffered packets; fixed with `--immediate-mode` and the completeness check.
- The stand-in adapter did not recognise the `Peer Temp Key` line printed by OpenSSL 3.6; fixed.

### Remaining
- 2 repeats per cell is a pilot only; choose the final repeat count from pilot variability.
- Directional-loss matrix (`configs/directional_loss.yaml`) not yet run with the real adapter.
- Pull request into `integration`/`main` when the branch exists.
- Optional: run-manifest JSON Schema and provenance (git commit, config checksums), not yet applied.
cd ~/flighttrace-tls
cat >> experiment/WORKLOG.md





### Directional pilot (pilot-dir)
- 16 runs (C1-C4 x client_to_server / server_to_client at 3% loss x 2 repeats): 16 of 16 completed.
- Checked packets sent vs received per direction from the two PCAPs: no packets were lost in the unconfigured direction in any run.

## Final research dataset status (December 2026)

The entries above describe the earlier development and pilot phase; their
"Remaining work" lists are historical and are not the current project status.
The final campaign was reported separately as 120 accepted runs: 80 primary and
40 directional, with one environment-quality failure retained as excluded
rather than accepted. Supplementary TShark analysis reported 118 successful
analyses and two analysis failures caused by endpoint capture-visibility
validation. The original experiment TLS validation results remain distinct
from supplementary TShark dissection results.

Current analysis limitations must be respected: no real TLS handshake-duration
metric is emitted; retransmission observations are packet-level candidates;
duplicate ACK observations are heuristic; and retransmission-to-TLS mapping is
limited to observed byte-range overlap with plaintext handshake bytes. Do not
claim RACK/TLP/RTO attribution or handshake-latency effects from these outputs.
The per-run manifests and final batch inventories are authoritative for exact
software versions, run status, and inclusion/exclusion decisions.
