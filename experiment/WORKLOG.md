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
