
# Experiment Infrastructure

The `experiment/` package implements the FlightTrace TLS experiment infrastructure, including configuration loading, experiment matrix generation, network namespace setup, network impairment, packet capture, run orchestration, and evidence collection.

## Experiment Topology

Each run uses fresh network namespaces:

Client namespace <-> Router namespace <-> Server namespace

Network impairment is applied using `tc netem` on the router interfaces. Packet captures are collected at both endpoints.

The primary matrix applies configured loss independently in both directions. The directional matrix applies loss in only the selected direction.

## Configuration

Experiment configurations are stored in `configs/`:

- `experiment.yaml` — shared execution settings
- `primary_matrix.yaml` — primary experiment matrix
- `directional_loss.yaml` — directional experiment matrix

The final campaign consists of:

- 16 primary conditions with five repetitions each (80 runs).
- 8 directional conditions with five repetitions each (40 runs).

Individual run manifests are the authoritative source for the actual configuration and environment recorded for each run.

## Environment Requirements

The experiment infrastructure requires Linux, Python, OpenSSL 3.x, network namespace support, `iproute2`, `tc` with `netem`, and `tcpdump`.

TShark is used for supplementary TLS dissection.

Real network namespace experiments require appropriate privileges and capabilities.

## Running Checks

Run the automated tests with `python -m pytest -q`.

Check the experiment environment with `python scripts/check_environment.py`. Real network namespace experiments require appropriate privileges.

Preview a matrix without executing experiments with `python scripts/run_matrix.py --matrix configs/primary_matrix.yaml --dry-run --limit 2`.

## Evidence and Output Safety

Every run produces a separate evidence directory containing its run configuration, manifest, TLS validation information, logs, and packet captures.

Raw evidence must not be overwritten. Use separate output roots for new experiment campaigns and derived analysis.

Raw packet captures, TLS key logs, private keys, and other sensitive evidence must not be published without an explicit security and privacy review.

The final research dataset is already collected. The repository's published results are available under `outputs/final/`. Do not rerun the final campaign merely to regenerate the published report.

## Run Status

- `completed` — the run executed; its TLS outcome is recorded separately.
- `error` — an infrastructure, adapter, or capture problem occurred.
- `interrupted` — execution was interrupted.
- `running` — a run was left incomplete, for example after a crash.

A completed run does not by itself mean that TLS validation passed.
