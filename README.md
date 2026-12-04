# FlightTrace TLS 1.3 Research Pipeline

FlightTrace is a controlled test-bed and analysis pipeline for studying TCP
packet-loss recovery observations during TLS 1.3 handshakes. The experiment
matrix compares X25519 and X25519MLKEM768 under direct and forced-HelloRetryRequest
handshake configurations, with bidirectional and directional network impairment.

## Research scope and interpretation

The current packet-analysis pipeline reports sender-side TCP retransmission
candidates, approximate duplicate-ACK candidates, plaintext TLS handshake-message
visibility, and limited byte-range overlap between retransmitted TCP bytes and
parsed plaintext handshake bytes.

It does **not** identify RACK, TLP, or RTO as the cause of a retransmission. It does
not prove that all retransmitted bytes belong to the TLS handshake. It does not
measure TLS handshake duration; adapter wall-clock time must not be substituted
for handshake latency. Statistical comparisons with five repeats per condition
are exploratory and do not establish equivalence or absence of an effect.

## Repository layout

- `experiment/` — topology, network impairment, quality gate, packet capture, and run orchestration.
- `tls/` — OpenSSL TLS 1.3 profiles, adapter, certificates, and validation.
- `analysis/packet/` — PCAP reading, TCP stream reconstruction, retransmission candidates, TLS parsing, and byte-range mapping.
- `analysis/aggregate/` — run discovery, validation, metrics, summaries, and comparisons.
- `report/` — report, table, and figure generation.
- `scripts/` — experiment and analysis command-line entry points.
- `tests/` — unit and regression tests.

## Setup

Use a Linux environment with Python 3.10+, OpenSSL 3.x, `iproute2`, `tc` with
`netem`, `tcpdump`, and Scapy. TShark is used for supplementary TLS dissection.
The actual versions used for each experiment must be taken from that run's
`run_manifest.json`, not inferred from this README.

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements.txt
python scripts/check_environment.py
```

Real network-namespace experiments require the necessary Linux capabilities/root
privileges. Do not rerun final experiments as part of an analysis-code patch unless
a new experiment campaign is explicitly planned and versioned.

## Run tests

```bash
python -m pytest -q
python -m compileall -q experiment tls analysis scripts report tests
```

## Analyze existing runs

```bash
python scripts/analyze_tcp_batch.py --help
python scripts/analyze_tls_batch.py --help
python -m report.generate_report \
  --run-root data/final_primary \
  --run-root data/final_directional \
  --output-dir outputs/reproduced_results
```

The TCP batch analyzer writes derived `packet_analysis.json` files under
`data/tcp_analysis_batch/<dataset>/<run_id>/`; it does not overwrite the
per-run evidence directories. TLS dissection outputs are written under
`data/tls_analysis/`. The TLS batch analyzer accepts `--output-root` so a refreshed
TShark analysis can be written to a separate derived-output tree without touching
run directories. Batch output roots that overlap source evidence roots are rejected.

The historical duplicate-ACK and retransmission utilities accept `--input-root`,
`--output`, and `--overwrite`; importing these scripts has no filesystem side
effects.

All batch/report commands refuse to replace existing outputs by default. Use a
new output root/directory for a fresh generation, or pass `--overwrite` only
when replacing those derived outputs is intentional. The single-run TCP
analyzer similarly refuses an existing output unless `--force` is supplied;
raw manifest, capture, log and key-log filenames are protected.

Review `run_inventory.csv` and `aggregation_warnings.json` before interpreting
any generated report. Candidate run directories with missing or invalid evidence
must appear as explicit exclusions rather than silently disappearing.

## Data and secrets

Raw PCAPs, TLS key logs (client.keys), private keys, credentials,
and other sensitive material must not be committed.
Keep the original experiment evidence immutable and maintain a separate backup.
Generated result tables and plots should be reproducible from the retained run
manifests, PCAPs, and analysis outputs.
