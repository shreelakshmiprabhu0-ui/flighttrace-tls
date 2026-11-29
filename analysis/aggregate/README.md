# Person 4 aggregation

Run-level aggregation reads `<run_root>/<run_id>/run_manifest.json` and `packet_analysis.json`.
It writes `results.csv`, `results.json`, `run_inventory.csv`, and `aggregation_warnings.json`.

```bash
python -m pip install -r report/requirements.txt
python -m report.generate_report --run-root data/raw --output-dir outputs
```

Primary exclusions: non-completed runs, failed TLS validation, failed environment gate, and missing packet analysis. Use `--keep-gate-failed` and `--keep-environment-failed` for sensitivity analysis. Exclusions remain visible in `run_inventory.csv`.

Handshake success requires `tls_validation.handshake_completed` and `tls_validation.validation_passed` both true. Real handshake duration is not available and remains null. `adapter_wall_ms` is not used. CH1/CH2 TCP segment counts remain null. HRR is taken from `packet_analysis.tls.hrr_observed_in_plaintext_capture`.

Retransmitted bytes are computed as the union of observed overlap ranges, grouped by flow and direction, to avoid repeated-overlap double counting. This remains a metric of retransmission candidates in the observed connection, not a handshake-only count or attribution to RACK/TLP/RTO. Missing evidence is null, not zero.

Both endpoint captures must be readable before whole-run retransmission and duplicate-ACK totals are treated as complete. If either sender-side capture is missing/unreadable, those aggregate counts are null even if partial observations exist.
