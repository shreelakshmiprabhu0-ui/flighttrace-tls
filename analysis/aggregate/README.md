# Person 4 aggregation

Run-level aggregation reads `<run_root>/<run_id>/run_manifest.json` and `packet_analysis.json`.
It writes `results.csv`, `results.json`, `run_inventory.csv`, and `aggregation_warnings.json`.

```bash
python -m pip install -r report/requirements.txt
python -m report.generate_report --run-root data/raw --output-dir outputs/new_report
```

Primary exclusions: non-completed runs, failed TLS validation, failed environment gate, and missing packet analysis. All applicable reasons are retained in `run_inventory.csv` and `aggregation_warnings.json`; the primary disposition follows the first applicable gate. A failed environment gate remains visible even when its packet analysis is also absent. Completed manifests containing any runner error are excluded.

Report/aggregation outputs are not overwritten by default. Use a new output directory, or pass `--overwrite` when replacement of derived report files is deliberate. Use `--keep-gate-failed` and `--keep-environment-failed` for sensitivity analysis; structural errors and recorded runner errors are never overridden.

Handshake success requires `tls_validation.handshake_completed` and `tls_validation.validation_passed` both true. Real handshake duration is not available and remains null. `adapter_wall_ms` is not used. CH1/CH2 TCP segment counts remain null. HRR is taken from `packet_analysis.tls.hrr_observed_in_plaintext_capture`.

Retransmitted bytes are computed as the union of observed overlap ranges, grouped by flow and direction, to avoid repeated-overlap double counting. This remains a metric of retransmission candidates in the observed connection, not a handshake-only count or attribution to RACK/TLP/RTO. Missing evidence is null, not zero.

Both endpoint captures must be readable before whole-run retransmission and duplicate-ACK totals are treated as complete. If either sender-side capture is missing/unreadable, those aggregate counts are null even if partial observations exist.

`report/requirements.txt` includes `jsonschema`, which is required by the run-level schema validator.
