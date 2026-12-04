# FlightTrace TLS — Experimental Results

This directory contains the refreshed, publication-oriented results generated
from the existing experimental datasets.

## Final Results

The `final/` directory contains the consolidated results package:

- `results.csv` and `results.json` — per-run results
- `run_inventory.csv` — run inclusion and exclusion inventory
- `condition_summary.csv` and `condition_summary.md` — condition-level summaries
- `comparisons.csv` and `comparisons.md` — exploratory statistical comparisons
- `results_report.md` — consolidated research results and limitations
- `plots/` — generated result visualizations
- `supplementary/` — aggregate TLS/TCP analysis summaries and inventories

### TLS Batch Inventory

The `tls_analysis_batch_stage_inventory.csv` file records separate
processing stages for each run:

- `accepted` — passed the initial eligibility checks.
- `excluded` — failed the initial eligibility checks.
- `analyzed` — supplementary TLS analysis completed successfully.
- `failed` — accepted, but supplementary TLS analysis failed.

Accepted runs have an additional `analyzed` or `failed` record.
Excluded runs have only an `excluded` record. Therefore, the inventory
contains 241 stage records representing 121 unique runs.

The stage counts should not be interpreted as unique experiment counts.

## Dataset Summary

- Discovered runs: 121
- Accepted runs: 120
- Primary runs: 80
- Directional runs: 40
- Excluded runs: 1
- TLS batch analysis successes: 118
- TLS batch analysis failures: 2
- TCP batch analysis successes: 120
- TCP batch analysis failures: 0

The two TLS analysis failures are supplementary dissection failures and should
not be confused with failures of the original TLS handshake validation.

## Interpretation and Limitations

- Each experimental condition has five repetitions.
- The results are exploratory and should not be treated as definitive
  statistical evidence.
- Configured packet-loss rates represent experimental impairment settings;
  they are not measurements of realized packet loss at the receiver.
- Handshake latency was not measured. No latency statistics are reported.
- Retransmission and duplicate-ACK values are packet-analysis candidates,
  not definitive proof of loss attribution.
- Packet captures alone do not establish RACK, TLP, or RTO attribution.
- Supplementary TShark dissection exceptions do not automatically invalidate
  the original TLS validation results.

## Reproducibility

The results were regenerated from the existing datasets using the repository's
analysis and reporting code. The original experimental evidence and original
results directory were preserved separately.

See the main repository README and the research documentation for methodology,
execution instructions, and further limitations.
