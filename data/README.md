# Experimental Data and Evidence

This directory contains the datasets and evidence used by FlightTrace TLS.

## Dataset Organization

| Directory | Purpose |
|---|---|
| `raw/` | Pilot and preliminary experimental data |
| `final_primary/` | Final primary experimental runs |
| `final_directional/` | Final directional experimental runs |
| `final_primary_check/` | Primary dataset validation/check runs |
| `final_validation/` | Validation evidence |
| `validator_check/` | Validator verification evidence |
| `tls_analysis/` | Supplementary TLS/TShark batch analysis |
| `tcp_analysis_batch/` | TCP packet-analysis batch inventory and summary |

Individual run directories may contain configuration files, run manifests,
TLS validation results, client/server logs, packet captures, and packet-analysis
outputs.

## Evidence Preservation

The original experimental evidence is retained separately from the
publication-oriented results in `outputs/final/`.

The refreshed results were generated from the existing datasets. The original
evidence directories and original `outputs/final_results/` were preserved.

## Sensitive Evidence and Publication Policy

Raw packet captures and TLS key logs are intentionally not included in the
public results package.

TLS key logs can enable decryption of captured TLS sessions. Packet captures
may contain network metadata or other sensitive information. Private keys,
credentials, certificates containing non-public information, and machine-
specific logs must be reviewed before any external distribution.

Do not publish raw evidence archives or key-log files without an explicit
security and privacy review.

## Reproducibility

The repository's experiment, analysis, and reporting code documents how the
datasets are processed. The aggregate inventories and summaries accompanying
the final results provide run-level inclusion status and analysis counts
without exposing local run-directory paths.

The raw evidence should be retained in a controlled local or institutional
storage location and backed up independently.
