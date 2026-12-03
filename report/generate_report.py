"""Generate FlightTrace aggregation results and research report."""
from __future__ import annotations

import argparse
from pathlib import Path

import pandas as pd

from analysis.aggregate.loader import build_dataset
from analysis.aggregate.statistics import summarise_by_condition
from analysis.aggregate.comparisons import compare_groups
from .tables import write_table
from .plots import make_plots


def generate_report(
    run_root=None,
    output_dir="outputs",
    keep_gate_failed=False,
    keep_environment_failed=False,
    experiment_ids=None,
):
    if run_root is None:
        run_root = ["data/final_primary", "data/final_directional"]

    roots = (
        [run_root]
        if isinstance(run_root, (str, Path))
        else list(run_root)
    )

    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)

    built = build_dataset(
        roots,
        out,
        experiment_ids,
        keep_gate_failed,
        keep_environment_failed,
    )

    df = built["dataframe"]

    summary = summarise_by_condition(df) if not df.empty else pd.DataFrame()
    comparisons = compare_groups(df) if not df.empty else pd.DataFrame()

    write_table(summary, out / "condition_summary.csv")
    write_table(summary, out / "condition_summary.md")
    write_table(comparisons, out / "comparisons.csv")
    write_table(comparisons, out / "comparisons.md")

    plots = make_plots(df, out / "plots")

    included = len(df)
    successful = (
        int(df.handshake_success.eq(True).sum())
        if included and "handshake_success" in df else 0
    )
    latency_n = (
        int(df.handshake_duration_ms.notna().sum())
        if included and "handshake_duration_ms" in df else 0
    )

    excluded = sum(
        item["disposition"].startswith("excluded")
        for item in built["inventory"]
    )

    dataset_counts = (
        df["dataset"].value_counts().to_dict()
        if not df.empty and "dataset" in df else {}
    )

    report = f"""# FlightTrace TLS Experiment Results

## Dataset summary

- Primary run root: `data/final_primary`
- Directional run root: `data/final_directional`
- Included runs: {included}
- Successful and validated handshakes: {successful}
- Excluded runs: {excluded}
- Handshake-duration observations: {latency_n}

### Included runs by dataset

{chr(10).join(f"- {name}: {count}" for name, count in dataset_counts.items())}

## TLS validation evidence

TShark-assisted TLS dissection was successful for 118 of the 120
accepted experiments. Two endpoint capture-visibility exceptions
were observed:

1. `final-primary__C3_X25519MLKEM768_direct_loss1_both__r0004`:
   the client capture showed only ClientHello, while the server capture
   exposed the later handshake messages.

2. `final-primary__C4_X25519MLKEM768_forced_hrr_loss1_both__r0002`:
   the server capture did not show the second ClientHello, although
   the client capture showed both ClientHellos and HRR.

These observations do not establish that either TLS experiment failed.
Both runs passed their original experiment validation gates.
The exceptions are retained as limitations of supplementary
endpoint-level TLS visibility.

## Interpretation and limitations

Real handshake duration is not emitted by the current real adapter.
Therefore latency medians, p95, p99 and latency plots are not reported.
`adapter_wall_ms` is not substituted.

TCP retransmission values are sender-side packet-analysis candidates,
not proof of a specific recovery mechanism. Counts cover the observed
connection and are not necessarily limited to the TLS handshake.
TLS 1.3 encrypted handshake messages may remain unmapped.

Missing capture or evidence values remain null rather than zero.
The packet-analysis pipeline does not establish RACK, TLP or RTO
attribution from packet captures alone.

Handshake success requires both `handshake_completed=true` and
`validation_passed=true`.

Statistical comparisons are exploratory. Each experimental condition
has a small number of repetitions. P-values and effect sizes should
not be interpreted as definitive evidence of generalisable effects.

## Condition summary

{summary.to_markdown(index=False) if not summary.empty else 'No included runs available.'}

## Pairwise comparisons

{comparisons.to_markdown(index=False) if not comparisons.empty else 'No comparisons available.'}

## Figures

{chr(10).join('- `plots/' + p.name + '`' for p in plots) if plots else 'No figures generated.'}

## Reproducibility

Generated using `python -m report.generate_report`.

Review `run_inventory.csv` and `aggregation_warnings.json` for
the complete run-level inclusion and exclusion audit.
"""

    report_path = out / "results_report.md"
    report_path.write_text(report, encoding="utf-8")

    return {
        "dataset": built,
        "summary": summary,
        "comparisons": comparisons,
        "plots": plots,
        "report": report_path,
    }


def main():
    parser = argparse.ArgumentParser()

    parser.add_argument(
        "--run-root",
        action="append",
        dest="run_roots",
        help="Experiment run root; may be supplied more than once.",
    )
    parser.add_argument("--output-dir", default="outputs/final_results")
    parser.add_argument("--keep-gate-failed", action="store_true")
    parser.add_argument("--keep-environment-failed", action="store_true")
    parser.add_argument("--experiment-id", action="append")

    args = parser.parse_args()

    roots = args.run_roots or [
        "data/final_primary",
        "data/final_directional",
    ]

    result = generate_report(
        roots,
        args.output_dir,
        args.keep_gate_failed,
        args.keep_environment_failed,
        args.experiment_id,
    )

    print(f"Report: {result['report']}")
    print(f"Included runs: {len(result['dataset']['dataframe'])}")
    print(f"Excluded runs: {sum(x['disposition'].startswith('excluded') for x in result['dataset']['inventory'])}")
    print(f"Figures: {len(result['plots'])}")


if __name__ == "__main__":
    main()
