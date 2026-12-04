"""Generate FlightTrace aggregation results and research report."""
from __future__ import annotations

import argparse
import json
from pathlib import Path

import pandas as pd

from analysis.aggregate.loader import build_dataset
from analysis.aggregate.statistics import summarise_by_condition
from analysis.aggregate.comparisons import compare_groups
from .tables import write_table, markdown_table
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
    environment_overrides = sum(
        "environment_gate" in item.get("overrides", "").split("; ")
        for item in built["inventory"]
    )
    tls_overrides = sum(
        "tls_validation_gate" in item.get("overrides", "").split("; ")
        for item in built["inventory"]
    )

    dataset_counts = (
        df["dataset"].value_counts().to_dict()
        if not df.empty and "dataset" in df else {}
    )

    # Supplementary TShark evidence is read from the supplied data roots; never hardcode it.
    tshark_summary = None
    tshark_summary_path = None
    summary_candidates = sorted({
        Path(root).parent / "tls_analysis" / "batch_summary.json"
        for root in roots
    })
    existing_summaries = [candidate for candidate in summary_candidates if candidate.is_file()]
    if len(existing_summaries) == 1:
        candidate = existing_summaries[0]
        try:
            value = json.loads(candidate.read_text(encoding="utf-8"))
            if isinstance(value, dict):
                tshark_summary, tshark_summary_path = value, candidate
        except (OSError, json.JSONDecodeError):
            pass

    root_lines = "\n".join(f"- `{Path(root)}`" for root in roots)
    if tshark_summary is None:
        if len(existing_summaries) > 1:
            tshark_section = "Multiple TShark batch summaries were found for the supplied roots; no single summary was selected. TShark coverage is not asserted."
        else:
            tshark_section = "No valid TShark batch summary was found alongside the supplied run roots; TShark coverage is not asserted."
    else:
        inventory_ids = {str(item.get("run_id")) for item in built["inventory"]}
        accepted_records = tshark_summary.get("accepted", [])
        analyzed_records = tshark_summary.get("analyzed", [])
        failed_records = tshark_summary.get("failed", [])

        def record_ids(records):
            if not isinstance(records, list):
                return set()
            return {
                str(item.get("run_id")) for item in records
                if isinstance(item, dict) and item.get("run_id") is not None
            }

        accepted_ids = record_ids(accepted_records)
        analyzed_ids = record_ids(analyzed_records)
        failed_ids = record_ids(failed_records)
        matched_ids = accepted_ids & inventory_ids
        unknown_ids = accepted_ids - inventory_ids
        count_checks = []
        for field, records in (
            ("accepted_runs", accepted_records),
            ("successfully_analyzed_runs", analyzed_records),
            ("analysis_failed_runs", failed_records),
        ):
            declared = tshark_summary.get(field)
            if isinstance(records, list) and isinstance(declared, int) and declared != len(records):
                count_checks.append(f"{field}={declared} but list contains {len(records)}")
        consistency_line = (
            "- Summary count consistency: MISMATCH — " + "; ".join(count_checks)
            if count_checks else "- Summary count consistency: declared counts match record-list lengths"
        )
        tshark_section = (
            f"TShark batch summary: `{tshark_summary_path}`\n\n"
            f"- Discovered: `{tshark_summary.get('discovered_runs', 'not reported')}`\n"
            f"- Accepted: `{tshark_summary.get('accepted_runs', 'not reported')}`\n"
            f"- Successfully analyzed: `{tshark_summary.get('successfully_analyzed_runs', 'not reported')}`\n"
            f"- Analysis failures: `{tshark_summary.get('analysis_failed_runs', 'not reported')}`\n"
            f"- Excluded: `{tshark_summary.get('excluded_runs', 'not reported')}`\n"
            f"- Accepted run IDs matching supplied inventory: `{len(matched_ids)} of {len(accepted_ids)}`\n"
            f"- Accepted run IDs absent from supplied inventory: `{len(unknown_ids)}`\n"
            f"- Analyzed run IDs represented in summary: `{len(analyzed_ids)}`\n"
            f"- Failed run IDs represented in summary: `{len(failed_ids)}`\n"
            f"{consistency_line}"
        )

    report = f"""# FlightTrace TLS Experiment Results

## Dataset summary

### Supplied run roots

{root_lines}

- Included runs: {included}
- Successful and validated handshakes: {successful}
- Excluded candidate directories: {excluded}
- Handshake-duration observations: {latency_n}
- Environment-gate overrides used: {environment_overrides}
- TLS-validation overrides used: {tls_overrides}

### Included runs by dataset

{chr(10).join(f"- {name}: {count}" for name, count in dataset_counts.items())}

## Supplementary TShark evidence

{tshark_section}

TShark dissection success is separate from original experiment TLS validation.
It does not retroactively determine whether an experiment passed its original
validation gate. TShark failures and endpoint visibility exceptions must be
reviewed at run level and must not be counted as successful dissections.

## Interpretation and limitations

Real handshake duration is not emitted by the current real adapter.
Therefore latency medians, p95, p99 and latency plots are not reported.
`adapter_wall_ms` is not substituted.

TCP retransmission values are sender-side packet-analysis candidates,
not proof of a specific recovery mechanism. Counts cover the observed
connection and are not necessarily limited to the TLS handshake.
TLS 1.3 encrypted handshake messages may remain unmapped.

Missing capture or evidence values remain null rather than zero.
Runs included through explicit gate overrides are counted above and are not
part of the default accepted dataset unless the corresponding CLI option was used.
The packet-analysis pipeline does not establish RACK, TLP or RTO
attribution from packet captures alone.

Handshake success requires both `handshake_completed=true` and
`validation_passed=true`.

Statistical comparisons are exploratory. Each experimental condition
has a small number of repetitions. P-values and effect sizes should
not be interpreted as definitive evidence of generalisable effects.

## Condition summary

{markdown_table(summary) if not summary.empty else 'No included runs available.'}

## Pairwise comparisons

{markdown_table(comparisons) if not comparisons.empty else 'No comparisons available.'}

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
