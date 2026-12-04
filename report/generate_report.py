"""Generate FlightTrace aggregation results and research report."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path

import pandas as pd

from analysis.aggregate.loader import build_dataset
from analysis.aggregate.statistics import summarise_by_condition
from analysis.aggregate.comparisons import compare_groups
from .tables import write_table, markdown_table
from .plots import make_plots


def _tshark_exception_lines(summary_path: Path, failed_records) -> list[str]:
    """Render endpoint-level supplementary visibility failures from per-run summaries."""
    lines = []
    if not isinstance(failed_records, list):
        return lines

    for record in failed_records:
        if not isinstance(record, dict) or not record.get("run_id"):
            continue
        run_id = str(record["run_id"])
        detail_path = summary_path.parent / run_id / "analysis_summary.json"
        try:
            detail = json.loads(detail_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            lines.append(f"- `{run_id}`: supplementary validation failed; per-run detail file is unavailable.")
            continue

        expected = detail.get("expected", {}) if isinstance(detail, dict) else {}
        observed = detail.get("observed", {}) if isinstance(detail, dict) else {}
        endpoint_validation = detail.get("endpoint_validation", {}) if isinstance(detail, dict) else {}
        if not isinstance(expected, dict):
            expected = {}
        if not isinstance(observed, dict):
            observed = {}
        if not isinstance(endpoint_validation, dict):
            endpoint_validation = {}
        endpoint_notes = []
        for endpoint in ("client", "server"):
            validation = endpoint_validation.get(endpoint, {}) if isinstance(endpoint_validation, dict) else {}
            if not isinstance(validation, dict) or validation.get("validation_passed") is not False:
                continue
            checks = validation.get("checks", {})
            endpoint_observed = observed.get(endpoint, {})
            if not isinstance(checks, dict):
                checks = {}
            if not isinstance(endpoint_observed, dict):
                endpoint_observed = {}
            failures = []
            if checks.get("tshark_execution_successful") is False:
                failures.append("TShark execution was unsuccessful")
            if checks.get("client_hello_count_matches") is False:
                failures.append(
                    f"observed {endpoint_observed.get('client_hello_count', 'unknown')} "
                    f"ClientHello message(s), expected {expected.get('client_hello_count', 'unknown')}"
                )
            if checks.get("hrr_matches_expected") is False:
                failures.append(
                    f"HRR observation was {endpoint_observed.get('hrr_observed', 'unknown')}, "
                    f"expected {expected.get('hrr_observed', 'unknown')}"
                )
            if checks.get("encrypted_handshake_messages_observed") is False:
                failures.append("no encrypted handshake messages were reported in this endpoint capture")
            if checks.get("finished_message_observed") is False:
                failures.append("Finished was not reported in this endpoint capture")
            if not failures:
                failures.append("endpoint validation failed; no specific failed check was recorded")
            endpoint_notes.append(f"{endpoint} capture: " + "; ".join(failures))

        if endpoint_notes:
            lines.append(f"- `{run_id}`: " + " ".join(endpoint_notes))
        else:
            lines.append(f"- `{run_id}`: supplementary validation failed; endpoint detail did not identify a failed check.")
    return lines


def generate_report(
    run_root=None,
    output_dir="outputs",
    keep_gate_failed=False,
    keep_environment_failed=False,
    experiment_ids=None,
    overwrite=False,
):
    if run_root is None:
        run_root = ["data/final_primary", "data/final_directional"]

    roots = (
        [run_root]
        if isinstance(run_root, (str, Path))
        else list(run_root)
    )
    root_paths = [Path(root).resolve() for root in roots]
    try:
        reference_parent = Path(
            os.path.commonpath([str(root.parent) for root in root_paths])
        )
    except (ValueError, OSError):
        reference_parent = None

    def display_path(path: str | Path) -> str:
        resolved = Path(path).resolve()
        if reference_parent is not None:
            try:
                return resolved.relative_to(reference_parent.parent).as_posix()
            except ValueError:
                pass
        return Path(path).name

    out = Path(output_dir).resolve()
    generated_paths = [
        out / name for name in (
            "results.csv", "results.json", "run_inventory.csv",
            "aggregation_warnings.json", "condition_summary.csv",
            "condition_summary.md", "comparisons.csv", "comparisons.md",
            "plots",
        )
    ]
    escaped_outputs = [path for path in generated_paths if out not in path.resolve().parents]
    if escaped_outputs:
        raise ValueError(
            "Report output path resolves outside the selected output directory: "
            + ", ".join(str(path) for path in escaped_outputs)
        )
    if out.exists() and any(out.iterdir()) and not overwrite:
        raise FileExistsError(
            f"Report output directory is not empty: {out}. Choose a new directory "
            "or pass overwrite=True."
        )
    out.mkdir(parents=True, exist_ok=True)

    built = build_dataset(
        roots,
        out,
        experiment_ids,
        keep_gate_failed,
        keep_environment_failed,
        overwrite=overwrite,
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

    root_lines = "\n".join(f"- `{display_path(root)}`" for root in roots)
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
        exception_lines = _tshark_exception_lines(candidate, failed_records)
        exception_section = (
            "\n\nEndpoint-level supplementary visibility/validation exceptions:\n\n"
            + "\n".join(exception_lines)
            if exception_lines else ""
        )
        tshark_section = (
            f"TShark batch summary: `{display_path(tshark_summary_path)}`\n\n"
            f"- Discovered: `{tshark_summary.get('discovered_runs', 'not reported')}`\n"
            f"- Accepted: `{tshark_summary.get('accepted_runs', 'not reported')}`\n"
            f"- Successfully analyzed: `{tshark_summary.get('successfully_analyzed_runs', 'not reported')}`\n"
            f"- Analysis failures: `{tshark_summary.get('analysis_failed_runs', 'not reported')}`\n"
            f"- Excluded: `{tshark_summary.get('excluded_runs', 'not reported')}`\n"
            f"- Accepted run IDs matching supplied inventory: `{len(matched_ids)} of {len(accepted_ids)}`\n"
            f"- Accepted run IDs absent from supplied inventory: `{len(unknown_ids)}`\n"
            f"- Analyzed run IDs represented in summary: `{len(analyzed_ids)}`\n"
            f"- Failed run IDs represented in summary: `{len(failed_ids)}`\n"
            f"{consistency_line}{exception_section}"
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
    parser.add_argument(
        "--overwrite",
        action="store_true",
        help="Allow replacement of files already present in the output directory.",
    )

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
        args.overwrite,
    )

    print(f"Report: {result['report']}")
    print(f"Included runs: {len(result['dataset']['dataframe'])}")
    print(f"Excluded runs: {sum(x['disposition'].startswith('excluded') for x in result['dataset']['inventory'])}")
    print(f"Figures: {len(result['plots'])}")


if __name__ == "__main__":
    main()
