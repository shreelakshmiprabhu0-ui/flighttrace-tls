"""Run a whole matrix (primary or directional).  Examples:

    python scripts/run_matrix.py --matrix configs/primary_matrix.yaml --dry-run --limit 3
    sudo python scripts/run_matrix.py --matrix configs/primary_matrix.yaml --repeats 5
"""
import _bootstrap  # noqa: F401

import argparse
import sys

from experiment.config import ConfigError, load_mapping, load_settings
from experiment.matrix import directional_cells, expand_runs, primary_cells
from experiment.runner import run_many


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--settings", default="configs/experiment.yaml")
    ap.add_argument("--matrix", default="configs/primary_matrix.yaml")
    ap.add_argument("--repeats", type=int, default=None, help="override repeats per cell")
    ap.add_argument("--experiment-id", default=None)
    ap.add_argument("--output-root", default=None)
    ap.add_argument("--limit", type=int, default=None, help="only the first N runs (after ordering)")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--no-resume", action="store_true", help="error if a run directory already exists")
    ap.add_argument("--stop-on-error", action="store_true")
    ap.add_argument("--no-preflight", action="store_true")
    args = ap.parse_args()

    try:
        settings = load_settings(args.settings)
        spec = load_mapping(args.matrix)
        kind = spec.get("kind", "primary")
        if kind == "primary":
            cells = primary_cells(spec)
        elif kind == "directional":
            cells = directional_cells(spec)
        else:
            raise ConfigError(f"unknown matrix kind {kind!r}")
        exp_id = args.experiment_id or (settings.experiment_id if kind == "primary" else f"{settings.experiment_id}-directional")
        runs = expand_runs(cells, settings, experiment_id=exp_id, repeats=args.repeats)
        if args.limit:
            runs = runs[: args.limit]
        print(f"{kind}: {len(cells)} cells x {args.repeats or settings.repeats} repeats = {len(runs)} runs")
        summary = run_many(runs, settings, args.output_root or settings.output_root,
                           dry_run=args.dry_run, resume=not args.no_resume,
                           stop_on_error=args.stop_on_error, preflight=not args.no_preflight)
    except ConfigError as exc:
        print(f"config error: {exc}", file=sys.stderr)
        return 2
    print("summary:", summary)
    return 0 if summary.get("error", 0) == 0 and summary.get("interrupted", 0) == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
