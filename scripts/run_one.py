"""Execute a single run.  Example:

    sudo python scripts/run_one.py --settings configs/experiment.yaml \
        --key-exchange X25519MLKEM768 --mode forced_hrr --loss 3 --dry-run
"""
import _bootstrap  # noqa: F401

import argparse
import sys

from experiment.config import ConfigError, load_settings
from experiment.matrix import CONFIG_IDS, Cell, expand_runs
from experiment.runner import execute_run


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--settings", default="configs/experiment.yaml")
    ap.add_argument("--key-exchange", default="X25519", choices=["X25519", "X25519MLKEM768"])
    ap.add_argument("--mode", default="direct", choices=["direct", "forced_hrr"])
    ap.add_argument("--loss", type=float, default=0.0, help="loss percent")
    ap.add_argument("--direction", default="both", choices=["both", "client_to_server", "server_to_client"])
    ap.add_argument("--experiment-id", default=None)
    ap.add_argument("--repeat-index", type=int, default=1)
    ap.add_argument("--output-root", default=None)
    ap.add_argument("--dry-run", action="store_true", help="print planned commands; execute nothing")
    args = ap.parse_args()

    try:
        settings = load_settings(args.settings)
        cell = Cell(CONFIG_IDS[(args.key_exchange, args.mode)], args.key_exchange, args.mode, args.loss, args.direction)
        runs = expand_runs([cell], settings, experiment_id=args.experiment_id, repeats=args.repeat_index)
        rc = next(r for r in runs if r["repeat_index"] == args.repeat_index)
        manifest = execute_run(rc, settings, args.output_root or settings.output_root,
                               dry_run=args.dry_run)
    except ConfigError as exc:
        print(f"config error: {exc}", file=sys.stderr)
        return 2
    print(f"status={manifest['status']} run_id={manifest['run_id']}")
    return 0 if manifest["status"] in ("completed", "dry_run") else 1


if __name__ == "__main__":
    sys.exit(main())
