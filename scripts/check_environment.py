"""Check prerequisites (Linux, root, ip/tc/tcpdump, netem support).  Use --cleanup to remove stale namespaces."""
import _bootstrap  # noqa: F401  (adds repo root to sys.path)

import argparse
import json
import sys

from experiment import environment_check
from experiment.network import cleanup_stale
from experiment.process import Executor


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--openssl", default="openssl", help="OpenSSL binary Person 2 will use")
    ap.add_argument("--json", action="store_true", help="print results as JSON")
    ap.add_argument("--cleanup", action="store_true", help="delete leftover fltrace-* namespaces and exit")
    args = ap.parse_args()

    if args.cleanup:
        removed = cleanup_stale(Executor(verbose=True))
        print(f"removed {len(removed)} stale namespace(s): {removed}")
        return 0

    results = environment_check.run_checks(openssl_bin=args.openssl)
    if args.json:
        print(json.dumps(environment_check.as_dicts(results), indent=2))
    else:
        print(environment_check.format_report(results))
    return 1 if environment_check.required_failures(results) else 0


if __name__ == "__main__":
    sys.exit(main())
