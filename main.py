"""Convenience script to run one or all Person 2 TLS profiles."""
import argparse
import json
from tls.adapter import execute_handshake

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--profile", choices=["C1", "C2", "C3", "C4", "all"], default="C1")
    parser.add_argument("--output", default="data/raw/person2")
    parser.add_argument("--openssl", default=None)
    args = parser.parse_args()

    profiles = ["C1", "C2", "C3", "C4"] if args.profile == "all" else [args.profile]
    for profile_id in profiles:
        config = {"profile_id": profile_id}
        if args.openssl:
            config["openssl_bin"] = args.openssl
        output_dir = f"{args.output}_{profile_id}" if len(profiles) > 1 else args.output
        result = execute_handshake(config, output_dir)
        print(json.dumps({
            "profile_id": profile_id,
            "handshake_completed": result.get("handshake_completed"),
            "validation_passed": result.get("validation_passed"),
            "negotiated_group": result.get("negotiated_group"),
            "hrr_observed": result.get("hrr_observed"),
            "errors": result.get("errors"),
            "output_dir": output_dir,
        }, indent=2))

if __name__ == "__main__":
    main()
