"""Ping-based test-bed quality gate (discards warm-up pings)."""
import argparse, json, re, statistics, subprocess, sys


def ping_quality(ns, target="10.200.2.1", count=100, interval=0.05,
                 warmup=3, max_ms=60.0, max_sd_ms=2.5):
    cmd = ["ping", "-c", str(count), "-i", str(interval), target]
    if ns:
        cmd = ["ip", "netns", "exec", ns, *cmd]
    out = subprocess.run(cmd, capture_output=True, text=True, check=False).stdout
    rtts = [float(x) for x in re.findall(r"time=([\d.]+)", out)][warmup:]
    result = {"warmup_pings_discarded": warmup, "samples": len(rtts),
              "max_allowed_ms": max_ms, "max_sd_allowed_ms": max_sd_ms}
    if len(rtts) < count // 2:
        result.update(passed=False, reason="too few replies")
        return result
    m, sd = max(rtts), statistics.pstdev(rtts)
    result.update(passed=(m < max_ms and sd < max_sd_ms),
                  ping_avg_ms=round(statistics.mean(rtts), 3),
                  ping_max_ms=m, ping_sd_ms=round(sd, 3))
    return result


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--ns", default=None)
    ap.add_argument("--target", default="10.200.2.1")
    a = ap.parse_args()
    r = ping_quality(a.ns, a.target)
    print(json.dumps(r, indent=2))
    sys.exit(0 if r["passed"] else 1)
