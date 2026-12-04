"""Ping-based baseline quality gate; warm-up probes are excluded by ICMP sequence."""
from __future__ import annotations

import argparse
import json
import math
import re
import statistics
import subprocess
import sys

_REPLY_RE = re.compile(r"icmp_seq=(\d+).*?time[=<]((?:\d+(?:\.\d+)?|\.\d+))")


def ping_quality(
    ns,
    target="10.200.2.1",
    count=100,
    interval=0.05,
    warmup=3,
    max_ms=60.0,
    max_sd_ms=2.5,
    min_reply_ratio=0.95,
):
    """Measure baseline reachability/latency before network impairment.

    Only unique, in-range ICMP sequence numbers after warm-up count as
    measurement replies. iputils ping exit status 1 is allowed when the
    configured reply-ratio threshold is met; status 2 or execution failures
    remain fatal. This makes the 95% policy effective rather than silently
    requiring 100% replies.
    """
    if isinstance(count, bool) or not isinstance(count, int) or count <= 0:
        raise ValueError("count must be a positive integer")
    if isinstance(warmup, bool) or not isinstance(warmup, int) or not 0 <= warmup < count:
        raise ValueError("warmup must be an integer >= 0 and less than count")
    if not math.isfinite(float(interval)) or interval <= 0:
        raise ValueError("interval must be finite and positive")
    if not math.isfinite(float(max_ms)) or max_ms <= 0:
        raise ValueError("max_ms must be finite and positive")
    if not math.isfinite(float(max_sd_ms)) or max_sd_ms <= 0:
        raise ValueError("max_sd_ms must be finite and positive")
    if not math.isfinite(float(min_reply_ratio)) or not 0 < min_reply_ratio <= 1:
        raise ValueError("min_reply_ratio must be in (0, 1]")

    cmd = ["ping", "-c", str(count), "-i", str(interval), target]
    if ns:
        cmd = ["ip", "netns", "exec", ns, *cmd]

    expected = count - warmup
    base = {
        "target": target,
        "probes_requested": count,
        "warmup_pings_discarded": warmup,
        "expected_measurement_samples": expected,
        "min_reply_ratio": min_reply_ratio,
        "max_allowed_ms": max_ms,
        "max_sd_allowed_ms": max_sd_ms,
    }
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            check=False,
            timeout=max(10, count * interval + 5),
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return {
            **base,
            "passed": False,
            "reason": f"ping_execution_failed:{type(exc).__name__}:{exc}",
        }

    output = (proc.stdout or "") + "\n" + (proc.stderr or "")
    replies: dict[int, float] = {}
    duplicate_sequences = 0
    out_of_range_sequences = 0
    for seq_text, rtt_text in _REPLY_RE.findall(output):
        seq = int(seq_text)
        if seq < 1 or seq > count:
            out_of_range_sequences += 1
            continue
        if seq <= warmup:
            continue
        if seq in replies:
            duplicate_sequences += 1
            continue
        replies[seq] = float(rtt_text)

    rtts = list(replies.values())
    samples = len(rtts)
    reply_ratio = samples / expected
    result = {
        **base,
        "samples": samples,
        "reply_ratio": round(reply_ratio, 4),
        "packet_loss_percent": round((1.0 - reply_ratio) * 100.0, 3),
        "ping_command_returncode": proc.returncode,
        "duplicate_reply_sequences": duplicate_sequences,
        "out_of_range_reply_sequences": out_of_range_sequences,
    }

    if not _REPLY_RE.search(output):
        return {**result, "passed": False, "reason": "sequence_numbered_replies_unavailable"}
    if out_of_range_sequences:
        return {**result, "passed": False, "reason": "out_of_range_icmp_sequence_numbers"}

    min_samples = math.ceil(expected * min_reply_ratio)
    if samples < min_samples:
        return {
            **result,
            "passed": False,
            "reason": f"insufficient_replies:{samples}/{expected};required_at_least:{min_samples}",
        }
    if proc.returncode not in (0, 1):
        return {**result, "passed": False, "reason": f"ping_command_returned_{proc.returncode}"}

    mean = statistics.mean(rtts)
    maximum = max(rtts)
    sd = statistics.pstdev(rtts)
    passed = maximum < max_ms and sd < max_sd_ms
    result.update({
        "passed": passed,
        "ping_avg_ms": round(mean, 3),
        "ping_max_ms": round(maximum, 3),
        "ping_sd_ms": round(sd, 3),
    })
    if not passed:
        result["reason"] = "latency_or_jitter_threshold_exceeded"
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--ns", default=None)
    parser.add_argument("--target", default="10.200.2.1")
    parser.add_argument("--count", type=int, default=100)
    parser.add_argument("--warmup", type=int, default=3)
    parser.add_argument("--min-reply-ratio", type=float, default=0.95)
    args = parser.parse_args()
    result = ping_quality(
        args.ns,
        args.target,
        count=args.count,
        warmup=args.warmup,
        min_reply_ratio=args.min_reply_ratio,
    )
    print(json.dumps(result, indent=2))
    sys.exit(0 if result["passed"] else 1)
