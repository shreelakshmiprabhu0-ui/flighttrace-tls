"""Verify that tc netem loss is applied, and in the intended direction.  Needs root (Linux).

For each loss_direction it builds the real per-run network, sends UDP datagrams client->server
and server->client, and compares measured loss with the configured loss.

    sudo .venv/bin/python scripts/verify_netem.py --loss 5 --packets 2000
"""
import _bootstrap  # noqa: F401

import argparse
import math
import subprocess
import sys
import time

from experiment.network import NetworkEnvironment
from experiment.process import Executor, is_root

RECEIVER = """
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind((sys.argv[1], int(sys.argv[2])))
s.settimeout(float(sys.argv[3]))
n = 0
try:
    while True:
        s.recv(2048)
        n += 1
except socket.timeout:
    pass
print(n)
"""

SENDER = """
import socket, sys, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
for _ in range(int(sys.argv[3])):
    s.sendto(b"x" * 100, (sys.argv[1], int(sys.argv[2])))
    time.sleep(0.002)
"""


def ns_python(ns, code, *args):
    return ["ip", "netns", "exec", ns, sys.executable, "-c", code, *map(str, args)]


def measure(send_ns, recv_ns, recv_ip, packets, port=5201, idle_s=1.5):
    """Datagrams sent from send_ns to recv_ip (inside recv_ns); returns number received."""
    rx = subprocess.Popen(ns_python(recv_ns, RECEIVER, recv_ip, port, idle_s),
                          stdout=subprocess.PIPE, text=True)
    time.sleep(0.7)  # receiver must be bound before sending
    subprocess.run(ns_python(send_ns, SENDER, recv_ip, port, packets), check=True)
    out, _ = rx.communicate(timeout=packets * 0.01 + idle_s + 10)
    return int(out.strip() or 0)


def judge(lost, packets, loss_percent):
    """PASS if lost packets are within 4 binomial standard deviations of the expectation."""
    p = loss_percent / 100.0
    expected = packets * p
    if p == 0:
        return lost == 0, expected, 0.0
    sigma = math.sqrt(packets * p * (1 - p))
    return abs(lost - expected) <= 4 * sigma + 1, expected, sigma


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--loss", type=float, default=5.0, help="loss percent to apply (default 5)")
    ap.add_argument("--packets", type=int, default=2000)
    ap.add_argument("--rtt-ms", type=float, default=50)
    args = ap.parse_args()

    if not is_root():
        print("run with sudo (needs root for network namespaces)", file=sys.stderr)
        return 2

    all_ok = True
    for direction in ("both", "client_to_server", "server_to_client"):
        rc = {
            "run_id": f"verify-{direction}-{int(time.time())}",
            "loss_rate_percent": args.loss, "loss_direction": direction,
            "rtt_ms": args.rtt_ms, "mtu_bytes": 1500, "mss_bytes": 1460, "queue_limit_packets": 1000,
        }
        want = {"client_to_server": args.loss if direction in ("both", "client_to_server") else 0.0,
                "server_to_client": args.loss if direction in ("both", "server_to_client") else 0.0}
        env = NetworkEnvironment(Executor(), rc)
        print(f"\n== loss_direction={direction}  configured loss: {want}")
        try:
            env.setup()
            t = env.topo
            got = {
                "client_to_server": measure(t.ns_client, t.ns_server, t.server_ip, args.packets),
                "server_to_client": measure(t.ns_server, t.ns_client, t.client_ip, args.packets),
            }
            for way in ("client_to_server", "server_to_client"):
                lost = args.packets - got[way]
                ok, expected, sigma = judge(lost, args.packets, want[way])
                all_ok &= ok
                print(f"  {way:<17} sent={args.packets} received={got[way]} lost={lost} "
                      f"({100 * lost / args.packets:.2f}%)  expected~{expected:.0f} +/-{4 * sigma:.0f}  "
                      f"{'PASS' if ok else 'FAIL'}")
        finally:
            env.teardown()

    print("\nRESULT:", "PASS - loss and direction behave as configured" if all_ok else "FAIL - see above")
    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(main())
