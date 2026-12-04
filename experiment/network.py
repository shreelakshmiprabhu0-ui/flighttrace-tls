"""Per-run virtual network: client-ns <-> router-ns <-> server-ns, impairment via tc netem.

Why a router namespace?
    Linux outgoing taps (tcpdump) see a packet *after* the egress qdisc. If netem sat on
    the sender's own interface, the sender's capture would never show the packets netem
    dropped. With impairment on the *router's* egress interfaces, the client and server
    captures show exactly what each endpoint sent and received, so a dropped packet is
    visible in the sender's PCAP and missing in the receiver's PCAP.

Topology (fresh namespaces for every run, so TCP metrics caches never leak between runs):

    client ns                router ns                  server ns
    c0 10.200.1.1/24 <-----> rc 10.200.1.254           rs 10.200.2.254 <-----> s0 10.200.2.1/24
                                  (netem: server->client)  (netem: client->server)

Loss semantics:
    loss_direction == "both"              -> loss_rate_percent in each direction independently
    loss_direction == "client_to_server"  -> loss only on router->server egress
    loss_direction == "server_to_client"  -> loss only on router->client egress
Delay: rtt_ms / 2 applied on each router egress, so the base RTT is rtt_ms.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Any, Dict, List

from .process import CommandError, Executor

NS_PREFIX = "fltrace-"

TCP_SYSCTLS = (
    "tcp_congestion_control",
    "tcp_sack",
    "tcp_timestamps",
    "tcp_early_retrans",
    "tcp_recovery",
    "tcp_frto",
    "tcp_reordering",
    "tcp_ecn",
    "tcp_slow_start_after_idle",
    "tcp_no_metrics_save",
    "tcp_retries2",
    "tcp_syn_retries",
    "tcp_synack_retries",
    "tcp_rmem",
    "tcp_wmem",
)


class NetworkError(RuntimeError):
    pass


@dataclass(frozen=True)
class Topology:
    ns_client: str
    ns_router: str
    ns_server: str
    if_client: str  # client end (client ns)
    if_router_c: str  # router end facing client
    if_router_s: str  # router end facing server
    if_server: str  # server end (server ns)
    client_ip: str = "10.200.1.1"
    router_c_ip: str = "10.200.1.254"
    router_s_ip: str = "10.200.2.254"
    server_ip: str = "10.200.2.1"

    @staticmethod
    def for_run(run_id: str) -> "Topology":
        short = hashlib.sha1(run_id.encode()).hexdigest()[:6]
        return Topology(
            ns_client=f"{NS_PREFIX}{short}-c",
            ns_router=f"{NS_PREFIX}{short}-r",
            ns_server=f"{NS_PREFIX}{short}-s",
            if_client=f"fl{short}c0",
            if_router_c=f"fl{short}rc",
            if_router_s=f"fl{short}rs",
            if_server=f"fl{short}s0",
        )


def netns_exec(ns: str, cmd: List[str]) -> List[str]:
    return ["ip", "netns", "exec", ns, *map(str, cmd)]


def directional_loss(loss_percent: float, direction: str) -> Dict[str, float]:
    c2s = loss_percent if direction in ("both", "client_to_server") else 0.0
    s2c = loss_percent if direction in ("both", "server_to_client") else 0.0
    return {"client_to_server": float(c2s), "server_to_client": float(s2c)}


def netem_args(delay_ms: float, loss_percent: float, limit: int) -> List[str]:
    args = ["netem", "delay", f"{delay_ms:g}ms", "limit", str(limit)]
    if loss_percent > 0:
        args += ["loss", "random", f"{loss_percent:g}%"]
    return args


class NetworkEnvironment:
    """Creates, impairs, and always tears down the per-run network."""

    def __init__(
        self,
        executor: Executor,
        run_config: Dict[str, Any],
        disable_offloads: bool = True,
    ):
        self.ex = executor
        self.rc = run_config
        self.topo = Topology.for_run(run_config["run_id"])
        self.disable_offloads = disable_offloads
        self.loss = directional_loss(
            float(run_config["loss_rate_percent"]),
            run_config["loss_direction"],
        )
        self.delay_ms = float(run_config["rtt_ms"]) / 2.0
        self.limit = int(run_config.get("queue_limit_packets", 1000))
        self.mtu = int(run_config["mtu_bytes"])
        self.mss = int(run_config["mss_bytes"])
        self.warnings: List[str] = []
        self.offload_state: Dict[str, str] = {}
        self._created = False

    # ------------------------------------------------------------------ setup
    def setup(self, apply_impairment: bool = True) -> None:
        self._created = True
        try:
            self._create_topology()
            self._configure_addresses_and_routes()

            if self.disable_offloads:
                self._disable_offloads()

            self._check_connectivity()

            if apply_impairment:
                self._apply_netem()

        except BaseException:
            self.teardown()
            raise

    def apply_impairment(self) -> None:
        """Apply configured network delay and packet loss."""
        self._apply_netem()

    def _ip(self, *args: Any, ns: str | None = None, check: bool = True):
        cmd = ["ip", *map(str, args)]
        if ns:
            cmd = netns_exec(ns, cmd)
        return self.ex.run(cmd, check=check)

    def _create_topology(self) -> None:
        t = self.topo

        for ns in (t.ns_client, t.ns_router, t.ns_server):
            self._ip("netns", "add", ns)

        # Create each veth pair directly inside its target namespaces (no stray root-ns links).
        self._ip(
            "link", "add", t.if_client, "netns", t.ns_client, "type", "veth",
            "peer", "name", t.if_router_c, "netns", t.ns_router,
        )
        self._ip(
            "link", "add", t.if_server, "netns", t.ns_server, "type", "veth",
            "peer", "name", t.if_router_s, "netns", t.ns_router,
        )

    def _configure_addresses_and_routes(self) -> None:
        t = self.topo

        plan = [
            (t.ns_client, t.if_client, f"{t.client_ip}/24"),
            (t.ns_router, t.if_router_c, f"{t.router_c_ip}/24"),
            (t.ns_router, t.if_router_s, f"{t.router_s_ip}/24"),
            (t.ns_server, t.if_server, f"{t.server_ip}/24"),
        ]

        for ns in (t.ns_client, t.ns_router, t.ns_server):
            self._ip("link", "set", "lo", "up", ns=ns)

        for ns, ifname, addr in plan:
            self._ip("addr", "add", addr, "dev", ifname, ns=ns)
            self._ip("link", "set", ifname, "mtu", self.mtu, "up", ns=ns)

        self.ex.run(
            netns_exec(
                t.ns_router,
                ["sysctl", "-q", "-w", "net.ipv4.ip_forward=1"],
            )
        )

        # advmss pins the MSS we advertise/use so it matches the recorded mss_bytes.
        self._ip(
            "route", "add", "10.200.2.0/24",
            "via", t.router_c_ip, "advmss", self.mss, ns=t.ns_client,
        )
        self._ip(
            "route", "add", "10.200.1.0/24",
            "via", t.router_s_ip, "advmss", self.mss, ns=t.ns_server,
        )

    def _disable_offloads(self) -> None:
        t = self.topo

        for ns, ifname in (
            (t.ns_client, t.if_client),
            (t.ns_router, t.if_router_c),
            (t.ns_router, t.if_router_s),
            (t.ns_server, t.if_server),
        ):
            res = self.ex.run(
                netns_exec(
                    ns,
                    ["ethtool", "-K", ifname, "gso", "off", "tso", "off",
                     "gro", "off", "lro", "off"],
                ),
                check=False,
            )

            if res.returncode == 127:
                self.warnings.append(
                    "ethtool not installed: offloads NOT disabled; segment counts may be distorted"
                )
                return

            if res.returncode != 0:
                self.warnings.append(
                    f"ethtool could not change offloads on {ifname}: {res.stderr.strip()}"
                )

    def _check_connectivity(self) -> None:
        t = self.topo

        res = self.ex.run(
            netns_exec(
                t.ns_client,
                ["ping", "-c", "1", "-W", "2", t.server_ip],
            ),
            check=False,
        )

        if res.returncode == 127:
            self.warnings.append(
                "ping not installed: connectivity not verified before impairment"
            )
        elif res.returncode != 0:
            raise NetworkError(
                f"client cannot reach server before impairment: {res.stderr or res.stdout}"
            )

    def _apply_netem(self) -> None:
        t = self.topo

        # client->server traffic leaves the router on if_router_s;
        # server->client traffic leaves on if_router_c.
        for ifname, direction in (
            (t.if_router_s, "client_to_server"),
            (t.if_router_c, "server_to_client"),
        ):
            args = netem_args(
                self.delay_ms,
                self.loss[direction],
                self.limit,
            )
            self.ex.run(
                netns_exec(
                    t.ns_router,
                    ["tc", "qdisc", "add", "dev", ifname, "root", *args],
                )
            )

    def reset_netem(self) -> None:
        """Delete and re-add the netem qdiscs so their counters restart at zero
        (used after the ping quality gate so netem_stats covers only the handshake)."""
        t = self.topo

        for ifname in (t.if_router_s, t.if_router_c):
            self.ex.run(
                netns_exec(
                    t.ns_router,
                    ["tc", "qdisc", "del", "dev", ifname, "root"],
                )
            )

        self._apply_netem()

    # --------------------------------------------------------------- evidence
    def netem_stats(self) -> Dict[str, str]:
        """Raw `tc -s qdisc` output per router interface (includes netem drop counters)."""
        t = self.topo
        out = {}

        for key, ifname in (
            ("client_to_server", t.if_router_s),
            ("server_to_client", t.if_router_c),
        ):
            res = self.ex.run(
                netns_exec(
                    t.ns_router,
                    ["tc", "-s", "qdisc", "show", "dev", ifname],
                ),
                check=False,
            )
            out[key] = res.stdout.strip()

        return out

    def tcp_settings_snapshot(self) -> Dict[str, Dict[str, str]]:
        t = self.topo
        snap: Dict[str, Dict[str, str]] = {}

        for label, ns in (
            ("client", t.ns_client),
            ("server", t.ns_server),
        ):
            vals = {}

            for key in TCP_SYSCTLS:
                res = self.ex.run(
                    netns_exec(ns, ["sysctl", "-n", f"net.ipv4.{key}"]),
                    check=False,
                )
                if res.returncode == 0 and res.stdout.strip():
                    vals[key] = res.stdout.strip()

            snap[label] = vals

        return snap

    def offload_report(self) -> Dict[str, str]:
        """Read offload state back from every interface in the four-link topology."""
        t = self.topo
        rep: Dict[str, str] = {}
        interfaces = (
            ("client", t.ns_client, t.if_client),
            ("router_to_client", t.ns_router, t.if_router_c),
            ("router_to_server", t.ns_router, t.if_router_s),
            ("server", t.ns_server, t.if_server),
        )
        supported = {
            "tcp-segmentation-offload",
            "generic-segmentation-offload",
            "generic-receive-offload",
            "large-receive-offload",
        }

        for label, ns, ifname in interfaces:
            res = self.ex.run(
                netns_exec(ns, ["ethtool", "-k", ifname]),
                check=False,
            )
            if res.returncode != 0:
                detail = res.stderr.strip() or res.stdout.strip() or "no diagnostic output"
                rep[label] = f"interface={ifname}; readback_unavailable rc={res.returncode}: {detail}"
                continue

            keep = [
                ln.strip()
                for ln in res.stdout.splitlines()
                if ln.split(":")[0].strip() in supported
            ]
            state = "; ".join(keep) if keep else "no supported offload fields returned"
            rep[label] = f"interface={ifname}; {state}"

        return rep

    def describe(self) -> Dict[str, Any]:
        t = self.topo

        return {
            "mode": "netns",
            "topology": {
                "client_ns": t.ns_client,
                "router_ns": t.ns_router,
                "server_ns": t.ns_server,
                "client_if": t.if_client,
                "server_if": t.if_server,
                "router_if_to_client": t.if_router_c,
                "router_if_to_server": t.if_router_s,
                "client_ip": t.client_ip,
                "server_ip": t.server_ip,
            },
            "impairment": {
                "tool": "tc netem",
                "placement": "router namespace egress interfaces",
                "loss_percent": self.loss,
                "delay_ms_each_direction": self.delay_ms,
                "rtt_ms": float(self.rc["rtt_ms"]),
                "queue_limit_packets": self.limit,
                "model": "random",
            },
            "mtu_bytes": self.mtu,
            "mss_bytes": self.mss,
            "offloads_disabled_requested": self.disable_offloads,
            "warnings": list(self.warnings),
        }

    def adapter_info(self) -> Dict[str, Any]:
        """What Person 2's adapter needs to launch client/server inside the namespaces."""
        t = self.topo

        return {
            "mode": "netns",
            "client_ns": t.ns_client,
            "server_ns": t.ns_server,
            "client_ip": t.client_ip,
            "server_ip": t.server_ip,
            "server_port": int(self.rc.get("server_port", 4433)),
        }

    # --------------------------------------------------------------- teardown
    def teardown(self) -> List[str]:
        """Delete all three namespaces (veth pairs go with them). Never raises."""
        errors: List[str] = []

        if not self._created:
            return errors

        t = self.topo

        for ns in (t.ns_client, t.ns_router, t.ns_server):
            try:
                res = self.ex.run(
                    ["ip", "netns", "del", ns],
                    check=False,
                )

                # rc!=0 is expected if setup failed before this namespace existed
                if (
                    res.returncode not in (0,)
                    and "No such file" not in res.stderr
                    and not self.ex.dry_run
                ):
                    errors.append(f"ip netns del {ns}: {res.stderr.strip()}")

            except Exception as exc:  # cleanup must not mask the original error
                errors.append(f"ip netns del {ns}: {exc}")

        self._created = False
        return errors

    def __enter__(self) -> "NetworkEnvironment":
        self.setup()
        return self

    def __exit__(self, *exc: Any) -> None:
        self.teardown()


def cleanup_stale(executor: Executor) -> List[str]:
    """Remove leftover namespaces from crashed runs (names start with NS_PREFIX)."""
    res = executor.run(["ip", "netns", "list"], check=False)
    removed = []

    for line in res.stdout.splitlines():
        name = line.split()[0] if line.split() else ""

        if name.startswith(NS_PREFIX):
            executor.run(["ip", "netns", "del", name], check=False)
            removed.append(name)

    return removed
