# experiment/ (Person 1)

Experiment configuration, matrix generation, per-run virtual network, packet capture, orchestration.

## Run it

```bash
python -m pytest -q                                   # no root needed
python scripts/check_environment.py                   # Linux + root: checks ip/tc/tcpdump/netem
python scripts/run_matrix.py --matrix configs/primary_matrix.yaml --dry-run --limit 2
sudo python scripts/run_one.py --key-exchange X25519 --mode direct --loss 0
sudo python scripts/run_matrix.py --matrix configs/primary_matrix.yaml --repeats 5
```

## Topology (fresh namespaces per run)

client ns (`c0`) <-> router ns (netem on both egress interfaces) <-> server ns (`s0`).
tcpdump runs on `c0` and `s0`, so a dropped packet appears in the sender's PCAP and is missing in the
receiver's PCAP. `loss_rate_percent` is applied independently per direction for `both`.
RTT is split: `rtt_ms/2` delay on each router egress.

## Contract additions for Person 2 (propose in docs/INTERFACES.md)

`execute_handshake(run_config, output_dir)` receives `run_config["network"]`:

```json
{"mode": "netns", "client_ns": "...", "server_ns": "...", "client_ip": "10.200.1.1",
 "server_ip": "10.200.2.1", "server_port": 4433}
```
Launch client/server with `ip netns exec <ns> ...`, bind the server to `server_ip:server_port`, and write
`client.log`, `server.log`, `tls.keys` into `output_dir` (fixed names). `mode: "none"` means run on localhost.
Also available: `run_config["handshake_timeout_s"]`. Return the dict from the plan; `handshake_completed`
and `validation_passed` are required.

## Manifest status

`completed` (executed; TLS outcome, including a failed handshake, is in `tls_validation`), `error`
(infrastructure/adapter/capture problem, not usable data), `interrupted`, `running` (crash leftover).

Leftover namespaces after a hard crash: `sudo python scripts/check_environment.py --cleanup`.
