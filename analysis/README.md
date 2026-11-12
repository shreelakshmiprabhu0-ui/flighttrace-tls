# Person 3 — Packet and TLS Flight Analysis

## Inputs and integration with Person 1 / Person 2

Run this module against **one run directory** created by `experiment/runner.py`.
The expected capture files are `client.pcap` and `server.pcap`. The analyser also
reads `run_manifest.json` to include run ID, experiment configuration, status,
and warnings.

Person 1's topology captures traffic at both endpoints. To avoid counting a
successfully delivered packet twice, the analyser uses the sender endpoint's
capture for each data direction:
- `client_to_server`: `client.pcap`
- `server_to_client`: `server.pcap`

This matches the capture placement documented in `experiment/capture.py`.

## Install

The repository's existing requirements are retained; Scapy is added for PCAP
parsing. From the repository root:

```bash
python -m pip install -r requirements.txt
```

## Run one experiment

```bash
python scripts/analyze_run.py data/raw/<RUN_ID>
```

Output is written to:

```text
data/raw/<RUN_ID>/packet_analysis.json
```

Or specify another path:

```bash
python scripts/analyze_run.py data/raw/<RUN_ID> --output outputs/packet_analysis.json
```

## Python API

```python
from analysis.packet.flight_mapping import analyse_capture

result = analyse_capture("data/raw/<RUN_ID>")
```

## Interpretation and limitations

- Retransmission candidates are identified by overlapping TCP payload sequence
  byte ranges within a sender-side capture.
- Duplicate ACKs are heuristic repeated ACK-only packets.
- The module does not attribute recovery to RACK, TLP, or RTO.
- Plaintext TLS handshake records are parsed. TLS 1.3 encrypted handshake
  messages require key-log-assisted Wireshark/TShark decoding.
- Mapping is a limited byte-range overlap with a parsed plaintext handshake
  message. It is not a claim that an entire TLS flight was retransmitted.
- TCP sequence wraparound and all out-of-order overlap corner cases need further
  validation against experiment PCAPs.

## Tests

```bash
python -m pytest -q tests/test_packet_analysis_helpers.py
```

## Person 4 contract

The JSON result contains `run_id`, `experiment`, `tcp`, `tls`, `mapping`,
`flows`, `warnings`, and `limitations`. Coordinate any schema changes with
Person 4 before merging.
