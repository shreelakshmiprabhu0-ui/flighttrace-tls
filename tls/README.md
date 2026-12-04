# Person 2 – TLS 1.3 Setup and Handshake Validation

> **Environment note:** The environment table below records the earlier TLS-module
> development setup. It is not a claim about the environment used for the final
> FlightTrace campaign. For final research results, use the OpenSSL/provider and
> Python version fields recorded in each run's `run_manifest.json`.


## 1. Overview

This module implements the Person 2 workstream of the TLS Flight-Level TCP Loss-Recovery project.

The main objective is to configure and validate TLS 1.3 connections using classical and post-quantum hybrid key exchange groups.

The module launches local TLS clients and servers, executes different handshake profiles, captures handshake logs, generates TLS key-log files, and validates the negotiated TLS configuration.

## 2. Responsibilities

The Person 2 module covers the following tasks:

- Identify and document the OpenSSL build and provider configuration.
- Verify support for classical and hybrid TLS groups.
- Configure TLS 1.3 client and server connections.
- Implement four TLS handshake profiles.
- Generate and configure local certificates.
- Capture client and server handshake logs.
- Generate TLS key-log files for packet decryption.
- Identify the negotiated TLS group.
- Detect whether a HelloRetryRequest (HRR) occurred.
- Validate whether the requested TLS configuration was achieved.
- Provide structured results for integration with the other project modules.

## 3. Tested Environment

The module was developed and tested using the following environment:

| Component | Tested configuration |
|---|---|
| Operating system | Ubuntu on Windows Subsystem for Linux (WSL) |
| OpenSSL version | OpenSSL 3.5.5 |
| OpenSSL provider | Default Provider 3.5.5 |
| Python version | Python 3.14.4 |
| TLS protocol | TLS 1.3 |
| Classical group | X25519 |
| Hybrid group | X25519MLKEM768 |

### OpenSSL capabilities

The installed OpenSSL build supports TLS 1.3 and the following relevant groups:

- X25519
- X25519MLKEM768
- MLKEM512
- MLKEM768
- MLKEM1024
- SecP256r1MLKEM768
- SecP384r1MLKEM1024

The Default Provider was confirmed to be active.

The following commands can be used to inspect the environment:

```bash
openssl version -a
openssl list -providers -verbose
openssl list -tls-groups
openssl s_client -help
openssl s_server -help
python3 --version
```

The OpenSSL version, provider information, and supported capabilities are recorded in the generated capability report.

## 4. Project Directory Structure

The Person 2 module uses the following structure:

```text
person2_tls_module/
│
├── main.py
├── requirements.txt
│
├── tls/
│   ├── __init__.py
│   ├── adapter.py
│   ├── commands.py
│   ├── profiles.py
│   ├── validation.py
│   ├── certificates.py
│   ├── version_info.py
│   └── README.md
│
├── tests/
│
└── data/
    └── raw/
        ├── person2_C1/
        ├── person2_C2/
        ├── person2_C3/
        └── person2_C4/
```

### Description of important files

| File | Purpose |
|---|---|
| `main.py` | Runs one or all TLS profiles. |
| `adapter.py` | Starts the TLS client and server and collects results. |
| `commands.py` | Builds OpenSSL client and server commands. |
| `profiles.py` | Defines the four TLS handshake profiles. |
| `validation.py` | Checks negotiated group, handshake completion, and HRR evidence. |
| `certificates.py` | Generates local TLS certificates. |
| `version_info.py` | Collects OpenSSL version and capability information. |
| `requirements.txt` | Lists Python dependencies. |

## 5. TLS Handshake Profiles

Four TLS 1.3 profiles are implemented.

| Profile | Key exchange group | Handshake type |
|---|---|---|
| C1 | X25519 | Direct handshake |
| C2 | X25519 | Forced-HRR handshake |
| C3 | X25519MLKEM768 | Direct handshake |
| C4 | X25519MLKEM768 | Forced-HRR handshake |

### C1 – X25519 Direct Handshake

- Uses the classical X25519 key exchange group.
- Establishes a TLS 1.3 connection directly.
- Does not expect a HelloRetryRequest.
- Validates that the negotiated group is X25519.

### C2 – X25519 Forced-HRR Handshake

- Uses the classical X25519 key exchange group.
- Configures the client and server to encourage a HelloRetryRequest.
- Expects the server to request another ClientHello.
- Validates the HRR evidence and the final negotiated group.

### C3 – X25519MLKEM768 Direct Handshake

- Uses the hybrid X25519MLKEM768 key exchange group.
- Establishes a TLS 1.3 connection directly.
- Does not expect a HelloRetryRequest.
- Validates that the negotiated group is X25519MLKEM768.

### C4 – X25519MLKEM768 Forced-HRR Handshake

- Uses the hybrid X25519MLKEM768 key exchange group.
- Configures the client and server to encourage a HelloRetryRequest.
- Expects the server to request a second ClientHello.
- Validates HRR evidence and the final negotiated group.

**Important:** The actual key-share sequence for forced-HRR profiles must be confirmed using packet captures. A successful TLS connection alone does not prove that the intended HRR sequence occurred.

## 6. Forced-HRR Configuration

For C2 and C4, the module uses client and server group configurations intended to trigger a HelloRetryRequest.

The client advertises multiple groups, while the server is restricted to the target group.

The expected handshake sequence is:

```text
Client                         Server
  |                               |
  |-------- ClientHello 1 -------->|
  |                               |
  |<------- HelloRetryRequest ----|
  |                               |
  |-------- ClientHello 2 -------->|
  |                               |
  |<------- ServerHello ----------|
  |                               |
  |<------- TLS Handshake --------|
  |                               |
  |-------- Finished ------------>|
  |                               |
  |<------- Finished -------------|
  |                               |
  |       TLS Connection           |
```

The OpenSSL command-line group configuration is implementation- and version-dependent. Therefore, the module does not assume that the requested command automatically guarantees HRR.

The validation module checks for HRR evidence in the handshake logs. Packet captures are required to confirm the actual ClientHello, HRR, and second ClientHello sequence.

## 7. Certificate Generation and Local Trust

The module uses locally generated self-signed certificates for testing TLS connections.

The certificate files are:

- `server.crt` – server certificate.
- `server.key` – server private key.

Example certificate-generation command:

```bash
openssl req -x509 -newkey rsa:2048 \
  -keyout server.key \
  -out server.crt \
  -days 365 \
  -nodes \
  -subj "/CN=localhost" \
  -addext "subjectAltName=DNS:localhost,IP:127.0.0.1"
```

The TLS client trusts the local server certificate using the OpenSSL `-CAfile` option.

Example:

```bash
openssl s_client \
  -connect 127.0.0.1:4433 \
  -tls1_3 \
  -CAfile server.crt \
  -verify_return_error
```

These certificates are intended for isolated local testing only.

Private keys must never be committed to GitHub or shared publicly.

## 8. Running the Module

### Requirements

- Python 3.10 or later.
- OpenSSL 3.x with TLS 1.3 support.
- OpenSSL support for X25519.
- OpenSSL support for X25519MLKEM768 for hybrid profiles.
- An isolated local testing environment.

No third-party Python package is required by the TLS module itself.

### Activate the Python virtual environment

```bash
source linux_venv/bin/activate
```

### Run one profile

From the project root:

```bash
python main.py --profile C1
```

Other profiles:

```bash
python main.py --profile C2
python main.py --profile C3
python main.py --profile C4
```

### Run all four profiles

```bash
python main.py --profile all
```

### Specify an output directory

```bash
python main.py --profile all --output data/raw
```

The module creates separate output directories for each profile.

## 9. Validation Mechanism

The `validation.py` module checks whether the requested TLS configuration was actually achieved.

The validation process checks:

1. Whether the TLS server started successfully.
2. Whether the TLS handshake completed.
3. Whether the client process exited successfully.
4. Whether the negotiated TLS group was identified.
5. Whether the negotiated group matches the expected group.
6. Whether HRR evidence matches the expected profile.
7. Whether two ClientHello messages were observed for HRR profiles.

The validation result is marked as passed only when all required checks succeed.

### Negotiated group validation

The module extracts the negotiated group from available OpenSSL handshake output.

Examples of expected groups:

- C1: X25519
- C2: X25519
- C3: X25519MLKEM768
- C4: X25519MLKEM768

### HRR validation

The module checks for the TLS 1.3 HelloRetryRequest marker in the handshake logs.

It also counts ClientHello messages where the OpenSSL output format makes them identifiable.

For final experimental confirmation, packet captures must be inspected.

### Validation limitation

OpenSSL output formats may vary between builds. If the negotiated group or handshake evidence cannot be identified, validation must fail rather than assume a