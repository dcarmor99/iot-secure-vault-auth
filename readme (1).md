# Practical Evaluation of a Secure Vault-Based Authentication Protocol for IoT

<!-- ![CI](https://github.com/dcarmor99/iot-secure-vault-auth/actions/workflows/ci.yml/badge.svg) -->
![Python](https://img.shields.io/badge/python-3.10%2B-blue)

Final project for **CPS and IoT Security** — Master's Degree in Cybersecurity, Università degli Studi di Padova.

* **Authors:** Daniel Carrasco Moreno ([@dcarmor99](https://github.com/dcarmor99)) & José Ignacio Rivera Sánchez ([@sournachos](https://github.com/sournachos))
* **Reference Paper:** T. Shah and S. Venkatesan, *"Authentication of IoT Device and IoT Server Using Secure Vaults,"* IEEE TrustCom/BigDataSE, 2018.

---

## Overview

This project implements and critically evaluates the lightweight mutual authentication protocol for resource-constrained IoT devices proposed by Shah & Venkatesan (2018). The scheme relies on a pre-shared **Secure Vault** of $n$ symmetric keys of $m$ bits each, dynamically rotated after every session via HMAC without additional key-exchange messages.

Beyond a multi-device client–server prototype in Python over TCP sockets, we:

1. **Benchmark performance** against two baselines from the paper — a *single rotating password* scheme and a *lightweight ECC (P-256)* approach — across vault sizes and key lengths.
2. **Audit security assumptions** using a configurable local TCP attack proxy (`passive`, `replay`, `bitflip`, `drop-last`, `m1-flood`), a direct comparison of unauthenticated `AES-CBC` vs. authenticated `AES-GCM`, and a bounded partial key-leakage analysis.

---

## Architecture & Protocol Summary

```text
+-------------------+       TCP (M1-M4, DATA, CLOSE)       +-------------------+
|  IoT Device(s)    | <========== [Attack Proxy] =========> |  Multi-Device     |
|  (Secure Vault)   |         4-byte len + UTF-8 JSON       |  IoT Server       |
+-------------------+                                       +-------------------+
```

* **Mutual Authentication (M1–M4):** Three-way challenge–response deriving temporary keys $k_1, k_2$ via XOR over $p = 4$ randomly selected vault indices, followed by session key establishment $t = t_1 \oplus t_2$.
* **Vault Rotation:** Upon session termination (`CLOSE`), both endpoints partition the current vault and update it with `HMAC-SHA256` keyed by the exchanged session data.
* **Configurable Cipher Mode:** Shared `cipher_mode` flag supporting `"cbc"` (unauthenticated AES-CBC + PKCS7, reflecting the specification gap in the paper) and `"gcm"` (AEAD hardening patch).

See [`docs/protocol_spec.md`](docs/protocol_spec.md) (in progress — shared contract between Block A and Block B) for the exact wire format and [`docs/scope.md`](docs/scope.md) (pending) for the detailed project plan.

---

## Experimental Setup & Scope

| Component | Configuration |
|---|---|
| **Parameter Sweep** | $n \in \{16, 64, 256\}$, $m \in \{128, 256\}$, fixed challenge size $p = 4$ ($p < n$), 100 repetitions per setting |
| **Baselines** | Single rotating password (3 AES ops) & lightweight ECC P-256 (`cryptography` library) |
| **Performance Metrics** | CPU execution time, wire overhead (bytes), and analytical state memory ($n \times m$ bits + session state) |
| **Attack Scenarios** | `passive` (eavesdropping), `replay`, `bitflip` (CBC malleability vs. GCM), `drop-last` (vault desynchronization), `m1-flood` (DoS: pending-challenge table growth & latency) |
| **Key-Leakage Analysis** | Bounded simulation injecting knowledge of $k_1$ or a subset of vault keys into the attacker script |

### Key Critical Evaluation Axes

* **Relative Ratios vs. Paper:** Because experiments run locally on Python/x86 rather than Arduino hardware, we compare relative performance ratios across the three schemes against the paper's Section VI.1 figures (Table 1 & Figure 3: $646.75\,\mu\text{J}$ for Secure Vault, $746.25\,\mu\text{J}$ for single rotating password, vs. higher ECC cost) and analyze the impact of AES-NI acceleration, Python overhead, and loopback TCP sockets.
* **Empirical Refutation of Weak Assumptions:**
  * *Perfectly reliable channel:* Dropping a single packet at session close (`drop-last`) desynchronizes HMAC vault rotation, causing a persistent lockout requiring physical reprovisioning.
  * *Claimed DoS immunity:* Flooding `M1` with a plaintext `DeviceID` forces database lookup, challenge generation $(C_1, r_1)$, and pending-state allocation on the server.
* **Specification Gaps & Hardening:** Evaluation of unspecified AES mode, IV/nonce handling, and missing ciphertext integrity in M3/M4 (comparing `AES-CBC` malleability against an `AES-GCM` patch), plus a critique of encrypted on-device vault storage without a hardware Root of Trust and the $m/n$ notation swap in Section VI.2 of the paper.

### Out of Scope

Physical side-channel measurement, full code implementation of every mitigation (only the AEAD `AES-GCM` patch is benchmarked; desynchronization recovery and `M1`-flood defenses are evaluated as design proposals), and physical microcontroller deployment.

---

## Repository Structure

```text
iot-secure-vault-auth/
├── .github/workflows/ci.yml        # Automated pytest workflow on push & PR (CI workflow pending)
├── docs/
│   ├── protocol_spec.md            # Shared M1–M4 wire specification
│   └── scope.md                    # Detailed scope & report page budget
├── src/secure_vault/
│   ├── common/                     # Shared: config, TCP framing, crypto wrappers
│   ├── core/                       # Block A: Secure Vault, multi-device server & client
│   ├── baselines/                  # Block A: Single rotating password & ECC P-256
│   ├── benchmarks/                 # Block A: Parameter sweep runner & plotting scripts
│   └── security/                   # Block B: TCP attack proxy, DoS/leakage tests & metrics
├── tests/                          # Unit and integration tests (pytest)
├── results/                        # Exported CSV datasets, plots, and attack logs
└── report/                         # Final LaTeX report workspace (<=10 pages)
```

*Note: Directories will be created as implementation progresses, and `__init__.py` / `.gitkeep` files will be added in the first commit of each block.*

---

## Installation & Quick Start

**Requirements:** Python 3.10 or higher.

> **Note:** `pyproject.toml` will be added shortly. For now, the required dependencies are `cryptography`, `pytest`, and `matplotlib`.

```bash
git clone https://github.com/dcarmor99/iot-secure-vault-auth.git
cd iot-secure-vault-auth

python -m venv .venv
# Linux / macOS:
source .venv/bin/activate
# Windows (Git Bash):
source .venv/Scripts/activate

pip install -e ".[dev]"
pytest -v
```

### Running Experiments

Status: entry points not yet implemented (planned for Block A).

*(Entry points are being implemented across Block A and Block B branches.)*

```bash
# Run parameter sweep benchmarks -> results/csv/
python -m secure_vault.benchmarks.run_benchmarks

# Generate comparative plots -> results/plots/
python -m secure_vault.benchmarks.plot_results
```

---

## Team Organization & Git Workflow

Both blocks develop in parallel against the shared contract in `src/secure_vault/common/` and `docs/protocol_spec.md`:

| Block | Owner | Modules |
|---|---|---|
| **Shared** | Daniel & José Ignacio | `common/` (`config.py`, `protocol.py`, `crypto_utils.py`, `cipher_mode`), `docs/protocol_spec.md` |
| **Block A** | Daniel Carrasco Moreno | `core/`, `baselines/`, `benchmarks/` |
| **Block B** | José Ignacio Rivera Sánchez | `security/` (proxy, attack scenarios, impact metrics) |

1. Keep `main` always passing `pytest` (CI workflow pending).
2. Work on feature branches (`feat/core-protocol`, `feat/baselines`, `feat/attack-proxy`, etc.) and merge via Pull Requests.
3. Update `docs/protocol_spec.md` whenever a shared message field changes.

---

## Reference

```bibtex
@inproceedings{shah2018authentication,
  author    = {Shah, Trusit and Venkatesan, S.},
  title     = {Authentication of IoT Device and IoT Server Using Secure Vaults},
  booktitle = {2018 17th IEEE International Conference on Trust, Security and Privacy in Computing and Communications / 12th IEEE International Conference on Big Data Science and Engineering (TrustCom/BigDataSE)},
  year      = {2018},
  publisher = {IEEE}
}
```