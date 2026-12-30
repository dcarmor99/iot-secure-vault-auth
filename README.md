# Practical Evaluation of a Secure Vault-Based Authentication Protocol for IoT

Final project for **CPS and IoT Security** (Master's Degree in Cybersecurity, Università degli Studi di Padova).

**Reference paper:** T. Shah and S. Venkatesan, *"Authentication of IoT Device and IoT Server Using Secure Vaults,"* IEEE TrustCom/BigDataSE, 2018.  
**Team:** Daniel Carrasco Moreno (Block A) & José Ignacio Rivera Sánchez (Block B)

---

## Project Overview

We implement and critically evaluate the Secure Vault mutual authentication protocol over TCP sockets in Python, compare its performance against two baselines from the paper (Single Rotating Password and lightweight ECC P-256), and test its security assumptions with an active local TCP attack proxy.

## Repository Structure

```text
iot-secure-vault-auth/
├── docs/                   # Scope document & shared M1-M4 wire specification
├── src/secure_vault/
│   ├── common/             # SHARED: config, TCP framing, message schemas, crypto wrappers
│   ├── core/               # BLOCK A (Daniel): Secure Vault, multi-device server & client
│   ├── baselines/          # BLOCK A (Daniel): Single rotating password & ECC P-256
│   ├── benchmarks/         # BLOCK A (Daniel): Parameter sweep (n, m, p) & plotting
│   └── security/           # BLOCK B (José Ignacio): Attack proxy, scenarios & impact metrics
├── tests/                  # Pytest unit and integration tests
├── results/                # Exported CSV data, figures, and attack logs
├── report/                 # Final report assets (<=10 pages)
└── scripts/                # Git/GitHub initialization helper
```

## Quick Start

```bash
python3 -m venv .venv
source .venv/bin/activate        # On Windows: .venv\Scripts\activate
pip install -e ".[dev]"
pytest
```

## Git Workflow for the Team

1. **Shared contract first:** finalize `src/secure_vault/common/` and `docs/protocol_spec.md` on `main`.
2. **Work on feature branches:**
   - Block A (Daniel): `feat/core-protocol`, `feat/baselines`, `feat/benchmarks`
   - Block B (José Ignacio): `feat/attack-proxy`, `feat/security-eval`
3. **Sync via Pull Requests:** keep `main` always passing `pytest` via GitHub Actions CI.
