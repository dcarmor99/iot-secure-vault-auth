# Practical Evaluation of a Secure Vault-Based Authentication Protocol for IoT

**Reference paper:** *Authentication of IoT Device and IoT Server Using Secure Vaults* (Shah & Venkatesan, IEEE TrustCom 2018)

**Team:** Daniel Carrasco Moreno and José Ignacio Rivera Sánchez

**Course context:** Final project worth 40% of the final grade. The report must stay within ~10 pages following the official template. Evaluation focuses on clarity of setup/implementation and critical evaluation of results.

---

## What the project does

We implement and critically evaluate a lightweight mutual authentication protocol for resource-constrained IoT devices. It is based on a shared *secure vault* of $n$ keys of $m$ bits, which is rotated after every session via HMAC. On top of the core protocol, we build two baselines from the paper (single rotating password and lightweight ECC) to compare performance, and we audit the protocol's security assumptions with a local attack proxy.

### Core deliverables

1. **Working client-server prototype in Python over TCP sockets:** full M1-M4 mutual authentication, session key derivation, encrypted and authenticated sensor data transmission, and synchronized HMAC-based vault rotation across consecutive sessions. Supports multiple IoT devices (2-3 concurrent clients, vaults indexed by `DeviceID`).
2. **Two baselines:** single rotating password scheme and lightweight ECC (P-256 via `cryptography`), benchmarked against the Secure Vault protocol.
3. **Benchmarking suite:** sweep over $n \in \{16, 64, 256\}$, $m \in \{128, 256\}$, with **$p$ fixed at $p = 4$** (four indices per challenge, with $p < n$ for all swept values) and 100 repetitions per configuration. Measures CPU time and network bytes. Memory is computed analytically as $n \times m$ bits plus session state, not via Python `tracemalloc`. Exports CSV and comparative plots.
4. **Attack proxy:** configurable local TCP proxy with scenarios `passive` (eavesdropping), `replay`, `bitflip` (AES-CBC malleability), `drop-last` (vault desynchronization), and `m1-flood` (DoS). Plus a comparative test of unauthenticated AES-CBC vs. AES-GCM/CCM, and a bounded key-leakage analysis (injecting knowledge of $k_1$ or a subset of vault keys into the attacker script).
5. **Critical evaluation:** contrast of relative performance ratios against the paper (explaining differences due to Python/x86 vs. microcontroller without hardware AES acceleration), empirical refutation of two weak assumptions in the paper (perfectly reliable channel, DoS immunity), analysis of AES specification gaps (mode, IV/nonce handling, ciphertext integrity) connected to the course slides, and a critique of vault storage on the device without a hardware Root of Trust.
6. **Report (up to 10 pages)** following the official template, plus a reproducible GitHub repository with all code, data, and logs.

### Out of scope

Physical side-channel simulation, full implementation of all mitigations (at most AEAD as a patch to measure overhead; desynchronization and M1-flooding mitigations are discussed as design proposals only), and Arduino/hardware deployment. The latter is justified by equipment limitations, and the professor accepts this provided we analyze the reasons for differences with the paper.

---

## Work organization

The implementation is split into two parallel blocks with a shared JSON/binary interface for M1-M4, so both members can work independently without blocking each other.

| | **Block A (Daniel)** | **Block B (José Ignacio)** |
|---|---|---|
| **Focus** | Prototype + benchmarking | Offensive proxy + security analysis |
| **Tasks** | Multi-device server and Secure Vault client; both baselines (single rotating password, ECC P-256); benchmarking script with parameter sweep; CSV export and plots | Configurable TCP proxy (`passive`, `replay`, `bitflip`, `drop-last`, `m1-flood`); AES-CBC vs. AES-GCM/CCM comparative test; bounded key-leakage analysis; impact metrics (desynchronization rate, number of pending challenges and analytic size of the open-session table under flooding, not raw Python process RAM) |
| **Shared** | Message format (M1-M4), serialization, parameter table, interface between blocks, and a shared `cipher_mode` configuration parameter (`"cbc"` or `"gcm"`) so Block B can run the proxy against both modes without modifying Block A's code | Same |

### Report budget (~10 pages)

| Section | Pages |
|---|---|
| Introduction, protocol and threat model (with M1-M4 + HMAC rotation diagram) | ~1.5 |
| Setup and implementation (client-proxy-server architecture, decisions on paper ambiguities, parameter table, baselines) | ~2.5 |
| Experimental results (2 performance plots + byte/state overhead table + attack summary table) | ~3 |
| Critical evaluation and mitigations (ratio contrast vs. paper, refutation of DoS/desynchronization/AES assumptions, hardening proposals) | ~2.5 |
| Conclusions and references | ~0.5 |

### Key critical arguments

These are the highest-value part of the evaluation:

- **Relative ratios vs. the paper.** Instead of trying to match the paper's microjoules (the paper reports $646.75\,\mu\text{J}$ for Secure Vault and $746.25\,\mu\text{J}$ for single rotating password, with much higher values for ECC; *verify whether these figures appear in Table 1 or only in the text/Figure 3 of the PDF*), we compare relative factors between the three schemes on our machines and explain technically why they shrink or change in Python/x86 (AES-NI hardware acceleration, fixed Python interpreter cost, local TCP socket latency vs. a microcontroller without acceleration).
- **Breaking the two weakest promises of the paper:**
  - *Reliable channel:* dropping a single packet at session close (or simulating network failure) leaves one side having rotated its vault via HMAC and the other not. This results in a **permanent lockout (persistent DoS)** requiring physical reprovisioning.
  - *DoS immunity:* flooding M1 with a valid `DeviceID` (sent in clear) shows the server does consume CPU and memory querying the DB, generating $(C_1, r_1)$ and storing the pending challenge for M3 validation.
- **Bridge to the course slides' cryptography:** documenting what happens when filling the paper's specification gaps (unspecified AES mode, no IV/nonce management, no explicit MAC in M3/M4), connected to AES-CBC failures (*bit-flipping*, *padding oracle*) and AES-CTR (malleability and nonce reuse after reboot) seen in class.
- **Critique of vault storage on the IoT node:** the paper requires storing the vault "in encrypted form" on the device but does not explain where the key that decrypts it is protected without a secure element or hardware Root of Trust.
- **Notation inconsistency in the paper:** worth noting in the report. In Section VI.2 the authors swap the notation of $m$ and $n$ used in Section IV ($m$ becomes the number of keys and $n$ their bit length), which adds rigor to our bounded key-leakage analysis.

---

## Shared contract (first task, Block A + Block B)

Before either block starts coding, both members must agree on:

1. **`docs/protocol_spec.md`:** exact wire format of `M1`-`M4`, `DATA`, `CLOSE` (field names, types, sizes, serialization: JSON + base64 for binary payloads), and how $k_1$, $k_2$, $t$ and the vault rotation are computed.
2. **`src/secure_vault/common/`:** `config.py` ($n$, $m$, $p=4$, `cipher_mode`, AES key size, HMAC), `protocol.py` (serialize/deserialize), `crypto_utils.py` (AES, HMAC, ECC wrappers).
3. **Rule:** if any shared field changes, update `docs/protocol_spec.md` first and notify the other member before touching the other block.

Once this contract is closed and committed to `main`, Block A and Block B can proceed in parallel without conflicts.
