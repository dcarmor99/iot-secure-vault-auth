# Practical Evaluation of a Secure Vault-Based Authentication Protocol for IoT

**Reference paper:** *Authentication of IoT Device and IoT Server Using Secure Vaults* (Shah & Venkatesan, IEEE TrustCom 2018)  
**Team:** Daniel Carrasco Moreno and José Ignacio Rivera Sánchez

## Core Deliverables

1. **Client-server prototype in Python over TCP sockets:** M1-M4 mutual authentication, session key derivation, encrypted/authenticated sensor data, and synchronized HMAC-based vault rotation for multiple concurrent devices indexed by `DeviceID`.
2. **Two baselines:** Single rotating password scheme and lightweight ECC (P-256 via `cryptography`).
3. **Benchmarking suite:** Sweep over `n in {16, 64, 256}`, `m in {128, 256}`, fixed challenge size `p = 4` (with `p < n`), 100 repetitions per configuration. Measures CPU time and network bytes; memory is computed analytically as `n * m` bits plus session state.
4. **Attack proxy:** Configurable local TCP proxy supporting `passive`, `replay`, `bitflip`, `drop-last`, and `m1-flood`, plus unauthenticated AES-CBC vs. AES-GCM comparative testing and bounded key-leakage analysis.
5. **Critical evaluation & Report (<=10 pages):** Relative performance ratios vs. the paper, empirical refutation of reliable-channel and DoS-immunity assumptions (measuring pending challenge table size & latency under flooding), AES mode/IV/integrity analysis, and critique of vault storage without a hardware Root of Trust.

## Work Split

- **Shared:** Wire format (`M1`-`M4`, `DATA`, `CLOSE`), `cipher_mode` flag (`"cbc" | "gcm"`), parameter table.
- **Block A (Daniel):** `core/`, `baselines/`, `benchmarks/`.
- **Block B (José Ignacio):** `security/`.
