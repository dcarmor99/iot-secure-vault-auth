# Shared Protocol Specification (Draft)

> Both Block A and Block B implement against this contract. Update this file via PR whenever a field changes.

## 1. Transport & Framing
- Transport: TCP sockets (`127.0.0.1` for local benchmarks and proxy testing).
- Framing: 4-byte unsigned big-endian length prefix (`struct.pack("!I", len(payload))`) followed by UTF-8 JSON payload (binary fields encoded in Base64).

## 2. Configurable Cipher Mode
- `cipher_mode = "cbc"`: AES-CBC + PKCS7 padding, random 16-byte IV prepended, **no ciphertext MAC** (reflects paper ambiguity; used to demonstrate bit-flipping/malleability).
- `cipher_mode = "gcm"`: AES-GCM with 12-byte nonce and 16-byte authentication tag (hardened AEAD patch).

## 3. Messages (M1–M4 + Session)
- **M1 (Client -> Server):** `{"type": "M1", "device_id": str, "session_id": str}`
- **M2 (Server -> Client):** `{"type": "M2", "c1": [int, ...], "r1": base64}`
- **M3 (Client -> Server):** `{"type": "M3", "iv": base64, "ciphertext": base64, "tag": base64 | null}`  
  Plaintext inside M3: `{"r1": base64, "t1": base64, "c2": [int, ...], "r2": base64}`
- **M4 (Server -> Client):** `{"type": "M4", "iv": base64, "ciphertext": base64, "tag": base64 | null}`  
  Plaintext inside M4: `{"r2": base64, "t2": base64}`
- **DATA (Client <-> Server):** Encrypted sensor payload using session key `t = t1 XOR t2`.
- **CLOSE (Client -> Server):** Session termination trigger; both sides run HMAC-SHA256 vault rotation.
