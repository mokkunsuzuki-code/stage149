# Stage149 – Hybrid Key Derivation (QKD + PQC-KEM)

MIT License © 2025 Motohiro Suzuki

---

## Overview
Stage149 demonstrates **hybrid key derivation** using multiple independent
key sources:

- Quantum Key Distribution (QKD, E91 simulation)
- Post-Quantum Cryptography KEM (stub backend)

The session key is derived using HKDF, ensuring resilience against future
cryptographic breaks.

---

## Motivation
Modern secure systems must assume that **any single cryptographic primitive
may fail in the future**.

Stage149 addresses this by:
- Treating QKD as a **key source**, not a silver bullet
- Combining QKD and PQC-derived entropy
- Producing a session key that survives partial compromise

---

## How It Works

1. Pull raw key material from:
   - QKD E91 KeySource (Stage148)
   - PQC-KEM KeySource (stub)
2. Concatenate both key materials
3. Apply HKDF to derive a 256-bit session key

K_session = HKDF(QKD_key || PQC_KEM_key)

yaml
コードをコピーする

---

## Running the Demo

```bash
python3 run_hybrid149.py
Expected output:

Session key (32 bytes)

QKD metadata (QBER, CHSH S-value)

PQC-KEM metadata

Confirmation of successful hybrid derivation

Output Example
CHSH S-value > 2 (quantum correlation confirmed)

Session key successfully derived via HKDF

Metadata preserved for analysis and audit

Security Notes
This stage intentionally uses a PQC-KEM stub

Replace with real PQC-KEM (e.g. ML-KEM) for production

QKD error correction and privacy amplification are deferred to later stages

Project Status
Research / prototype

Architecture-complete for hybrid keying

Ready for integration into full protocol stacks