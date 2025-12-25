# MIT License © 2025 Motohiro Suzuki

## Stage149 Specification
### Hybrid Key Derivation (QKD + PQC-KEM)

---

## Purpose
Stage149 completes **key-supply resilience** by deriving a session key
from **multiple independent cryptographic sources**.

Quantum Key Distribution (QKD) is treated as **one key source**, not a single point of trust.

---

## Design Goals
- Combine **QKD-derived key material** and **PQC-KEM-derived key material**
- Ensure session key security if **either source remains unbroken**
- Keep the design compatible with real-world deployment

---

## Architecture

Key derivation formula:

K_session = HKDF(QKD_key || PQC_KEM_key)

yaml
コードをコピーする

Where:
- `QKD_key` is produced by Stage148 (E91 simulation via Qiskit)
- `PQC_KEM_key` is produced by a pluggable KEM backend (stub in Stage149)
- `HKDF` follows standard extract-and-expand semantics

---

## Key Sources

### QKD KeySource (E91)
- Generated via Qiskit-based E91 simulation
- Provides:
  - raw key material
  - QBER
  - CHSH S-value
- Used strictly as a **key source**, not as a standalone protocol

### PQC-KEM KeySource
- Stub backend in Stage149
- Designed for later replacement with real PQC algorithms
  (e.g. ML-KEM / Kyber)

---

## Security Properties
- No single key source is trusted exclusively
- Breaking QKD **or** PQC-KEM alone does not reveal the session key
- HKDF provides cryptographic domain separation and entropy mixing

---

## Scope
- Key derivation logic
- Metadata propagation for audit and evaluation

---

## Out of Scope
- Error correction and privacy amplification for QKD
- Network transport and session encryption
- Real PQC-KEM backend implementation

---

## Expected Outcome
- Successful derivation of a 256-bit session key
- Verified contribution from both QKD and PQC-KEM sources
- Logged metadata for transparency and research evaluation

---

## Status
- Functional
- Research-grade
- Ready for integration into full protocol demonstrations (Stage150)