# eccp256-invariant-gatekeeper

**Zero-Dependency, Branchless Algebraic Invariant Gatekeeper for NIST P-256 (`secp256r1`) Verification (PoC v1)**

`eccp256-invariant-gatekeeper` is a standalone, air-gapped-ready 1st-stage algebraic guardrail reference designed to filter invalid-curve fault injections, projective space degeneracies, scalar overflows, and dynamic type leaks before expensive cryptographic execution or LLM agent tool-use escalation.

---

## 1. Architectural Principles

* **Zero External Dependencies:** Built 100% with Python standard primitives (`dataclasses`, `typing`) for deterministic execution in air-gapped environments, LLM agent tool backends, and CI/CD differential fuzzing pipelines.
* **Immutable Domain Constants:** Encapsulates NIST FIPS 186-4 / SP 800-186 `secp256r1` parameters inside a `@dataclass(frozen=True)` memory structure to prevent runtime parameter pollution.
* **8-Step Fixed-Width Bit-Folding:** Replaces short-circuiting zero checks (`val == 0`) with a fixed 256-bit masked bit-folding cascade (`128 -> 64 -> 32 -> 16 -> 8 -> 4 -> 2 -> 1`) combined via bitwise AND/XOR masks.
* **Strict Type Isolation:** Enforces `type(x) is int` to block Python's `bool` subclassing leaks (`True`/`False` silently evaluating as `1`/`0`).

---

## 2. Algebraic Invariant Specifications

All curve evaluations operate over the prime field $\mathbb{F}_p$ where:

$$p = 2^{256} - 2^{224} + 2^{192} + 2^{96} - 1$$

| Verification Layer | Target Space | Algebraic Invariant / Guardrail Condition | Mitigated Attack / Fault Vector |
| :--- | :--- | :--- | :--- |
| **Filter 1: Affine Point** | $(x, y) \in \mathbb{F}_p^2$ | $0 \le x, y < p \land (x,y) \neq (0,0)$ <br> $y^2 - ((x^2 + a)x + b) \equiv 0 \pmod p$ | Invalid Curve Attack, 1-bit flip hardware glitches, out-of-range field injection |
| **Filter 2: Jacobian State** | $(X, Y, Z) \in \mathbb{P}^2(\mathbb{F}_p)$ | $0 \le X, Y, Z < p \land (X,Y,Z) \neq (0,0,0)$ <br> $Z = 0 \lor Y^2 - ((X^2 + aZ^4)X + bZ^6) \equiv 0 \pmod p$ | Intermediate scalar multiplication carry corruption, `(0,0,0)` projective degeneracy |
| **Filter 3: Scalar Range** | $k \in \mathbb{Z}_n^*$ | $1 \le k < n$ | Zero-scalar identity collapse, subgroup order ($n$) overflow |

---

## 3. Reference Verification & Guardrail Output

### Execution
```bash
python3 ecc_verifier_v1.py
```

### Deterministic Output Log
```text
================================================================================
ECCVerifierV1 (NIST P-256 Branchless Algebraic Gatekeeper Verification)
================================================================================
[1] NIST P-256 Base Point G      : [VALID_CURVE_POINT] | Valid: True (32.87 μs)
[2] 1-Bit Flip Fault Injection   : [ALGEBRAIC_VIOLATION] | Valid: False
[3] Jacobian Valid State (Z=1)   : [VALID_JACOBIAN_STATE] | Infinity: False
[4] Jacobian Infinity (1,1,0)    : [VALID_JACOBIAN_STATE] | Infinity: True
[5] Jacobian Degenerate (0,0,0)  : [FAULT_OR_CARRY_CORRUPTION] | Valid: False
[6] Bool Type Leak Guardrail     : [TYPE_VIOLATION] | Valid: False
[7] Scalar Valid (N-1)           : [VALID_SCALAR] | Valid: True
[8] Scalar Overflow (N)          : [SCALAR_RANGE_VIOLATION] | Valid: False
================================================================================
```

---

## 4. Scope & Hardware Porting Caveat

* **Reference Oracle & 1st-Stage Filter Role:** This Python PoC serves as an algorithmically branchless reference template, differential fuzzing oracle, and lightweight guardrail filter prior to full scalar multiplication ($k \cdot G$) or ECDSA verification.
* **Microarchitectural Timing Isolation:** Because CPython represents integers as variable-length objects (`PyLongObject`), strict hardware-level constant-time execution against CPU cache/timing side-channels requires porting this exact bit-folding topology to fixed-width 64-bit 4-limb arrays (`uint64_t[4]`) in C99, Rust, or CUDA kernels.

---

```text
================================================================================
ECCVerifierV1 (NIST P-256 Branchless Algebraic Gatekeeper Verification)
================================================================================
[1] NIST P-256 Base Point G      : [VALID_CURVE_POINT] | Valid: True (32.87 μs)
[2] 1-Bit Flip Fault Injection   : [ALGEBRAIC_VIOLATION] | Valid: False
[3] Jacobian Valid State (Z=1)   : [VALID_JACOBIAN_STATE] | Infinity: False
[4] Jacobian Infinity (1,1,0)    : [VALID_JACOBIAN_STATE] | Infinity: True
[5] Jacobian Degenerate (0,0,0)  : [FAULT_OR_CARRY_CORRUPTION] | Valid: False
[6] Bool Type Leak Guardrail     : [TYPE_VIOLATION] | Valid: False
[7] Scalar Valid (N-1)           : [VALID_SCALAR] | Valid: True
[8] Scalar Overflow (N)          : [SCALAR_RANGE_VIOLATION] | Valid: False
================================================================================

```
## License

Apache License 2.0
