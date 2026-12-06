# eccp256-invariant-gatekeeper

**Zero-Dependency, Branchless Algebraic Invariant Gatekeeper for NIST P-256 (`secp256r1`) Verification (PoC v1)**

`eccp256-invariant-gatekeeper` is a standalone, air-gapped-ready 1st-stage algebraic guardrail reference designed to filter invalid-curve fault injections, projective space degeneracies, scalar overflows, and dynamic type leaks before expensive cryptographic execution or LLM agent tool-use escalation.

---

## 1. Layered System Architecture

The repository enforces a strict unidirectional dependency hierarchy separating core mathematical invariants from serialization codecs, execution decorators, and differential fuzzing harnesses:

```text
eccp256-invariant-gatekeeper/
├── ecc_verifier_v1.py      # [Layer 0] Frozen branchless algebraic core & domain invariants
├── adapters.py             # [Layer 1–2] Symmetric SEC1 byte codec & signature-bound decorators
├── fuzz_oracle.py          # [Layer 3] Independent algebraic oracle & differential fuzzing suite
├── README.md
└── LICENSE
```

* **Zero External Dependencies:** Built 100% with Python standard primitives (`dataclasses`, `inspect`, `functools`, `typing`) for deterministic execution in air-gapped environments, LLM agent tool backends, and CI/CD pipelines.
* **Immutable Domain Constants:** Encapsulates NIST FIPS 186-4 / SP 800-186 `secp256r1` parameters inside a `@dataclass(frozen=True)` memory structure to prevent runtime parameter pollution.
* **8-Step Fixed-Width Bit-Folding:** Replaces short-circuiting zero checks (`val == 0`) with a fixed 256-bit masked bit-folding cascade (`128 -> 64 -> 32 -> 16 -> 8 -> 4 -> 2 -> 1`) combined via bitwise AND/XOR masks.
* **Strict Type Isolation:** Enforces `type(x) is int` and `type(raw_bytes) is bytes` to block Python's `bool` subclassing leaks (`True`/`False` silently evaluating as `1`/`0`).

---

## 2. Algebraic Invariant Specifications

All curve evaluations operate over the prime field $`\mathbb{F}_p`$ where:

```math
p = 2^{256} - 2^{224} + 2^{192} + 2^{96} - 1
```

| Verification Layer | Target Space | Algebraic Invariant / Guardrail Condition | Mitigated Attack / Fault Vector |
| :--- | :--- | :--- | :--- |
| **Filter 1: Affine Point** | $`(x, y) \in \mathbb{F}_p^2`$ | $`0 \le x, y < p`$ &and; $`(x,y) \neq (0,0)`$<br>$`y^2 - ((x^2 + a)x + b) \equiv 0 \pmod p`$ | Invalid Curve Attack, 1-bit flip hardware glitches, out-of-range field injection |
| **Filter 2: Jacobian State** | $`(X, Y, Z) \in \mathbb{P}^2(\mathbb{F}_p)`$ | $`0 \le X, Y, Z < p`$ &and; $`(X,Y,Z) \neq (0,0,0)`$<br>$`Z = 0`$ &or; $`Y^2 - ((X^2 + aZ^4)X + bZ^6) \equiv 0 \pmod p`$ | Intermediate scalar multiplication carry corruption, `(0,0,0)` projective degeneracy |
| **Filter 3: Scalar Range** | $`k \in \mathbb{Z}_n^*`$ | $`1 \le k < n`$ | Zero-scalar identity collapse, subgroup order ($`n`$) overflow |

---

## 3. Integration Adapters (`adapters.py`)

`adapters.py` wraps `ecc_verifier_v1.py` without modifying Layer 0 internals, isolating I/O serialization and exception handling (`ECCGuardrailError`):

* **Symmetric SEC1 Point Codec (`SEC1PointCodec`):**
  * **Ingress (`decode_and_verify`):** Parses 65-byte uncompressed (`0x04 || X || Y`) and 33-byte compressed (`0x02/0x03 || X`, recovering $`Y`$ via $`P \equiv 3 \pmod 4`$ modular square root) payloads while enforcing core algebraic validation.
  * **Egress (`encode_uncompressed`, `encode_compressed`):** Guarantees invalid curve points cannot be serialized out of the system boundary.
* **Signature-Bound Guard Decorators (`@guard_affine_point`, `@guard_jacobian_state`, `@guard_scalar`):**
  * Uses `inspect.signature` binding to intercept positional, keyword, and default arguments non-invasively before cryptographic execution.

---

## 4. Reference Verification & Differential Fuzzing Logs

### Layer 0 Core Gatekeeper Verification
```bash
python3 ecc_verifier_v1.py
```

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

### Layer 1–2 Integration Adapters & Guardrail Verification
```bash
python3 adapters.py
```

```text
================================================================================
Adapters Layer Verification (SEC1 Symmetric Codec & Function Guard Decorators)
================================================================================
[1] SEC1 Compressed Roundtrip    : [PASS]
[2] Corrupted SEC1 Payload Guard : [ALGEBRAIC_VIOLATION] (Blocked)
[3] Decorated Kwarg-Bound Call   : SHARED_SECRET_DERIVED
[4] Decorated Invalid Point Trap : [ALGEBRAIC_VIOLATION] (Blocked)
[5] Missing Argument Binding     : [BINDING_VIOLATION] (Blocked)
[6] Jacobian Degenerate Trap     : [FAULT_OR_CARRY_CORRUPTION] (Blocked)
================================================================================
```

### Layer 3 Differential Fuzzing & Boundary Audit
```bash
python3 fuzz_oracle.py
```

```text
================================================================================
Differential Fuzzing Oracle (NIST P-256 Gatekeeper & SEC1 Adapter Audit)
================================================================================
[Campaign 1] Adversarial Boundary Corpus : 25 cases verified
[Campaign 2] SEC1 Mutation Fuzzing       : 1,000 mutated payloads tested
[Campaign 3] Random Algebraic Stress     : 9,000 random states cross-checked
[Optional  ] External `cryptography`     : PASSED (200 valid X962 vectors verified)
--------------------------------------------------------------------------------
Total Evaluations    : 10,025 cases in 0.179 s (56,130 ops/sec)
Oracle Discrepancies : 0
Status               : [ALL_INVARIANTS_SOUND] (0 Discrepancies)
================================================================================
```


---

## 5. Scope & Hardware Porting Caveat

* **Reference Oracle & 1st-Stage Filter Role:** This Python PoC serves as an algorithmically branchless reference template, differential fuzzing oracle, and lightweight 1st-stage guardrail filter prior to full scalar multiplication ($k \cdot G$) or ECDSA verification.
* **Microarchitectural Timing Isolation:** Because CPython represents integers as variable-length objects (`PyLongObject`), strict hardware-level constant-time execution against CPU cache/timing side-channels requires porting this exact bit-folding topology to fixed-width 64-bit 4-limb arrays (`uint64_t[4]`) in C99, Rust, or CUDA kernels.

---

## License

Apache License 2.0
