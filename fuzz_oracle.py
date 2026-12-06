"""
fuzz_oracle.py
--------------------------------------------------------------------------------
Differential Fuzzing & Formal Boundary Verification Suite for `eccp256-invariant-gatekeeper`
- Zero mandatory dependencies (100% Standalone Air-Gapped Ready)
- Optional 3-way cross-validation if `cryptography` (OpenSSL/SECP256R1) is installed
- Campaign 1: Adversarial boundary corpus (`1 << 256` truncation, bool/type leaks, Z!=1 Jacobian)
- Campaign 2: Mutational SEC1 payload fuzzing (bit-flips, truncation, trailing garbage, bad prefixes)
- Campaign 3: High-throughput deterministic random differential fuzzing with ops/sec telemetry
"""

import random
import time
from typing import Any, List, Tuple

from adapters import ECCGuardrailError, SEC1PointCodec
from ecc_verifier_v1 import BranchlessECCGatekeeper, NISTP256Invariants


class IndependentAlgebraicOracle:
    """Reference oracle implemented via classical modular arithmetic independent of bit-folding."""

    def __init__(self) -> None:
        self.c = NISTP256Invariants()

    def is_valid_affine(self, x: Any, y: Any) -> bool:
        if type(x) is not int or type(y) is not int:
            return False
        p = self.c.P
        if not (0 <= x < p and 0 <= y < p):
            return False
        if x == 0 and y == 0:
            return False
        return pow(y, 2, p) == (pow(x, 3, p) + self.c.A * x + self.c.B) % p

    def is_valid_jacobian(self, X: Any, Y: Any, Z: Any) -> bool:
        if type(X) is not int or type(Y) is not int or type(Z) is not int:
            return False
        p = self.c.P
        if not (0 <= X < p and 0 <= Y < p and 0 <= Z < p):
            return False
        if X == 0 and Y == 0 and Z == 0:
            return False
        if Z == 0:
            return True
        lhs = pow(Y, 2, p)
        rhs = (pow(X, 3, p) + self.c.A * X * pow(Z, 4, p) + self.c.B * pow(Z, 6, p)) % p
        return lhs == rhs

    def is_valid_scalar(self, k: Any) -> bool:
        return type(k) is int and (1 <= k < self.c.N)


class DifferentialFuzzRunner:
    """Differential fuzzing harness across gatekeeper core and serialization adapters."""

    def __init__(self, seed: int = 20261206) -> None:
        self.rng = random.Random(seed)
        self.gk = BranchlessECCGatekeeper()
        self.codec = SEC1PointCodec(self.gk)
        self.oracle = IndependentAlgebraicOracle()
        self.c = self.gk.curve
        self.discrepancies: List[str] = []

    def run_boundary_corpus(self) -> int:
        """[Campaign 1] Deterministic verification against boundary values and adversarial edge cases."""
        p, n, gx, gy = self.c.P, self.c.N, self.c.GX, self.c.GY
        z2 = 2
        jx = (gx * pow(z2, 2, p)) % p
        jy = (gy * pow(z2, 3, p)) % p

        affine_cases: List[Tuple[Any, Any]] = [
            (gx, gy), (0, 0), (p, gy), (gx, p), (-1, gy),
            (gx ^ 1, gy), (1 << 256, 0), (True, False), (None, "1"),
        ]
        for x, y in affine_cases:
            got = self.gk.verify_affine_invariant(x, y)["is_valid"]
            exp = self.oracle.is_valid_affine(x, y)
            if got != exp:
                self.discrepancies.append(f"Affine mismatch on ({x}, {y}): got={got}, exp={exp}")

        jacobian_cases: List[Tuple[Any, Any, Any]] = [
            (gx, gy, 1), (jx, jy, z2), (1, 1, 0), (0, 0, 0),
            (jx ^ 1, jy, z2), (p, gy, 1), (True, 1, 1),
        ]
        for X, Y, Z in jacobian_cases:
            got = self.gk.verify_jacobian_invariant(X, Y, Z)["is_valid"]
            exp = self.oracle.is_valid_jacobian(X, Y, Z)
            if got != exp:
                self.discrepancies.append(f"Jacobian mismatch on ({X}, {Y}, {Z}): got={got}, exp={exp}")

        scalar_cases: List[Any] = [0, 1, n - 1, n, n + 1, -1, 1 << 256, True, False]
        for k in scalar_cases:
            got = self.gk.verify_scalar_invariant(k)["is_valid"]
            exp = self.oracle.is_valid_scalar(k)
            if got != exp:
                self.discrepancies.append(f"Scalar mismatch on {k}: got={got}, exp={exp}")

        return len(affine_cases) + len(jacobian_cases) + len(scalar_cases)

    def run_sec1_mutation_fuzz(self, iterations: int = 1000) -> int:
        """[Campaign 2] Mutational SEC1 payload fuzzing (bit-flips, truncation, trailing bytes, bad prefixes)."""
        base_uncomp = self.codec.encode_uncompressed(self.c.GX, self.c.GY)
        base_comp = self.codec.encode_compressed(self.c.GX, self.c.GY)

        for _ in range(iterations):
            seed_bytes = bytearray(base_uncomp if self.rng.random() < 0.5 else base_comp)
            mode = self.rng.choice(["bitflip", "truncate", "append", "bad_prefix", "random_bytes"])

            if mode == "bitflip":
                idx = self.rng.randrange(len(seed_bytes))
                seed_bytes[idx] ^= 1 << self.rng.randrange(8)
            elif mode == "truncate":
                seed_bytes = seed_bytes[: self.rng.randrange(0, len(seed_bytes))]
            elif mode == "append":
                seed_bytes.extend(self.rng.randbytes(self.rng.randint(1, 16)))
            elif mode == "bad_prefix":
                seed_bytes[0] = self.rng.choice([0x00, 0x01, 0x05, 0x06, 0xFF])
            else:
                seed_bytes = bytearray(self.rng.randbytes(self.rng.choice([0, 32, 33, 64, 65, 66])))

            payload = bytes(seed_bytes)
            try:
                x, y = self.codec.decode_and_verify(payload)
                if not self.oracle.is_valid_affine(x, y):
                    self.discrepancies.append(f"SEC1 accepted invalid point: {payload.hex()}")
            except ECCGuardrailError:
                pass
            except Exception as exc:
                self.discrepancies.append(f"SEC1 unhandled exception ({type(exc).__name__}): {exc}")

        return iterations

    def _sample_valid_affine_point(self) -> Tuple[int, int]:
        """Dynamically samples a valid on-curve affine point (x, y) without external dependencies using P ≡ 3 (mod 4)."""
        p, a, b = self.c.P, self.c.A, self.c.B
        exp = (p + 1) // 4
        while True:
            x = self.rng.randrange(1, p)
            rhs = (pow(x, 3, p) + a * x + b) % p
            y = pow(rhs, exp, p)
            if pow(y, 2, p) == rhs:
                # Select negative root (-y mod p) with 50% probability to sample upper/lower curve symmetry evenly
                if self.rng.random() < 0.5:
                    y = (p - y) % p
                return x, y

    def run_random_differential_fuzz(self, iterations: int = 3000) -> int:
        """[Campaign 3] Large-scale random affine, Jacobian, and scalar differential cross-checking (50:50 valid/invalid)."""
        p, n = self.c.P, self.c.N
        limit = 1 << 257

        for _ in range(iterations):
            # 1. Random affine coordinates (50% dynamically sampled on-curve points / 50% out-of-range or off-curve)
            if self.rng.random() < 0.5:
                rx, ry = self._sample_valid_affine_point()
            else:
                rx = self.rng.randrange(-10, limit)
                ry = self.rng.randrange(-10, limit)

            if self.gk.verify_affine_invariant(rx, ry)["is_valid"] != self.oracle.is_valid_affine(rx, ry):
                self.discrepancies.append(f"Random affine mismatch: ({rx}, {ry})")

            # 2. Random Jacobian coordinates (50% projective scaling of valid points / 50% unconstrained coordinates)
            if self.rng.random() < 0.5:
                vx, vy = self._sample_valid_affine_point()
                z = self.rng.randrange(1, p)
                jx = (vx * pow(z, 2, p)) % p
                jy = (vy * pow(z, 3, p)) % p
            else:
                jx = self.rng.randrange(-5, limit)
                jy = self.rng.randrange(-5, limit)
                z = self.rng.randrange(-5, limit)

            if self.gk.verify_jacobian_invariant(jx, jy, z)["is_valid"] != self.oracle.is_valid_jacobian(jx, jy, z):
                self.discrepancies.append(f"Random Jacobian mismatch: ({jx}, {jy}, {z})")

            # 3. Random scalars (50% within valid subgroup range [1, n-1] / 50% out-of-bounds values)
            if self.rng.random() < 0.5:
                rk = self.rng.randrange(1, n)
            else:
                rk = self.rng.randrange(-10, n + 100)

            if self.gk.verify_scalar_invariant(rk)["is_valid"] != self.oracle.is_valid_scalar(rk):
                self.discrepancies.append(f"Random scalar mismatch: {rk}")

        return iterations * 3

    def run_external_library_crosscheck(self, samples: int = 100) -> str:
        """[Optional] 3-way cross-validation against standard `cryptography` implementation when installed."""
        try:
            from cryptography.hazmat.primitives.asymmetric import ec
            from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
        except ImportError:
            return "SKIPPED (`cryptography` not installed - Standalone Mode)"

        for _ in range(samples):
            priv = ec.generate_private_key(ec.SECP256R1())
            pub = priv.public_key()
            uncomp_bytes = pub.public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)
            comp_bytes = pub.public_bytes(Encoding.X962, PublicFormat.CompressedPoint)

            try:
                ux, uy = self.codec.decode_and_verify(uncomp_bytes)
                cx, cy = self.codec.decode_and_verify(comp_bytes)
                if (ux, uy) != (cx, cy):
                    self.discrepancies.append("External cross-check: uncompressed vs compressed mismatch")
                if self.codec.encode_compressed(ux, uy) != comp_bytes:
                    self.discrepancies.append("External cross-check: re-encoded compressed bytes differ")
            except ECCGuardrailError as exc:
                self.discrepancies.append(f"External cross-check rejected valid key: {exc}")

        return f"PASSED ({samples * 2} valid X962 vectors verified)"



if __name__ == "__main__":
    print("=" * 80)
    print("Differential Fuzzing Oracle (NIST P-256 Gatekeeper & SEC1 Adapter Audit)")
    print("=" * 80)

    t0 = time.perf_counter()
    runner = DifferentialFuzzRunner(seed=20261206)

    c1_count = runner.run_boundary_corpus()
    c2_count = runner.run_sec1_mutation_fuzz(iterations=1000)
    c3_count = runner.run_random_differential_fuzz(iterations=3000)
    ext_status = runner.run_external_library_crosscheck(samples=100)

    elapsed = time.perf_counter() - t0
    total_cases = c1_count + c2_count + c3_count
    throughput = total_cases / elapsed if elapsed > 0 else 0.0

    print(f"[Campaign 1] Adversarial Boundary Corpus : {c1_count:,} cases verified")
    print(f"[Campaign 2] SEC1 Mutation Fuzzing       : {c2_count:,} mutated payloads tested")
    print(f"[Campaign 3] Random Algebraic Stress     : {c3_count:,} random states cross-checked")
    print(f"[Optional  ] External `cryptography`     : {ext_status}")
    print("-" * 80)
    print(f"Total Evaluations : {total_cases:,} cases in {elapsed:.3f}s ({throughput:,.0f} ops/sec)")
    print(f"Oracle Discrepancies : {len(runner.discrepancies)}")

    if runner.discrepancies:
        print("\n[ALERT] Discrepancies Detected:")
        for item in runner.discrepancies[:10]:
            print(f"  - {item}")
        raise SystemExit(1)

    print("Status : [ALL_INVARIANTS_SOUND] (0 Discrepancies)")
    print("=" * 80)
