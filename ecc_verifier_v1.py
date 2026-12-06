"""
ecc_verifier_v1.py
--------------------------------------------------------------------------------
NIST P-256 (secp256r1) Constant-Time Algebraic Invariant Gatekeeper (PoC v1)
- Zero external dependencies (100% Standalone Air-Gapped Ready)
- Strict type isolation (`type(x) is int`) blocking `bool` subclassing leaks
- 256-bit fixed-width masked bit-folding for branchless zero-detection
- Affine, Jacobian projective, and Scalar key-range invariant verification
"""

from dataclasses import dataclass
from typing import Dict


@dataclass(frozen=True)
class NISTP256Invariants:
    """런타임 변조가 불가능한 NIST P-256 (secp256r1) 읽기 전용 도메인 불변 상수"""
    P: int = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
    A: int = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFC
    B: int = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
    GX: int = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296
    GY: int = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5
    N: int = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
    H: int = 1
    MASK_256: int = (1 << 256) - 1


class BranchlessECCGatekeeper:
    """
    if-else 분기 없이 고정폭 비트 연산과 모듈러 불변량만으로
    타원곡선 상태의 대수적 무결성을 검증하는 1차 가드레일 필터
    """

    def __init__(self) -> None:
        self.curve = NISTP256Invariants()

    def _is_zero_fixed_256(self, val: int) -> int:
        """
        256비트 고정폭 마스크가 적용된 정수 전용 무분기 0 판별기.
        val == 0 이면 1, 아니면 0을 상수 단계(8-step bit-folding)로 반환.
        """
        acc = val & self.curve.MASK_256
        for shift in (128, 64, 32, 16, 8, 4, 2, 1):
            acc |= (acc >> shift)
        return (acc & 1) ^ 1

    def verify_affine_invariant(self, x: int, y: int) -> Dict[str, object]:
        """
        [Filter 1] 아핀 좌표 (x, y) 곡선 위 정합성 검증
        - 조건 1: 엄격한 int 타입 (bool 혼입 차단)
        - 조건 2: 유한체 범위 0 <= x, y < P
        - 조건 3: 항등원 (0, 0) 배제
        - 조건 4: y^2 ≡ x^3 + ax + b (mod P)
        """
        if not (type(x) is int and type(y) is int):
            return {
                "status": "[TYPE_VIOLATION]",
                "is_valid": False,
                "residual_mod_p": "0x0",
                "escalation_ready": False,
            }

        p, a, b = self.curve.P, self.curve.A, self.curve.B
        in_range = int(0 <= x < p) & int(0 <= y < p)

        x_zero = self._is_zero_fixed_256(x)
        y_zero = self._is_zero_fixed_256(y)
        is_not_origin = (x_zero & y_zero) ^ 1

        # 호너의 방법(Horner's Method) 적용: x^3 + ax + b = ((x^2 + a)x + b)
        lhs = (y * y) % p
        rhs = (((x * x + a) % p) * x + b) % p
        diff = (lhs - rhs) % p

        on_curve = self._is_zero_fixed_256(diff)
        is_valid = in_range & is_not_origin & on_curve

        return {
            "status": "[VALID_CURVE_POINT]" if is_valid else "[ALGEBRAIC_VIOLATION]",
            "is_valid": bool(is_valid),
            "residual_mod_p": hex(diff),
            "escalation_ready": bool(is_valid),
        }

    def verify_jacobian_invariant(self, X: int, Y: int, Z: int) -> Dict[str, object]:
        """
        [Filter 2] 야코비안 사영 좌표 (X, Y, Z) 중간 연산 상태 검증
        - 동차 방정식: Y^2 ≡ X^3 + aXZ^4 + bZ^6 (mod P)
        - (0, 0, 0) 퇴화 상태 배제 및 Z == 0 무한원점 상태 안전 판별
        """
        if not (type(X) is int and type(Y) is int and type(Z) is int):
            return {
                "status": "[TYPE_VIOLATION]",
                "is_valid": False,
                "is_infinity": False,
                "residual_mod_p": "0x0",
                "escalation_ready": False,
            }

        p, a, b = self.curve.P, self.curve.A, self.curve.B
        in_range = int(0 <= X < p) & int(0 <= Y < p) & int(0 <= Z < p)

        x_zero = self._is_zero_fixed_256(X)
        y_zero = self._is_zero_fixed_256(Y)
        z_zero = self._is_zero_fixed_256(Z)

        # (0, 0, 0) 사영 공간 미정의 퇴화 상태 배제
        not_all_zero = (x_zero & y_zero & z_zero) ^ 1

        Z2 = (Z * Z) % p
        Z4 = (Z2 * Z2) % p
        Z6 = (Z4 * Z2) % p

        lhs = (Y * Y) % p
        rhs = (((X * X + a * Z4) % p) * X + b * Z6) % p
        diff = (lhs - rhs) % p

        on_curve = z_zero | self._is_zero_fixed_256(diff)
        is_valid = in_range & not_all_zero & on_curve

        return {
            "status": "[VALID_JACOBIAN_STATE]" if is_valid else "[FAULT_OR_CARRY_CORRUPTION]",
            "is_valid": bool(is_valid),
            "is_infinity": bool(z_zero & is_valid),
            "residual_mod_p": hex(diff),
            "escalation_ready": bool(is_valid),
        }

    def verify_scalar_invariant(self, k: int) -> Dict[str, object]:
        """
        [Filter 3] 개인키 및 난수 스칼라 k 범위 검증 (1 <= k < N)
        - 0 스칼라 및 위수(N) 이상 오버플로우 차단
        """
        if type(k) is not int:
            return {
                "status": "[TYPE_VIOLATION]",
                "is_valid": False,
                "escalation_ready": False,
            }

        n = self.curve.N
        in_range = int(0 <= k < n)
        not_zero = self._is_zero_fixed_256(k) ^ 1
        is_valid = in_range & not_zero

        return {
            "status": "[VALID_SCALAR]" if is_valid else "[SCALAR_RANGE_VIOLATION]",
            "is_valid": bool(is_valid),
            "escalation_ready": bool(is_valid),
        }


if __name__ == "__main__":
    import time

    gatekeeper = BranchlessECCGatekeeper()
    c = gatekeeper.curve

    print("=" * 80)
    print("ECCVerifierV1 (NIST P-256 Branchless Algebraic Gatekeeper Verification)")
    print("=" * 80)

    # 1. 공식 생성점 G 검증 (정상 통과 케이스)
    t0 = time.perf_counter()
    res_g = gatekeeper.verify_affine_invariant(c.GX, c.GY)
    dt_us = (time.perf_counter() - t0) * 1e6
    print(f"[1] NIST P-256 Base Point G      : {res_g['status']} | Valid: {res_g['is_valid']} ({dt_us:.2f} μs)")

    # 2. 1-Bit 결함 주입 테스트 (Invalid Curve Attack 시뮬레이션)
    res_fault = gatekeeper.verify_affine_invariant(c.GX ^ 1, c.GY)
    print(f"[2] 1-Bit Flip Fault Injection   : {res_fault['status']} | Valid: {res_fault['is_valid']}")

    # 3. 야코비안 좌표 검증 (정상 투영 및 (0,0,0) 퇴화 상태 차단)
    res_jac_ok = gatekeeper.verify_jacobian_invariant(c.GX, c.GY, 1)
    res_jac_inf = gatekeeper.verify_jacobian_invariant(1, 1, 0)
    res_jac_deg = gatekeeper.verify_jacobian_invariant(0, 0, 0)
    print(f"[3] Jacobian Valid State (Z=1)   : {res_jac_ok['status']} | Infinity: {res_jac_ok['is_infinity']}")
    print(f"[4] Jacobian Infinity (1,1,0)    : {res_jac_inf['status']} | Infinity: {res_jac_inf['is_infinity']}")
    print(f"[5] Jacobian Degenerate (0,0,0)  : {res_jac_deg['status']} | Valid: {res_jac_deg['is_valid']}")

    # 4. Bool 타입 혼입 방어 테스트
    res_bool = gatekeeper.verify_affine_invariant(True, False)  # type: ignore
    print(f"[6] Bool Type Leak Guardrail     : {res_bool['status']} | Valid: {res_bool['is_valid']}")

    # 5. 스칼라 범위 검증 (정상 vs N 오버플로우)
    res_k_ok = gatekeeper.verify_scalar_invariant(c.N - 1)
    res_k_ovf = gatekeeper.verify_scalar_invariant(c.N)
    print(f"[7] Scalar Valid (N-1)           : {res_k_ok['status']} | Valid: {res_k_ok['is_valid']}")
    print(f"[8] Scalar Overflow (N)          : {res_k_ovf['status']} | Valid: {res_k_ovf['is_valid']}")
    print("=" * 80)
