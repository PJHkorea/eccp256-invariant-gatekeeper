"""
adapters.py
--------------------------------------------------------------------------------
Layer 1 & Layer 2 Integration Adapters for `ecc_verifier_v1.py`
- Zero external dependencies (Pure Python standard library)
- Layer 1: Symmetric SEC1 Uncompressed (0x04) & Compressed (0x02/0x03) byte codec
- Layer 2: Non-invasive function decorators (`@guard_affine_point`, `@guard_scalar`)
           with unified `[BINDING_VIOLATION]` argument extraction
"""

from functools import wraps
from typing import Any, Callable, Dict, Tuple, TypeVar

#from ecc_verifier_v1 import BranchlessECCGatekeeper

F = TypeVar("F", bound=Callable[..., Any])


class ECCGuardrailError(ValueError):
    """대수적 불변식, 인코딩 규격, 또는 인자 바인딩 위반 시 발생하는 가드레일 차단 예외"""

    def __init__(self, status: str, detail: str, metadata: Dict[str, Any] | None = None) -> None:
        self.status = status
        self.detail = detail
        self.metadata = metadata or {}
        super().__init__(f"{status} {detail}")


def _extract_arg(func_name: str, arg_spec: int | str, args: Tuple[Any, ...], kwargs: Dict[str, Any]) -> Any:
    """위치 인자(int) 또는 키워드 인자(str)를 안전하게 추출하며 누락 시 ECCGuardrailError 반환"""
    try:
        if isinstance(arg_spec, str):
            return kwargs[arg_spec]
        return args[arg_spec]
    except (IndexError, KeyError) as exc:
        raise ECCGuardrailError(
            status="[BINDING_VIOLATION]",
            detail=f"Argument `{arg_spec}` missing when guarding `{func_name}`.",
        ) from exc


class SEC1PointCodec:
    """
    [Layer 1] SEC1 표준 바이트 직렬화(Uncompressed 65B / Compressed 33B) 양방향 코덱 및 가드.
    외부 입출력 페이로드를 정수 좌표 (x, y)로 변환하거나 직렬화하며 코어 불변식 검증을 강제함.
    """

    def __init__(self, gatekeeper: BranchlessECCGatekeeper | None = None) -> None:
        self.gk = gatekeeper or BranchlessECCGatekeeper()

    def decode_and_verify(self, raw_bytes: bytes) -> Tuple[int, int]:
        """
        [Ingress] SEC1 바이트열을 디코딩하고 NIST P-256 곡선 위 유효한 점인지 검증.
        - 0x04 + 32B(X) + 32B(Y) = 65 bytes (비압축)
        - 0x02/0x03 + 32B(X) = 33 bytes (압축, P ≡ 3 mod 4 성질로 Y 복원)
        """
        if type(raw_bytes) is not bytes:
            raise ECCGuardrailError("[TYPE_VIOLATION]", "Input payload must be strict bytes.")

        length = len(raw_bytes)
        if length == 0:
            raise ECCGuardrailError("[MALFORMED_SEC1]", "Empty SEC1 byte payload.")

        prefix = raw_bytes[0]
        p = self.gk.curve.P
        a = self.gk.curve.A
        b = self.gk.curve.B

        # 1. 비압축 포맷 (0x04 || X || Y)
        if prefix == 0x04:
            if length != 65:
                raise ECCGuardrailError(
                    "[MALFORMED_SEC1]",
                    f"Uncompressed point must be 65 bytes, got {length}.",
                )
            x = int.from_bytes(raw_bytes[1:33], "big")
            y = int.from_bytes(raw_bytes[33:65], "big")

        # 2. 압축 포맷 (0x02: Y 짝수 / 0x03: Y 홀수)
        elif prefix in (0x02, 0x03):
            if length != 33:
                raise ECCGuardrailError(
                    "[MALFORMED_SEC1]",
                    f"Compressed point must be 33 bytes, got {length}.",
                )
            x = int.from_bytes(raw_bytes[1:33], "big")
            if not (0 <= x < p):
                raise ECCGuardrailError("[FIELD_RANGE_VIOLATION]", "X coordinate out of prime field P.")

            # NIST P-256 소수 P는 P ≡ 3 (mod 4) 이므로 제곱근은 rhs^((P+1)/4) mod P
            rhs = (((x * x + a) % p) * x + b) % p
            y_candidate = pow(rhs, (p + 1) // 4, p)

            # 패리티(홀짝) 보정
            expected_parity = prefix & 1
            if (y_candidate & 1) != expected_parity:
                y = p - y_candidate
            else:
                y = y_candidate

        else:
            raise ECCGuardrailError(
                "[UNSUPPORTED_PREFIX]",
                f"Invalid SEC1 prefix byte: {hex(prefix)} (expected 0x02, 0x03, or 0x04).",
            )

        # 코어 불변식 게이트키퍼 최종 검증
        res = self.gk.verify_affine_invariant(x, y)
        if not res["is_valid"]:
            raise ECCGuardrailError(
                status=str(res["status"]),
                detail=f"Point failed algebraic invariant check (residual={res['residual_mod_p']}).",
                metadata=res,
            )

        return x, y

    def encode_uncompressed(self, x: int, y: int) -> bytes:
        """[Egress] 검증된 아핀 좌표를 65바이트 SEC1 비압축 포맷(0x04 || X || Y)으로 직렬화"""
        res = self.gk.verify_affine_invariant(x, y)
        if not res["is_valid"]:
            raise ECCGuardrailError(
                status=str(res["status"]),
                detail="Cannot encode invalid curve point.",
                metadata=res,
            )
        return b"\x04" + x.to_bytes(32, "big") + y.to_bytes(32, "big")

    def encode_compressed(self, x: int, y: int) -> bytes:
        """[Egress] 검증된 아핀 좌표를 33바이트 SEC1 압축 포맷(0x02/0x03 || X)으로 직렬화"""
        res = self.gk.verify_affine_invariant(x, y)
        if not res["is_valid"]:
            raise ECCGuardrailError(
                status=str(res["status"]),
                detail="Cannot encode invalid curve point.",
                metadata=res,
            )
        prefix = b"\x03" if (y & 1) else b"\x02"
        return prefix + x.to_bytes(32, "big")


def guard_affine_point(
    x_arg: int | str = 0,
    y_arg: int | str = 1,
    gatekeeper: BranchlessECCGatekeeper | None = None,
) -> Callable[[F], F]:
    """
    [Layer 2] 기존 함수의 아핀 좌표 인자 (x, y)를 실행 전 자동 검문하는 데코레이터.
    위치 인자 인덱스(int) 또는 키워드 인자명(str) 모두 지원.
    """
    gk = gatekeeper or BranchlessECCGatekeeper()

    def decorator(func: F) -> F:
        @wraps(func)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            x_val = _extract_arg(func.__name__, x_arg, args, kwargs)
            y_val = _extract_arg(func.__name__, y_arg, args, kwargs)

            res = gk.verify_affine_invariant(x_val, y_val)
            if not res["is_valid"]:
                raise ECCGuardrailError(
                    status=str(res["status"]),
                    detail=f"Blocked call to `{func.__name__}` due to invalid affine point.",
                    metadata=res,
                )
            return func(*args, **kwargs)

        return wrapper  # type: ignore[return-value]

    return decorator


def guard_scalar(
    k_arg: int | str = 0,
    gatekeeper: BranchlessECCGatekeeper | None = None,
) -> Callable[[F], F]:
    """
    [Layer 2] 기존 함수의 스칼라/개인키 인자 k가 1 <= k < N 인지 실행 전 자동 검문하는 데코레이터.
    """
    gk = gatekeeper or BranchlessECCGatekeeper()

    def decorator(func: F) -> F:
        @wraps(func)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            k_val = _extract_arg(func.__name__, k_arg, args, kwargs)

            res = gk.verify_scalar_invariant(k_val)
            if not res["is_valid"]:
                raise ECCGuardrailError(
                    status=str(res["status"]),
                    detail=f"Blocked call to `{func.__name__}` due to out-of-range scalar.",
                    metadata=res,
                )
            return func(*args, **kwargs)

        return wrapper  # type: ignore[return-value]

    return decorator


if __name__ == "__main__":
    gk = BranchlessECCGatekeeper()
    codec = SEC1PointCodec(gk)
    c = gk.curve

    print("=" * 80)
    print("Adapters Layer Verification (SEC1 Symmetric Codec & Function Guard Decorators)")
    print("=" * 80)

    # 1. SEC1 압축 인코딩 -> 디코딩 왕복 일관성 검증
    compressed = codec.encode_compressed(c.GX, c.GY)
    rx, ry = codec.decode_and_verify(compressed)
    print(f"[1] SEC1 Compressed Roundtrip    : {'[PASS]' if (rx, ry) == (c.GX, c.GY) else '[FAIL]'}")

    # 2. 변조된 SEC1 비압축 바이트 차단 테스트
    uncompressed = codec.encode_uncompressed(c.GX, c.GY)
    corrupted = bytearray(uncompressed)
    corrupted[-1] ^= 0x01
    try:
        codec.decode_and_verify(bytes(corrupted))
    except ECCGuardrailError as e:
        print(f"[2] Corrupted SEC1 Payload Guard : {e.status} (Blocked)")

    # 3. 데코레이터 정상 호출 및 결함 차단 테스트
    @guard_affine_point(x_arg=0, y_arg=1, gatekeeper=gk)
    @guard_scalar(k_arg=2, gatekeeper=gk)
    def mock_ecdh_derive(pub_x: int, pub_y: int, priv_k: int) -> str:
        return "SHARED_SECRET_DERIVED"

    print(f"[3] Decorated Valid Call         : {mock_ecdh_derive(c.GX, c.GY, c.N - 1)}")

    try:
        mock_ecdh_derive(c.GX ^ 1, c.GY, c.N - 1)
    except ECCGuardrailError as e:
        print(f"[4] Decorated Invalid Point Trap : {e.status} (Blocked)")

    # 4. 데코레이터 인자 누락 바인딩 가드 테스트
    try:
        mock_ecdh_derive(c.GX, c.GY)  # type: ignore[call-arg]
    except ECCGuardrailError as e:
        print(f"[5] Missing Argument Binding     : {e.status} (Blocked)")

    print("=" * 80)
