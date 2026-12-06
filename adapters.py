"""
adapters.py
--------------------------------------------------------------------------------
Layer 1 & Layer 2 Integration Adapters for `ecc_verifier_v1.py`
- Zero external dependencies (Pure Python standard library)
- Layer 1: Symmetric SEC1 Uncompressed (0x04) & Compressed (0x02/0x03) byte codec
- Layer 2: Non-invasive function decorators (`@guard_affine_point`, `@guard_jacobian_state`,
           `@guard_scalar`) via `inspect.signature` unified argument binding
"""
from functools import wraps
import inspect
from typing import Any, Callable, Dict, Tuple, TypeVar

from ecc_verifier_v1 import BranchlessECCGatekeeper

F = TypeVar("F", bound=Callable[..., Any])


class ECCGuardrailError(ValueError):
    """Guardrail exception raised on algebraic invariant, encoding format, or argument binding violations."""

    def __init__(self, status: str, detail: str, metadata: Dict[str, Any] | None = None) -> None:
        self.status = status
        self.detail = detail
        self.metadata = metadata or {}
        super().__init__(f"{status} {detail}")


def _resolve_bound_arg(
    func: Callable[..., Any],
    sig: inspect.Signature,
    arg_spec: int | str,
    args: Tuple[Any, ...],
    kwargs: Dict[str, Any],
) -> Any:
    """
    Extracts argument values consistently by parameter name or index via `inspect.signature`
    across mixed positional/keyword calls. Raises a unified `[BINDING_VIOLATION]` on failure.
    """
    try:
        bound = sig.bind(*args, **kwargs)
        bound.apply_defaults()
    except TypeError as exc:
        raise ECCGuardrailError(
            status="[BINDING_VIOLATION]",
            detail=f"Signature binding failed for `{func.__name__}`: {exc}",
        ) from exc

    if isinstance(arg_spec, str):
        if arg_spec not in bound.arguments:
            raise ECCGuardrailError(
                status="[BINDING_VIOLATION]",
                detail=f"Parameter `{arg_spec}` not found in `{func.__name__}` signature.",
            )
        return bound.arguments[arg_spec]

    param_names = list(sig.parameters.keys())
    if not (0 <= arg_spec < len(param_names)):
        raise ECCGuardrailError(
            status="[BINDING_VIOLATION]",
            detail=f"Parameter index `{arg_spec}` out of range for `{func.__name__}`.",
        )
    return bound.arguments[param_names[arg_spec]]


class SEC1PointCodec:
    """
    [Layer 1] Symmetric SEC1 byte serialization codec (Uncompressed 65B / Compressed 33B) and guardrail.
    Enforces core algebraic invariant validation during ingress decoding and egress serialization.
    """

    def __init__(self, gatekeeper: BranchlessECCGatekeeper | None = None) -> None:
        self.gk = gatekeeper or BranchlessECCGatekeeper()

    def decode_and_verify(self, raw_bytes: bytes) -> Tuple[int, int]:
        """
        [Ingress] Decodes an SEC1 byte payload and verifies on-curve validity over NIST P-256.
        - 0x04 + 32B(X) + 32B(Y) = 65 bytes (Uncompressed)
        - 0x02/0x03 + 32B(X) = 33 bytes (Compressed; recovers Y via P ≡ 3 mod 4 modular square root)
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

        # 1. Uncompressed format (0x04 || X || Y)
        if prefix == 0x04:
            if length != 65:
                raise ECCGuardrailError(
                    "[MALFORMED_SEC1]",
                    f"Uncompressed point must be 65 bytes, got {length}.",
                )
            x = int.from_bytes(raw_bytes[1:33], "big")
            y = int.from_bytes(raw_bytes[33:65], "big")

        # 2. Compressed format (0x02: even Y / 0x03: odd Y)
        elif prefix in (0x02, 0x03):
            if length != 33:
                raise ECCGuardrailError(
                    "[MALFORMED_SEC1]",
                    f"Compressed point must be 33 bytes, got {length}.",
                )
            x = int.from_bytes(raw_bytes[1:33], "big")
            if not (0 <= x < p):
                raise ECCGuardrailError("[FIELD_RANGE_VIOLATION]", "X coordinate out of prime field P.")

            # Since NIST P-256 prime P satisfies P ≡ 3 (mod 4), sqrt(rhs) = rhs^((P+1)/4) mod P
            rhs = (((x * x + a) % p) * x + b) % p
            y_candidate = pow(rhs, (p + 1) // 4, p)

            # Parity adjustment
            expected_parity = prefix & 1
            y = (p - y_candidate) if (y_candidate & 1) != expected_parity else y_candidate

        else:
            raise ECCGuardrailError(
                "[UNSUPPORTED_PREFIX]",
                f"Invalid SEC1 prefix byte: {hex(prefix)} (expected 0x02, 0x03, or 0x04).",
            )

        res = self.gk.verify_affine_invariant(x, y)
        if not res["is_valid"]:
            raise ECCGuardrailError(
                status=str(res["status"]),
                detail=f"Point failed algebraic invariant check (residual={res['residual_mod_p']}).",
                metadata=res,
            )

        return x, y

    def encode_uncompressed(self, x: int, y: int) -> bytes:
        """[Egress] Serializes validated affine coordinates into 65-byte uncompressed SEC1 format (0x04 || X || Y)."""
        res = self.gk.verify_affine_invariant(x, y)
        if not res["is_valid"]:
            raise ECCGuardrailError(
                status=str(res["status"]),
                detail="Cannot encode invalid curve point.",
                metadata=res,
            )
        return b"\x04" + x.to_bytes(32, "big") + y.to_bytes(32, "big")

    def encode_compressed(self, x: int, y: int) -> bytes:
        """[Egress] Serializes validated affine coordinates into 33-byte compressed SEC1 format (0x02/0x03 || X)."""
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
    """[Layer 2] Decorator validating affine point arguments (x, y) prior to function execution."""
    gk = gatekeeper or BranchlessECCGatekeeper()

    def decorator(func: F) -> F:
        sig = inspect.signature(func)

        @wraps(func)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            x_val = _resolve_bound_arg(func, sig, x_arg, args, kwargs)
            y_val = _resolve_bound_arg(func, sig, y_arg, args, kwargs)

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


def guard_jacobian_state(
    x_arg: int | str = 0,
    y_arg: int | str = 1,
    z_arg: int | str = 2,
    gatekeeper: BranchlessECCGatekeeper | None = None,
) -> Callable[[F], F]:
    """[Layer 2] Decorator validating Jacobian projective state (X, Y, Z) prior to function execution."""
    gk = gatekeeper or BranchlessECCGatekeeper()

    def decorator(func: F) -> F:
        sig = inspect.signature(func)

        @wraps(func)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            x_val = _resolve_bound_arg(func, sig, x_arg, args, kwargs)
            y_val = _resolve_bound_arg(func, sig, y_arg, args, kwargs)
            z_val = _resolve_bound_arg(func, sig, z_arg, args, kwargs)

            res = gk.verify_jacobian_invariant(x_val, y_val, z_val)
            if not res["is_valid"]:
                raise ECCGuardrailError(
                    status=str(res["status"]),
                    detail=f"Blocked call to `{func.__name__}` due to invalid Jacobian state.",
                    metadata=res,
                )
            return func(*args, **kwargs)

        return wrapper  # type: ignore[return-value]

    return decorator


def guard_scalar(
    k_arg: int | str = 0,
    gatekeeper: BranchlessECCGatekeeper | None = None,
) -> Callable[[F], F]:
    """[Layer 2] Decorator enforcing scalar/private-key invariant 1 <= k < N prior to execution."""
    gk = gatekeeper or BranchlessECCGatekeeper()

    def decorator(func: F) -> F:
        sig = inspect.signature(func)

        @wraps(func)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            k_val = _resolve_bound_arg(func, sig, k_arg, args, kwargs)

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

    # 1. SEC1 compressed encode -> decode round-trip consistency check
    compressed = codec.encode_compressed(c.GX, c.GY)
    rx, ry = codec.decode_and_verify(compressed)
    print(f"[1] SEC1 Compressed Roundtrip    : {'[PASS]' if (rx, ry) == (c.GX, c.GY) else '[FAIL]'}")

    # 2. Mutated SEC1 uncompressed payload rejection test
    uncompressed = codec.encode_uncompressed(c.GX, c.GY)
    corrupted = bytearray(uncompressed)
    corrupted[-1] ^= 0x01
    try:
        codec.decode_and_verify(bytes(corrupted))
    except ECCGuardrailError as e:
        print(f"[2] Corrupted SEC1 Payload Guard : {e.status} (Blocked)")

    # 3. Decorated valid call with mixed positional and keyword argument binding
    @guard_affine_point(x_arg=0, y_arg=1, gatekeeper=gk)
    @guard_scalar(k_arg="priv_k", gatekeeper=gk)
    def mock_ecdh_derive(pub_x: int, pub_y: int, priv_k: int) -> str:
        return "SHARED_SECRET_DERIVED"

    print(f"[3] Decorated Kwarg-Bound Call   : {mock_ecdh_derive(c.GX, pub_y=c.GY, priv_k=c.N - 1)}")

    # 4. Decorated mutated point rejection test
    try:
        mock_ecdh_derive(c.GX ^ 1, c.GY, c.N - 1)
    except ECCGuardrailError as e:
        print(f"[4] Decorated Invalid Point Trap : {e.status} (Blocked)")

    # 5. Decorator missing-argument signature binding guard test
    try:
        mock_ecdh_derive(c.GX, c.GY)  # type: ignore[call-arg]
    except ECCGuardrailError as e:
        print(f"[5] Missing Argument Binding     : {e.status} (Blocked)")

    # 6. Jacobian projective state decorator degenerate point (0,0,0) rejection test
    @guard_jacobian_state(x_arg="X", y_arg="Y", z_arg="Z", gatekeeper=gk)
    def mock_jacobian_step(X: int, Y: int, Z: int) -> str:
        return "JACOBIAN_STEP_OK"

    try:
        mock_jacobian_step(0, 0, 0)
    except ECCGuardrailError as e:
        print(f"[6] Jacobian Degenerate Trap     : {e.status} (Blocked)")

    print("=" * 80)
