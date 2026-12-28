// secp256k1 Subgroup & Canonical Scalar Hardening (Issue #01 Fix)
const SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141n;
const SECP256K1_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2Fn;

function validateScalar(k) {
  const s = BigInt(k);
  if (s <= 0n || s >= SECP256K1_N) {
    throw new RangeError("ZKP_ERR_NON_CANONICAL_SCALAR: Scalar must be in [1, n-1]");
  }
  return s;
}

function validateAffinePoint(x, y) {
  if (x === null || y === null) {
    throw new Error("ZKP_ERR_POINT_AT_INFINITY: Rogue identity point rejected");
  }
  const px = BigInt(x) % SECP256K1_P;
  const py = BigInt(y) % SECP256K1_P;
  const lhs = (py * py) % SECP256K1_P;
  const rhs = (px * px * px + 7n) % SECP256K1_P;
  if (lhs !== rhs) {
    throw new Error("ZKP_ERR_INVALID_CURVE_POINT: Point does not lie on y^2 = x^3 + 7");
  }
  return { x: px, y: py };
}

module.exports = { SECP256K1_N, SECP256K1_P, validateScalar, validateAffinePoint };
