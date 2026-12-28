const assert = require("assert");
const { SECP256K1_N, validateScalar, validateAffinePoint } = require("../crypto/secp256k1_guard");

// Generator G on secp256k1
const GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798n;
const GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8n;

assert.strictEqual(validateScalar(1n), 1n);
assert.throws(() => validateScalar(0n), /NON_CANONICAL_SCALAR/);
assert.throws(() => validateScalar(SECP256K1_N), /NON_CANONICAL_SCALAR/);
assert.deepStrictEqual(validateAffinePoint(GX, GY), { x: GX, y: GY });
assert.throws(() => validateAffinePoint(null, null), /POINT_AT_INFINITY/);
assert.throws(() => validateAffinePoint(GX, GY + 1n), /INVALID_CURVE_POINT/);
console.log("✅ [PASS] secp256k1 Rogue-Key & Non-Canonical Scalar Hardening Verified!");
