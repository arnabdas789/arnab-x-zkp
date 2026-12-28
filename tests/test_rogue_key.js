import assert from "node:assert/strict";
import { SECP256K1_N, validateScalar, validateAffinePoint } from "../crypto/secp256k1_guard.js";

const GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798n;
const GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8n;

assert.equal(validateScalar(1n), 1n);
assert.throws(() => validateScalar(0n), /NON_CANONICAL_SCALAR/);
assert.throws(() => validateScalar(SECP256K1_N), /NON_CANONICAL_SCALAR/);
assert.deepEqual(validateAffinePoint(GX, GY), { x: GX, y: GY });
assert.throws(() => validateAffinePoint(null, null), /POINT_AT_INFINITY/);
assert.throws(() => validateAffinePoint(GX, GY + 1n), /INVALID_CURVE_POINT/);
console.log("✅ [PASS] arnab-x-zkp Issue #01 (secp256k1 Rogue-Key Guard) Verified!");
