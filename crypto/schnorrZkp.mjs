import crypto from 'node:crypto';
import { G, N, mod, pointAdd, scalarMult, hashToScalar } from './secp256k1.mjs';

export function randomScalar() {
  return mod(BigInt('0x' + crypto.randomBytes(32).toString('hex')), N - 1n) + 1n;
}

// Non-interactive Schnorr Zero-Knowledge Proof of discrete log x where Pub = x * G
export function proveDiscreteLog(secretX, context = 'arnab-x-zkp') {
  const pubKey = scalarMult(secretX, G);
  const k = randomScalar();
  const R = scalarMult(k, G);
  const e = hashToScalar(R, pubKey, context);
  const s = mod(k + e * secretX, N);
  return { pubKey, R, s, context };
}

export function verifyDiscreteLog({ pubKey, R, s, context = 'arnab-x-zkp' }) {
  if (!pubKey || !R) return false;
  const e = hashToScalar(R, pubKey, context);
  const lhs = scalarMult(s, G);
  const rhs = pointAdd(R, scalarMult(e, pubKey));
  return Boolean(lhs && rhs && lhs.x === rhs.x && lhs.y === rhs.y);
}

// Homomorphic Pedersen Commitment: C = v*G + r*H
const H = scalarMult(hashToScalar('ARNAB_X_ZKP_SECOND_GENERATOR_H'), G);

export function pedersenCommit(value, blindingR = randomScalar()) {
  const C = pointAdd(scalarMult(BigInt(value), G), scalarMult(blindingR, H));
  return { commitment: C, blinding: blindingR };
}

export function verifyPedersenSum(c1, c2, cSum, r1, r2, rSum) {
  const lhs = pointAdd(c1, c2);
  const rhs = pointAdd(cSum, scalarMult(mod(r1 + r2 - rSum, N), H));
  return Boolean(lhs && rhs && lhs.x === rhs.x && lhs.y === rhs.y);
}
