import crypto from 'node:crypto';

export const P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2Fn;
export const N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141n;
export const G = {
  x: 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798n,
  y: 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8n,
};

export function mod(a, m = P) {
  const r = a % m;
  return r >= 0n ? r : r + m;
}

export function modInv(a, m = P) {
  let t = 0n, newT = 1n, r = m, newR = mod(a, m);
  while (newR !== 0n) {
    const q = r / newR;
    [t, newT] = [newT, t - q * newT];
    [r, newR] = [newR, r - q * newR];
  }
  if (r > 1n) throw new Error('Not invertible');
  return mod(t, m);
}

export function pointAdd(p1, p2) {
  if (!p1) return p2;
  if (!p2) return p1;
  if (p1.x === p2.x && mod(p1.y + p2.y) === 0n) return null;
  const lam =
    p1.x === p2.x && p1.y === p2.y
      ? mod(3n * p1.x * p1.x * modInv(2n * p1.y))
      : mod((p2.y - p1.y) * modInv(p2.x - p1.x));
  const x3 = mod(lam * lam - p1.x - p2.x);
  const y3 = mod(lam * (p1.x - x3) - p1.y);
  return { x: x3, y: y3 };
}

export function scalarMult(k, pt = G) {
  let scalar = mod(k, N);
  let res = null;
  let addend = pt;
  while (scalar > 0n) {
    if (scalar & 1n) res = pointAdd(res, addend);
    addend = pointAdd(addend, addend);
    scalar >>= 1n;
  }
  return res;
}

export function hashToScalar(...parts) {
  const h = crypto.createHash('sha256');
  for (const part of parts) {
    if (typeof part === 'bigint') h.update(part.toString(16).padStart(64, '0'));
    else if (part && typeof part === 'object' && 'x' in part) {
      h.update(part.x.toString(16).padStart(64, '0'));
      h.update(part.y.toString(16).padStart(64, '0'));
    } else h.update(String(part));
  }
  return mod(BigInt('0x' + h.digest('hex')), N);
}
