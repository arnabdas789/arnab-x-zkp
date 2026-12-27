import test from 'node:test';
import assert from 'node:assert/strict';
import { G, scalarMult } from '../crypto/secp256k1.mjs';
import { proveDiscreteLog, verifyDiscreteLog, pedersenCommit, verifyPedersenSum } from '../crypto/schnorrZkp.mjs';

test('secp256k1 Schnorr ZKP verifies knowledge of 256-bit private key without revealing it', () => {
  const secret = 0xDEADBEEFCAFEBABE123456789ABCDEF0112233445566778899AABBCCDDEEFF01n;
  const proof = proveDiscreteLog(secret, 'auth-session-42');
  assert.equal(verifyDiscreteLog(proof), true);

  // Tampered challenge context or tampered response fails verification
  assert.equal(verifyDiscreteLog({ ...proof, context: 'wrong-session' }), false);
  assert.equal(verifyDiscreteLog({ ...proof, s: proof.s + 1n }), false);
});

test('Homomorphic Pedersen Commitments prove v1 + v2 == v3 without revealing amounts', () => {
  const a = pedersenCommit(250n);
  const b = pedersenCommit(750n);
  const total = pedersenCommit(1000n);
  assert.equal(
    verifyPedersenSum(a.commitment, b.commitment, total.commitment, a.blinding, b.blinding, total.blinding),
    true
  );
  const fake = pedersenCommit(999n);
  assert.equal(
    verifyPedersenSum(a.commitment, b.commitment, fake.commitment, a.blinding, b.blinding, fake.blinding),
    false
  );
});
