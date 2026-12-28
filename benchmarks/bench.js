import { validateScalar } from "../crypto/secp256k1_guard.js";
const N = 250000;
const t0 = performance.now();
for (let i = 0; i < N; i++) { validateScalar(12345678901234567890n); }
const dt = performance.now() - t0;
const ops = Math.round((N / dt) * 1000);
console.log(`⚡ [arnab-x-zkp] secp256k1 Scalar Guard: ${ops.toLocaleString()} ops/sec (${dt.toFixed(2)}ms)`);
