// SPDX-License-Identifier: Apache-2.0
//
// Key structure rule, version 2: the network's check that a public key has
// the shape an honest key generation produces.
//
// A public key is refused when its public vector is not the shape an honest
// key generation produces. Version 1, for every polynomial (256 coefficients):
//
// - ML-DSA-87 / ML-DSA-65 (FIPS 204), pk = rho (32 bytes) || t1, t1 packed as
//   10-bit little-endian coefficients, 4 per 5 bytes: at least 64
//   coefficients in [64, 959];
// - ML-KEM-1024 (FIPS 203), t_hat = the first 4 x 384 bytes, 12-bit
//   coefficients: at least 64 coefficients in [208, 3120].
//
// Version 2 adds:
//
// - ML-DSA: at least 64 t1 coefficients in [64, 447] or [576, 959];
// - ML-DSA-87: the key structure probe (c~ = H(mu || w1Encode(0)), z = 0,
//   h = 0) must not verify for KEY_STRUCTURE_PROBE_MESSAGE;
// - ML-KEM-1024: t = NTT^-1(t_hat) (FIPS 203 Algorithm 10) has at least 64
//   coefficients whose centred value (in (-q/2, q/2]) is larger than 208 in
//   absolute value.
//
// An honest key is refused with probability below 1e-62: key generation
// needs no change.

import { shake256 } from "@noble/hashes/sha3.js";
import { ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";

/** Algorithm id of ML-KEM-1024 in `qorechain.pqc.v1`. */
export const ALGORITHM_ML_KEM_1024 = 2;
/** Algorithm id of ML-DSA-65 in `qorechain.pqc.v1`. */
export const ALGORITHM_ML_DSA_65 = 3;

/** The fixed message the key structure probe is tried on (pure ML-DSA, empty context). */
export const KEY_STRUCTURE_PROBE_MESSAGE: Uint8Array = new TextEncoder().encode("qorechain pqc key structure probe v2");

/** Refusal text of the key structure rule. */
export const WEAK_KEY_STRUCTURE_MESSAGE = "the key's public vector is not the shape an honest key generation produces";

const MIN_COEFFS = 64;
const POLY_COEFFS = 256;
const RHO_LEN = 32;
const T1_POLY_BYTES = 320;
const T_HAT_POLY_BYTES = 384;
const ML_DSA_87_PUBLIC_LEN = RHO_LEN + 8 * T1_POLY_BYTES; // 2592
const ML_DSA_87_SIG_LEN = 4627;
const ML_DSA_65_PUBLIC_LEN = RHO_LEN + 6 * T1_POLY_BYTES; // 1952
const ML_KEM_1024_POLYS = 4;
const ML_KEM_1024_PUBLIC_LEN = ML_KEM_1024_POLYS * T_HAT_POLY_BYTES + 32; // 1568
const Q = 3329;

/**
 * Whether `publicKey`, a key of `algorithmId`, fails the key structure rule
 * (version 2, which includes version 1). Judged: ML-DSA-87 (id 1, and 0 as
 * the network reads it), ML-KEM-1024 (2) and ML-DSA-65 (3), each only at its
 * exact size; anything else returns false. An all-zero public vector fails it.
 */
export function hasWeakKeyStructure(algorithmId: number, publicKey: Uint8Array): boolean {
  if ((algorithmId === 0 || algorithmId === 1) && publicKey.length === ML_DSA_87_PUBLIC_LEN) {
    return weakT1(publicKey.subarray(RHO_LEN), 8) || keyStructureProbeVerifies(publicKey);
  }
  if (algorithmId === ALGORITHM_ML_DSA_65 && publicKey.length === ML_DSA_65_PUBLIC_LEN) {
    return weakT1(publicKey.subarray(RHO_LEN), 6);
  }
  if (algorithmId === ALGORITHM_ML_KEM_1024 && publicKey.length === ML_KEM_1024_PUBLIC_LEN) {
    return weakTHat(publicKey.subarray(0, ML_KEM_1024_POLYS * T_HAT_POLY_BYTES));
  }
  return false;
}

/**
 * Some t1 polynomial has fewer than 64 coefficients in [64, 959] (version 1)
 * or in [64, 447] / [576, 959] (version 2). The version 2 band lies inside the
 * version 1 range, so it decides both.
 */
function weakT1(t1: Uint8Array, k: number): boolean {
  for (let p = 0; p < k; p++) {
    const b = t1.subarray(p * T1_POLY_BYTES, (p + 1) * T1_POLY_BYTES);
    let n = 0;
    for (let i = 0; i < T1_POLY_BYTES; i += 5) {
      const b0 = b[i]!;
      const b1 = b[i + 1]!;
      const b2 = b[i + 2]!;
      const b3 = b[i + 3]!;
      const b4 = b[i + 4]!;
      for (const v of [
        b0 | ((b1 & 0x03) << 8),
        (b1 >> 2) | ((b2 & 0x0f) << 6),
        (b2 >> 4) | ((b3 & 0x3f) << 4),
        (b3 >> 6) | (b4 << 2),
      ]) {
        if ((v >= 64 && v <= 447) || (v >= 576 && v <= 959)) n++;
      }
    }
    if (n < MIN_COEFFS) return true;
  }
  return false;
}

/** zetas[i] = 17^BitRev7(i) mod q (FIPS 203, Appendix A). */
const ZETAS: number[] = Array.from({ length: 128 }, (_, i) => {
  let r = 0;
  for (let b = 0; b < 7; b++) if (i & (1 << b)) r |= 1 << (6 - b);
  let v = 1;
  for (let e = 0; e < r; e++) v = (v * 17) % Q;
  return v;
});

/** FIPS 203 Algorithm 10 (NTT^-1) on coefficients reduced mod q, ending with 128^-1 = 3303 mod q. */
function invNtt(f: number[]): void {
  let i = 127;
  for (let len = 2; len <= 128; len <<= 1) {
    for (let start = 0; start < POLY_COEFFS; start += 2 * len) {
      const zeta = ZETAS[i--]!;
      for (let j = start; j < start + len; j++) {
        const t = f[j]!;
        const u = f[j + len]!;
        f[j] = (t + u) % Q;
        f[j + len] = (zeta * ((u + Q - t) % Q)) % Q;
      }
    }
  }
  for (let j = 0; j < POLY_COEFFS; j++) f[j] = (f[j]! * 3303) % Q;
}

/**
 * Version 1: some t_hat polynomial has fewer than 64 coefficients in
 * [208, 3120] (a coefficient not reduced mod q does not count). Version 2:
 * some polynomial of t = NTT^-1(t_hat) (coefficients reduced mod q first) has
 * fewer than 64 coefficients with |centred value| > 208.
 */
function weakTHat(tHat: Uint8Array): boolean {
  for (let p = 0; p < ML_KEM_1024_POLYS; p++) {
    const b = tHat.subarray(p * T_HAT_POLY_BYTES, (p + 1) * T_HAT_POLY_BYTES);
    const f: number[] = [];
    for (let i = 0; i < T_HAT_POLY_BYTES; i += 3) {
      f.push(b[i]! | ((b[i + 1]! & 0x0f) << 8), (b[i + 1]! >> 4) | (b[i + 2]! << 4));
    }
    if (f.filter((v) => v >= 208 && v <= 3120).length < MIN_COEFFS) return true;
    for (let j = 0; j < POLY_COEFFS; j++) f[j] = f[j]! % Q;
    invNtt(f);
    const n = f.filter((v) => {
      const c = v > Q / 2 ? v - Q : v;
      return c > 208 || c < -208;
    }).length;
    if (n < MIN_COEFFS) return true;
  }
  return false;
}

function shake(...parts: Uint8Array[]): Uint8Array {
  const h = shake256.create({ dkLen: 64 });
  for (const p of parts) h.update(p);
  return h.digest();
}

/**
 * The key structure probe signature for an ML-DSA-87 `publicKey` and
 * `message` (pure ML-DSA, empty context): c~ = SHAKE256(mu || 1024 zero
 * bytes), z = 0, h = 0, 4627 bytes. It verifies only for a key whose t1 gives
 * every challenge a w1 of zero, never for an honest key.
 */
export function keyStructureProbeSignature(publicKey: Uint8Array, message: Uint8Array): Uint8Array {
  const tr = shake(publicKey);
  const mu = shake(tr, new Uint8Array([0, 0]), message);
  const sig = new Uint8Array(ML_DSA_87_SIG_LEN);
  sig.set(shake(mu, new Uint8Array(1024)), 0);
  // z = 0 packs as gamma1 = 2^19 in 20 bits, two coefficients per 5 bytes.
  for (let i = 64; i < 64 + 7 * 640; i += 5) sig.set([0x00, 0x00, 0x08, 0x00, 0x80], i);
  // h = 0: the last 83 bytes stay zero.
  return sig;
}

/**
 * Whether the key structure probe verifies against an ML-DSA-87 `publicKey`
 * for `KEY_STRUCTURE_PROBE_MESSAGE`, with the plain ML-DSA-87 verifier.
 */
export function keyStructureProbeVerifies(publicKey: Uint8Array): boolean {
  if (publicKey.length !== ML_DSA_87_PUBLIC_LEN) return false;
  // The FIPS 204 verifier itself, not the @qorechain/pqc verify, which refuses
  // degenerate keys before verifying and would hide the probe's result.
  try {
    return (
      ml_dsa87.verify(
        keyStructureProbeSignature(publicKey, KEY_STRUCTURE_PROBE_MESSAGE),
        KEY_STRUCTURE_PROBE_MESSAGE,
        publicKey,
      ) === true
    );
  } catch {
    return false;
  }
}
