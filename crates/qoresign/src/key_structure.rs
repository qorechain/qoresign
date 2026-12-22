// SPDX-License-Identifier: Apache-2.0
//
// Key structure rule, version 2: the network's check that a public key has
// the shape an honest key generation produces.

//! Key structure rule, version 2, as the network applies it.
//!
//! A public key is refused when its public vector is not the shape an honest
//! key generation produces. Version 1, for every polynomial (256 coefficients):
//!
//! - ML-DSA-87 / ML-DSA-65 (FIPS 204), `pk = rho (32 bytes) || t1`, `t1` packed
//!   as 10-bit little-endian coefficients, 4 per 5 bytes: at least 64
//!   coefficients in `[64, 959]`;
//! - ML-KEM-1024 (FIPS 203), `t_hat` = the first 4 x 384 bytes, 12-bit
//!   coefficients: at least 64 coefficients in `[208, 3120]`.
//!
//! Version 2 adds:
//!
//! - ML-DSA: at least 64 `t1` coefficients in `[64, 447]` or `[576, 959]`;
//! - ML-DSA-87: the key structure probe (`c~ = H(mu || w1Encode(0))`,
//!   `z = 0`, `h = 0`) must not verify for [`KEY_STRUCTURE_PROBE_MESSAGE`];
//! - ML-KEM-1024: `t = NTT^-1(t_hat)` (FIPS 203 Algorithm 10) has at least 64
//!   coefficients whose centred value (in `(-q/2, q/2]`) is larger than 208
//!   in absolute value.
//!
//! An honest key is refused with probability below 1e-62: key generation
//! needs no change.

use sha3::digest::{ExtendableOutput, Update, XofReader};
use sha3::Shake256;

use crate::keys::{ALGORITHM_ML_DSA_87, ML_DSA_87_PUBLIC_KEY_LENGTH, ML_DSA_87_SIGNATURE_LENGTH};

/// Algorithm id of ML-KEM-1024 in `qorechain.pqc.v1`.
pub const ALGORITHM_ML_KEM_1024: u32 = 2;
/// Algorithm id of ML-DSA-65 in `qorechain.pqc.v1`.
pub const ALGORITHM_ML_DSA_65: u32 = 3;

/// The fixed message the key structure probe is tried on (pure ML-DSA,
/// empty context).
pub const KEY_STRUCTURE_PROBE_MESSAGE: &[u8] = b"qorechain pqc key structure probe v2";

/// Refusal text of the key structure rule.
pub const WEAK_KEY_STRUCTURE_MESSAGE: &str =
    "the key's public vector is not the shape an honest key generation produces";

const MIN_COEFFS: usize = 64;
const POLY_COEFFS: usize = 256;
const RHO_LEN: usize = 32;
const T1_POLY_BYTES: usize = 320;
const T_HAT_POLY_BYTES: usize = 384;
const ML_DSA_65_PUBLIC_KEY_LENGTH: usize = RHO_LEN + 6 * T1_POLY_BYTES;
const ML_KEM_1024_POLYS: usize = 4;
const ML_KEM_1024_PUBLIC_KEY_LENGTH: usize = ML_KEM_1024_POLYS * T_HAT_POLY_BYTES + 32;
const Q: u32 = 3329;

/// Whether `public_key`, a key of `algorithm_id`, fails the key structure
/// rule (version 2, which includes version 1). Judged: ML-DSA-87 (id 1, and
/// 0 as the network reads it), ML-KEM-1024 (2) and ML-DSA-65 (3), each only
/// at its exact size; anything else returns false. An all-zero public vector
/// fails it.
pub fn has_weak_key_structure(algorithm_id: u32, public_key: &[u8]) -> bool {
    match (algorithm_id, public_key.len()) {
        (0 | ALGORITHM_ML_DSA_87, ML_DSA_87_PUBLIC_KEY_LENGTH) => {
            weak_t1(&public_key[RHO_LEN..], 8) || key_structure_probe_verifies(public_key)
        }
        (ALGORITHM_ML_DSA_65, ML_DSA_65_PUBLIC_KEY_LENGTH) => weak_t1(&public_key[RHO_LEN..], 6),
        (ALGORITHM_ML_KEM_1024, ML_KEM_1024_PUBLIC_KEY_LENGTH) => {
            weak_t_hat(&public_key[..ML_KEM_1024_POLYS * T_HAT_POLY_BYTES])
        }
        _ => false,
    }
}

fn unpack_t1(b: &[u8]) -> [u16; POLY_COEFFS] {
    let mut c = [0u16; POLY_COEFFS];
    for (i, g) in b.as_chunks::<5>().0.iter().enumerate() {
        let (b0, b1, b2, b3, b4) = (
            u16::from(g[0]),
            u16::from(g[1]),
            u16::from(g[2]),
            u16::from(g[3]),
            u16::from(g[4]),
        );
        c[4 * i] = b0 | (b1 & 0x03) << 8;
        c[4 * i + 1] = b1 >> 2 | (b2 & 0x0f) << 6;
        c[4 * i + 2] = b2 >> 4 | (b3 & 0x3f) << 4;
        c[4 * i + 3] = b3 >> 6 | b4 << 2;
    }
    c
}

/// Some `t1` polynomial has fewer than 64 coefficients in `[64, 959]`
/// (version 1) or in `[64, 447]` / `[576, 959]` (version 2). The version 2
/// band lies inside the version 1 range, so it decides both.
fn weak_t1(t1: &[u8], k: usize) -> bool {
    t1.as_chunks::<T1_POLY_BYTES>()
        .0
        .iter()
        .take(k)
        .any(|poly| {
            unpack_t1(poly)
                .iter()
                .filter(|&&v| (64..=447).contains(&v) || (576..=959).contains(&v))
                .count()
                < MIN_COEFFS
        })
}

fn unpack_t_hat(b: &[u8]) -> [u32; POLY_COEFFS] {
    let mut c = [0u32; POLY_COEFFS];
    for (i, g) in b.as_chunks::<3>().0.iter().enumerate() {
        c[2 * i] = u32::from(g[0]) | (u32::from(g[1]) & 0x0f) << 8;
        c[2 * i + 1] = u32::from(g[1]) >> 4 | u32::from(g[2]) << 4;
    }
    c
}

/// `zetas[i] = 17^BitRev7(i) mod q` (FIPS 203, Appendix A).
fn zetas() -> [u32; 128] {
    let mut z = [0u32; 128];
    for (i, zi) in z.iter_mut().enumerate() {
        let r = (i as u8).reverse_bits() >> 1;
        let mut v = 1u32;
        for _ in 0..r {
            v = v * 17 % Q;
        }
        *zi = v;
    }
    z
}

/// FIPS 203 Algorithm 10 (NTT^-1) on coefficients reduced mod q, ending with
/// the multiplication by 128^-1 = 3303 mod q.
fn inv_ntt(f: &mut [u32; POLY_COEFFS], zetas: &[u32; 128]) {
    let mut i = 127;
    let mut len = 2;
    while len <= 128 {
        let mut start = 0;
        while start < POLY_COEFFS {
            let zeta = zetas[i];
            i -= 1;
            for j in start..start + len {
                let t = f[j];
                f[j] = (t + f[j + len]) % Q;
                f[j + len] = zeta * ((f[j + len] + Q - t) % Q) % Q;
            }
            start += 2 * len;
        }
        len <<= 1;
    }
    for v in f.iter_mut() {
        *v = *v * 3303 % Q;
    }
}

/// Version 1: some `t_hat` polynomial has fewer than 64 coefficients in
/// `[208, 3120]` (a coefficient not reduced mod q does not count). Version 2:
/// some polynomial of `t = NTT^-1(t_hat)` (coefficients reduced mod q first)
/// has fewer than 64 coefficients with |centred value| > 208.
fn weak_t_hat(t_hat: &[u8]) -> bool {
    let z = zetas();
    t_hat.as_chunks::<T_HAT_POLY_BYTES>().0.iter().any(|poly| {
        let c = unpack_t_hat(poly);
        if c.iter().filter(|&&v| (208..=3120).contains(&v)).count() < MIN_COEFFS {
            return true;
        }
        let mut f = c.map(|v| v % Q);
        inv_ntt(&mut f, &z);
        f.iter()
            .filter(|&&v| {
                let centred = if v > Q / 2 {
                    v as i32 - Q as i32
                } else {
                    v as i32
                };
                centred.unsigned_abs() > 208
            })
            .count()
            < MIN_COEFFS
    })
}

fn shake256(parts: &[&[u8]], out: &mut [u8]) {
    let mut h = Shake256::default();
    for p in parts {
        h.update(p);
    }
    h.finalize_xof().read(out);
}

/// The key structure probe signature for an ML-DSA-87 `public_key` and
/// `message` (pure ML-DSA, empty context): `c~ = SHAKE256(mu || 1024 zero
/// bytes)`, `z = 0`, `h = 0`, 4627 bytes. It verifies only for a key whose
/// `t1` gives every challenge a `w1` of zero, never for an honest key.
#[doc(hidden)]
pub fn key_structure_probe_signature(public_key: &[u8], message: &[u8]) -> Vec<u8> {
    let mut tr = [0u8; 64];
    shake256(&[public_key], &mut tr);
    let mut mu = [0u8; 64];
    shake256(&[&tr, &[0u8, 0u8], message], &mut mu);
    let mut sig = vec![0u8; ML_DSA_87_SIGNATURE_LENGTH];
    shake256(&[&mu, &[0u8; 1024]], &mut sig[..64]);
    // z = 0 packs as gamma1 = 2^19 in 20 bits, two coefficients per 5 bytes.
    for g in sig[64..64 + 7 * 640].as_chunks_mut::<5>().0 {
        g.copy_from_slice(&[0x00, 0x00, 0x08, 0x00, 0x80]);
    }
    // h = 0: the last 83 bytes stay zero.
    sig
}

/// Whether the key structure probe verifies against an ML-DSA-87
/// `public_key` for [`KEY_STRUCTURE_PROBE_MESSAGE`], with the plain ML-DSA-87
/// verifier.
#[doc(hidden)]
pub fn key_structure_probe_verifies(public_key: &[u8]) -> bool {
    // The FIPS 204 verifier itself, not ml_dsa_87::verify, which refuses
    // degenerate keys before verifying and would hide the probe's result.
    use fips204::traits::{SerDes, Verifier};
    let Ok(pk) = <[u8; ML_DSA_87_PUBLIC_KEY_LENGTH]>::try_from(public_key) else {
        return false;
    };
    let Ok(sig) = <[u8; ML_DSA_87_SIGNATURE_LENGTH]>::try_from(
        key_structure_probe_signature(public_key, KEY_STRUCTURE_PROBE_MESSAGE).as_slice(),
    ) else {
        return false;
    };
    match fips204::ml_dsa_87::PublicKey::try_from_bytes(pk) {
        Ok(k) => k.verify(KEY_STRUCTURE_PROBE_MESSAGE, &sig, &[]),
        Err(_) => false,
    }
}
