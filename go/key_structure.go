// SPDX-License-Identifier: Apache-2.0
//
// Key structure rule, version 2: the network's check that a public key has
// the shape an honest key generation produces.
//
// A public key is refused when its public vector is not the shape an honest
// key generation produces. Version 1, for every polynomial (256
// coefficients):
//
//   - ML-DSA-87 / ML-DSA-65 (FIPS 204), pk = rho (32 bytes) || t1, t1 packed
//     as 10-bit little-endian coefficients, 4 per 5 bytes: at least 64
//     coefficients in [64, 959];
//   - ML-KEM-1024 (FIPS 203), t_hat = the first 4 x 384 bytes, 12-bit
//     coefficients: at least 64 coefficients in [208, 3120].
//
// Version 2 adds:
//
//   - ML-DSA: at least 64 t1 coefficients in [64, 447] or [576, 959];
//   - ML-DSA-87: the key structure probe (c~ = H(mu || w1Encode(0)), z = 0,
//     h = 0) must not verify for KeyStructureProbeMessage;
//   - ML-KEM-1024: t = NTT^-1(t_hat) (FIPS 203 Algorithm 10) has at least 64
//     coefficients whose centred value (in (-q/2, q/2]) is larger than 208 in
//     absolute value.
//
// An honest key is refused with probability below 1e-62: key generation
// needs no change.

package qoresign

import (
	"crypto/sha3"

	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
)

const (
	// AlgorithmMLKEM1024 is the algorithm id of ML-KEM-1024 in qorechain.pqc.v1.
	AlgorithmMLKEM1024 = 2
	// AlgorithmMLDSA65 is the algorithm id of ML-DSA-65 in qorechain.pqc.v1.
	AlgorithmMLDSA65 = 3
)

// KeyStructureProbeMessage is the fixed message the key structure probe is
// tried on (pure ML-DSA, empty context).
var KeyStructureProbeMessage = []byte("qorechain pqc key structure probe v2")

// WeakKeyStructureMessage is the refusal text of the key structure rule.
const WeakKeyStructureMessage = "the key's public vector is not the shape an honest key generation produces"

const (
	ksMinCoeffs          = 64
	ksPolyCoeffs         = 256
	ksRhoLen             = 32
	ksT1PolyBytes        = 320
	ksTHatPolyBytes      = 384
	ksMLDSA65PublicLen   = ksRhoLen + 6*ksT1PolyBytes
	ksMLKEM1024Polys     = 4
	ksMLKEM1024PublicLen = ksMLKEM1024Polys*ksTHatPolyBytes + 32
	ksQ                  = 3329
)

// HasWeakKeyStructure reports whether publicKey, a key of algorithmID, fails
// the key structure rule (version 2, which includes version 1). Judged:
// ML-DSA-87 (id 1, and 0 as the network reads it), ML-KEM-1024 (2) and
// ML-DSA-65 (3), each only at its exact size; anything else returns false.
// An all-zero public vector fails it.
func HasWeakKeyStructure(algorithmID int, publicKey []byte) bool {
	switch {
	case (algorithmID == 0 || algorithmID == AlgorithmMLDSA87) && len(publicKey) == MLDSA87PublicKeyLength:
		return weakT1(publicKey[ksRhoLen:], 8) || KeyStructureProbeVerifies(publicKey)
	case algorithmID == AlgorithmMLDSA65 && len(publicKey) == ksMLDSA65PublicLen:
		return weakT1(publicKey[ksRhoLen:], 6)
	case algorithmID == AlgorithmMLKEM1024 && len(publicKey) == ksMLKEM1024PublicLen:
		return weakTHat(publicKey[:ksMLKEM1024Polys*ksTHatPolyBytes])
	}
	return false
}

// weakT1: some t1 polynomial has fewer than 64 coefficients in [64, 959]
// (version 1) or in [64, 447] / [576, 959] (version 2). The version 2 band
// lies inside the version 1 range, so it decides both.
func weakT1(t1 []byte, k int) bool {
	for p := 0; p < k; p++ {
		b := t1[p*ksT1PolyBytes : (p+1)*ksT1PolyBytes]
		n := 0
		for i := 0; i < ksT1PolyBytes; i += 5 {
			for _, v := range [4]uint16{
				uint16(b[i]) | uint16(b[i+1]&0x03)<<8,
				uint16(b[i+1]>>2) | uint16(b[i+2]&0x0f)<<6,
				uint16(b[i+2]>>4) | uint16(b[i+3]&0x3f)<<4,
				uint16(b[i+3]>>6) | uint16(b[i+4])<<2,
			} {
				if (v >= 64 && v <= 447) || (v >= 576 && v <= 959) {
					n++
				}
			}
		}
		if n < ksMinCoeffs {
			return true
		}
	}
	return false
}

// ksZetas[i] = 17^BitRev7(i) mod q (FIPS 203, Appendix A).
var ksZetas = func() [128]uint32 {
	var z [128]uint32
	for i := range z {
		r := 0
		for b := 0; b < 7; b++ {
			if i&(1<<b) != 0 {
				r |= 1 << (6 - b)
			}
		}
		v := uint32(1)
		for e := 0; e < r; e++ {
			v = v * 17 % ksQ
		}
		z[i] = v
	}
	return z
}()

// ksInvNTT is FIPS 203 Algorithm 10 (NTT^-1) on coefficients reduced mod q,
// ending with the multiplication by 128^-1 = 3303 mod q.
func ksInvNTT(f *[ksPolyCoeffs]uint32) {
	i := 127
	for length := 2; length <= 128; length <<= 1 {
		for start := 0; start < ksPolyCoeffs; start += 2 * length {
			zeta := ksZetas[i]
			i--
			for j := start; j < start+length; j++ {
				t := f[j]
				f[j] = (t + f[j+length]) % ksQ
				f[j+length] = zeta * ((f[j+length] + ksQ - t) % ksQ) % ksQ
			}
		}
	}
	for j := range f {
		f[j] = f[j] * 3303 % ksQ
	}
}

// weakTHat. Version 1: some t_hat polynomial has fewer than 64 coefficients
// in [208, 3120] (a coefficient not reduced mod q does not count). Version 2:
// some polynomial of t = NTT^-1(t_hat) (coefficients reduced mod q first)
// has fewer than 64 coefficients with |centred value| > 208.
func weakTHat(tHat []byte) bool {
	for p := 0; p < ksMLKEM1024Polys; p++ {
		b := tHat[p*ksTHatPolyBytes : (p+1)*ksTHatPolyBytes]
		var f [ksPolyCoeffs]uint32
		mid := 0
		for i, j := 0, 0; i < ksTHatPolyBytes; i, j = i+3, j+2 {
			f[j] = uint32(b[i]) | uint32(b[i+1]&0x0f)<<8
			f[j+1] = uint32(b[i+1]>>4) | uint32(b[i+2])<<4
		}
		for j := range f {
			if f[j] >= 208 && f[j] <= 3120 {
				mid++
			}
			f[j] %= ksQ
		}
		if mid < ksMinCoeffs {
			return true
		}
		ksInvNTT(&f)
		n := 0
		for _, v := range f {
			c := int32(v)
			if c > ksQ/2 {
				c -= ksQ
			}
			if c > 208 || c < -208 {
				n++
			}
		}
		if n < ksMinCoeffs {
			return true
		}
	}
	return false
}

func ksShake256(n int, parts ...[]byte) []byte {
	h := sha3.NewSHAKE256()
	for _, p := range parts {
		_, _ = h.Write(p)
	}
	out := make([]byte, n)
	_, _ = h.Read(out)
	return out
}

// KeyStructureProbeSignature returns the key structure probe signature
// for an ML-DSA-87 publicKey and message (pure ML-DSA, empty context):
// c~ = SHAKE256(mu || 1024 zero bytes), z = 0, h = 0, 4627 bytes. It verifies
// only for a key whose t1 gives every challenge a w1 of zero, never for an
// honest key.
func KeyStructureProbeSignature(publicKey, message []byte) []byte {
	tr := ksShake256(64, publicKey)
	mu := ksShake256(64, tr, []byte{0, 0}, message)
	sig := make([]byte, MLDSA87SignatureLength)
	copy(sig, ksShake256(64, mu, make([]byte, 1024)))
	// z = 0 packs as gamma1 = 2^19 in 20 bits, two coefficients per 5 bytes.
	z := sig[64 : 64+7*640]
	for i := 0; i < len(z); i += 5 {
		z[i+2] = 0x08
		z[i+4] = 0x80
	}
	// h = 0: the last 83 bytes stay zero.
	return sig
}

// KeyStructureProbeVerifies reports whether the key structure probe
// verifies against an ML-DSA-87 publicKey for KeyStructureProbeMessage, with
// the plain ML-DSA-87 verifier.
func KeyStructureProbeVerifies(publicKey []byte) (ok bool) {
	if len(publicKey) != MLDSA87PublicKeyLength {
		return false
	}
	defer func() {
		if recover() != nil {
			ok = false
		}
	}()
	// The FIPS 204 verifier itself, not pqc.MLDSA87.Verify, which refuses
	// weak keys before verifying and would hide the probe's result.
	var pk mldsa87.PublicKey
	if pk.UnmarshalBinary(publicKey) != nil {
		return false
	}
	return mldsa87.Verify(&pk, KeyStructureProbeMessage, nil,
		KeyStructureProbeSignature(publicKey, KeyStructureProbeMessage))
}
