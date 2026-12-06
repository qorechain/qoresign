// SPDX-License-Identifier: Apache-2.0

package qoresign_test

import (
	"testing"

	qoresign "github.com/qorechain/qoresign/go"
	"golang.org/x/crypto/sha3"
)

// forgeForZeroT1 returns an ML-DSA-87 signature that any public key with an
// all-zero t1 accepts: z = 0 and no hints make w1 zero, so the challenge only
// hashes public data.
func forgeForZeroT1(publicKey, message []byte) []byte {
	shake := func(parts ...[]byte) []byte {
		h := sha3.NewShake256()
		for _, p := range parts {
			h.Write(p)
		}
		out := make([]byte, 64)
		h.Read(out)
		return out
	}
	tr := shake(publicKey)
	mu := shake(tr, []byte{0, 0}, message)
	sig := shake(mu, make([]byte, 1024))
	for i := 0; i < 7*256/2; i++ {
		sig = append(sig, 0, 0, 0x08, 0, 0x80)
	}
	sig = append(sig, make([]byte, 83)...)
	return sig
}

func TestVerifiersRefuseAnAllZeroT1Key(t *testing.T) {
	degenerate := append([]byte(nil), testPq.PublicKey...)
	clear(degenerate[32:])
	msg := []byte("any message")
	forged := forgeForZeroT1(degenerate, msg)
	if len(forged) != qoresign.MLDSA87SignatureLength {
		t.Fatalf("forged signature length %d", len(forged))
	}
	if qoresign.PqVerify(degenerate, msg, forged) {
		t.Fatal("PqVerify accepted a signature for an all-zero t1 key")
	}
	popMsg := must(qoresign.ProofOfPossessionMessage(testChainID, testAccount.Bech32, qoresign.AlgorithmMLDSA87, degenerate))
	if must(qoresign.VerifyProofOfPossession(testChainID, testAccount.Bech32, degenerate, forgeForZeroT1(degenerate, popMsg))) {
		t.Fatal("VerifyProofOfPossession accepted an all-zero t1 key")
	}
	if qoresign.PqVerify(testPq.PublicKey, msg, forgeForZeroT1(testPq.PublicKey, msg)) {
		t.Fatal("the forged shape verified for a real key")
	}
}
