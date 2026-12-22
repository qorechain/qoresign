// SPDX-License-Identifier: Apache-2.0

package qoresign_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	qoresign "github.com/qorechain/qoresign/go"
)

// TestKeyStructureV2Vectors checks vectors/key-structure-v2.json, whose
// verdicts come from the network's own key checks.
func TestKeyStructureV2Vectors(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "vectors", "key-structure-v2.json"))
	if err != nil {
		t.Fatalf("read key structure vectors: %v", err)
	}
	var kv struct {
		ProbeMessage string `json:"probeMessage"`
		Vectors      []struct {
			Name                   string
			AlgorithmID            int
			PublicKey              string
			WeakV2                 bool
			ProbeSignatureVerifies *bool
			ProbeSignatureSha256   string
		} `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &kv); err != nil {
		t.Fatalf("parse key structure vectors: %v", err)
	}
	if kv.ProbeMessage != string(qoresign.KeyStructureProbeMessage) || len(kv.Vectors) < 30 {
		t.Fatalf("unexpected key structure vectors")
	}
	probed := 0
	for _, c := range kv.Vectors {
		pk, err := hex.DecodeString(c.PublicKey)
		if err != nil {
			t.Fatalf("%s: %v", c.Name, err)
		}
		if got := qoresign.HasWeakKeyStructure(c.AlgorithmID, pk); got != c.WeakV2 {
			t.Errorf("%s: weak %v, want %v", c.Name, got, c.WeakV2)
		}
		if c.AlgorithmID != qoresign.AlgorithmMLDSA87 {
			continue
		}
		if got := qoresign.IsDegeneratePqPublicKey(pk); got != c.WeakV2 {
			t.Errorf("%s: IsDegeneratePqPublicKey %v, want %v", c.Name, got, c.WeakV2)
		}
		probe := qoresign.KeyStructureProbeSignature(pk, qoresign.KeyStructureProbeMessage)
		if len(probe) != qoresign.MLDSA87SignatureLength {
			t.Fatalf("%s: probe length %d", c.Name, len(probe))
		}
		sum := sha256.Sum256(probe)
		if hex.EncodeToString(sum[:]) != c.ProbeSignatureSha256 {
			t.Errorf("%s: probe bytes differ", c.Name)
		}
		if c.ProbeSignatureVerifies == nil {
			t.Fatalf("%s: no probe verdict", c.Name)
		}
		if got := qoresign.KeyStructureProbeVerifies(pk); got != *c.ProbeSignatureVerifies {
			t.Errorf("%s: probe verifies %v, want %v", c.Name, got, *c.ProbeSignatureVerifies)
		}
		// A key refused here is refused by every verifier, whatever the signature.
		if c.WeakV2 && qoresign.PqVerify(pk, qoresign.KeyStructureProbeMessage, probe) {
			t.Errorf("%s: PqVerify accepted a refused key", c.Name)
		}
		probed++
	}
	if probed < 20 {
		t.Fatalf("only %d ML-DSA-87 vectors", probed)
	}
}

func TestKeyStructureScope(t *testing.T) {
	if qoresign.HasWeakKeyStructure(qoresign.AlgorithmMLDSA87, make([]byte, 100)) ||
		qoresign.HasWeakKeyStructure(99, make([]byte, qoresign.MLDSA87PublicKeyLength)) {
		t.Fatal("judged a key outside the rule's scope")
	}
	if !qoresign.HasWeakKeyStructure(0, make([]byte, qoresign.MLDSA87PublicKeyLength)) ||
		!qoresign.HasWeakKeyStructure(qoresign.AlgorithmMLDSA65, make([]byte, 1952)) ||
		!qoresign.HasWeakKeyStructure(qoresign.AlgorithmMLKEM1024, make([]byte, 1568)) {
		t.Fatal("an all-zero public vector passed")
	}
	if qoresign.IsDegeneratePqPublicKey(make([]byte, 1952)) {
		t.Fatal("IsDegeneratePqPublicKey judged a non ML-DSA-87 size")
	}
}

func TestBuilderRefusesAKeyTheRuleRefuses(t *testing.T) {
	pq := testPq
	if qoresign.HasWeakKeyStructure(qoresign.AlgorithmMLDSA87, pq.PublicKey) {
		t.Fatal("honest key refused")
	}
	// Every t1 coefficient 512: four 10-bit values per 5 bytes.
	weak := bytes.Clone(pq.PublicKey)
	for i := 32; i < len(weak); i += 5 {
		copy(weak[i:], []byte{0x00, 0x02, 0x08, 0x20, 0x80})
	}
	if !qoresign.HasWeakKeyStructure(qoresign.AlgorithmMLDSA87, weak) {
		t.Fatal("t1 of 512s passed")
	}
	_, err := qoresign.BuildRegisterPqKeyMessage(qoresign.RegisterPqKeyArgs{
		ChainID: testChainID, Account: testAccount.Bech32,
		PqKey:              qoresign.PqKeyPair{PublicKey: weak, SecretKey: pq.SecretKey},
		ClassicalPublicKey: testClassical.PublicKey,
	})
	wantCode(t, err, qoresign.CodeInvalidArgument)
	if !strings.Contains(err.Error(), "the key's public vector is not the shape an honest key generation produces") {
		t.Fatalf("message: %v", err)
	}
}
