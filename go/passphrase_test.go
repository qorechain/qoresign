// SPDX-License-Identifier: Apache-2.0

package qoresign_test

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"

	qoresign "github.com/qorechain/qoresign/go"
)

func TestPassphrase(t *testing.T) {
	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })
	qoresign.ResetPassphraseWarning()

	plain := must(qoresign.DeriveClassicalKey(testMnemonic, qoresign.DeriveClassicalOptions{}))
	if buf.Len() != 0 {
		t.Fatalf("warned without a passphrase: %s", buf.String())
	}
	withPhrase := must(qoresign.DeriveClassicalKey(testMnemonic, qoresign.DeriveClassicalOptions{Passphrase: "extra words"}))
	if bytes.Equal(plain.PublicKey, withPhrase.PublicKey) {
		t.Fatal("the passphrase did not change the classical key")
	}
	if !strings.Contains(buf.String(), "does not depend on the passphrase") || !strings.Contains(buf.String(), "level=WARN") {
		t.Fatalf("warning: %q", buf.String())
	}
	// Once per process.
	n := buf.Len()
	must(qoresign.DeriveClassicalKey(testMnemonic, qoresign.DeriveClassicalOptions{Passphrase: "other words"}))
	if buf.Len() != n {
		t.Fatalf("warned twice: %s", buf.String())
	}

	// The canonical key of the passphrase address takes no passphrase: anyone with the mnemonic derives the same key.
	addr := must(qoresign.AddressFromPublicKey(withPhrase.PublicKey, qoresign.Secp256k1)).Bech32
	a := must(qoresign.DeriveCanonicalPqKey(testMnemonic, addr))
	b := must(qoresign.DeriveCanonicalPqKey(testMnemonic, addr))
	if !bytes.Equal(a.PublicKey, b.PublicKey) {
		t.Fatal("canonical key is not deterministic")
	}
	if !strings.Contains(qoresign.PassphraseWarning, "does not depend on the passphrase") {
		t.Fatal(qoresign.PassphraseWarning)
	}
}
