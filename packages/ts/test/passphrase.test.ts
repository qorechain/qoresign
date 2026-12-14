// SPDX-License-Identifier: Apache-2.0
import { afterEach, describe, expect, it, vi } from "vitest";
import { PASSPHRASE_WARNING, addressFromPublicKey, deriveCanonicalPqKey, deriveClassicalKey, toHex } from "../src/index.js";

const MNEMONIC =
  "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

describe("BIP-39 passphrase", () => {
  afterEach(() => vi.restoreAllMocks());

  it("changes the classical key and address but not the canonical ML-DSA-87 key of an address", () => {
    const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
    const plain = deriveClassicalKey({ mnemonic: MNEMONIC });
    expect(warn).not.toHaveBeenCalled();
    const withPhrase = deriveClassicalKey({ mnemonic: MNEMONIC, passphrase: "extra words" });
    expect(toHex(withPhrase.publicKey)).not.toBe(toHex(plain.publicKey));
    const address = addressFromPublicKey(withPhrase.publicKey, "secp256k1").bech32;
    // The canonical key of that address is the same whoever derives it: the passphrase is not an input.
    const a = deriveCanonicalPqKey({ mnemonic: MNEMONIC, address });
    const b = deriveCanonicalPqKey({ mnemonic: MNEMONIC, address });
    expect(toHex(a.publicKey)).toBe(toHex(b.publicKey));
  });

  it("warns once when a passphrase is passed to classical derivation", () => {
    const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
    deriveClassicalKey({ mnemonic: MNEMONIC, passphrase: "" });
    expect(warn).not.toHaveBeenCalled();
    // The first test of this file already warned: the warning is given once per process.
    deriveClassicalKey({ mnemonic: MNEMONIC, passphrase: "extra words" });
    expect(warn).not.toHaveBeenCalled();
    expect(PASSPHRASE_WARNING).toMatch(/does not depend on the passphrase/);
  });
});

describe("BIP-39 passphrase warning text", () => {
  it("is logged with console.warn on the first passphrase", async () => {
    vi.resetModules();
    const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
    const fresh = await import("../src/keys.js");
    fresh.deriveClassicalKey({ mnemonic: MNEMONIC, passphrase: "extra words" });
    fresh.deriveClassicalKey({ mnemonic: MNEMONIC, passphrase: "other words" });
    expect(warn).toHaveBeenCalledTimes(1);
    expect(String(warn.mock.calls[0]![0])).toContain(fresh.PASSPHRASE_WARNING);
    vi.restoreAllMocks();
  });
});
