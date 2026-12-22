// SPDX-License-Identifier: Apache-2.0
import { readFileSync } from "node:fs";
import { sha256 } from "@noble/hashes/sha2.js";
import { describe, expect, it } from "vitest";
import { keyStructureProbeSignature, keyStructureProbeVerifies } from "../src/key-structure.js";
import {
  ALGORITHM_ML_DSA_65,
  ALGORITHM_ML_DSA_87,
  ALGORITHM_ML_KEM_1024,
  KEY_STRUCTURE_PROBE_MESSAGE,
  ML_DSA_87_PUBLIC_KEY_LENGTH,
  ML_DSA_87_SIGNATURE_LENGTH,
  WEAK_KEY_STRUCTURE_MESSAGE,
  addressFromPublicKey,
  buildRegisterPqKeyMessage,
  deriveCanonicalPqKey,
  deriveClassicalKey,
  fromHex,
  hasWeakKeyStructure,
  isDegeneratePqPublicKey,
  pqVerify,
  toHex,
} from "./helpers.js";

interface KeyStructureVector {
  Name: string;
  AlgorithmID: number;
  PublicKey: string;
  WeakV2: boolean;
  ProbeSignatureVerifies?: boolean;
  ProbeSignatureSha256?: string;
}

const file = JSON.parse(readFileSync(new URL("../../../vectors/key-structure-v2.json", import.meta.url), "utf8")) as {
  probeMessage: string;
  vectors: KeyStructureVector[];
};

describe("vectors/key-structure-v2.json", () => {
  it("has the probe message and enough vectors", () => {
    expect(new TextEncoder().encode(file.probeMessage)).toEqual(KEY_STRUCTURE_PROBE_MESSAGE);
    expect(file.vectors.length).toBeGreaterThanOrEqual(30);
    expect(file.vectors.filter((c) => c.AlgorithmID === ALGORITHM_ML_DSA_87).length).toBeGreaterThanOrEqual(20);
  });

  for (const c of file.vectors) {
    it(c.Name, () => {
      const pk = fromHex(c.PublicKey);
      expect(hasWeakKeyStructure(c.AlgorithmID, pk)).toBe(c.WeakV2);
      if (c.AlgorithmID !== ALGORITHM_ML_DSA_87) return;
      expect(isDegeneratePqPublicKey(pk)).toBe(c.WeakV2);
      const probe = keyStructureProbeSignature(pk, KEY_STRUCTURE_PROBE_MESSAGE);
      expect(probe.length).toBe(ML_DSA_87_SIGNATURE_LENGTH);
      expect(toHex(sha256(probe))).toBe(c.ProbeSignatureSha256);
      expect(keyStructureProbeVerifies(pk)).toBe(c.ProbeSignatureVerifies);
      // A key refused here is refused by every verifier, whatever the signature.
      if (c.WeakV2) expect(pqVerify(pk, KEY_STRUCTURE_PROBE_MESSAGE, probe)).toBe(false);
    });
  }
});

describe("key structure rule", () => {
  it("judges only the exact sizes of the known algorithms", () => {
    expect(hasWeakKeyStructure(ALGORITHM_ML_DSA_87, new Uint8Array(100))).toBe(false);
    expect(hasWeakKeyStructure(99, new Uint8Array(ML_DSA_87_PUBLIC_KEY_LENGTH))).toBe(false);
    expect(hasWeakKeyStructure(0, new Uint8Array(ML_DSA_87_PUBLIC_KEY_LENGTH))).toBe(true);
    expect(hasWeakKeyStructure(ALGORITHM_ML_DSA_65, new Uint8Array(1952))).toBe(true);
    expect(hasWeakKeyStructure(ALGORITHM_ML_KEM_1024, new Uint8Array(1568))).toBe(true);
    expect(isDegeneratePqPublicKey(new Uint8Array(1952))).toBe(false);
  });

  it("buildRegisterPqKeyMessage refuses a key the rule refuses", () => {
    const mnemonic =
      "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    const classical = deriveClassicalKey({ mnemonic });
    const account = addressFromPublicKey(classical.publicKey, "secp256k1");
    const pqKey = deriveCanonicalPqKey({ mnemonic, address: account.bech32 });
    expect(hasWeakKeyStructure(ALGORITHM_ML_DSA_87, pqKey.publicKey)).toBe(false);
    // Every t1 coefficient 512: four 10-bit values per 5 bytes.
    const weak = pqKey.publicKey.slice();
    for (let i = 32; i < weak.length; i += 5) weak.set([0x00, 0x02, 0x08, 0x20, 0x80], i);
    expect(hasWeakKeyStructure(ALGORITHM_ML_DSA_87, weak)).toBe(true);
    expect(() =>
      buildRegisterPqKeyMessage({
        chainId: "qorechain-diana",
        account: account.bech32,
        pqKey: { ...pqKey, publicKey: weak },
        classicalPublicKey: classical.publicKey,
      }),
    ).toThrow(WEAK_KEY_STRUCTURE_MESSAGE);
  });
});
