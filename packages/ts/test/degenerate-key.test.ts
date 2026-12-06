// SPDX-License-Identifier: Apache-2.0
import { shake256 } from "@noble/hashes/sha3.js";
import { describe, expect, it } from "vitest";
import {
  ML_DSA_87_SIGNATURE_LENGTH,
  addressFromPublicKey,
  deriveCanonicalPqKey,
  deriveClassicalKey,
  pqVerify,
  proofOfPossessionMessage,
  verifyProofOfPossession,
} from "./helpers.js";

const MNEMONIC =
  "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const CHAIN_ID = "qorechain-diana";
const account = addressFromPublicKey(deriveClassicalKey({ mnemonic: MNEMONIC }).publicKey, "secp256k1");
const pqKey = deriveCanonicalPqKey({ mnemonic: MNEMONIC, address: account.bech32 });

function concat(...parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
}

/**
 * ML-DSA-87 signature that any public key with an all-zero t1 accepts: z = 0
 * and no hints make w1 zero, so the challenge only hashes public data.
 */
function forgeForZeroT1(publicKey: Uint8Array, message: Uint8Array): Uint8Array {
  const h = (...p: Uint8Array[]) => shake256(concat(...p), { dkLen: 64 });
  const tr = h(publicKey);
  const mu = h(tr, new Uint8Array([0, 0]), message);
  const cTilde = h(mu, new Uint8Array(1024));
  const z = new Uint8Array(7 * 640);
  for (let i = 0; i < z.length; i += 5) z.set([0, 0, 0x08, 0, 0x80], i);
  return concat(cTilde, z, new Uint8Array(83));
}

describe("verifiers and an all-zero t1 key", () => {
  const degenerate = pqKey.publicKey.slice();
  degenerate.fill(0, 32);
  const msg = new TextEncoder().encode("any message");

  it("pqVerify refuses it", () => {
    const forged = forgeForZeroT1(degenerate, msg);
    expect(forged.length).toBe(ML_DSA_87_SIGNATURE_LENGTH);
    expect(pqVerify(degenerate, msg, forged)).toBe(false);
  });

  it("verifyProofOfPossession refuses it", () => {
    const popMsg = proofOfPossessionMessage({ chainId: CHAIN_ID, account: account.bech32, publicKey: degenerate });
    const proof = forgeForZeroT1(degenerate, popMsg);
    expect(
      verifyProofOfPossession({ chainId: CHAIN_ID, account: account.bech32, publicKey: degenerate, proof }),
    ).toBe(false);
  });

  it("the forged shape does not verify for a real key", () => {
    expect(pqVerify(pqKey.publicKey, msg, forgeForZeroT1(pqKey.publicKey, msg))).toBe(false);
  });
});
