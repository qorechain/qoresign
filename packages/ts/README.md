# @qorechain/qoresign

Hybrid secp256k1 + ML-DSA-87 (FIPS 204) signing, verification and Sign In With QoreChain for wallets and backends on QoreChain.

```bash
npm install @qorechain/qoresign
```

- **Native lane:** hybrid signing and verification; the network requires the ML-DSA-87 signature by default.
- **EVM lane:** quantum-ready mode only (registered key plus an authorization window opened from the native lane).
- **SVM lane:** not open on the network yet.

```ts
import { addressFromPublicKey, deriveCanonicalPqKey, deriveClassicalKey, signHybrid } from "@qorechain/qoresign";

const classical = deriveClassicalKey({ mnemonic });
const address = addressFromPublicKey(classical.publicKey, "secp256k1").bech32;
const pqKey = deriveCanonicalPqKey({ mnemonic, address });

const { txBytes } = signHybrid({ chainId, accountNumber, bodyBytes, authInfoBytes, classicalKey: classical, pqKey });
```

Two entry points:

| Import | Contents |
|---|---|
| `@qorechain/qoresign` | offline: keys and addresses, hybrid signing, verification, key registration, Sign In With QoreChain, lane rules |
| `@qorechain/qoresign/network` | REST helpers: key status, sign-bytes version, simulation, broadcast, sign-in verification against the chain |

`resolveSignBytesVersion` reads the `pqc-sign-bytes-v2` protocol feature switch first; when the switch is not listed, is off, or the node cannot answer, it asks the applied upgrade plans, and it never answers v1 once a v2 upgrade plan is applied. `submitWithSignBytesFallback` retries a refused v1 transaction once over v2, never a v2 transaction over v1 unless you pass `allowV1Fallback: true`. `assertPqLayerMatchesRegisteredKey` and `inspectTransaction` check a layer over that one version, or over `signBytesVersion` when you pass it; `allowLegacyEither: true` also accepts the other version and is for diagnostics only, never for trust decisions.

`inspectTransaction` refuses (`TX_HASH_MISMATCH`) transaction bytes that do not hash to the requested hash, and reports the tier `pqc` only when both the classical signature and the ML-DSA-87 layer verify; a layer that is present but not verified gives `pqc-layer-present`. `simulateTx` and `broadcastTx` refuse (`NETWORK_UNAVAILABLE`) a success answer without gas used and a result, or without an integer code and the transaction's hash.

Documentation, specifications and examples: <https://github.com/qorechain/qoresign>.

Apache-2.0. Copyright 2026 QoreChain Association.
