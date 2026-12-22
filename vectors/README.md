# Test vectors

`qoresign-v1.json` is generated from the TypeScript implementation (`pnpm build && pnpm vectors`) and checked by the TypeScript, Rust, Go, Swift, Kotlin and Python test suites. A change to the file is a change to the wire format: add a new file with a new version instead of editing this one.

Every key is derived from the public BIP-39 test mnemonic (`abandon ... about`). Never send funds to these accounts.

| Field | Contents |
|---|---|
| `accounts` | classical keys and addresses for `secp256k1` (`m/44'/118'/0'/0/0`) and `eth_secp256k1` (`m/44'/60'/0'/0/0`) accounts |
| `canonical` | canonical ML-DSA-87 public keys per address (`spec/hd-derivation-draft.md`) |
| `hd`, `hdRejected` | draft hierarchical derivation: public keys per path, and paths that must be refused |
| `hybridTx` | a `TxBody` and `AuthInfo`, account number and chain id, with the expected sign-bytes, ML-DSA-87 signature, final body, secp256k1 signature and `TxRaw` for sign-bytes `v2` and `v1` (`spec/hybrid-signing-v1.md`) |
| `proofOfPossession` | proof-of-possession message and signature |
| `registerMessage` | encoded `MsgRegisterPQCKeyV2` |
| `message` | arbitrary message signing: data, ADR-36 and ML-DSA-87 sign-bytes, signature (`spec/message-signing-v1.md`) |
| `siwq` | sign-in fields, rendered message, ADR-36 and ML-DSA-87 sign-bytes, signature, and a time at which it verifies (`spec/siwq-v1.md`) |

`key-structure-v2.json` lists public keys (ML-DSA-87, ML-DSA-65, ML-KEM-1024) with the network's verdict under the key structure rule, version 1 (`WeakV1`) and version 2 (`WeakV2`), and for ML-DSA-87 the SHA-256 of the key structure probe signature over `probeMessage` and whether it verifies (`spec/hybrid-signing-v1.md`). The Rust, Go and TypeScript suites check every vector; the Python, Swift and Kotlin suites check the ML-DSA-87 verdicts.

`siwq-timestamps-v1.json` lists SIWQ timestamps that create, parse, sign and verify must accept (with their Unix milliseconds) and ones they must refuse (`spec/siwq-v1.md`, Timestamps). The Rust, Go and TypeScript suites check it.

All byte strings are lowercase hex. ML-DSA-87 signatures are deterministic (FIPS 204, `rnd` = 32 zero bytes); secp256k1 signatures use RFC 6979 and low-S.
