# Key derivation

QoreSign offers two ways to get an ML-DSA-87 key from a BIP-39 mnemonic. Full definitions: [spec/hd-derivation-draft.md](../../spec/hd-derivation-draft.md).

| | `deriveCanonicalPqKey` | `deriveHdPqKey` (draft) |
|---|---|---|
| Input | mnemonic + account address | mnemonic (or seed) + hardened path |
| Bound to the address | yes | no |
| Same key as QoreChain wallets | yes | no |
| Needs registration on chain | only if not registered yet | always |
| Stability | stable | may change before it is final |

Use the canonical derivation unless you need several post-quantum keys per seed that are independent of addresses.

The mnemonic must be in canonical form (lowercase words, single spaces). QoreSign refuses other spellings instead of normalizing them, because the phrase is part of the derivation input and a different spelling would give a different key.

## BIP-39 passphrase

The canonical ML-DSA-87 key does not depend on the BIP-39 passphrase. Its input is the mnemonic and the account address only. A passphrase passed to `deriveClassicalKey` changes the classical key and so the address; for that address, anyone who has the mnemonic can derive the canonical post-quantum key without knowing the passphrase. The passphrase therefore protects the classical half of a hybrid account, not the post-quantum half.

When a passphrase is used, QoreSign says so:

| Implementation | What it does |
| --- | --- |
| TypeScript | `deriveClassicalKey` logs `PASSPHRASE_WARNING` with `console.warn`, once per process |
| Go | `DeriveClassicalKey` logs `PassphraseWarning` with `log/slog` at level Warn, once per process |
| Python | `derive_classical_key` emits a `UserWarning` |
| Rust | no logging; `passphrase_warning(passphrase)` returns the text to show, or `None` |
| Swift, Kotlin | no logging; `passphraseWarning(passphrase)` returns the text to show, or nil / null |

The canonical derivation stays as it is: it is the key every QoreChain wallet registers, so changing its input would change every registered key.

Wallets that do not have the mnemonic (for example, keys held in hardware) cannot use the canonical derivation. They can generate a random ML-DSA-87 key with `pqKeyFromSeed(randomBytes(32))` or use the HD draft, and register that key.
