# Changelog

All notable changes are listed here. Versions follow [Semantic Versioning](https://semver.org); before 1.0, a minor version may contain breaking changes, which are always called out.

## [0.3.3] - 2026-12-25

### Changed

- Dependency updates (Rust, Python, Swift, Kotlin and Android). Keys and signatures are unchanged, byte for byte.
- The Rust crate and the TypeScript package now state the lowest version of each dependency they work with (Cargo default requirements such as `0.5.2`, npm ranges such as `^2.4.0`) instead of one exact version, so applications can take newer compatible releases of those libraries without waiting for a QoreSign release. The committed `Cargo.lock` and `pnpm-lock.yaml` still fix the versions that our own builds and tests use. The TypeScript dependency on `@qorechain/pqc` stays exact. The Go module changes only its version number.

## [0.3.2] - 2026-12-22

### Behaviour changes

- The ML-DSA-87 key check shared by every verifier and by the registration builder (`is_degenerate_pq_public_key` / `IsDegeneratePqPublicKey` / `isDegeneratePqPublicKey`, and so the Python, Swift and Kotlin bindings) now applies the network's key structure rule, version 2, instead of refusing only an all-zero `t1`: every `t1` polynomial needs at least 64 of its 256 coefficients in `[64, 447]` or `[576, 959]`, and the key structure probe must not verify. Verification returns false for such a key and `buildRegisterPqKeyMessage` refuses it with `INVALID_ARGUMENT` and the text "the key's public vector is not the shape an honest key generation produces". An honest key generation never produces such a key (probability below 1e-62), so key generation is unchanged.

### Added

- `hasWeakKeyStructure` (TypeScript), `HasWeakKeyStructure` (Go) and `has_weak_key_structure` (Rust): the key structure rule, version 2, for ML-DSA-87, ML-DSA-65 and ML-KEM-1024 public keys by algorithm id, with `ALGORITHM_ML_KEM_1024` (2), `ALGORITHM_ML_DSA_65` (3), `KEY_STRUCTURE_PROBE_MESSAGE` and `WEAK_KEY_STRUCTURE_MESSAGE`. Shared vectors with the network's verdicts in `vectors/key-structure-v2.json`, checked by every test suite.

### Changed

- Updated the post-quantum library to qorechain-pqc 0.2.6. Rust pins qorechain-pqc =0.2.6, TypeScript pins @qorechain/pqc 0.2.6 and Go requires qorechain-pqc/go v0.2.6. The key structure probe is checked with the FIPS 204 verifier itself, so Rust now depends on fips204 =0.5.1, TypeScript on @noble/post-quantum 0.7.1 and Go on circl directly.

## [0.3.1] - 2026-12-17

### Changed

- Updated the post-quantum library to qorechain-pqc 0.2.5 (ML-DSA dependency update, degenerate public keys refused).

## [0.3.0] - 2026-12-15

### Changed (breaking)

- Sign In With QoreChain: the expected chain id is required by every verifier (TypeScript `chainId` in `verifySiwq` / `verifySiwqWithChain`, Go `VerifySiwqOptions.ChainID`, Rust `VerifySiwqArgs::chain_id`, now a `&str` and a parameter of `VerifySiwqArgs::new` before `pq_public_key`, and the Python, Swift and Kotlin `verify_siwq` / `verifySiwq`, where `chain_id` / `chainId` is now a required parameter placed after `nonce`). A missing or empty value fails with `INVALID_ARGUMENT`.
- Sign In With QoreChain: the maximum age (default 10 minutes, counted from `Issued At`) applies to every message, also when its `Expiration Time` is later. An earlier `Expiration Time` still applies. Servers that issue messages valid for longer must pass a larger maximum age.
- Sign In With QoreChain: the domain must be a bare host (DNS name, IPv4 or bracketed IPv6) with an optional port, when creating, parsing, signing and verifying; a scheme, path, query, fragment or user information is refused with `SIWQ_MALFORMED`. Verifiers also refuse, with `SIWQ_DOMAIN_MISMATCH`, a message whose URI has no host, carries user information, or whose host (and port, when the domain has one) differs from the domain.
- TypeScript `inspectTransaction` reports the tier `pqc` only when both the classical signature and the ML-DSA-87 layer verify. A transaction that carries the layer but whose signatures could not be checked or did not verify gets the new tier `pqc-layer-present`.
- TypeScript `submitWithSignBytesFallback` and Go `SubmitWithSignBytesFallback` retry a transaction refused for its sign-bytes version only from v1 to v2. A transaction signed over v2 is not signed again over v1 unless the caller sets the new `allowV1Fallback` / `SubmitArgs.AllowV1Fallback` option.

### Fixed

- Sign-bytes version resolution (TypeScript `resolveSignBytesVersion`, Go `ResolveSignBytesVersion`) no longer answers v1 because the protocol feature list does not list the `pqc-sign-bytes-v2` switch or lists it as off. In both cases it asks the applied upgrade plans, as the QoreChain SDK does: v2 once one of the plans that moved the network to v2 is applied. A switch listed as off gives v1 only while none of them is applied.
- TypeScript `inspectTransaction` refuses, with the new error code `TX_HASH_MISMATCH`, transaction bytes whose SHA-256 is not the requested hash, before decoding them.
- TypeScript `simulateTx` and Go `SimulateTx` refuse a success answer without an integer `gas_info.gas_used` or without a `result` object (`NETWORK_UNAVAILABLE`), instead of reporting zero gas and no balance changes.
- TypeScript `broadcastTx` and Go `BroadcastTx` refuse a `tx_response` without an integer `code` or without a 64-character hex `txhash` equal to the SHA-256 of the broadcast bytes (`NETWORK_UNAVAILABLE`), instead of reporting success with an empty hash.

- ML-DSA-87 verification (Rust `pq_verify`, Go `PqVerify`, TypeScript `pqVerify`, and the Python, Swift and Kotlin bindings over the Rust core) returns false for a public key whose `t1` part is all zero, the same key the network refuses and `buildRegisterPqKeyMessage` already refused. Every verifier built on it follows: proof of possession, the transaction layer, signed messages and Sign In With QoreChain. The check and the exact 2592-byte length check sit in one predicate (`is_degenerate_pq_public_key` / `IsDegeneratePqPublicKey` / `isDegeneratePqPublicKey`) shared by verifiers and builders.

### Added

- The canonical ML-DSA-87 key does not depend on the BIP-39 passphrase; a passphrase changes only the classical key and its address. This is now documented on `deriveClassicalKey` / `deriveCanonicalPqKey` in every implementation and in `docs/guides/key-derivation.md`, and a passphrase passed to classical derivation is reported: TypeScript logs `PASSPHRASE_WARNING` with `console.warn` and Go logs `PassphraseWarning` with `log/slog` (once per process), Python emits a `UserWarning`, and Rust `passphrase_warning` (Swift and Kotlin `passphraseWarning`) returns the text to show. Derivation is unchanged.

## [0.2.0] - 2026-11-11

Security details will be published separately.

### Changed

- Sign In With QoreChain: verification applies a maximum age to a message without `Expiration Time`, counted from `Issued At`: 600 seconds (10 minutes) by default, configurable through a new option in every binding (Rust `VerifySiwqArgs::max_age_seconds`, Go `VerifySiwqOptions.MaxAge`, TypeScript `maxAgeSeconds`, Python `max_age_seconds`, Swift `maxAgeSeconds`, Kotlin `maxAgeSeconds`). An older message fails with `SIWQ_EXPIRED`; a zero or negative value fails with `INVALID_ARGUMENT`. The specification now says servers SHOULD require `Expiration Time`.
- Sign In With QoreChain timestamps (`Issued At`, `Expiration Time`, `Not Before`) follow one strict RFC 3339 grammar, applied the same way when creating, parsing, signing and verifying a message: hour 00 to 23, minute and second 00 to 59, real calendar dates, uppercase `Z` or an offset within 00:00 to 23:59. A timestamp outside it fails with `SIWQ_MALFORMED`. Shared vectors in `vectors/siwq-timestamps-v1.json`.
- `assertPqLayerMatchesRegisteredKey` / `AssertPqLayerMatchesRegisteredKey` and `inspectTransaction` check the ML-DSA-87 layer against the sign-bytes version the network uses, or the one passed in the new `signBytesVersion` / `SignBytesVersion` option. Accepting a layer over either version needs the explicit diagnostic option `allowLegacyEither` / `AllowLegacyEither`.
- Sign-bytes version resolution (`resolveSignBytesVersion` / `ResolveSignBytesVersion`) reads the `pqc-sign-bytes-v2` entry of the network's protocol feature list first. When the list can be read it decides the version (not listed means v1); the applied-upgrade check is used only when the list cannot be read.
- FFI: `verify_siwq` takes the maximum age as a new last parameter, so every native library (xcframework, JVM, Android, Python wheels) is rebuilt for this version.

### Added

- Go `ParseSiwqTimestamp` and TypeScript `parseSiwqTimestamp`, which return the Unix milliseconds of a timestamp in the grammar above.
- Go `FetchProtocolFeature` and TypeScript `fetchProtocolFeature`, `PROTOCOL_FEATURES_PATH` and `SIGN_BYTES_V2_FEATURE`.

### Fixed

- Python: the Linux wheels were built without their generated bindings (`import qoresign` failed with `cannot import name 'qoresign_ffi'`). The native library on Linux now keeps the symbols the bindings are generated from, and the build checks that every wheel carries them.

### Migration from 0.1.x

- A sign-in message without `Expiration Time` is refused once it is older than 10 minutes. Set `expirationTime` on every message your server issues, or pass a larger maximum age if you need one.
- The registered-key layer check no longer accepts a layer over either sign-bytes version by default. It uses the network's version; pass `signBytesVersion: "v1"` for a transaction committed before the network moved to v2, or `allowLegacyEither: true` for diagnostics only.
- Rust, Go and TypeScript (and the Python, Swift and Kotlin bindings over the Rust core) refuse timestamps outside the grammar, including `24:00:00`, leap seconds, a space separator, lowercase `t` or `z` and an offset without a colon. Messages created by QoreSign already use the grammar.
- Swift, Kotlin and Python: upgrade the package and its native library together; a 0.1.x native library does not match the 0.2.0 bindings.

## [0.1.1] - 2026-10-27

### Added

- Python package `qorechain-qoresign` (import `qoresign`), bindings over the Rust implementation: wheels for macOS, Linux (manylinux2014) and Windows, Python 3.9+, checked against `vectors/qoresign-v1.json`.
- TypeScript `@qorechain/qoresign/network`: `inspectTransaction` (messages, signer, fee, ML-DSA-87 layer verified against the registered key, security tier) and `fetchEvmWindow`.

### Fixed

- The Swift xcframework zip no longer contains a resource-fork folder.
- The macOS native libraries (Kotlin and Python packages) no longer record the build directory as their install name.

## [0.1.0] - 2026-10-27

First release, in TypeScript, Rust, Go, Swift and Kotlin.

### Added

- Canonical ML-DSA-87 key derivation (the key QoreChain wallets register) and a draft hardened-only HD derivation.
- Hybrid secp256k1 + ML-DSA-87 signing of native-lane transactions (`signHybrid`, `signPqLayer`), deterministic by default, with sign-bytes versions v1 and v2.
- Local verification of hybrid transactions and of a dApp-provided ML-DSA-87 layer.
- Proof of possession and `MsgRegisterPQCKeyV2` construction.
- Sign In With QoreChain: message format, signing and verification (ADR-36 secp256k1 plus ML-DSA-87).
- Arbitrary message signing (`signMessage` / `verifyMessage`): ADR-36 plus ML-DSA-87 over `"qorechain-msg-v1|" + chainId + "|" + data`, and the list of reserved ML-DSA-87 signing domains.
- Lane rules: native hybrid, EVM quantum-ready only, SVM unavailable.
- Network helpers (TypeScript and Go): key status, sign-bytes version, simulation with balance changes and a gas limit suggestion, broadcast with a single sign-bytes fallback, sign-in verification against the key on chain.
- Specifications and shared test vectors (`vectors/qoresign-v1.json`).
