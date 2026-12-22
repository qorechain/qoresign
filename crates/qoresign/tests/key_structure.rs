// SPDX-License-Identifier: Apache-2.0
//
// Key structure rule version 2 against vectors/key-structure-v2.json, whose
// verdicts come from the network's own key checks.

use qoresign::*;
use serde_json::Value;

fn vectors() -> Value {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../vectors/key-structure-v2.json"
    );
    let text = std::fs::read_to_string(path).expect("read vectors/key-structure-v2.json");
    serde_json::from_str(&text).expect("parse key structure vectors")
}

fn sha256_hex(b: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(b))
}

#[test]
fn key_structure_v2_vectors() {
    let v = vectors();
    assert_eq!(
        v["probeMessage"].as_str().unwrap().as_bytes(),
        KEY_STRUCTURE_PROBE_MESSAGE
    );
    let cases = v["vectors"].as_array().unwrap();
    assert!(cases.len() >= 30);
    let mut probed = 0;
    for c in cases {
        let name = c["Name"].as_str().unwrap();
        let algo = u32::try_from(c["AlgorithmID"].as_u64().unwrap()).unwrap();
        let pk = hex::decode(c["PublicKey"].as_str().unwrap()).unwrap();
        let weak = c["WeakV2"].as_bool().unwrap();
        assert_eq!(has_weak_key_structure(algo, &pk), weak, "{name}");
        if algo != ALGORITHM_ML_DSA_87 {
            continue;
        }
        assert_eq!(pk.len(), ML_DSA_87_PUBLIC_KEY_LENGTH, "{name}");
        // The predicate every ML-DSA-87 verifier and builder calls.
        assert_eq!(is_degenerate_pq_public_key(&pk), weak, "{name}");
        let probe = key_structure_probe_signature(&pk, KEY_STRUCTURE_PROBE_MESSAGE);
        assert_eq!(probe.len(), ML_DSA_87_SIGNATURE_LENGTH, "{name}");
        assert_eq!(
            sha256_hex(&probe),
            c["ProbeSignatureSha256"].as_str().unwrap(),
            "{name}"
        );
        assert_eq!(
            key_structure_probe_verifies(&pk),
            c["ProbeSignatureVerifies"].as_bool().unwrap(),
            "{name}"
        );
        // A key refused here is refused by every verifier, whatever the signature.
        if weak {
            assert!(
                !pq_verify(&pk, KEY_STRUCTURE_PROBE_MESSAGE, &probe),
                "{name}"
            );
        }
        probed += 1;
    }
    assert!(probed >= 20);
}

#[test]
fn key_structure_scope() {
    // Only the exact sizes of the known algorithms are judged.
    assert!(!has_weak_key_structure(ALGORITHM_ML_DSA_87, &[0u8; 100]));
    assert!(!has_weak_key_structure(
        99,
        &[0u8; ML_DSA_87_PUBLIC_KEY_LENGTH]
    ));
    assert!(has_weak_key_structure(
        0,
        &[0u8; ML_DSA_87_PUBLIC_KEY_LENGTH]
    ));
    assert!(has_weak_key_structure(ALGORITHM_ML_DSA_65, &[0u8; 1952]));
    assert!(has_weak_key_structure(ALGORITHM_ML_KEM_1024, &[0u8; 1568]));
    assert!(!is_degenerate_pq_public_key(&[0u8; 1952]));
}

#[test]
fn builder_refuses_a_key_the_rule_refuses() {
    let mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    let classical = derive_classical_key(mnemonic, ClassicalKeyType::Secp256k1, 0).unwrap();
    let account =
        address_from_public_key(&classical.public_key, ClassicalKeyType::Secp256k1).unwrap();
    let mut pq = derive_canonical_pq_key(mnemonic, &account.bech32).unwrap();
    assert!(!has_weak_key_structure(ALGORITHM_ML_DSA_87, &pq.public_key));
    // Every t1 coefficient 512: four 10-bit values per 5 bytes.
    for chunk in pq.public_key[32..].chunks_mut(5) {
        chunk.copy_from_slice(&[0x00, 0x02, 0x08, 0x20, 0x80]);
    }
    assert!(has_weak_key_structure(ALGORITHM_ML_DSA_87, &pq.public_key));
    let err = build_register_pq_key_message(
        "qorechain-diana",
        &account.bech32,
        &pq,
        &classical.public_key,
        false,
    )
    .unwrap_err();
    assert!(
        err.to_string()
            .contains("the key's public vector is not the shape an honest key generation produces"),
        "{err}"
    );
}
