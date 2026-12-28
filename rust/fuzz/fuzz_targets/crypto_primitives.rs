#![no_main]
//! Fuzz the standalone cryptographic primitives added by this wrapper:
//! HKDF, AES-256-GCM-SIV, and scannable-fingerprint comparison. Unlike the
//! deserializers these carry hand-written length/allocation logic (e.g. the
//! HKDF output-length guard), which is exactly what we want to stress.

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use libsignal_frb::api::crypto::{fingerprint_compare, hkdf_derive, Aes256GcmSiv, Fingerprint};
use libsignal_frb::api::keys::PrivateKey;

#[derive(Arbitrary, Debug)]
struct CryptoInput {
    /// Whether the cipher gets a key and a nonce of the right length, and the
    /// fingerprints real public keys. The fuzzer takes a while to make up the
    /// first and did not make up the second in a minute, and nothing behind
    /// those checks runs before it has.
    fit: bool,
    /// u16 keeps allocation bounded while still crossing the 8160-byte HKDF cap.
    output_length: u16,
    ikm: Vec<u8>,
    salt: Vec<u8>,
    info: Vec<u8>,
    key: Vec<u8>,
    nonce: Vec<u8>,
    aad: Vec<u8>,
    msg: Vec<u8>,
    do_decrypt: bool,
    /// u8 keeps an input fast while still crossing the lower bound, which is 2.
    iterations: u8,
    version: u8,
    fp1: Vec<u8>,
    fp2: Vec<u8>,
}

fuzz_target!(|input: CryptoInput| {
    // HKDF: exercises the output-length guard and zeroization on both paths.
    let _ = hkdf_derive(
        input.output_length as u32,
        input.ikm.clone(),
        input.salt.clone(),
        input.info.clone(),
    );

    // AES-256-GCM-SIV: key/nonce length validation, encrypt and decrypt. What
    // the cipher seals, it opens again.
    let (mut key, mut nonce) = (input.key, input.nonce);
    if input.fit {
        key.resize(32, 0);
        nonce.resize(12, 0);
    }
    if let Ok(cipher) = Aes256GcmSiv::new(key) {
        if input.do_decrypt {
            let _ = cipher.decrypt(input.msg, nonce, input.aad);
        } else if let Ok(sealed) =
            cipher.encrypt(input.msg.clone(), nonce.clone(), input.aad.clone())
        {
            assert_eq!(cipher.decrypt(sealed, nonce, input.aad).unwrap(), input.msg);
        }
    }

    // Scannable fingerprint comparison over two arbitrary encodings.
    let _ = fingerprint_compare(input.fp1.clone(), input.fp2.clone());

    // Fingerprint construction parses two public keys. The other side makes its
    // own with the two swapped: both show the same number, and the two scannable
    // encodings match.
    let [key1, key2] = [input.fp1, input.fp2].map(|bytes| match input.fit {
        true => public_key(bytes),
        false => bytes,
    });
    let fingerprint = |id1: &[u8], key1: &[u8], id2: &[u8], key2: &[u8]| {
        Fingerprint::new(
            input.iterations as u32,
            input.version as u32,
            id1.to_vec(),
            key1.to_vec(),
            id2.to_vec(),
            key2.to_vec(),
        )
    };
    let Ok(ours) = fingerprint(&input.ikm, &key1, &input.info, &key2) else {
        return;
    };
    let theirs = fingerprint(&input.info, &key2, &input.ikm, &key1).unwrap();
    assert_eq!(
        ours.display_string().unwrap(),
        theirs.display_string().unwrap()
    );
    let (ours, theirs) = (
        ours.scannable_encoding().unwrap(),
        theirs.scannable_encoding().unwrap(),
    );
    assert!(fingerprint_compare(ours, theirs).unwrap());
});

/// The public key of the private key these bytes make, cut or padded to size.
fn public_key(mut bytes: Vec<u8>) -> Vec<u8> {
    bytes.resize(32, 0);
    PrivateKey::deserialize(bytes)
        .and_then(|key| key.get_public_key())
        .and_then(|key| key.serialize())
        .unwrap()
}
