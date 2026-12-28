#![no_main]
//! Fuzz the message parsers. `SignalMessage` and `DecryptionErrorMessage` are
//! reconstructed from raw bytes received over the wire, so their `try_from`
//! paths (protobuf + framing) are a prime target for malformed input. So are
//! the two sender key messages and `PlaintextContent`: a recipient parses them
//! to learn which group they belong to, or what failed, before anything about
//! them is authenticated.

use libfuzzer_sys::fuzz_target;
use libsignal_frb::api::message::{
    DecryptionErrorMessage, PlaintextContent, SenderKeyDistributionMessage, SenderKeyMessage,
    SignalMessage,
};

fuzz_target!(|data: &[u8]| {
    if data.is_empty() {
        return;
    }
    let selector = data[0];
    let payload = data[1..].to_vec();

    match selector % 6 {
        0 => {
            let _ = SignalMessage::deserialize(payload);
        }
        1 => {
            let _ = DecryptionErrorMessage::deserialize(payload);
        }
        2 => {
            let _ = DecryptionErrorMessage::extract_from_serialized_content(payload);
        }
        3 => sender_key_message(payload),
        4 => sender_key_distribution_message(payload),
        _ => plaintext_content(payload),
    }
});

// A message that parsed holds every field, so the `unwrap`s below are part of
// what is checked, and it keeps the bytes it was read from: Dart gets the same
// ones back.

fn sender_key_message(bytes: Vec<u8>) {
    let Ok(message) = SenderKeyMessage::deserialize(bytes.clone()) else {
        return;
    };
    let message = message.clone_message().unwrap();
    assert_eq!(message.serialize().unwrap(), bytes);
    message.message_version().unwrap();
    message.distribution_id().unwrap();
    message.chain_id().unwrap();
    message.iteration().unwrap();
    message.ciphertext().unwrap();

    // The signature is cut from the end of the message. Any key of the right
    // form will do to read it: this is the curve's base point.
    let mut signing_key = vec![0; 33];
    signing_key[0] = 0x05;
    signing_key[1] = 9;
    message.verify_signature(signing_key).unwrap();
}

fn sender_key_distribution_message(bytes: Vec<u8>) {
    let Ok(message) = SenderKeyDistributionMessage::deserialize(bytes.clone()) else {
        return;
    };
    let message = message.clone_message().unwrap();
    assert_eq!(message.serialize().unwrap(), bytes);
    message.message_version().unwrap();
    message.distribution_id().unwrap();
    message.chain_id().unwrap();
    message.iteration().unwrap();
    message.signing_key().unwrap();
}

fn plaintext_content(bytes: Vec<u8>) {
    let Ok(content) = PlaintextContent::deserialize(bytes.clone()) else {
        return;
    };
    let content = content.clone_message().unwrap();
    assert_eq!(content.serialize().unwrap(), bytes);
    let body = content.body().unwrap();
    assert_eq!(body, bytes[1..]);

    // The one thing a peer sends this way is a decryption error message, and
    // sending on the one that was read has to say the same.
    let Ok(error) = DecryptionErrorMessage::extract_from_serialized_content(body) else {
        return;
    };
    let resent = PlaintextContent::from_decryption_error_message(&error).unwrap();
    let reread =
        DecryptionErrorMessage::extract_from_serialized_content(resent.body().unwrap()).unwrap();
    assert_eq!(reread.serialize().unwrap(), error.serialize().unwrap());
    assert_eq!(reread.timestamp().unwrap(), error.timestamp().unwrap());
    assert_eq!(reread.device_id().unwrap(), error.device_id().unwrap());
    assert_eq!(reread.ratchet_key().unwrap(), error.ratchet_key().unwrap());
}
