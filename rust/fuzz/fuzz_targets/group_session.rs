#![no_main]
//! Fuzz the sender key record, the state of a group session that a store
//! persists and reloads.
//!
//! The bridge exposes no type for it: a record is parsed inside the four group
//! entry points, from the bytes the store callback returns, so those are what
//! is called here. An input is the entry point, the record and the message or
//! the plaintext; the seeds pair a record with a message that belongs to it, so
//! that a corrupted record meets a message whose signature still verifies.

use libfuzzer_sys::fuzz_target;
use libsignal_frb::api::message::{SenderKeyDistributionMessage, SenderKeyMessage};
use libsignal_frb_fuzz::group::{self, GROUP_ID};
use libsignal_frb_fuzz::split_pair;

fuzz_target!(|data: &[u8]| {
    let Some((selector, rest)) = data.split_first() else {
        return;
    };
    let Some((record, message)) = split_pair(rest) else {
        return;
    };
    // No bytes stand for no record.
    let record = (!record.is_empty()).then_some(record);

    match selector % 4 {
        0 => decrypt(record, message),
        1 => encrypt(record, message),
        2 => create(record),
        _ => process(record, message),
    }
});

fn decrypt(record: Option<&[u8]>, message: &[u8]) {
    let Ok(decrypted) = group::decrypt(record, message) else {
        return;
    };
    // The record was loaded for one group, so the message has to be for it.
    let message = SenderKeyMessage::deserialize(message.to_vec()).unwrap();
    assert_eq!(message.distribution_id().unwrap(), GROUP_ID);
    // The message key is spent. A record that came back unchanged would open
    // the same message again.
    assert_ne!(Some(&decrypted.sender_key_record[..]), record);
}

fn encrypt(record: Option<&[u8]>, plaintext: &[u8]) {
    let Ok(encrypted) = group::encrypt(record, plaintext) else {
        return;
    };
    // Here a record that came back unchanged would encrypt the next message
    // with the same key and IV.
    assert_ne!(Some(&encrypted.sender_key_record[..]), record);
    // In a corrupted record the two halves of the signing key need not belong
    // together, so not every message decrypts. One that does says the same.
    if let Ok(decrypted) = group::decrypt(record, &encrypted.ciphertext) {
        assert_eq!(decrypted.plaintext, plaintext);
    }
}

/// Announcing a stored sender key leaves it as it is, so this reads a record
/// and writes it back: written once, it reads and writes the same.
fn create(record: Option<&[u8]>) {
    let Ok(created) = group::create(record, GROUP_ID) else {
        return;
    };
    let again = group::create(Some(&created.sender_key_record), GROUP_ID).unwrap();
    assert_eq!(again.sender_key_record, created.sender_key_record);
    assert_eq!(again.distribution_message, created.distribution_message);
}

fn process(record: Option<&[u8]>, message: &[u8]) {
    let Ok(received) = SenderKeyDistributionMessage::deserialize(message.to_vec()) else {
        return;
    };

    // A peer chooses the group a message names. The bridge refuses it for any
    // other group than the caller's.
    let group_id = received.distribution_id().unwrap();
    if group_id != GROUP_ID {
        assert!(group::process(record, GROUP_ID, message).is_err());
    }

    let Ok(processed) = group::process(record, &group_id, message) else {
        assert!(record.is_some(), "the message alone makes a record");
        return;
    };

    // The key the message announced is now the record's current one.
    let Ok(created) = group::create(Some(&processed), &group_id) else {
        assert!(record.is_some(), "a new record can be announced");
        return;
    };
    let announced = created.distribution_message;
    if record.is_none() {
        // Its bytes may differ from the received ones, which came from somebody
        // else's encoder, but it leads to the same record.
        assert_eq!(
            group::process(None, &group_id, &announced).unwrap(),
            processed
        );
    } else if let Ok(announced) = SenderKeyDistributionMessage::deserialize(announced) {
        // A key that was stored already keeps the place its chain has got to.
        assert_eq!(announced.chain_id().unwrap(), received.chain_id().unwrap());
        assert_eq!(
            announced.signing_key().unwrap(),
            received.signing_key().unwrap()
        );
    }
}
