//! Seed-corpus generator for the fuzz targets.
//!
//! Produces valid serializations of keys, records, messages and sealed sender
//! envelopes so libFuzzer starts from structurally-correct inputs instead of
//! discovering the wire format blind. Each seed is prefixed with the selector
//! byte the corresponding target uses to dispatch (see the `match selector % N`
//! in each fuzz target).
//!
//! A target runs without its seeds too, but in a minute some then get no further
//! than the first public key of an input. So a seed that cannot be written fails
//! the run, once the other families have been written, and the `Fuzz` workflow
//! turns that into a warning.
//!
//! Run via `make fuzz-seed`, which invokes it from `rust/fuzz` so the default
//! output directory `corpus/<target>` matches what `cargo fuzz` expects.

use std::error::Error;
use std::fs;
use std::path::Path;
use std::process::ExitCode;

use libsignal_frb::api::error::LibSignalException;
use libsignal_frb::api::keys::{IdentityKeyPair, PrivateKey};
use libsignal_frb::api::kyber::{KyberKeyPair, KyberPreKeyRecord};
use libsignal_frb::api::message::{DecryptionErrorMessage, PlaintextContent, PreKeySignalMessage};
use libsignal_frb::api::prekey::PreKeyRecord;
use libsignal_frb::api::sealed_sender::UnidentifiedSenderMessageContent;
use libsignal_frb_fuzz::group::{self, GROUP_ID};
use libsignal_frb_fuzz::join_pair;
use libsignal_frb_fuzz::sealed_sender::{
    BYSTANDER, CHANGED_SENDER, EXPIRED, EXPIRES, FORGED, KNOWN_SENDER, PARTIES, RECIPIENT,
    RECIPIENT_DEVICE, SELF_SEND, SENDER_DEVICE, STOLEN, envelope_for_recipient, first_message,
    seal, seal_for_many,
};

type Written = Result<(), Box<dyn Error>>;

/// Writes the seeds of one family under the corpus directory.
type Family = fn(&Path) -> Written;

fn write_seed(dir: &Path, name: &str, selector: u8, body: Vec<u8>) -> Written {
    let path = dir.join(name);
    let seed = [&[selector][..], &body].concat();
    fs::create_dir_all(dir)
        .and_then(|()| fs::write(&path, &seed))
        .map_err(|e| format!("{}: {e}", path.display()))?;
    println!("wrote {} ({} bytes)", path.display(), seed.len());
    Ok(())
}

/// Seeds for keys (`keys` target) and for what a store holds (`records`
/// target).
fn key_and_record_seeds(base: &Path) -> Written {
    let keys_dir = base.join("keys");
    let records_dir = base.join("records");

    let private_key = PrivateKey::generate()?;
    let public_key = private_key.get_public_key()?;
    let identity = IdentityKeyPair::generate()?;
    let pre_key = PreKeyRecord::new(1, &public_key, &private_key)?;
    let kyber = KyberKeyPair::generate()?;
    let kyber_pre_key = KyberPreKeyRecord::create(1, 0, &kyber, vec![0u8; 64])?;

    // --- keys target (selector % 3) ---
    write_seed(&keys_dir, "public", 0, public_key.serialize()?)?;
    write_seed(&keys_dir, "private", 1, private_key.serialize()?)?;
    write_seed(&keys_dir, "identity_pair", 2, identity.serialize()?)?;

    // --- records target (selector % 6) ---
    // 1 and 2 have none: the fuzzer finds a signed pre-key record and a session
    // record that parse on its own, within half a minute.
    let kyber_public = kyber.get_public_key()?.serialize()?;
    let kyber_secret = kyber.get_secret_key()?.serialize()?;
    write_seed(&records_dir, "prekey", 0, pre_key.serialize()?)?;
    write_seed(&records_dir, "kyber_prekey", 3, kyber_pre_key.serialize()?)?;
    write_seed(&records_dir, "kyber_public", 4, kyber_public)?;
    write_seed(&records_dir, "kyber_secret", 5, kyber_secret)
}

/// Seeds for the message that starts a session (`session_decrypt` target), and
/// for the one inside it and the answer that says it could not be read
/// (`messages` target).
fn session_seeds(base: &Path) -> Written {
    let messages_dir = base.join("messages");
    let sessions_dir = base.join("session_decrypt");
    let first = first_message()?;

    // --- messages target (selector % 6): 0=signal, 5=plaintext content ---
    // 1 and 2 have none: the fuzzer finds a decryption error message that parses
    // on its own, within half a minute.
    let error = DecryptionErrorMessage::for_original_message(first.clone(), 3, 1, SENDER_DEVICE)?;
    let answer = PlaintextContent::from_decryption_error_message(&error)?;
    write_seed(&messages_dir, "signal", 0, message_inside(&first)?)?;
    write_seed(&messages_dir, "plaintext_content", 5, answer.serialize()?)?;

    // --- session_decrypt target (selector % 3) ---
    // 0 = inspect the message, 1 = from a sender met for the first time
    write_seed(&sessions_dir, "inspect", 0, first.clone())?;
    write_seed(&sessions_dir, "first_contact", 1, first.clone())?;
    // 2 = from one whose identity is stored: their own, or another one
    let known = join_pair(&PARTIES.sender_key, &first);
    let changed = join_pair(&PARTIES.bystander_key, &first);
    write_seed(&sessions_dir, "known_sender", 2, known)?;
    write_seed(&sessions_dir, "changed_sender", 2, changed)
}

/// The `SignalMessage` a `PreKeySignalMessage` carries.
fn message_inside(pre_key_message: &[u8]) -> Result<Vec<u8>, LibSignalException> {
    PreKeySignalMessage::deserialize(pre_key_message.to_vec())?
        .message()?
        .serialize()
}

/// Seeds for the sender key messages (`messages` target) and for the record
/// behind them (`group_session` target).
fn group_seeds(base: &Path) -> Written {
    let messages_dir = base.join("messages");
    let sessions_dir = base.join("group_session");

    // The sender announces a key, and each side stores a record of it.
    let created = group::create(None, GROUP_ID)?;
    let sender = &created.sender_key_record;
    let announcement = &created.distribution_message;
    let receiver = &group::process(None, GROUP_ID, announcement)?;

    let first = group::encrypt(Some(sender), b"first")?;
    let second = group::encrypt(Some(&first.sender_key_record), b"second")?;
    // Read before the first message, the second leaves a key for it in the record.
    let ahead = &group::decrypt(Some(receiver), &second.ciphertext)?.sender_key_record;
    // The sender starts over with a new key.
    let renewed = &group::create(None, GROUP_ID)?.distribution_message;
    // And announces one for another group.
    let other_group = "e2e2e2e2-7000-11eb-b32a-33b8a8a487a6";
    let elsewhere = &group::create(None, other_group)?.distribution_message;

    // --- messages target (selector % 6): 3=sender key, 4=its distribution ---
    write_seed(&messages_dir, "sender_key", 3, first.ciphertext.clone())?;
    write_seed(
        &messages_dir,
        "sender_key_distribution",
        4,
        announcement.clone(),
    )?;

    // --- group_session target (selector % 4), then the record and the message ---
    let seed = |name, selector, record: &[u8], message: &[u8]| {
        write_seed(&sessions_dir, name, selector, join_pair(record, message))
    };
    // 0 = decrypt
    seed("decrypt", 0, receiver, &first.ciphertext)?;
    seed("decrypt_ahead", 0, receiver, &second.ciphertext)?;
    seed("decrypt_late", 0, ahead, &first.ciphertext)?;
    seed("decrypt_again", 0, ahead, &second.ciphertext)?;
    // 1 = encrypt
    seed("encrypt", 1, sender, b"plaintext")?;
    // 2 = create
    seed("create", 2, sender, &[])?;
    // 3 = process
    seed("process", 3, &[], announcement)?;
    seed("process_again", 3, ahead, announcement)?;
    seed("process_renewed", 3, ahead, renewed)?;
    seed("process_other_group", 3, receiver, elsewhere)
}

/// Seeds for the sender certificate (`certificates` target), for sealed sender
/// content and messages (`sealed_sender_messages` target), and for envelopes
/// (`sealed_sender_decrypt` target).
fn sealed_sender_seeds(base: &Path) -> Written {
    let certificates_dir = base.join("certificates");
    let sealed_dir = base.join("sealed_sender_messages");
    let envelopes_dir = base.join("sealed_sender_decrypt");

    let pre_key_message = first_message()?;
    let signal_message = message_inside(&pre_key_message)?;
    let certificate = &PARTIES.certificate;

    // --- certificates target (selector % 5), then the time and the certificate ---
    let now = EXPIRES.to_le_bytes();
    for (selector, name) in (0..).zip(["name", "device_id", "key", "expiration"]) {
        let seed = [&now[..], certificate].concat();
        write_seed(&certificates_dir, name, selector, seed)?;
    }
    // 4 = validate, with the trust root behind the certificate
    let with_trust_root = join_pair(certificate, &PARTIES.trust_root);
    let seed = [&now[..], &with_trust_root].concat();
    write_seed(&certificates_dir, "validate", 4, seed)?;

    // --- sealed_sender_messages target (selector % 2) ---
    // 0 = UnidentifiedSenderMessageContent
    let content = UnidentifiedSenderMessageContent::new(
        3,
        certificate.clone(),
        pre_key_message.clone(),
        0,
        None,
    )?
    .serialize()?;
    let content_for_group = UnidentifiedSenderMessageContent::new(
        2,
        certificate.clone(),
        signal_message.clone(),
        1,
        Some(b"group".to_vec()),
    )?
    .serialize()?;
    write_seed(&sealed_dir, "content", 0, content.clone())?;
    write_seed(
        &sealed_dir,
        "content_for_group",
        0,
        content_for_group.clone(),
    )?;
    // 1 = the message sealed for several recipients
    let devices = [
        (BYSTANDER, 1),
        (RECIPIENT, RECIPIENT_DEVICE),
        (RECIPIENT, 3),
    ];
    let excluded = ["PNI:c3c3c3c3-0000-4000-8000-000000000003"];
    let sealer = &PARTIES.sender;
    let sent = seal_for_many(&devices, &excluded, content.clone(), sealer)?;
    write_seed(&sealed_dir, "sent_message", 1, sent.clone())?;
    // From 128 recipients on, their number takes more than one byte.
    let crowd: Vec<_> = (0..128)
        .map(|n| format!("d6d6d6d6-0000-4000-8000-{n:012}"))
        .collect();
    let crowd: Vec<_> = crowd.iter().map(String::as_str).collect();
    let sent_to_crowd = seal_for_many(&devices[..1], &crowd, content_for_group, sealer)?;
    write_seed(&sealed_dir, "sent_message_to_crowd", 1, sent_to_crowd)?;
    // libsignal writes version 0x23 and still reads 0x22, which is the same but
    // for the byte in front of each service id that says what kind it is.
    let sent_to_one = seal_for_many(&devices[..1], &[], content.clone(), sealer)?;
    let older = [&[0x22, 1], &sent_to_one[3..]].concat();
    write_seed(&sealed_dir, "sent_message_0x22", 1, older)?;

    // --- sealed_sender_decrypt target (selector % 3), then who reads and who sealed ---
    let seed = |name, selector, who, rest: &[u8]| {
        write_seed(&envelopes_dir, name, selector, [&[who], rest].concat())
    };
    // 0 = an envelope
    seed("envelope_v1", 0, KNOWN_SENDER, &seal(content, sealer)?)?;
    seed(
        "envelope_v2",
        0,
        KNOWN_SENDER,
        &envelope_for_recipient(&sent)?,
    )?;
    // 1 and 2 = a message to seal, after its type and its content hint
    let pre_key = &[&[1, 0], &join_pair(&[], &pre_key_message)[..]].concat();
    let signal = &[&[0, 1], &join_pair(b"group", &signal_message)[..]].concat();
    seed("seal_v1", 1, KNOWN_SENDER, pre_key)?;
    seed("seal_v2", 2, KNOWN_SENDER, signal)?;
    // One for each gate that has to refuse it
    seed("stolen", 1, KNOWN_SENDER | STOLEN, signal)?;
    seed("forged", 1, KNOWN_SENDER | FORGED, signal)?;
    seed("expired", 1, KNOWN_SENDER | EXPIRED, signal)?;
    seed("self_send", 1, KNOWN_SENDER | SELF_SEND, signal)?;
    seed("changed_sender", 1, CHANGED_SENDER, signal)
}

fn main() -> ExitCode {
    let base = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "corpus".to_string());
    let base = Path::new(&base);

    let families: [(&str, Family); 4] = [
        ("key and record", key_and_record_seeds),
        ("session", session_seeds),
        ("group", group_seeds),
        ("sealed sender", sealed_sender_seeds),
    ];
    let mut complete = true;
    for (family, write) in families {
        if let Err(e) = write(base) {
            eprintln!("skip the rest of the {family} seeds: {e}");
            complete = false;
        }
    }
    if !complete {
        return ExitCode::FAILURE;
    }
    println!("Seed corpus generation complete.");
    ExitCode::SUCCESS
}
