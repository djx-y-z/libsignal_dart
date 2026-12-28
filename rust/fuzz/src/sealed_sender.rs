//! A sender, a recipient and the server that certifies the sender.
//!
//! An envelope opens only with the recipient's private key and only if its
//! certificate leads back to the trust root, so a seed the generator seals
//! opens in a target only when both hold the same keys. They are constants, and
//! protect nothing.

use std::sync::{Arc, Mutex};

use libsignal_frb::api::bundle::PreKeyBundle;
use libsignal_frb::api::error::LibSignalException;
use libsignal_frb::api::keys::IdentityKeyPair;
use libsignal_frb::api::kyber::KyberKeyPair;
use libsignal_frb::api::sealed_sender::{
    MultiRecipientDestination, create_sender_certificate, create_server_certificate,
    sealed_sender_encrypt_from_usmc_with_callbacks,
    sealed_sender_multi_recipient_encrypt_with_callbacks, sealed_sender_v2_parse_sent_message,
};
use libsignal_frb::api::session_builder::process_prekey_bundle_with_callbacks;
use libsignal_frb::api::session_cipher::message_encrypt_with_callbacks;
use once_cell::sync::Lazy;

use crate::{answer, block_on, key_pair};

pub const SENDER: &str = "9d0652a3-dcc3-4d11-975f-74d61598733f";
pub const SENDER_DEVICE: u32 = 2;

pub const RECIPIENT: &str = "796abedb-ca4e-4f18-8803-1fde5b921f9f";
pub const RECIPIENT_DEVICE: u32 = 1;

/// Another account a message for several recipients is sealed for. It holds
/// another identity key, so the part made for it does not open for the
/// recipient.
pub const BYSTANDER: &str = "a4a4a4a4-0000-4000-8000-000000000004";

/// The account a forged certificate names.
pub const VICTIM: &str = "b5b5b5b5-0000-4000-8000-000000000005";

/// The last moment, in milliseconds, at which the certificates are valid.
pub const EXPIRES: u64 = 2_000_000_000_000;

// The second byte of an input to the `sealed_sender_decrypt` target says who
// reads the envelope and who sealed it. These are the parts of it a seed asks
// for; the target gives the values left over a meaning too.

/// The reader has the sender's identity key stored.
pub const KNOWN_SENDER: u8 = 1;
/// The reader has another identity key stored for the sender.
pub const CHANGED_SENDER: u8 = 2;
/// The certificate has expired by the time the reader opens the envelope.
pub const EXPIRED: u8 = 4;
/// The reader is the very device the envelope comes from.
pub const SELF_SEND: u8 = 8;
/// The certificate is a forged one.
pub const FORGED: u8 = 0x20;
/// Somebody else than the sender sealed the envelope.
pub const STOLEN: u8 = 0x40;

const REGISTRATION_ID: u32 = 1234;

pub struct Parties {
    /// The sender's serialized identity key pair.
    pub sender: Vec<u8>,
    /// The sender's public identity key, which both certificates carry.
    pub sender_key: Vec<u8>,
    /// The recipient's serialized identity key pair.
    pub recipient: Vec<u8>,
    /// The recipient's public identity key.
    recipient_key: Vec<u8>,
    /// The bystander's serialized identity key pair.
    pub bystander: Vec<u8>,
    /// The bystander's public identity key.
    pub bystander_key: Vec<u8>,
    /// The public key a certificate has to lead back to.
    pub trust_root: Vec<u8>,
    /// The sender's certificate.
    pub certificate: Vec<u8>,
    /// A certificate the sender made up: it names [`VICTIM`], and the server
    /// behind it is not one the trust root signed for.
    pub forged_certificate: Vec<u8>,
    /// The sender's session with the recipient.
    session: Vec<u8>,
}

/// Made on first use, which takes a call to the bridge: use it before
/// [`block_on`], not in a callback under it.
pub static PARTIES: Lazy<Parties> =
    Lazy::new(|| Parties::new().expect("the parties to a sealed sender message"));

impl Parties {
    fn new() -> Result<Parties, LibSignalException> {
        let sender = key_pair(1)?;
        let recipient = key_pair(2)?;
        let trust_root = key_pair(3)?;
        let server = key_pair(4)?;
        let impostor = key_pair(5)?;
        let bystander = key_pair(6)?;
        Ok(Parties {
            sender: sender.serialize()?,
            sender_key: sender.public_key()?,
            recipient: recipient.serialize()?,
            recipient_key: recipient.public_key()?,
            bystander: bystander.serialize()?,
            bystander_key: bystander.public_key()?,
            trust_root: trust_root.public_key()?,
            certificate: certificate(SENDER, &sender, &server, &trust_root)?,
            forged_certificate: certificate(VICTIM, &sender, &impostor, &impostor)?,
            session: session(&sender, &recipient)?,
        })
    }
}

fn certificate(
    name: &str,
    sender: &IdentityKeyPair,
    server: &IdentityKeyPair,
    trust_root: &IdentityKeyPair,
) -> Result<Vec<u8>, LibSignalException> {
    let server_certificate =
        create_server_certificate(1, server.public_key()?, trust_root.private_key()?)?;
    create_sender_certificate(
        name.to_string(),
        SENDER_DEVICE,
        sender.public_key()?,
        EXPIRES,
        server_certificate,
        server.private_key()?,
    )
}

/// Has the sender start a session from a pre-key bundle of the recipient's.
fn session(
    sender: &IdentityKeyPair,
    recipient: &IdentityKeyPair,
) -> Result<Vec<u8>, LibSignalException> {
    let signed_pre_key = key_pair(7)?.public_key()?;
    let pre_key = key_pair(8)?.public_key()?;
    let kyber_pre_key = KyberKeyPair::generate()?.get_public_key()?.serialize()?;
    let bundle = PreKeyBundle::new(
        REGISTRATION_ID,
        RECIPIENT_DEVICE,
        Some(1),
        Some(pre_key),
        1,
        signed_pre_key.clone(),
        recipient.sign(signed_pre_key)?,
        recipient.public_key()?,
        1,
        kyber_pre_key.clone(),
        recipient.sign(kyber_pre_key)?,
    )?;

    let sender = sender.serialize()?;
    let stored = Arc::new(Mutex::new(Vec::new()));
    let store = Arc::clone(&stored);
    block_on(process_prekey_bundle_with_callbacks(
        RECIPIENT.to_string(),
        RECIPIENT_DEVICE,
        SENDER.to_string(),
        SENDER_DEVICE,
        &bundle,
        |_name, _device| answer(None),
        move |_name, _device, record| {
            *store.lock().expect("session record") = record;
            answer(())
        },
        move || answer(sender.clone()),
        || answer(REGISTRATION_ID),
        |_name, _device, _key| answer(()),
        |_name, _device| answer(None),
    ))?;
    let record = stored.lock().expect("session record").clone();
    Ok(record)
}

/// Encrypts the first message of the sender's session with the recipient: a
/// serialized `PreKeySignalMessage`.
pub fn first_message() -> Result<Vec<u8>, LibSignalException> {
    let parties = &*PARTIES;
    let encrypted = block_on(message_encrypt_with_callbacks(
        RECIPIENT.to_string(),
        RECIPIENT_DEVICE,
        SENDER.to_string(),
        SENDER_DEVICE,
        b"first".to_vec(),
        |_name, _device| answer(Some(parties.session.clone())),
        |_name, _device, _record| answer(()),
        || answer(parties.sender.clone()),
        || answer(REGISTRATION_ID),
        |_name, _device, _key| answer(()),
        |_name, _device| answer(Some(parties.recipient_key.clone())),
    ))?;
    Ok(encrypted.ciphertext)
}

/// Seals `content`, a serialized `UnidentifiedSenderMessageContent`, for the
/// recipient (Sealed Sender v1). `sealer` is the serialized identity key pair of
/// whoever does it.
pub fn seal(content: Vec<u8>, sealer: &'static [u8]) -> Result<Vec<u8>, LibSignalException> {
    let parties = &*PARTIES;
    block_on(sealed_sender_encrypt_from_usmc_with_callbacks(
        RECIPIENT.to_string(),
        RECIPIENT_DEVICE,
        content,
        move || answer(sealer.to_vec()),
        || answer(REGISTRATION_ID),
        |_name, _device| answer(Some(parties.recipient_key.clone())),
    ))
}

/// Seals `content` for several devices at once (Sealed Sender v2). Every
/// account but the recipient's holds the bystander's identity key.
pub fn seal_for_many(
    devices: &[(&str, u32)],
    excluded: &[&str],
    content: Vec<u8>,
    sealer: &'static [u8],
) -> Result<Vec<u8>, LibSignalException> {
    let parties = &*PARTIES;
    let destinations = devices
        .iter()
        .map(|(name, device_id)| MultiRecipientDestination {
            name: name.to_string(),
            device_id: *device_id,
            // libsignal reads the registration id out of it and nothing else.
            session_record: parties.session.clone(),
        })
        .collect();
    block_on(sealed_sender_multi_recipient_encrypt_with_callbacks(
        destinations,
        excluded.iter().map(|name| name.to_string()).collect(),
        content,
        move || answer(sealer.to_vec()),
        || answer(REGISTRATION_ID),
        |name, _device| {
            answer(Some(if name == RECIPIENT {
                parties.recipient_key.clone()
            } else {
                parties.bystander_key.clone()
            }))
        },
    ))
}

/// Takes the recipient's envelope out of a message sealed for several, as a
/// server does and as `SealedSenderV2SentMessage.receivedMessageFor` does in
/// Dart.
pub fn envelope_for_recipient(sent: &[u8]) -> Result<Vec<u8>, LibSignalException> {
    let parsed = block_on(sealed_sender_v2_parse_sent_message(sent.to_vec()))?;
    let recipient = parsed
        .recipients
        .iter()
        .find(|recipient| recipient.service_id == RECIPIENT)
        .expect("the message is sealed for the recipient");
    let key_material = recipient.key_material_start as usize..recipient.key_material_end as usize;
    Ok([
        &[parsed.received_message_version as u8],
        &sent[key_material],
        &sent[parsed.shared_bytes_offset as usize..],
    ]
    .concat())
}
