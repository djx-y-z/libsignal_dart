#![no_main]
//! Fuzz the opening of a sealed sender envelope: bytes from the network that
//! anyone who knows the recipient's public identity key can make.
//!
//! The bridge does not call libsignal's `sealed_sender_decrypt`. It unseals the
//! envelope with libsignal and puts the gates behind that itself, in two entry
//! points: the sender certificate is validated, a message from this very device
//! is refused, and only then is the store asked for the identity key it holds
//! for the sender. Both are called here for each envelope, and they have to
//! agree.
//!
//! Bytes the fuzzer makes up do not get past the envelope's first MAC, so two
//! of the three cases seal content it chose, as the sender would, or as somebody
//! else would under a certificate they made up or under the sender's own, which
//! everybody the sender ever wrote to holds. Those envelopes reach the gates,
//! and what each gate has to answer is known. The third case is the envelope as
//! it arrives; its seeds are sealed to the same keys.
//!
//! An input is the case, a byte that says who reads and who sealed, and then the
//! envelope, or the message type, the content hint, the group id and the message
//! to seal.
//!
//! No session and no pre-key is stored, so nothing decrypts past the envelope:
//! `session_decrypt` covers the message inside.

use libfuzzer_sys::fuzz_target;
use libsignal_frb::api::error::{LibSignalErrorCode, LibSignalException};
use libsignal_frb::api::sealed_sender::{
    UnidentifiedSenderMessageContent, sealed_sender_decrypt_to_usmc_with_callbacks,
    sealed_sender_decrypt_with_callbacks,
};
use libsignal_frb_fuzz::sealed_sender::{
    BYSTANDER, CHANGED_SENDER, EXPIRED, EXPIRES, FORGED, KNOWN_SENDER, PARTIES, RECIPIENT,
    RECIPIENT_DEVICE, SELF_SEND, SENDER, SENDER_DEVICE, STOLEN, envelope_for_recipient, seal,
    seal_for_many,
};
use libsignal_frb_fuzz::{answer, block_on, split_pair};

fuzz_target!(|data: &[u8]| {
    let [selector, who, rest @ ..] = data else {
        return;
    };
    let reader = Reader::new(*who);
    let forged = who & FORGED != 0;
    let stolen = who & STOLEN != 0;

    if selector % 3 == 0 {
        // The fuzzer cannot sign a certificate, so an envelope that opens is one
        // the generator sealed, or the same one in other bytes.
        if open(&reader, rest.to_vec()).is_ok() {
            assert_eq!(reader.refusal(false), None);
        }
        return;
    }

    let Some(content) = compose(rest, forged) else {
        return;
    };
    // Either certificate carries the sender's key, not the bystander's.
    let sealer = if stolen {
        &PARTIES.bystander
    } else {
        &PARTIES.sender
    };
    let envelope = if selector % 3 == 1 {
        seal(content.clone(), sealer).unwrap()
    } else {
        let devices = [(BYSTANDER, 1), (RECIPIENT, RECIPIENT_DEVICE)];
        let sent = seal_for_many(&devices, &[], content.clone(), sealer).unwrap();
        envelope_for_recipient(&sent).unwrap()
    };
    let expected = if stolen {
        // It does not even unseal, whoever reads it.
        Err(LibSignalErrorCode::InvalidMessage)
    } else {
        reader.refusal(forged).map_or(Ok(content), Err)
    };
    assert_eq!(open(&reader, envelope), expected);
});

/// Content of the fuzzer's choice under a certificate of the sender's.
fn compose(data: &[u8], forged: bool) -> Option<Vec<u8>> {
    let [message_type, content_hint, rest @ ..] = data else {
        return None;
    };
    let (group_id, contents) = split_pair(rest)?;
    let certificate = if forged {
        &PARTIES.forged_certificate
    } else {
        &PARTIES.certificate
    };
    let content = UnidentifiedSenderMessageContent::new(
        // Signal, pre-key, sender key, plaintext.
        [2, 3, 7, 8][usize::from(message_type % 4)],
        certificate.clone(),
        contents.to_vec(),
        u32::from(*content_hint),
        (!group_id.is_empty()).then(|| group_id.to_vec()),
    );
    Some(content.unwrap().serialize().unwrap())
}

/// Opens an envelope through both entry points and returns what the one that
/// stops at the content gave.
fn open(reader: &Reader, envelope: Vec<u8>) -> Result<Vec<u8>, LibSignalErrorCode> {
    let opened = reader.decrypt_to_content(envelope.clone());
    let decrypted = reader.decrypt(envelope);
    match &opened {
        // The other one leaves the comparison of identity keys to libsignal,
        // which makes it for the key of the message inside.
        Ok(_) | Err(LibSignalErrorCode::UntrustedIdentity) => assert!(decrypted.is_err()),
        Err(code) => assert_eq!(decrypted, Err(*code)),
    }
    opened
}

/// Whoever opens an envelope with the recipient's identity key.
struct Reader {
    /// When, in milliseconds.
    now: u64,
    name: &'static str,
    device: u32,
    /// The identity key they have stored for the sender.
    known_sender: Option<Vec<u8>>,
}

impl Reader {
    fn new(who: u8) -> Reader {
        let (name, device) = match who & 0x18 {
            0 => (RECIPIENT, RECIPIENT_DEVICE),
            SELF_SEND => (SENDER, SENDER_DEVICE),
            // Two that share only half the sender's address.
            0x10 => (SENDER, RECIPIENT_DEVICE),
            _ => (RECIPIENT, SENDER_DEVICE),
        };
        Reader {
            now: if who & EXPIRED == 0 {
                EXPIRES
            } else {
                EXPIRES + 1
            },
            name,
            device,
            known_sender: match who & 3 {
                0 => None,
                KNOWN_SENDER => Some(PARTIES.sender_key.clone()),
                CHANGED_SENDER => Some(PARTIES.bystander_key.clone()),
                // Not a key at all.
                _ => Some(Vec::new()),
            },
        }
    }

    /// What has to stop an envelope of the sender's, by the first gate that does.
    fn refusal(&self, forged: bool) -> Option<LibSignalErrorCode> {
        if forged || self.now > EXPIRES {
            return Some(LibSignalErrorCode::VerificationFailure);
        }
        if (self.name, self.device) == (SENDER, SENDER_DEVICE) {
            return Some(LibSignalErrorCode::SealedSenderSelfSend);
        }
        match &self.known_sender {
            Some(key) if key.is_empty() => Some(LibSignalErrorCode::InvalidKey),
            Some(key) if *key != PARTIES.sender_key => Some(LibSignalErrorCode::UntrustedIdentity),
            _ => None,
        }
    }

    /// The store's answer to `get_identity`. Until its certificate has passed,
    /// an envelope names whoever its maker likes, so being asked about anyone
    /// but the sender, or at all when the certificate cannot pass, is a failure.
    fn get_identity(&self) -> impl Fn(String, u32) -> Option<Vec<u8>> + Send + Sync + 'static {
        let refused = matches!(
            self.refusal(false),
            Some(
                LibSignalErrorCode::VerificationFailure | LibSignalErrorCode::SealedSenderSelfSend
            )
        );
        let known_sender = self.known_sender.clone();
        move |name, device| {
            assert!(!refused, "asked about the sender of a refused envelope");
            assert_eq!((name.as_str(), device), (SENDER, SENDER_DEVICE));
            known_sender.clone()
        }
    }

    fn decrypt_to_content(&self, envelope: Vec<u8>) -> Result<Vec<u8>, LibSignalErrorCode> {
        let get_identity = self.get_identity();
        block_on(sealed_sender_decrypt_to_usmc_with_callbacks(
            envelope,
            PARTIES.trust_root.clone(),
            self.now,
            self.name.to_string(),
            self.device,
            || answer(PARTIES.recipient.clone()),
            || answer(1),
            move |name, device| answer(get_identity(name, device)),
        ))
        .map_err(code)
    }

    fn decrypt(&self, envelope: Vec<u8>) -> Result<Vec<u8>, LibSignalErrorCode> {
        let get_identity = self.get_identity();
        block_on(sealed_sender_decrypt_with_callbacks(
            envelope,
            PARTIES.trust_root.clone(),
            self.now,
            self.name.to_string(),
            self.device,
            |_name, _device| answer(None),
            |_name, _device, _record| answer(()),
            || answer(PARTIES.recipient.clone()),
            || answer(1),
            |_name, _device, _key| answer(()),
            |_id| answer(None),
            |_id| answer(None),
            |_id| answer(()),
            |_id| answer(None),
            |_id, _signed_id, _base_key| answer(true),
            move |name, device| answer(get_identity(name, device)),
        ))
        .map(|result| result.plaintext)
        .map_err(code)
    }
}

fn code(error: LibSignalException) -> LibSignalErrorCode {
    error.code
}
