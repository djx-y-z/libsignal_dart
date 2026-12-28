#![no_main]
//! Fuzz the two sealed sender formats that are parsed without a key: the
//! content an envelope opens to, and the message sealed for several recipients
//! that a server splits up.
//!
//! The content reaches a recipient from whoever sealed the envelope, and all
//! they needed for that is the recipient's public identity key. The message for
//! several recipients reaches the server from its sender, unauthenticated, and
//! the bridge answers with offsets into it that Dart cuts the recipients'
//! messages out by: an offset that is wrong hands one recipient another one's
//! key material.

use libfuzzer_sys::fuzz_target;
use libsignal_frb::api::sealed_sender::{
    SealedSenderV2Recipient, SealedSenderV2SentMessage, UnidentifiedSenderMessageContent,
    sealed_sender_v2_parse_sent_message, sender_certificate_get_expiration,
    sender_certificate_get_key, sender_certificate_get_sender_device_id,
    sender_certificate_get_sender_name,
};
use libsignal_frb_fuzz::block_on;

fuzz_target!(|data: &[u8]| {
    if data.is_empty() {
        return;
    }
    let selector = data[0];
    let payload = data[1..].to_vec();

    match selector % 2 {
        0 => content(payload),
        _ => sent_message(payload),
    }
});

fn content(bytes: Vec<u8>) {
    let Ok(content) = UnidentifiedSenderMessageContent::deserialize(bytes.clone()) else {
        return;
    };
    assert_eq!(content.serialize().unwrap(), bytes);

    // The certificate inside was parsed with the content, so it parses again
    // for each function that reads one.
    let certificate = content.sender_certificate().unwrap();
    sender_certificate_get_sender_name(certificate.clone()).unwrap();
    sender_certificate_get_sender_device_id(certificate.clone()).unwrap();
    sender_certificate_get_key(certificate.clone()).unwrap();
    sender_certificate_get_expiration(certificate.clone()).unwrap();

    // Built again from its fields, the content says the same. Its bytes may
    // differ: these came from somebody else's encoder.
    let rebuilt = UnidentifiedSenderMessageContent::new(
        content.message_type().unwrap(),
        certificate,
        content.contents().unwrap(),
        content.content_hint().unwrap(),
        content.group_id().unwrap(),
    )
    .unwrap();
    let reread =
        UnidentifiedSenderMessageContent::deserialize(rebuilt.serialize().unwrap()).unwrap();
    assert_eq!(fields(&reread), fields(&content));
}

type ContentFields = (u8, Vec<u8>, Vec<u8>, u32, Option<Vec<u8>>);

fn fields(content: &UnidentifiedSenderMessageContent) -> ContentFields {
    (
        content.message_type().unwrap(),
        content.sender_certificate().unwrap(),
        content.contents().unwrap(),
        content.content_hint().unwrap(),
        // libsignal leaves an empty group id out when it writes.
        content.group_id().unwrap().filter(|id| !id.is_empty()),
    )
}

fn sent_message(data: Vec<u8>) {
    let Ok(parsed) = block_on(sealed_sender_v2_parse_sent_message(data.clone())) else {
        return;
    };
    let message = Split::new(&parsed, &data);

    // Put together again from what the offsets cut out, the message splits the
    // same way. Its bytes may differ: a recipient may appear in it more than
    // once, and libsignal merges the devices.
    let joined = message.join();
    let reparsed = block_on(sealed_sender_v2_parse_sent_message(joined.clone())).unwrap();
    assert_eq!(Split::new(&reparsed, &joined), message);
}

/// What a server reads out of a message, cut by the offsets the bridge gave.
#[derive(Debug, PartialEq)]
struct Split<'a> {
    version: u32,
    received_message_version: u32,
    recipients: Vec<Recipient<'a>>,
    shared: &'a [u8],
}

#[derive(Debug, PartialEq)]
struct Recipient<'a> {
    service_id: String,
    /// The id and the registration id of each device.
    devices: Vec<(u32, u32)>,
    key_material: &'a [u8],
}

impl<'a> Split<'a> {
    fn new(parsed: &SealedSenderV2SentMessage, data: &'a [u8]) -> Self {
        assert_eq!(parsed.parsed_length as usize, data.len());
        let recipients: Vec<_> = parsed
            .recipients
            .iter()
            .map(|recipient| {
                let start = recipient.key_material_start as usize;
                let end = recipient.key_material_end as usize;
                if recipient.devices.is_empty() {
                    // Excluded: there is nothing to send them.
                    assert_eq!(start, end);
                } else {
                    assert_eq!(end - start, 48);
                    assert!(follows_address(&data[..start], parsed.version, recipient));
                }
                Recipient {
                    service_id: recipient.service_id.clone(),
                    devices: recipient
                        .devices
                        .iter()
                        .map(|device| (device.device_id, device.registration_id))
                        .collect(),
                    key_material: &data[start..end],
                }
            })
            .collect();

        let nobody = recipients
            .iter()
            .all(|recipient| recipient.devices.is_empty());
        assert_eq!(parsed.received_message_version == 0, nobody);

        Split {
            version: parsed.version,
            received_message_version: parsed.received_message_version,
            recipients,
            shared: &data[parsed.shared_bytes_offset as usize..],
        }
    }

    /// Writes the message the way a client does.
    fn join(&self) -> Vec<u8> {
        let mut data = vec![self.version as u8];
        let mut count = self.recipients.len();
        while count > 0x7F {
            data.push(count as u8 | 0x80);
            count >>= 7;
        }
        data.push(count as u8);

        for recipient in &self.recipients {
            data.extend(service_id_bytes(self.version, &recipient.service_id));
            for (index, (device_id, registration_id)) in recipient.devices.iter().enumerate() {
                let more = index + 1 < recipient.devices.len();
                let registration_id = *registration_id as u16 | if more { 0x8000 } else { 0 };
                data.push(*device_id as u8);
                data.extend(registration_id.to_be_bytes());
            }
            if recipient.devices.is_empty() {
                data.push(0);
            }
            data.extend(recipient.key_material);
        }
        data.extend(self.shared);
        data
    }
}

/// Whether `head`, the message up to a recipient's key material, ends with that
/// recipient's service id and devices, three bytes each. The devices of a later
/// appearance are not there, so any number of the first ones will do.
fn follows_address(head: &[u8], version: u32, recipient: &SealedSenderV2Recipient) -> bool {
    let service_id = service_id_bytes(version, &recipient.service_id);
    (1..=recipient.devices.len()).any(|devices| {
        head.len()
            .checked_sub(3 * devices)
            .is_some_and(|end| head[..end].ends_with(&service_id))
    })
}

fn service_id_bytes(version: u32, service_id: &str) -> Vec<u8> {
    let (kind, uuid) = match service_id.strip_prefix("PNI:") {
        Some(uuid) => (1, uuid),
        None => (0, service_id),
    };
    let uuid = u128::from_str_radix(&uuid.replace('-', ""), 16)
        .expect("a service id holds a UUID")
        .to_be_bytes();
    // Version 0x22 knows no other kind than 0, and does not write it.
    match version {
        0x22 => uuid.to_vec(),
        _ => [&[kind][..], &uuid].concat(),
    }
}
