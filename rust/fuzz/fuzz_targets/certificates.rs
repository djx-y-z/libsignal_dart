#![no_main]
//! Fuzz the Sealed Sender certificate parsers and the validation entry point.
//! Sender certificates arrive from the server and gate anonymous delivery, so
//! their deserialization and signature-validation paths must never panic.

use libfuzzer_sys::fuzz_target;
use libsignal_frb::api::sealed_sender::{
    sender_certificate_get_expiration, sender_certificate_get_key,
    sender_certificate_get_sender_device_id, sender_certificate_get_sender_name,
    validate_sender_certificate,
};
use libsignal_frb_fuzz::split_pair;

fuzz_target!(|data: &[u8]| {
    if data.len() < 9 {
        return;
    }
    let selector = data[0];
    // Bytes 1..9 form a timestamp; the rest is the certificate material.
    let timestamp = u64::from_le_bytes(data[1..9].try_into().unwrap());
    let rest = &data[9..];

    match selector % 5 {
        0 => {
            let _ = sender_certificate_get_sender_name(rest.to_vec());
        }
        1 => {
            let _ = sender_certificate_get_sender_device_id(rest.to_vec());
        }
        2 => {
            let _ = sender_certificate_get_key(rest.to_vec());
        }
        3 => {
            let _ = sender_certificate_get_expiration(rest.to_vec());
        }
        _ => {
            // The certificate and the trust root, so both arguments get fuzzed
            // independently.
            let Some((cert, trust_root)) = split_pair(rest) else {
                return;
            };
            let _ = validate_sender_certificate(cert.to_vec(), trust_root.to_vec(), timestamp);
        }
    }
});
