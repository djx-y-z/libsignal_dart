//! The four group entry points of the bridge, each over one stored sender key
//! record: what `load_sender_key` answers, `None` when nothing is stored.

use libsignal_frb::api::error::LibSignalException;
use libsignal_frb::api::group_session::{
    CreateSenderKeyDistributionResult, GroupDecryptResult, GroupEncryptResult,
    create_sender_key_distribution_message_with_callbacks, group_decrypt_with_callbacks,
    group_encrypt_with_callbacks, process_sender_key_distribution_message_with_callbacks,
};

use crate::{answer, block_on, key_pair};

/// The distribution id every seed is made for, and every record is loaded
/// under unless a caller names another one.
pub const GROUP_ID: &str = "d1d1d1d1-7000-11eb-b32a-33b8a8a487a6";

const SENDER: &str = "9d0652a3-dcc3-4d11-975f-74d61598733f";
const SENDER_DEVICE: u32 = 1;

/// The bridge parses the identity key pair and uses it for nothing else.
fn identity() -> Vec<u8> {
    key_pair(1)
        .and_then(|pair| pair.serialize())
        .expect("identity key pair")
}

pub fn create(
    record: Option<&[u8]>,
    group_id: &str,
) -> Result<CreateSenderKeyDistributionResult, LibSignalException> {
    let record = record.map(<[u8]>::to_vec);
    block_on(create_sender_key_distribution_message_with_callbacks(
        SENDER.to_string(),
        SENDER_DEVICE,
        group_id.to_string(),
        move |_name, _device, _group| answer(record.clone()),
        |_name, _device, _group, _record| answer(()),
        || answer(identity()),
    ))
}

pub fn process(
    record: Option<&[u8]>,
    group_id: &str,
    distribution_message: &[u8],
) -> Result<Vec<u8>, LibSignalException> {
    let record = record.map(<[u8]>::to_vec);
    block_on(process_sender_key_distribution_message_with_callbacks(
        SENDER.to_string(),
        SENDER_DEVICE,
        group_id.to_string(),
        distribution_message.to_vec(),
        move |_name, _device, _group| answer(record.clone()),
        |_name, _device, _group, _record| answer(()),
    ))
}

pub fn encrypt(
    record: Option<&[u8]>,
    plaintext: &[u8],
) -> Result<GroupEncryptResult, LibSignalException> {
    let record = record.map(<[u8]>::to_vec);
    block_on(group_encrypt_with_callbacks(
        SENDER.to_string(),
        SENDER_DEVICE,
        GROUP_ID.to_string(),
        plaintext.to_vec(),
        move |_name, _device, _group| answer(record.clone()),
        |_name, _device, _group, _record| answer(()),
        || answer(identity()),
    ))
}

pub fn decrypt(
    record: Option<&[u8]>,
    ciphertext: &[u8],
) -> Result<GroupDecryptResult, LibSignalException> {
    let record = record.map(<[u8]>::to_vec);
    block_on(group_decrypt_with_callbacks(
        SENDER.to_string(),
        SENDER_DEVICE,
        GROUP_ID.to_string(),
        ciphertext.to_vec(),
        move |_name, _device, _group| answer(record.clone()),
        |_name, _device, _group, _record| answer(()),
    ))
}
