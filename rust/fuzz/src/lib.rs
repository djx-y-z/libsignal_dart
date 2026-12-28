//! What the fuzz targets and the seed generator share.
//!
//! A seed is a head start only while the target reads it the way the generator
//! wrote it, so the framing of an input and the keys both sides need are
//! written down here, once. Nothing in this crate reaches the shipped library.

pub mod group;
pub mod sealed_sender;

use std::future::Future;

use flutter_rust_bridge::DartFnFuture;
use libsignal_frb::api::error::LibSignalException;
use libsignal_frb::api::keys::{IdentityKeyPair, PrivateKey};
use once_cell::sync::Lazy;

/// Drives the async entry points the way FRB does in production (tokio): the
/// bridge calls `futures::executor::block_on` inside them, which panics when
/// nested in another `futures` executor.
static RUNTIME: Lazy<tokio::runtime::Runtime> = Lazy::new(|| {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("tokio runtime")
});

/// Runs a call to the bridge to its end.
pub fn block_on<F: Future>(call: F) -> F::Output {
    RUNTIME.block_on(call)
}

/// What a store callback returns.
pub fn answer<T: Send + 'static>(value: T) -> DartFnFuture<T> {
    Box::pin(std::future::ready(value))
}

/// A key pair that is the same in every process: private key `[n; 32]`, which
/// libsignal clamps into a valid one.
pub fn key_pair(n: u8) -> Result<IdentityKeyPair, LibSignalException> {
    let private_key = PrivateKey::deserialize(vec![n; 32])?;
    let public_key = private_key.get_public_key()?;
    Ok(IdentityKeyPair::from_keys(private_key, public_key))
}

/// Reads two values out of one input: the length of the first as a
/// little-endian `u16`, then the first, then the second. A length past the end
/// gives everything to the first, so a mutated length is still an input.
pub fn split_pair(data: &[u8]) -> Option<(&[u8], &[u8])> {
    let (length, rest) = data.split_first_chunk::<2>()?;
    let length = usize::from(u16::from_le_bytes(*length));
    Some(rest.split_at(length.min(rest.len())))
}

/// Writes what [`split_pair`] reads.
pub fn join_pair(first: &[u8], second: &[u8]) -> Vec<u8> {
    let length = u16::try_from(first.len()).expect("a seed's first value fits in 64 KiB");
    [&length.to_le_bytes()[..], first, second].concat()
}
