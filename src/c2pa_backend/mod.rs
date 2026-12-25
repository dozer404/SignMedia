//! Signing, clipping and verifying with C2PA Content Credentials.
//!
//! The official SDK does everything that C2PA specifies: claims, signatures, content
//! bindings, timestamps, certificate trust and revocation. This module chooses what
//! to state and adds SignMedia's packet proofs as a custom assertion.

pub mod metadata;
pub mod sign;
pub mod verify;

pub use metadata::Declared;
pub use sign::{clip_file, convert_smed, sign_file, Origin, SignOptions, TimestampOptions};
pub use verify::{read_manifest_store, verify_file};

use anyhow::{bail, Result};
use std::path::Path;

/// The MIME type of a format that is tested with C2PA, or an error for any other.
pub fn supported_format(path: &Path) -> Result<&'static str> {
    let extension = path
        .extension()
        .and_then(|ext| ext.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    Ok(match extension.as_str() {
        "jpg" | "jpeg" => "image/jpeg",
        "png" => "image/png",
        "mp4" | "m4v" => "video/mp4",
        _ => bail!(
            "{:?} is not a supported C2PA format (use .jpg, .png or .mp4)",
            path
        ),
    })
}
