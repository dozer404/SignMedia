//! SignMedia signs media with C2PA Content Credentials and proves that clips contain the
//! exact audio and video packets of their source. It also reads the older `.smed` format.
//!
//! Start with [`c2pa_backend::sign_file`], [`c2pa_backend::clip_file`] and
//! [`c2pa_backend::verify_file`].

// These need ffmpeg, a file system or a C toolchain, so the WASM build leaves them out.
#[cfg(not(target_arch = "wasm32"))]
pub mod archive;
#[cfg(not(target_arch = "wasm32"))]
pub mod c2pa_backend;
#[cfg(not(target_arch = "wasm32"))]
pub mod capture;
pub mod codec;
pub mod container;
pub mod crypto;
#[cfg(not(target_arch = "wasm32"))]
pub mod experiments;
pub mod fingerprint;
pub mod lineage;
#[cfg(not(target_arch = "wasm32"))]
pub mod media;
pub mod models;
pub mod provenance;
pub mod timecode;
pub mod trust;
pub mod wasm;
pub mod zk;

/// Custom C2PA assertions that this version can evaluate.
pub const KNOWN_ASSERTIONS: [&str; 4] = [
    lineage::LABEL,
    "io.github.dozer404.signmedia.smed-evidence",
    "io.github.dozer404.signmedia.fingerprint",
    "io.github.dozer404.signmedia.capture-attestation",
];
