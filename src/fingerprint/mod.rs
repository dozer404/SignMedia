//! Perceptual fingerprints: a way to look for copies whose credentials were removed.
//!
//! A match is a hint for a person to follow up. It never counts as proof, and no
//! verification result depends on it. See `docs/fingerprint-evaluation.md`.

#[cfg(not(target_arch = "wasm32"))]
mod decode;
pub mod visual;

#[cfg(not(target_arch = "wasm32"))]
pub use decode::of_file;
pub use visual::*;

use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};

pub const LABEL: &str = "io.github.dozer404.signmedia.fingerprint";
/// Gradient hash of the decoded picture, 16 by 16 cells.
pub const ALGORITHM: &str = "io.github.dozer404.signmedia.gradient-256.v1";
pub const BITS: u32 = 256;
/// Largest distance that counts as similar, chosen in the evaluation.
pub const SIMILAR_DISTANCE: u32 = 48;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Frame {
    pub time_ms: u64,
    pub hash: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Fingerprint {
    pub version: u32,
    pub algorithm: String,
    /// One frame for an image. For video, frames at regular intervals without the
    /// ones that are nearly blank.
    pub frames: Vec<Frame>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Similarity {
    pub algorithm: String,
    /// Average number of differing bits per frame, out of 256.
    pub distance: f64,
    /// Share of the shorter file's frames that have a similar frame in the other one.
    pub matching_frames: f64,
    pub is_similar: bool,
}

impl Fingerprint {
    /// Compares each frame of the shorter file with the closest one of the other file,
    /// which also finds clips.
    pub fn compare(&self, other: &Self) -> Result<Similarity> {
        ensure!(
            self.algorithm == ALGORITHM && other.algorithm == ALGORITHM,
            "Fingerprints of different algorithms cannot be compared"
        );
        let (short, long) = if self.frames.len() <= other.frames.len() {
            (self, other)
        } else {
            (other, self)
        };
        ensure!(!short.frames.is_empty(), "There is too little detail to compare");
        let (mut sum, mut matching) = (0u64, 0usize);
        for frame in &short.frames {
            let mut best = u32::MAX;
            for candidate in &long.frames {
                let distance = calculate_fingerprint_distance(&frame.hash, &candidate.hash)
                    .context("Malformed fingerprint")?;
                best = best.min(distance);
            }
            sum += u64::from(best);
            matching += usize::from(best <= SIMILAR_DISTANCE);
        }
        let count = short.frames.len() as f64;
        let matching_frames = matching as f64 / count;
        Ok(Similarity {
            algorithm: ALGORITHM.into(),
            distance: sum as f64 / count,
            matching_frames,
            is_similar: matching_frames >= 0.5,
        })
    }
}
