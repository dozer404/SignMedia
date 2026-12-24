//! Decodes files into upright pictures before fingerprinting them.

use super::{compute_decoded_image_fingerprint, Fingerprint, Frame, ALGORITHM};
use anyhow::{ensure, Context, Result};
use img_hash::image::{self, DynamicImage, ImageDecoder, RgbImage};
use serde::Deserialize;
use std::io::{BufReader, Read};
use std::path::Path;
use std::process::{Command, Stdio};

/// Pictures with less detail than this give fingerprints that match anything.
const MIN_DETAIL: f64 = 2.0;
const MAX_PIXELS: u64 = 200_000_000;
const MAX_FRAMES: f64 = 300.0;
/// Video frames are shrunk to this before hashing.
const SIDE: u32 = 128;

pub fn of_file(path: &Path) -> Result<Fingerprint> {
    let extension = path.extension().and_then(|e| e.to_str()).unwrap_or("").to_lowercase();
    let frames = match extension.as_str() {
        "jpg" | "jpeg" | "png" => {
            let picture = decode_image(path)?;
            ensure!(detail(&picture) >= MIN_DETAIL, "The picture is almost blank");
            vec![Frame {
                time_ms: 0,
                hash: compute_decoded_image_fingerprint(&picture),
            }]
        }
        _ => video_frames(path)?,
    };
    Ok(Fingerprint {
        version: 1,
        algorithm: ALGORITHM.into(),
        frames,
    })
}

/// Standard deviation of the brightness.
fn detail(picture: &DynamicImage) -> f64 {
    let gray = picture.to_luma8();
    let count = gray.as_raw().len().max(1) as f64;
    let mean = gray.as_raw().iter().map(|v| f64::from(*v)).sum::<f64>() / count;
    let spread = gray.as_raw().iter().map(|v| (f64::from(*v) - mean).powi(2)).sum::<f64>();
    (spread / count).sqrt()
}

fn decode_image(path: &Path) -> Result<DynamicImage> {
    let bytes = std::fs::read(path).with_context(|| format!("Failed to read {:?}", path))?;
    let cursor = std::io::Cursor::new(bytes.as_slice());
    // Check the size before decoding, since a small file can claim a huge picture.
    let (width, height) = image::io::Reader::new(cursor)
        .with_guessed_format()?
        .into_dimensions()
        .context("Unreadable picture")?;
    ensure!(
        u64::from(width) * u64::from(height) <= MAX_PIXELS,
        "The picture is too large ({width}x{height})"
    );
    let is_jpeg = bytes.starts_with(&[0xff, 0xd8]);
    let picture = if is_jpeg {
        let decoder = image::codecs::jpeg::JpegDecoder::new(bytes.as_slice())?;
        ensure!(decoder.total_bytes() <= MAX_PIXELS * 4, "The picture is too large");
        DynamicImage::from_decoder(decoder)?
    } else {
        image::load_from_memory(&bytes)?
    };
    let orientation = if is_jpeg { exif_orientation(&bytes) } else { None };
    Ok(match orientation {
        Some(2) => picture.fliph(),
        Some(3) => picture.rotate180(),
        Some(4) => picture.flipv(),
        Some(5) => picture.rotate90().fliph(),
        Some(6) => picture.rotate90(),
        Some(7) => picture.rotate270().fliph(),
        Some(8) => picture.rotate270(),
        _ => picture,
    })
}

/// Finds the EXIF orientation tag. Phones store pictures sideways and set this.
fn exif_orientation(jpeg: &[u8]) -> Option<u16> {
    let mut rest = jpeg.get(2..)?;
    loop {
        let (marker, length) = (rest.get(..2)?, rest.get(2..4)?);
        // Compressed data starts here. No more headers follow.
        if marker[0] != 0xff || marker[1] == 0xda {
            return None;
        }
        let length = usize::from(u16::from_be_bytes([length[0], length[1]]));
        let segment = rest.get(4..2 + length)?;
        if marker[1] == 0xe1 && segment.starts_with(b"Exif\0\0") {
            return tiff_orientation(&segment[6..]);
        }
        rest = &rest[2 + length..];
    }
}

fn tiff_orientation(tiff: &[u8]) -> Option<u16> {
    let is_little = tiff.starts_with(b"II");
    let u16_at = |at: usize| -> Option<u16> {
        let bytes = tiff.get(at..at.checked_add(2)?)?.try_into().ok()?;
        Some(if is_little { u16::from_le_bytes(bytes) } else { u16::from_be_bytes(bytes) })
    };
    let u32_at = |at: usize| -> Option<u32> {
        let bytes = tiff.get(at..at.checked_add(4)?)?.try_into().ok()?;
        Some(if is_little { u32::from_le_bytes(bytes) } else { u32::from_be_bytes(bytes) })
    };
    let directory = u32_at(4)? as usize;
    (0..usize::from(u16_at(directory)?))
        .map(|i| directory + 2 + i * 12)
        .find(|entry| u16_at(*entry) == Some(0x0112))
        .and_then(|entry| u16_at(entry + 8))
}

fn video_frames(path: &Path) -> Result<Vec<Frame>> {
    #[derive(Deserialize)]
    struct Format {
        duration: Option<String>,
    }
    #[derive(Deserialize)]
    struct Probe {
        format: Format,
    }
    let probe = Command::new("ffprobe")
        .args(["-v", "error", "-show_entries", "format=duration", "-of", "json", "-i"])
        .arg(path)
        .stdin(Stdio::null())
        .output()
        .context("Failed to run ffprobe (is ffmpeg installed?)")?;
    ensure!(probe.status.success(), "ffprobe could not read {:?}", path);
    let probe: Probe = serde_json::from_slice(&probe.stdout)?;
    let duration: f64 = probe.format.duration.and_then(|d| d.parse().ok()).unwrap_or(0.0);
    let interval = (duration / MAX_FRAMES).max(1.0);

    let mut child = Command::new("ffmpeg")
        .args(["-v", "error", "-nostdin", "-i"])
        .arg(path)
        .args(["-map", "0:V:0", "-vf"])
        .arg(format!("fps=1/{interval:.6},scale={SIDE}:{SIDE}:flags=area,format=rgb24"))
        .args(["-frames:v", &(MAX_FRAMES as u32 + 1).to_string(), "-f", "rawvideo", "-"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .context("Failed to run ffmpeg (is it installed?)")?;
    let mut output = BufReader::new(child.stdout.take().context("No output from ffmpeg")?);
    let size = (SIDE * SIDE * 3) as usize;
    let mut frames = Vec::new();
    for index in 0u32.. {
        let mut pixels = Vec::with_capacity(size);
        output.by_ref().take(size as u64).read_to_end(&mut pixels)?;
        if pixels.len() < size {
            break;
        }
        let picture = RgbImage::from_raw(SIDE, SIDE, pixels).context("Unexpected frame size")?;
        let picture = DynamicImage::ImageRgb8(picture);
        if detail(&picture) >= MIN_DETAIL {
            frames.push(Frame {
                time_ms: (f64::from(index) * interval * 1000.0) as u64,
                hash: compute_decoded_image_fingerprint(&picture),
            });
        }
    }
    ensure!(child.wait()?.success(), "ffmpeg could not decode the video in {:?}", path);
    ensure!(!frames.is_empty(), "The video has no picture with enough detail");
    Ok(frames)
}
