//! Reads and cuts media files with ffmpeg and ffprobe, without re-encoding.

use crate::lineage::merkle::Packet;
use crate::lineage::{MediaTrack, RequestedRange};
use anyhow::{bail, ensure, Context, Result};
use serde::Deserialize;
use std::path::Path;
use std::process::{Command, Stdio};

/// Lists every audio and video packet with its hash, as stored in the file.
///
/// Also returns descriptions of streams that are neither (subtitles, data).
pub fn read_tracks(path: &Path) -> Result<(Vec<MediaTrack>, Vec<String>)> {
    #[derive(Deserialize)]
    struct Stream {
        index: u32,
        codec_name: Option<String>,
        codec_type: Option<String>,
        time_base: Option<String>,
        #[serde(default)]
        disposition: std::collections::HashMap<String, u8>,
    }
    #[derive(Deserialize)]
    struct RawPacket {
        stream_index: u32,
        pts: Option<i64>,
        size: String,
        #[serde(default)]
        flags: String,
        data_hash: Option<String>,
    }
    #[derive(Deserialize)]
    struct Probe {
        #[serde(default)]
        streams: Vec<Stream>,
        #[serde(default)]
        packets: Vec<RawPacket>,
    }

    let output = Command::new("ffprobe")
        .args(["-v", "error", "-show_data_hash", "sha256", "-of", "json=c=1"])
        .args(["-show_packets", "-show_streams", "-show_entries"])
        .arg(
            "stream=index,codec_name,codec_type,time_base:stream_disposition=attached_pic:\
             packet=stream_index,pts,size,flags,data_hash",
        )
        .arg("-i")
        .arg(path)
        .stdin(Stdio::null())
        .output()
        .context("Failed to run ffprobe (is ffmpeg installed?)")?;
    ensure!(
        output.status.success(),
        "ffprobe could not read {:?}: {}",
        path,
        String::from_utf8_lossy(&output.stderr).trim()
    );
    let mut probe: Probe =
        serde_json::from_slice(&output.stdout).context("Unexpected ffprobe output")?;
    probe.streams.sort_by_key(|stream| stream.index);

    let mut tracks = Vec::new();
    let mut other = Vec::new();
    let mut positions = std::collections::HashMap::new();
    for stream in probe.streams {
        let kind = stream.codec_type.unwrap_or_default();
        let codec = stream.codec_name.unwrap_or_else(|| "unknown".into());
        let is_cover = stream.disposition.get("attached_pic") == Some(&1);
        if !matches!(kind.as_str(), "video" | "audio") || is_cover {
            other.push(format!("{} stream {} ({})", kind, stream.index, codec));
            continue;
        }
        let timebase = stream
            .time_base
            .as_deref()
            .and_then(|text| text.split_once('/'))
            .and_then(|(num, den)| Some((num.parse().ok()?, den.parse().ok()?)))
            .filter(|(num, den)| *num > 0 && *den > 0)
            .with_context(|| format!("Stream {} has no timebase", stream.index))?;
        positions.insert(stream.index, tracks.len());
        tracks.push(MediaTrack {
            codec,
            is_video: kind == "video",
            timebase,
            packets: Vec::new(),
            keyframes: Vec::new(),
        });
    }
    for packet in probe.packets {
        let Some(position) = positions.get(&packet.stream_index) else {
            continue;
        };
        let sha256 = packet
            .data_hash
            .as_deref()
            .and_then(|text| text.split_once(':'))
            .and_then(|(_, hash)| crate::crypto::decode_hash(hash))
            .context("ffprobe did not report a packet hash")?;
        tracks[*position].packets.push(Packet {
            pts: packet.pts,
            size: packet.size.parse().context("Invalid packet size")?,
            sha256,
        });
        tracks[*position].keyframes.push(packet.flags.contains('K'));
    }
    Ok((tracks, other))
}

fn ffmpeg(command: &mut Command, output: &Path) -> Result<()> {
    let result = command
        .args(["-map_metadata", "0", "-movflags", "+faststart", "-f", "mp4"])
        .arg(output)
        .stdin(Stdio::null())
        .output()
        .context("Failed to run ffmpeg (is it installed?)")?;
    ensure!(
        result.status.success(),
        "ffmpeg could not write {:?}: {}",
        output,
        String::from_utf8_lossy(&result.stderr).trim()
    );
    Ok(())
}

/// Copies the audio and video of any file ffmpeg can read into an MP4.
pub fn repackage_as_mp4(input: &Path, output: &Path) -> Result<()> {
    let mut command = Command::new("ffmpeg");
    command.args(["-v", "error", "-nostdin", "-y", "-i"]).arg(input);
    command.args(["-map", "0:V?", "-map", "0:a?", "-c", "copy"]);
    ffmpeg(&mut command, output)
}

/// Where a cut really starts and ends, in seconds.
#[derive(Debug, Clone, Copy)]
pub struct Cut {
    pub start: f64,
    pub end: f64,
}

/// Cuts `range` out of an MP4 without re-encoding.
///
/// The cut grows to whole groups of pictures: it starts at the keyframe at or before
/// the requested start, and stops just before the keyframe at or after the end.
pub fn cut_mp4(
    input: &Path,
    tracks: &[MediaTrack],
    range: RequestedRange,
    output: &Path,
) -> Result<Cut> {
    ensure!(range.start_us < range.end_us, "The end must be after the start");
    let (start, end) = (range.start_us as f64 / 1e6, range.end_us as f64 / 1e6);
    let reference = tracks
        .iter()
        .find(|track| track.is_video)
        .or(tracks.first())
        .context("The file has no audio or video")?;
    let seconds = |pts: i64| pts as f64 * reference.timebase.0 as f64 / reference.timebase.1 as f64;
    let mut starts: Vec<f64> = reference
        .packets
        .iter()
        .zip(&reference.keyframes)
        .filter(|(_, is_key)| **is_key)
        .filter_map(|(packet, _)| packet.pts.map(seconds))
        .collect();
    starts.sort_by(f64::total_cmp);
    let last = reference
        .packets
        .iter()
        .filter_map(|packet| packet.pts.map(seconds))
        .fold(f64::NEG_INFINITY, f64::max);
    // Timestamps are exact fractions, so allow for rounding of the request.
    let slack = 1e-4;
    let Some(first) = starts.iter().rev().find(|t| **t <= start + slack).or(starts.first()) else {
        bail!("The file has no keyframe to start from");
    };
    ensure!(
        start <= last,
        "The clip would start at {:.2}s, but the file ends at about {:.2}s",
        start,
        last
    );
    let stop = starts.iter().find(|t| **t >= end - slack);
    // ffmpeg compares decoding times with -t, which lets in a frame or two too many
    // when there are B-frames. Counting the wanted video packets is exact.
    let position = |time: f64| {
        reference
            .packets
            .iter()
            .position(|packet| packet.pts.is_some_and(|pts| seconds(pts) == time))
    };
    let count = match (reference.is_video, stop) {
        (true, Some(stop)) => position(*stop).zip(position(*first)).map(|(b, a)| b - a),
        _ => None,
    };
    let mut command = Command::new("ffmpeg");
    command.args(["-v", "error", "-nostdin", "-y"]);
    // Rounded up to whole microseconds, so that this cannot select the keyframe before.
    // More than that would cut off the first frame.
    let seek = ((first * 1e6) - 1e-3).ceil() / 1e6;
    command.args(["-seek_timestamp", "1", "-ss"]).arg(format!("{seek:.6}"));
    if let Some(stop) = stop {
        command.arg("-t").arg(format!("{:.6}", stop - first - slack));
    }
    command.arg("-i").arg(input);
    command.args(["-map", "0:V?", "-map", "0:a?", "-c", "copy"]);
    // Let the MP4 edit list hide what comes before the first frame. Otherwise the picture
    // would start late, and each clip of a clip would drift further.
    command.args(["-avoid_negative_ts", "disabled"]);
    // Keep the video's clock, so its timestamps stay comparable. MP4 output has one
    // setting for all video tracks.
    if reference.is_video {
        ensure!(reference.timebase.0 == 1, "Unsupported video timebase");
        command.arg("-video_track_timescale").arg(reference.timebase.1.to_string());
    }
    if let Some(count) = count {
        command.arg("-frames:v:0").arg(count.to_string());
    }
    ffmpeg(&mut command, output)?;
    Ok(Cut {
        start: *first,
        end: stop.copied().unwrap_or(last),
    })
}
