use crate::crypto;
use crate::models::{ManifestContent, SignedManifest, TrackChunkIndexEntry, TrackMetadata};
use anyhow::{anyhow, Result};
use byteorder::{LittleEndian, ReadBytesExt, WriteBytesExt};
use std::collections::{HashMap, HashSet};
use std::io::{Read, Seek, SeekFrom, Write};

pub const MAGIC: &[u8; 4] = b"SMED";
pub const VERSION_V1: u32 = 1;
pub const VERSION_V2: u32 = 2;

/// Binary layout (all integers little-endian):
/// V1 (legacy):
/// - [0x00..0x04] magic "SMED"
/// - [0x04..0x08] u32 version = 1
/// - [0x08..0x10] u64 manifest_length
/// - [0x10.. ]    manifest JSON bytes
/// - [..]         raw chunk data concatenated
///
/// V2 (sectioned):
/// - [0x00..0x04] magic "SMED"
/// - [0x04..0x08] u32 version = 2
/// - [0x08.. ]    repeated sections until EOF:
///   - u32 section_type
///   - u64 section_length
///   - [section_length] section payload
///
/// Section types:
/// 1 = Manifest JSON
/// 2 = Track data (chunk bytes)
/// 3 = Track table
/// 4 = Index data
/// 5 = Extra metadata (reserved, never written)
pub const SECTION_TYPE_MANIFEST: u32 = 1;
pub const SECTION_TYPE_TRACK_DATA: u32 = 2;
pub const SECTION_TYPE_TRACK_TABLE: u32 = 3;
pub const SECTION_TYPE_INDEX_DATA: u32 = 4;
pub const SECTION_TYPE_EXTRA_METADATA: u32 = 5;

/// Limit for sections that are loaded into memory (manifest and tables).
/// Track data is only seeked over, so it is bounded by the file size instead.
pub const MAX_SECTION_LENGTH: u64 = 100 * 1024 * 1024;

fn is_buffered_section(section_type: u32) -> bool {
    matches!(
        section_type,
        SECTION_TYPE_MANIFEST | SECTION_TYPE_TRACK_TABLE | SECTION_TYPE_INDEX_DATA
    )
}

#[derive(Debug, Clone)]
pub struct TrackTableEntry {
    pub track_id: u32,
    pub codec: String,
    pub total_chunks: u64,
    pub chunk_size: u64,
    pub chunk_index_count: u64,
}

#[derive(Debug, Clone)]
pub struct ChunkTableEntry {
    pub track_id: u32,
    pub chunk: TrackChunkIndexEntry,
}

#[derive(Debug, Clone, Copy)]
pub struct SectionHeader {
    pub section_type: u32,
    pub length: u64,
}

impl SectionHeader {
    pub fn read<R: Read>(reader: &mut R) -> Result<Option<Self>> {
        let mut buf = [0u8; 4];
        let mut bytes_read = 0;
        while bytes_read < 4 {
            match reader.read(&mut buf[bytes_read..]) {
                Ok(0) => break,
                Ok(n) => bytes_read += n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e.into()),
            }
        }

        if bytes_read == 0 {
            return Ok(None); // Clean EOF
        }
        if bytes_read < 4 {
            return Err(anyhow!("Truncated section header type (read {}/4 bytes)", bytes_read));
        }

        let section_type = u32::from_le_bytes(buf);
        let length = reader.read_u64::<LittleEndian>()
            .map_err(|_| anyhow!("Truncated section header length for section type {}", section_type))?;

        if is_buffered_section(section_type) && length > MAX_SECTION_LENGTH {
            return Err(anyhow!("Section length {} exceeds maximum allowed limit", length));
        }

        Ok(Some(Self {
            section_type,
            length,
        }))
    }

    pub fn write<W: Write>(&self, writer: &mut W) -> Result<()> {
        if is_buffered_section(self.section_type) && self.length > MAX_SECTION_LENGTH {
            return Err(anyhow!(
                "Section type {} is {} bytes, over the {} byte limit",
                self.section_type,
                self.length,
                MAX_SECTION_LENGTH
            ));
        }
        writer.write_u32::<LittleEndian>(self.section_type)?;
        writer.write_u64::<LittleEndian>(self.length)?;
        Ok(())
    }
}

pub struct SmedWriter<W: Write> {
    writer: W,
}

impl<W: Write> SmedWriter<W> {
    pub fn new(writer: W) -> Self {
        Self { writer }
    }

    pub fn write_all(
        &mut self,
        manifest: &SignedManifest,
        track_table: &[TrackTableEntry],
        chunk_table: &[ChunkTableEntry],
        chunks: &[Vec<u8>],
    ) -> Result<()> {
        self.writer.write_all(MAGIC)?;
        self.writer.write_u32::<LittleEndian>(VERSION_V2)?;

        let manifest_json = serde_json::to_vec(manifest)?;
        SectionHeader {
            section_type: SECTION_TYPE_MANIFEST,
            length: manifest_json.len() as u64,
        }
        .write(&mut self.writer)?;
        self.writer.write_all(&manifest_json)?;

        let track_table_payload = encode_track_table(track_table)?;
        SectionHeader {
            section_type: SECTION_TYPE_TRACK_TABLE,
            length: track_table_payload.len() as u64,
        }
        .write(&mut self.writer)?;
        self.writer.write_all(&track_table_payload)?;

        let generated_chunk_table;
        let chunk_table = if chunk_table.is_empty() {
            generated_chunk_table = build_chunk_table_from_tracks(track_table, chunks)?;
            &generated_chunk_table
        } else {
            chunk_table
        };
        let chunk_table_payload = encode_chunk_table(chunk_table)?;
        SectionHeader {
            section_type: SECTION_TYPE_INDEX_DATA,
            length: chunk_table_payload.len() as u64,
        }
        .write(&mut self.writer)?;
        self.writer.write_all(&chunk_table_payload)?;

        let data_len: u64 = chunks.iter().map(|chunk| chunk.len() as u64).sum();
        SectionHeader {
            section_type: SECTION_TYPE_TRACK_DATA,
            length: data_len,
        }
        .write(&mut self.writer)?;

        for chunk in chunks {
            self.writer.write_all(chunk)?;
        }

        self.writer.flush()?;

        Ok(())
    }
}

pub struct SmedReader<R: Read + Seek> {
    reader: R,
    pub version: u32,
    /// Type and length of sections this program does not know. They are not signed.
    pub unknown_sections: Vec<(u32, u64)>,
    pub manifest: SignedManifest,
    pub track_table: Vec<TrackTableEntry>,
    pub chunk_index: HashMap<u32, Vec<TrackChunkIndexEntry>>,
    data_start: u64,
    data_len: u64,
}

impl<R: Read + Seek> SmedReader<R> {
    pub fn new(mut reader: R) -> Result<Self> {
        let mut magic = [0u8; 4];
        reader.read_exact(&mut magic)?;
        if &magic != MAGIC {
            return Err(anyhow!(
                "Invalid magic: expected {:?}, got {:?}",
                MAGIC,
                magic
            ));
        }

        let version = reader.read_u32::<LittleEndian>()?;
        match version {
            VERSION_V1 => Self::read_v1(reader),
            VERSION_V2 => Self::read_v2(reader),
            _ => Err(anyhow!("Unsupported version {}", version)),
        }
    }

    fn read_v1(mut reader: R) -> Result<Self> {
        let manifest_len = reader.read_u64::<LittleEndian>()?;
        if manifest_len > MAX_SECTION_LENGTH {
            return Err(anyhow!(
                "Manifest length {} exceeds maximum allowed limit",
                manifest_len
            ));
        }
        let manifest_json = read_payload(&mut reader, manifest_len)?;
        let manifest: SignedManifest = serde_json::from_slice(&manifest_json)?;

        let data_start = reader.stream_position()?;
        let end = reader.seek(SeekFrom::End(0))?;
        let data_len = end.saturating_sub(data_start);
        reader.seek(SeekFrom::Start(data_start))?;

        Ok(Self {
            reader,
            version: VERSION_V1,
            unknown_sections: Vec::new(),
            manifest,
            track_table: Vec::new(),
            chunk_index: HashMap::new(),
            data_start,
            data_len,
        })
    }

    fn read_v2(mut reader: R) -> Result<Self> {
        let mut manifest: Option<SignedManifest> = None;
        let mut unknown_sections = Vec::new();
        let mut track_table = Vec::new();
        let mut chunk_index: HashMap<u32, Vec<TrackChunkIndexEntry>> = HashMap::new();
        let mut data_start = None;
        let mut data_len = None;
        let mut seen_sections = HashSet::new();

        let start = reader.stream_position()?;
        let file_end = reader.seek(SeekFrom::End(0))?;
        reader.seek(SeekFrom::Start(start))?;

        loop {
            let header = match SectionHeader::read(&mut reader)? {
                Some(header) => header,
                None => break,
            };

            let section_start = reader.stream_position()?;
            if header.length > file_end.saturating_sub(section_start) {
                return Err(anyhow!(
                    "Section type {} is truncated: {} bytes declared, {} available",
                    header.section_type,
                    header.length,
                    file_end.saturating_sub(section_start)
                ));
            }
            // A second copy would leave it ambiguous which one was verified.
            let is_known = is_buffered_section(header.section_type)
                || header.section_type == SECTION_TYPE_TRACK_DATA;
            if is_known && !seen_sections.insert(header.section_type) {
                return Err(anyhow!("Duplicate section type {}", header.section_type));
            }
            match header.section_type {
                SECTION_TYPE_MANIFEST => {
                    let manifest_json = read_payload(&mut reader, header.length)?;
                    let parsed: SignedManifest = serde_json::from_slice(&manifest_json)?;
                    manifest = Some(parsed);
                }
                SECTION_TYPE_TRACK_DATA => {
                    data_start = Some(section_start);
                    data_len = Some(header.length);
                    skip_bytes(&mut reader, header.length)?;
                }
                SECTION_TYPE_TRACK_TABLE => {
                    let table = decode_track_table(&mut reader, header.length)?;
                    track_table = table;
                }
                SECTION_TYPE_INDEX_DATA => {
                    let entries = decode_chunk_table(&mut reader, header.length)?;
                    for entry in entries {
                        chunk_index
                            .entry(entry.track_id)
                            .or_insert_with(Vec::new)
                            .push(entry.chunk);
                    }
                }
                other => {
                    unknown_sections.push((other, header.length));
                    skip_bytes(&mut reader, header.length)?;
                }
            }
        }

        let manifest = manifest.ok_or_else(|| anyhow!("Missing manifest section"))?;
        let data_start = data_start.ok_or_else(|| anyhow!("Missing track data section"))?;
        let data_len = data_len.unwrap_or(0);
        Ok(Self {
            reader,
            version: VERSION_V2,
            unknown_sections,
            manifest,
            track_table,
            chunk_index,
            data_start,
            data_len,
        })
    }

    pub fn read_chunk(&mut self, index: u64, chunk_size: u64) -> Result<Vec<u8>> {
        let offset = index
            .checked_mul(chunk_size)
            .ok_or_else(|| anyhow!("Invalid range"))?;
        self.read_variable_chunk(offset, chunk_size)
    }

    pub fn read_variable_chunk(&mut self, offset: u64, size: u64) -> Result<Vec<u8>> {
        self.ensure_range(offset, size)?;
        self.reader
            .seek(SeekFrom::Start(self.data_start + offset))?;
        read_payload(&mut self.reader, size)
    }

    pub fn data_start(&self) -> u64 {
        self.data_start
    }

    /// Length in bytes of the track data section.
    pub fn data_len(&self) -> u64 {
        self.data_len
    }

    pub fn chunk_index_for_track(&self, track_id: u32) -> Option<&Vec<TrackChunkIndexEntry>> {
        self.chunk_index.get(&track_id)
    }

    fn ensure_range(&self, offset: u64, size: u64) -> Result<()> {
        let end = offset
            .checked_add(size)
            .ok_or_else(|| anyhow!("Invalid range"))?;
        if end > self.data_len {
            return Err(anyhow!("Requested data outside of track data section"));
        }
        Ok(())
    }
}

/// Reads exactly `length` bytes, growing the buffer only as data arrives so a
/// bogus length cannot trigger a huge allocation.
fn read_payload<R: Read>(reader: &mut R, length: u64) -> Result<Vec<u8>> {
    let mut buffer = Vec::new();
    reader.by_ref().take(length).read_to_end(&mut buffer)?;
    if buffer.len() as u64 != length {
        return Err(anyhow!(
            "Unexpected end of file: needed {} bytes, found {}",
            length,
            buffer.len()
        ));
    }
    Ok(buffer)
}

fn skip_bytes<R: Read + Seek>(reader: &mut R, length: u64) -> Result<()> {
    if length > i64::MAX as u64 {
        return Err(anyhow!("Section too large to skip"));
    }
    reader.seek(SeekFrom::Current(length as i64))?;
    Ok(())
}

fn build_chunk_table_from_tracks(
    track_table: &[TrackTableEntry],
    chunks: &[Vec<u8>],
) -> Result<Vec<ChunkTableEntry>> {
    if track_table.is_empty() && !chunks.is_empty() {
        return Err(anyhow!("Cannot build chunk index without track metadata"));
    }
    let mut entries = Vec::new();
    let mut offset = 0u64;
    let mut chunk_iter = chunks.iter();
    for track in track_table {
        for chunk_index in 0..track.total_chunks {
            let chunk = chunk_iter
                .next()
                .ok_or_else(|| anyhow!("Track data missing for chunk index generation"))?;
            let size = chunk.len() as u64;
            entries.push(ChunkTableEntry {
                track_id: track.track_id,
                chunk: TrackChunkIndexEntry {
                    chunk_index,
                    pts: None,
                    offset,
                    size,
                },
            });
            offset = offset.saturating_add(size);
        }
    }
    if chunk_iter.next().is_some() {
        return Err(anyhow!("Extra chunk data without matching track metadata"));
    }
    Ok(entries)
}

fn encode_track_table(entries: &[TrackTableEntry]) -> Result<Vec<u8>> {
    let mut buffer = Vec::new();
    buffer.write_u32::<LittleEndian>(entries.len() as u32)?;
    for entry in entries {
        buffer.write_u32::<LittleEndian>(entry.track_id)?;
        buffer.write_u32::<LittleEndian>(entry.codec.len() as u32)?;
        buffer.write_all(entry.codec.as_bytes())?;
        buffer.write_u64::<LittleEndian>(entry.total_chunks)?;
        buffer.write_u64::<LittleEndian>(entry.chunk_size)?;
        buffer.write_u64::<LittleEndian>(entry.chunk_index_count)?;
    }
    Ok(buffer)
}

fn decode_track_table<R: Read>(reader: &mut R, length: u64) -> Result<Vec<TrackTableEntry>> {
    let payload = read_payload(reader, length)?;
    let mut cursor = std::io::Cursor::new(payload);
    let count = cursor.read_u32::<LittleEndian>()?;
    let mut entries = Vec::new();
    for _ in 0..count {
        let track_id = cursor.read_u32::<LittleEndian>()?;
        let codec_len = cursor.read_u32::<LittleEndian>()? as u64;
        let codec_bytes = read_payload(&mut cursor, codec_len)?;
        let codec = String::from_utf8(codec_bytes)?;
        let total_chunks = cursor.read_u64::<LittleEndian>()?;
        let chunk_size = cursor.read_u64::<LittleEndian>()?;
        let chunk_index_count = cursor.read_u64::<LittleEndian>()?;
        entries.push(TrackTableEntry {
            track_id,
            codec,
            total_chunks,
            chunk_size,
            chunk_index_count,
        });
    }
    ensure_fully_read(&cursor)?;
    Ok(entries)
}

fn ensure_fully_read(cursor: &std::io::Cursor<Vec<u8>>) -> Result<()> {
    if cursor.position() != cursor.get_ref().len() as u64 {
        return Err(anyhow!("Table section has bytes after its last entry"));
    }
    Ok(())
}

fn encode_chunk_table(entries: &[ChunkTableEntry]) -> Result<Vec<u8>> {
    let mut buffer = Vec::new();
    buffer.write_u64::<LittleEndian>(entries.len() as u64)?;
    for entry in entries {
        buffer.write_u32::<LittleEndian>(entry.track_id)?;
        buffer.write_u64::<LittleEndian>(entry.chunk.chunk_index)?;
        let pts = entry.chunk.pts.unwrap_or(i64::MIN);
        buffer.write_i64::<LittleEndian>(pts)?;
        buffer.write_u64::<LittleEndian>(entry.chunk.offset)?;
        buffer.write_u64::<LittleEndian>(entry.chunk.size)?;
    }
    Ok(buffer)
}

fn decode_chunk_table<R: Read>(reader: &mut R, length: u64) -> Result<Vec<ChunkTableEntry>> {
    let payload = read_payload(reader, length)?;
    let mut cursor = std::io::Cursor::new(payload);
    let count = cursor.read_u64::<LittleEndian>()?;
    let mut entries = Vec::new();
    for _ in 0..count {
        let track_id = cursor.read_u32::<LittleEndian>()?;
        let chunk_index = cursor.read_u64::<LittleEndian>()?;
        let pts_raw = cursor.read_i64::<LittleEndian>()?;
        let pts = if pts_raw == i64::MIN {
            None
        } else {
            Some(pts_raw)
        };
        let offset = cursor.read_u64::<LittleEndian>()?;
        let size = cursor.read_u64::<LittleEndian>()?;
        entries.push(ChunkTableEntry {
            track_id,
            chunk: TrackChunkIndexEntry {
                chunk_index,
                pts,
                offset,
                size,
            },
        });
    }
    ensure_fully_read(&cursor)?;
    Ok(entries)
}

/// Checks individual chunks against the Merkle roots in a manifest.
///
/// The manifest itself is taken as given: validate its signatures first.
pub struct StreamingVerifier {
    manifest: SignedManifest,
}

impl StreamingVerifier {
    pub fn new(manifest: SignedManifest) -> Result<Self> {
        let tracks = tracks_of(&manifest);
        if tracks.is_empty() {
            return Err(anyhow!("Manifest has no tracks for streaming verification"));
        }
        for track in tracks {
            crypto::decode_hash(&track.merkle_root).ok_or_else(|| anyhow!("Invalid root size"))?;
        }
        Ok(Self { manifest })
    }

    /// Verifies a chunk of the first track.
    pub fn verify_chunk(&self, index: u64, data: &[u8]) -> bool {
        self.verify_track_chunk(tracks_of(&self.manifest)[0].track_id, index, data)
    }

    /// Verifies one chunk of `track_id`.
    ///
    /// Clips carry a proof for every chunk. Originals only carry the root, so a
    /// single chunk of an original can be confirmed only if the track has one chunk.
    pub fn verify_track_chunk(&self, track_id: u32, index: u64, data: &[u8]) -> bool {
        let Some(track) = tracks_of(&self.manifest)
            .iter()
            .find(|track| track.track_id == track_id)
        else {
            return false;
        };
        let Some(root) = crypto::decode_hash(&track.merkle_root) else {
            return false;
        };
        let actual_hash = crypto::hash_data(data);

        match &self.manifest.content {
            ManifestContent::Original(_) => {
                track.total_chunks == 1 && index == 0 && actual_hash == root
            }
            ManifestContent::Derivative(dwd) => dwd
                .clip_mappings
                .iter()
                .filter(|mapping| mapping.track_id == track_id)
                .flat_map(|mapping| &mapping.proofs)
                .find(|proof| proof.chunk_index == index)
                .is_some_and(|proof| {
                    crypto::decode_hash(&proof.hash) == Some(actual_hash)
                        && crypto::verify_proof_at(root, proof, track.total_chunks)
                }),
        }
    }
}

/// The original work's tracks, for both originals and clips.
pub fn tracks_of(manifest: &SignedManifest) -> &[TrackMetadata] {
    match &manifest.content {
        ManifestContent::Original(owd) => &owd.tracks,
        ManifestContent::Derivative(dwd) => &dwd.original_owd.tracks,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{
        ManifestContent, OriginalWorkDescriptor, SignatureEntry, TrackChunkIndexEntry,
    };
    use chrono::Utc;
    use std::io::Cursor;
    use uuid::Uuid;

    #[test]
    fn test_streaming_verifier() -> Result<()> {
        let manifest = SignedManifest {
            content: ManifestContent::Original(OriginalWorkDescriptor {
                work_id: Uuid::new_v4(),
                title: "Test".to_string(),
                authors: vec![],
                authorship_fingerprint: None,
                created_at: Utc::now(),
                tracks: vec![crate::models::TrackMetadata {
                    track_id: 0,
                    codec: "raw".to_string(),
                    container_type: None,
                    codec_extradata: None,
                    width: None,
                    height: None,
                    sample_rate: None,
                    channel_count: None,
                    timebase_num: None,
                    timebase_den: None,
                    merkle_root: hex::encode(crypto::hash_data(b"hello")),
                    perceptual_hash: None,
                    total_chunks: 1,
                    chunk_size: 5,
                    chunk_index: vec![],
                }],
            }),
            signatures: vec![],
        };
        let verifier = StreamingVerifier::new(manifest)?;
        assert!(verifier.verify_chunk(0, b"hello"));
        Ok(())
    }

    #[test]
    fn test_round_trip() -> Result<()> {
        let manifest = SignedManifest {
            content: ManifestContent::Original(OriginalWorkDescriptor {
                work_id: Uuid::new_v4(),
                title: "Test".to_string(),
                authors: vec![],
                authorship_fingerprint: None,
                created_at: Utc::now(),
                tracks: vec![],
            }),
            signatures: vec![SignatureEntry {
                signature: "sig".to_string(),
                public_key: "pub".to_string(),
                display_name: None,
            }],
        };

        let chunks = vec![b"hello".to_vec(), b"world".to_vec()];
        let track_table = vec![TrackTableEntry {
            track_id: 0,
            codec: "raw".to_string(),
            total_chunks: chunks.len() as u64,
            chunk_size: 5,
            chunk_index_count: chunks.len() as u64,
        }];
        let chunk_table = vec![
            ChunkTableEntry {
                track_id: 0,
                chunk: TrackChunkIndexEntry {
                    chunk_index: 0,
                    pts: None,
                    offset: 0,
                    size: 5,
                },
            },
            ChunkTableEntry {
                track_id: 0,
                chunk: TrackChunkIndexEntry {
                    chunk_index: 1,
                    pts: None,
                    offset: 5,
                    size: 5,
                },
            },
        ];

        let mut buffer = Vec::new();
        {
            let mut writer = SmedWriter::new(&mut buffer);
            writer.write_all(&manifest, &track_table, &chunk_table, &chunks)?;
        }

        let mut reader = SmedReader::new(Cursor::new(buffer))?;
        assert_eq!(reader.manifest.signatures[0].signature, "sig");

        let c1 = reader.read_chunk(0, 5)?;
        assert_eq!(c1, b"hello");

        let c2 = reader.read_chunk(1, 5)?;
        assert_eq!(c2, b"world");

        Ok(())
    }

    #[test]
    fn test_truncated_section_header() {
        let mut truncated_data = Vec::new();
        truncated_data.extend_from_slice(MAGIC);
        truncated_data.write_u32::<LittleEndian>(VERSION_V2).unwrap();
        truncated_data.extend_from_slice(&[1, 0]); // 2 bytes instead of 4 for section type
        let reader = SmedReader::new(Cursor::new(truncated_data));
        assert!(reader.is_err());
    }

    #[test]
    fn test_oversized_section_length() {
        let mut oversized_data = Vec::new();
        oversized_data.extend_from_slice(MAGIC);
        oversized_data.write_u32::<LittleEndian>(VERSION_V2).unwrap();
        oversized_data.write_u32::<LittleEndian>(SECTION_TYPE_MANIFEST).unwrap();
        oversized_data.write_u64::<LittleEndian>(MAX_SECTION_LENGTH + 1).unwrap();
        let reader = SmedReader::new(Cursor::new(oversized_data));
        assert!(reader.is_err());
    }

    #[test]
    fn track_data_may_exceed_metadata_limit() -> Result<()> {
        let mut header = Vec::new();
        SectionHeader {
            section_type: SECTION_TYPE_TRACK_DATA,
            length: MAX_SECTION_LENGTH * 50,
        }
        .write(&mut header)?;
        let parsed = SectionHeader::read(&mut Cursor::new(header))?.unwrap();
        assert_eq!(parsed.length, MAX_SECTION_LENGTH * 50);
        Ok(())
    }

    #[test]
    fn hostile_table_counts_are_rejected() {
        let mut table = Vec::new();
        table.write_u64::<LittleEndian>(u64::MAX).unwrap();
        assert!(decode_chunk_table(&mut Cursor::new(&table), 8).is_err());

        let mut table = Vec::new();
        for value in [u32::MAX, 0, u32::MAX] {
            table.write_u32::<LittleEndian>(value).unwrap();
        }
        assert!(decode_track_table(&mut Cursor::new(&table), 12).is_err());
    }

    #[test]
    fn test_invalid_magic() {
        let data = b"WRNG1234";
        let reader = SmedReader::new(Cursor::new(data));
        assert!(reader.is_err());
        let err = reader.err().unwrap();
        assert!(err.to_string().contains("Invalid magic"));
        assert!(err.to_string().contains("[87, 82, 78, 71]"));
    }

    #[test]
    fn test_read_v1_compat() -> Result<()> {
        let manifest = SignedManifest {
            content: ManifestContent::Original(OriginalWorkDescriptor {
                work_id: Uuid::new_v4(),
                title: "Legacy".to_string(),
                authors: vec![],
                authorship_fingerprint: None,
                created_at: Utc::now(),
                tracks: vec![],
            }),
            signatures: vec![],
        };
        let manifest_json = serde_json::to_vec(&manifest)?;
        let chunks = vec![b"legacy".to_vec()];

        let mut buffer = Vec::new();
        buffer.write_all(MAGIC)?;
        buffer.write_u32::<LittleEndian>(VERSION_V1)?;
        buffer.write_u64::<LittleEndian>(manifest_json.len() as u64)?;
        buffer.write_all(&manifest_json)?;
        for chunk in &chunks {
            buffer.write_all(chunk)?;
        }

        let mut reader = SmedReader::new(Cursor::new(buffer))?;
        let data = reader.read_variable_chunk(0, 6)?;
        assert_eq!(data, b"legacy");
        Ok(())
    }
}
