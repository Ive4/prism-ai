// SPDX-License-Identifier: MIT

use crate::error::{CoreError, Result};
use serde::{Deserialize, Serialize};
use std::fs::File;
use std::io::{BufReader, Read, Seek, SeekFrom};
use std::path::Path;

const GGUF_MAGIC: &[u8; 4] = b"GGUF";
const MAX_KV_COUNT: u64 = 65_536;
const MAX_STRING_BYTES: u64 = 16 * 1024 * 1024;
const MAX_ARRAY_LEN: u64 = 10_000_000;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GgufHeaderInfo {
    pub version: u32,
    pub tensor_count: u64,
    pub architecture: Option<String>,
    pub name: Option<String>,
    pub file_type: Option<u32>,
    pub quant_label: Option<String>,
    pub size_label: Option<String>,
    pub context_length: Option<u64>,
    pub is_mmproj: bool,
}

pub fn has_gguf_magic(path: &Path) -> bool {
    let Ok(mut file) = File::open(path) else {
        return false;
    };
    let mut magic = [0u8; 4];
    file.read_exact(&mut magic).is_ok() && &magic == GGUF_MAGIC
}

pub fn parse_gguf_header(path: &Path) -> Result<GgufHeaderInfo> {
    let file = File::open(path)?;
    let file_len = file.metadata()?.len();
    let mut reader = BufReader::with_capacity(64 * 1024, file);

    let mut magic = [0u8; 4];
    reader
        .read_exact(&mut magic)
        .map_err(|_| CoreError::InvalidInput("Truncated GGUF header".to_string()))?;
    if &magic != GGUF_MAGIC {
        return Err(CoreError::InvalidInput("Invalid GGUF magic".to_string()));
    }

    let version = read_u32(&mut reader)?;
    if !(2..=3).contains(&version) {
        return Err(CoreError::InvalidInput(format!(
            "Unsupported GGUF version: {version}"
        )));
    }

    let tensor_count = read_u64(&mut reader)?;
    let kv_count = read_u64(&mut reader)?;
    if kv_count > MAX_KV_COUNT {
        return Err(CoreError::InvalidInput(format!(
            "GGUF metadata_kv_count exceeds safety limit: {kv_count}"
        )));
    }

    let mut architecture: Option<String> = None;
    let mut name: Option<String> = None;
    let mut file_type: Option<u32> = None;
    let mut size_label: Option<String> = None;
    let mut context_length: Option<u64> = None;
    let mut has_clip_projector = false;
    let mut pending_context_lengths: Vec<(String, u64)> = Vec::new();

    for _ in 0..kv_count {
        let key = read_string_bounded(&mut reader, file_len, 1024)?;
        let val_type = read_u32(&mut reader)?;

        if key == "general.architecture" && val_type == 8 {
            architecture = Some(read_string_bounded(&mut reader, file_len, 256)?);
        } else if key == "general.name" && val_type == 8 {
            name = Some(read_string_bounded(&mut reader, file_len, 512)?);
        } else if key == "general.size_label" && val_type == 8 {
            size_label = Some(read_string_bounded(&mut reader, file_len, 128)?);
        } else if key == "general.file_type" {
            file_type = read_u32_like(&mut reader, val_type, file_len)?;
        } else if key == "clip.projector_type" {
            has_clip_projector = true;
            skip_value(&mut reader, val_type, file_len)?;
        } else if key.ends_with(".context_length") {
            if let Some(ctx) = read_u64_like(&mut reader, val_type, file_len)? {
                pending_context_lengths.push((key, ctx));
            }
        } else {
            skip_value(&mut reader, val_type, file_len)?;
        }
    }

    if let Some(arch) = architecture.as_deref() {
        let expected_key = format!("{arch}.context_length");
        context_length = pending_context_lengths
            .iter()
            .find(|(k, _)| k == &expected_key)
            .map(|(_, v)| *v);
    }
    if context_length.is_none() {
        context_length = pending_context_lengths.first().map(|(_, v)| *v);
    }

    let filename_lower = path
        .file_name()
        .and_then(|n| n.to_str())
        .map(|s| s.to_lowercase())
        .unwrap_or_default();
    let is_mmproj = has_clip_projector
        || architecture.as_deref() == Some("clip")
        || filename_lower.contains("mmproj");

    let quant_label = file_type.and_then(file_type_to_quant_label).map(str::to_string);

    Ok(GgufHeaderInfo {
        version,
        tensor_count,
        architecture,
        name,
        file_type,
        quant_label,
        size_label,
        context_length,
        is_mmproj,
    })
}

fn read_u32<R: Read>(r: &mut R) -> Result<u32> {
    let mut buf = [0u8; 4];
    r.read_exact(&mut buf)
        .map_err(|_| CoreError::InvalidInput("Unexpected EOF reading GGUF u32".to_string()))?;
    Ok(u32::from_le_bytes(buf))
}

fn read_u64<R: Read>(r: &mut R) -> Result<u64> {
    let mut buf = [0u8; 8];
    r.read_exact(&mut buf)
        .map_err(|_| CoreError::InvalidInput("Unexpected EOF reading GGUF u64".to_string()))?;
    Ok(u64::from_le_bytes(buf))
}

fn skip_bytes<R: Read + Seek>(r: &mut R, count: u64, file_len: u64) -> Result<()> {
    let pos = r.stream_position()?;
    let end = pos
        .checked_add(count)
        .ok_or_else(|| CoreError::InvalidInput("GGUF offset overflow".to_string()))?;
    if end > file_len {
        return Err(CoreError::InvalidInput(
            "GGUF field exceeds file length".to_string(),
        ));
    }
    let delta = i64::try_from(count)
        .map_err(|_| CoreError::InvalidInput("GGUF skip exceeds i64".to_string()))?;
    r.seek(SeekFrom::Current(delta))?;
    Ok(())
}

fn read_string_bounded<R: Read + Seek>(r: &mut R, file_len: u64, max_keep: usize) -> Result<String> {
    let len = read_u64(r)?;
    if len > MAX_STRING_BYTES {
        return Err(CoreError::InvalidInput(format!(
            "GGUF string length exceeds safety limit: {len}"
        )));
    }
    let pos = r.stream_position()?;
    let end = pos
        .checked_add(len)
        .ok_or_else(|| CoreError::InvalidInput("GGUF string offset overflow".to_string()))?;
    if end > file_len {
        return Err(CoreError::InvalidInput(
            "GGUF string exceeds file length".to_string(),
        ));
    }
    let read_len = (len as usize).min(max_keep);
    let mut buf = vec![0u8; read_len];
    r.read_exact(&mut buf)?;
    let rem = len - (read_len as u64);
    if rem > 0 {
        skip_bytes(r, rem, file_len)?;
    }
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

fn scalar_size(val_type: u32) -> Option<u64> {
    match val_type {
        0 | 1 | 7 => Some(1),  // uint8, int8, bool
        2 | 3 => Some(2),      // uint16, int16
        4 | 5 | 6 => Some(4),  // uint32, int32, float32
        10 | 11 | 12 => Some(8), // uint64, int64, float64
        _ => None,
    }
}

fn read_u32_like<R: Read + Seek>(r: &mut R, val_type: u32, file_len: u64) -> Result<Option<u32>> {
    match val_type {
        4 => Ok(Some(read_u32(r)?)),
        5 => {
            let mut buf = [0u8; 4];
            r.read_exact(&mut buf)?;
            let v = i32::from_le_bytes(buf);
            Ok(u32::try_from(v).ok())
        }
        10 => Ok(u32::try_from(read_u64(r)?).ok()),
        _ => {
            skip_value(r, val_type, file_len)?;
            Ok(None)
        }
    }
}

fn read_u64_like<R: Read + Seek>(r: &mut R, val_type: u32, file_len: u64) -> Result<Option<u64>> {
    match val_type {
        4 => Ok(Some(read_u32(r)? as u64)),
        5 => {
            let mut buf = [0u8; 4];
            r.read_exact(&mut buf)?;
            Ok(u64::try_from(i32::from_le_bytes(buf)).ok())
        }
        10 => Ok(Some(read_u64(r)?)),
        11 => {
            let mut buf = [0u8; 8];
            r.read_exact(&mut buf)?;
            Ok(u64::try_from(i64::from_le_bytes(buf)).ok())
        }
        _ => {
            skip_value(r, val_type, file_len)?;
            Ok(None)
        }
    }
}

fn skip_value<R: Read + Seek>(r: &mut R, val_type: u32, file_len: u64) -> Result<()> {
    if let Some(sz) = scalar_size(val_type) {
        return skip_bytes(r, sz, file_len);
    }
    match val_type {
        8 => {
            let len = read_u64(r)?;
            skip_bytes(r, len, file_len)
        }
        9 => {
            let elem_type = read_u32(r)?;
            let elem_count = read_u64(r)?;
            if elem_count > MAX_ARRAY_LEN {
                return Err(CoreError::InvalidInput(format!(
                    "GGUF array length exceeds safety limit: {elem_count}"
                )));
            }
            if let Some(elem_sz) = scalar_size(elem_type) {
                let total = elem_count
                    .checked_mul(elem_sz)
                    .ok_or_else(|| CoreError::InvalidInput("GGUF array size overflow".to_string()))?;
                skip_bytes(r, total, file_len)
            } else if elem_type == 8 {
                for _ in 0..elem_count {
                    let s_len = read_u64(r)?;
                    skip_bytes(r, s_len, file_len)?;
                }
                Ok(())
            } else {
                for _ in 0..elem_count {
                    skip_value(r, elem_type, file_len)?;
                }
                Ok(())
            }
        }
        _ => Err(CoreError::InvalidInput(format!(
            "Unknown GGUF value type: {val_type}"
        ))),
    }
}

pub fn file_type_to_quant_label(ft: u32) -> Option<&'static str> {
    match ft {
        0 => Some("F32"),
        1 => Some("F16"),
        2 => Some("Q4_0"),
        3 => Some("Q4_1"),
        7 => Some("Q8_0"),
        8 => Some("Q5_0"),
        9 => Some("Q5_1"),
        10 => Some("Q2_K"),
        11 => Some("Q3_K_S"),
        12 => Some("Q3_K_M"),
        13 => Some("Q3_K_L"),
        14 => Some("Q4_K_S"),
        15 => Some("Q4_K_M"),
        16 => Some("Q5_K_S"),
        17 => Some("Q5_K_M"),
        18 => Some("Q6_K"),
        19 => Some("IQ2_XXS"),
        20 => Some("IQ2_XS"),
        21 => Some("Q2_K_S"),
        22 => Some("IQ3_XS"),
        23 => Some("IQ3_XXS"),
        24 => Some("IQ1_S"),
        25 => Some("IQ4_NL"),
        26 => Some("IQ3_S"),
        27 => Some("IQ3_M"),
        28 => Some("IQ2_S"),
        29 => Some("IQ2_M"),
        30 => Some("IQ4_XS"),
        31 => Some("IQ1_M"),
        32 => Some("BF16"),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn write_kv_string(buf: &mut Vec<u8>, key: &str, val: &str) {
        buf.extend_from_slice(&(key.len() as u64).to_le_bytes());
        buf.extend_from_slice(key.as_bytes());
        buf.extend_from_slice(&8u32.to_le_bytes());
        buf.extend_from_slice(&(val.len() as u64).to_le_bytes());
        buf.extend_from_slice(val.as_bytes());
    }

    fn write_kv_u32(buf: &mut Vec<u8>, key: &str, val: u32) {
        buf.extend_from_slice(&(key.len() as u64).to_le_bytes());
        buf.extend_from_slice(key.as_bytes());
        buf.extend_from_slice(&4u32.to_le_bytes());
        buf.extend_from_slice(&val.to_le_bytes());
    }

    fn write_kv_string_array(buf: &mut Vec<u8>, key: &str, items: &[&str]) {
        buf.extend_from_slice(&(key.len() as u64).to_le_bytes());
        buf.extend_from_slice(key.as_bytes());
        buf.extend_from_slice(&9u32.to_le_bytes()); // array
        buf.extend_from_slice(&8u32.to_le_bytes()); // string element
        buf.extend_from_slice(&(items.len() as u64).to_le_bytes());
        for s in items {
            buf.extend_from_slice(&(s.len() as u64).to_le_bytes());
            buf.extend_from_slice(s.as_bytes());
        }
    }

    #[test]
    fn parses_gguf_v3_header_and_skips_large_array() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("qwen3-4b-q4_k_m.gguf");
        let mut buf = Vec::new();
        buf.extend_from_slice(b"GGUF");
        buf.extend_from_slice(&3u32.to_le_bytes()); // version
        buf.extend_from_slice(&123u64.to_le_bytes()); // tensor_count
        buf.extend_from_slice(&6u64.to_le_bytes()); // kv_count
        write_kv_string(&mut buf, "general.architecture", "qwen3");
        write_kv_string(&mut buf, "general.name", "Qwen3-4B");
        write_kv_string(&mut buf, "general.size_label", "4B");
        write_kv_u32(&mut buf, "general.file_type", 15);
        let tokens: Vec<String> = (0..500).map(|i| format!("tok_{i}")).collect();
        let refs: Vec<&str> = tokens.iter().map(String::as_str).collect();
        write_kv_string_array(&mut buf, "tokenizer.ggml.tokens", &refs);
        write_kv_u32(&mut buf, "qwen3.context_length", 32768);
        let mut f = File::create(&path).unwrap();
        f.write_all(&buf).unwrap();

        let info = parse_gguf_header(&path).unwrap();
        assert_eq!(info.version, 3);
        assert_eq!(info.tensor_count, 123);
        assert_eq!(info.architecture.as_deref(), Some("qwen3"));
        assert_eq!(info.name.as_deref(), Some("Qwen3-4B"));
        assert_eq!(info.size_label.as_deref(), Some("4B"));
        assert_eq!(info.quant_label.as_deref(), Some("Q4_K_M"));
        assert_eq!(info.context_length, Some(32768));
        assert!(!info.is_mmproj);
    }

    #[test]
    fn detects_mmproj_via_projector_kv_and_filename() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("custom-vision.gguf");
        let mut buf = Vec::new();
        buf.extend_from_slice(b"GGUF");
        buf.extend_from_slice(&3u32.to_le_bytes());
        buf.extend_from_slice(&4u64.to_le_bytes());
        buf.extend_from_slice(&2u64.to_le_bytes());
        write_kv_string(&mut buf, "general.architecture", "clip");
        write_kv_string(&mut buf, "clip.projector_type", "mlp");
        std::fs::write(&path, &buf).unwrap();

        let info = parse_gguf_header(&path).unwrap();
        assert!(info.is_mmproj);
    }

    #[test]
    fn rejects_invalid_magic_and_truncated_header() {
        let dir = tempfile::tempdir().unwrap();
        let bad = dir.path().join("bad.gguf");
        std::fs::write(&bad, b"NOT_GGUF_HEADER_BYTES").unwrap();
        assert!(parse_gguf_header(&bad).is_err());

        let trunc = dir.path().join("trunc.gguf");
        std::fs::write(&trunc, b"GGUF\x03\x00").unwrap();
        assert!(parse_gguf_header(&trunc).is_err());
    }
}
