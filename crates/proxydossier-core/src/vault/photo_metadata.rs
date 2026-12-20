//! Remove metadata containers without decoding or re-encoding image pixels. Recognized
//! JPEG/PNG/WebP containers must parse completely before a stripped copy is released.
use crate::{CoreError, Result};

fn bad() -> CoreError {
    CoreError::ExportRefused(
        "photo metadata could not be removed safely; choose to keep the original explicitly",
    )
}

fn jpeg(bytes: &[u8]) -> Result<Vec<u8>> {
    let mut out = vec![0xff, 0xd8];
    let mut p = 2;
    let mut scan = false;
    while p < bytes.len() {
        if scan {
            let start = p;
            while p < bytes.len() {
                if bytes[p] != 0xff {
                    p += 1;
                    continue;
                }
                let mut next = p + 1;
                while bytes.get(next) == Some(&0xff) {
                    next += 1;
                }
                let marker = *bytes.get(next).ok_or_else(bad)?;
                if marker == 0 || (0xd0..=0xd7).contains(&marker) {
                    p = next + 1;
                    continue;
                }
                break;
            }
            out.extend_from_slice(&bytes[start..p]);
            scan = false;
        }
        let start = p;
        if bytes.get(p) != Some(&0xff) {
            return Err(bad());
        }
        while bytes.get(p) == Some(&0xff) {
            p += 1;
        }
        let marker = *bytes.get(p).ok_or_else(bad)?;
        p += 1;
        if marker == 0xd9 {
            out.extend_from_slice(&[0xff, 0xd9]);
            return Ok(out);
        }
        if marker == 0xd8 || marker == 0 || (0xd0..=0xd7).contains(&marker) {
            return Err(bad());
        }
        if marker == 1 {
            out.extend_from_slice(&bytes[start..p]);
            continue;
        }
        let len = u16::from_be_bytes(
            bytes
                .get(p..p + 2)
                .ok_or_else(bad)?
                .try_into()
                .map_err(|_| bad())?,
        ) as usize;
        if len < 2 {
            return Err(bad());
        }
        let end = p
            .checked_add(len)
            .filter(|n| *n <= bytes.len())
            .ok_or_else(bad)?;
        // Adobe APP14 can be necessary for correct color interpretation. Keep only its fixed
        // 12-byte form; remove other APP segments, COM and any data after EOI.
        let adobe = marker == 0xee && len == 14 && bytes.get(p + 2..p + 7) == Some(b"Adobe");
        if !((0xe0..=0xef).contains(&marker) || marker == 0xfe) || adobe {
            out.extend_from_slice(&bytes[start..end]);
        }
        p = end;
        scan = marker == 0xda;
    }
    Err(bad())
}

fn png(bytes: &[u8]) -> Result<Vec<u8>> {
    let mut out = bytes[..8].to_vec();
    let mut p = 8;
    while p < bytes.len() {
        let len = u32::from_be_bytes(
            bytes
                .get(p..p + 4)
                .ok_or_else(bad)?
                .try_into()
                .map_err(|_| bad())?,
        ) as usize;
        let kind = bytes.get(p + 4..p + 8).ok_or_else(bad)?;
        let end = p
            .checked_add(12)
            .and_then(|n| n.checked_add(len))
            .filter(|n| *n <= bytes.len())
            .ok_or_else(bad)?;
        if (p == 8 && (kind != b"IHDR" || len != 13)) || (kind == b"IEND" && len != 0) {
            return Err(bad());
        }
        // Critical chunks plus rendering and animation chunks; omit text, eXIf, time and
        // arbitrary private ancillary chunks that could carry identifying metadata.
        let critical = matches!(kind, b"IHDR" | b"PLTE" | b"IDAT" | b"IEND");
        if kind[0].is_ascii_uppercase() && !critical {
            return Err(bad());
        }
        if critical
            || matches!(
                kind,
                b"tRNS" | b"gAMA" | b"cHRM" | b"sRGB" | b"acTL" | b"fcTL" | b"fdAT"
            )
        {
            out.extend_from_slice(&bytes[p..end]);
        }
        if kind == b"IEND" && len == 0 {
            return Ok(out);
        }
        p = end;
    }
    Err(bad())
}

fn webp(bytes: &[u8]) -> Result<Vec<u8>> {
    let declared = u32::from_le_bytes(bytes[4..8].try_into().map_err(|_| bad())?) as usize;
    if declared.checked_add(8) != Some(bytes.len()) {
        return Err(bad());
    }
    let mut out = bytes[..12].to_vec();
    let mut p = 12;
    while p < bytes.len() {
        let kind = bytes.get(p..p + 4).ok_or_else(bad)?;
        let len = u32::from_le_bytes(
            bytes
                .get(p + 4..p + 8)
                .ok_or_else(bad)?
                .try_into()
                .map_err(|_| bad())?,
        ) as usize;
        let end = p
            .checked_add(8)
            .and_then(|n| n.checked_add(len))
            .and_then(|n| n.checked_add(len % 2))
            .filter(|n| *n <= bytes.len())
            .ok_or_else(bad)?;
        // Frame chunks can contain additional nested chunks. Refuse when the metadata
        // cannot be removed with the static-image parser.
        if matches!(kind, b"ANIM" | b"ANMF") {
            return Err(bad());
        }
        if matches!(kind, b"VP8 " | b"VP8L" | b"VP8X" | b"ALPH") {
            let at = out.len();
            out.extend_from_slice(&bytes[p..end]);
            if kind == b"VP8X" {
                if len != 10 {
                    return Err(bad());
                }
                out[at + 8] &= !(0x20 | 0x08 | 0x04);
            }
        }
        p = end;
    }
    let size = u32::try_from(out.len() - 8).map_err(|_| bad())?;
    out[4..8].copy_from_slice(&size.to_le_bytes());
    Ok(out)
}

const PNG: &[u8] = b"\x89PNG\r\n\x1a\n";
fn is_webp(b: &[u8]) -> bool {
    b.starts_with(b"RIFF") && b.get(8..12) == Some(b"WEBP")
}

pub(super) fn contains_photo_metadata(b: &[u8]) -> bool {
    if !(b.starts_with(b"\xff\xd8") || b.starts_with(PNG) || is_webp(b)) {
        return false;
    }
    b.windows(4)
        .any(|w| matches!(w, b"Exif" | b"EXIF" | b"eXIf" | b"XMP "))
        || b.windows(5).any(|w| w == b"GPSLa")
}

/// Detect EXIF's GPS IFD pointer in TIFF headers inside JPEG, PNG or WebP, including both
/// byte orders. Malformed metadata is treated conservatively by the generic metadata warning.
pub(super) fn contains_location(b: &[u8]) -> bool {
    if !contains_photo_metadata(b) {
        return false;
    }
    if b.windows(11).any(|w| w == b"GPSLatitude") || b.windows(12).any(|w| w == b"GPSLongitude") {
        return true;
    }
    for (start, marker) in b
        .windows(4)
        .enumerate()
        .filter(|(_, w)| *w == b"II*\0" || *w == b"MM\0*")
        .take(64)
    {
        let little = marker[0] == b'I';
        let t = &b[start..];
        let u16_at = |at: usize| -> Option<u16> {
            let raw: [u8; 2] = t.get(at..at.checked_add(2)?)?.try_into().ok()?;
            Some(if little {
                u16::from_le_bytes(raw)
            } else {
                u16::from_be_bytes(raw)
            })
        };
        let u32_at = |at: usize| -> Option<u32> {
            let raw: [u8; 4] = t.get(at..at.checked_add(4)?)?.try_into().ok()?;
            Some(if little {
                u32::from_le_bytes(raw)
            } else {
                u32::from_be_bytes(raw)
            })
        };
        let Some(offset) = u32_at(4).map(|v| v as usize) else {
            continue;
        };
        let Some(entries) = u16_at(offset) else {
            continue;
        };
        for n in 0..usize::from(entries).min(1024) {
            let Some(at) = offset.checked_add(2).and_then(|o| o.checked_add(n * 12)) else {
                break;
            };
            if u16_at(at) == Some(0x8825) && u32_at(at + 8).is_some_and(|v| v != 0) {
                return true;
            }
        }
    }
    false
}

pub(super) fn strip_photo_metadata(name: &str, b: &[u8]) -> Result<Vec<u8>> {
    if b.starts_with(b"\xff\xd8") {
        return jpeg(b);
    }
    if b.starts_with(PNG) {
        return png(b);
    }
    if is_webp(b) {
        return webp(b);
    }
    if b.starts_with(b"II*\0")
        || b.starts_with(b"MM\0*")
        || b.starts_with(b"GIF8")
        || b.starts_with(b"BM")
        || b.get(4..8) == Some(b"ftyp")
    {
        return Err(bad());
    }
    let ext = std::path::Path::new(name)
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if matches!(
        ext.as_str(),
        "jpg"
            | "jpeg"
            | "png"
            | "webp"
            | "tif"
            | "tiff"
            | "heic"
            | "heif"
            | "avif"
            | "dng"
            | "raw"
            | "cr2"
            | "cr3"
            | "nef"
            | "arw"
            | "orf"
            | "rw2"
            | "gif"
            | "bmp"
    ) {
        return Err(bad());
    }
    Ok(b.to_vec())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    #[test]
    fn jpeg_strips_exif_and_trailer() {
        let bytes = b"\xff\xd8\xff\xe1\x00\x0aExif\0\0GPS\xff\xd9trailer";
        // A valid segment length includes the two length bytes.
        let mut bytes = bytes.to_vec();
        bytes[5] = 11;
        assert!(contains_photo_metadata(&bytes));
        assert_eq!(
            strip_photo_metadata("photo.jpg", &bytes).unwrap(),
            b"\xff\xd8\xff\xd9"
        );
        assert!(strip_photo_metadata("photo.heic", b"other format").is_err());
    }

    #[test]
    fn gps_pointer_detected_and_removed() {
        let mut exif =
            b"Exif\0\0II*\0\x08\0\0\0\x01\0\x25\x88\x04\0\x01\0\0\0\x1a\0\0\0\0\0\0\0".to_vec();
        let mut jpeg = vec![0xff, 0xd8, 0xff, 0xe1];
        jpeg.extend_from_slice(&((exif.len() + 2) as u16).to_be_bytes());
        jpeg.append(&mut exif);
        jpeg.extend_from_slice(&[0xff, 0xd9]);
        assert!(contains_location(&jpeg));
        let stripped = strip_photo_metadata("fixture.jpg", &jpeg).unwrap();
        assert!(!contains_photo_metadata(&stripped));
        assert!(!contains_location(&stripped));
    }
}
