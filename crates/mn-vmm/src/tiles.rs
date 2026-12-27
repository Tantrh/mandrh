//! Pure-Rust QOI 2D headless tile codec and `pixman` frame-bounds policy engine.

use crate::PixmanWaylandCaps;

/// Standard 4-byte QOI magic header (`qoif`).
pub const QOI_MAGIC: [u8; 4] = *b"qoif";

/// Fixed width of the big-endian QOI header.
pub const QOI_HEADER_BYTES: usize = 14;

/// Standard 8-byte QOI stream end marker.
pub const QOI_END_MARKER: [u8; 8] = [0, 0, 0, 0, 0, 0, 0, 1];

/// Normative maximum headless tile width (`1280 px`).
pub const MAX_TILE_WIDTH: u16 = 1280;

/// Normative maximum headless tile height (`720 px`).
pub const MAX_TILE_HEIGHT: u16 = 720;

/// Hard upper bound on an encoded QOI tile buffer (`4 MiB`).
pub const MAX_ENCODED_TILE_BYTES: usize = 4 * 1024 * 1024;

const QOI_OP_INDEX: u8 = 0x00;
const QOI_OP_DIFF: u8 = 0x40;
const QOI_OP_LUMA: u8 = 0x80;
const QOI_OP_RUN: u8 = 0xC0;
const QOI_OP_RGB: u8 = 0xFE;
const QOI_OP_RGBA: u8 = 0xFF;
const QOI_MASK_2: u8 = 0xC0;

/// Typed errors emitted by the QOI tile codec and `pixman` frame-bounds policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TileError {
    InvalidCaps,
    InvalidDimensions,
    PixelBufferMismatch,
    RectOutOfBounds,
    IdleFrameDenied,
    ActiveFpsExceeded,
    InvalidMagic,
    InvalidHeader,
    TruncatedStream,
    MissingEndMarker,
    TrailingBytes,
    PayloadTooLarge,
}

/// Dirty rectangle inside the virtual headless compositor framebuffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DirtyTileRect {
    pub x: u16,
    pub y: u16,
    pub width: u16,
    pub height: u16,
}

/// Decoded RGBA8 tile returned by [`decode_qoi_rgba`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedTile {
    pub width: u16,
    pub height: u16,
    pub rgba: Vec<u8>,
}

/// Policy-enforcing encoder for headless 2D `QOI` tiles.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TileFrameEncoder {
    caps: PixmanWaylandCaps,
}

/// Measured conformance report covering the QOI tile codec and frame-bounds policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TileConformanceReport {
    pub qoi_roundtrip_verified: bool,
    pub caps_bounds_enforced: bool,
    pub idle_zero_fps_enforced: bool,
    pub malformed_header_rejected: bool,
    pub all_passed: bool,
}

const fn qoi_hash(px: [u8; 4]) -> usize {
    let sum = px[0]
        .wrapping_mul(3)
        .wrapping_add(px[1].wrapping_mul(5))
        .wrapping_add(px[2].wrapping_mul(7))
        .wrapping_add(px[3].wrapping_mul(11));
    (sum % 64) as usize
}

/// Encodes an RGBA8 pixel buffer into a bounded QOI byte stream.
pub fn encode_qoi_rgba(width: u16, height: u16, rgba: &[u8]) -> Result<Vec<u8>, TileError> {
    if width == 0 || height == 0 || width > MAX_TILE_WIDTH || height > MAX_TILE_HEIGHT {
        return Err(TileError::InvalidDimensions);
    }
    let pixel_count = usize::from(width) * usize::from(height);
    let expected_len = pixel_count
        .checked_mul(4)
        .ok_or(TileError::InvalidDimensions)?;
    if rgba.len() != expected_len {
        return Err(TileError::PixelBufferMismatch);
    }

    let mut out = Vec::with_capacity(
        (QOI_HEADER_BYTES + QOI_END_MARKER.len() + expected_len / 2).min(MAX_ENCODED_TILE_BYTES),
    );
    out.extend_from_slice(&QOI_MAGIC);
    out.extend_from_slice(&u32::from(width).to_be_bytes());
    out.extend_from_slice(&u32::from(height).to_be_bytes());
    out.push(4);
    out.push(0);

    let mut index = [[0u8; 4]; 64];
    let mut prev = [0u8, 0u8, 0u8, 255u8];
    let mut run: u8 = 0;

    for &px in rgba.as_chunks::<4>().0 {
        if px == prev {
            run = run.saturating_add(1);
            if run == 62 {
                out.push(QOI_OP_RUN | (run - 1));
                run = 0;
            }
            continue;
        }
        if run > 0 {
            out.push(QOI_OP_RUN | (run - 1));
            run = 0;
        }

        let idx = qoi_hash(px);
        if index[idx] == px {
            out.push(QOI_OP_INDEX | (idx as u8));
        } else {
            index[idx] = px;
            if px[3] == prev[3] {
                let vr = px[0].wrapping_sub(prev[0]) as i8;
                let vg = px[1].wrapping_sub(prev[1]) as i8;
                let vb = px[2].wrapping_sub(prev[2]) as i8;
                let vg_r = vr.wrapping_sub(vg);
                let vg_b = vb.wrapping_sub(vg);
                if (-2..=1).contains(&vr) && (-2..=1).contains(&vg) && (-2..=1).contains(&vb) {
                    let b = QOI_OP_DIFF
                        | (((vr + 2) as u8) << 4)
                        | (((vg + 2) as u8) << 2)
                        | ((vb + 2) as u8);
                    out.push(b);
                } else if (-32..=31).contains(&vg)
                    && (-8..=7).contains(&vg_r)
                    && (-8..=7).contains(&vg_b)
                {
                    out.push(QOI_OP_LUMA | ((vg + 32) as u8));
                    out.push((((vg_r + 8) as u8) << 4) | ((vg_b + 8) as u8));
                } else {
                    out.push(QOI_OP_RGB);
                    out.push(px[0]);
                    out.push(px[1]);
                    out.push(px[2]);
                }
            } else {
                out.push(QOI_OP_RGBA);
                out.extend_from_slice(&px);
            }
        }
        prev = px;
        if out.len().saturating_add(QOI_END_MARKER.len()) > MAX_ENCODED_TILE_BYTES {
            return Err(TileError::PayloadTooLarge);
        }
    }

    if run > 0 {
        out.push(QOI_OP_RUN | (run - 1));
    }
    if out.len().saturating_add(QOI_END_MARKER.len()) > MAX_ENCODED_TILE_BYTES {
        return Err(TileError::PayloadTooLarge);
    }
    out.extend_from_slice(&QOI_END_MARKER);
    Ok(out)
}

/// Decodes a bounded QOI byte stream into RGBA8 pixels, failing closed on malformed input.
pub fn decode_qoi_rgba(bytes: &[u8]) -> Result<DecodedTile, TileError> {
    if bytes.len() > MAX_ENCODED_TILE_BYTES {
        return Err(TileError::PayloadTooLarge);
    }
    if bytes.len() < QOI_HEADER_BYTES + QOI_END_MARKER.len() {
        return Err(TileError::TruncatedStream);
    }
    if bytes[0..4] != QOI_MAGIC {
        return Err(TileError::InvalidMagic);
    }
    let width_u32 = u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
    let height_u32 = u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
    if width_u32 == 0
        || height_u32 == 0
        || width_u32 > u32::from(MAX_TILE_WIDTH)
        || height_u32 > u32::from(MAX_TILE_HEIGHT)
    {
        return Err(TileError::InvalidDimensions);
    }
    let channels = bytes[12];
    let colorspace = bytes[13];
    if !(3..=4).contains(&channels) || colorspace > 1 {
        return Err(TileError::InvalidHeader);
    }
    if !bytes.ends_with(&QOI_END_MARKER) {
        return Err(TileError::MissingEndMarker);
    }

    let data = &bytes[QOI_HEADER_BYTES..bytes.len() - QOI_END_MARKER.len()];
    let width = width_u32 as u16;
    let height = height_u32 as u16;
    let pixel_count = usize::from(width) * usize::from(height);
    let mut rgba = Vec::with_capacity(pixel_count * 4);
    let mut index = [[0u8; 4]; 64];
    let mut px = [0u8, 0u8, 0u8, 255u8];
    let mut pos = 0usize;
    let mut run: usize = 0;

    for _ in 0..pixel_count {
        if run > 0 {
            run -= 1;
        } else {
            let Some(&tag) = data.get(pos) else {
                return Err(TileError::TruncatedStream);
            };
            pos += 1;
            if tag == QOI_OP_RGB {
                let Some(rgb) = data.get(pos..pos + 3) else {
                    return Err(TileError::TruncatedStream);
                };
                px[0] = rgb[0];
                px[1] = rgb[1];
                px[2] = rgb[2];
                pos += 3;
            } else if tag == QOI_OP_RGBA {
                let Some(full) = data.get(pos..pos + 4) else {
                    return Err(TileError::TruncatedStream);
                };
                px = [full[0], full[1], full[2], full[3]];
                pos += 4;
            } else {
                match tag & QOI_MASK_2 {
                    QOI_OP_INDEX => {
                        px = index[(tag & 0x3F) as usize];
                    }
                    QOI_OP_DIFF => {
                        let dr = ((tag >> 4) & 0x03).wrapping_sub(2);
                        let dg = ((tag >> 2) & 0x03).wrapping_sub(2);
                        let db = (tag & 0x03).wrapping_sub(2);
                        px[0] = px[0].wrapping_add(dr);
                        px[1] = px[1].wrapping_add(dg);
                        px[2] = px[2].wrapping_add(db);
                    }
                    QOI_OP_LUMA => {
                        let Some(&b2) = data.get(pos) else {
                            return Err(TileError::TruncatedStream);
                        };
                        pos += 1;
                        let vg = (tag & 0x3F).wrapping_sub(32);
                        let dr = vg.wrapping_add((b2 >> 4) & 0x0F).wrapping_sub(8);
                        let db = vg.wrapping_add(b2 & 0x0F).wrapping_sub(8);
                        px[0] = px[0].wrapping_add(dr);
                        px[1] = px[1].wrapping_add(vg);
                        px[2] = px[2].wrapping_add(db);
                    }
                    _ => {
                        run = (tag & 0x3F) as usize;
                    }
                }
            }
            index[qoi_hash(px)] = px;
        }
        rgba.extend_from_slice(&px);
    }

    if run != 0 || pos != data.len() {
        return Err(TileError::TrailingBytes);
    }
    Ok(DecodedTile {
        width,
        height,
        rgba,
    })
}

impl TileFrameEncoder {
    /// Creates a tile encoder bound to validated `pixman` Wayland caps (no `llvmpipe`).
    pub fn new(caps: PixmanWaylandCaps) -> Result<Self, TileError> {
        if !caps.validate() {
            return Err(TileError::InvalidCaps);
        }
        Ok(Self { caps })
    }

    /// Encodes a dirty framebuffer tile while enforcing bounds and active/idle FPS limits.
    pub fn encode_dirty_tile(
        &self,
        rect: DirtyTileRect,
        active: bool,
        requested_fps: u8,
        rgba: &[u8],
    ) -> Result<Vec<u8>, TileError> {
        if !active {
            if requested_fps > self.caps.idle_fps {
                return Err(TileError::IdleFrameDenied);
            }
        } else if requested_fps > self.caps.max_active_fps {
            return Err(TileError::ActiveFpsExceeded);
        }
        if rect.width == 0 || rect.height == 0 {
            return Err(TileError::InvalidDimensions);
        }
        let end_x = u32::from(rect.x).saturating_add(u32::from(rect.width));
        let end_y = u32::from(rect.y).saturating_add(u32::from(rect.height));
        if end_x > u32::from(self.caps.max_width) || end_y > u32::from(self.caps.max_height) {
            return Err(TileError::RectOutOfBounds);
        }
        encode_qoi_rgba(rect.width, rect.height, rgba)
    }
}

fn synthetic_test_rgba() -> Vec<u8> {
    let mut px = Vec::with_capacity(8 * 4 * 4);
    let palette: [[u8; 4]; 8] = [
        [0, 0, 0, 255],
        [0, 0, 0, 255],
        [1, 255, 1, 255],
        [12, 10, 4, 255],
        [200, 40, 120, 255],
        [200, 40, 120, 128],
        [1, 255, 1, 255],
        [200, 40, 120, 128],
    ];
    for _row in 0..4 {
        for p in palette {
            px.extend_from_slice(&p);
        }
    }
    px
}

/// Runs deterministic QOI round-trip, bounds, FPS, and malformed-header conformance checks.
pub fn run_tile_conformance() -> TileConformanceReport {
    let rgba = synthetic_test_rgba();
    let encoded_res = encode_qoi_rgba(8, 4, &rgba);
    let qoi_roundtrip_verified = match &encoded_res {
        Ok(encoded) => {
            encoded.len() < rgba.len()
                && decode_qoi_rgba(encoded).is_ok_and(|decoded| {
                    decoded.width == 8 && decoded.height == 4 && decoded.rgba == rgba
                })
        }
        Err(_) => false,
    };

    let bad_caps = PixmanWaylandCaps {
        use_llvmpipe: true,
        ..PixmanWaylandCaps::quarantined_default()
    };
    let encoder_ok = TileFrameEncoder::new(PixmanWaylandCaps::quarantined_default()).ok();
    let caps_bounds_enforced = TileFrameEncoder::new(bad_caps) == Err(TileError::InvalidCaps)
        && encode_qoi_rgba(1281, 720, &[]) == Err(TileError::InvalidDimensions)
        && encode_qoi_rgba(0, 4, &[]) == Err(TileError::InvalidDimensions)
        && encoder_ok.is_some_and(|enc| {
            enc.encode_dirty_tile(
                DirtyTileRect {
                    x: 1275,
                    y: 0,
                    width: 8,
                    height: 4,
                },
                true,
                15,
                &rgba,
            ) == Err(TileError::RectOutOfBounds)
        });

    let idle_zero_fps_enforced = encoder_ok.is_some_and(|enc| {
        enc.encode_dirty_tile(
            DirtyTileRect {
                x: 0,
                y: 0,
                width: 8,
                height: 4,
            },
            false,
            1,
            &rgba,
        ) == Err(TileError::IdleFrameDenied)
            && enc.encode_dirty_tile(
                DirtyTileRect {
                    x: 0,
                    y: 0,
                    width: 8,
                    height: 4,
                },
                true,
                16,
                &rgba,
            ) == Err(TileError::ActiveFpsExceeded)
            && enc
                .encode_dirty_tile(
                    DirtyTileRect {
                        x: 0,
                        y: 0,
                        width: 8,
                        height: 4,
                    },
                    false,
                    0,
                    &rgba,
                )
                .is_ok()
    });

    let malformed_header_rejected = match encoded_res {
        Ok(valid) => {
            let mut bad_magic = valid.clone();
            bad_magic[0] = b'x';
            let mut bad_end = valid.clone();
            if let Some(last) = bad_end.last_mut() {
                *last = 9;
            }
            decode_qoi_rgba(&bad_magic) == Err(TileError::InvalidMagic)
                && decode_qoi_rgba(&bad_end) == Err(TileError::MissingEndMarker)
                && decode_qoi_rgba(&valid[..10]) == Err(TileError::TruncatedStream)
        }
        Err(_) => false,
    };

    let all_passed = qoi_roundtrip_verified
        && caps_bounds_enforced
        && idle_zero_fps_enforced
        && malformed_header_rejected;
    TileConformanceReport {
        qoi_roundtrip_verified,
        caps_bounds_enforced,
        idle_zero_fps_enforced,
        malformed_header_rejected,
        all_passed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn qoi_flushes_max_length_runs_and_decodes_losslessly() -> Result<(), TileError> {
        let mut rgba = Vec::with_capacity(130 * 4);
        for _ in 0..130 {
            rgba.extend_from_slice(&[42, 99, 17, 255]);
        }
        let encoded = encode_qoi_rgba(130, 1, &rgba)?;
        assert!(encoded.len() < 40);
        let decoded = decode_qoi_rgba(&encoded)?;
        assert_eq!(decoded.width, 130);
        assert_eq!(decoded.height, 1);
        assert_eq!(decoded.rgba, rgba);
        Ok(())
    }

    #[test]
    fn qoi_rejects_every_malformed_or_oversized_input() -> Result<(), TileError> {
        assert_eq!(
            encode_qoi_rgba(2, 2, &[0u8; 4]),
            Err(TileError::PixelBufferMismatch)
        );
        let rgba = [10u8, 20, 30, 255, 10, 20, 30, 255];
        let valid = encode_qoi_rgba(2, 1, &rgba)?;

        let mut bad_header = valid.clone();
        bad_header[12] = 5;
        assert_eq!(decode_qoi_rgba(&bad_header), Err(TileError::InvalidHeader));

        let mut bad_colorspace = valid.clone();
        bad_colorspace[13] = 2;
        assert_eq!(
            decode_qoi_rgba(&bad_colorspace),
            Err(TileError::InvalidHeader)
        );

        let mut bad_dims = valid.clone();
        bad_dims[4..8].copy_from_slice(&1281u32.to_be_bytes());
        assert_eq!(
            decode_qoi_rgba(&bad_dims),
            Err(TileError::InvalidDimensions)
        );

        let mut trailing = Vec::with_capacity(valid.len() + 1);
        trailing.extend_from_slice(&valid[..valid.len() - QOI_END_MARKER.len()]);
        trailing.push(QOI_OP_RUN);
        trailing.extend_from_slice(&QOI_END_MARKER);
        assert_eq!(decode_qoi_rgba(&trailing), Err(TileError::TrailingBytes));

        let enc = TileFrameEncoder::new(PixmanWaylandCaps::quarantined_default())?;
        assert_eq!(
            enc.encode_dirty_tile(
                DirtyTileRect {
                    x: 0,
                    y: 0,
                    width: 0,
                    height: 1,
                },
                true,
                10,
                &[],
            ),
            Err(TileError::InvalidDimensions)
        );

        let too_big = vec![0u8; MAX_ENCODED_TILE_BYTES + 1];
        assert_eq!(decode_qoi_rgba(&too_big), Err(TileError::PayloadTooLarge));

        let report = run_tile_conformance();
        assert!(report.all_passed);
        Ok(())
    }
}
