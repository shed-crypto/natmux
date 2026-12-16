//! Lossless 64x64 tile encoder (`crisp` mode) and `auto` (`smooth` <-> `crisp`) state machine.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use natmux_proto::wire::screen::ScreenMode;
use natmux_proto::wire::video::{TileRect, VideoTileFrame};

/// Tile edge length in pixels for `crisp` mode.
pub const TILE_SIZE: u32 = 64;

/// High-motion area threshold (`> 40%` of screen pixels changed).
pub const AUTO_HIGH_MOTION_FRACTION: f32 = 0.40;

/// Sliding window length in frames for `auto` -> `smooth` promotion.
pub const AUTO_WINDOW_FRAMES: usize = 30;

/// Minimum high-motion frames inside the 30-frame window to switch `crisp` -> `smooth`.
pub const AUTO_HIGH_MOTION_COUNT: usize = 10;

/// Static idle duration in `smooth` before emitting a lossless settle frame and switching to `crisp`.
pub const AUTO_IDLE_SETTLE_DELAY: Duration = Duration::from_millis(1500);

/// Maximum frames per second for `crisp` tile encoding.
pub const CRISP_MAX_FPS: u32 = 30;

/// Active encoding backend selected by [`AutoModeController`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActiveCodec {
    /// Hardware/software H.264 stream (`60 FPS`).
    Smooth,
    /// Lossless `zstd`-compressed `64x64` RGBA8 tiles (`30 FPS`).
    Crisp,
}

/// Action returned by [`AutoModeController::on_frame`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AutoDecision {
    /// Active codec to use for this frame.
    pub codec: ActiveCodec,
    /// `true` when transitioning `Smooth -> Crisp` (emit a full lossless settle frame).
    pub force_full_crisp: bool,
    /// `true` when transitioning `Crisp -> Smooth` (force an H.264 IDR keyframe).
    pub force_idr: bool,
}

/// State machine implementing `ScreenMode::Auto`, `ScreenMode::Crisp`, and `ScreenMode::Smooth`.
#[derive(Debug)]
pub struct AutoModeController {
    requested: ScreenMode,
    active: ActiveCodec,
    recent_high_motion: VecDeque<bool>,
    last_activity_at: Instant,
}

impl AutoModeController {
    /// Creates a new mode controller for `mode` (`Auto` starts in `Crisp` for sharp desktop text).
    #[must_use]
    pub fn new(mode: ScreenMode, now: Instant) -> Self {
        let active = match mode {
            ScreenMode::Smooth => ActiveCodec::Smooth,
            ScreenMode::Crisp | ScreenMode::Auto | ScreenMode::Unspecified => ActiveCodec::Crisp,
        };
        Self {
            requested: mode,
            active,
            recent_high_motion: VecDeque::with_capacity(AUTO_WINDOW_FRAMES),
            last_activity_at: now,
        }
    }

    /// Returns the currently active codec.
    #[must_use]
    pub const fn active(&self) -> ActiveCodec {
        self.active
    }

    /// Updates the user-requested [`ScreenMode`] live without restarting the screen session.
    pub fn set_mode(&mut self, mode: ScreenMode, now: Instant) -> AutoDecision {
        if mode == ScreenMode::Unspecified || mode == self.requested {
            return AutoDecision {
                codec: self.active,
                force_full_crisp: false,
                force_idr: false,
            };
        }
        let prev = self.active;
        self.requested = mode;
        self.recent_high_motion.clear();
        self.last_activity_at = now;
        self.active = match mode {
            ScreenMode::Smooth => ActiveCodec::Smooth,
            ScreenMode::Crisp | ScreenMode::Auto | ScreenMode::Unspecified => ActiveCodec::Crisp,
        };
        AutoDecision {
            codec: self.active,
            force_full_crisp: prev == ActiveCodec::Smooth && self.active == ActiveCodec::Crisp,
            force_idr: prev == ActiveCodec::Crisp && self.active == ActiveCodec::Smooth,
        }
    }

    /// Evaluates a frame update in `Auto` mode.
    ///
    /// - `changed_fraction`: fraction of screen area that changed (`0.0..=1.0`, or `1.0` when `Smooth` had activity).
    /// - `had_activity`: `true` if the capture source produced a new frame.
    pub fn evaluate(
        &mut self,
        changed_fraction: f32,
        had_activity: bool,
        now: Instant,
    ) -> AutoDecision {
        if had_activity {
            self.last_activity_at = now;
        }
        match self.requested {
            ScreenMode::Smooth => AutoDecision {
                codec: ActiveCodec::Smooth,
                force_full_crisp: false,
                force_idr: false,
            },
            ScreenMode::Crisp => AutoDecision {
                codec: ActiveCodec::Crisp,
                force_full_crisp: false,
                force_idr: false,
            },
            ScreenMode::Auto | ScreenMode::Unspecified => {
                if self.active == ActiveCodec::Crisp {
                    let is_high = changed_fraction > AUTO_HIGH_MOTION_FRACTION;
                    if self.recent_high_motion.len() == AUTO_WINDOW_FRAMES {
                        self.recent_high_motion.pop_front();
                    }
                    self.recent_high_motion.push_back(is_high);
                    let high_count = self.recent_high_motion.iter().filter(|&&b| b).count();
                    if self.recent_high_motion.len() == AUTO_WINDOW_FRAMES
                        && high_count >= AUTO_HIGH_MOTION_COUNT
                    {
                        self.active = ActiveCodec::Smooth;
                        self.recent_high_motion.clear();
                        return AutoDecision {
                            codec: ActiveCodec::Smooth,
                            force_full_crisp: false,
                            force_idr: true,
                        };
                    }
                    AutoDecision {
                        codec: ActiveCodec::Crisp,
                        force_full_crisp: false,
                        force_idr: false,
                    }
                } else {
                    // Currently Smooth: settle back to Crisp after 300ms of idle screen.
                    if !had_activity
                        && now.duration_since(self.last_activity_at) >= AUTO_IDLE_SETTLE_DELAY
                    {
                        self.active = ActiveCodec::Crisp;
                        self.recent_high_motion.clear();
                        return AutoDecision {
                            codec: ActiveCodec::Crisp,
                            force_full_crisp: true,
                            force_idr: false,
                        };
                    }
                    AutoDecision {
                        codec: ActiveCodec::Smooth,
                        force_full_crisp: false,
                        force_idr: false,
                    }
                }
            }
        }
    }
}

/// Stateful `64x64` lossless RGBA8 tile encoder with `zstd` compression.
#[derive(Debug, Default)]
pub struct CrispTileEncoder {
    prev_bgra: Vec<u8>,
    prev_w: u32,
    prev_h: u32,
    scratch_rgba: Vec<u8>,
}

impl CrispTileEncoder {
    /// Creates an empty [`CrispTileEncoder`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Resets the previous-frame reference so the next frame emits a full lossless keyframe.
    pub fn reset(&mut self) {
        self.prev_bgra.clear();
        self.prev_w = 0;
        self.prev_h = 0;
    }

    /// Encodes changed `64x64` tiles from a tightly packed `BGRA8` buffer (`4 * width * height` bytes).
    ///
    /// Returns `(Some(frame), changed_fraction)` if any tile changed (or `force_full` is `true`),
    /// or `(None, 0.0)` when the frame is identical to the previous frame.
    pub fn encode_bgra(
        &mut self,
        bgra: &[u8],
        width: u32,
        height: u32,
        pts_us: u64,
        force_full: bool,
    ) -> Result<(Option<VideoTileFrame>, f32), String> {
        let expected_len = (width as usize)
            .saturating_mul(height as usize)
            .saturating_mul(4);
        if bgra.len() != expected_len || width == 0 || height == 0 {
            return Err(format!(
                "invalid BGRA buffer size {} for {}x{}",
                bgra.len(),
                width,
                height
            ));
        }

        let full_frame = force_full
            || self.prev_w != width
            || self.prev_h != height
            || self.prev_bgra.len() != expected_len;

        let mut tiles = Vec::new();
        let mut changed_pixels: u64 = 0;
        let stride = (width as usize) * 4;

        let mut y = 0u32;
        while y < height {
            let th = TILE_SIZE.min(height - y);
            let mut x = 0u32;
            while x < width {
                let tw = TILE_SIZE.min(width - x);
                let dirty = full_frame
                    || tile_differs(
                        bgra,
                        &self.prev_bgra,
                        stride,
                        x as usize,
                        y as usize,
                        tw as usize,
                        th as usize,
                    );
                if dirty {
                    changed_pixels += u64::from(tw) * u64::from(th);
                    self.pack_tile_rgba(
                        bgra,
                        stride,
                        x as usize,
                        y as usize,
                        tw as usize,
                        th as usize,
                    );
                    let compressed = zstd::bulk::compress(&self.scratch_rgba, 1)
                        .map_err(|e| format!("zstd compress tile: {e}"))?;
                    tiles.push(TileRect {
                        x,
                        y,
                        width: tw,
                        height: th,
                        zstd_rgba: compressed,
                    });
                }
                x += TILE_SIZE;
            }
            y += TILE_SIZE;
        }

        if tiles.is_empty() {
            return Ok((None, 0.0));
        }

        if self.prev_bgra.len() != expected_len {
            self.prev_bgra.resize(expected_len, 0);
        }
        self.prev_bgra.copy_from_slice(bgra);
        self.prev_w = width;
        self.prev_h = height;

        let total_pixels = (u64::from(width) * u64::from(height)).max(1);
        let fraction = (changed_pixels as f32) / (total_pixels as f32);
        Ok((
            Some(VideoTileFrame {
                pts_us,
                frame_width: width,
                frame_height: height,
                is_full_frame: full_frame,
                tiles,
            }),
            fraction,
        ))
    }

    fn pack_tile_rgba(
        &mut self,
        bgra: &[u8],
        stride: usize,
        tx: usize,
        ty: usize,
        tw: usize,
        th: usize,
    ) {
        self.scratch_rgba.clear();
        self.scratch_rgba.reserve(tw * th * 4);
        for row in 0..th {
            let row_start = (ty + row) * stride + tx * 4;
            let row_slice = &bgra[row_start..row_start + tw * 4];
            for px in row_slice.as_chunks::<4>().0 {
                self.scratch_rgba.push(px[2]); // R
                self.scratch_rgba.push(px[1]); // G
                self.scratch_rgba.push(px[0]); // B
                self.scratch_rgba.push(255); // A (opaque desktop)
            }
        }
    }
}

fn tile_differs(
    cur: &[u8],
    prev: &[u8],
    stride: usize,
    tx: usize,
    ty: usize,
    tw: usize,
    th: usize,
) -> bool {
    let row_bytes = tw * 4;
    for row in 0..th {
        let off = (ty + row) * stride + tx * 4;
        if cur[off..off + row_bytes] != prev[off..off + row_bytes] {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crisp_tile_encoder_is_pixel_exact_and_emits_only_dirty_tiles() {
        let w = 130u32;
        let h = 70u32;
        let mut bgra = vec![0u8; (w * h * 4) as usize];
        for (i, px) in bgra.as_chunks_mut::<4>().0.iter_mut().enumerate() {
            px[0] = (i % 251) as u8; // B
            px[1] = ((i * 3) % 251) as u8; // G
            px[2] = ((i * 7) % 251) as u8; // R
            px[3] = 255;
        }

        let mut enc = CrispTileEncoder::new();
        let (frame1, frac1) = enc.encode_bgra(&bgra, w, h, 1000, false).unwrap();
        let frame1 = frame1.expect("first frame must be full");
        assert!(frame1.is_full_frame);
        assert_eq!(frac1, 1.0);
        // 130x70 -> 3x2 = 6 tiles of up to 64x64
        assert_eq!(frame1.tiles.len(), 6);

        // Reconstruct RGBA8 from zstd tiles and verify pixel-by-pixel equality.
        let mut recon = vec![0u8; (w * h * 4) as usize];
        for t in &frame1.tiles {
            let raw =
                zstd::bulk::decompress(&t.zstd_rgba, (t.width * t.height * 4) as usize).unwrap();
            for r in 0..t.height {
                let src_off = (r * t.width * 4) as usize;
                let dst_off = (((t.y + r) * w + t.x) * 4) as usize;
                let len = (t.width * 4) as usize;
                recon[dst_off..dst_off + len].copy_from_slice(&raw[src_off..src_off + len]);
            }
        }
        for (src, dst) in bgra
            .as_chunks::<4>()
            .0
            .iter()
            .zip(recon.as_chunks::<4>().0.iter())
        {
            assert_eq!(*dst, [src[2], src[1], src[0], 255]);
        }

        // Unchanged frame emits None.
        let (frame2, frac2) = enc.encode_bgra(&bgra, w, h, 2000, false).unwrap();
        assert!(frame2.is_none());
        assert_eq!(frac2, 0.0);

        // Mutate one pixel in tile (64..128, 0..64) -> only 1 tile emitted.
        let idx = (10 * w as usize + 70) * 4;
        bgra[idx] ^= 0x55;
        let (frame3, frac3) = enc.encode_bgra(&bgra, w, h, 3000, false).unwrap();
        let frame3 = frame3.expect("dirty tile expected");
        assert!(!frame3.is_full_frame);
        assert_eq!(frame3.tiles.len(), 1);
        assert_eq!(frame3.tiles[0].x, 64);
        assert_eq!(frame3.tiles[0].y, 0);
        assert!(frac3 > 0.0 && frac3 < 0.5);
    }

    #[test]
    fn auto_mode_switches_to_smooth_on_motion_and_settles_to_crisp_after_1500ms() {
        let t0 = Instant::now();
        let mut ctrl = AutoModeController::new(ScreenMode::Auto, t0);
        assert_eq!(ctrl.active(), ActiveCodec::Crisp);

        // 10 frames with >40% changed within 30 frames -> Smooth + force_idr
        let mut promoted = false;
        for i in 0..30 {
            let d = ctrl.evaluate(0.55, true, t0 + Duration::from_millis(i * 16));
            if d.codec == ActiveCodec::Smooth {
                assert!(d.force_idr);
                promoted = true;
                break;
            }
        }
        assert!(promoted);

        // Activity keeps it Smooth
        let d_busy = ctrl.evaluate(1.0, true, t0 + Duration::from_millis(500));
        assert_eq!(d_busy.codec, ActiveCodec::Smooth);

        // Idle for 700ms -> still Smooth
        let d_700 = ctrl.evaluate(0.0, false, t0 + Duration::from_millis(1200));
        assert_eq!(d_700.codec, ActiveCodec::Smooth);

        // Idle for >=1500ms -> Crisp + force_full_crisp
        let d_1500 = ctrl.evaluate(0.0, false, t0 + Duration::from_millis(2050));
        assert_eq!(d_1500.codec, ActiveCodec::Crisp);
        assert!(d_1500.force_full_crisp);
    }
}
