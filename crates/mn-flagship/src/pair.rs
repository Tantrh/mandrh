//! `Summit Pair` — 3D Neon Pair 4x3/4x4 memory matrix puzzle for Mandrh OS.

use crate::math::Mat4;
use crate::protocol::{
    AudioCue, IN_ACT_1, IN_ACT_2, IN_ACT_3, IN_ACT_LEFT, IN_ACT_RIGHT, IN_ACT_SPACE, IN_ACT_U,
    MeshId,
};
use crate::{DrawCtx, FrameInput, HudOut};

const COLS: usize = 4;
const MAX_TILES: usize = 16;
const MAX_STAGE: u8 = 2;
const STAGE_ROWS: [usize; MAX_STAGE as usize] = [3, 4];
const STAGE_PAR: [u32; MAX_STAGE as usize] = [9, 12];

#[derive(Clone)]
struct Snap {
    matched: u16,
    first: Option<usize>,
    second: Option<usize>,
    cx: usize,
    cy: usize,
    moves: u32,
    score: u32,
}

/// Deterministic `Summit Pair` state.
pub struct PairGame {
    stage: u8,
    rows: usize,
    symbols: [u8; MAX_TILES],
    matched: u16,
    first: Option<usize>,
    second: Option<usize>,
    cx: usize,
    cy: usize,
    moves: u32,
    par: u32,
    score: u32,
    aegis_ready: bool,
    aegis_t: f32,
    peek_t: f32,
    undo_used: bool,
    snap: Option<Snap>,
    prev_act: u8,
    won: bool,
    caption: &'static str,
}

impl PairGame {
    pub fn new(utc_day: u32) -> Self {
        let mut g = Self {
            stage: 0,
            rows: STAGE_ROWS[0],
            symbols: [0; MAX_TILES],
            matched: 0,
            first: None,
            second: None,
            cx: 0,
            cy: 0,
            moves: 0,
            par: STAGE_PAR[0],
            score: 0,
            aegis_ready: true,
            aegis_t: 0.0,
            peek_t: 0.0,
            undo_used: false,
            snap: None,
            prev_act: 0,
            won: false,
            caption: "A/D X, 2 Y, Space/1 flip tile, 3 Aegis Scan, U Fork-Undo.",
        };
        g.load_stage(0, utc_day);
        g
    }

    fn total_tiles(&self) -> usize {
        COLS * self.rows
    }

    fn total_pairs(&self) -> u32 {
        (self.total_tiles() / 2) as u32
    }

    fn matched_pairs(&self) -> u32 {
        let n = self.total_tiles();
        let valid = if n >= 16 { u16::MAX } else { (1u16 << n) - 1 };
        (self.matched & valid).count_ones() / 2
    }

    fn is_matched(&self, idx: usize) -> bool {
        (self.matched & (1u16 << idx)) != 0
    }

    fn next_rng(state: &mut u64) -> u64 {
        *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = *state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn load_stage(&mut self, stage: u8, utc_day: u32) {
        let s = stage.min(MAX_STAGE - 1);
        self.stage = s;
        self.rows = STAGE_ROWS[s as usize];
        self.par = STAGE_PAR[s as usize];
        self.matched = 0;
        self.symbols = [0; MAX_TILES];
        let count = self.total_tiles();
        for (i, slot) in self.symbols.iter_mut().enumerate().take(count) {
            *slot = (i / 2) as u8;
        }
        let mut rng = u64::from(utc_day).wrapping_mul(0x9E37_79B9_7F4A_7C15)
            ^ (u64::from(s) << 32)
            ^ 0x919E_0056;
        for i in (1..count).rev() {
            let j = (Self::next_rng(&mut rng) % (i + 1) as u64) as usize;
            self.symbols.swap(i, j);
        }
        self.first = None;
        self.second = None;
        self.cx = 0;
        self.cy = 0;
        self.moves = 0;
        self.aegis_ready = true;
        self.aegis_t = 0.0;
        self.peek_t = 0.0;
        self.undo_used = false;
        self.snap = None;
    }

    fn save_snap(&mut self) {
        self.snap = Some(Snap {
            matched: self.matched,
            first: self.first,
            second: self.second,
            cx: self.cx,
            cy: self.cy,
            moves: self.moves,
            score: self.score,
        });
    }

    fn match_first_pair(&mut self) {
        let count = self.total_tiles();
        for a in 0..count {
            if self.is_matched(a) {
                continue;
            }
            if let Some(b) = ((a + 1)..count)
                .find(|&i| !self.is_matched(i) && self.symbols[i] == self.symbols[a])
            {
                self.matched |= (1u16 << a) | (1u16 << b);
                self.score += 80;
                return;
            }
        }
    }

    pub fn tick(&mut self, inp: FrameInput, audio: &mut Vec<u8>, pulse: &mut f32) {
        if self.won {
            self.prev_act = inp.act;
            return;
        }
        let fresh = inp.act & !self.prev_act;
        self.prev_act = inp.act;
        let dt = inp.dt.clamp(0.0, 0.05);
        self.aegis_t = (self.aegis_t - dt).max(0.0);
        if self.peek_t > 0.0 {
            self.peek_t = (self.peek_t - dt).max(0.0);
            if self.peek_t == 0.0 {
                self.first = None;
                self.second = None;
            }
        }
        if (fresh & IN_ACT_LEFT) != 0 && self.cx > 0 {
            self.cx -= 1;
        }
        if (fresh & IN_ACT_RIGHT) != 0 && self.cx + 1 < COLS {
            self.cx += 1;
        }
        if (fresh & IN_ACT_2) != 0 {
            self.cy = (self.cy + 1) % self.rows;
        }
        if (fresh & (IN_ACT_1 | IN_ACT_SPACE)) != 0 {
            if self.second.is_some() {
                self.first = None;
                self.second = None;
                self.peek_t = 0.0;
            }
            let idx = self.cy * COLS + self.cx;
            if !self.is_matched(idx) && self.first != Some(idx) {
                if self.snap.is_none() {
                    self.save_snap();
                }
                if let Some(a) = self.first {
                    self.moves += 1;
                    if self.symbols[a] == self.symbols[idx] {
                        self.matched |= (1u16 << a) | (1u16 << idx);
                        self.first = None;
                        self.score += 80;
                        self.caption = "Pair matched and locked.";
                        crate::push_cue(audio, AudioCue::FirePcr);
                    } else {
                        self.second = Some(idx);
                        self.peek_t = 0.75;
                        self.caption = "Mismatch. Memorize both symbols.";
                    }
                } else {
                    self.first = Some(idx);
                    self.caption = "First tile flipped. Choose match.";
                }
            }
        }
        if (fresh & IN_ACT_3) != 0 && self.aegis_ready {
            if self.snap.is_none() {
                self.save_snap();
            }
            self.first = None;
            self.second = None;
            self.peek_t = 0.0;
            self.match_first_pair();
            self.aegis_ready = false;
            self.aegis_t = 3.0;
            *pulse = 0.9;
            self.score += 100;
            self.caption = "Aegis Scan matched one pair.";
            crate::push_cue(audio, AudioCue::Upgrade);
        }
        if (fresh & IN_ACT_U) != 0
            && !self.undo_used
            && let Some(s) = self.snap.take()
        {
            self.matched = s.matched;
            self.first = s.first;
            self.second = s.second;
            self.cx = s.cx;
            self.cy = s.cy;
            self.moves = s.moves;
            self.score = s.score;
            self.peek_t = 0.0;
            self.undo_used = true;
            self.caption = "Fork-Undo restored prior matrix snapshot.";
        }
        if self.matched_pairs() == self.total_pairs() {
            self.score += 400 + self.par.saturating_sub(self.moves) * 50;
            if self.stage + 1 < MAX_STAGE {
                self.load_stage(self.stage + 1, 20270103);
                self.caption = "Matrix cleared. Next 4x4 stage.";
                crate::push_cue(audio, AudioCue::WaveClear);
            } else {
                self.won = true;
                self.caption = "Both pair matrices matched. Summit Pair won.";
                crate::push_cue(audio, AudioCue::Victory);
            }
        }
    }

    pub fn render(&self, ctx: &mut DrawCtx<'_>) -> Result<HudOut, u32> {
        let palette: [[f32; 4]; 8] = [
            [0.22, 0.96, 0.72, 1.0],
            [0.24, 0.80, 0.98, 1.0],
            [0.98, 0.62, 0.24, 1.0],
            [0.92, 0.36, 0.88, 1.0],
            [0.98, 0.90, 0.26, 1.0],
            [0.98, 0.34, 0.42, 1.0],
            [0.52, 0.98, 0.36, 1.0],
            [0.58, 0.52, 0.98, 1.0],
        ];
        let (hx, hy) = ((COLS as f32 - 1.0) * 0.5, (self.rows as f32 - 1.0) * 0.5);
        ctx.draw(
            MeshId::Tile,
            Mat4::translate(0.0, -0.2, 0.0).matmul(Mat4::scale(11.4, 0.34, 11.0)),
            [0.08, 0.11, 0.18, 1.0],
            [0.2, 0.5, 0.1, 0.0],
        )?;
        for y in 0..self.rows {
            for x in 0..COLS {
                let idx = y * COLS + x;
                let matched = self.is_matched(idx);
                let face_up = matched || self.first == Some(idx) || self.second == Some(idx);
                let col = if face_up {
                    palette[usize::from(self.symbols[idx]) % palette.len()]
                } else {
                    [0.14, 0.18, 0.28, 1.0]
                };
                let (wx, wz) = ((x as f32 - hx) * 2.5, (y as f32 - hy) * 2.5);
                ctx.draw(
                    MeshId::Core,
                    Mat4::translate(wx, if face_up { 0.46 } else { 0.26 }, wz)
                        .matmul(Mat4::scale(1.85, 0.36, 1.85)),
                    col,
                    if face_up {
                        [0.8, 0.2, 1.2, 0.0]
                    } else {
                        [0.2, 0.6, 0.1, 0.0]
                    },
                )?;
            }
        }
        ctx.draw(
            MeshId::Ring,
            Mat4::translate(
                (self.cx as f32 - hx) * 2.5,
                0.84,
                (self.cy as f32 - hy) * 2.5,
            )
            .matmul(Mat4::scale(1.08, 0.28, 1.08)),
            [0.98, 0.98, 1.0, 1.0],
            [0.9, 0.15, 1.3, 0.0],
        )?;
        let flag = |b: bool| if b { "READY" } else { "USED" }.to_owned();
        let (st, grade) = if self.won {
            ("WON", "S")
        } else if self.score >= 400 {
            ("PLAY", "A")
        } else {
            ("PLAY", "B")
        };
        Ok(HudOut {
            m: [
                format!("{}/{}", self.matched_pairs(), self.total_pairs()),
                format!("{}/{}", self.moves, self.par),
                format!("{}", self.score),
                format!("M{}", self.stage + 1),
                flag(self.aegis_ready),
                flag(!self.undo_used),
                st.to_owned(),
            ],
            grade,
            caption: self.caption.to_owned(),
            won: self.won,
            over: false,
            overdrive: self.aegis_t > 0.0,
            summary: format!(
                "Summit Pair | Pairs {}/{} | Moves {}/{} | Score {}",
                self.matched_pairs(),
                self.total_pairs(),
                self.moves,
                self.par,
                self.score
            ),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn summit_pair_initializes_flips_aegis_and_fork_undos() {
        let mut g = PairGame::new(20270103);
        let (mut aud, mut pulse) = (Vec::new(), 0.0);
        let inp = |act| FrameInput {
            act,
            direct_pad: 255,
            held: 0,
            cvd: false,
            dt: 1.0 / 60.0,
        };
        assert_eq!((g.total_tiles(), g.matched_pairs(), g.moves), (12, 0, 0));
        let s0 = g.symbols[0];
        let Some(m) = (1..12).find(|&i| g.symbols[i] == s0) else {
            panic!("missing pair");
        };
        g.tick(inp(IN_ACT_1), &mut aud, &mut pulse);
        for _ in 0..(m % COLS) {
            g.tick(inp(IN_ACT_RIGHT), &mut aud, &mut pulse);
            g.tick(inp(0), &mut aud, &mut pulse);
        }
        for _ in 0..(m / COLS) {
            g.tick(inp(IN_ACT_2), &mut aud, &mut pulse);
            g.tick(inp(0), &mut aud, &mut pulse);
        }
        g.tick(inp(IN_ACT_1), &mut aud, &mut pulse);
        assert_eq!((g.matched_pairs(), g.moves), (1, 1));
        g.tick(inp(IN_ACT_U), &mut aud, &mut pulse);
        assert!(g.undo_used && g.matched_pairs() == 0 && g.moves == 0);
        g.tick(inp(IN_ACT_3), &mut aud, &mut pulse);
        assert!(g.aegis_t > 0.0 && g.matched_pairs() == 1);
    }
}
