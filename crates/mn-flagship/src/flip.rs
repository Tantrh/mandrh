//! `Summit Flip` — 3D Neon Flip 5x5 relay-matrix toggle puzzle for Mandrh OS.

use crate::math::Mat4;
use crate::protocol::{
    AudioCue, IN_ACT_1, IN_ACT_2, IN_ACT_3, IN_ACT_LEFT, IN_ACT_RIGHT, IN_ACT_SPACE, IN_ACT_U,
    MeshId,
};
use crate::{DrawCtx, FrameInput, HudOut};

const GRID: usize = 5;
const MAX_STAGE: u8 = 2;
const STAGE_1: &[(usize, usize)] = &[(2, 2), (0, 0), (4, 4)];
const STAGE_2: &[(usize, usize)] = &[(1, 1), (3, 1), (1, 3), (3, 3), (2, 2)];

#[derive(Clone, Copy)]
struct Snap(u32, usize, usize, u32, u32);

/// Deterministic `Summit Flip` state.
pub struct FlipGame {
    stage: u8,
    score: u32,
    moves: u32,
    par: u32,
    cx: usize,
    cy: usize,
    mask: u32,
    aegis_t: f32,
    aegis_ready: bool,
    undo_used: bool,
    snap: Option<Snap>,
    won: bool,
    caption: &'static str,
    prev_act: u8,
}

impl FlipGame {
    pub fn new(_utc_day: u32) -> Self {
        let mut g = Self {
            stage: 1,
            score: 0,
            moves: 0,
            par: STAGE_1.len() as u32,
            cx: 2,
            cy: 2,
            mask: 0,
            aegis_t: 0.0,
            aegis_ready: true,
            undo_used: false,
            snap: None,
            won: false,
            caption: "A/D X, 2 Y, Space/1 flip cross, 3 Aegis Single, U Fork-Undo.",
            prev_act: 0,
        };
        g.load_stage(1);
        g
    }

    fn toggle_bit(&mut self, x: i32, y: i32) {
        if (0..GRID as i32).contains(&x) && (0..GRID as i32).contains(&y) {
            self.mask ^= 1u32 << ((y as usize) * GRID + (x as usize));
        }
    }

    fn apply_cross(&mut self, x: usize, y: usize) {
        let (ix, iy) = (x as i32, y as i32);
        for (dx, dy) in [(0, 0), (-1, 0), (1, 0), (0, -1), (0, 1)] {
            self.toggle_bit(ix + dx, iy + dy);
        }
    }

    fn load_stage(&mut self, stage: u8) {
        self.stage = stage;
        self.mask = 0;
        let pat = if stage == 1 { STAGE_1 } else { STAGE_2 };
        for &(x, y) in pat {
            self.apply_cross(x, y);
        }
        (self.par, self.moves, self.cx, self.cy) = (pat.len() as u32, 0, 2, 2);
        (self.aegis_t, self.aegis_ready, self.undo_used) = (0.0, true, false);
        (self.snap, self.won) = (None, false);
    }

    fn save_snap(&mut self) {
        self.snap = Some(Snap(self.mask, self.cx, self.cy, self.moves, self.score));
    }

    fn move_cursor(&mut self, dx: i32, dy: i32, audio: &mut Vec<u8>) {
        let nx = (self.cx as i32 + dx).clamp(0, GRID as i32 - 1) as usize;
        let ny = (self.cy as i32 + dy).clamp(0, GRID as i32 - 1) as usize;
        if (nx, ny) != (self.cx, self.cy) {
            (self.cx, self.cy) = (nx, ny);
            crate::push_cue(audio, AudioCue::FirePcr);
        }
    }

    pub fn tick(&mut self, inp: FrameInput, audio: &mut Vec<u8>, pulse: &mut f32) {
        if self.won {
            self.prev_act = inp.act;
            return;
        }
        let fresh = inp.act & !self.prev_act;
        self.prev_act = inp.act;
        if (fresh & IN_ACT_LEFT) != 0 {
            self.move_cursor(-1, 0, audio);
        }
        if (fresh & IN_ACT_RIGHT) != 0 {
            self.move_cursor(1, 0, audio);
        }
        if (fresh & IN_ACT_2) != 0 {
            self.move_cursor(0, 1, audio);
        }
        if (fresh & (IN_ACT_1 | IN_ACT_SPACE)) != 0 {
            if self.snap.is_none() {
                self.save_snap();
            }
            self.apply_cross(self.cx, self.cy);
            self.moves += 1;
            self.score += 10;
            crate::push_cue(audio, AudioCue::FirePcr);
        }
        if (fresh & IN_ACT_3) != 0 && self.aegis_ready {
            if self.snap.is_none() {
                self.save_snap();
            }
            self.toggle_bit(self.cx as i32, self.cy as i32);
            (self.aegis_ready, self.aegis_t, *pulse) = (false, 3.0, 0.9);
            self.score += 75;
            self.caption = "Aegis Single toggled one focused relay.";
            crate::push_cue(audio, AudioCue::Upgrade);
        }
        if (fresh & IN_ACT_U) != 0
            && !self.undo_used
            && let Some(Snap(mask, cx, cy, mv, sc)) = self.snap.take()
        {
            (self.mask, self.cx, self.cy, self.moves, self.score) = (mask, cx, cy, mv, sc);
            (self.aegis_t, self.aegis_ready, self.undo_used) = (0.0, true, true);
            self.caption = "Fork-Undo restored prior relay matrix.";
            crate::push_cue(audio, AudioCue::WaveClear);
        }
        self.aegis_t = (self.aegis_t - inp.dt).max(0.0);
        if self.mask == 0 {
            self.score += 400 + self.par.saturating_sub(self.moves) * 50;
            if self.stage < MAX_STAGE {
                self.load_stage(self.stage + 1);
                self.caption = "Matrix dark. Next sector.";
                crate::push_cue(audio, AudioCue::WaveClear);
            } else {
                self.won = true;
                self.caption = "All sectors dark. Summit Flip won.";
                crate::push_cue(audio, AudioCue::Victory);
            }
        }
    }

    pub fn render(&self, ctx: &mut DrawCtx<'_>) -> Result<HudOut, u32> {
        let (cell, half) = (1.8_f32, -((GRID - 1) as f32) * 0.9);
        ctx.draw(
            MeshId::Tile,
            Mat4::translate(0.0, -0.14, 0.0).matmul(Mat4::scale(9.6, 0.28, 9.6)),
            [0.08, 0.11, 0.18, 1.0],
            [0.2, 0.5, 0.1, 0.0],
        )?;
        for r in 0..GRID {
            for c in 0..GRID {
                let (x, z) = (half + c as f32 * cell, half + r as f32 * cell);
                let lit = (self.mask & (1u32 << (r * GRID + c))) != 0;
                let (h, col, mat) = if lit {
                    (0.56, [0.24, 0.94, 0.98, 1.0], [0.7, 0.22, 1.1, 0.0])
                } else {
                    (0.24, [0.12, 0.16, 0.25, 1.0], [0.25, 0.65, 0.1, 0.0])
                };
                ctx.draw(
                    MeshId::Core,
                    Mat4::translate(x, h * 0.5, z).matmul(Mat4::scale(1.45, h, 1.45)),
                    col,
                    mat,
                )?;
            }
        }
        let (wx, wz) = (half + self.cx as f32 * cell, half + self.cy as f32 * cell);
        ctx.draw(
            MeshId::Ring,
            Mat4::translate(wx, 0.72, wz).matmul(Mat4::scale(1.15, 0.35, 1.15)),
            [0.98, 0.98, 1.0, 1.0],
            [0.9, 0.15, 1.35, 0.0],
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
                format!("{}", self.mask.count_ones()),
                format!("{}/{}", self.moves, self.par),
                format!("{}", self.score),
                format!("S{}", self.stage),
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
                "Summit Flip | Lit {} | Moves {}/{} | Score {}",
                self.mask.count_ones(),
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
    fn summit_flip_initializes_involution_aegis_and_fork_undos() {
        let mut g = FlipGame::new(20270102);
        let (mut aud, mut pulse) = (Vec::new(), 0.0);
        let inp = |act| FrameInput {
            act,
            direct_pad: 255,
            held: 0,
            cvd: false,
            dt: 1.0 / 60.0,
        };
        let init_mask = g.mask;
        assert!(init_mask != 0 && g.par == 3 && g.moves == 0);
        g.tick(inp(IN_ACT_1), &mut aud, &mut pulse);
        assert_eq!(g.moves, 1);
        g.tick(inp(0), &mut aud, &mut pulse);
        g.tick(inp(IN_ACT_1), &mut aud, &mut pulse);
        assert_eq!(g.mask, init_mask);
        g.tick(inp(IN_ACT_3), &mut aud, &mut pulse);
        assert!(g.aegis_t > 0.0 && g.mask != init_mask);
        g.tick(inp(IN_ACT_U), &mut aud, &mut pulse);
        assert!(g.undo_used && g.moves == 0 && g.mask == init_mask && g.aegis_t == 0.0);
    }
}
