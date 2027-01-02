//! `Summit Sweep` — 3D Neon Sweep hazard-grid defusal arcade for Mandrh OS.

use crate::math::Mat4;
use crate::protocol::{
    AudioCue, IN_ACT_1, IN_ACT_2, IN_ACT_3, IN_ACT_LEFT, IN_ACT_RIGHT, IN_ACT_SPACE, IN_ACT_U,
    MeshId,
};
use crate::{DrawCtx, FrameInput, HudOut};

const COLS: usize = 7;
const ROWS: usize = 5;
const N: usize = COLS * ROWS;
const MINE: u8 = 1;
const REV: u8 = 2;
const FLAG: u8 = 4;

#[derive(Clone, Copy)]
struct Snap((u32, u32, u32, i32), (usize, usize), [u8; N]);

/// Deterministic `Summit Sweep` state.
pub struct SweepGame {
    stage: u8,
    score: u32,
    lives: i32,
    cx: usize,
    cy: usize,
    mines: u32,
    revealed: u32,
    flagged: u32,
    aegis_t: f32,
    aegis_ready: bool,
    undo_used: bool,
    snap: Option<Snap>,
    rng: u32,
    cells: [u8; N],
    won: bool,
    over: bool,
    caption: &'static str,
    prev_act: u8,
}

impl SweepGame {
    pub fn new(utc_day: u32) -> Self {
        let mut g = Self {
            stage: 1,
            score: 0,
            lives: 3,
            cx: 0,
            cy: 0,
            mines: 0,
            revealed: 0,
            flagged: 0,
            aegis_t: 0.0,
            aegis_ready: true,
            undo_used: false,
            snap: None,
            rng: utc_day.wrapping_mul(1_664_525).wrapping_add(1_013_904_223),
            cells: [0; N],
            won: false,
            over: false,
            caption: "A/D X, 2 Y, Space/1 reveal, 3 Aegis Probe, U Fork-Undo.",
            prev_act: 0,
        };
        g.load_stage(1);
        g
    }

    fn next_rand(&mut self) -> usize {
        self.rng = self.rng.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        (self.rng >> 16) as usize
    }

    fn load_stage(&mut self, stage: u8) {
        self.stage = stage;
        self.cells = [0; N];
        (self.cx, self.cy, self.revealed, self.flagged) = (0, 0, 0, 0);
        (self.aegis_t, self.aegis_ready, self.undo_used) = (0.0, true, false);
        (self.snap, self.won, self.over) = (None, false, false);
        let (target, mut placed) = (4 + u32::from(stage) * 2, 0u32);
        while placed < target {
            let (x, y) = (self.next_rand() % COLS, self.next_rand() % ROWS);
            if (x <= 1 && y <= 1) || (self.cells[y * COLS + x] & MINE) != 0 {
                continue;
            }
            self.cells[y * COLS + x] = MINE;
            placed += 1;
        }
        self.mines = placed;
    }

    fn adj(&self, x: usize, y: usize) -> u8 {
        let mut c = 0u8;
        for dy in -1i32..=1 {
            for dx in -1i32..=1 {
                let (nx, ny) = (x as i32 + dx, y as i32 + dy);
                if (dx != 0 || dy != 0)
                    && (0..COLS as i32).contains(&nx)
                    && (0..ROWS as i32).contains(&ny)
                    && (self.cells[ny as usize * COLS + nx as usize] & MINE) != 0
                {
                    c += 1;
                }
            }
        }
        c
    }

    fn save_snap(&mut self) {
        let s = (self.score, self.revealed, self.flagged, self.lives);
        self.snap = Some(Snap(s, (self.cx, self.cy), self.cells));
    }

    fn reveal(&mut self, sx: usize, sy: usize, audio: &mut Vec<u8>) {
        let mut stack = vec![(sx, sy)];
        let mut hit = false;
        while let Some((x, y)) = stack.pop() {
            let i = y * COLS + x;
            if (self.cells[i] & (REV | FLAG)) != 0 {
                continue;
            }
            self.cells[i] |= REV;
            if (self.cells[i] & MINE) != 0 {
                hit = true;
                continue;
            }
            self.revealed += 1;
            self.score += 50;
            if self.adj(x, y) == 0 {
                for dy in -1i32..=1 {
                    for dx in -1i32..=1 {
                        let (nx, ny) = (x as i32 + dx, y as i32 + dy);
                        if (0..COLS as i32).contains(&nx) && (0..ROWS as i32).contains(&ny) {
                            let j = ny as usize * COLS + nx as usize;
                            if (self.cells[j] & REV) == 0 {
                                stack.push((nx as usize, ny as usize));
                            }
                        }
                    }
                }
            }
        }
        if hit {
            self.lives -= 1;
            self.over = self.lives <= 0;
            self.caption = if self.over {
                "Mine hit. Press R to restart."
            } else {
                "Mine hit. Life lost."
            };
            crate::push_cue(audio, AudioCue::CoreHit);
        } else {
            crate::push_cue(audio, AudioCue::FirePcr);
        }
    }

    pub fn tick(&mut self, inp: FrameInput, audio: &mut Vec<u8>, pulse: &mut f32) {
        if self.won || self.over {
            self.prev_act = inp.act;
            return;
        }
        let fresh = inp.act & !self.prev_act;
        self.prev_act = inp.act;
        if (fresh & IN_ACT_LEFT) != 0 {
            self.cx = (self.cx + COLS - 1) % COLS;
        }
        if (fresh & IN_ACT_RIGHT) != 0 {
            self.cx = (self.cx + 1) % COLS;
        }
        if (fresh & IN_ACT_2) != 0 {
            self.cy = (self.cy + 1) % ROWS;
        }
        if (fresh & (IN_ACT_1 | IN_ACT_SPACE)) != 0 {
            if self.snap.is_none() {
                self.save_snap();
            }
            self.reveal(self.cx, self.cy, audio);
        }
        if (fresh & IN_ACT_3) != 0 && self.aegis_ready {
            if self.snap.is_none() {
                self.save_snap();
            }
            (self.aegis_ready, self.aegis_t, *pulse) = (false, 3.0, 0.9);
            if let Some(i) = (0..N).find(|&k| (self.cells[k] & (MINE | REV | FLAG)) == 0) {
                self.reveal(i % COLS, i / COLS, audio);
                self.score += 100;
            }
            self.caption = "Aegis Probe revealed a safe sector.";
            crate::push_cue(audio, AudioCue::Upgrade);
        }
        if (fresh & IN_ACT_U) != 0
            && !self.undo_used
            && let Some(Snap((sc, rv, fl, lv), (cx, cy), cells)) = self.snap.take()
        {
            (self.score, self.revealed, self.flagged, self.lives) = (sc, rv, fl, lv);
            (self.cx, self.cy, self.cells) = (cx, cy, cells);
            (self.aegis_t, self.aegis_ready, self.undo_used) = (0.0, true, true);
            self.caption = "Fork-Undo restored prior sector state.";
            crate::push_cue(audio, AudioCue::WaveClear);
        }
        self.aegis_t = (self.aegis_t - inp.dt).max(0.0);
        if self.revealed >= (N as u32).saturating_sub(self.mines) {
            self.score += 400;
            if self.stage < 2 {
                self.load_stage(self.stage + 1);
                self.caption = "Sector clear. Advancing grid.";
                crate::push_cue(audio, AudioCue::WaveClear);
            } else {
                self.won = true;
                self.caption = "All sectors cleared. Summit Sweep won.";
                crate::push_cue(audio, AudioCue::Victory);
            }
        }
    }

    pub fn render(&self, ctx: &mut DrawCtx<'_>) -> Result<HudOut, u32> {
        let (cell, ox, oz) = (
            1.65_f32,
            -((COLS - 1) as f32) * 0.825,
            -((ROWS - 1) as f32) * 0.825,
        );
        for r in 0..ROWS {
            for c in 0..COLS {
                let (x, z, b) = (
                    ox + c as f32 * cell,
                    oz + r as f32 * cell,
                    self.cells[r * COLS + c],
                );
                let cur = (c, r) == (self.cx, self.cy);
                let (h, col) = match ((b & REV) != 0, (b & MINE) != 0) {
                    (true, true) => (0.45, [0.98, 0.28, 0.34, 1.0]),
                    (true, false) => (0.14, [0.16, 0.32, 0.42, 1.0]),
                    _ if cur => (0.34, [0.24, 0.94, 0.98, 1.0]),
                    _ => (0.30, [0.12, 0.16, 0.26, 1.0]),
                };
                ctx.draw(
                    MeshId::Tile,
                    Mat4::translate(x, h * 0.5, z).matmul(Mat4::scale(1.45, h, 1.45)),
                    col,
                    [0.3, 0.65, 0.12, 0.0],
                )?;
                if (b & REV) != 0 && (b & MINE) == 0 && self.adj(c, r) > 0 {
                    let s = 0.22 + f32::from(self.adj(c, r)) * 0.05;
                    ctx.draw(
                        MeshId::Ball,
                        Mat4::translate(x, h + 0.26, z).matmul(Mat4::scale(s, s, s)),
                        [0.24, 0.96, 0.78, 1.0],
                        [0.8, 0.2, 1.1, 0.0],
                    )?;
                }
            }
        }
        if self.aegis_t > 0.0 {
            ctx.draw(
                MeshId::Ring,
                Mat4::translate(ox + self.cx as f32 * cell, 0.5, oz + self.cy as f32 * cell)
                    .matmul(Mat4::scale(1.6, 1.6, 1.6)),
                [0.24, 0.94, 0.98, 1.0],
                [0.9, 0.15, 1.3, 0.0],
            )?;
        }
        let goal = (N as u32).saturating_sub(self.mines);
        let flag = |b: bool| if b { "READY" } else { "USED" }.to_owned();
        let st = if self.won {
            "WON"
        } else if self.over {
            "OVER"
        } else {
            "PLAY"
        };
        let grade = if self.won {
            "S"
        } else if self.score >= 500 {
            "A"
        } else {
            "B"
        };
        Ok(HudOut {
            m: [
                format!("{}/{}", self.revealed, goal),
                format!("{}", self.mines),
                format!("{}", self.score),
                format!("S{}", self.stage),
                flag(self.aegis_ready),
                flag(!self.undo_used),
                st.to_owned(),
            ],
            grade,
            caption: self.caption.to_owned(),
            won: self.won,
            over: self.over,
            overdrive: self.aegis_t > 0.0,
            summary: format!(
                "Summit Sweep | Safe {}/{} | Mines {} | Score {}",
                self.revealed, goal, self.mines, self.score
            ),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn summit_sweep_initializes_reveals_aegis_and_fork_undos() {
        let mut g = SweepGame::new(20270102);
        let (mut aud, mut pulse) = (Vec::new(), 0.0);
        let inp = |act| FrameInput {
            act,
            direct_pad: 255,
            held: 0,
            cvd: false,
            dt: 1.0 / 60.0,
        };
        assert_eq!((g.revealed, g.mines), (0, 6));
        g.tick(inp(IN_ACT_1), &mut aud, &mut pulse);
        assert!(g.revealed >= 1);
        g.tick(inp(IN_ACT_3), &mut aud, &mut pulse);
        assert!(g.aegis_t > 0.0);
        g.tick(inp(IN_ACT_U), &mut aud, &mut pulse);
        assert!(g.undo_used && g.revealed == 0 && g.aegis_t == 0.0);
    }
}
