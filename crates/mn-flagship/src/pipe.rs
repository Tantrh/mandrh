//! `Summit Pipe` — 3D Neon Pipe conduit-routing arcade for Mandrh OS.

use crate::math::Mat4;
use crate::protocol::{
    AudioCue, IN_ACT_1, IN_ACT_2, IN_ACT_3, IN_ACT_LEFT, IN_ACT_RIGHT, IN_ACT_SPACE, IN_ACT_U,
    MeshId,
};
use crate::{DrawCtx, FrameInput, HudOut};

const COLS: usize = 7;
const ROWS: usize = 5;
const N: u8 = 1;
const E: u8 = 2;
const S: u8 = 4;
const W: u8 = 8;

#[derive(Clone, Copy)]
struct Snap(
    (u32, u32, u32, u32),
    (usize, usize),
    [u8; 4],
    u32,
    [(u8, u8); 35],
);

/// Deterministic `Summit Pipe` state.
pub struct PipeGame {
    stage: u8,
    score: u32,
    placed: u32,
    filled: u32,
    crosses: u32,
    leaks: u32,
    quota: u32,
    cx: usize,
    cy: usize,
    fx: usize,
    fy: usize,
    fdir: u8,
    flow_t: f32,
    grace_t: f32,
    aegis_t: f32,
    aegis_ready: bool,
    undo_used: bool,
    snap: Option<Snap>,
    queue: [u8; 4],
    rng: u32,
    cells: [(u8, u8); COLS * ROWS],
    won: bool,
    over: bool,
    caption: &'static str,
    prev_act: u8,
}

fn mask(k: u8) -> u8 {
    [
        0,
        E | W,
        N | S,
        N | E | S | W,
        N | E,
        N | W,
        S | E,
        S | W,
        E,
    ]
    .get(k as usize)
    .copied()
    .unwrap_or(0)
}

fn opp(d: u8) -> u8 {
    ((d & 0b0011) << 2) | ((d & 0b1100) >> 2)
}

impl PipeGame {
    pub fn new(utc_day: u32) -> Self {
        let mut g = Self {
            stage: 1,
            score: 0,
            placed: 0,
            filled: 0,
            crosses: 0,
            leaks: 0,
            quota: 7,
            cx: 2,
            cy: 2,
            fx: 1,
            fy: 2,
            fdir: E,
            flow_t: 0.0,
            grace_t: 4.5,
            aegis_t: 0.0,
            aegis_ready: true,
            undo_used: false,
            snap: None,
            queue: [1, 3, 4, 2],
            rng: utc_day.wrapping_mul(1_664_525).wrapping_add(1_013_904_223),
            cells: [(0, 0); COLS * ROWS],
            won: false,
            over: false,
            caption: "A/D X, 2 Y, Space/1 place, 3 Aegis Freeze, U Fork-Undo.",
            prev_act: 0,
        };
        g.load_stage(1);
        g
    }

    fn next_piece(&mut self) -> u8 {
        self.rng = self.rng.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        ((self.rng >> 16) % 7) as u8 + 1
    }

    fn load_stage(&mut self, stage: u8) {
        self.stage = stage;
        self.quota = 5 + (stage as u32) * 2;
        self.cells = [(0, 0); COLS * ROWS];
        self.cells[2 * COLS + 1] = (8, 1);
        (self.cx, self.cy, self.fx, self.fy, self.fdir) = (2, 2, 1, 2, E);
        (self.filled, self.placed, self.flow_t, self.grace_t) = (0, 0, 0.0, 4.5);
        (self.aegis_t, self.aegis_ready, self.undo_used) = (0.0, true, false);
        (self.snap, self.queue, self.won, self.over) = (None, [1, 3, 4, 2], false, false);
    }

    fn save_snap(&mut self) {
        let s = (self.score, self.placed, self.filled, self.crosses);
        self.snap = Some(Snap(
            s,
            (self.cx, self.cy),
            self.queue,
            self.rng,
            self.cells,
        ));
    }

    fn place_tile(&mut self, audio: &mut Vec<u8>) {
        let idx = self.cy * COLS + self.cx;
        if self.cells[idx].0 == 8 || self.cells[idx].1 > 0 {
            return;
        }
        if self.snap.is_none() {
            self.save_snap();
        }
        self.cells[idx] = (self.queue[0], 0);
        let np = self.next_piece();
        self.queue = [self.queue[1], self.queue[2], self.queue[3], np];
        self.placed = self.placed.saturating_add(1);
        self.caption = "Conduit placed. Keep flow connected.";
        crate::push_cue(audio, AudioCue::Build);
    }

    fn step_flow(&mut self, audio: &mut Vec<u8>, pulse: &mut f32) {
        let (nx, ny) = match self.fdir {
            N if self.fy > 0 => (self.fx, self.fy - 1),
            S if self.fy + 1 < ROWS => (self.fx, self.fy + 1),
            W if self.fx > 0 => (self.fx - 1, self.fy),
            E if self.fx + 1 < COLS => (self.fx + 1, self.fy),
            _ => {
                self.leaks = self.leaks.saturating_add(1);
                self.over = true;
                self.caption = "Leak at boundary. Press R to restart.";
                return crate::push_cue(audio, AudioCue::CoreHit);
            }
        };
        let idx = ny * COLS + nx;
        let (kind, prev) = self.cells[idx];
        let (m, entry) = (mask(kind), opp(self.fdir));
        if (m & entry) == 0 {
            if self.filled < self.quota {
                self.leaks = self.leaks.saturating_add(1);
                self.over = true;
                self.caption = "Open pipe leak. Press R to restart.";
                return crate::push_cue(audio, AudioCue::CoreHit);
            }
            if self.stage < 2 {
                self.score = self.score.saturating_add(400);
                self.load_stage(self.stage + 1);
                self.caption = "Circuit quota met. Next stage.";
                crate::push_cue(audio, AudioCue::WaveClear);
            } else {
                self.won = true;
                self.score = self.score.saturating_add(800);
                self.caption = "All circuits sealed. Summit Pipe won.";
                crate::push_cue(audio, AudioCue::Victory);
            }
            return;
        }
        self.cells[idx].1 = prev.saturating_add(1);
        (self.fx, self.fy) = (nx, ny);
        if kind == 3 && prev >= 1 {
            self.crosses = self.crosses.saturating_add(1);
            self.score = self.score.saturating_add(200);
            *pulse = 0.7;
        } else if kind != 3 {
            self.fdir = m & !entry;
            self.score = self.score.saturating_add(100);
        }
        self.filled = self.filled.saturating_add(1);
        crate::push_cue(audio, AudioCue::FirePcr);
        if self.filled >= self.quota && self.stage >= 2 {
            self.won = true;
            self.score = self.score.saturating_add(500);
            self.caption = "All circuits sealed. Summit Pipe won.";
            crate::push_cue(audio, AudioCue::Victory);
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
            self.place_tile(audio);
        }
        if (fresh & IN_ACT_3) != 0 && self.aegis_ready {
            if self.snap.is_none() {
                self.save_snap();
            }
            (self.aegis_ready, self.aegis_t, *pulse) = (false, 5.0, 0.9);
            self.caption = "Aegis Freeze active. Flow paused.";
            crate::push_cue(audio, AudioCue::Upgrade);
        }
        if (fresh & IN_ACT_U) != 0
            && !self.undo_used
            && let Some(Snap((sc, pl, fi, cr), (cx, cy), q, rng, cells)) = self.snap.take()
        {
            (self.score, self.placed, self.filled, self.crosses) = (sc, pl, fi, cr);
            (self.cx, self.cy, self.queue, self.rng, self.cells) = (cx, cy, q, rng, cells);
            (self.aegis_t, self.aegis_ready, self.undo_used) = (0.0, true, true);
            self.caption = "Fork-Undo restored prior conduit state.";
            crate::push_cue(audio, AudioCue::WaveClear);
        }
        if self.aegis_t > 0.0 {
            self.aegis_t = (self.aegis_t - inp.dt).max(0.0);
        } else if self.grace_t > 0.0 {
            self.grace_t = (self.grace_t - inp.dt).max(0.0);
        } else {
            self.flow_t += inp.dt;
            if self.flow_t >= 1.2 {
                self.flow_t = 0.0;
                self.step_flow(audio, pulse);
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
                let (x, z) = (ox + c as f32 * cell, oz + r as f32 * cell);
                let (kind, fill) = self.cells[r * COLS + c];
                let bc = if (c, r) == (self.cx, self.cy) {
                    [0.24, 0.94, 0.98, 1.0]
                } else {
                    [0.12, 0.16, 0.24, 1.0]
                };
                ctx.draw(
                    MeshId::Tile,
                    Mat4::translate(x, 0.0, z).matmul(Mat4::scale(1.45, 0.18, 1.45)),
                    bc,
                    [0.3, 0.65, 0.12, 0.0],
                )?;
                let m = mask(kind);
                if m == 0 {
                    continue;
                }
                let pc = match (kind, fill > 0) {
                    (8, _) => [0.98, 0.72, 0.22, 1.0],
                    (_, true) => [0.24, 0.96, 0.78, 1.0],
                    _ => [0.64, 0.72, 0.88, 1.0],
                };
                ctx.draw(
                    MeshId::Core,
                    Mat4::translate(x, 0.34, z).matmul(Mat4::scale(0.44, 0.26, 0.44)),
                    pc,
                    [0.6, 0.3, 0.9, 0.0],
                )?;
                for (bit, dx, dz, sx, sz) in [
                    (N, 0.0, -0.45, 0.28, 0.72),
                    (S, 0.0, 0.45, 0.28, 0.72),
                    (W, -0.45, 0.0, 0.72, 0.28),
                    (E, 0.45, 0.0, 0.72, 0.28),
                ] {
                    if (m & bit) != 0 {
                        ctx.draw(
                            MeshId::Beam,
                            Mat4::translate(x + dx, 0.34, z + dz).matmul(Mat4::scale(sx, 0.22, sz)),
                            pc,
                            [0.7, 0.25, 1.0, 0.0],
                        )?;
                    }
                }
            }
        }
        if self.aegis_t > 0.0 {
            ctx.draw(
                MeshId::Ring,
                Mat4::translate(ox + self.fx as f32 * cell, 0.48, oz + self.fy as f32 * cell)
                    .matmul(Mat4::scale(1.6, 1.6, 1.6)),
                [0.24, 0.94, 0.98, 1.0],
                [0.9, 0.15, 1.3, 0.0],
            )?;
        }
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
                format!("{}/{}", self.filled, self.quota),
                format!("{}", self.placed),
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
                "Summit Pipe | Flow {}/{} | Placed {} | Score {}",
                self.filled, self.quota, self.placed, self.score
            ),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn summit_pipe_initializes_places_aegis_and_fork_undos() {
        let mut g = PipeGame::new(20270102);
        let (mut aud, mut pulse) = (Vec::new(), 0.0);
        let inp = |act| FrameInput {
            act,
            direct_pad: 255,
            held: 0,
            cvd: false,
            dt: 1.0 / 60.0,
        };
        assert_eq!((g.placed, g.filled), (0, 0));
        g.tick(inp(IN_ACT_1), &mut aud, &mut pulse);
        assert_eq!(g.placed, 1);
        g.tick(inp(IN_ACT_3), &mut aud, &mut pulse);
        assert!(g.aegis_t > 0.0);
        g.tick(inp(IN_ACT_U), &mut aud, &mut pulse);
        assert!(g.undo_used && g.placed == 0 && g.aegis_t == 0.0);
    }
}
