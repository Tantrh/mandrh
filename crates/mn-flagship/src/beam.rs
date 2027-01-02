//! `Summit Beam` — 3D Neon Beam 6x6 laser-mirror routing puzzle for Mandrh OS.

use crate::math::Mat4;
use crate::protocol::{
    AudioCue, IN_ACT_1, IN_ACT_2, IN_ACT_3, IN_ACT_LEFT, IN_ACT_RIGHT, IN_ACT_SPACE, IN_ACT_U,
    MeshId,
};
use crate::{DrawCtx, FrameInput, HudOut};

const GRID: usize = 6;
const MAX_STEPS: usize = 36;
const MAX_STAGE: u8 = 2;
const SLASH: u8 = 1;
const BACK: u8 = 2;

#[derive(Clone, Copy)]
struct Mirror {
    x: usize,
    y: usize,
    target: u8,
    orient: u8,
}

#[derive(Clone)]
struct Snap(Vec<u8>, usize, usize, u32, u32);

/// Deterministic `Summit Beam` state.
pub struct BeamGame {
    stage: u8,
    score: u32,
    moves: u32,
    par: u32,
    cx: usize,
    cy: usize,
    ey: usize,
    target: (usize, usize),
    blockers: Vec<(usize, usize)>,
    mirrors: Vec<Mirror>,
    path: Vec<(usize, usize, u8)>,
    hit: bool,
    aegis_t: f32,
    aegis_ready: bool,
    undo_used: bool,
    snap: Option<Snap>,
    won: bool,
    caption: &'static str,
    prev_act: u8,
}

impl BeamGame {
    pub fn new(_utc_day: u32) -> Self {
        let mut g = Self {
            stage: 1,
            score: 0,
            moves: 0,
            par: 2,
            cx: 3,
            cy: 1,
            ey: 1,
            target: (5, 4),
            blockers: Vec::new(),
            mirrors: Vec::new(),
            path: Vec::new(),
            hit: false,
            aegis_t: 0.0,
            aegis_ready: true,
            undo_used: false,
            snap: None,
            won: false,
            caption: "A/D X, 2 Y, Space/1 flip mirror, 3 Aegis Align, U Fork-Undo.",
            prev_act: 0,
        };
        g.load_stage(1);
        g
    }

    fn trace(&mut self) {
        self.path.clear();
        self.hit = false;
        let (mut x, mut y, mut dir) = (0usize, self.ey, 0u8);
        for _ in 0..MAX_STEPS {
            self.path.push((x, y, dir));
            if (x, y) == self.target {
                self.hit = true;
                break;
            }
            if self.blockers.contains(&(x, y)) {
                break;
            }
            if let Some(m) = self.mirrors.iter().find(|m| m.x == x && m.y == y) {
                dir = if m.orient == SLASH { dir ^ 3 } else { dir ^ 1 };
            }
            let (dx, dy): (isize, isize) = match dir {
                0 => (1, 0),
                1 => (0, 1),
                2 => (-1, 0),
                _ => (0, -1),
            };
            let (Some(nx), Some(ny)) = (x.checked_add_signed(dx), y.checked_add_signed(dy)) else {
                break;
            };
            if nx >= GRID || ny >= GRID {
                break;
            }
            (x, y) = (nx, ny);
        }
    }

    fn load_stage(&mut self, stage: u8) {
        self.stage = stage;
        if stage == 1 {
            (self.ey, self.target, self.par) = (1, (5, 4), 2);
            self.blockers = vec![(4, 1)];
            self.mirrors = vec![
                Mirror {
                    x: 3,
                    y: 1,
                    target: BACK,
                    orient: SLASH,
                },
                Mirror {
                    x: 3,
                    y: 4,
                    target: BACK,
                    orient: SLASH,
                },
            ];
        } else {
            (self.ey, self.target, self.par) = (4, (5, 3), 3);
            self.blockers = vec![(3, 4), (5, 1)];
            self.mirrors = vec![
                Mirror {
                    x: 2,
                    y: 4,
                    target: SLASH,
                    orient: BACK,
                },
                Mirror {
                    x: 2,
                    y: 1,
                    target: SLASH,
                    orient: BACK,
                },
                Mirror {
                    x: 4,
                    y: 1,
                    target: BACK,
                    orient: SLASH,
                },
                Mirror {
                    x: 4,
                    y: 3,
                    target: BACK,
                    orient: BACK,
                },
            ];
        }
        (self.cx, self.cy) = self.mirrors.first().map_or((0, 0), |m| (m.x, m.y));
        (self.moves, self.aegis_t, self.aegis_ready) = (0, 0.0, true);
        (self.undo_used, self.snap, self.won) = (false, None, false);
        self.trace();
    }

    fn aligned(&self) -> usize {
        self.mirrors.iter().filter(|m| m.orient == m.target).count()
    }

    fn save_snap(&mut self) {
        let orients = self.mirrors.iter().map(|m| m.orient).collect();
        self.snap = Some(Snap(orients, self.cx, self.cy, self.moves, self.score));
    }

    pub fn tick(&mut self, inp: FrameInput, audio: &mut Vec<u8>, pulse: &mut f32) {
        if self.won {
            self.prev_act = inp.act;
            return;
        }
        let fresh = inp.act & !self.prev_act;
        self.prev_act = inp.act;
        if (fresh & IN_ACT_LEFT) != 0 {
            self.cx = self.cx.saturating_sub(1);
        }
        if (fresh & IN_ACT_RIGHT) != 0 {
            self.cx = (self.cx + 1).min(GRID - 1);
        }
        if (fresh & IN_ACT_2) != 0 {
            self.cy = (self.cy + 1) % GRID;
        }
        if (fresh & (IN_ACT_1 | IN_ACT_SPACE)) != 0
            && let Some(idx) = self
                .mirrors
                .iter()
                .position(|m| m.x == self.cx && m.y == self.cy)
        {
            if self.snap.is_none() {
                self.save_snap();
            }
            let cur = self.mirrors[idx].orient;
            self.mirrors[idx].orient = if cur == SLASH { BACK } else { SLASH };
            self.moves += 1;
            self.score += 15;
            self.trace();
            crate::push_cue(audio, AudioCue::FirePcr);
        }
        if (fresh & IN_ACT_3) != 0 && self.aegis_ready {
            if self.snap.is_none() {
                self.save_snap();
            }
            if let Some(m) = self.mirrors.iter_mut().find(|m| m.orient != m.target) {
                m.orient = m.target;
            }
            (self.aegis_ready, self.aegis_t, *pulse) = (false, 3.0, 0.9);
            self.score += 100;
            self.trace();
            self.caption = "Aegis Align locked one mirror onto the beam.";
            crate::push_cue(audio, AudioCue::Upgrade);
        }
        if (fresh & IN_ACT_U) != 0
            && !self.undo_used
            && let Some(Snap(orients, cx, cy, mv, sc)) = self.snap.take()
        {
            for (m, o) in self.mirrors.iter_mut().zip(orients) {
                m.orient = o;
            }
            (self.cx, self.cy, self.moves, self.score) = (cx, cy, mv, sc);
            (self.aegis_t, self.aegis_ready, self.undo_used) = (0.0, true, true);
            self.trace();
            self.caption = "Fork-Undo restored prior optical bench.";
            crate::push_cue(audio, AudioCue::WaveClear);
        }
        self.aegis_t = (self.aegis_t - inp.dt).max(0.0);
        if self.hit {
            self.score += 400 + self.par.saturating_sub(self.moves) * 50;
            if self.stage < MAX_STAGE {
                self.load_stage(self.stage + 1);
                self.caption = "Receptor locked. Next optical bench.";
                crate::push_cue(audio, AudioCue::WaveClear);
            } else {
                self.won = true;
                self.caption = "All benches aligned. Summit Beam won.";
                crate::push_cue(audio, AudioCue::Victory);
            }
        }
    }

    pub fn render(&self, ctx: &mut DrawCtx<'_>) -> Result<HudOut, u32> {
        let (cell, half) = (1.7_f32, -((GRID - 1) as f32) * 0.85);
        ctx.draw(
            MeshId::Tile,
            Mat4::translate(0.0, -0.18, 0.0).matmul(Mat4::scale(11.4, 0.32, 11.4)),
            [0.08, 0.11, 0.18, 1.0],
            [0.2, 0.5, 0.1, 0.0],
        )?;
        ctx.draw(
            MeshId::Ball,
            Mat4::translate(half, 0.55, half + self.ey as f32 * cell)
                .matmul(Mat4::scale(0.55, 0.55, 0.55)),
            [0.98, 0.78, 0.24, 1.0],
            [0.85, 0.2, 1.2, 0.0],
        )?;
        ctx.draw(
            MeshId::Core,
            Mat4::translate(
                half + self.target.0 as f32 * cell,
                0.55,
                half + self.target.1 as f32 * cell,
            )
            .matmul(Mat4::scale(0.85, 0.85, 0.85)),
            if self.hit {
                [0.22, 0.96, 0.72, 1.0]
            } else {
                [0.24, 0.78, 0.98, 1.0]
            },
            [0.85, 0.2, 1.2, 0.0],
        )?;
        for &(x, y, dir) in &self.path {
            let (wx, wz) = (half + x as f32 * cell, half + y as f32 * cell);
            let (sx, sz) = if dir == 0 || dir == 2 {
                (1.6, 0.2)
            } else {
                (0.2, 1.6)
            };
            ctx.draw(
                MeshId::Core,
                Mat4::translate(wx, 0.42, wz).matmul(Mat4::scale(sx, 0.16, sz)),
                [0.24, 0.96, 0.88, 1.0],
                [0.9, 0.15, 1.25, 0.0],
            )?;
        }
        for m in &self.mirrors {
            let (wx, wz) = (half + m.x as f32 * cell, half + m.y as f32 * cell);
            let col = if m.orient == m.target {
                [0.22, 0.96, 0.72, 1.0]
            } else {
                [0.98, 0.82, 0.24, 1.0]
            };
            ctx.draw(
                MeshId::Core,
                Mat4::translate(wx, 0.62, wz).matmul(Mat4::scale(0.75, 0.62, 0.75)),
                col,
                [0.75, 0.2, 1.1, 0.0],
            )?;
        }
        ctx.draw(
            MeshId::Ring,
            Mat4::translate(
                half + self.cx as f32 * cell,
                0.82,
                half + self.cy as f32 * cell,
            )
            .matmul(Mat4::scale(0.95, 0.3, 0.95)),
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
                format!("{}/{}", self.aligned(), self.mirrors.len()),
                format!("{}/{}", self.moves, self.par),
                format!("{}", self.score),
                format!("B{}", self.stage),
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
                "Summit Beam | Aligned {}/{} | Moves {}/{} | Score {}",
                self.aligned(),
                self.mirrors.len(),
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
    fn summit_beam_initializes_flips_aegis_and_fork_undos() {
        let mut g = BeamGame::new(20270102);
        let (mut aud, mut pulse) = (Vec::new(), 0.0);
        let inp = |act| FrameInput {
            act,
            direct_pad: 255,
            held: 0,
            cvd: false,
            dt: 1.0 / 60.0,
        };
        assert_eq!((g.aligned(), g.moves, g.par), (0, 0, 2));
        g.tick(inp(IN_ACT_1), &mut aud, &mut pulse);
        assert_eq!((g.aligned(), g.moves), (1, 1));
        g.tick(inp(IN_ACT_U), &mut aud, &mut pulse);
        assert!(g.undo_used && g.aligned() == 0 && g.moves == 0);
        g.tick(inp(IN_ACT_3), &mut aud, &mut pulse);
        assert!(g.aegis_t > 0.0 && g.aligned() == 1);
    }
}
