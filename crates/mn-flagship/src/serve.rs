//! `Summit Serve` — 3D Neon Serve parallel-counter synth-bar arcade for Mandrh OS.

use crate::math::Mat4;
use crate::protocol::{
    AudioCue, HELD_LEFT, HELD_RIGHT, IN_ACT_1, IN_ACT_2, IN_ACT_3, IN_ACT_LEFT, IN_ACT_RIGHT,
    IN_ACT_SPACE, IN_ACT_U, MeshId,
};
use crate::{DrawCtx, FrameInput, HudOut};

const MAX_SHIFT: u8 = 3;
const LANES: usize = 4;
const LANE_Z: [f32; LANES] = [-3.6, -1.2, 1.2, 3.6];
const EXIT_X: f32 = -6.8;
const TAP_X: f32 = 6.4;

#[derive(Clone, Copy)]
struct Mug {
    lane: usize,
    x: f32,
    vx: f32,
    full: bool,
}

#[derive(Clone, Copy)]
struct Patron {
    lane: usize,
    x: f32,
    spd: f32,
    push_t: f32,
}

#[derive(Clone)]
struct Snap {
    score: u32,
    lives: i32,
    p_lane: usize,
    px: f32,
    served: u32,
    caught: u32,
    mugs: Vec<Mug>,
    patrons: Vec<Patron>,
}

/// Deterministic `Summit Serve` state.
pub struct ServeGame {
    shift: u8,
    score: u32,
    lives: i32,
    p_lane: usize,
    px: f32,
    served: u32,
    goal: u32,
    caught: u32,
    aegis_t: f32,
    aegis_ready: bool,
    undo_used: bool,
    snap: Option<Snap>,
    mugs: Vec<Mug>,
    patrons: Vec<Patron>,
    won: bool,
    over: bool,
    caption: &'static str,
    prev_act: u8,
}

impl ServeGame {
    pub fn new(_utc_day: u32) -> Self {
        let mut g = Self {
            shift: 1,
            score: 0,
            lives: 3,
            p_lane: 1,
            px: TAP_X - 0.5,
            served: 0,
            goal: 8,
            caught: 0,
            aegis_t: 0.0,
            aegis_ready: true,
            undo_used: false,
            snap: None,
            mugs: Vec::new(),
            patrons: Vec::new(),
            won: false,
            over: false,
            caption: "A/D slide, 2 switch bar, Space/1 pour mug, 3 Aegis Tap, U Fork-Undo.",
            prev_act: 0,
        };
        g.load_shift(1);
        g
    }

    pub fn lane_count(&self) -> usize {
        LANES
    }

    pub fn mug_count(&self) -> usize {
        self.mugs.len()
    }

    pub fn patron_count(&self) -> usize {
        self.patrons.len()
    }

    fn load_shift(&mut self, shift: u8) {
        self.shift = shift.min(MAX_SHIFT);
        self.p_lane = 1;
        self.px = TAP_X - 0.5;
        self.served = 0;
        self.goal = 8 + u32::from(self.shift - 1) * 4;
        self.aegis_t = 0.0;
        self.mugs.clear();
        self.patrons.clear();
        let count = 3 + usize::from(self.shift - 1);
        for i in 0..count {
            self.patrons.push(Patron {
                lane: i % LANES,
                x: EXIT_X + 0.6 + (i as f32) * 1.1,
                spd: 1.3 + f32::from(self.shift - 1) * 0.35 + (i as f32) * 0.1,
                push_t: 0.0,
            });
        }
    }

    fn save_snap(&mut self) {
        self.snap = Some(Snap {
            score: self.score,
            lives: self.lives,
            p_lane: self.p_lane,
            px: self.px,
            served: self.served,
            caught: self.caught,
            mugs: self.mugs.clone(),
            patrons: self.patrons.clone(),
        });
    }

    pub fn tick(&mut self, inp: FrameInput, aud: &mut Vec<u8>, pulse: &mut f32) {
        let edge = inp.act & !self.prev_act;
        self.prev_act = inp.act;
        let dt = inp.dt.clamp(0.0, 0.05);
        *pulse = (*pulse - dt * 2.0).max(0.0);
        if self.won || self.over {
            return;
        }

        if edge & IN_ACT_U != 0
            && !self.undo_used
            && let Some(sn) = self.snap.take()
        {
            self.undo_used = true;
            self.score = sn.score;
            self.lives = sn.lives;
            self.p_lane = sn.p_lane;
            self.px = sn.px;
            self.served = sn.served;
            self.caught = sn.caught;
            self.mugs = sn.mugs;
            self.patrons = sn.patrons;
            self.aegis_t = 0.0;
            self.caption = "Fork-Undo restored the pre-pour synth-bar snapshot.";
            crate::push_cue(aud, AudioCue::Upgrade);
            return;
        }

        if edge & IN_ACT_3 != 0 && self.aegis_ready {
            if self.snap.is_none() {
                self.save_snap();
            }
            self.aegis_ready = false;
            self.aegis_t = 3.0;
            for p in &mut self.patrons {
                p.x = (p.x - 2.6).max(EXIT_X);
                p.push_t = 0.6;
            }
            self.score += 120;
            self.caption = "Aegis Tap online! Patrons pushed back and empties auto-caught.";
            crate::push_cue(aud, AudioCue::WaveClear);
            *pulse = 1.0;
        }
        if self.aegis_t > 0.0 {
            self.aegis_t = (self.aegis_t - dt).max(0.0);
        }

        let steer = (if inp.held & HELD_RIGHT != 0 || edge & IN_ACT_RIGHT != 0 {
            1.0
        } else {
            0.0
        }) - (if inp.held & HELD_LEFT != 0 || edge & IN_ACT_LEFT != 0 {
            1.0
        } else {
            0.0
        });
        self.px = (self.px + steer * 7.2 * dt).clamp(EXIT_X + 1.8, TAP_X - 0.3);

        if edge & IN_ACT_2 != 0 {
            self.p_lane = (self.p_lane + 1) % LANES;
            crate::push_cue(aud, AudioCue::Build);
        }

        if edge & (IN_ACT_1 | IN_ACT_SPACE) != 0 && self.mugs.len() < 20 {
            if self.snap.is_none() {
                self.save_snap();
            }
            self.mugs.push(Mug {
                lane: self.p_lane,
                x: self.px - 0.5,
                vx: -11.5,
                full: true,
            });
            crate::push_cue(aud, AudioCue::FireRail);
        }

        let auto_catch = self.aegis_t > 0.0;
        let mut i = 0;
        let mut shattered = false;
        while i < self.mugs.len() {
            self.mugs[i].x += self.mugs[i].vx * dt;
            let m = self.mugs[i];
            if m.full {
                let mut hit = false;
                for p in &mut self.patrons {
                    if p.lane == m.lane && (p.x - m.x).abs() < 0.85 {
                        p.x = (p.x - 2.4).max(EXIT_X);
                        p.push_t = 0.4;
                        self.score += 100;
                        hit = true;
                        break;
                    }
                }
                if hit {
                    self.mugs[i].full = false;
                    self.mugs[i].vx = 4.6;
                    crate::push_cue(aud, AudioCue::Upgrade);
                    i += 1;
                    continue;
                }
                if m.x < EXIT_X - 0.5 {
                    self.mugs.swap_remove(i);
                    continue;
                }
            } else {
                let caught = m.lane == self.p_lane && (m.x - self.px).abs() < 1.1;
                if caught || (auto_catch && m.x >= TAP_X - 1.3) {
                    self.caught += 1;
                    self.score += 75;
                    crate::push_cue(aud, AudioCue::Build);
                    self.mugs.swap_remove(i);
                    continue;
                }
                if m.x > TAP_X + 0.3 {
                    shattered = true;
                    self.mugs.swap_remove(i);
                    continue;
                }
            }
            i += 1;
        }

        let mut breach = false;
        let mut p_idx = 0;
        while p_idx < self.patrons.len() {
            if self.patrons[p_idx].push_t > 0.0 {
                self.patrons[p_idx].push_t = (self.patrons[p_idx].push_t - dt).max(0.0);
            } else {
                self.patrons[p_idx].x += self.patrons[p_idx].spd * dt;
            }
            if self.patrons[p_idx].x <= EXIT_X {
                self.served += 1;
                self.score += 150;
                crate::push_cue(aud, AudioCue::Build);
                self.patrons.swap_remove(p_idx);
                continue;
            }
            if self.patrons[p_idx].x >= TAP_X - 0.4 {
                breach = true;
            }
            p_idx += 1;
        }
        if breach || shattered {
            self.lives -= 1;
            crate::push_cue(aud, AudioCue::CoreHit);
            if self.lives <= 0 {
                self.over = true;
                self.caption = "Bar overwhelmed! Press R to reopen Shift 1.";
            } else {
                self.mugs.clear();
                for p in &mut self.patrons {
                    p.x = (p.x - 3.2).max(EXIT_X + 0.3);
                }
                self.caption = if breach {
                    "Patron reached the tap! Counter reset."
                } else {
                    "Returning empty mug shattered!"
                };
            }
            return;
        }

        if self.patrons.len() < 3 && self.served + (self.patrons.len() as u32) < self.goal {
            let lane = ((self.score as usize) + self.patrons.len()) % LANES;
            self.patrons.push(Patron {
                lane,
                x: EXIT_X + 0.4,
                spd: 1.4 + f32::from(self.shift - 1) * 0.35,
                push_t: 0.0,
            });
        }

        if self.served >= self.goal {
            self.score += 400 + self.caught * 25;
            crate::push_cue(aud, AudioCue::Victory);
            if self.shift >= MAX_SHIFT {
                self.won = true;
                self.caption = "All 3 shifts cleared! Master tender victory.";
            } else {
                let next = self.shift + 1;
                self.load_shift(next);
                self.caption = "Shift cleared! Next rush started.";
            }
        }
    }

    pub fn render(&self, ctx: &mut DrawCtx<'_>) -> Result<HudOut, u32> {
        for &lz in &LANE_Z {
            ctx.draw(
                MeshId::Tile,
                Mat4::translate(-0.2, 0.0, lz).matmul(Mat4::scale(14.0, 0.42, 1.0)),
                [0.14, 0.12, 0.24, 1.0],
                [0.25, 0.55, 0.15, 0.0],
            )?;
            ctx.draw(
                MeshId::Core,
                Mat4::translate(TAP_X + 0.4, 0.85, lz).matmul(Mat4::scale(0.6, 1.2, 0.6)),
                [0.24, 0.90, 0.98, 1.0],
                [0.8, 0.2, 0.7, 0.0],
            )?;
        }
        for m in &self.mugs {
            let col = if m.full {
                [0.95, 0.72, 0.28, 1.0]
            } else {
                [0.24, 0.90, 0.98, 1.0]
            };
            ctx.draw(
                MeshId::Ball,
                Mat4::translate(m.x, 0.55, LANE_Z[m.lane]).matmul(Mat4::scale(0.38, 0.5, 0.38)),
                col,
                [0.85, 0.2, 1.0, 0.0],
            )?;
        }
        for p in &self.patrons {
            ctx.draw(
                MeshId::Enemy,
                Mat4::translate(p.x, 0.78, LANE_Z[p.lane]).matmul(Mat4::scale(0.65, 0.9, 0.65)),
                if p.push_t > 0.0 {
                    [0.24, 0.94, 0.98, 1.0]
                } else {
                    [0.98, 0.34, 0.42, 1.0]
                },
                [0.85, 0.25, 1.0, 0.0],
            )?;
        }
        if self.aegis_t > 0.0 {
            ctx.draw(
                MeshId::Ring,
                Mat4::translate(self.px, 0.75, LANE_Z[self.p_lane])
                    .matmul(Mat4::scale(1.5, 1.5, 1.5)),
                [0.24, 0.94, 0.98, 1.0],
                [0.9, 0.15, 1.3, 0.0],
            )?;
        }
        ctx.draw(
            MeshId::Craft,
            Mat4::translate(self.px, 0.78, LANE_Z[self.p_lane]).matmul(Mat4::scale(0.8, 0.9, 0.8)),
            if self.aegis_t > 0.0 {
                [0.92, 0.96, 1.0, 1.0]
            } else {
                [0.28, 0.95, 0.74, 1.0]
            },
            [0.9, 0.2, 1.1, 0.0],
        )?;
        Ok(HudOut {
            m: [
                format!("{}/{}", self.served, self.goal),
                format!("{}", self.caught),
                format!("{}", self.score),
                format!("S{}", self.shift),
                if self.aegis_ready { "READY" } else { "USED" }.to_owned(),
                if self.undo_used { "USED" } else { "READY" }.to_owned(),
                if self.won {
                    "WON"
                } else if self.over {
                    "OVER"
                } else {
                    "PLAY"
                }
                .to_owned(),
            ],
            grade: if self.won {
                "S"
            } else if self.score >= 500 {
                "A"
            } else {
                "B"
            },
            caption: self.caption.to_owned(),
            won: self.won,
            over: self.over,
            overdrive: self.aegis_t > 0.0,
            summary: format!(
                "Summit Serve | Served {}/{} | Score {}",
                self.served, self.goal, self.score
            ),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn idle() -> FrameInput {
        FrameInput {
            act: 0,
            direct_pad: 255,
            held: 0,
            cvd: false,
            dt: 1.0 / 60.0,
        }
    }

    #[test]
    fn summit_serve_initializes_pours_aegis_and_fork_undos() {
        let mut g = ServeGame::new(20270101);
        let (mut aud, mut pulse) = (Vec::new(), 0.0);
        assert_eq!(g.lane_count(), 4);
        assert!(g.patron_count() >= 3);
        let mut pour = idle();
        pour.act = IN_ACT_1;
        g.tick(pour, &mut aud, &mut pulse);
        assert_eq!(g.mug_count(), 1);
        let mut aegis = idle();
        aegis.act = IN_ACT_3;
        g.tick(aegis, &mut aud, &mut pulse);
        assert!(g.aegis_t > 0.0);
        let mut undo = idle();
        undo.act = IN_ACT_U;
        g.tick(undo, &mut aud, &mut pulse);
        assert!(g.undo_used);
        assert_eq!(g.mug_count(), 0);
        assert_eq!(g.aegis_t, 0.0);
    }
}
