//! `Summit Chef` — 3D Neon Chef slab-cascade kitchen platformer for Mandrh OS.

use crate::math::Mat4;
use crate::protocol::{
    AudioCue, HELD_LEFT, HELD_RIGHT, IN_ACT_1, IN_ACT_2, IN_ACT_3, IN_ACT_LEFT, IN_ACT_RIGHT,
    IN_ACT_SPACE, IN_ACT_U, MeshId,
};
use crate::{DrawCtx, FrameInput, HudOut};

const MAX_SERVICE: u8 = 3;
const FLOORS: usize = 4;
const COLS: usize = 3;
const COL_X: [f32; COLS] = [-4.2, 0.0, 4.2];
const LADDER_X: [f32; 4] = [-6.2, -2.1, 2.1, 6.2];
const FLOOR_Y: [f32; FLOORS] = [0.0, 1.9, 3.8, 5.7];

#[derive(Clone, Copy)]
struct Slab {
    col: usize,
    floor: u8,
    layer: u8,
    segs: [bool; 3],
    seated: bool,
}

#[derive(Clone, Copy)]
struct Drone {
    x: f32,
    floor: usize,
    stun_t: f32,
}

#[derive(Clone)]
struct Snap {
    score: u32,
    lives: i32,
    px: f32,
    p_floor: usize,
    pepper: u32,
    slabs: Vec<Slab>,
    drones: Vec<Drone>,
}

/// Deterministic `Summit Chef` state.
pub struct ChefGame {
    service: u8,
    score: u32,
    lives: i32,
    px: f32,
    p_floor: usize,
    pepper: u32,
    aegis_t: f32,
    aegis_ready: bool,
    undo_used: bool,
    snap: Option<Snap>,
    slabs: Vec<Slab>,
    drones: Vec<Drone>,
    won: bool,
    over: bool,
    caption: &'static str,
    prev_act: u8,
}

impl ChefGame {
    pub fn new(_utc_day: u32) -> Self {
        let mut g = Self {
            service: 1,
            score: 0,
            lives: 3,
            px: 0.0,
            p_floor: 0,
            pepper: 4,
            aegis_t: 0.0,
            aegis_ready: true,
            undo_used: false,
            snap: None,
            slabs: Vec::new(),
            drones: Vec::new(),
            won: false,
            over: false,
            caption: "A/D walk, 2 climb ladder, Space/1 pepper cloud, 3 Aegis Pepper, U Fork-Undo.",
            prev_act: 0,
        };
        g.load_service(1);
        g
    }

    pub fn slab_count(&self) -> usize {
        self.slabs.len()
    }

    pub fn seated_count(&self) -> usize {
        self.slabs.iter().filter(|s| s.seated).count()
    }

    #[cfg(test)]
    fn pepper_charges(&self) -> u32 {
        self.pepper
    }

    fn load_service(&mut self, service: u8) {
        self.service = service.min(MAX_SERVICE);
        self.px = 0.0;
        self.p_floor = 0;
        self.pepper = 4;
        self.aegis_t = 0.0;
        self.slabs.clear();
        self.drones.clear();
        for col in 0..COLS {
            for layer in 0..4u8 {
                self.slabs.push(Slab {
                    col,
                    floor: layer,
                    layer,
                    segs: [false; 3],
                    seated: false,
                });
            }
        }
        let n_drones = 2 + usize::from(self.service - 1);
        for i in 0..n_drones {
            self.drones.push(Drone {
                x: if i % 2 == 0 { -5.8 } else { 5.8 },
                floor: (i + 1) % FLOORS,
                stun_t: 0.0,
            });
        }
    }

    fn save_snap(&mut self) {
        self.snap = Some(Snap {
            score: self.score,
            lives: self.lives,
            px: self.px,
            p_floor: self.p_floor,
            pepper: self.pepper,
            slabs: self.slabs.clone(),
            drones: self.drones.clone(),
        });
    }

    fn drop_slab_at(&mut self, idx: usize, aud: &mut Vec<u8>) {
        let col = self.slabs[idx].col;
        let from_floor = self.slabs[idx].floor;
        self.slabs[idx].segs = [false; 3];
        if from_floor == 0 {
            self.slabs[idx].seated = true;
            self.score += 120;
            crate::push_cue(aud, AudioCue::Build);
            return;
        }
        let next_floor = from_floor - 1;
        self.slabs[idx].floor = next_floor;
        self.score += 100;
        for d in &mut self.drones {
            if (d.x - COL_X[col]).abs() < 1.8
                && d.floor <= usize::from(from_floor)
                && d.floor >= usize::from(next_floor)
            {
                d.stun_t = 3.0;
                d.floor = (d.floor + 2) % FLOORS;
                self.score += 250;
            }
        }
        crate::push_cue(aud, AudioCue::Upgrade);
        if let Some(b_idx) = self
            .slabs
            .iter()
            .position(|s| !s.seated && s.col == col && s.floor == next_floor)
            && b_idx != idx
        {
            self.drop_slab_at(b_idx, aud);
        }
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
            self.px = sn.px;
            self.p_floor = sn.p_floor;
            self.pepper = sn.pepper;
            self.slabs = sn.slabs;
            self.drones = sn.drones;
            self.aegis_t = 0.0;
            self.caption = "Fork-Undo restored the pre-pepper kitchen snapshot.";
            crate::push_cue(aud, AudioCue::Upgrade);
            return;
        }

        if edge & IN_ACT_3 != 0 && self.aegis_ready {
            if self.snap.is_none() {
                self.save_snap();
            }
            self.aegis_ready = false;
            self.aegis_t = 3.0;
            for d in &mut self.drones {
                d.stun_t = 3.0;
            }
            if let Some(idx) = self
                .slabs
                .iter()
                .enumerate()
                .filter(|(_, s)| !s.seated)
                .max_by_key(|(_, s)| s.floor)
                .map(|(i, _)| i)
            {
                self.drop_slab_at(idx, aud);
            }
            self.caption = "Aegis Pepper online! Drones stunned and top slab dropped.";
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
        self.px = (self.px + steer * 5.6 * dt).clamp(-6.8, 6.8);

        if edge & IN_ACT_2 != 0 && LADDER_X.iter().any(|&lx| (self.px - lx).abs() < 1.1) {
            self.p_floor = (self.p_floor + 1) % FLOORS;
            crate::push_cue(aud, AudioCue::Build);
        }

        if edge & (IN_ACT_1 | IN_ACT_SPACE) != 0 && self.pepper > 0 {
            if self.snap.is_none() {
                self.save_snap();
            }
            self.pepper -= 1;
            for d in &mut self.drones {
                if d.floor == self.p_floor && (d.x - self.px).abs() <= 2.8 {
                    d.stun_t = 2.5;
                    self.score += 75;
                }
            }
            crate::push_cue(aud, AudioCue::FireRail);
        }

        let mut to_drop = Vec::new();
        for (i, s) in self.slabs.iter_mut().enumerate() {
            if s.seated || usize::from(s.floor) != self.p_floor {
                continue;
            }
            let rel = self.px - COL_X[s.col];
            if rel.abs() <= 1.4 {
                let seg = if rel < -0.45 {
                    0
                } else if rel > 0.45 {
                    2
                } else {
                    1
                };
                if !s.segs[seg] {
                    s.segs[seg] = true;
                    self.score += 15;
                    if s.segs.iter().all(|&b| b) {
                        to_drop.push(i);
                    }
                }
            }
        }
        for idx in to_drop {
            self.drop_slab_at(idx, aud);
        }

        let d_spd = 2.0 + f32::from(self.service - 1) * 0.45;
        let mut hit = false;
        for d in &mut self.drones {
            if d.stun_t > 0.0 {
                d.stun_t = (d.stun_t - dt).max(0.0);
                continue;
            }
            d.x = (d.x + (self.px - d.x).signum() * d_spd * dt).clamp(-6.8, 6.8);
            if self.aegis_t <= 0.0 && d.floor == self.p_floor && (d.x - self.px).abs() < 0.7 {
                hit = true;
            }
        }
        if hit {
            self.lives -= 1;
            crate::push_cue(aud, AudioCue::CoreHit);
            if self.lives <= 0 {
                self.over = true;
                self.caption = "Out of lives! Press R to reopen Service 1.";
            } else {
                self.px = 0.0;
                self.p_floor = 0;
                self.caption = "Caught by drone! Resetting to bottom girder.";
            }
        }

        if self.seated_count() == self.slabs.len() {
            self.score += 500 + self.pepper * 100;
            crate::push_cue(aud, AudioCue::Victory);
            if self.service >= MAX_SERVICE {
                self.won = true;
                self.caption = "All 3 burger stacks complete! Master chef victory.";
            } else {
                let next = self.service + 1;
                self.load_service(next);
                self.caption = "Service cleared! Entering next rush.";
            }
        }
    }

    pub fn render(&self, ctx: &mut DrawCtx<'_>) -> Result<HudOut, u32> {
        for &fy in &FLOOR_Y {
            ctx.draw(
                MeshId::Tile,
                Mat4::translate(0.0, fy, 0.0).matmul(Mat4::scale(14.5, 0.22, 1.8)),
                [0.14, 0.12, 0.24, 1.0],
                [0.25, 0.55, 0.15, 0.0],
            )?;
        }
        for &lx in &LADDER_X {
            ctx.draw(
                MeshId::Tile,
                Mat4::translate(lx, 2.85, -0.35).matmul(Mat4::scale(0.35, 5.8, 0.2)),
                [0.24, 0.90, 0.98, 1.0],
                [0.8, 0.2, 0.7, 0.0],
            )?;
        }
        for s in &self.slabs {
            let y = if s.seated {
                FLOOR_Y[0] - 0.8 + f32::from(s.layer) * 0.22
            } else {
                FLOOR_Y[usize::from(s.floor)] + 0.28
            };
            let col = if s.seated {
                [0.24, 0.94, 0.72, 1.0]
            } else if s.layer == 0 || s.layer == 3 {
                [0.95, 0.72, 0.28, 1.0]
            } else {
                [0.92, 0.34, 0.26, 1.0]
            };
            ctx.draw(
                MeshId::Tile,
                Mat4::translate(COL_X[s.col], y, 0.1).matmul(Mat4::scale(2.6, 0.28, 1.2)),
                col,
                [0.8, 0.25, 0.8, 0.0],
            )?;
        }
        for d in &self.drones {
            ctx.draw(
                MeshId::Enemy,
                Mat4::translate(d.x, FLOOR_Y[d.floor] + 0.65, 0.15)
                    .matmul(Mat4::scale(0.6, 0.6, 0.6)),
                if d.stun_t > 0.0 {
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
                Mat4::translate(self.px, FLOOR_Y[self.p_floor] + 0.65, 0.2)
                    .matmul(Mat4::scale(1.5, 1.5, 1.5)),
                [0.24, 0.94, 0.98, 1.0],
                [0.9, 0.15, 1.3, 0.0],
            )?;
        }
        ctx.draw(
            MeshId::Craft,
            Mat4::translate(self.px, FLOOR_Y[self.p_floor] + 0.65, 0.2)
                .matmul(Mat4::scale(0.8, 0.8, 0.8)),
            if self.aegis_t > 0.0 {
                [0.92, 0.96, 1.0, 1.0]
            } else {
                [0.28, 0.95, 0.74, 1.0]
            },
            [0.9, 0.2, 1.1, 0.0],
        )?;
        Ok(HudOut {
            m: [
                format!("{}/{}", self.seated_count(), self.slabs.len()),
                format!("{}", self.pepper),
                format!("{}", self.score),
                format!("S{}", self.service),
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
                "Summit Chef | Seated {}/{} | Score {}",
                self.seated_count(),
                self.slabs.len(),
                self.score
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
    fn summit_chef_initializes_peppers_aegis_and_fork_undos() {
        let mut g = ChefGame::new(20270101);
        let (mut aud, mut pulse) = (Vec::new(), 0.0);
        assert_eq!(g.slab_count(), 12);
        assert_eq!(g.pepper_charges(), 4);
        let mut pep = idle();
        pep.act = IN_ACT_1;
        g.tick(pep, &mut aud, &mut pulse);
        assert_eq!(g.pepper_charges(), 3);
        let mut aegis = idle();
        aegis.act = IN_ACT_3;
        g.tick(aegis, &mut aud, &mut pulse);
        assert!(g.aegis_t > 0.0);
        let mut undo = idle();
        undo.act = IN_ACT_U;
        g.tick(undo, &mut aud, &mut pulse);
        assert!(g.undo_used);
        assert_eq!(g.pepper_charges(), 4);
        assert_eq!(g.aegis_t, 0.0);
    }
}
