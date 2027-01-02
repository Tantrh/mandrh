//! `Summit Rally` — 3D Neon Rally maze-chase flag-rally arcade for Mandrh OS.

use crate::math::Mat4;
use crate::protocol::{
    AudioCue, HELD_LEFT, HELD_RIGHT, IN_ACT_1, IN_ACT_2, IN_ACT_3, IN_ACT_LEFT, IN_ACT_RIGHT,
    IN_ACT_SPACE, IN_ACT_U, MeshId,
};
use crate::{DrawCtx, FrameInput, HudOut};

const MAX_CIRCUIT: u8 = 3;
const HALF_W: f32 = 8.0;
const HALF_H: f32 = 5.6;
const SMOKE_COST: u32 = 8;

const BLOCKS: &[(f32, f32, f32, f32)] = &[
    (-4.2, -2.4, 2.0, 1.2),
    (4.2, -2.4, 2.0, 1.2),
    (-4.2, 2.4, 2.0, 1.2),
    (4.2, 2.4, 2.0, 1.2),
    (0.0, 0.0, 2.2, 1.1),
];

#[derive(Clone, Copy)]
struct Flag {
    x: f32,
    z: f32,
    special: bool,
    taken: bool,
}

#[derive(Clone, Copy)]
struct Smoke {
    x: f32,
    z: f32,
    ttl: f32,
}

#[derive(Clone, Copy)]
struct Chaser {
    x: f32,
    z: f32,
    stun_t: f32,
}

#[derive(Clone)]
struct Snap {
    score: u32,
    lives: i32,
    px: f32,
    pz: f32,
    fuel: f32,
    stuns: u32,
    special_mul: bool,
    flags: Vec<Flag>,
    smokes: Vec<Smoke>,
    chasers: Vec<Chaser>,
}

/// Deterministic `Summit Rally` state.
pub struct RallyGame {
    circuit: u8,
    score: u32,
    lives: i32,
    px: f32,
    pz: f32,
    dir: u8, // 0=E, 1=S, 2=W, 3=N
    fuel: f32,
    special_mul: bool,
    stuns: u32,
    aegis_t: f32,
    aegis_ready: bool,
    undo_used: bool,
    snap: Option<Snap>,
    flags: Vec<Flag>,
    smokes: Vec<Smoke>,
    chasers: Vec<Chaser>,
    won: bool,
    over: bool,
    caption: &'static str,
    prev_act: u8,
}

impl RallyGame {
    pub fn new(_utc_day: u32) -> Self {
        let mut g = Self {
            circuit: 1,
            score: 0,
            lives: 3,
            px: 0.0,
            pz: 4.2,
            dir: 0,
            fuel: 100.0,
            special_mul: false,
            stuns: 0,
            aegis_t: 0.0,
            aegis_ready: true,
            undo_used: false,
            snap: None,
            flags: Vec::new(),
            smokes: Vec::new(),
            chasers: Vec::new(),
            won: false,
            over: false,
            caption: "A/D steer, 2 turn, Space/1 smoke screen, 3 Aegis Smoke, U Fork-Undo.",
            prev_act: 0,
        };
        g.load_circuit(1);
        g
    }

    pub fn flag_count(&self) -> usize {
        self.flags.len()
    }

    pub fn collected_count(&self) -> usize {
        self.flags.iter().filter(|f| f.taken).count()
    }

    pub fn fuel_level(&self) -> u32 {
        self.fuel.clamp(0.0, 100.0) as u32
    }

    pub fn smoke_count(&self) -> usize {
        self.smokes.len()
    }

    fn load_circuit(&mut self, circuit: u8) {
        self.circuit = circuit.min(MAX_CIRCUIT);
        self.px = 0.0;
        self.pz = 4.2;
        self.dir = 0;
        self.fuel = 100.0;
        self.special_mul = false;
        self.aegis_t = 0.0;
        self.flags.clear();
        self.smokes.clear();
        self.chasers.clear();
        let spots: &[(f32, f32)] = &[
            (-6.8, -4.4),
            (0.0, -4.5),
            (6.8, -4.4),
            (-6.8, 0.0),
            (6.8, 0.0),
            (-6.8, 4.4),
            (6.8, 4.4),
            (-2.0, -2.4),
            (2.0, 2.4),
        ];
        let total = (7 + usize::from(self.circuit)).min(spots.len());
        for (i, &(x, z)) in spots.iter().take(total).enumerate() {
            self.flags.push(Flag {
                x,
                z,
                special: i == 0,
                taken: false,
            });
        }
        let count = 2 + usize::from(self.circuit - 1);
        for i in 0..count {
            self.chasers.push(Chaser {
                x: if i % 2 == 0 { -6.0 } else { 6.0 },
                z: if i < 2 { -4.4 } else { 4.4 },
                stun_t: 0.0,
            });
        }
    }

    fn hits_block(x: f32, z: f32, pad: f32) -> bool {
        BLOCKS.iter().any(|&(bx, bz, bw, bd)| {
            (x - bx).abs() < bw * 0.5 + pad && (z - bz).abs() < bd * 0.5 + pad
        })
    }

    fn save_snap(&mut self) {
        self.snap = Some(Snap {
            score: self.score,
            lives: self.lives,
            px: self.px,
            pz: self.pz,
            fuel: self.fuel,
            stuns: self.stuns,
            special_mul: self.special_mul,
            flags: self.flags.clone(),
            smokes: self.smokes.clone(),
            chasers: self.chasers.clone(),
        });
    }

    fn dir_vec(dir: u8) -> (f32, f32) {
        match dir % 4 {
            0 => (1.0, 0.0),
            1 => (0.0, 1.0),
            2 => (-1.0, 0.0),
            _ => (0.0, -1.0),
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
            self.pz = sn.pz;
            self.fuel = sn.fuel;
            self.stuns = sn.stuns;
            self.special_mul = sn.special_mul;
            self.flags = sn.flags;
            self.smokes = sn.smokes;
            self.chasers = sn.chasers;
            self.aegis_t = 0.0;
            self.caption = "Fork-Undo restored the pre-smoke circuit snapshot.";
            crate::push_cue(aud, AudioCue::Upgrade);
            return;
        }

        if edge & IN_ACT_3 != 0 && self.aegis_ready {
            if self.snap.is_none() {
                self.save_snap();
            }
            self.aegis_ready = false;
            self.aegis_t = 3.0;
            self.fuel = (self.fuel + 20.0).min(100.0);
            for c in &mut self.chasers {
                c.stun_t = 3.0;
            }
            self.score += 120;
            self.caption = "Aegis Smoke online! Chasers stunned and fuel topped up.";
            crate::push_cue(aud, AudioCue::WaveClear);
            *pulse = 1.0;
        }
        if self.aegis_t > 0.0 {
            self.aegis_t = (self.aegis_t - dt).max(0.0);
        }

        if edge & IN_ACT_2 != 0 {
            self.dir = (self.dir + 1) % 4;
            crate::push_cue(aud, AudioCue::Build);
        } else if inp.held & HELD_RIGHT != 0 || edge & IN_ACT_RIGHT != 0 {
            self.dir = 0;
        } else if inp.held & HELD_LEFT != 0 || edge & IN_ACT_LEFT != 0 {
            self.dir = 2;
        }

        let (vx, vz) = Self::dir_vec(self.dir);
        if edge & (IN_ACT_1 | IN_ACT_SPACE) != 0
            && self.fuel >= SMOKE_COST as f32
            && self.smokes.len() < 10
        {
            if self.snap.is_none() {
                self.save_snap();
            }
            self.fuel = (self.fuel - SMOKE_COST as f32).max(0.0);
            self.smokes.push(Smoke {
                x: (self.px - vx).clamp(-HALF_W + 0.6, HALF_W - 0.6),
                z: (self.pz - vz).clamp(-HALF_H + 0.6, HALF_H - 0.6),
                ttl: 3.2,
            });
            crate::push_cue(aud, AudioCue::FireRail);
        }

        let nx = (self.px + vx * 5.2 * dt).clamp(-HALF_W + 0.6, HALF_W - 0.6);
        let nz = (self.pz + vz * 5.2 * dt).clamp(-HALF_H + 0.6, HALF_H - 0.6);
        if !Self::hits_block(nx, self.pz, 0.45) {
            self.px = nx;
        }
        if !Self::hits_block(self.px, nz, 0.45) {
            self.pz = nz;
        }
        if self.aegis_t <= 0.0 {
            self.fuel = (self.fuel - dt * 2.0).max(0.0);
        }

        let mut picked = false;
        for f in &mut self.flags {
            if !f.taken && (f.x - self.px).hypot(f.z - self.pz) <= 1.15 {
                f.taken = true;
                if f.special {
                    self.special_mul = true;
                }
                self.score += if self.special_mul { 200 } else { 100 };
                self.fuel = (self.fuel + 10.0).min(100.0);
                picked = true;
            }
        }
        if picked {
            crate::push_cue(aud, AudioCue::Build);
        }

        let mut s_idx = 0;
        while s_idx < self.smokes.len() {
            self.smokes[s_idx].ttl -= dt;
            if self.smokes[s_idx].ttl <= 0.0 {
                self.smokes.swap_remove(s_idx);
                continue;
            }
            s_idx += 1;
        }

        let c_spd = 2.3 + f32::from(self.circuit - 1) * 0.4;
        let mut crashed = false;
        let mut stunned = false;
        for c in &mut self.chasers {
            if c.stun_t > 0.0 {
                c.stun_t = (c.stun_t - dt).max(0.0);
                continue;
            }
            if self
                .smokes
                .iter()
                .any(|s| (c.x - s.x).hypot(c.z - s.z) < 1.25)
            {
                c.stun_t = 2.5;
                self.stuns += 1;
                self.score += 200;
                stunned = true;
                continue;
            }
            let dx = self.px - c.x;
            let dz = self.pz - c.z;
            let dist = dx.hypot(dz).max(0.001);
            let cx = (c.x + (dx / dist) * c_spd * dt).clamp(-HALF_W + 0.6, HALF_W - 0.6);
            let cz = (c.z + (dz / dist) * c_spd * dt).clamp(-HALF_H + 0.6, HALF_H - 0.6);
            if !Self::hits_block(cx, c.z, 0.45) {
                c.x = cx;
            }
            if !Self::hits_block(c.x, cz, 0.45) {
                c.z = cz;
            }
            if self.aegis_t <= 0.0 && (c.x - self.px).hypot(c.z - self.pz) < 0.8 {
                crashed = true;
            }
        }
        if stunned {
            crate::push_cue(aud, AudioCue::Upgrade);
        }

        if self.fuel <= 0.0 || crashed {
            self.lives -= 1;
            crate::push_cue(aud, AudioCue::CoreHit);
            if self.lives <= 0 {
                self.over = true;
                self.caption = "Out of cars! Press R to restart Circuit 1.";
            } else {
                self.px = 0.0;
                self.pz = 4.2;
                self.fuel = 100.0;
                self.smokes.clear();
                self.caption = if crashed {
                    "Intercepted by chaser! Car reset."
                } else {
                    "Out of fuel! Circuit reset."
                };
            }
            return;
        }

        if self.collected_count() == self.flags.len() {
            self.score += 400 + self.fuel_level() * 10 + self.stuns * 50;
            crate::push_cue(aud, AudioCue::Victory);
            if self.circuit >= MAX_CIRCUIT {
                self.won = true;
                self.caption = "All 3 rally circuits cleared! Champion driver victory.";
            } else {
                let next = self.circuit + 1;
                self.load_circuit(next);
                self.caption = "Circuit cleared! Entering next stage.";
            }
        }
    }

    pub fn render(&self, ctx: &mut DrawCtx<'_>) -> Result<HudOut, u32> {
        ctx.draw(
            MeshId::Tile,
            Mat4::translate(0.0, -0.3, 0.0).matmul(Mat4::scale(
                HALF_W * 2.0 + 0.6,
                0.3,
                HALF_H * 2.0 + 0.6,
            )),
            [0.10, 0.12, 0.22, 1.0],
            [0.2, 0.5, 0.12, 0.0],
        )?;
        for &(bx, bz, bw, bd) in BLOCKS {
            ctx.draw(
                MeshId::Tile,
                Mat4::translate(bx, 0.4, bz).matmul(Mat4::scale(bw, 0.8, bd)),
                [0.24, 0.90, 0.98, 1.0],
                [0.75, 0.25, 0.7, 0.0],
            )?;
        }
        for f in &self.flags {
            if f.taken {
                continue;
            }
            let col = if f.special {
                [0.98, 0.82, 0.24, 1.0]
            } else {
                [0.28, 0.95, 0.74, 1.0]
            };
            ctx.draw(
                MeshId::Core,
                Mat4::translate(f.x, 0.58, f.z).matmul(Mat4::scale(0.45, 0.8, 0.45)),
                col,
                [0.85, 0.2, 1.0, 0.0],
            )?;
        }
        for s in &self.smokes {
            ctx.draw(
                MeshId::Ball,
                Mat4::translate(s.x, 0.5, s.z).matmul(Mat4::scale(0.95, 0.6, 0.95)),
                [0.82, 0.88, 0.96, 1.0],
                [0.6, 0.4, 0.9, 0.0],
            )?;
        }
        for c in &self.chasers {
            ctx.draw(
                MeshId::Enemy,
                Mat4::translate(c.x, 0.5, c.z).matmul(Mat4::scale(0.7, 0.55, 0.7)),
                if c.stun_t > 0.0 {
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
                Mat4::translate(self.px, 0.5, self.pz).matmul(Mat4::scale(1.5, 1.5, 1.5)),
                [0.24, 0.94, 0.98, 1.0],
                [0.9, 0.15, 1.3, 0.0],
            )?;
        }
        ctx.draw(
            MeshId::Craft,
            Mat4::translate(self.px, 0.52, self.pz).matmul(Mat4::scale(0.8, 0.55, 0.8)),
            if self.aegis_t > 0.0 {
                [0.92, 0.96, 1.0, 1.0]
            } else {
                [0.28, 0.95, 0.74, 1.0]
            },
            [0.9, 0.2, 1.1, 0.0],
        )?;
        Ok(HudOut {
            m: [
                format!("{}/{}", self.collected_count(), self.flags.len()),
                format!("{}%", self.fuel_level()),
                format!("{}", self.score),
                format!("C{}", self.circuit),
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
                "Summit Rally | Flags {}/{} | Fuel {}% | Score {}",
                self.collected_count(),
                self.flags.len(),
                self.fuel_level(),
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
    fn summit_rally_initializes_smokes_aegis_and_fork_undos() {
        let mut g = RallyGame::new(20270102);
        let (mut aud, mut pulse) = (Vec::new(), 0.0);
        assert!(g.flag_count() >= 8);
        assert_eq!(g.fuel_level(), 100);
        let mut smoke = idle();
        smoke.act = IN_ACT_1;
        g.tick(smoke, &mut aud, &mut pulse);
        assert_eq!(g.smoke_count(), 1);
        assert!(g.fuel_level() < 100);
        let mut aegis = idle();
        aegis.act = IN_ACT_3;
        g.tick(aegis, &mut aud, &mut pulse);
        assert!(g.aegis_t > 0.0);
        let mut undo = idle();
        undo.act = IN_ACT_U;
        g.tick(undo, &mut aud, &mut pulse);
        assert!(g.undo_used);
        assert_eq!(g.smoke_count(), 0);
        assert_eq!(g.fuel_level(), 100);
        assert_eq!(g.aegis_t, 0.0);
    }
}
