//! `Summit Meteor` — 3D Neon Vector Meteor Field for Mandrh OS.

use crate::math::Mat4;
use crate::protocol::{
    AudioCue, HELD_DOWN, HELD_LEFT, HELD_RIGHT, HELD_SPACE, HELD_UP, IN_ACT_3, IN_ACT_LEFT,
    IN_ACT_RIGHT, IN_ACT_SPACE, IN_ACT_U, MeshId,
};
use crate::{DrawCtx, FrameInput, HudOut};

const HALF_W: f32 = 8.4;
const HALF_H: f32 = 6.2;
const TURN_SPD: f32 = 3.5;
const THRUST: f32 = 9.2;
const MAX_SPD: f32 = 7.4;
const DRAG: f32 = 0.72;
const BOLT_SPD: f32 = 12.6;
const BOLT_TTL: f32 = 0.92;
const FIRE_CD: f32 = 0.16;
const MAX_ROCKS: usize = 24;
const MAX_BOLTS: usize = 10;

#[derive(Clone, Copy)]
struct Rock {
    x: f32,
    z: f32,
    vx: f32,
    vz: f32,
    tier: u8,
    spin: f32,
    angle: f32,
}

impl Rock {
    fn radius(self) -> f32 {
        match self.tier {
            3 => 0.92,
            2 => 0.58,
            _ => 0.34,
        }
    }
}

#[derive(Clone, Copy)]
struct Bolt {
    x: f32,
    z: f32,
    vx: f32,
    vz: f32,
    ttl: f32,
    hostile: bool,
}

#[derive(Clone, Copy)]
struct Saucer {
    x: f32,
    z: f32,
    vx: f32,
    fire_cd: f32,
    alive: bool,
}

#[derive(Clone, Copy)]
struct UndoSnap {
    rocks: [Rock; MAX_ROCKS],
    rock_len: usize,
    px: f32,
    pz: f32,
    pvx: f32,
    pvz: f32,
    yaw: f32,
    score: u32,
    lives: u8,
}

fn wrap(v: f32, half: f32) -> f32 {
    if v > half {
        v - half * 2.0
    } else if v < -half {
        v + half * 2.0
    } else {
        v
    }
}

pub struct MeteorGame {
    sector: u8,
    px: f32,
    pz: f32,
    pvx: f32,
    pvz: f32,
    yaw: f32,
    fire_cd: f32,
    rocks: Vec<Rock>,
    bolts: Vec<Bolt>,
    saucer: Saucer,
    saucer_cd: f32,
    score: u32,
    lives: u8,
    aegis_t: f32,
    aegis_cd: f32,
    shield_t: f32,
    undo_used: bool,
    snap: UndoSnap,
    rng: u64,
    won: bool,
    over: bool,
    caption: String,
}

impl MeteorGame {
    pub fn new(utc_day: u32) -> Self {
        let zero_rock = Rock {
            x: 0.0,
            z: 0.0,
            vx: 0.0,
            vz: 0.0,
            tier: 1,
            spin: 0.0,
            angle: 0.0,
        };
        let mut g = Self {
            sector: 1,
            px: 0.0,
            pz: 0.0,
            pvx: 0.0,
            pvz: 0.0,
            yaw: 0.0,
            fire_cd: 0.0,
            rocks: Vec::with_capacity(MAX_ROCKS),
            bolts: Vec::with_capacity(MAX_BOLTS + 4),
            saucer: Saucer {
                x: -HALF_W,
                z: 0.0,
                vx: 2.2,
                fire_cd: 1.8,
                alive: false,
            },
            saucer_cd: 9.0,
            score: 0,
            lives: 3,
            aegis_t: 0.0,
            aegis_cd: 0.0,
            shield_t: 1.2,
            undo_used: false,
            snap: UndoSnap {
                rocks: [zero_rock; MAX_ROCKS],
                rock_len: 0,
                px: 0.0,
                pz: 0.0,
                pvx: 0.0,
                pvz: 0.0,
                yaw: 0.0,
                score: 0,
                lives: 3,
            },
            rng: u64::from(utc_day).wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ 0x4D45_5445,
            won: false,
            over: false,
            caption: "A/D rotate, W thrust, S brake, Space fire, 3 Aegis, U Fork-Undo.".to_owned(),
        };
        g.load_sector(1);
        g
    }

    fn next_u32(&mut self) -> u32 {
        self.rng = self.rng.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.rng;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        ((z ^ (z >> 31)) >> 32) as u32
    }

    fn next_f32(&mut self) -> f32 {
        (self.next_u32() as f32) / (u32::MAX as f32)
    }

    fn load_sector(&mut self, sector: u8) {
        self.sector = sector;
        self.rocks.clear();
        self.bolts.clear();
        self.px = 0.0;
        self.pz = 0.0;
        self.pvx = 0.0;
        self.pvz = 0.0;
        self.yaw = 0.0;
        self.shield_t = 1.6;
        self.saucer.alive = false;
        self.saucer_cd = 8.0 - f32::from(sector - 1) * 1.4;
        let cnt = 3 + usize::from(sector);
        for i in 0..cnt {
            let ang = (i as f32) * (core::f32::consts::TAU / cnt as f32) + self.next_f32() * 0.5;
            let dist = 4.2 + self.next_f32() * 1.8;
            let spd = 1.15 + f32::from(sector - 1) * 0.25 + self.next_f32() * 0.65;
            let dir = self.next_f32() * core::f32::consts::TAU;
            let spin = (self.next_f32() - 0.5) * 2.2;
            self.rocks.push(Rock {
                x: wrap(ang.cos() * dist, HALF_W),
                z: wrap(ang.sin() * dist * 0.72, HALF_H),
                vx: dir.cos() * spd,
                vz: dir.sin() * spd,
                tier: 3,
                spin,
                angle: ang,
            });
        }
        self.save_snap();
    }

    fn save_snap(&mut self) {
        let len = self.rocks.len().min(MAX_ROCKS);
        for (i, r) in self.rocks.iter().take(len).enumerate() {
            self.snap.rocks[i] = *r;
        }
        self.snap.rock_len = len;
        self.snap.px = self.px;
        self.snap.pz = self.pz;
        self.snap.pvx = self.pvx;
        self.snap.pvz = self.pvz;
        self.snap.yaw = self.yaw;
        self.snap.score = self.score;
        self.snap.lives = self.lives;
    }

    fn hurt(&mut self, aud: &mut Vec<u8>, pulse: &mut f32) {
        if self.shield_t > 0.0 || self.aegis_t > 0.0 || self.won || self.over {
            return;
        }
        self.lives = self.lives.saturating_sub(1);
        self.shield_t = 2.1;
        self.px = 0.0;
        self.pz = 0.0;
        self.pvx = 0.0;
        self.pvz = 0.0;
        *pulse = 1.0;
        if self.lives == 0 {
            self.over = true;
            self.caption = "Hull breached! Press R to restart.".to_owned();
        } else {
            self.caption = "Impact! Emergency spawn shield active.".to_owned();
        }
        aud.push(AudioCue::CoreHit as u8);
    }

    fn fire_player(&mut self, aud: &mut Vec<u8>) {
        let active = self.bolts.iter().filter(|b| !b.hostile).count();
        if self.fire_cd > 0.0 || active >= MAX_BOLTS {
            return;
        }
        let fx = self.yaw.sin();
        let fz = -self.yaw.cos();
        self.bolts.push(Bolt {
            x: wrap(self.px + fx * 0.58, HALF_W),
            z: wrap(self.pz + fz * 0.58, HALF_H),
            vx: self.pvx * 0.25 + fx * BOLT_SPD,
            vz: self.pvz * 0.25 + fz * BOLT_SPD,
            ttl: BOLT_TTL,
            hostile: false,
        });
        self.fire_cd = FIRE_CD;
        aud.push(AudioCue::FireSpire as u8);
    }

    fn split_rock(&mut self, r: Rock, out: &mut Vec<Rock>) {
        if r.tier <= 1 || out.len() + self.rocks.len() >= MAX_ROCKS {
            return;
        }
        let nt = r.tier - 1;
        for sign in [-1.0_f32, 1.0_f32] {
            let base = r.vz.atan2(r.vx) + sign * (0.48 + self.next_f32() * 0.35);
            let spd = r.vx.hypot(r.vz) * 1.25 + 0.55;
            let spin = (self.next_f32() - 0.5) * 3.0;
            out.push(Rock {
                x: r.x,
                z: r.z,
                vx: base.cos() * spd,
                vz: base.sin() * spd,
                tier: nt,
                spin,
                angle: r.angle,
            });
        }
    }

    pub fn tick(&mut self, inp: FrameInput, aud: &mut Vec<u8>, pulse: &mut f32) {
        if self.won || self.over {
            return;
        }
        let dt = inp.dt.clamp(0.0, 0.05);
        self.fire_cd = (self.fire_cd - dt).max(0.0);
        self.aegis_t = (self.aegis_t - dt).max(0.0);
        self.aegis_cd = (self.aegis_cd - dt).max(0.0);
        self.shield_t = (self.shield_t - dt).max(0.0);

        if (inp.act & IN_ACT_U) != 0 && !self.undo_used {
            self.undo_used = true;
            self.rocks.clear();
            for i in 0..self.snap.rock_len {
                self.rocks.push(self.snap.rocks[i]);
            }
            self.bolts.clear();
            self.px = self.snap.px;
            self.pz = self.snap.pz;
            self.pvx = self.snap.pvx;
            self.pvz = self.snap.pvz;
            self.yaw = self.snap.yaw;
            self.score = self.snap.score;
            self.lives = self.snap.lives;
            self.saucer.alive = false;
            self.shield_t = 1.6;
            self.caption = "Fork-Undo restored sector checkpoint.".to_owned();
            aud.push(AudioCue::Upgrade as u8);
            return;
        }
        if (inp.act & IN_ACT_3) != 0 && self.aegis_cd <= 0.0 {
            self.aegis_t = 3.2;
            self.aegis_cd = 10.0;
            self.caption = "Aegis Hull Shield active (3.2s)!".to_owned();
            aud.push(AudioCue::Build as u8);
        }

        if (inp.held & HELD_LEFT) != 0 || (inp.act & IN_ACT_LEFT) != 0 {
            self.yaw -= TURN_SPD * dt;
        }
        if (inp.held & HELD_RIGHT) != 0 || (inp.act & IN_ACT_RIGHT) != 0 {
            self.yaw += TURN_SPD * dt;
        }
        if (inp.held & HELD_UP) != 0 {
            self.pvx += self.yaw.sin() * THRUST * dt;
            self.pvz -= self.yaw.cos() * THRUST * dt;
        }
        if (inp.held & HELD_DOWN) != 0 {
            let damp = (1.0 - 3.0 * dt).max(0.0);
            self.pvx *= damp;
            self.pvz *= damp;
        }
        let drag = (1.0 - DRAG * dt).max(0.0);
        self.pvx *= drag;
        self.pvz *= drag;
        let spd = self.pvx.hypot(self.pvz);
        if spd > MAX_SPD {
            let s = MAX_SPD / spd;
            self.pvx *= s;
            self.pvz *= s;
        }
        self.px = wrap(self.px + self.pvx * dt, HALF_W);
        self.pz = wrap(self.pz + self.pvz * dt, HALF_H);

        if (inp.act & IN_ACT_SPACE) != 0 || (inp.held & HELD_SPACE) != 0 {
            self.fire_player(aud);
        }

        for r in &mut self.rocks {
            r.x = wrap(r.x + r.vx * dt, HALF_W);
            r.z = wrap(r.z + r.vz * dt, HALF_H);
            r.angle += r.spin * dt;
        }

        if self.saucer.alive {
            self.saucer.x += self.saucer.vx * dt;
            self.saucer.fire_cd -= dt;
            if self.saucer.fire_cd <= 0.0 {
                let dx = self.px - self.saucer.x;
                let dz = self.pz - self.saucer.z;
                let lead_x = (self.pvx * 0.25).clamp(-1.8, 1.8);
                let lead_z = (self.pvz * 0.25).clamp(-1.8, 1.8);
                let tx = dx + lead_x;
                let tz = dz + lead_z;
                let d = tx.hypot(tz).max(0.01);
                self.bolts.push(Bolt {
                    x: self.saucer.x,
                    z: self.saucer.z,
                    vx: (tx / d) * 6.8,
                    vz: (tz / d) * 6.8,
                    ttl: 1.4,
                    hostile: true,
                });
                self.saucer.fire_cd = 1.9;
                aud.push(AudioCue::FireRail as u8);
            }
            if self.saucer.x.abs() > HALF_W + 1.0 {
                self.saucer.alive = false;
                self.saucer_cd = 9.0;
            }
        } else {
            self.saucer_cd -= dt;
            if self.saucer_cd <= 0.0 {
                let from_left = (self.next_u32() & 1) == 0;
                let z = (self.next_f32() * 2.0 - 1.0) * (HALF_H * 0.72);
                self.saucer = Saucer {
                    x: if from_left { -HALF_W } else { HALF_W },
                    z,
                    vx: if from_left { 2.4 } else { -2.4 },
                    fire_cd: 1.5,
                    alive: true,
                };
            }
        }

        let bolts = core::mem::take(&mut self.bolts);
        let mut spawned = Vec::new();
        for mut b in bolts {
            b.x = wrap(b.x + b.vx * dt, HALF_W);
            b.z = wrap(b.z + b.vz * dt, HALF_H);
            b.ttl -= dt;
            if b.ttl <= 0.0 {
                continue;
            }
            if b.hostile {
                if (b.x - self.px).hypot(b.z - self.pz) < 0.52 {
                    self.hurt(aud, pulse);
                    continue;
                }
                self.bolts.push(b);
                continue;
            }
            if self.saucer.alive && (b.x - self.saucer.x).hypot(b.z - self.saucer.z) < 0.75 {
                self.saucer.alive = false;
                self.saucer_cd = 10.0;
                self.score += 350;
                *pulse = 0.8;
                aud.push(AudioCue::WaveClear as u8);
                continue;
            }
            if let Some(idx) = self
                .rocks
                .iter()
                .position(|r| (b.x - r.x).hypot(b.z - r.z) < r.radius() + 0.16)
            {
                let hit = self.rocks.swap_remove(idx);
                self.score += match hit.tier {
                    3 => 50,
                    2 => 100,
                    _ => 150,
                };
                *pulse = 0.55;
                self.split_rock(hit, &mut spawned);
                aud.push(AudioCue::FirePcr as u8);
                continue;
            }
            self.bolts.push(b);
        }
        self.rocks.extend(spawned);

        let mut hit_ship = false;
        for r in &self.rocks {
            if (r.x - self.px).hypot(r.z - self.pz) < r.radius() + 0.36 {
                hit_ship = true;
                break;
            }
        }
        if self.saucer.alive && (self.saucer.x - self.px).hypot(self.saucer.z - self.pz) < 0.82 {
            hit_ship = true;
        }
        if hit_ship {
            self.hurt(aud, pulse);
        }

        if self.rocks.is_empty() && !self.saucer.alive {
            if self.sector >= 3 {
                self.won = true;
                self.score += 1_000;
                self.caption = "Victory! All 3 meteor sectors cleared.".to_owned();
                aud.push(AudioCue::Victory as u8);
            } else {
                self.score += 500;
                self.load_sector(self.sector + 1);
                self.caption = format!("Sector {} engaged!", self.sector);
                aud.push(AudioCue::WaveClear as u8);
            }
        }
    }

    pub fn render(&self, ctx: &mut DrawCtx<'_>) -> Result<HudOut, u32> {
        let eye = [
            ctx.cam_angle.sin() * 3.8,
            13.6,
            9.2 + ctx.cam_angle.cos() * 1.4,
        ];
        ctx.camera(eye, [0.0, 0.0, 0.0], 0.62)?;
        ctx.draw_solid(
            MeshId::Tile,
            Mat4::translate(0.0, -0.8, 0.0).matmul(Mat4::scale(HALF_W * 2.15, 0.2, HALF_H * 2.15)),
            [0.05, 0.05, 0.11, 1.0],
            [0.08, 0.04, 0.18, 0.0],
        )?;
        for r in &self.rocks {
            let s = r.radius();
            let col = match r.tier {
                3 => [0.58, 0.44, 0.72, 1.0],
                2 => [0.88, 0.46, 0.74, 1.0],
                _ => [0.98, 0.56, 0.32, 1.0],
            };
            ctx.draw(
                MeshId::Enemy,
                Mat4::translate(r.x, 0.35, r.z)
                    .matmul(Mat4::rotate_y(r.angle))
                    .matmul(Mat4::scale(s, s * 0.86, s)),
                col,
                [0.72, 0.26, 0.62, 0.0],
            )?;
        }
        if self.saucer.alive {
            ctx.draw_solid(
                MeshId::Boss,
                Mat4::translate(self.saucer.x, 0.48, self.saucer.z)
                    .matmul(Mat4::scale(0.85, 0.42, 0.85)),
                [0.98, 0.24, 0.44, 1.0],
                [0.95, 0.30, 0.90, 0.0],
            )?;
        }
        for b in &self.bolts {
            ctx.draw_solid(
                MeshId::Ball,
                Mat4::translate(b.x, 0.42, b.z).matmul(Mat4::scale(0.18, 0.18, 0.18)),
                if b.hostile {
                    [1.0, 0.28, 0.34, 1.0]
                } else {
                    [0.36, 0.94, 1.0, 1.0]
                },
                [0.98, 0.35, 0.95, 0.0],
            )?;
        }
        ctx.draw(
            MeshId::Craft,
            Mat4::translate(self.px, 0.42, self.pz)
                .matmul(Mat4::rotate_y(-self.yaw))
                .matmul(Mat4::scale(0.58, 0.58, 0.68)),
            if self.shield_t > 0.0 {
                [0.98, 0.72, 0.22, 1.0]
            } else {
                [0.96, 0.45, 0.72, 1.0]
            },
            [0.92, 0.28, 0.85, 0.0],
        )?;
        if self.aegis_t > 0.0 {
            ctx.draw_solid(
                MeshId::Ring,
                Mat4::translate(self.px, 0.40, self.pz).matmul(Mat4::scale(1.05, 0.14, 1.05)),
                [0.32, 0.92, 1.0, 1.0],
                [0.95, 0.30, 0.90, 0.0],
            )?;
        }
        let grade = if self.won {
            "S"
        } else if self.score >= 700 {
            "A"
        } else if self.score >= 250 {
            "B"
        } else {
            "C"
        };
        Ok(HudOut {
            m: [
                self.rocks.len().to_string(),
                self.lives.to_string(),
                self.score.to_string(),
                format!("S{}", self.sector),
                if self.aegis_cd <= 0.0 { "READY" } else { "CD" }.to_owned(),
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
            grade,
            caption: self.caption.clone(),
            won: self.won,
            over: self.over,
            overdrive: self.aegis_t > 0.0,
            summary: format!(
                "Summit Meteor | Rocks {} | Lives {} | Score {}",
                self.rocks.len(),
                self.lives,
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
    fn meteor_fire_aegis_and_fork_undo_work() {
        let mut g = MeteorGame::new(20261229);
        let mut aud = Vec::new();
        let mut pulse = 0.0;
        let mut inp = idle();
        inp.act = IN_ACT_SPACE | IN_ACT_3;
        g.tick(inp, &mut aud, &mut pulse);
        assert_eq!(g.bolts.len(), 1);
        assert!(g.aegis_t > 0.0);
        let mut undo = idle();
        undo.act = IN_ACT_U;
        g.tick(undo, &mut aud, &mut pulse);
        assert!(g.undo_used);
        assert!(g.bolts.is_empty());
    }
}
