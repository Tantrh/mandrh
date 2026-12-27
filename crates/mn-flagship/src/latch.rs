//! `Summit Latch` — 3D Tactical Pinball for Mandrh OS.

use crate::math::{Mat4, Rng};
use crate::protocol::{
    AudioCue, HELD_LEFT, HELD_RIGHT, HELD_SPACE, IN_ACT_1, IN_ACT_2, IN_ACT_3, IN_ACT_LEFT,
    IN_ACT_RIGHT, IN_ACT_SPACE, IN_ACT_U, MeshId,
};
use crate::{DrawCtx, FrameInput, HudOut};

const TABLE_HALF_W: f32 = 4.6;
const TABLE_TOP_Z: f32 = -7.8;
const TABLE_BOT_Z: f32 = 7.4;
const BUMPERS: [[f32; 2]; 3] = [[0.0, -4.4], [-2.1, -2.5], [2.1, -2.5]];

#[derive(Debug, Clone, Copy)]
struct Ball {
    x: f32,
    z: f32,
    vx: f32,
    vz: f32,
}

pub struct LatchGame {
    rng: Rng,
    balls_left: u8,
    score: u32,
    combo: u32,
    shield_on: bool,
    left_up: f32,
    right_up: f32,
    drops: [bool; 3],
    balls: Vec<Ball>,
    bumper_flash: [f32; 3],
    nudge_cd: f32,
    pub won: bool,
    pub over: bool,
    caption: String,
}

impl LatchGame {
    pub fn new(utc_day: u32) -> Self {
        let mut g = Self {
            rng: Rng::new(u64::from(utc_day).wrapping_mul(0x517C_C1B7) ^ 0x4C41_5443),
            balls_left: 3,
            score: 0,
            combo: 1,
            shield_on: true,
            left_up: 0.0,
            right_up: 0.0,
            drops: [true; 3],
            balls: Vec::with_capacity(3),
            bumper_flash: [0.0; 3],
            nudge_cd: 0.0,
            won: false,
            over: false,
            caption: "Hold A/D to flip, Space to launch plunger, 1/2 to nudge!".to_owned(),
        };
        g.spawn_ball(false);
        g
    }

    fn spawn_ball(&mut self, multiball: bool) {
        if self.balls.len() >= 3 {
            return;
        }
        let jitter = ((self.rng.next_u64() % 100) as f32 / 100.0 - 0.5) * 1.4;
        if multiball {
            self.balls.push(Ball {
                x: jitter,
                z: -1.0,
                vx: jitter * 2.5 + 1.8,
                vz: -6.8,
            });
        } else {
            self.balls.push(Ball {
                x: 3.4,
                z: 4.8,
                vx: -1.8 + jitter * 0.4,
                vz: -11.8,
            });
        }
    }

    fn grade(&self) -> &'static str {
        if self.score >= 3_500 {
            "S"
        } else if self.score >= 2_000 {
            "A"
        } else if self.score >= 900 {
            "B"
        } else {
            "C"
        }
    }

    pub fn tick(&mut self, inp: FrameInput, audio: &mut Vec<u8>, pulse: &mut f32) {
        if self.over {
            return;
        }
        let dt = inp.dt;
        self.nudge_cd = (self.nudge_cd - dt).max(0.0);
        for f in &mut self.bumper_flash {
            *f = (*f - dt * 3.0).max(0.0);
        }
        let fl_l = (inp.held & HELD_LEFT) != 0 || (inp.act & IN_ACT_LEFT) != 0;
        let fl_r = (inp.held & HELD_RIGHT) != 0 || (inp.act & IN_ACT_RIGHT) != 0;
        self.left_up = if fl_l {
            (self.left_up + dt * 16.0).min(1.0)
        } else {
            (self.left_up - dt * 10.0).max(0.0)
        };
        self.right_up = if fl_r {
            (self.right_up + dt * 16.0).min(1.0)
        } else {
            (self.right_up - dt * 10.0).max(0.0)
        };

        if (inp.act & (IN_ACT_SPACE | IN_ACT_3) != 0 || (inp.held & HELD_SPACE) != 0)
            && self.balls.is_empty()
        {
            self.spawn_ball(false);
            crate::push_cue(audio, AudioCue::Build);
            self.caption =
                "Plunger fired! Hit all 3 PCR-11 targets for Quarantine Split.".to_owned();
        }
        if (inp.act & IN_ACT_1) != 0 && self.nudge_cd <= 0.0 {
            for b in &mut self.balls {
                b.vx -= 2.4;
                b.vz -= 0.8;
            }
            self.nudge_cd = 0.8;
            self.caption = "Nudged table left!".to_owned();
        }
        if (inp.act & IN_ACT_2) != 0 && self.nudge_cd <= 0.0 {
            for b in &mut self.balls {
                b.vx += 2.4;
                b.vz -= 0.8;
            }
            self.nudge_cd = 0.8;
            self.caption = "Nudged table right!".to_owned();
        }
        if (inp.act & IN_ACT_U) != 0 && !self.shield_on && self.score >= 300 {
            self.score -= 300;
            self.shield_on = true;
            crate::push_cue(audio, AudioCue::Upgrade);
            self.caption = "Center Drain Shield re-armed (-300 pts).".to_owned();
        }

        let mut split_needed = false;
        for b in &mut self.balls {
            b.vz += 9.8 * dt;
            b.x += b.vx * dt;
            b.z += b.vz * dt;
            if b.x < -TABLE_HALF_W + 0.35 {
                b.x = -TABLE_HALF_W + 0.35;
                b.vx = b.vx.abs() * 0.9;
            }
            if b.x > TABLE_HALF_W - 0.35 {
                b.x = TABLE_HALF_W - 0.35;
                b.vx = -b.vx.abs() * 0.9;
            }
            if b.z < TABLE_TOP_Z + 0.35 {
                b.z = TABLE_TOP_Z + 0.35;
                b.vz = b.vz.abs() * 0.85;
                b.vx += if b.x >= 0.0 { -0.8 } else { 0.8 };
            }
            // BLAKE3 Ring bumpers.
            for (bi, &[bx, bz]) in BUMPERS.iter().enumerate() {
                let dx = b.x - bx;
                let dz = b.z - bz;
                let d = (dx * dx + dz * dz).sqrt();
                if d < 1.12 && d > 0.001 {
                    let nx = dx / d;
                    let nz = dz / d;
                    b.x = bx + nx * 1.15;
                    b.z = bz + nz * 1.15;
                    b.vx = nx * 9.5;
                    b.vz = nz * 9.5;
                    self.bumper_flash[bi] = 1.0;
                    self.combo = (self.combo + 1).min(8);
                    self.score = self.score.saturating_add(75 * self.combo);
                    *pulse = 0.8;
                    crate::push_cue(audio, AudioCue::FireSpire);
                }
            }
            // PCR-11 drop targets along left rail.
            for ti in 0..3 {
                if !self.drops[ti] {
                    continue;
                }
                let tz = -5.6 + ti as f32 * 1.9;
                if (b.x - (-3.7)).abs() < 0.72 && (b.z - tz).abs() < 0.72 {
                    self.drops[ti] = false;
                    b.vx = b.vx.abs().max(4.5);
                    self.score = self.score.saturating_add(160 * self.combo);
                    crate::push_cue(audio, AudioCue::FirePcr);
                    self.caption = format!("PCR-11 target {} locked!", ti + 1);
                    if self.drops.iter().all(|&d| !d) {
                        split_needed = true;
                    }
                }
            }
            // Left & right flippers near bottom.
            if b.z > 4.6 && b.z < 5.9 {
                if b.x > -3.1 && b.x < -0.25 && b.vz > 0.0 {
                    b.vz = if fl_l || self.left_up > 0.3 {
                        -12.6
                    } else {
                        -6.5
                    };
                    b.vx = (b.x + 1.4) * 3.8;
                    crate::push_cue(audio, AudioCue::FireRail);
                } else if b.x > 0.25 && b.x < 3.1 && b.vz > 0.0 {
                    b.vz = if fl_r || self.right_up > 0.3 {
                        -12.6
                    } else {
                        -6.5
                    };
                    b.vx = (b.x - 1.4) * 3.8;
                    crate::push_cue(audio, AudioCue::FireRail);
                }
            }
            // Drain shield bounce.
            if self.shield_on && b.z > 6.6 && b.x.abs() < 1.3 && b.vz > 0.0 {
                self.shield_on = false;
                b.vz = -13.2;
                b.vx = (b.x * 2.5).clamp(-3.0, 3.0);
                *pulse = 1.0;
                crate::push_cue(audio, AudioCue::WaveClear);
                self.caption = "Drain Shield saved the ball!".to_owned();
            }
            let spd2 = b.vx * b.vx + b.vz * b.vz;
            if spd2 > 225.0 {
                let s = 15.0 / spd2.sqrt();
                b.vx *= s;
                b.vz *= s;
            }
        }
        if split_needed {
            self.drops = [true; 3];
            self.score = self.score.saturating_add(450);
            self.spawn_ball(true);
            crate::push_cue(audio, AudioCue::Victory);
            self.caption = "QUARANTINE SPLIT! Multi-Ball deployed (+450 pts)!".to_owned();
        }
        let before = self.balls.len();
        self.balls.retain(|b| b.z <= TABLE_BOT_Z);
        if self.balls.len() < before && self.balls.is_empty() {
            if self.balls_left > 1 {
                self.balls_left -= 1;
                self.combo = 1;
                self.shield_on = true;
                crate::push_cue(audio, AudioCue::CoreHit);
                self.spawn_ball(false);
                self.caption = format!("Ball drained! {} remaining.", self.balls_left);
            } else {
                self.balls_left = 0;
                self.over = true;
                self.won = self.score >= 2_000;
                crate::push_cue(
                    audio,
                    if self.won {
                        AudioCue::Victory
                    } else {
                        AudioCue::CoreHit
                    },
                );
                self.caption = format!(
                    "Match complete — Grade {} ({} pts).",
                    self.grade(),
                    self.score
                );
            }
        }
    }

    pub fn render(&self, ctx: &mut DrawCtx<'_>) -> Result<HudOut, u32> {
        let eye = [ctx.cam_angle.sin() * 2.5, 11.8, 12.8];
        ctx.clear([0.055, 0.063, 0.105])?;
        ctx.camera(eye, [0.0, 0.0, -0.4], 0.72)?;
        // Table deck and side rails.
        ctx.draw(
            MeshId::Tile,
            Mat4::translate(0.0, -0.22, -0.2).matmul(Mat4::scale(9.6, 0.8, 16.0)),
            [0.14, 0.17, 0.26, 1.0],
            [0.2, 0.05, 0.0, 0.0],
        )?;
        for sx in [-TABLE_HALF_W, TABLE_HALF_W] {
            ctx.draw(
                MeshId::Tile,
                Mat4::translate(sx, 0.35, -0.2).matmul(Mat4::scale(0.5, 3.2, 16.0)),
                [0.49, 0.83, 0.99, 1.0],
                [0.8, 0.25, 0.0, 0.0],
            )?;
        }
        // Top bumper ring arch.
        for (i, &[bx, bz]) in BUMPERS.iter().enumerate() {
            let fl = self.bumper_flash[i];
            let s = 0.85 + fl * 0.28;
            ctx.draw(
                MeshId::Ring,
                Mat4::translate(bx, 0.45, bz)
                    .matmul(Mat4::rotate_x(1.57))
                    .matmul(Mat4::scale(s, s, s)),
                if ctx.cvd {
                    [0.98, 0.75, 0.18, 1.0]
                } else {
                    [0.957, 0.447, 0.714, 1.0]
                },
                [1.0, 0.3 + fl * 0.65, 0.0, 0.0],
            )?;
        }
        // PCR-11 drop targets.
        for (ti, &active) in self.drops.iter().enumerate() {
            let tz = -5.6 + ti as f32 * 1.9;
            ctx.draw(
                MeshId::TurretPcr,
                Mat4::translate(-3.7, if active { 0.05 } else { -0.45 }, tz)
                    .matmul(Mat4::scale(0.7, 0.9, 0.7)),
                if active {
                    [0.49, 0.83, 0.99, 1.0]
                } else {
                    [0.22, 0.24, 0.32, 1.0]
                },
                [0.8, if active { 0.48 } else { 0.05 }, 0.0, 0.0],
            )?;
        }
        // Left & right flippers.
        let la = -0.35 + self.left_up * 0.95;
        let ra = 0.35 - self.right_up * 0.95;
        ctx.draw(
            MeshId::Flipper,
            Mat4::translate(-2.4, 0.12, 5.2).matmul(Mat4::rotate_y(la)),
            [0.992, 0.643, 0.686, 1.0],
            [0.9, 0.4, 0.0, 0.0],
        )?;
        ctx.draw(
            MeshId::Flipper,
            Mat4::translate(2.4, 0.12, 5.2).matmul(Mat4::rotate_y(core::f32::consts::PI + ra)),
            [0.753, 0.518, 0.988, 1.0],
            [0.9, 0.4, 0.0, 0.0],
        )?;
        if self.shield_on {
            ctx.draw(
                MeshId::Beam,
                Mat4::translate(-1.1, 0.28, 6.7)
                    .matmul(Mat4::rotate_y(1.57))
                    .matmul(Mat4::scale(1.6, 1.4, 2.2)),
                [0.34, 0.92, 0.78, 1.0],
                [1.0, 0.9, 0.0, 0.0],
            )?;
        }
        for b in &self.balls {
            ctx.draw(
                MeshId::Ball,
                Mat4::translate(b.x, 0.32, b.z).matmul(Mat4::scale(1.15, 1.15, 1.15)),
                [0.94, 0.97, 1.0, 1.0],
                [1.0, 0.7, 0.0, 0.0],
            )?;
        }
        let targets_left = self.drops.iter().filter(|&&d| d).count();
        let grade = self.grade();
        Ok(HudOut {
            m: [
                self.balls_left.to_string(),
                self.score.to_string(),
                format!("{}x", self.combo),
                self.balls.len().to_string(),
                targets_left.to_string(),
                if self.shield_on { "ON" } else { "OFF" }.to_owned(),
                if self.balls.len() > 1 {
                    "SPLIT"
                } else {
                    "SINGLE"
                }
                .to_owned(),
            ],
            grade,
            caption: self.caption.clone(),
            won: self.won,
            over: self.over,
            overdrive: self.balls.len() > 1,
            summary: format!(
                "Summit Latch | Grade {grade} | Score {} | Combo {}x | Multi-Balls {}",
                self.score,
                self.combo,
                self.balls.len()
            ),
        })
    }
}
