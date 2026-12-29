//! `Summit Joust` — 3D Neon Sky Joust for Mandrh OS.

use crate::math::Mat4;
use crate::protocol::{
    AudioCue, HELD_DOWN, HELD_LEFT, HELD_RIGHT, HELD_SPACE, HELD_UP, IN_ACT_3, IN_ACT_LEFT,
    IN_ACT_RIGHT, IN_ACT_SPACE, IN_ACT_U, MeshId,
};
use crate::{DrawCtx, FrameInput, HudOut};

const HALF_W: f32 = 11.5;
const WORLD_W: f32 = 23.0;
const SKY_Y: f32 = 5.6;
const LAVA_Y: f32 = -5.4;
const MAX_WAVE: u8 = 3;

const PLATFORMS: [(f32, f32, f32); 5] = [
    (0.0, -3.5, 4.4),
    (-7.2, -0.9, 2.9),
    (7.2, -0.9, 2.9),
    (0.0, 1.35, 3.0),
    (-6.8, 3.1, 2.4),
];

#[inline]
fn wrap_x(x: f32) -> f32 {
    (x + HALF_W).rem_euclid(WORLD_W) - HALF_W
}

#[inline]
fn egg_points(streak: u32) -> u32 {
    match streak {
        0 => 0,
        1 => 250,
        2 => 500,
        3 => 750,
        _ => 1_000,
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum KnightTier {
    Bounder,
    Hunter,
    Shadow,
}

#[derive(Clone, Copy)]
struct Knight {
    tier: KnightTier,
    x: f32,
    y: f32,
    vx: f32,
    vy: f32,
    flap_cd: f32,
}

#[derive(Clone, Copy)]
struct Egg {
    x: f32,
    y: f32,
    vx: f32,
    vy: f32,
    hatch_t: f32,
    tier: KnightTier,
}

#[derive(Clone)]
struct Checkpoint {
    score: u32,
    lives: u8,
    px: f32,
    py: f32,
    knights: Vec<Knight>,
    eggs: Vec<Egg>,
}

/// Pure-Rust deterministic `Summit Joust` simulation with Aegis Lance Surge & Fork-Undo.
pub struct JoustGame {
    seed: u64,
    wave: u8,
    score: u32,
    lives: u8,
    streak: u32,
    px: f32,
    py: f32,
    vx: f32,
    vy: f32,
    facing: f32,
    flap_cd: f32,
    shield_t: f32,
    aegis_t: f32,
    aegis_cd: f32,
    knights: Vec<Knight>,
    eggs: Vec<Egg>,
    undo_used: bool,
    undo_snap: Option<Checkpoint>,
    time_s: f32,
    won: bool,
    over: bool,
    caption: String,
}

impl JoustGame {
    pub fn new(utc_day: u32) -> Self {
        let mut g = Self {
            seed: u64::from(utc_day).wrapping_mul(0x9E37_79B9) ^ 0x4A4F_5553,
            wave: 1,
            score: 0,
            lives: 3,
            streak: 0,
            px: 0.0,
            py: -2.4,
            vx: 0.0,
            vy: 0.0,
            facing: 1.0,
            flap_cd: 0.0,
            shield_t: 1.2,
            aegis_t: 0.0,
            aegis_cd: 0.0,
            knights: Vec::with_capacity(12),
            eggs: Vec::with_capacity(12),
            undo_used: false,
            undo_snap: None,
            time_s: 0.0,
            won: false,
            over: false,
            caption: String::new(),
        };
        g.load_wave(1);
        g
    }

    fn next_rand(&mut self) -> u64 {
        self.seed = self.seed.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.seed;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn load_wave(&mut self, wave: u8) {
        self.wave = wave.clamp(1, MAX_WAVE);
        self.px = 0.0;
        self.py = -2.4;
        self.vx = 0.0;
        self.vy = 0.0;
        self.facing = 1.0;
        self.flap_cd = 0.0;
        self.shield_t = 1.2;
        self.streak = 0;
        self.knights.clear();
        self.eggs.clear();
        let n = 4 + usize::from(self.wave - 1) * 2;
        for i in 0..n {
            let tier = match (self.wave, i % 3) {
                (3, 0) => KnightTier::Shadow,
                (2..=3, 1) => KnightTier::Hunter,
                _ => KnightTier::Bounder,
            };
            let px = wrap_x(-8.5 + i as f32 * 3.8);
            let py = 0.4 + (i % 3) as f32 * 1.4;
            let vx = if i & 1 == 0 { 2.8 } else { -2.8 };
            let flap_cd = 0.25 + (self.next_rand() % 4) as f32 * 0.1;
            self.knights.push(Knight {
                tier,
                x: px,
                y: py,
                vx,
                vy: 0.4,
                flap_cd,
            });
        }
        self.undo_used = false;
        self.undo_snap = Some(Checkpoint {
            score: self.score,
            lives: self.lives,
            px: self.px,
            py: self.py,
            knights: self.knights.clone(),
            eggs: self.eggs.clone(),
        });
        self.caption =
            "A/D steer, Space/W flap, S dive, [3] Aegis Lance, [U] Fork-Undo.".to_owned();
    }

    fn resolve_platforms(x: f32, y: &mut f32, vy: &mut f32) {
        if *vy > 0.0 {
            return;
        }
        for &(px, py, hw) in &PLATFORMS {
            let top = py + 0.52;
            if (x - px).abs() <= hw + 0.25 && *y >= top - 0.55 && *y <= top + 0.16 {
                *y = top;
                *vy = 0.0;
                return;
            }
        }
    }

    pub fn tick(&mut self, inp: FrameInput, audio: &mut Vec<u8>, pulse: &mut f32) {
        let dt = inp.dt.clamp(0.0, 0.05);
        self.time_s += dt;
        self.flap_cd = (self.flap_cd - dt).max(0.0);
        self.shield_t = (self.shield_t - dt).max(0.0);
        self.aegis_t = (self.aegis_t - dt).max(0.0);
        self.aegis_cd = (self.aegis_cd - dt).max(0.0);
        if self.won || self.over {
            return;
        }
        if (inp.act & IN_ACT_U) != 0
            && !self.undo_used
            && let Some(cp) = self.undo_snap.clone()
        {
            self.score = cp.score;
            self.lives = cp.lives;
            self.px = cp.px;
            self.py = cp.py;
            self.vx = 0.0;
            self.vy = 0.0;
            self.knights = cp.knights;
            self.eggs = cp.eggs;
            self.undo_used = true;
            self.aegis_t = 0.0;
            self.caption = "Fork-Undo restored wave checkpoint!".to_owned();
            crate::push_cue(audio, AudioCue::Upgrade);
            return;
        }
        if (inp.act & IN_ACT_3) != 0 && self.aegis_cd <= 0.0 {
            self.aegis_t = 3.2;
            self.shield_t = self.shield_t.max(3.2);
            self.aegis_cd = 8.5;
            *pulse = 1.0;
            self.caption = "Aegis Lance Surge active — wins ties and pulls eggs!".to_owned();
            crate::push_cue(audio, AudioCue::Build);
        }

        let mut ax = 0.0f32;
        if (inp.act & IN_ACT_LEFT) != 0 || (inp.held & HELD_LEFT) != 0 {
            ax = -1.0;
            self.facing = -1.0;
        } else if (inp.act & IN_ACT_RIGHT) != 0 || (inp.held & HELD_RIGHT) != 0 {
            ax = 1.0;
            self.facing = 1.0;
        }
        self.vx = (self.vx + ax * 18.0 * dt) * (1.0 - 1.5 * dt).max(0.0);
        self.vx = self.vx.clamp(-9.5, 9.5);
        let flap = (inp.act & IN_ACT_SPACE) != 0
            || (inp.held & HELD_SPACE) != 0
            || (inp.held & HELD_UP) != 0;
        if flap && self.flap_cd <= 0.0 {
            self.vy = (self.vy + 4.8).min(6.4);
            self.flap_cd = 0.14;
            crate::push_cue(audio, AudioCue::FirePcr);
        }
        let grav = if (inp.held & HELD_DOWN) != 0 {
            16.0
        } else {
            8.2
        };
        self.vy = (self.vy - grav * dt).clamp(-9.0, 6.8);
        self.px = wrap_x(self.px + self.vx * dt);
        self.py = (self.py + self.vy * dt).min(SKY_Y);
        Self::resolve_platforms(self.px, &mut self.py, &mut self.vy);

        let aegis_on = self.aegis_t > 0.0;
        let mut i = 0;
        let mut unseated = self.py <= LAVA_Y;
        while i < self.knights.len() {
            let mut k = self.knights[i];
            k.flap_cd -= dt;
            let sp = match k.tier {
                KnightTier::Bounder => 2.8,
                KnightTier::Hunter => 3.7,
                KnightTier::Shadow => 4.8,
            } + f32::from(self.wave - 1) * 0.45;
            if k.tier != KnightTier::Bounder {
                let d = (self.px - k.x).signum();
                if d != 0.0 {
                    k.vx += d * 4.0 * dt;
                }
            }
            k.vx = k.vx.clamp(-sp, sp);
            let target_y = if k.tier == KnightTier::Bounder {
                0.8 + (self.time_s * 1.4 + i as f32).sin() * 2.6
            } else {
                self.py + 0.6
            };
            if k.y < target_y && k.flap_cd <= 0.0 {
                k.vy = (k.vy + 4.1).min(5.2);
                k.flap_cd = 0.28;
            }
            k.vy = (k.vy - 7.6 * dt).clamp(-7.0, 5.6);
            k.x = wrap_x(k.x + k.vx * dt);
            k.y = (k.y + k.vy * dt).clamp(LAVA_Y + 0.6, SKY_Y);
            Self::resolve_platforms(k.x, &mut k.y, &mut k.vy);

            let dx = wrap_x(self.px - k.x);
            let dy = self.py - k.y;
            if dx.abs() < 0.92 && dy.abs() < 0.78 {
                if dy > 0.16 || (aegis_on && dy >= -0.18) {
                    let base = match k.tier {
                        KnightTier::Bounder => 500,
                        KnightTier::Hunter => 750,
                        KnightTier::Shadow => 1_000,
                    };
                    self.score = self.score.saturating_add(base);
                    self.vy = 3.2;
                    self.eggs.push(Egg {
                        x: k.x,
                        y: k.y,
                        vx: k.vx * 0.5,
                        vy: 2.2,
                        hatch_t: 6.5,
                        tier: k.tier,
                    });
                    self.knights.swap_remove(i);
                    *pulse = 0.7;
                    crate::push_cue(audio, AudioCue::FireRail);
                    continue;
                } else if dy.abs() <= 0.16 || self.shield_t > 0.0 {
                    self.vx = dx.signum() * 5.0;
                    k.vx = -dx.signum() * 5.0;
                    self.vy = 2.0;
                    crate::push_cue(audio, AudioCue::FireSpire);
                } else {
                    unseated = true;
                }
            }
            self.knights[i] = k;
            i += 1;
        }
        if unseated && self.shield_t <= 0.0 {
            crate::push_cue(audio, AudioCue::CoreHit);
            *pulse = 1.0;
            self.lives = self.lives.saturating_sub(1);
            self.px = 0.0;
            self.py = -2.4;
            self.vx = 0.0;
            self.vy = 0.0;
            self.shield_t = 2.0;
            self.streak = 0;
            if self.lives == 0 {
                self.over = true;
                self.caption = "Unseated! Press R to restart.".to_owned();
            }
            return;
        }

        let mut ei = 0;
        while ei < self.eggs.len() {
            let mut e = self.eggs[ei];
            if aegis_on {
                let dx = wrap_x(self.px - e.x);
                let dy = self.py - e.y;
                if dx.hypot(dy) < 3.4 {
                    e.x = wrap_x(e.x + dx * 4.0 * dt);
                    e.y += dy * 4.0 * dt;
                }
            }
            e.vy = (e.vy - 7.5 * dt).max(-6.5);
            e.x = wrap_x(e.x + e.vx * dt);
            e.y = (e.y + e.vy * dt).max(LAVA_Y + 0.55);
            Self::resolve_platforms(e.x, &mut e.y, &mut e.vy);
            e.hatch_t -= dt;
            if wrap_x(self.px - e.x).abs() < 0.78 && (self.py - e.y).abs() < 0.78 {
                self.streak = self.streak.saturating_add(1);
                self.score = self.score.saturating_add(egg_points(self.streak));
                self.eggs.swap_remove(ei);
                crate::push_cue(audio, AudioCue::WaveClear);
                continue;
            }
            if e.hatch_t <= 0.0 {
                let tier = match e.tier {
                    KnightTier::Bounder => KnightTier::Hunter,
                    _ => KnightTier::Shadow,
                };
                self.knights.push(Knight {
                    tier,
                    x: e.x,
                    y: e.y + 0.6,
                    vx: 3.4,
                    vy: 2.0,
                    flap_cd: 0.2,
                });
                self.eggs.swap_remove(ei);
                continue;
            }
            self.eggs[ei] = e;
            ei += 1;
        }

        if self.knights.is_empty() && self.eggs.is_empty() {
            self.score = self.score.saturating_add(500 * u32::from(self.wave));
            if self.wave >= MAX_WAVE {
                self.won = true;
                self.caption = "All 3 Sky Joust waves cleared!".to_owned();
                crate::push_cue(audio, AudioCue::Victory);
            } else {
                crate::push_cue(audio, AudioCue::WaveClear);
                self.load_wave(self.wave + 1);
            }
        }
    }

    pub fn render(&self, ctx: &mut DrawCtx<'_>) -> Result<HudOut, u32> {
        let eye = [ctx.cam_angle.sin() * 2.2, 0.6, 18.6];
        ctx.camera(eye, [0.0, -0.3, 0.0], 0.72)?;
        ctx.draw_solid(
            MeshId::Tile,
            Mat4::translate(0.0, LAVA_Y - 0.55, 0.0).matmul(Mat4::scale(WORLD_W + 2.0, 0.7, 2.2)),
            [0.98, 0.32, 0.12, 1.0],
            [0.95, 0.3, 0.9, 0.0],
        )?;
        for &(px, py, hw) in &PLATFORMS {
            ctx.draw_solid(
                MeshId::Tile,
                Mat4::translate(px, py, 0.0).matmul(Mat4::scale(hw * 2.0, 0.42, 0.85)),
                [0.20, 0.40, 0.62, 1.0],
                [0.36, 0.12, 0.45, 0.0],
            )?;
        }
        for k in &self.knights {
            let (mesh, rgb) = match k.tier {
                KnightTier::Bounder => (MeshId::Core, [0.98, 0.72, 0.22, 1.0]),
                KnightTier::Hunter => (MeshId::Ball, [0.98, 0.34, 0.72, 1.0]),
                KnightTier::Shadow => (MeshId::Boss, [1.0, 0.22, 0.36, 1.0]),
            };
            ctx.draw_solid(
                mesh,
                Mat4::translate(k.x, k.y, 0.28).matmul(Mat4::scale(0.48, 0.48, 0.48)),
                rgb,
                [0.9, 0.3, 0.85, 0.0],
            )?;
        }
        for e in &self.eggs {
            ctx.draw_solid(
                MeshId::Ball,
                Mat4::translate(e.x, e.y, 0.26).matmul(Mat4::scale(0.26, 0.32, 0.26)),
                [0.24, 0.96, 0.56, 1.0],
                [0.95, 0.3, 0.9, 0.0],
            )?;
        }
        ctx.draw(
            MeshId::TurretRail,
            Mat4::translate(self.px, self.py, 0.32).matmul(Mat4::scale(0.58, 0.36, 0.34)),
            [0.34, 0.95, 1.0, 1.0],
            [0.7, 0.3, 0.9, 0.0],
        )?;
        let ll = if self.aegis_t > 0.0 { 1.15 } else { 0.68 };
        ctx.draw_solid(
            MeshId::Beam,
            Mat4::translate(self.px + self.facing * (ll * 0.65), self.py, 0.32)
                .matmul(Mat4::scale(ll, 0.1, 0.1)),
            [0.95, 1.0, 0.42, 1.0],
            [1.0, 0.3, 0.95, 0.0],
        )?;
        if self.shield_t > 0.0 || self.aegis_t > 0.0 {
            ctx.draw_solid(
                MeshId::Ring,
                Mat4::translate(self.px, self.py, 0.34).matmul(Mat4::scale(0.9, 0.66, 0.16)),
                [0.34, 0.95, 1.0, 1.0],
                [0.9, 0.3, 0.85, 0.0],
            )?;
        }
        let grade = if self.score >= 3000 {
            "S"
        } else if self.score >= 1500 {
            "A"
        } else if self.score >= 500 {
            "B"
        } else {
            "C"
        };
        Ok(HudOut {
            m: [
                self.lives.to_string(),
                (self.knights.len() + self.eggs.len()).to_string(),
                self.score.to_string(),
                format!("W{}", self.wave),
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
                "Summit Joust | Lives {} | Foes {} | Score {}",
                self.lives,
                self.knights.len() + self.eggs.len(),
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
    fn summit_joust_initializes_flaps_aegis_and_fork_undos() {
        let mut g = JoustGame::new(20261229);
        let mut aud = Vec::new();
        let mut pulse = 0.0;
        let orig = g.knights.len();
        assert!(orig >= 4);
        let mut inp = idle();
        inp.act = IN_ACT_SPACE | IN_ACT_3;
        g.tick(inp, &mut aud, &mut pulse);
        assert!(g.vy > 0.0);
        assert!(g.aegis_t > 0.0);
        let mut undo = idle();
        undo.act = IN_ACT_U;
        g.tick(undo, &mut aud, &mut pulse);
        assert!(g.undo_used);
        assert_eq!(g.knights.len(), orig);
        assert_eq!(g.aegis_t, 0.0);
    }
}
