//! `Summit Lander` — 3D Neon Lunar Lander for Mandrh OS.

use crate::math::Mat4;
use crate::protocol::{
    AudioCue, HELD_DOWN, HELD_LEFT, HELD_RIGHT, HELD_SPACE, HELD_UP, IN_ACT_3, IN_ACT_LEFT,
    IN_ACT_RIGHT, IN_ACT_SPACE, IN_ACT_U, MeshId,
};
use crate::{DrawCtx, FrameInput, HudOut};

const HALF_W: f32 = 8.4;
const LANDER_HALF_H: f32 = 0.56;

#[derive(Clone, Copy)]
struct Pad {
    x: f32,
    half_w: f32,
    y: f32,
    mult: u32,
}

fn sector_pads(sector: u8) -> [Pad; 3] {
    match sector {
        1 => [
            Pad {
                x: -5.4,
                half_w: 1.25,
                y: 0.75,
                mult: 1,
            },
            Pad {
                x: 0.4,
                half_w: 0.95,
                y: 1.85,
                mult: 2,
            },
            Pad {
                x: 5.8,
                half_w: 0.72,
                y: 1.10,
                mult: 3,
            },
        ],
        2 => [
            Pad {
                x: -6.0,
                half_w: 1.05,
                y: 1.65,
                mult: 1,
            },
            Pad {
                x: -0.2,
                half_w: 0.85,
                y: 0.65,
                mult: 2,
            },
            Pad {
                x: 5.4,
                half_w: 0.65,
                y: 2.35,
                mult: 3,
            },
        ],
        _ => [
            Pad {
                x: -5.6,
                half_w: 0.92,
                y: 2.25,
                mult: 1,
            },
            Pad {
                x: 0.2,
                half_w: 0.75,
                y: 1.25,
                mult: 2,
            },
            Pad {
                x: 6.0,
                half_w: 0.60,
                y: 0.80,
                mult: 3,
            },
        ],
    }
}

fn terrain_y(x: f32, pads: &[Pad; 3], sector: u8) -> f32 {
    for p in pads {
        if (x - p.x).abs() <= p.half_w {
            return p.y;
        }
    }
    let ridge = (x * 0.85 + f32::from(sector - 1) * 1.1).sin() * 0.65
        + (x * 1.9 - f32::from(sector - 1) * 0.7).cos() * 0.35;
    (1.65 + ridge).clamp(0.45, 3.35)
}

#[derive(Clone, Copy)]
struct UndoSnap {
    px: f32,
    py: f32,
    vx: f32,
    vy: f32,
    tilt: f32,
    fuel: f32,
    lives: u8,
    score: u32,
}

pub struct LanderGame {
    sector: u8,
    pads: [Pad; 3],
    px: f32,
    py: f32,
    vx: f32,
    vy: f32,
    tilt: f32,
    fuel: f32,
    lives: u8,
    score: u32,
    thrusting: bool,
    aegis_t: f32,
    aegis_cd: f32,
    time_s: f32,
    undo_used: bool,
    snap: UndoSnap,
    won: bool,
    over: bool,
    caption: String,
}

impl LanderGame {
    pub fn new(_utc_day: u32) -> Self {
        let mut g = Self {
            sector: 1,
            pads: sector_pads(1),
            px: 0.0,
            py: 8.2,
            vx: 0.25,
            vy: -0.2,
            tilt: 0.0,
            fuel: 100.0,
            lives: 3,
            score: 0,
            thrusting: false,
            aegis_t: 0.0,
            aegis_cd: 0.0,
            time_s: 0.0,
            undo_used: false,
            snap: UndoSnap {
                px: 0.0,
                py: 8.2,
                vx: 0.25,
                vy: -0.2,
                tilt: 0.0,
                fuel: 100.0,
                lives: 3,
                score: 0,
            },
            won: false,
            over: false,
            caption: "A/D tilt, W/Space thrust, S level, 3 Aegis Cushion, U Fork-Undo.".to_owned(),
        };
        g.load_sector(1);
        g
    }

    fn load_sector(&mut self, sector: u8) {
        self.sector = sector;
        self.pads = sector_pads(sector);
        self.fuel = 100.0;
        self.reset_drop();
        self.snap = UndoSnap {
            px: self.px,
            py: self.py,
            vx: self.vx,
            vy: self.vy,
            tilt: self.tilt,
            fuel: self.fuel,
            lives: self.lives,
            score: self.score,
        };
    }

    fn reset_drop(&mut self) {
        self.px = (f32::from(self.sector) - 2.0) * -1.4;
        self.py = 8.2;
        self.vx = if self.sector == 1 { 0.25 } else { -0.45 };
        self.vy = -0.2;
        self.tilt = 0.0;
        self.thrusting = false;
    }

    pub fn tick(&mut self, inp: FrameInput, aud: &mut Vec<u8>, pulse: &mut f32) {
        if self.won || self.over {
            return;
        }
        let dt = inp.dt.clamp(0.0, 0.05);
        self.time_s += dt;
        self.aegis_t = (self.aegis_t - dt).max(0.0);
        self.aegis_cd = (self.aegis_cd - dt).max(0.0);

        if (inp.act & IN_ACT_U) != 0 && !self.undo_used {
            self.undo_used = true;
            self.px = self.snap.px;
            self.py = self.snap.py;
            self.vx = self.snap.vx;
            self.vy = self.snap.vy;
            self.tilt = self.snap.tilt;
            self.fuel = self.snap.fuel;
            self.lives = self.snap.lives;
            self.score = self.snap.score;
            self.thrusting = false;
            self.caption = "Fork-Undo restored sector checkpoint.".to_owned();
            aud.push(AudioCue::Upgrade as u8);
            return;
        }
        if (inp.act & IN_ACT_3) != 0 && self.aegis_cd <= 0.0 {
            self.aegis_t = 2.4;
            self.aegis_cd = 10.0;
            self.caption = "Aegis Retro-Cushion active (2.4s)!".to_owned();
            aud.push(AudioCue::Build as u8);
        }

        if (inp.held & HELD_LEFT) != 0 || (inp.act & IN_ACT_LEFT) != 0 {
            self.tilt = (self.tilt + 2.1 * dt).min(1.15);
        }
        if (inp.held & HELD_RIGHT) != 0 || (inp.act & IN_ACT_RIGHT) != 0 {
            self.tilt = (self.tilt - 2.1 * dt).max(-1.15);
        }
        if (inp.held & HELD_DOWN) != 0 || self.aegis_t > 0.0 {
            self.tilt *= (1.0 - 4.5 * dt).max(0.0);
        }

        let grav = (1.55 + f32::from(self.sector - 1) * 0.30)
            * if self.aegis_t > 0.0 { 0.45 } else { 1.0 };
        let wind = if self.aegis_t > 0.0 {
            0.0
        } else {
            f32::from(self.sector - 1) * 0.35 * (self.time_s * 0.9).sin()
        };
        self.vx += wind * dt;
        self.vy -= grav * dt;

        let want_thrust = (inp.held & (HELD_UP | HELD_SPACE)) != 0 || (inp.act & IN_ACT_SPACE) != 0;
        if self.aegis_t > 0.0 {
            self.vy = self.vy.max(-0.95);
            self.vx *= (1.0 - 1.8 * dt).max(0.0);
            self.thrusting = true;
        } else if want_thrust && self.fuel > 0.0 {
            let (st, ct) = self.tilt.sin_cos();
            self.vx -= st * 3.95 * dt;
            self.vy += ct * 3.95 * dt;
            self.fuel = (self.fuel - 16.0 * dt).max(0.0);
            self.thrusting = true;
            if (inp.act & IN_ACT_SPACE) != 0 {
                aud.push(AudioCue::FireSpire as u8);
            }
        } else {
            self.thrusting = false;
        }

        self.px = (self.px + self.vx * dt).clamp(-HALF_W + 0.5, HALF_W - 0.5);
        self.py = (self.py + self.vy * dt).min(9.4);
        if self.px.abs() >= HALF_W - 0.51 {
            self.vx *= -0.45;
        }

        let gy = terrain_y(self.px, &self.pads, self.sector);
        if self.py - LANDER_HALF_H > gy {
            return;
        }
        self.py = gy + LANDER_HALF_H;
        let pad_hit = self
            .pads
            .iter()
            .find(|p| (self.px - p.x).abs() <= p.half_w - 0.14);
        let safe = self.vx.abs() <= 1.35 && self.vy >= -2.35 && self.tilt.abs() <= 0.30;
        if let Some(pad) = pad_hit
            && safe
        {
            self.score += 300 * pad.mult + (self.fuel.round() as u32) * 4;
            *pulse = 0.7;
            aud.push(AudioCue::WaveClear as u8);
            if self.sector >= 3 {
                self.won = true;
                self.caption = "Victory! All 3 lunar sectors landed safely.".to_owned();
                aud.push(AudioCue::Victory as u8);
            } else {
                self.load_sector(self.sector + 1);
                self.caption = format!("Touchdown! Sector {} engaged.", self.sector);
            }
            return;
        }
        *pulse = 1.0;
        self.lives = self.lives.saturating_sub(1);
        aud.push(AudioCue::CoreHit as u8);
        if self.lives == 0 {
            self.over = true;
            self.caption = "Hull lost! Press R to restart.".to_owned();
        } else {
            self.reset_drop();
            self.caption = "Hard impact! Pod re-initialized.".to_owned();
        }
    }

    pub fn render(&self, ctx: &mut DrawCtx<'_>) -> Result<HudOut, u32> {
        let eye = [ctx.cam_angle.sin() * 3.5, 5.1, 17.8];
        ctx.camera(eye, [0.0, 4.1, 0.0], 0.62)?;
        let segs = 28;
        let step = (HALF_W * 2.0) / segs as f32;
        for i in 0..segs {
            let x = -HALF_W + (i as f32 + 0.5) * step;
            let h = terrain_y(x, &self.pads, self.sector);
            ctx.draw_solid(
                MeshId::Tile,
                Mat4::translate(x, h * 0.5, 0.0).matmul(Mat4::scale(step * 1.04, h, 2.4)),
                [0.14, 0.17, 0.24, 1.0],
                [0.12, 0.04, 0.20, 0.0],
            )?;
        }
        for p in &self.pads {
            let col = match p.mult {
                3 => [0.98, 0.44, 0.72, 1.0],
                2 => [0.98, 0.72, 0.22, 1.0],
                _ => [0.32, 0.94, 1.0, 1.0],
            };
            ctx.draw_solid(
                MeshId::Tile,
                Mat4::translate(p.x, p.y + 0.08, 0.0).matmul(Mat4::scale(
                    p.half_w * 2.0,
                    0.18,
                    2.6,
                )),
                col,
                [0.92, 0.28, 0.85, 0.0],
            )?;
            ctx.draw_solid(
                MeshId::Ring,
                Mat4::translate(p.x, p.y + 0.22, 0.0).matmul(Mat4::scale(
                    p.half_w * 0.85,
                    0.12,
                    p.half_w * 0.85,
                )),
                col,
                [0.95, 0.30, 0.90, 0.0],
            )?;
        }
        ctx.draw(
            MeshId::Craft,
            Mat4::translate(self.px, self.py, 0.0)
                .matmul(Mat4::rotate_y(self.tilt))
                .matmul(Mat4::scale(0.54, 0.50, 0.54)),
            if self.aegis_t > 0.0 {
                [0.32, 0.96, 1.0, 1.0]
            } else {
                [0.96, 0.45, 0.72, 1.0]
            },
            [0.92, 0.28, 0.85, 0.0],
        )?;
        if self.thrusting {
            ctx.draw_solid(
                MeshId::Beam,
                Mat4::translate(self.px, self.py - 0.62, 0.0).matmul(Mat4::scale(0.24, 0.55, 0.24)),
                [0.98, 0.68, 0.22, 1.0],
                [0.98, 0.35, 0.95, 0.0],
            )?;
        }
        if self.aegis_t > 0.0 {
            ctx.draw_solid(
                MeshId::Ring,
                Mat4::translate(self.px, self.py, 0.0).matmul(Mat4::scale(0.95, 0.95, 0.14)),
                [0.32, 0.94, 1.0, 1.0],
                [0.95, 0.30, 0.90, 0.0],
            )?;
        }
        let grade = if self.won {
            "S"
        } else if self.score >= 700 {
            "A"
        } else if self.score >= 300 {
            "B"
        } else {
            "C"
        };
        Ok(HudOut {
            m: [
                format!("{:.0}%", self.fuel),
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
                "Summit Lander | Fuel {:.0}% | Lives {} | Score {}",
                self.fuel, self.lives, self.score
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
    fn lander_thrust_aegis_and_fork_undo_work() {
        let mut g = LanderGame::new(20261229);
        let mut aud = Vec::new();
        let mut pulse = 0.0;
        let mut inp = idle();
        inp.act = IN_ACT_SPACE | IN_ACT_3;
        g.tick(inp, &mut aud, &mut pulse);
        assert!(g.thrusting);
        assert!(g.aegis_t > 0.0);
        let mut undo = idle();
        undo.act = IN_ACT_U;
        g.tick(undo, &mut aud, &mut pulse);
        assert!(g.undo_used);
        assert!(!g.thrusting);
    }
}
