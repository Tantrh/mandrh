//! `Summit Breaker` — 3D Physics Brick-Breaker for Mandrh OS.

use crate::math::Mat4;
use crate::protocol::{
    AudioCue, HELD_LEFT, HELD_RIGHT, HELD_SPACE, IN_ACT_1, IN_ACT_2, IN_ACT_3, IN_ACT_LEFT,
    IN_ACT_RIGHT, IN_ACT_SPACE, IN_ACT_U, MeshId,
};
use crate::{DrawCtx, FrameInput, HudOut};

const COLS: usize = 6;
const ROWS: usize = 4;

#[derive(Debug, Clone, Copy)]
struct Ball {
    x: f32,
    z: f32,
    vx: f32,
    vz: f32,
}

#[derive(Debug, Clone, Copy)]
struct Laser {
    x: f32,
    z: f32,
}

pub struct BreakerGame {
    level: u8,
    lives: u8,
    score: u32,
    combo: u32,
    paddle_x: f32,
    wide_t: f32,
    slow_t: f32,
    catch_on: bool,
    laser_cd: f32,
    bricks: [[u8; COLS]; ROWS],
    balls: Vec<Ball>,
    lasers: Vec<Laser>,
    pub won: bool,
    pub over: bool,
    caption: String,
}

impl BreakerGame {
    pub fn new(_utc_day: u32) -> Self {
        let mut g = Self {
            level: 1,
            lives: 3,
            score: 0,
            combo: 0,
            paddle_x: 0.0,
            wide_t: 0.0,
            slow_t: 0.0,
            catch_on: false,
            laser_cd: 0.0,
            bricks: [[1; COLS]; ROWS],
            balls: Vec::with_capacity(3),
            lasers: Vec::with_capacity(12),
            won: false,
            over: false,
            caption: "A/D steer paddle, Space laser/launch, 1 Wide, 2 Split, 3 Slow!".to_owned(),
        };
        g.load_level(1);
        g
    }

    fn load_level(&mut self, level: u8) {
        self.level = level;
        for (r, row) in self.bricks.iter_mut().enumerate() {
            let hp = if r < usize::from(level) { 2 } else { 1 };
            row.fill(hp);
        }
        self.balls.clear();
        self.balls.push(Ball {
            x: 0.0,
            z: 3.6,
            vx: 3.6,
            vz: -7.8,
        });
    }

    fn bricks_left(&self) -> usize {
        self.bricks
            .iter()
            .flat_map(|row| row.iter())
            .filter(|&&hp| hp > 0)
            .count()
    }

    fn grade(&self) -> &'static str {
        if self.won && self.lives == 3 {
            "S"
        } else if self.score >= 2_500 {
            "A"
        } else if self.score >= 1_200 {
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
        self.wide_t = (self.wide_t - dt).max(0.0);
        self.slow_t = (self.slow_t - dt).max(0.0);
        self.laser_cd = (self.laser_cd - dt).max(0.0);

        let left = (inp.held & HELD_LEFT) != 0 || (inp.act & IN_ACT_LEFT) != 0;
        let right = (inp.held & HELD_RIGHT) != 0 || (inp.act & IN_ACT_RIGHT) != 0;
        if left {
            self.paddle_x = (self.paddle_x - dt * 11.0).max(-4.6);
        }
        if right {
            self.paddle_x = (self.paddle_x + dt * 11.0).min(4.6);
        }
        if (inp.act & IN_ACT_1) != 0 {
            self.wide_t = 8.0;
            crate::push_cue(audio, AudioCue::Build);
            self.caption = "Wide paddle engaged (8s)!".to_owned();
        }
        if (inp.act & IN_ACT_2) != 0
            && self.balls.len() < 3
            && let Some(b) = self.balls.first().copied()
        {
            self.balls.push(Ball {
                x: b.x,
                z: b.z,
                vx: -b.vx,
                vz: b.vz.min(-6.5),
            });
            *pulse = 0.8;
            crate::push_cue(audio, AudioCue::WaveClear);
            self.caption = "Multi-ball split deployed!".to_owned();
        }
        if (inp.act & IN_ACT_3) != 0 {
            self.slow_t = 6.0;
            self.caption = "Slow-field stabilizer active (6s)!".to_owned();
        }
        if (inp.act & IN_ACT_U) != 0 && !self.catch_on {
            self.catch_on = true;
            crate::push_cue(audio, AudioCue::Upgrade);
            self.caption = "Bottom catch shield armed!".to_owned();
        }
        if ((inp.act & IN_ACT_SPACE) != 0 || (inp.held & HELD_SPACE) != 0) && self.laser_cd <= 0.0 {
            self.laser_cd = 0.45;
            self.lasers.push(Laser {
                x: self.paddle_x - 0.8,
                z: 4.5,
            });
            self.lasers.push(Laser {
                x: self.paddle_x + 0.8,
                z: 4.5,
            });
            crate::push_cue(audio, AudioCue::FireSpire);
        }

        let spd_scale = if self.slow_t > 0.0 { 0.65 } else { 1.0 };
        let half_pad = if self.wide_t > 0.0 { 2.05 } else { 1.35 };

        for l in &mut self.lasers {
            l.z -= dt * 16.0;
            for r in 0..ROWS {
                for c in 0..COLS {
                    if self.bricks[r][c] == 0 {
                        continue;
                    }
                    let bx = (c as f32 - 2.5) * 1.75;
                    let bz = -4.2 + r as f32 * 1.05;
                    if (l.x - bx).abs() < 0.8 && (l.z - bz).abs() < 0.5 {
                        self.bricks[r][c] -= 1;
                        self.score = self.score.saturating_add(50);
                        l.z = -99.0;
                    }
                }
            }
        }
        self.lasers.retain(|l| l.z > -7.0);

        for b in &mut self.balls {
            b.x += b.vx * dt * spd_scale;
            b.z += b.vz * dt * spd_scale;
            if b.x < -5.3 {
                b.x = -5.3;
                b.vx = b.vx.abs();
            }
            if b.x > 5.3 {
                b.x = 5.3;
                b.vx = -b.vx.abs();
            }
            if b.z < -6.0 {
                b.z = -6.0;
                b.vz = b.vz.abs();
            }
            // Paddle bounce.
            if b.vz > 0.0 && b.z >= 4.4 && b.z <= 5.2 && (b.x - self.paddle_x).abs() <= half_pad {
                b.vz = -b.vz.abs().max(7.2);
                b.vx = (b.x - self.paddle_x) * 3.8;
                crate::push_cue(audio, AudioCue::FirePcr);
            }
            // Catch shield.
            if self.catch_on && b.vz > 0.0 && b.z > 5.9 {
                self.catch_on = false;
                b.vz = -8.5;
                self.caption = "Catch shield saved the ball!".to_owned();
                crate::push_cue(audio, AudioCue::WaveClear);
            }
            // Bricks.
            for r in 0..ROWS {
                for c in 0..COLS {
                    if self.bricks[r][c] == 0 {
                        continue;
                    }
                    let bx = (c as f32 - 2.5) * 1.75;
                    let bz = -4.2 + r as f32 * 1.05;
                    if (b.x - bx).abs() < 0.92 && (b.z - bz).abs() < 0.56 {
                        self.bricks[r][c] -= 1;
                        b.vz = -b.vz;
                        self.combo = (self.combo + 1).min(8);
                        self.score = self.score.saturating_add(80 * self.combo);
                        *pulse = 0.7;
                        crate::push_cue(audio, AudioCue::FireRail);
                    }
                }
            }
        }
        self.balls.retain(|b| b.z <= 6.8);
        if self.balls.is_empty() {
            if self.lives > 1 {
                self.lives -= 1;
                self.combo = 0;
                self.balls.push(Ball {
                    x: self.paddle_x,
                    z: 3.6,
                    vx: 3.6,
                    vz: -7.8,
                });
                crate::push_cue(audio, AudioCue::CoreHit);
                self.caption = format!("Ball lost — {} lives left.", self.lives);
            } else {
                self.lives = 0;
                self.over = true;
                self.won = false;
                self.caption = "BREACH: No balls remaining.".to_owned();
                return;
            }
        }
        if self.bricks_left() == 0 {
            if self.level >= 3 {
                self.won = true;
                self.over = true;
                crate::push_cue(audio, AudioCue::Victory);
                self.caption = format!(
                    "VICTORY! All 3 levels shattered — Grade {} ({} pts).",
                    self.grade(),
                    self.score
                );
            } else {
                let next = self.level + 1;
                self.score = self.score.saturating_add(350);
                self.load_level(next);
                crate::push_cue(audio, AudioCue::WaveClear);
                self.caption = format!("Level {next}/3 — armored PCR bricks reinforced!");
            }
        }
    }

    pub fn render(&self, ctx: &mut DrawCtx<'_>) -> Result<HudOut, u32> {
        let eye = [ctx.cam_angle.sin() * 2.5, 11.4, 10.6];
        ctx.clear([0.052, 0.062, 0.11])?;
        ctx.camera(eye, [0.0, 0.0, -0.5], 0.72)?;

        ctx.draw(
            MeshId::Tile,
            Mat4::translate(0.0, -0.25, -0.2).matmul(Mat4::scale(11.6, 0.6, 13.8)),
            [0.14, 0.17, 0.26, 1.0],
            [0.2, 0.04, 0.0, 0.0],
        )?;
        for (r, row) in self.bricks.iter().enumerate() {
            for (c, &hp) in row.iter().enumerate() {
                if hp == 0 {
                    continue;
                }
                let bx = (c as f32 - 2.5) * 1.75;
                let bz = -4.2 + r as f32 * 1.05;
                let col = if hp >= 2 {
                    if ctx.cvd {
                        [0.95, 0.82, 0.25, 1.0]
                    } else {
                        [0.957, 0.447, 0.714, 1.0]
                    }
                } else {
                    [0.49, 0.83, 0.99, 1.0]
                };
                ctx.draw(
                    MeshId::Tile,
                    Mat4::translate(bx, 0.35, bz).matmul(Mat4::scale(1.62, 2.2, 0.82)),
                    col,
                    [0.9, if hp >= 2 { 0.45 } else { 0.28 }, 0.0, 0.0],
                )?;
            }
        }
        let pw = if self.wide_t > 0.0 { 4.1 } else { 2.7 };
        ctx.draw(
            MeshId::Tile,
            Mat4::translate(self.paddle_x, 0.25, 4.9).matmul(Mat4::scale(pw, 1.8, 0.65)),
            [0.992, 0.643, 0.686, 1.0],
            [1.0, 0.48, 0.0, 0.0],
        )?;
        if self.catch_on {
            ctx.draw(
                MeshId::Beam,
                Mat4::translate(-5.3, 0.22, 6.0)
                    .matmul(Mat4::rotate_y(1.57))
                    .matmul(Mat4::scale(1.2, 1.2, 10.6)),
                [0.34, 0.92, 0.78, 1.0],
                [1.0, 0.9, 0.0, 0.0],
            )?;
        }
        for l in &self.lasers {
            ctx.draw_solid(
                MeshId::Beam,
                Mat4::translate(l.x, 0.32, l.z).matmul(Mat4::scale(0.8, 0.8, 1.2)),
                [0.992, 0.643, 0.686, 1.0],
                [1.0, 1.0, 0.0, 0.0],
            )?;
        }
        for b in &self.balls {
            ctx.draw(
                MeshId::Ball,
                Mat4::translate(b.x, 0.35, b.z).matmul(Mat4::scale(1.1, 1.1, 1.1)),
                [0.94, 0.97, 1.0, 1.0],
                [1.0, 0.75, 0.0, 0.0],
            )?;
        }
        let grade = self.grade();
        Ok(HudOut {
            m: [
                format!("{}/3", self.level),
                self.lives.to_string(),
                self.score.to_string(),
                self.bricks_left().to_string(),
                format!("{}x", self.combo),
                self.balls.len().to_string(),
                if self.laser_cd <= 0.0 {
                    "READY"
                } else {
                    "LOAD"
                }
                .to_owned(),
            ],
            grade,
            caption: self.caption.clone(),
            won: self.won,
            over: self.over,
            overdrive: self.balls.len() > 1,
            summary: format!(
                "Summit Breaker | Lvl {}/3 | Grade {grade} | Score {} | Lives {}",
                self.level, self.score, self.lives
            ),
        })
    }
}
