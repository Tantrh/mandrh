//! `Summit Sentinel` — 3D Space Rail-Shooter for Mandrh OS.

use crate::math::{Mat4, Rng};
use crate::protocol::{
    AudioCue, HELD_DOWN, HELD_LEFT, HELD_RIGHT, HELD_SPACE, HELD_UP, IN_ACT_1, IN_ACT_2, IN_ACT_3,
    IN_ACT_LEFT, IN_ACT_RIGHT, IN_ACT_SPACE, IN_ACT_U, MeshId,
};
use crate::{DrawCtx, FrameInput, HudOut};

#[derive(Debug, Clone, Copy)]
struct Shot {
    x: f32,
    y: f32,
    z: f32,
}

#[derive(Debug, Clone, Copy)]
struct Drone {
    x: f32,
    y: f32,
    z: f32,
    hp: i32,
    boss: bool,
}

pub struct SentinelGame {
    rng: Rng,
    px: f32,
    py: f32,
    shield: i32,
    score: u32,
    sector: u8,
    kills: u32,
    weapon_tier: u8,
    spread: bool,
    emp_cd: f32,
    roll_t: f32,
    fire_cd: f32,
    spawn_cd: f32,
    shots: Vec<Shot>,
    drones: Vec<Drone>,
    pub won: bool,
    pub over: bool,
    caption: String,
}

impl SentinelGame {
    pub fn new(utc_day: u32) -> Self {
        Self {
            rng: Rng::new(u64::from(utc_day).wrapping_mul(0x27D4_EB2D) ^ 0x5345_4E54),
            px: 0.0,
            py: 0.0,
            shield: 100,
            score: 0,
            sector: 1,
            kills: 0,
            weapon_tier: 1,
            spread: false,
            emp_cd: 0.0,
            roll_t: 0.0,
            fire_cd: 0.0,
            spawn_cd: 0.4,
            shots: Vec::with_capacity(32),
            drones: Vec::with_capacity(16),
            won: false,
            over: false,
            caption: "A/D/W/S move, Space fire, 1 Roll, 2 Spread, 3 EMP, U Upgrade!".to_owned(),
        }
    }

    fn grade(&self) -> &'static str {
        if self.won && self.shield >= 75 {
            "S"
        } else if self.score >= 2_400 {
            "A"
        } else if self.score >= 1_100 {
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
        self.emp_cd = (self.emp_cd - dt).max(0.0);
        self.roll_t = (self.roll_t - dt).max(0.0);
        self.fire_cd = (self.fire_cd - dt).max(0.0);

        if (inp.held & HELD_LEFT) != 0 || (inp.act & IN_ACT_LEFT) != 0 {
            self.px = (self.px - dt * 7.8).max(-4.8);
        }
        if (inp.held & HELD_RIGHT) != 0 || (inp.act & IN_ACT_RIGHT) != 0 {
            self.px = (self.px + dt * 7.8).min(4.8);
        }
        if (inp.held & HELD_UP) != 0 {
            self.py = (self.py + dt * 5.2).min(2.6);
        }
        if (inp.held & HELD_DOWN) != 0 {
            self.py = (self.py - dt * 5.2).max(-2.0);
        }
        if (inp.act & IN_ACT_1) != 0 && self.roll_t <= 0.0 {
            self.roll_t = 0.65;
            crate::push_cue(audio, AudioCue::Build);
            self.caption = "Barrel roll evasive maneuver!".to_owned();
        }
        if (inp.act & IN_ACT_2) != 0 {
            self.spread = !self.spread;
            self.caption = if self.spread {
                "Triple-Rail Spread engaged."
            } else {
                "Focused Twin-Rail beam."
            }
            .to_owned();
        }
        if (inp.act & IN_ACT_3) != 0 && self.emp_cd <= 0.0 {
            self.emp_cd = 10.0;
            *pulse = 1.0;
            for d in &mut self.drones {
                d.hp -= if d.boss { 2 } else { 10 };
            }
            crate::push_cue(audio, AudioCue::WaveClear);
            self.caption = "IOMMU EMP pulse discharged!".to_owned();
        }
        if (inp.act & IN_ACT_U) != 0 && self.weapon_tier < 3 && self.score >= 500 {
            self.score -= 500;
            self.weapon_tier += 1;
            crate::push_cue(audio, AudioCue::Upgrade);
            self.caption = format!("Weapons upgraded to Tier {}!", self.weapon_tier);
        }
        if ((inp.held & HELD_SPACE) != 0 || (inp.act & IN_ACT_SPACE) != 0) && self.fire_cd <= 0.0 {
            self.fire_cd = (0.24 - f32::from(self.weapon_tier) * 0.04).max(0.11);
            if self.spread {
                for ox in [-0.65, 0.0, 0.65] {
                    self.shots.push(Shot {
                        x: self.px + ox,
                        y: self.py,
                        z: -0.6,
                    });
                }
            } else {
                self.shots.push(Shot {
                    x: self.px - 0.3,
                    y: self.py,
                    z: -0.6,
                });
                self.shots.push(Shot {
                    x: self.px + 0.3,
                    y: self.py,
                    z: -0.6,
                });
            }
            crate::push_cue(audio, AudioCue::FireSpire);
        }

        // Spawn drones / Sector 4 Dreadnought.
        self.spawn_cd -= dt;
        if self.spawn_cd <= 0.0 && self.drones.len() < 12 {
            let boss = self.sector == 4 && !self.drones.iter().any(|d| d.boss);
            let rx = ((self.rng.next_u64() % 100) as f32 / 100.0 - 0.5) * 8.4;
            let ry = ((self.rng.next_u64() % 100) as f32 / 100.0 - 0.5) * 3.8;
            self.drones.push(Drone {
                x: if boss { 0.0 } else { rx },
                y: if boss { 0.4 } else { ry },
                z: -24.0,
                hp: if boss { 12 } else { i32::from(self.sector) },
                boss,
            });
            self.spawn_cd = (1.1 - f32::from(self.sector) * 0.14).max(0.45);
        }

        for s in &mut self.shots {
            s.z -= dt * 32.0;
        }
        self.shots.retain(|s| s.z > -28.0);

        let mut hit_shield = 0i32;
        for d in &mut self.drones {
            d.z += dt
                * (if d.boss {
                    2.8
                } else {
                    7.5 + f32::from(self.sector)
                });
            for s in &mut self.shots {
                let rad = if d.boss { 1.7 } else { 0.95 };
                if (s.x - d.x).abs() < rad && (s.y - d.y).abs() < rad && (s.z - d.z).abs() < 1.3 {
                    d.hp -= i32::from(self.weapon_tier);
                    s.z = -99.0;
                }
            }
            if d.z >= -0.2
                && d.z <= 1.2
                && (d.x - self.px).abs() < 1.0
                && (d.y - self.py).abs() < 1.0
                && self.roll_t <= 0.0
            {
                hit_shield += if d.boss { 30 } else { 18 };
                d.hp = 0;
            }
        }
        self.shots.retain(|s| s.z > -40.0);

        let mut boss_down = false;
        let mut new_kills = 0u32;
        self.drones.retain(|d| {
            if d.hp <= 0 {
                new_kills += 1;
                if d.boss {
                    boss_down = true;
                }
                false
            } else {
                d.z < 3.0
            }
        });
        if new_kills > 0 {
            self.kills += new_kills;
            self.score = self
                .score
                .saturating_add(new_kills * 120 + if boss_down { 800 } else { 0 });
            crate::push_cue(audio, AudioCue::FirePcr);
            let next_sector = ((self.kills / 8) + 1).min(4) as u8;
            if next_sector > self.sector {
                self.sector = next_sector;
                self.caption = if self.sector == 4 {
                    "SECTOR 4: Orbital Siege Dreadnought inbound!"
                } else {
                    "Sector cleared — threat level rising!"
                }
                .to_owned();
            }
        }
        if hit_shield > 0 {
            self.shield = (self.shield - hit_shield).max(0);
            crate::push_cue(audio, AudioCue::CoreHit);
            self.caption = format!("Hull shield hit! -{hit_shield}");
            if self.shield <= 0 {
                self.over = true;
                self.won = false;
                self.caption = "BREACH: Interdictor shields offline.".to_owned();
                return;
            }
        }
        if boss_down {
            self.won = true;
            self.over = true;
            crate::push_cue(audio, AudioCue::Victory);
            self.caption = format!(
                "VICTORY! Orbital Dreadnought destroyed — Grade {} ({} pts).",
                self.grade(),
                self.score
            );
        }
    }

    pub fn render(&self, ctx: &mut DrawCtx<'_>) -> Result<HudOut, u32> {
        let eye = [
            self.px * 0.28 + ctx.cam_angle.sin() * 1.4,
            self.py * 0.2 + 2.8,
            7.6,
        ];
        ctx.clear([0.039, 0.047, 0.094])?;
        ctx.camera(eye, [self.px * 0.35, self.py * 0.25, -10.0], 0.80)?;

        // Scrolling orbital tunnel rings.
        for i in 0..5 {
            let rz = -((ctx.time_s * 12.0 + i as f32 * 5.2) % 26.0) + 1.0;
            ctx.draw(
                MeshId::Ring,
                Mat4::translate(0.0, 0.2, rz).matmul(Mat4::scale(6.4, 4.2, 1.0)),
                [0.22, 0.28, 0.45, 1.0],
                [0.5, 0.2, 0.0, 0.0],
            )?;
        }
        // Player Ring-0 Interdictor.
        let bank = if self.roll_t > 0.0 {
            self.roll_t * core::f32::consts::TAU * 1.6
        } else {
            -self.px * 0.12
        };
        ctx.draw(
            MeshId::Craft,
            Mat4::translate(self.px, self.py, 0.0)
                .matmul(Mat4::rotate_z(bank))
                .matmul(Mat4::scale(1.1, 1.1, 1.1)),
            if ctx.cvd {
                [0.34, 0.72, 0.99, 1.0]
            } else {
                [0.49, 0.83, 0.99, 1.0]
            },
            [1.0, 0.52, 0.0, 0.0],
        )?;
        // Shots.
        for s in &self.shots {
            ctx.draw_solid(
                MeshId::Beam,
                Mat4::translate(s.x, s.y, s.z).matmul(Mat4::scale(0.8, 0.8, 2.1)),
                [0.992, 0.643, 0.686, 1.0],
                [1.0, 1.0, 0.0, 0.0],
            )?;
        }
        // Drones & Dreadnought boss.
        for d in &self.drones {
            ctx.draw(
                if d.boss { MeshId::Boss } else { MeshId::Enemy },
                Mat4::translate(d.x, d.y, d.z)
                    .matmul(Mat4::rotate_y(if ctx.reduced {
                        0.0
                    } else {
                        ctx.time_s * 2.2
                    }))
                    .matmul(Mat4::scale(
                        if d.boss { 1.45 } else { 1.0 },
                        if d.boss { 1.1 } else { 1.0 },
                        if d.boss { 1.45 } else { 1.0 },
                    )),
                if d.boss {
                    [0.96, 0.24, 0.38, 1.0]
                } else {
                    [0.957, 0.447, 0.714, 1.0]
                },
                [0.9, 0.45, 0.0, 0.0],
            )?;
        }
        let emp_lbl = if self.emp_cd <= 0.0 {
            "READY".to_owned()
        } else {
            format!("{:.0}s", self.emp_cd)
        };
        let grade = self.grade();
        Ok(HudOut {
            m: [
                format!("{}/4", self.sector),
                self.shield.to_string(),
                self.score.to_string(),
                self.kills.to_string(),
                format!("T{}", self.weapon_tier),
                if self.spread { "SPREAD" } else { "TWIN" }.to_owned(),
                emp_lbl,
            ],
            grade,
            caption: self.caption.clone(),
            won: self.won,
            over: self.over,
            overdrive: self.emp_cd > 8.0,
            summary: format!(
                "Summit Sentinel | Sector {}/4 | Grade {grade} | Score {} | Kills {}",
                self.sector, self.score, self.kills
            ),
        })
    }
}
