//! `Summit Ridge` — 3D Alpine Runner for Mandrh OS.

use crate::math::{Mat4, Rng};
use crate::protocol::{
    AudioCue, HELD_LEFT, HELD_RIGHT, HELD_SPACE, IN_ACT_1, IN_ACT_2, IN_ACT_3, IN_ACT_LEFT,
    IN_ACT_RIGHT, IN_ACT_SPACE, IN_ACT_U, MeshId,
};
use crate::{DrawCtx, FrameInput, HudOut};

const GOAL_DIST: f32 = 1_500.0;
const LANE_W: f32 = 2.6;

#[derive(Debug, Clone, Copy)]
struct Item {
    lane: i8,
    z: f32,
    shard: bool,
}

pub struct RidgeGame {
    rng: Rng,
    lane: i8,
    lane_x: f32,
    y: f32,
    vy: f32,
    dist: f32,
    shield: i32,
    score: u32,
    shards: u32,
    phase_t: f32,
    phase_cd: f32,
    sprint_t: f32,
    magnet_t: f32,
    spawn_cd: f32,
    move_cd: f32,
    items: Vec<Item>,
    pub won: bool,
    pub over: bool,
    caption: String,
}

impl RidgeGame {
    pub fn new(utc_day: u32) -> Self {
        Self {
            rng: Rng::new(u64::from(utc_day).wrapping_mul(0x85EB_CA6B) ^ 0x5249_4447),
            lane: 0,
            lane_x: 0.0,
            y: 0.0,
            vy: 0.0,
            dist: 0.0,
            shield: 100,
            score: 0,
            shards: 0,
            phase_t: 0.0,
            phase_cd: 0.0,
            sprint_t: 0.0,
            magnet_t: 0.0,
            spawn_cd: 0.35,
            move_cd: 0.0,
            items: Vec::with_capacity(24),
            won: false,
            over: false,
            caption: "A/D switch lanes, Space jump, 1 Phase Shield, 2 Sprint, 3 Magnet!".to_owned(),
        }
    }

    fn grade(&self) -> &'static str {
        if self.won && self.shield >= 80 {
            "S"
        } else if self.score >= 2_200 {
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
        self.phase_t = (self.phase_t - dt).max(0.0);
        self.phase_cd = (self.phase_cd - dt).max(0.0);
        self.sprint_t = (self.sprint_t - dt).max(0.0);
        self.magnet_t = (self.magnet_t - dt).max(0.0);
        self.move_cd = (self.move_cd - dt).max(0.0);

        let left =
            (inp.act & IN_ACT_LEFT) != 0 || ((inp.held & HELD_LEFT) != 0 && self.move_cd <= 0.0);
        let right =
            (inp.act & IN_ACT_RIGHT) != 0 || ((inp.held & HELD_RIGHT) != 0 && self.move_cd <= 0.0);
        if left && self.lane > -1 {
            self.lane -= 1;
            self.move_cd = 0.16;
        }
        if right && self.lane < 1 {
            self.lane += 1;
            self.move_cd = 0.16;
        }
        if (inp.act & IN_ACT_SPACE != 0 || (inp.held & HELD_SPACE) != 0) && self.y <= 0.01 {
            self.vy = 9.4;
            crate::push_cue(audio, AudioCue::Build);
        }
        if (inp.act & IN_ACT_1) != 0 && self.phase_cd <= 0.0 {
            self.phase_t = 3.0;
            self.phase_cd = 10.0;
            *pulse = 1.0;
            crate::push_cue(audio, AudioCue::WaveClear);
            self.caption = "Phase Shield active — immune to DMA monoliths (3s)!".to_owned();
        }
        if (inp.act & IN_ACT_2) != 0 && self.sprint_t <= 0.0 {
            self.sprint_t = 4.0;
            *pulse = 0.9;
            crate::push_cue(audio, AudioCue::FireRail);
            self.caption = "Overdrive Sprint engaged — 2x speed and score!".to_owned();
        }
        if (inp.act & IN_ACT_3) != 0 && self.magnet_t <= 0.0 {
            self.magnet_t = 5.0;
            crate::push_cue(audio, AudioCue::FireSpire);
            self.caption = "Shard Magnet active (5s)!".to_owned();
        }
        if (inp.act & IN_ACT_U) != 0 && self.shield < 100 && self.score >= 300 {
            self.score -= 300;
            self.shield = (self.shield + 35).min(100);
            crate::push_cue(audio, AudioCue::Upgrade);
            self.caption = "Hull shield repaired (+35)!".to_owned();
        }

        let target_x = f32::from(self.lane) * LANE_W;
        self.lane_x += (target_x - self.lane_x) * (dt * 14.0).min(1.0);
        self.vy -= 26.0 * dt;
        self.y = (self.y + self.vy * dt).max(0.0);
        if self.y == 0.0 && self.vy < 0.0 {
            self.vy = 0.0;
        }

        let speed = if self.sprint_t > 0.0 {
            38.0
        } else {
            20.0 + self.dist * 0.008
        };
        let mult: u8 = if self.sprint_t > 0.0 { 2 } else { 1 };
        self.dist += speed * dt;
        self.score = self
            .score
            .saturating_add((speed * dt * f32::from(mult)) as u32);

        self.spawn_cd -= dt;
        if self.spawn_cd <= 0.0 && self.items.len() < 20 {
            let lane = (self.rng.next_u64() % 3) as i8 - 1;
            let shard = (self.rng.next_u64() % 10) < 4;
            self.items.push(Item {
                lane,
                z: -34.0,
                shard,
            });
            self.spawn_cd = if self.sprint_t > 0.0 { 0.34 } else { 0.56 };
        }

        let mut dmg = 0i32;
        let mut gained = 0u32;
        for it in &mut self.items {
            it.z += speed * dt;
            if it.shard && self.magnet_t > 0.0 && it.z > -12.0 {
                it.lane = self.lane;
            }
        }
        self.items.retain(|it| {
            let hit_lane = it.lane == self.lane;
            if it.z >= -0.7 && it.z <= 0.9 && hit_lane {
                if it.shard {
                    gained += 1;
                    return false;
                } else if self.y < 1.15 {
                    if self.phase_t > 0.0 {
                        self.phase_t = 0.0;
                        return false;
                    }
                    dmg += 24;
                    return false;
                }
            }
            it.z < 4.5
        });
        if gained > 0 {
            self.shards += gained;
            self.score = self.score.saturating_add(gained * 90 * u32::from(mult));
            crate::push_cue(audio, AudioCue::FirePcr);
        }
        if dmg > 0 {
            self.shield = (self.shield - dmg).max(0);
            crate::push_cue(audio, AudioCue::CoreHit);
            self.caption = format!("DMA monolith hit! -{dmg} shield.");
            if self.shield <= 0 {
                self.over = true;
                self.won = false;
                self.caption = "BREACH: Runner hull disabled on the ridge.".to_owned();
                return;
            }
        }
        if self.dist >= GOAL_DIST {
            self.won = true;
            self.over = true;
            crate::push_cue(audio, AudioCue::Victory);
            self.caption = format!(
                "VICTORY! Summit Ridge cleared — Grade {} ({} pts).",
                self.grade(),
                self.score
            );
        }
    }

    pub fn render(&self, ctx: &mut DrawCtx<'_>) -> Result<HudOut, u32> {
        let eye = [self.lane_x * 0.35 + ctx.cam_angle.sin() * 2.0, 4.4, 8.6];
        ctx.clear([0.055, 0.068, 0.118])?;
        ctx.camera(eye, [self.lane_x * 0.35, 0.6, -12.0], 0.78)?;

        let scroll = (self.dist * 0.5) % 4.0;
        for row in 0..10 {
            let z = -row as f32 * 4.0 + scroll;
            for lane in -1i32..=1i32 {
                let col = if (row + lane.abs()) % 2 == 0 {
                    [0.17, 0.21, 0.31, 1.0]
                } else {
                    [0.13, 0.16, 0.24, 1.0]
                };
                ctx.draw(
                    MeshId::Tile,
                    Mat4::translate(lane as f32 * LANE_W, -0.15, z)
                        .matmul(Mat4::scale(2.3, 1.0, 3.8)),
                    col,
                    [0.25, 0.05, 0.0, 0.0],
                )?;
            }
        }
        for i in 0..4 {
            let rz = -((self.dist * 0.8 + i as f32 * 9.0) % 36.0) + 1.0;
            ctx.draw(
                MeshId::Ring,
                Mat4::translate(0.0, 1.8, rz).matmul(Mat4::scale(5.4, 3.2, 1.0)),
                [0.49, 0.83, 0.99, 1.0],
                [0.6, 0.28, 0.0, 0.0],
            )?;
        }
        let craft_col = if self.phase_t > 0.0 {
            [0.34, 0.92, 0.78, 1.0]
        } else if self.sprint_t > 0.0 {
            [0.992, 0.643, 0.686, 1.0]
        } else {
            [0.957, 0.447, 0.714, 1.0]
        };
        ctx.draw(
            MeshId::Craft,
            Mat4::translate(self.lane_x, self.y + 0.15, 0.0)
                .matmul(Mat4::rotate_z(
                    -(f32::from(self.lane) * LANE_W - self.lane_x) * 0.18,
                ))
                .matmul(Mat4::scale(1.05, 1.05, 1.05)),
            craft_col,
            [1.0, 0.55, 0.0, 0.0],
        )?;
        for it in &self.items {
            let x = f32::from(it.lane) * LANE_W;
            if it.shard {
                ctx.draw(
                    MeshId::Enemy,
                    Mat4::translate(x, 0.75, it.z)
                        .matmul(Mat4::rotate_y(if ctx.reduced {
                            0.0
                        } else {
                            ctx.time_s * 3.0
                        }))
                        .matmul(Mat4::scale(0.85, 0.85, 0.85)),
                    if ctx.cvd {
                        [0.95, 0.82, 0.25, 1.0]
                    } else {
                        [0.49, 0.83, 0.99, 1.0]
                    },
                    [0.95, 0.5, 0.0, 0.0],
                )?;
            } else {
                ctx.draw(
                    MeshId::TurretPcr,
                    Mat4::translate(x, 0.0, it.z).matmul(Mat4::scale(1.3, 1.1, 0.9)),
                    [0.96, 0.24, 0.38, 1.0],
                    [0.9, 0.35, 0.0, 0.0],
                )?;
            }
        }
        let grade = self.grade();
        Ok(HudOut {
            m: [
                format!("{:.0}m", self.dist.min(GOAL_DIST)),
                self.shield.to_string(),
                self.score.to_string(),
                self.shards.to_string(),
                match self.lane {
                    -1 => "L",
                    1 => "R",
                    _ => "C",
                }
                .to_owned(),
                if self.phase_t > 0.0 {
                    "ON".to_owned()
                } else if self.phase_cd > 0.0 {
                    format!("{:.0}s", self.phase_cd)
                } else {
                    "READY".to_owned()
                },
                if self.sprint_t > 0.0 { "2X" } else { "1X" }.to_owned(),
            ],
            grade,
            caption: self.caption.clone(),
            won: self.won,
            over: self.over,
            overdrive: self.sprint_t > 0.0,
            summary: format!(
                "Summit Ridge | {:.0}m/1500m | Grade {grade} | Score {} | Shards {}",
                self.dist.min(GOAL_DIST),
                self.score,
                self.shards
            ),
        })
    }
}
