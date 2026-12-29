//! `Summit Vortex` — 3D Neon Web Vortex / Tube Shooter for Mandrh OS.

use crate::math::Mat4;
use crate::protocol::{
    AudioCue, HELD_LEFT, HELD_RIGHT, HELD_SPACE, IN_ACT_3, IN_ACT_LEFT, IN_ACT_RIGHT, IN_ACT_SPACE,
    IN_ACT_U, MeshId,
};
use crate::{DrawCtx, FrameInput, HudOut};

const LANES: usize = 12;
const MAX_SECTOR: u8 = 3;
const MAX_BOLTS: usize = 18;
const MAX_ENEMIES: usize = 24;
const NEAR_Z: f32 = 0.0;
const FAR_Z: f32 = -16.0;

#[derive(Clone, Copy, PartialEq, Eq)]
enum EnemyKind {
    Flipper,
    Tanker,
    Pulsar,
}

#[derive(Clone, Copy)]
struct Enemy {
    kind: EnemyKind,
    lane: usize,
    depth: f32,
    speed: f32,
    hop_cd: f32,
    pulse_t: f32,
}

#[derive(Clone, Copy)]
struct Bolt {
    lane: usize,
    depth: f32,
}

#[derive(Clone)]
struct Checkpoint {
    score: u32,
    lives: u8,
    lane: usize,
    wave_left: usize,
    enemies: Vec<Enemy>,
}

fn lane_radius(lane: usize, sector: u8) -> f32 {
    match sector {
        1 => 4.9,
        2 => {
            if lane.is_multiple_of(2) {
                5.3
            } else {
                3.7
            }
        }
        _ => {
            if lane.is_multiple_of(3) {
                5.3
            } else {
                3.5
            }
        }
    }
}

fn lane_pos(lane: usize, depth: f32, sector: u8) -> [f32; 3] {
    let a = ((lane as f32) + 0.5) * (std::f32::consts::TAU / LANES as f32)
        - std::f32::consts::FRAC_PI_2;
    let rn = lane_radius(lane, sector);
    let rf = rn * 0.21;
    let d = depth.clamp(0.0, 1.0);
    let r = rn + (rf - rn) * d;
    [a.cos() * r, a.sin() * r, NEAR_Z + (FAR_Z - NEAR_Z) * d]
}

fn wrap_lane(lane: usize, delta: i32) -> usize {
    ((lane as i64 + i64::from(delta)).rem_euclid(LANES as i64)) as usize
}

/// Pure-Rust deterministic `Summit Vortex` simulation with Aegis Superzapper & Fork-Undo.
pub struct VortexGame {
    seed: u64,
    sector: u8,
    score: u32,
    lives: u8,
    lane: usize,
    step_cd: f32,
    fire_cd: f32,
    wave_left: usize,
    spawn_cd: f32,
    enemies: Vec<Enemy>,
    bolts: Vec<Bolt>,
    aegis_t: f32,
    aegis_cd: f32,
    undo_used: bool,
    undo_snap: Option<Checkpoint>,
    time_s: f32,
    won: bool,
    over: bool,
    caption: String,
}

impl VortexGame {
    pub fn new(utc_day: u32) -> Self {
        let mut g = Self {
            seed: u64::from(utc_day).wrapping_mul(0x9E37_79B9) ^ 0x564F_5254,
            sector: 1,
            score: 0,
            lives: 3,
            lane: 0,
            step_cd: 0.0,
            fire_cd: 0.0,
            wave_left: 0,
            spawn_cd: 0.5,
            enemies: Vec::with_capacity(MAX_ENEMIES),
            bolts: Vec::with_capacity(MAX_BOLTS),
            aegis_t: 0.0,
            aegis_cd: 0.0,
            undo_used: false,
            undo_snap: None,
            time_s: 0.0,
            won: false,
            over: false,
            caption: String::new(),
        };
        g.load_sector(1);
        g
    }

    fn next_rand(&mut self) -> u64 {
        self.seed = self.seed.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.seed;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn load_sector(&mut self, sector: u8) {
        self.sector = sector.clamp(1, MAX_SECTOR);
        self.lane = 0;
        self.step_cd = 0.0;
        self.fire_cd = 0.0;
        self.bolts.clear();
        self.enemies.clear();
        self.wave_left = 10usize + usize::from(self.sector - 1) * 5;
        self.spawn_cd = 0.45;
        for i in 0..3 {
            self.enemies.push(Enemy {
                kind: if i == 1 {
                    EnemyKind::Tanker
                } else {
                    EnemyKind::Flipper
                },
                lane: (i * 4) % LANES,
                depth: 0.72 + (i as f32) * 0.1,
                speed: 0.17 + f32::from(self.sector - 1) * 0.035,
                hop_cd: 0.9,
                pulse_t: 0.0,
            });
        }
        self.undo_used = false;
        self.undo_snap = Some(Checkpoint {
            score: self.score,
            lives: self.lives,
            lane: self.lane,
            wave_left: self.wave_left,
            enemies: self.enemies.clone(),
        });
        self.caption =
            "A/D orbits rim, Space fires, [3] Aegis Superzapper, [U] Fork-Undo.".to_owned();
    }

    fn spawn_enemy(&mut self) {
        if self.wave_left == 0 || self.enemies.len() >= MAX_ENEMIES {
            return;
        }
        let r = self.next_rand();
        let kind = match (r >> 8) % 5 {
            0 => EnemyKind::Tanker,
            1 if self.sector >= 2 => EnemyKind::Pulsar,
            _ => EnemyKind::Flipper,
        };
        self.enemies.push(Enemy {
            kind,
            lane: (r as usize) % LANES,
            depth: 1.0,
            speed: 0.18 + f32::from(self.sector - 1) * 0.04,
            hop_cd: 0.85,
            pulse_t: 0.0,
        });
        self.wave_left -= 1;
    }

    fn lane_electrified(&self, lane: usize) -> bool {
        self.enemies
            .iter()
            .any(|e| e.kind == EnemyKind::Pulsar && e.lane == lane && e.pulse_t > 0.72)
    }

    pub fn tick(&mut self, inp: FrameInput, audio: &mut Vec<u8>, pulse: &mut f32) {
        let dt = inp.dt.clamp(0.0, 0.05);
        self.time_s += dt;
        self.fire_cd = (self.fire_cd - dt).max(0.0);
        self.step_cd = (self.step_cd - dt).max(0.0);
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
            self.lane = cp.lane;
            self.wave_left = cp.wave_left;
            self.enemies = cp.enemies;
            self.bolts.clear();
            self.undo_used = true;
            self.aegis_t = 0.0;
            self.caption = "Fork-Undo restored sector checkpoint!".to_owned();
            crate::push_cue(audio, AudioCue::Upgrade);
            return;
        }
        if (inp.act & IN_ACT_3) != 0 && self.aegis_cd <= 0.0 {
            self.aegis_t = 2.8;
            self.aegis_cd = 8.5;
            let cleared = self.enemies.len() as u32;
            self.enemies.clear();
            self.score = self.score.saturating_add(cleared * 120);
            *pulse = 1.0;
            self.caption = "Aegis Superzapper purged the web!".to_owned();
            crate::push_cue(audio, AudioCue::Build);
        }

        if (inp.act & IN_ACT_LEFT) != 0 || ((inp.held & HELD_LEFT) != 0 && self.step_cd <= 0.0) {
            self.lane = wrap_lane(self.lane, -1);
            self.step_cd = 0.11;
        } else if (inp.act & IN_ACT_RIGHT) != 0
            || ((inp.held & HELD_RIGHT) != 0 && self.step_cd <= 0.0)
        {
            self.lane = wrap_lane(self.lane, 1);
            self.step_cd = 0.11;
        }

        if ((inp.act & IN_ACT_SPACE) != 0 || (inp.held & HELD_SPACE) != 0)
            && self.fire_cd <= 0.0
            && self.bolts.len() < MAX_BOLTS
        {
            self.bolts.push(Bolt {
                lane: self.lane,
                depth: 0.02,
            });
            self.fire_cd = 0.13;
            crate::push_cue(audio, AudioCue::FirePcr);
        }

        if self.wave_left > 0 {
            self.spawn_cd -= dt;
            if self.spawn_cd <= 0.0 {
                self.spawn_enemy();
                self.spawn_cd = (1.15 - f32::from(self.sector - 1) * 0.22).max(0.45);
            }
        }

        let mut bi = 0;
        let mut splits = Vec::new();
        while bi < self.bolts.len() {
            self.bolts[bi].depth += 1.65 * dt;
            let b = self.bolts[bi];
            if b.depth > 1.04 {
                self.bolts.swap_remove(bi);
                continue;
            }
            let mut hit = false;
            let mut ei = 0;
            while ei < self.enemies.len() {
                let e = self.enemies[ei];
                if e.lane == b.lane && (e.depth - b.depth).abs() < 0.11 {
                    self.score = self.score.saturating_add(match e.kind {
                        EnemyKind::Flipper => 150,
                        EnemyKind::Tanker => 250,
                        EnemyKind::Pulsar => 200,
                    });
                    if e.kind == EnemyKind::Tanker {
                        splits.push((wrap_lane(e.lane, -1), e.depth));
                        splits.push((wrap_lane(e.lane, 1), e.depth));
                    }
                    self.enemies.swap_remove(ei);
                    crate::push_cue(audio, AudioCue::FireSpire);
                    *pulse = (*pulse).max(0.45);
                    hit = true;
                    break;
                }
                ei += 1;
            }
            if hit {
                self.bolts.swap_remove(bi);
            } else {
                bi += 1;
            }
        }
        for (lane, depth) in splits {
            if self.enemies.len() < MAX_ENEMIES {
                self.enemies.push(Enemy {
                    kind: EnemyKind::Flipper,
                    lane,
                    depth: depth.clamp(0.08, 0.95),
                    speed: 0.22 + f32::from(self.sector - 1) * 0.04,
                    hop_cd: 0.7,
                    pulse_t: 0.0,
                });
            }
        }

        let shielded = self.aegis_t > 0.0;
        let mut breach = false;
        for e in &mut self.enemies {
            if e.depth > 0.0 {
                e.depth = (e.depth - e.speed * dt).max(0.0);
                if e.kind == EnemyKind::Pulsar {
                    e.pulse_t = (e.pulse_t + dt * 0.85).fract();
                }
            } else {
                e.hop_cd -= dt;
                if e.hop_cd <= 0.0 {
                    let cw = (self.lane as i32 - e.lane as i32).rem_euclid(LANES as i32);
                    let dir = if cw == 0 {
                        0
                    } else if cw <= (LANES as i32) / 2 {
                        1
                    } else {
                        -1
                    };
                    e.lane = wrap_lane(e.lane, dir);
                    e.hop_cd = 0.65;
                }
                if e.lane == self.lane && !shielded {
                    breach = true;
                }
            }
        }
        if !shielded && self.lane_electrified(self.lane) {
            breach = true;
        }
        if breach {
            crate::push_cue(audio, AudioCue::CoreHit);
            *pulse = 1.0;
            self.lives = self.lives.saturating_sub(1);
            if self.lives == 0 {
                self.over = true;
                self.caption = "Rim breached! Press R to restart.".to_owned();
            } else {
                self.load_sector(self.sector);
            }
            return;
        }

        if self.wave_left == 0 && self.enemies.is_empty() {
            self.score = self.score.saturating_add(600 * u32::from(self.sector));
            if self.sector >= MAX_SECTOR {
                self.won = true;
                self.caption = "All 3 Vortex Webs cleared!".to_owned();
                crate::push_cue(audio, AudioCue::Victory);
            } else {
                crate::push_cue(audio, AudioCue::WaveClear);
                self.load_sector(self.sector + 1);
            }
        }
    }

    pub fn render(&self, ctx: &mut DrawCtx<'_>) -> Result<HudOut, u32> {
        let eye = [ctx.cam_angle.sin() * 2.0, 1.3, 9.6];
        ctx.camera(eye, [0.0, 0.0, -7.0], 0.78)?;
        for l in 0..LANES {
            let p0 = lane_pos(l, 0.0, self.sector);
            let p1 = lane_pos(l, 1.0, self.sector);
            let mid = [
                (p0[0] + p1[0]) * 0.5,
                (p0[1] + p1[1]) * 0.5,
                (p0[2] + p1[2]) * 0.5,
            ];
            let active = l == self.lane;
            let shock = self.lane_electrified(l);
            let col = if shock {
                [1.0, 0.25, 0.6, 1.0]
            } else if active {
                [1.0, 0.96, 0.42, 1.0]
            } else {
                [0.24, 0.78, 0.98, 1.0]
            };
            ctx.draw_solid(
                MeshId::Tile,
                Mat4::translate(mid[0], mid[1], mid[2]).matmul(Mat4::scale(
                    if active { 0.14 } else { 0.08 },
                    0.08,
                    16.0,
                )),
                col,
                [0.45, 0.28, 0.85, 0.0],
            )?;
        }
        for e in &self.enemies {
            let p = lane_pos(e.lane, e.depth, self.sector);
            let s = 0.52 - e.depth * 0.25;
            let (mesh, col) = match e.kind {
                EnemyKind::Flipper => (MeshId::Enemy, [1.0, 0.38, 0.66, 1.0]),
                EnemyKind::Tanker => (MeshId::Core, [0.98, 0.72, 0.22, 1.0]),
                EnemyKind::Pulsar => (MeshId::Boss, [0.68, 0.42, 1.0, 1.0]),
            };
            ctx.draw_solid(
                mesh,
                Mat4::translate(p[0], p[1], p[2]).matmul(Mat4::scale(s, s, s)),
                col,
                [0.85, 0.3, 0.85, 0.0],
            )?;
        }
        for b in &self.bolts {
            let p = lane_pos(b.lane, b.depth, self.sector);
            ctx.draw_solid(
                MeshId::Beam,
                Mat4::translate(p[0], p[1], p[2]).matmul(Mat4::scale(0.12, 0.12, 0.62)),
                [1.0, 0.95, 0.45, 1.0],
                [1.0, 0.25, 0.95, 0.0],
            )?;
        }
        let cp = lane_pos(self.lane, 0.0, self.sector);
        ctx.draw(
            MeshId::Craft,
            Mat4::translate(cp[0], cp[1], cp[2]).matmul(Mat4::scale(0.65, 0.38, 0.72)),
            [0.86, 0.92, 1.0, 1.0],
            [0.5, 0.25, 0.85, 0.0],
        )?;
        if self.aegis_t > 0.0 {
            ctx.draw_solid(
                MeshId::Ring,
                Mat4::translate(cp[0], cp[1], cp[2]).matmul(Mat4::scale(0.95, 0.95, 0.18)),
                [0.98, 0.78, 0.28, 1.0],
                [0.9, 0.3, 0.85, 0.0],
            )?;
        }
        let rem = self.wave_left + self.enemies.len();
        let grade = if self.score >= 3000 {
            "S"
        } else if self.score >= 1500 {
            "A"
        } else if self.score >= 600 {
            "B"
        } else {
            "C"
        };
        Ok(HudOut {
            m: [
                rem.to_string(),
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
                "Summit Vortex | Left {rem} | Lives {} | Score {}",
                self.lives, self.score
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
    fn vortex_fires_zaps_and_fork_undo_works() {
        let mut g = VortexGame::new(20261229);
        let mut aud = Vec::new();
        let mut pulse = 0.0;
        let orig_enemies = g.enemies.len();
        assert!(orig_enemies >= 3);
        let mut inp = idle();
        inp.act = IN_ACT_SPACE | IN_ACT_3;
        g.tick(inp, &mut aud, &mut pulse);
        assert!(!g.bolts.is_empty());
        assert!(g.aegis_t > 0.0);
        assert!(g.enemies.is_empty());
        let mut undo = idle();
        undo.act = IN_ACT_U;
        g.tick(undo, &mut aud, &mut pulse);
        assert!(g.undo_used);
        assert_eq!(g.enemies.len(), orig_enemies);
    }
}
