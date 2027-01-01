//! `Summit Fort` — 3D Neon Fortress isometric trench assault for Mandrh OS.

use crate::math::Mat4;
use crate::protocol::{
    AudioCue, HELD_DOWN, HELD_LEFT, HELD_RIGHT, HELD_UP, IN_ACT_1, IN_ACT_2, IN_ACT_3, IN_ACT_LEFT,
    IN_ACT_RIGHT, IN_ACT_SPACE, IN_ACT_U, MeshId,
};
use crate::{DrawCtx, FrameInput, HudOut};

const MAX_SECTOR: u8 = 3;
const ALT_MIN: f32 = 0.35;
const ALT_MAX: f32 = 3.2;
const LANE_HALF: f32 = 4.2;
const GATE_SPAN: f32 = 16.0;

#[derive(Clone, Copy)]
struct Gate {
    z: f32,
    gap_y: f32,
    gap_h: f32,
    solid: bool,
}

#[derive(Clone, Copy)]
struct Target {
    x: f32,
    z: f32,
    y: f32,
    is_silo: bool,
    alive: bool,
    cd: f32,
}

#[derive(Clone, Copy)]
struct Shot {
    x: f32,
    y: f32,
    z: f32,
    vz: f32,
    friendly: bool,
}

#[derive(Clone)]
struct Snap {
    score: u32,
    lives: i32,
    fuel: f32,
    x: f32,
    alt: f32,
    gates: Vec<Gate>,
    targets: Vec<Target>,
}

/// Deterministic `Summit Fort` state.
pub struct FortGame {
    sector: u8,
    score: u32,
    lives: i32,
    fuel: f32,
    x: f32,
    alt: f32,
    scroll_z: f32,
    progress: u32,
    quota: u32,
    fire_cd: f32,
    aegis_t: f32,
    aegis_ready: bool,
    undo_used: bool,
    snap: Option<Snap>,
    gates: Vec<Gate>,
    targets: Vec<Target>,
    shots: Vec<Shot>,
    won: bool,
    over: bool,
    caption: &'static str,
    prev_act: u8,
}

impl FortGame {
    pub fn new(_utc_day: u32) -> Self {
        let mut g = Self {
            sector: 1,
            score: 0,
            lives: 3,
            fuel: 100.0,
            x: 0.0,
            alt: 1.5,
            scroll_z: 0.0,
            progress: 0,
            quota: 6,
            fire_cd: 0.0,
            aegis_t: 0.0,
            aegis_ready: true,
            undo_used: false,
            snap: None,
            gates: Vec::new(),
            targets: Vec::new(),
            shots: Vec::new(),
            won: false,
            over: false,
            caption: "A/D lane, W/S altitude (match shadow), Space/1 fire, 3 Aegis Phase, U Fork-Undo.",
            prev_act: 0,
        };
        g.load_sector(1);
        g
    }

    pub fn targets_alive(&self) -> usize {
        self.targets.iter().filter(|t| t.alive).count()
    }

    #[cfg(test)]
    fn shot_count(&self) -> usize {
        self.shots.len()
    }

    fn load_sector(&mut self, sector: u8) {
        self.sector = sector.min(MAX_SECTOR);
        self.x = 0.0;
        self.alt = 1.5;
        self.fuel = 100.0;
        self.scroll_z = 0.0;
        self.progress = 0;
        self.quota = 5 + u32::from(self.sector);
        self.fire_cd = 0.0;
        self.aegis_t = 0.0;
        self.shots.clear();
        self.gates.clear();
        self.targets.clear();
        for i in 0..4 {
            let z = 9.0 + (i as f32) * 7.5;
            let gap_y = 0.9 + ((i + usize::from(self.sector)) % 3) as f32 * 0.75;
            self.gates.push(Gate {
                z,
                gap_y,
                gap_h: (1.15 - f32::from(self.sector - 1) * 0.08).max(0.85),
                solid: true,
            });
        }
        for i in 0..6 {
            let z = 7.0 + (i as f32) * 4.8;
            let lane = match i % 3 {
                0 => -2.4,
                1 => 0.0,
                _ => 2.4,
            };
            let is_silo = i % 2 == 0;
            self.targets.push(Target {
                x: lane,
                z,
                y: if is_silo { 0.45 } else { 0.95 },
                is_silo,
                alive: true,
                cd: 1.4 + (i as f32) * 0.35,
            });
        }
    }

    fn save_snap(&mut self) {
        self.snap = Some(Snap {
            score: self.score,
            lives: self.lives,
            fuel: self.fuel,
            x: self.x,
            alt: self.alt,
            gates: self.gates.clone(),
            targets: self.targets.clone(),
        });
    }

    fn lose_life(&mut self, msg: &'static str, aud: &mut Vec<u8>) {
        self.lives -= 1;
        crate::push_cue(aud, AudioCue::CoreHit);
        if self.lives <= 0 {
            self.over = true;
            self.caption = "Fortress run lost! Press R to relaunch Sector 1.";
        } else {
            self.fuel = 100.0;
            self.x = 0.0;
            self.alt = 1.6;
            self.shots.clear();
            self.caption = msg;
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
            self.fuel = sn.fuel;
            self.x = sn.x;
            self.alt = sn.alt;
            self.gates = sn.gates;
            self.targets = sn.targets;
            self.shots.clear();
            self.aegis_t = 0.0;
            self.caption = "Fork-Undo restored the pre-phase fortress snapshot.";
            crate::push_cue(aud, AudioCue::Upgrade);
            return;
        }

        if edge & IN_ACT_3 != 0 && self.aegis_ready {
            self.save_snap();
            self.aegis_ready = false;
            self.aegis_t = 3.0;
            self.fuel = (self.fuel + 30.0).min(100.0);
            self.shots.retain(|s| s.friendly);
            self.caption = "Aegis Phase online! Gates phased, fuel +30%, flak cleared.";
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
        let climb = (if inp.held & HELD_UP != 0 || edge & IN_ACT_2 != 0 {
            1.0
        } else {
            0.0
        }) - (if inp.held & HELD_DOWN != 0 { 1.0 } else { 0.0 });
        self.x = (self.x + steer * 5.2 * dt).clamp(-LANE_HALF, LANE_HALF);
        self.alt = (self.alt + climb * 3.1 * dt).clamp(ALT_MIN, ALT_MAX);

        self.fire_cd = (self.fire_cd - dt).max(0.0);
        if (edge & (IN_ACT_1 | IN_ACT_SPACE) != 0) && self.fire_cd == 0.0 {
            if self.snap.is_none() {
                self.save_snap();
            }
            self.fire_cd = 0.14;
            self.shots.push(Shot {
                x: self.x,
                y: self.alt,
                z: 0.9,
                vz: 16.5,
                friendly: true,
            });
            crate::push_cue(aud, AudioCue::FireRail);
        }

        let speed = 5.4 + f32::from(self.sector - 1) * 0.85;
        self.scroll_z += speed * dt;
        self.fuel = (self.fuel - (3.6 + f32::from(self.sector - 1) * 0.5) * dt).max(0.0);
        if self.fuel <= 0.0 {
            self.lose_life("Fuel tank empty! Destroy silos to refill.", aud);
            return;
        }

        let shield = self.aegis_t > 0.0;
        let mut gate_hit = false;
        for (idx, g) in self.gates.iter_mut().enumerate() {
            g.z -= speed * dt;
            if g.solid && !shield && g.z.abs() < 0.55 {
                let clear =
                    self.alt >= g.gap_y - g.gap_h * 0.5 && self.alt <= g.gap_y + g.gap_h * 0.5;
                if !clear {
                    gate_hit = true;
                }
            }
            if g.z < -2.0 {
                g.z += 30.0;
                g.gap_y = 0.85 + ((idx + usize::from(self.sector)) % 3) as f32 * 0.72;
                self.score += 75;
            }
        }
        if gate_hit {
            self.lose_life("Barrier gate collision! Align altitude to gap.", aud);
            return;
        }

        let mut new_enemy_shots = Vec::new();
        for t in &mut self.targets {
            t.z -= speed * dt;
            if t.alive {
                t.cd -= dt;
                if t.cd <= 0.0 && t.z > 4.0 && t.z < 20.0 && !t.is_silo {
                    t.cd = (2.1 - f32::from(self.sector - 1) * 0.25).max(1.2);
                    new_enemy_shots.push(Shot {
                        x: t.x,
                        y: t.y + 0.5,
                        z: t.z - 0.5,
                        vz: -10.5,
                        friendly: false,
                    });
                }
            }
            if t.z < -2.5 {
                t.z += GATE_SPAN * 1.8;
                t.alive = true;
                t.cd = 1.6;
            }
        }
        self.shots.extend(new_enemy_shots);

        let mut si = 0;
        let mut player_hit = false;
        while si < self.shots.len() {
            self.shots[si].z += self.shots[si].vz * dt;
            let s = self.shots[si];
            if s.z < -2.0 || s.z > 28.0 {
                self.shots.swap_remove(si);
                continue;
            }
            if s.friendly {
                let mut hit = false;
                for t in &mut self.targets {
                    if t.alive
                        && (s.x - t.x).abs() < 1.05
                        && (s.z - t.z).abs() < 1.35
                        && (s.y - t.y).abs() < 1.7
                    {
                        t.alive = false;
                        hit = true;
                        self.progress += 1;
                        if t.is_silo {
                            self.fuel = (self.fuel + 22.0).min(100.0);
                            self.score += 150;
                        } else {
                            self.score += 200;
                        }
                        crate::push_cue(aud, AudioCue::Build);
                        *pulse = 0.6;
                        break;
                    }
                }
                if hit {
                    self.shots.swap_remove(si);
                    continue;
                }
            } else if !shield
                && (s.x - self.x).abs() < 0.85
                && (s.z - 0.4).abs() < 0.9
                && (s.y - self.alt).abs() < 0.9
            {
                player_hit = true;
                self.shots.swap_remove(si);
                continue;
            }
            si += 1;
        }
        if player_hit {
            self.lose_life("Turret flak impact! Evade laterally or climb.", aud);
            return;
        }

        if self.progress >= self.quota {
            self.score += (self.fuel as u32) * 10;
            crate::push_cue(aud, AudioCue::Victory);
            if self.sector >= MAX_SECTOR {
                self.won = true;
                self.caption = "Fortress cleared! All 3 sectors secured.";
            } else {
                let next = self.sector + 1;
                self.load_sector(next);
                self.caption = "Sector clear! Entering deeper fortress trench.";
            }
        }
    }

    pub fn render(&self, ctx: &mut DrawCtx<'_>) -> Result<HudOut, u32> {
        // Trench deck base
        for tile_i in 0..8 {
            let z = (tile_i as f32 * 4.0) - (self.scroll_z % 4.0);
            ctx.draw(
                MeshId::Tile,
                Mat4::translate(0.0, -0.35, z).matmul(Mat4::scale(9.6, 0.25, 3.8)),
                [0.14, 0.11, 0.22, 1.0],
                [0.25, 0.55, 0.1, 0.0],
            )?;
        }
        // Deck altitude shadow directly under craft
        ctx.draw(
            MeshId::Ring,
            Mat4::translate(self.x, -0.15, 0.4).matmul(Mat4::scale(0.95, 0.08, 0.95)),
            [0.98, 0.36, 0.52, 0.85],
            [0.9, 0.2, 0.7, 0.0],
        )?;
        // Barrier gates with altitude gaps
        for g in &self.gates {
            if !g.solid {
                continue;
            }
            let alpha = if self.aegis_t > 0.0 { 0.35 } else { 1.0 };
            let low_h = (g.gap_y - g.gap_h * 0.5).max(0.1);
            let high_y = g.gap_y + g.gap_h * 0.5;
            let high_h = (4.0 - high_y).max(0.1);
            ctx.draw(
                MeshId::Tile,
                Mat4::translate(0.0, low_h * 0.5, g.z).matmul(Mat4::scale(9.4, low_h, 0.55)),
                [0.92, 0.28, 0.48, alpha],
                [0.75, 0.25, 0.7, 0.0],
            )?;
            ctx.draw(
                MeshId::Tile,
                Mat4::translate(0.0, high_y + high_h * 0.5, g.z)
                    .matmul(Mat4::scale(9.4, high_h, 0.55)),
                [0.92, 0.28, 0.48, alpha],
                [0.75, 0.25, 0.7, 0.0],
            )?;
        }
        // Fuel silos & turrets
        for t in &self.targets {
            if !t.alive {
                continue;
            }
            if t.is_silo {
                ctx.draw(
                    MeshId::Core,
                    Mat4::translate(t.x, 0.45, t.z).matmul(Mat4::scale(0.65, 0.95, 0.65)),
                    [0.98, 0.72, 0.22, 1.0],
                    [0.85, 0.2, 0.9, 0.0],
                )?;
            } else {
                ctx.draw(
                    MeshId::TurretRail,
                    Mat4::translate(t.x, 0.65, t.z).matmul(Mat4::scale(0.7, 0.9, 0.7)),
                    [0.96, 0.34, 0.68, 1.0],
                    [0.85, 0.25, 0.9, 0.0],
                )?;
            }
        }
        // Active shots
        for s in &self.shots {
            ctx.draw(
                MeshId::Beam,
                Mat4::translate(s.x, s.y, s.z).matmul(Mat4::scale(0.24, 0.24, 0.85)),
                if s.friendly {
                    [0.24, 0.94, 0.98, 1.0]
                } else {
                    [0.98, 0.34, 0.26, 1.0]
                },
                [0.9, 0.2, 1.3, 0.0],
            )?;
        }
        // Player craft + Aegis Phase ring
        if self.aegis_t > 0.0 {
            ctx.draw(
                MeshId::Ring,
                Mat4::translate(self.x, self.alt, 0.4).matmul(Mat4::scale(1.6, 1.6, 1.6)),
                [0.24, 0.94, 0.98, 1.0],
                [0.9, 0.15, 1.3, 0.0],
            )?;
        }
        ctx.draw(
            MeshId::Craft,
            Mat4::translate(self.x, self.alt, 0.4).matmul(Mat4::scale(0.95, 0.52, 1.05)),
            if self.aegis_t > 0.0 {
                [0.92, 0.96, 1.0, 1.0]
            } else {
                [0.28, 0.95, 0.74, 1.0]
            },
            [0.9, 0.2, 1.1, 0.0],
        )?;
        Ok(HudOut {
            m: [
                format!("{}%", self.fuel.round() as u32),
                format!("{}/{}", self.progress, self.quota),
                format!("{}", self.score),
                format!("S{}", self.sector),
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
            } else if self.score >= 600 {
                "A"
            } else {
                "B"
            },
            caption: self.caption.to_owned(),
            won: self.won,
            over: self.over,
            overdrive: self.aegis_t > 0.0,
            summary: format!(
                "Summit Fort | Fuel {}% | Score {}",
                self.fuel.round() as u32,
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
    fn summit_fort_initializes_flies_fires_aegis_and_fork_undos() {
        let mut g = FortGame::new(20270101);
        let (mut aud, mut pulse) = (Vec::new(), 0.0);
        assert_eq!(g.targets_alive(), 6);
        let mut fire = idle();
        fire.act = IN_ACT_1;
        g.tick(fire, &mut aud, &mut pulse);
        assert!(g.shot_count() >= 1);
        let mut climb = idle();
        climb.held = HELD_UP;
        g.tick(climb, &mut aud, &mut pulse);
        assert!(g.alt > 1.5);
        let mut aegis = idle();
        aegis.act = IN_ACT_3;
        g.tick(aegis, &mut aud, &mut pulse);
        assert!(g.aegis_t > 0.0);
        let mut undo = idle();
        undo.act = IN_ACT_U;
        g.tick(undo, &mut aud, &mut pulse);
        assert!(g.undo_used);
        assert_eq!(g.shot_count(), 0);
        assert_eq!(g.aegis_t, 0.0);
    }
}
