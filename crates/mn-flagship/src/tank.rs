//! `Summit Tank` — 3D Neon Tank Arena for Mandrh OS.

use crate::math::Mat4;
use crate::protocol::{
    AudioCue, HELD_LEFT, HELD_RIGHT, IN_ACT_1, IN_ACT_2, IN_ACT_3, IN_ACT_LEFT, IN_ACT_RIGHT,
    IN_ACT_SPACE, IN_ACT_U, MeshId,
};
use crate::{DrawCtx, FrameInput, HudOut};

const HALF_X: f32 = 8.4;
const HALF_Z: f32 = 6.2;
const TANK_R: f32 = 0.62;
const SHELL_R: f32 = 0.22;
const MAX_SHELLS: usize = 24;

#[derive(Clone, Copy)]
struct Pillar {
    x: f32,
    z: f32,
    hx: f32,
    hz: f32,
}

#[derive(Clone, Copy)]
struct Shell {
    x: f32,
    z: f32,
    vx: f32,
    vz: f32,
    bounces: u8,
    ttl: f32,
    from_player: bool,
}

#[derive(Clone, Copy)]
struct Enemy {
    x: f32,
    z: f32,
    yaw: f32,
    fire_cd: f32,
    turn_t: f32,
    dir: f32,
    alive: bool,
}

#[derive(Clone, Copy)]
struct UndoSnap {
    px: f32,
    pz: f32,
    yaw: f32,
    score: u32,
    lives: u8,
}

fn sector_pillars(sector: u8) -> [Pillar; 4] {
    match sector % 3 {
        1 => [
            Pillar {
                x: -3.6,
                z: -2.0,
                hx: 0.9,
                hz: 1.2,
            },
            Pillar {
                x: 3.6,
                z: -2.0,
                hx: 0.9,
                hz: 1.2,
            },
            Pillar {
                x: -3.6,
                z: 2.2,
                hx: 0.9,
                hz: 0.9,
            },
            Pillar {
                x: 3.6,
                z: 2.2,
                hx: 0.9,
                hz: 0.9,
            },
        ],
        2 => [
            Pillar {
                x: 0.0,
                z: -2.6,
                hx: 2.1,
                hz: 0.7,
            },
            Pillar {
                x: 0.0,
                z: 2.6,
                hx: 2.1,
                hz: 0.7,
            },
            Pillar {
                x: -4.8,
                z: 0.0,
                hx: 0.7,
                hz: 1.6,
            },
            Pillar {
                x: 4.8,
                z: 0.0,
                hx: 0.7,
                hz: 1.6,
            },
        ],
        _ => [
            Pillar {
                x: -3.2,
                z: -2.5,
                hx: 1.3,
                hz: 0.7,
            },
            Pillar {
                x: 3.2,
                z: -2.5,
                hx: 1.3,
                hz: 0.7,
            },
            Pillar {
                x: -2.4,
                z: 2.1,
                hx: 0.7,
                hz: 1.4,
            },
            Pillar {
                x: 2.4,
                z: 2.1,
                hx: 0.7,
                hz: 1.4,
            },
        ],
    }
}

fn push_out_pillar(x: &mut f32, z: &mut f32, r: f32, p: Pillar) {
    let dx = *x - p.x;
    let dz = *z - p.z;
    let ox = p.hx + r - dx.abs();
    let oz = p.hz + r - dz.abs();
    if ox > 0.0 && oz > 0.0 {
        if ox < oz {
            *x += if dx >= 0.0 { ox } else { -ox };
        } else {
            *z += if dz >= 0.0 { oz } else { -oz };
        }
    }
}

pub struct TankGame {
    sector: u8,
    px: f32,
    pz: f32,
    yaw: f32,
    fire_cd: f32,
    invuln_t: f32,
    shield_t: f32,
    shield_cd: f32,
    lives: u8,
    score: u32,
    undo_used: bool,
    snap: UndoSnap,
    enemies: Vec<Enemy>,
    shells: Vec<Shell>,
    won: bool,
    over: bool,
    caption: String,
}

impl TankGame {
    pub fn new(_utc_day: u32) -> Self {
        let mut g = Self {
            sector: 1,
            px: 0.0,
            pz: 4.4,
            yaw: core::f32::consts::PI,
            fire_cd: 0.0,
            invuln_t: 1.0,
            shield_t: 0.0,
            shield_cd: 0.0,
            lives: 3,
            score: 0,
            undo_used: false,
            snap: UndoSnap {
                px: 0.0,
                pz: 4.4,
                yaw: core::f32::consts::PI,
                score: 0,
                lives: 3,
            },
            enemies: Vec::new(),
            shells: Vec::with_capacity(MAX_SHELLS),
            won: false,
            over: false,
            caption: "A/D steer, 1 Fwd, 2 Rev, 3 Aegis Shield, U Fork-Undo, Space Fire.".to_owned(),
        };
        g.spawn_sector(1);
        g
    }

    fn spawn_sector(&mut self, sector: u8) {
        self.sector = sector;
        self.px = 0.0;
        self.pz = 4.4;
        self.yaw = core::f32::consts::PI;
        self.shells.clear();
        self.undo_used = false;
        self.save_snap();
        let spawns: [(f32, f32); 5] = [
            (-5.8, -4.4),
            (5.8, -4.4),
            (0.0, -4.7),
            (-6.2, 0.2),
            (6.2, 0.2),
        ];
        let count = (2 + usize::from(sector)).min(5);
        self.enemies = spawns
            .iter()
            .take(count)
            .enumerate()
            .map(|(i, &(x, z))| Enemy {
                x,
                z,
                yaw: 0.0,
                fire_cd: 1.0 + (i as f32) * 0.45,
                turn_t: 1.0 + (i as f32) * 0.3,
                dir: if i % 2 == 0 { 1.0 } else { -1.0 },
                alive: true,
            })
            .collect();
    }

    fn save_snap(&mut self) {
        self.snap = UndoSnap {
            px: self.px,
            pz: self.pz,
            yaw: self.yaw,
            score: self.score,
            lives: self.lives,
        };
    }

    fn fire_shell(&mut self, x: f32, z: f32, yaw: f32, speed: f32, from_player: bool) {
        if self.shells.len() >= MAX_SHELLS {
            return;
        }
        let (sx, cz) = yaw.sin_cos();
        self.shells.push(Shell {
            x: x + sx * 0.88,
            z: z + cz * 0.88,
            vx: sx * speed,
            vz: cz * speed,
            bounces: 1,
            ttl: 4.5,
            from_player,
        });
    }

    pub fn tick(&mut self, inp: FrameInput, aud: &mut Vec<u8>, pulse: &mut f32) {
        if self.won || self.over {
            return;
        }
        let dt = inp.dt;
        self.fire_cd = (self.fire_cd - dt).max(0.0);
        self.invuln_t = (self.invuln_t - dt).max(0.0);
        self.shield_t = (self.shield_t - dt).max(0.0);
        self.shield_cd = (self.shield_cd - dt).max(0.0);

        if (inp.act & IN_ACT_U) != 0 && !self.undo_used {
            self.undo_used = true;
            self.px = self.snap.px;
            self.pz = self.snap.pz;
            self.yaw = self.snap.yaw;
            self.score = self.snap.score;
            self.lives = self.snap.lives;
            self.shells.clear();
            self.caption = "Fork-Undo restored sector checkpoint.".to_owned();
            aud.push(AudioCue::Upgrade as u8);
            return;
        }
        if (inp.act & IN_ACT_3) != 0 && self.shield_cd <= 0.0 {
            self.save_snap();
            self.shield_t = 2.4;
            self.shield_cd = 4.6;
            self.caption = "Aegis Shield online: incoming shells reflect!".to_owned();
            aud.push(AudioCue::Build as u8);
            *pulse = 0.7;
        }

        let turn = if (inp.act & IN_ACT_LEFT) != 0 || (inp.held & HELD_LEFT) != 0 {
            1.0
        } else if (inp.act & IN_ACT_RIGHT) != 0 || (inp.held & HELD_RIGHT) != 0 {
            -1.0
        } else {
            0.0
        };
        self.yaw += turn * 3.1 * dt;
        let drive = if (inp.act & IN_ACT_1) != 0 {
            1.0
        } else if (inp.act & IN_ACT_2) != 0 {
            -0.75
        } else {
            0.0
        };
        let (sx, cz) = self.yaw.sin_cos();
        self.px = (self.px + sx * drive * 9.0 * dt).clamp(-(HALF_X - TANK_R), HALF_X - TANK_R);
        self.pz = (self.pz + cz * drive * 9.0 * dt).clamp(-(HALF_Z - TANK_R), HALF_Z - TANK_R);
        let pillars = sector_pillars(self.sector);
        for &p in &pillars {
            push_out_pillar(&mut self.px, &mut self.pz, TANK_R, p);
        }

        if (inp.act & IN_ACT_SPACE) != 0 && self.fire_cd <= 0.0 {
            self.fire_shell(self.px, self.pz, self.yaw, 10.6, true);
            self.fire_cd = 0.28;
            aud.push(AudioCue::FireRail as u8);
        }

        let mut shots = Vec::new();
        let espeed = 1.9 + f32::from(self.sector.saturating_sub(1)) * 0.35;
        for e in &mut self.enemies {
            if !e.alive {
                continue;
            }
            e.turn_t -= dt;
            if e.turn_t <= 0.0 {
                e.dir = -e.dir;
                e.turn_t = 1.6;
            }
            e.yaw = (self.px - e.x).atan2(self.pz - e.z);
            e.x += e.dir * espeed * dt;
            if e.x.abs() > HALF_X - TANK_R {
                e.x = e.x.clamp(-(HALF_X - TANK_R), HALF_X - TANK_R);
                e.dir = -e.dir;
            }
            for &p in &pillars {
                push_out_pillar(&mut e.x, &mut e.z, TANK_R, p);
            }
            e.fire_cd -= dt;
            if e.fire_cd <= 0.0 {
                shots.push((e.x, e.z, e.yaw));
                e.fire_cd = 2.0;
            }
        }
        for (ex, ez, eyaw) in shots {
            self.fire_shell(ex, ez, eyaw, 7.6, false);
        }

        let mut next = Vec::with_capacity(self.shells.len());
        let mut hit_player = false;
        for mut sh in self.shells.drain(..) {
            sh.ttl -= dt;
            if sh.ttl <= 0.0 {
                continue;
            }
            sh.x += sh.vx * dt;
            sh.z += sh.vz * dt;
            let mut bounced = false;
            if sh.x.abs() > HALF_X - SHELL_R {
                sh.x = sh.x.clamp(-(HALF_X - SHELL_R), HALF_X - SHELL_R);
                sh.vx = -sh.vx;
                bounced = true;
            }
            if sh.z.abs() > HALF_Z - SHELL_R {
                sh.z = sh.z.clamp(-(HALF_Z - SHELL_R), HALF_Z - SHELL_R);
                sh.vz = -sh.vz;
                bounced = true;
            }
            for &p in &pillars {
                let dx = sh.x - p.x;
                let dz = sh.z - p.z;
                let ox = p.hx + SHELL_R - dx.abs();
                let oz = p.hz + SHELL_R - dz.abs();
                if ox > 0.0 && oz > 0.0 {
                    if ox < oz {
                        sh.x += if dx >= 0.0 { ox } else { -ox };
                        sh.vx = -sh.vx;
                    } else {
                        sh.z += if dz >= 0.0 { oz } else { -oz };
                        sh.vz = -sh.vz;
                    }
                    bounced = true;
                }
            }
            if bounced {
                if sh.bounces == 0 {
                    continue;
                }
                sh.bounces -= 1;
                aud.push(AudioCue::FirePcr as u8);
            }
            let mut consumed = false;
            if sh.from_player {
                for e in &mut self.enemies {
                    if e.alive && (sh.x - e.x).hypot(sh.z - e.z) < TANK_R + SHELL_R {
                        e.alive = false;
                        consumed = true;
                        self.score += 150;
                        aud.push(AudioCue::FireSpire as u8);
                        *pulse = 0.6;
                        break;
                    }
                }
            } else if (sh.x - self.px).hypot(sh.z - self.pz) < TANK_R + SHELL_R {
                if self.shield_t > 0.0 {
                    sh.from_player = true;
                    sh.vx = -sh.vx;
                    sh.vz = -sh.vz;
                    self.score += 50;
                    aud.push(AudioCue::Build as u8);
                } else if self.invuln_t <= 0.0 {
                    consumed = true;
                    hit_player = true;
                }
            }
            if !consumed {
                next.push(sh);
            }
        }
        self.shells = next;

        if hit_player {
            self.lives = self.lives.saturating_sub(1);
            self.invuln_t = 1.6;
            aud.push(AudioCue::CoreHit as u8);
            *pulse = 0.9;
            if self.lives == 0 {
                self.over = true;
                self.caption = "Hull breached! Press R or Restart.".to_owned();
                return;
            }
            self.caption = "Shield hit! Use Aegis Shield or Fork-Undo.".to_owned();
        }

        if self.enemies.iter().all(|e| !e.alive) {
            self.score += 300;
            aud.push(AudioCue::WaveClear as u8);
            if self.sector >= 3 {
                self.won = true;
                aud.push(AudioCue::Victory as u8);
                self.caption = "All 3 tank sectors cleared! Summit Tank won.".to_owned();
            } else {
                let next_sector = self.sector + 1;
                self.spawn_sector(next_sector);
                self.caption = format!("Sector {next_sector} — heavier patrol grid!");
            }
        }
    }

    pub fn render(&self, ctx: &mut DrawCtx<'_>) -> Result<HudOut, u32> {
        let eye = [
            ctx.cam_angle.sin() * 5.0,
            13.0,
            12.2 + ctx.cam_angle.cos() * 1.4,
        ];
        ctx.camera(eye, [0.0, 0.0, -0.4], 0.68)?;

        ctx.draw_solid(
            MeshId::Tile,
            Mat4::translate(0.0, -0.10, 0.0).matmul(Mat4::scale(HALF_X * 2.0, 0.2, HALF_Z * 2.0)),
            [0.08, 0.10, 0.16, 1.0],
            [0.24, 0.04, 0.18, 0.0],
        )?;
        for &p in &sector_pillars(self.sector) {
            ctx.draw_solid(
                MeshId::Tile,
                Mat4::translate(p.x, 0.56, p.z).matmul(Mat4::scale(p.hx * 2.0, 1.12, p.hz * 2.0)),
                [0.20, 0.24, 0.34, 1.0],
                [0.35, 0.08, 0.28, 0.0],
            )?;
        }
        ctx.draw_solid(
            MeshId::Craft,
            Mat4::translate(self.px, 0.42, self.pz).matmul(Mat4::scale(0.95, 0.55, 1.15)),
            [0.49, 0.83, 0.99, 1.0],
            [0.92, 0.28, 0.85, 0.0],
        )?;
        if self.shield_t > 0.0 {
            ctx.draw_solid(
                MeshId::Ring,
                Mat4::translate(self.px, 0.50, self.pz).matmul(Mat4::scale(1.18, 0.45, 1.18)),
                [0.32, 0.92, 1.0, 1.0],
                [0.95, 0.30, 0.90, 0.0],
            )?;
        }
        for e in &self.enemies {
            if e.alive {
                ctx.draw_solid(
                    MeshId::Enemy,
                    Mat4::translate(e.x, 0.44, e.z).matmul(Mat4::scale(0.95, 0.58, 1.12)),
                    [0.99, 0.34, 0.32, 1.0],
                    [0.85, 0.18, 0.55, 0.0],
                )?;
            }
        }
        for sh in &self.shells {
            let col = if sh.from_player {
                [0.22, 0.94, 0.62, 1.0]
            } else {
                [0.99, 0.45, 0.20, 1.0]
            };
            ctx.draw(
                MeshId::Ball,
                Mat4::translate(sh.x, 0.56, sh.z).matmul(Mat4::scale(0.26, 0.26, 0.26)),
                col,
                [0.95, 0.35, 0.92, 0.0],
            )?;
        }

        let alive = self.enemies.iter().filter(|e| e.alive).count();
        let grade = if self.won {
            "S"
        } else if self.score >= 600 {
            "A"
        } else if self.score >= 250 {
            "B"
        } else {
            "C"
        };
        Ok(HudOut {
            m: [
                alive.to_string(),
                self.lives.to_string(),
                self.score.to_string(),
                format!("S{}", self.sector),
                if self.shield_cd <= 0.0 { "READY" } else { "CD" }.to_owned(),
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
            overdrive: self.shield_t > 0.0,
            summary: format!(
                "Summit Tank | Foes {} | Lives {} | Score {}",
                alive, self.lives, self.score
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
    fn tank_fire_shield_and_fork_undo_work() {
        let mut g = TankGame::new(20261228);
        let mut aud = Vec::new();
        let mut pulse = 0.0;
        let mut fire = idle();
        fire.act = IN_ACT_SPACE | IN_ACT_3;
        g.tick(fire, &mut aud, &mut pulse);
        assert_eq!(g.shells.len(), 1);
        assert!(g.shield_t > 0.0);
        let mut undo = idle();
        undo.act = IN_ACT_U;
        g.tick(undo, &mut aud, &mut pulse);
        assert!(g.undo_used);
        assert!(g.shells.is_empty());
    }
}
