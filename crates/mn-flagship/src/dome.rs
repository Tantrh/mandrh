//! `Summit Dome` — 3D Neon Star Castle orbital ring siege for Mandrh OS.

use crate::math::Mat4;
use crate::protocol::{
    AudioCue, HELD_LEFT, HELD_RIGHT, HELD_UP, IN_ACT_1, IN_ACT_2, IN_ACT_3, IN_ACT_LEFT,
    IN_ACT_RIGHT, IN_ACT_SPACE, IN_ACT_U, MeshId,
};
use crate::{DrawCtx, FrameInput, HudOut};

const MAX_STAGE: u8 = 3;
const RINGS: usize = 3;
const SECTORS: usize = 12;
const RING_RADII: [f32; RINGS] = [3.1, 4.4, 5.7];
const RING_SPEEDS: [f32; RINGS] = [0.65, -0.48, 0.36];
const ARENA_X: f32 = 12.6;
const ARENA_Y: f32 = 9.0;

#[derive(Clone, Copy)]
struct Bolt {
    x: f32,
    y: f32,
    vx: f32,
    vy: f32,
    friendly: bool,
    pierce: bool,
}

#[derive(Clone, Copy)]
struct Mine {
    x: f32,
    y: f32,
}

#[derive(Clone)]
struct Snap {
    score: u32,
    lives: i32,
    x: f32,
    y: f32,
    angle: f32,
    ring_alive: [[bool; SECTORS]; RINGS],
    mines: Vec<Mine>,
}

/// Deterministic `Summit Dome` state.
pub struct DomeGame {
    stage: u8,
    score: u32,
    lives: i32,
    x: f32,
    y: f32,
    vx: f32,
    vy: f32,
    angle: f32,
    ring_rot: [f32; RINGS],
    ring_alive: [[bool; SECTORS]; RINGS],
    core_cd: f32,
    mine_cd: f32,
    aegis_t: f32,
    aegis_ready: bool,
    undo_used: bool,
    snap: Option<Snap>,
    mines: Vec<Mine>,
    bolts: Vec<Bolt>,
    won: bool,
    over: bool,
    caption: &'static str,
    prev_act: u8,
}

impl DomeGame {
    pub fn new(_utc_day: u32) -> Self {
        let mut g = Self {
            stage: 1,
            score: 0,
            lives: 3,
            x: 0.0,
            y: -8.0,
            vx: 0.0,
            vy: 0.0,
            angle: std::f32::consts::FRAC_PI_2,
            ring_rot: [0.0; RINGS],
            ring_alive: [[true; SECTORS]; RINGS],
            core_cd: 2.1,
            mine_cd: 3.2,
            aegis_t: 0.0,
            aegis_ready: true,
            undo_used: false,
            snap: None,
            mines: Vec::new(),
            bolts: Vec::new(),
            won: false,
            over: false,
            caption: "A/D rotate, W/2 thrust, Space/1 plasma, 3 Aegis Lance, U Fork-Undo.",
            prev_act: 0,
        };
        g.load_stage(1);
        g
    }

    pub fn ring_segments_alive(&self) -> usize {
        self.ring_alive
            .iter()
            .flat_map(|r| r.iter())
            .filter(|&&a| a)
            .count()
    }

    #[cfg(test)]
    fn bolt_count(&self) -> usize {
        self.bolts.len()
    }

    fn load_stage(&mut self, stage: u8) {
        self.stage = stage.min(MAX_STAGE);
        self.x = 0.0;
        self.y = -8.0;
        self.vx = 0.0;
        self.vy = 0.0;
        self.angle = std::f32::consts::FRAC_PI_2;
        self.ring_rot = [0.0; RINGS];
        self.ring_alive = [[true; SECTORS]; RINGS];
        self.core_cd = 2.1 - f32::from(self.stage - 1) * 0.25;
        self.mine_cd = 3.2 - f32::from(self.stage - 1) * 0.35;
        self.aegis_t = 0.0;
        self.mines.clear();
        self.bolts.clear();
    }

    fn save_snap(&mut self) {
        self.snap = Some(Snap {
            score: self.score,
            lives: self.lives,
            x: self.x,
            y: self.y,
            angle: self.angle,
            ring_alive: self.ring_alive,
            mines: self.mines.clone(),
        });
    }

    fn strip_outer_segment(&mut self) {
        for r in (0..RINGS).rev() {
            if let Some(seg) = self.ring_alive[r].iter_mut().find(|a| **a) {
                *seg = false;
                self.score += 100;
                break;
            }
        }
    }

    fn sector_hit(angle: f32, rot: f32) -> usize {
        let tau = std::f32::consts::TAU;
        let rel = (angle - rot).rem_euclid(tau);
        (((rel / tau) * (SECTORS as f32)) as usize).min(SECTORS - 1)
    }

    fn lose_life(&mut self, msg: &'static str, aud: &mut Vec<u8>) {
        self.lives -= 1;
        crate::push_cue(aud, AudioCue::CoreHit);
        if self.lives <= 0 {
            self.over = true;
            self.caption = "Fighter lost. Press R to restart siege.";
        } else {
            self.x = 0.0;
            self.y = -8.0;
            self.vx = 0.0;
            self.vy = 0.0;
            self.angle = std::f32::consts::FRAC_PI_2;
            self.bolts.retain(|b| b.friendly);
            self.mines.clear();
            self.caption = msg;
        }
    }

    pub fn tick(&mut self, inp: FrameInput, aud: &mut Vec<u8>, pulse: &mut f32) {
        let dt = inp.dt.clamp(0.0, 0.05);
        let fresh = inp.act & !self.prev_act;
        self.prev_act = inp.act;
        if (fresh & IN_ACT_U) != 0
            && !self.undo_used
            && let Some(s) = self.snap.take()
        {
            self.score = s.score;
            self.lives = s.lives;
            self.x = s.x;
            self.y = s.y;
            self.angle = s.angle;
            self.ring_alive = s.ring_alive;
            self.mines = s.mines;
            self.bolts.clear();
            self.aegis_t = 0.0;
            self.over = false;
            self.won = false;
            self.undo_used = true;
            self.caption = "Fork-Undo restored siege snapshot.";
            *pulse = 0.7;
            return;
        }
        if self.won || self.over {
            return;
        }
        if self.aegis_t > 0.0 {
            self.aegis_t = (self.aegis_t - dt).max(0.0);
        }

        let go_l = (inp.act & IN_ACT_LEFT) != 0 || (inp.held & HELD_LEFT) != 0;
        let go_r = (inp.act & IN_ACT_RIGHT) != 0 || (inp.held & HELD_RIGHT) != 0;
        let thrust = (inp.act & IN_ACT_2) != 0 || (inp.held & HELD_UP) != 0;
        if go_l {
            self.angle += 3.4 * dt;
        } else if go_r {
            self.angle -= 3.4 * dt;
        }
        if thrust {
            self.vx += self.angle.cos() * 14.5 * dt;
            self.vy += self.angle.sin() * 14.5 * dt;
        }
        let damp = (1.0 - 1.6 * dt).max(0.0);
        self.vx *= damp;
        self.vy *= damp;
        self.x = (self.x + self.vx * dt).clamp(-ARENA_X, ARENA_X);
        self.y = (self.y + self.vy * dt).clamp(-ARENA_Y, ARENA_Y);

        for (r, rot) in self.ring_rot.iter_mut().enumerate() {
            let scale = 1.0 + f32::from(self.stage - 1) * 0.16;
            *rot = (*rot + RING_SPEEDS[r] * scale * dt).rem_euclid(std::f32::consts::TAU);
            if r == RINGS - 1
                && self.ring_alive[r].iter().all(|&a| !a)
                && self.ring_alive[0].iter().any(|&a| a)
            {
                self.ring_alive[r] = [true; SECTORS];
            }
        }

        if (fresh & (IN_ACT_1 | IN_ACT_SPACE)) != 0 {
            self.save_snap();
            self.bolts.push(Bolt {
                x: self.x + self.angle.cos() * 0.85,
                y: self.y + self.angle.sin() * 0.85,
                vx: self.angle.cos() * 18.0,
                vy: self.angle.sin() * 18.0,
                friendly: true,
                pierce: self.aegis_t > 0.0,
            });
            crate::push_cue(aud, AudioCue::FirePcr);
        }

        if (fresh & IN_ACT_3) != 0 && self.aegis_ready {
            self.save_snap();
            self.aegis_ready = false;
            self.aegis_t = 3.0;
            self.mines.clear();
            self.bolts.retain(|b| b.friendly);
            self.strip_outer_segment();
            self.score += 150;
            self.caption = "Aegis Lance active: mines cleared and outer ring breached.";
            *pulse = 1.0;
            crate::push_cue(aud, AudioCue::Upgrade);
        }

        self.core_cd -= dt;
        if self.core_cd <= 0.0 && self.bolts.len() < 20 {
            self.core_cd = 2.3 - f32::from(self.stage - 1) * 0.25;
            let aim = self.y.atan2(self.x);
            self.bolts.push(Bolt {
                x: aim.cos() * 1.4,
                y: aim.sin() * 1.4,
                vx: aim.cos() * (8.5 + f32::from(self.stage - 1)),
                vy: aim.sin() * (8.5 + f32::from(self.stage - 1)),
                friendly: false,
                pierce: false,
            });
        }

        self.mine_cd -= dt;
        if self.mine_cd <= 0.0 && self.mines.len() < 3 + usize::from(self.stage) {
            self.mine_cd = 3.5 - f32::from(self.stage - 1) * 0.35;
            let ang = ((self.score / 10 + 47) % 360) as f32 * (std::f32::consts::TAU / 360.0);
            self.mines.push(Mine {
                x: ang.cos() * 2.1,
                y: ang.sin() * 2.1,
            });
        }

        let shield = self.aegis_t > 0.0;
        let mut bi = 0;
        while bi < self.bolts.len() {
            self.bolts[bi].x += self.bolts[bi].vx * dt;
            self.bolts[bi].y += self.bolts[bi].vy * dt;
            let b = self.bolts[bi];
            if b.x.abs() > ARENA_X + 1.5 || b.y.abs() > ARENA_Y + 1.5 {
                self.bolts.swap_remove(bi);
                continue;
            }
            if b.friendly {
                let dist = (b.x * b.x + b.y * b.y).sqrt();
                let mut consumed = false;
                if let Some(mi) = self
                    .mines
                    .iter()
                    .position(|m| (m.x - b.x).abs() < 0.75 && (m.y - b.y).abs() < 0.75)
                {
                    self.mines.swap_remove(mi);
                    self.score += 120;
                    crate::push_cue(aud, AudioCue::FireSpire);
                    consumed = !b.pierce;
                }
                if !consumed {
                    let ang = b.y.atan2(b.x);
                    for (r, &rad) in RING_RADII.iter().enumerate() {
                        if (dist - rad).abs() < 0.55 {
                            let seg = Self::sector_hit(ang, self.ring_rot[r]);
                            if self.ring_alive[r][seg] {
                                self.ring_alive[r][seg] = false;
                                self.score += 60 + (RINGS - r) as u32 * 20;
                                crate::push_cue(aud, AudioCue::Build);
                                consumed = !b.pierce;
                                break;
                            }
                        }
                    }
                }
                if !consumed && dist < 1.35 {
                    let intact = self.ring_segments_alive() as u32;
                    self.score += 800 + intact * 25;
                    crate::push_cue(aud, AudioCue::Victory);
                    if self.stage < MAX_STAGE {
                        self.load_stage(self.stage + 1);
                    } else {
                        self.won = true;
                        self.caption = "All star castles breached! Orbital victory.";
                    }
                    return;
                }
                if consumed {
                    self.bolts.swap_remove(bi);
                    continue;
                }
            } else if !shield && (b.x - self.x).abs() < 0.75 && (b.y - self.y).abs() < 0.75 {
                self.lose_life("Core plasma hit! Respawning outer orbit.", aud);
                return;
            }
            bi += 1;
        }

        let m_speed = 2.0 + f32::from(self.stage - 1) * 0.35;
        let mut hit_mine = false;
        for m in &mut self.mines {
            let dx = self.x - m.x;
            let dy = self.y - m.y;
            let len = (dx * dx + dy * dy).sqrt().max(0.001);
            m.x += (dx / len) * m_speed * dt;
            m.y += (dy / len) * m_speed * dt;
            if !shield && len < 0.85 {
                hit_mine = true;
            }
        }
        if hit_mine {
            self.lose_life("Homing mine impact! Respawning outer orbit.", aud);
        }
    }

    pub fn render(&self, ctx: &mut DrawCtx<'_>) -> Result<HudOut, u32> {
        ctx.draw(
            MeshId::Core,
            Mat4::translate(0.0, 0.0, 0.0).matmul(Mat4::scale(1.1, 1.1, 1.1)),
            [0.98, 0.28, 0.36, 1.0],
            [0.85, 0.2, 1.3, 0.0],
        )?;
        let step_a = std::f32::consts::TAU / (SECTORS as f32);
        for (r, &rad) in RING_RADII.iter().enumerate() {
            let col = if r == 0 {
                [0.98, 0.32, 0.42, 1.0]
            } else if r == 1 {
                [0.98, 0.68, 0.22, 1.0]
            } else {
                [0.24, 0.94, 0.98, 1.0]
            };
            for seg in 0..SECTORS {
                if !self.ring_alive[r][seg] {
                    continue;
                }
                let a = self.ring_rot[r] + (seg as f32 + 0.5) * step_a;
                ctx.draw(
                    MeshId::Tile,
                    Mat4::translate(a.cos() * rad, a.sin() * rad, 0.0)
                        .matmul(Mat4::scale(0.55, 0.95, 0.45)),
                    col,
                    [0.75, 0.25, 0.75, 0.0],
                )?;
            }
        }
        if self.aegis_t > 0.0 {
            ctx.draw(
                MeshId::Ring,
                Mat4::translate(self.x, self.y, 0.0).matmul(Mat4::scale(2.0, 2.0, 1.2)),
                [0.24, 0.94, 0.98, 1.0],
                [0.9, 0.15, 1.3, 0.0],
            )?;
        }
        for m in &self.mines {
            ctx.draw(
                MeshId::Enemy,
                Mat4::translate(m.x, m.y, 0.0).matmul(Mat4::scale(0.55, 0.55, 0.55)),
                [0.98, 0.45, 0.24, 1.0],
                [0.8, 0.25, 0.8, 0.0],
            )?;
        }
        for b in &self.bolts {
            ctx.draw(
                MeshId::Beam,
                Mat4::translate(b.x, b.y, 0.0).matmul(Mat4::scale(0.28, 0.28, 0.28)),
                if b.friendly {
                    [0.24, 0.94, 0.98, 1.0]
                } else {
                    [0.98, 0.3, 0.38, 1.0]
                },
                [0.9, 0.2, 1.4, 0.0],
            )?;
        }
        ctx.draw(
            MeshId::Craft,
            Mat4::translate(self.x, self.y, 0.0).matmul(Mat4::scale(0.85, 0.85, 0.6)),
            if self.aegis_t > 0.0 {
                [0.9, 0.96, 1.0, 1.0]
            } else {
                [0.25, 0.94, 0.72, 1.0]
            },
            [0.9, 0.2, 1.1, 0.0],
        )?;
        Ok(HudOut {
            m: [
                format!("{}/36", self.ring_segments_alive()),
                format!("{}", self.mines.len()),
                format!("{}", self.score),
                format!("W{}", self.stage),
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
            } else if self.score >= 500 {
                "A"
            } else {
                "B"
            },
            caption: self.caption.to_owned(),
            won: self.won,
            over: self.over,
            overdrive: self.aegis_t > 0.0,
            summary: format!(
                "Summit Dome | Segs {}/36 | Score {}",
                self.ring_segments_alive(),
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
    fn summit_dome_initializes_orbits_fires_aegis_and_fork_undos() {
        let mut g = DomeGame::new(20270101);
        let (mut aud, mut pulse) = (Vec::new(), 0.0);
        assert_eq!(g.ring_segments_alive(), 36);
        let mut fire = idle();
        fire.act = IN_ACT_1;
        g.tick(fire, &mut aud, &mut pulse);
        assert!(g.bolt_count() >= 1);
        let mut aegis = idle();
        aegis.act = IN_ACT_3;
        g.tick(aegis, &mut aud, &mut pulse);
        assert!(g.aegis_t > 0.0);
        assert_eq!(g.ring_segments_alive(), 35);
        let mut undo = idle();
        undo.act = IN_ACT_U;
        g.tick(undo, &mut aud, &mut pulse);
        assert!(g.undo_used);
        assert_eq!(g.bolt_count(), 0);
        assert_eq!(g.aegis_t, 0.0);
        assert_eq!(g.ring_segments_alive(), 36);
    }
}
