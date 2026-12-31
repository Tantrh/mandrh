//! `Summit Heli` — 3D Neon Choplifter rescue helicopter game for Mandrh OS.

use crate::math::Mat4;
use crate::protocol::{
    AudioCue, HELD_DOWN, HELD_LEFT, HELD_RIGHT, HELD_UP, IN_ACT_1, IN_ACT_2, IN_ACT_3, IN_ACT_LEFT,
    IN_ACT_RIGHT, IN_ACT_SPACE, IN_ACT_U, MeshId,
};
use crate::{DrawCtx, FrameInput, HudOut};

const MAX_STAGE: u8 = 3;
const MAX_CABIN: u32 = 8;
const BASE_X: f32 = -13.5;
const WORLD_MIN_X: f32 = -19.0;
const WORLD_MAX_X: f32 = 54.0;
const MAX_Y: f32 = 11.0;

#[derive(Clone, Copy)]
struct Bolt {
    x: f32,
    y: f32,
    vx: f32,
    vy: f32,
    friendly: bool,
}

#[derive(Clone, Copy)]
struct Bunker {
    x: f32,
    hp: u8,
}

#[derive(Clone, Copy)]
struct Unit {
    x: f32,
    y: f32,
    vx: f32,
    cd: f32,
}

#[derive(Clone)]
struct Snap {
    score: u32,
    lives: i32,
    x: f32,
    y: f32,
    cabin: u32,
    rescued: u32,
    bunkers: Vec<Bunker>,
    hostages: Vec<f32>,
    tanks: Vec<Unit>,
    drones: Vec<Unit>,
}

/// Deterministic `Summit Heli` state.
pub struct HeliGame {
    stage: u8,
    score: u32,
    lives: i32,
    x: f32,
    y: f32,
    vx: f32,
    vy: f32,
    facing: f32,
    cabin: u32,
    rescued: u32,
    target_rescues: u32,
    aegis_t: f32,
    aegis_ready: bool,
    undo_used: bool,
    snap: Option<Snap>,
    bolts: Vec<Bolt>,
    bunkers: Vec<Bunker>,
    hostages: Vec<f32>,
    tanks: Vec<Unit>,
    drones: Vec<Unit>,
    won: bool,
    over: bool,
    caption: &'static str,
    prev_act: u8,
}

impl HeliGame {
    pub fn new(_utc_day: u32) -> Self {
        let mut g = Self {
            stage: 1,
            score: 0,
            lives: 3,
            x: -16.0,
            y: 0.55,
            vx: 0.0,
            vy: 0.0,
            facing: 1.0,
            cabin: 0,
            rescued: 0,
            target_rescues: 6,
            aegis_t: 0.0,
            aegis_ready: true,
            undo_used: false,
            snap: None,
            bolts: Vec::new(),
            bunkers: Vec::new(),
            hostages: Vec::new(),
            tanks: Vec::new(),
            drones: Vec::new(),
            won: false,
            over: false,
            caption: "A/D fly, W/S/2 climb, Space/1 cannon, 3 Aegis Lift, U Fork-Undo.",
            prev_act: 0,
        };
        g.load_stage(1);
        g
    }

    #[cfg(test)]
    fn bolt_count(&self) -> usize {
        self.bolts.len()
    }

    fn load_stage(&mut self, stage: u8) {
        self.stage = stage.min(MAX_STAGE);
        self.x = -16.0;
        self.y = 0.55;
        self.vx = 0.0;
        self.vy = 0.0;
        self.facing = 1.0;
        self.cabin = 0;
        self.rescued = 0;
        let nb = 2 + usize::from(self.stage);
        self.target_rescues = (nb as u32) * 2;
        self.aegis_t = 0.0;
        self.bolts.clear();
        self.bunkers.clear();
        self.hostages.clear();
        self.tanks.clear();
        self.drones.clear();
        for i in 0..nb {
            let bx = 4.0 + (i as f32) * 11.5;
            self.bunkers.push(Bunker { x: bx, hp: 2 });
            self.tanks.push(Unit {
                x: bx + 4.5,
                y: 0.45,
                vx: if i % 2 == 0 { 2.4 } else { -2.4 },
                cd: 1.6 + (i as f32) * 0.45,
            });
            self.drones.push(Unit {
                x: bx + 2.0,
                y: 5.5 + ((i % 3) as f32) * 1.4,
                vx: if i % 2 == 0 { -3.8 } else { 3.8 },
                cd: 2.0 + (i as f32) * 0.35,
            });
        }
    }

    fn save_snap(&mut self) {
        self.snap = Some(Snap {
            score: self.score,
            lives: self.lives,
            x: self.x,
            y: self.y,
            cabin: self.cabin,
            rescued: self.rescued,
            bunkers: self.bunkers.clone(),
            hostages: self.hostages.clone(),
            tanks: self.tanks.clone(),
            drones: self.drones.clone(),
        });
    }

    fn crack_bunker(&mut self, idx: usize, aud: &mut Vec<u8>) {
        let bx = self.bunkers[idx].x;
        self.bunkers[idx].hp = self.bunkers[idx].hp.saturating_sub(1);
        if self.bunkers[idx].hp == 0 {
            self.bunkers.swap_remove(idx);
            self.score += 150;
            self.hostages.push(bx - 0.6);
            self.hostages.push(bx + 0.6);
            crate::push_cue(aud, AudioCue::WaveClear);
        }
    }

    fn lose_life(&mut self, msg: &'static str, aud: &mut Vec<u8>) {
        self.lives -= 1;
        crate::push_cue(aud, AudioCue::CoreHit);
        if self.lives <= 0 {
            self.over = true;
            self.caption = "Chopper lost. Press R to relaunch sortie.";
        } else {
            self.x = -16.0;
            self.y = 0.55;
            self.vx = 0.0;
            self.vy = 0.0;
            self.cabin = 0;
            self.bolts.retain(|b| b.friendly);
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
            self.cabin = s.cabin;
            self.rescued = s.rescued;
            self.bunkers = s.bunkers;
            self.hostages = s.hostages;
            self.tanks = s.tanks;
            self.drones = s.drones;
            self.bolts.clear();
            self.aegis_t = 0.0;
            self.over = false;
            self.won = false;
            self.undo_used = true;
            self.caption = "Fork-Undo restored sortie snapshot.";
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
        let go_u = (inp.act & IN_ACT_2) != 0 || (inp.held & HELD_UP) != 0;
        let go_d = (inp.held & HELD_DOWN) != 0;
        let ax: f32 = if go_l {
            -22.0
        } else if go_r {
            22.0
        } else {
            0.0
        };
        if ax != 0.0 {
            self.facing = ax.signum();
        }
        let ay: f32 = if go_u {
            22.0
        } else if go_d {
            -18.0
        } else {
            0.0
        };
        self.vx = (self.vx + ax * dt).clamp(-14.0, 14.0) * (1.0 - 2.2 * dt).max(0.0);
        self.vy = (self.vy + ay * dt).clamp(-9.0, 9.0) * (1.0 - 2.6 * dt).max(0.0);
        self.x = (self.x + self.vx * dt).clamp(WORLD_MIN_X, WORLD_MAX_X);
        self.y = (self.y + self.vy * dt).clamp(0.55, MAX_Y);
        if (fresh & (IN_ACT_1 | IN_ACT_SPACE)) != 0 {
            self.save_snap();
            self.bolts.push(Bolt {
                x: self.x + self.facing * 1.1,
                y: self.y - 0.1,
                vx: self.facing * 26.0,
                vy: -1.4,
                friendly: true,
            });
            crate::push_cue(aud, AudioCue::FirePcr);
        }
        if (fresh & IN_ACT_3) != 0 && self.aegis_ready {
            self.save_snap();
            self.aegis_ready = false;
            self.aegis_t = 3.5;
            self.score += 180;
            self.bolts.retain(|b| b.friendly);
            let hx = self.x;
            let mut i = 0;
            while i < self.hostages.len() && self.cabin < MAX_CABIN {
                if (self.hostages[i] - hx).abs() < 12.0 {
                    self.hostages.swap_remove(i);
                    self.cabin += 1;
                } else {
                    i += 1;
                }
            }
            self.caption = "Aegis Lift active: EMP flare shield and hostage airlift.";
            *pulse = 1.0;
            crate::push_cue(aud, AudioCue::Upgrade);
        }
        let landed = self.y <= 0.72;
        if landed && self.x <= BASE_X && self.cabin > 0 {
            let bonus = if self.cabin >= MAX_CABIN { 500 } else { 0 };
            self.score += self.cabin * 400 + bonus;
            self.rescued += self.cabin;
            self.cabin = 0;
            self.caption = "Hostages safe at Home Base!";
            crate::push_cue(aud, AudioCue::Victory);
            if self.rescued >= self.target_rescues {
                if self.stage < MAX_STAGE {
                    self.score += 1_000;
                    self.load_stage(self.stage + 1);
                } else {
                    self.won = true;
                    self.caption = "All rescue sorties cleared! Airlift victory.";
                }
                return;
            }
        }
        let mut hi = 0;
        while hi < self.hostages.len() {
            if (self.hostages[hi] - self.x).abs() < 11.0 {
                self.hostages[hi] += (self.x - self.hostages[hi]).signum() * 3.0 * dt;
            }
            if landed && self.cabin < MAX_CABIN && (self.hostages[hi] - self.x).abs() < 2.1 {
                self.hostages.swap_remove(hi);
                self.cabin += 1;
                self.score += 50;
                crate::push_cue(aud, AudioCue::WaveClear);
                continue;
            }
            hi += 1;
        }
        let mut bi = 0;
        while bi < self.bolts.len() {
            self.bolts[bi].x += self.bolts[bi].vx * dt;
            self.bolts[bi].y += self.bolts[bi].vy * dt;
            let b = self.bolts[bi];
            if b.y <= 0.0 || b.y > MAX_Y + 2.0 || b.x < WORLD_MIN_X - 2.0 || b.x > WORLD_MAX_X + 2.0
            {
                self.bolts.swap_remove(bi);
                continue;
            }
            if b.friendly {
                if let Some(k) = self
                    .bunkers
                    .iter()
                    .position(|k| (k.x - b.x).abs() < 1.3 && b.y < 1.8)
                {
                    self.bolts.swap_remove(bi);
                    self.crack_bunker(k, aud);
                    continue;
                }
                if let Some(t) = self
                    .tanks
                    .iter()
                    .position(|t| (t.x - b.x).abs() < 1.1 && b.y < 1.2)
                {
                    self.bolts.swap_remove(bi);
                    self.tanks.swap_remove(t);
                    self.score += 200;
                    crate::push_cue(aud, AudioCue::WaveClear);
                    continue;
                }
                if let Some(d) = self
                    .drones
                    .iter()
                    .position(|d| (d.x - b.x).abs() < 1.1 && (d.y - b.y).abs() < 0.9)
                {
                    self.bolts.swap_remove(bi);
                    self.drones.swap_remove(d);
                    self.score += 250;
                    crate::push_cue(aud, AudioCue::WaveClear);
                    continue;
                }
            } else if self.aegis_t <= 0.0
                && (b.x - self.x).abs() < 1.1
                && (b.y - self.y).abs() < 0.7
            {
                self.lose_life("Hit by AA shell! Relaunching at Home Base.", aud);
                return;
            }
            bi += 1;
        }
        for t in &mut self.tanks {
            if self.aegis_t <= 0.0 {
                t.x += t.vx * dt;
                if t.x < -8.0 || t.x > WORLD_MAX_X - 1.0 {
                    t.vx = -t.vx;
                }
                t.cd -= dt;
                if t.cd <= 0.0 && (t.x - self.x).abs() < 20.0 && self.bolts.len() < 24 {
                    t.cd = 2.6;
                    let dx = (self.x - t.x).clamp(-10.0, 10.0);
                    self.bolts.push(Bolt {
                        x: t.x,
                        y: 0.9,
                        vx: dx * 0.9,
                        vy: 5.5,
                        friendly: false,
                    });
                }
            }
        }
        for d in &mut self.drones {
            d.x += d.vx * dt;
            if d.x < -10.0 || d.x > WORLD_MAX_X - 1.0 {
                d.vx = -d.vx;
            }
            if (d.x - self.x).abs() < 1.1 && (d.y - self.y).abs() < 0.8 && self.aegis_t <= 0.0 {
                self.lose_life("Collided with interceptor! Relaunching.", aud);
                return;
            }
        }
    }

    pub fn render(&self, ctx: &mut DrawCtx<'_>) -> Result<HudOut, u32> {
        let cam_x = self.x.clamp(-10.0, 44.0);
        ctx.draw(
            MeshId::Tile,
            Mat4::translate(18.0 - cam_x, -0.35, 0.0).matmul(Mat4::scale(78.0, 0.5, 4.4)),
            [0.08, 0.1, 0.18, 1.0],
            [0.6, 0.5, 0.0, 0.0],
        )?;
        ctx.draw(
            MeshId::Tile,
            Mat4::translate(-16.0 - cam_x, 0.02, 0.0).matmul(Mat4::scale(5.8, 0.16, 3.0)),
            [0.24, 0.94, 0.98, 1.0],
            [0.8, 0.2, 0.9, 0.0],
        )?;
        for b in &self.bunkers {
            ctx.draw(
                MeshId::Tile,
                Mat4::translate(b.x - cam_x, 0.75, 0.0).matmul(Mat4::scale(2.2, 1.5, 1.8)),
                if b.hp > 1 {
                    [0.68, 0.55, 0.98, 1.0]
                } else {
                    [0.98, 0.35, 0.42, 1.0]
                },
                [0.8, 0.2, 0.5, 0.0],
            )?;
        }
        for &hx in &self.hostages {
            ctx.draw(
                MeshId::Ball,
                Mat4::translate(hx - cam_x, 0.55, 0.0).matmul(Mat4::scale(0.32, 0.65, 0.32)),
                [0.92, 0.98, 1.0, 1.0],
                [0.9, 0.2, 1.2, 0.0],
            )?;
        }
        for t in &self.tanks {
            ctx.draw(
                MeshId::Tile,
                Mat4::translate(t.x - cam_x, t.y, 0.0).matmul(Mat4::scale(1.4, 0.55, 0.9)),
                [0.98, 0.35, 0.42, 1.0],
                [0.8, 0.2, 0.7, 0.0],
            )?;
        }
        for d in &self.drones {
            ctx.draw(
                MeshId::Enemy,
                Mat4::translate(d.x - cam_x, d.y, 0.0).matmul(Mat4::scale(1.2, 0.45, 0.8)),
                [0.98, 0.76, 0.24, 1.0],
                [0.9, 0.2, 1.0, 0.0],
            )?;
        }
        for b in &self.bolts {
            ctx.draw(
                MeshId::Beam,
                Mat4::translate(b.x - cam_x, b.y, 0.0).matmul(Mat4::scale(0.22, 0.22, 0.22)),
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
            Mat4::translate(self.x - cam_x, self.y, 0.0).matmul(Mat4::scale(1.8, 0.7, 1.0)),
            if self.aegis_t > 0.0 {
                [0.9, 0.96, 1.0, 1.0]
            } else {
                [0.25, 0.94, 0.72, 1.0]
            },
            [0.9, 0.2, 1.1, 0.0],
        )?;
        Ok(HudOut {
            m: [
                format!("{}/{}", self.rescued, self.target_rescues),
                format!("{}/{MAX_CABIN}", self.cabin),
                format!("{}", self.score),
                format!("S{}", self.stage),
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
                "Summit Heli | Saved {}/{} | Score {}",
                self.rescued, self.target_rescues, self.score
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
    fn summit_heli_initializes_flies_fires_aegis_and_fork_undos() {
        let mut g = HeliGame::new(20261231);
        let (mut aud, mut pulse) = (Vec::new(), 0.0);
        assert!(g.bunkers.len() >= 3);
        let mut climb = idle();
        climb.act = IN_ACT_2 | IN_ACT_RIGHT;
        g.tick(climb, &mut aud, &mut pulse);
        assert!(g.y > 0.55);
        let mut fire = idle();
        fire.act = IN_ACT_1;
        g.tick(fire, &mut aud, &mut pulse);
        assert!(g.bolt_count() >= 1);
        let mut aegis = idle();
        aegis.act = IN_ACT_3;
        g.tick(aegis, &mut aud, &mut pulse);
        assert!(g.aegis_t > 0.0);
        let mut undo = idle();
        undo.act = IN_ACT_U;
        g.tick(undo, &mut aud, &mut pulse);
        assert!(g.undo_used);
        assert_eq!(g.bolt_count(), 0);
        assert_eq!(g.aegis_t, 0.0);
    }
}
