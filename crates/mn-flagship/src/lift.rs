//! `Summit Lift` — 3D Neon Elevator Action spy heist for Mandrh OS.

use crate::math::Mat4;
use crate::protocol::{
    AudioCue, HELD_DOWN, HELD_LEFT, HELD_RIGHT, HELD_UP, IN_ACT_1, IN_ACT_2, IN_ACT_3, IN_ACT_LEFT,
    IN_ACT_RIGHT, IN_ACT_SPACE, IN_ACT_U, MeshId,
};
use crate::{DrawCtx, FrameInput, HudOut};

const MAX_STAGE: u8 = 3;
const FLOORS: i32 = 5;
const FLOOR_H: f32 = 2.6;
const SHAFT_X: [f32; 2] = [-4.0, 4.0];
const MIN_X: f32 = -10.0;
const MAX_X: f32 = 10.0;
const ESCAPE_X: f32 = -8.2;

#[derive(Clone, Copy)]
struct Bolt {
    x: f32,
    y: f32,
    vx: f32,
    friendly: bool,
}

#[derive(Clone, Copy)]
struct IntelDoor {
    floor: i32,
    x: f32,
    open: bool,
}

#[derive(Clone, Copy)]
struct Guard {
    floor: i32,
    x: f32,
    vx: f32,
    cd: f32,
}

#[derive(Clone)]
struct Snap {
    score: u32,
    lives: i32,
    x: f32,
    y: f32,
    floor: i32,
    doors: Vec<IntelDoor>,
    guards: Vec<Guard>,
}

/// Deterministic `Summit Lift` state.
pub struct LiftGame {
    stage: u8,
    score: u32,
    lives: i32,
    x: f32,
    y: f32,
    floor: i32,
    facing: f32,
    crouch: bool,
    cars: [f32; 2],
    aegis_t: f32,
    aegis_ready: bool,
    undo_used: bool,
    snap: Option<Snap>,
    doors: Vec<IntelDoor>,
    guards: Vec<Guard>,
    bolts: Vec<Bolt>,
    won: bool,
    over: bool,
    caption: &'static str,
    prev_act: u8,
}

impl LiftGame {
    pub fn new(_utc_day: u32) -> Self {
        let mut g = Self {
            stage: 1,
            score: 0,
            lives: 3,
            x: -4.0,
            y: f32::from((FLOORS - 1) as u8) * FLOOR_H,
            floor: FLOORS - 1,
            facing: 1.0,
            crouch: false,
            cars: [f32::from((FLOORS - 1) as u8) * FLOOR_H, 2.0 * FLOOR_H],
            aegis_t: 0.0,
            aegis_ready: true,
            undo_used: false,
            snap: None,
            doors: Vec::new(),
            guards: Vec::new(),
            bolts: Vec::new(),
            won: false,
            over: false,
            caption: "A/D move, W/S/2 ride lifts, Space/1 pulse, 3 Aegis Blackout, U Fork-Undo.",
            prev_act: 0,
        };
        g.load_stage(1);
        g
    }

    #[cfg(test)]
    fn bolt_count(&self) -> usize {
        self.bolts.len()
    }

    fn intel_remaining(&self) -> usize {
        self.doors.iter().filter(|d| !d.open).count()
    }

    fn load_stage(&mut self, stage: u8) {
        self.stage = stage.min(MAX_STAGE);
        self.floor = FLOORS - 1;
        self.x = -4.0;
        self.y = (self.floor as f32) * FLOOR_H;
        self.facing = 1.0;
        self.crouch = false;
        self.cars = [(self.floor as f32) * FLOOR_H, 2.0 * FLOOR_H];
        self.aegis_t = 0.0;
        self.doors.clear();
        self.guards.clear();
        self.bolts.clear();
        let slots = [-7.8f32, -1.2, 1.8, 7.6];
        for f in 1..FLOORS {
            let sx = slots[((f as usize) + usize::from(self.stage - 1)) % slots.len()];
            self.doors.push(IntelDoor {
                floor: f,
                x: sx,
                open: false,
            });
            self.guards.push(Guard {
                floor: f,
                x: if sx > 0.0 { -7.0 } else { 7.0 },
                vx: if f % 2 == 0 { 2.6 } else { -2.6 },
                cd: 1.4 + (f as f32) * 0.3,
            });
        }
        self.guards.push(Guard {
            floor: 0,
            x: 6.5,
            vx: -3.0 - f32::from(self.stage - 1) * 0.4,
            cd: 1.6,
        });
    }

    fn save_snap(&mut self) {
        self.snap = Some(Snap {
            score: self.score,
            lives: self.lives,
            x: self.x,
            y: self.y,
            floor: self.floor,
            doors: self.doors.clone(),
            guards: self.guards.clone(),
        });
    }

    fn collect_door(&mut self, idx: usize, aud: &mut Vec<u8>) {
        if !self.doors[idx].open {
            self.doors[idx].open = true;
            self.score += 350;
            crate::push_cue(aud, AudioCue::WaveClear);
            self.caption = if self.intel_remaining() == 0 {
                "All intel secured! Ride to basement left garage."
            } else {
                "Classified intel acquired!"
            };
        }
    }

    fn lose_life(&mut self, msg: &'static str, aud: &mut Vec<u8>) {
        self.lives -= 1;
        crate::push_cue(aud, AudioCue::CoreHit);
        if self.lives <= 0 {
            self.over = true;
            self.caption = "Agent compromised. Press R to restart heist.";
        } else {
            self.x = -4.0;
            self.floor = FLOORS - 1;
            self.y = (self.floor as f32) * FLOOR_H;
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
            self.floor = s.floor;
            self.doors = s.doors;
            self.guards = s.guards;
            self.bolts.clear();
            self.aegis_t = 0.0;
            self.over = false;
            self.won = false;
            self.undo_used = true;
            self.caption = "Fork-Undo restored heist snapshot.";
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
        let dir: f32 = if go_l {
            -1.0
        } else if go_r {
            1.0
        } else {
            0.0
        };
        if dir != 0.0 {
            self.facing = dir;
            self.x = (self.x + dir * 7.2 * dt).clamp(MIN_X, MAX_X);
        }
        let shaft = SHAFT_X.iter().position(|&sx| (self.x - sx).abs() < 1.35);
        self.crouch = go_d && shaft.is_none();
        if let Some(si) = shaft {
            let max_y = ((FLOORS - 1) as f32) * FLOOR_H;
            if go_u {
                self.y = (self.y + 5.8 * dt).min(max_y);
            } else if go_d {
                self.y = (self.y - 5.8 * dt).max(0.0);
            } else {
                let snapped = (self.y / FLOOR_H).round().clamp(0.0, (FLOORS - 1) as f32);
                self.y += (snapped * FLOOR_H - self.y) * (dt * 12.0).min(1.0);
            }
            self.cars[si] = self.y;
            self.floor = (self.y / FLOOR_H).round().clamp(0.0, (FLOORS - 1) as f32) as i32;
        } else {
            self.y = (self.floor as f32) * FLOOR_H;
        }
        if (fresh & (IN_ACT_1 | IN_ACT_SPACE)) != 0 {
            self.save_snap();
            self.bolts.push(Bolt {
                x: self.x + self.facing * 0.7,
                y: self.y + if self.crouch { 0.45 } else { 0.85 },
                vx: self.facing * 18.0,
                friendly: true,
            });
            crate::push_cue(aud, AudioCue::FirePcr);
            for i in 0..self.doors.len() {
                if !self.doors[i].open
                    && self.doors[i].floor == self.floor
                    && (self.doors[i].x - self.x).abs() < 1.6
                {
                    self.collect_door(i, aud);
                }
            }
        }
        for i in 0..self.doors.len() {
            if !self.doors[i].open
                && self.doors[i].floor == self.floor
                && (self.doors[i].x - self.x).abs() < 0.9
            {
                self.collect_door(i, aud);
            }
        }
        if (fresh & IN_ACT_3) != 0 && self.aegis_ready {
            self.save_snap();
            self.aegis_ready = false;
            self.aegis_t = 3.5;
            self.score += 180;
            self.bolts.retain(|b| b.friendly);
            self.caption = "Aegis Blackout active: enemy fire cleared and guards stunned.";
            *pulse = 1.0;
            crate::push_cue(aud, AudioCue::Upgrade);
        }
        if self.floor == 0 && self.x <= ESCAPE_X && self.intel_remaining() == 0 {
            self.score += 1_000;
            crate::push_cue(aud, AudioCue::Victory);
            if self.stage < MAX_STAGE {
                self.load_stage(self.stage + 1);
            } else {
                self.won = true;
                self.caption = "All towers extracted! Spy heist victory.";
            }
            return;
        }
        let mut bi = 0;
        while bi < self.bolts.len() {
            self.bolts[bi].x += self.bolts[bi].vx * dt;
            let b = self.bolts[bi];
            if b.x < MIN_X - 1.5 || b.x > MAX_X + 1.5 {
                self.bolts.swap_remove(bi);
                continue;
            }
            if b.friendly {
                if let Some(gi) = self.guards.iter().position(|g| {
                    ((g.floor as f32) * FLOOR_H - b.y).abs() < 1.2 && (g.x - b.x).abs() < 0.9
                }) {
                    self.bolts.swap_remove(bi);
                    self.guards.swap_remove(gi);
                    self.score += 200;
                    crate::push_cue(aud, AudioCue::WaveClear);
                    continue;
                }
            } else if self.aegis_t <= 0.0
                && !self.crouch
                && (b.x - self.x).abs() < 0.7
                && (b.y - (self.y + 0.8)).abs() < 0.7
            {
                self.lose_life("Hit by security fire! Respawning at top floor.", aud);
                return;
            }
            bi += 1;
        }
        for g in &mut self.guards {
            if self.aegis_t <= 0.0 {
                g.x += g.vx * dt;
                if g.x < MIN_X + 0.8 || g.x > MAX_X - 0.8 {
                    g.vx = -g.vx;
                }
                g.cd -= dt;
                if g.floor == self.floor && g.cd <= 0.0 && self.bolts.len() < 20 {
                    g.cd = 2.4;
                    let gv = if self.x >= g.x { 10.5 } else { -10.5 };
                    self.bolts.push(Bolt {
                        x: g.x,
                        y: (g.floor as f32) * FLOOR_H + 0.8,
                        vx: gv,
                        friendly: false,
                    });
                }
            }
        }
    }

    pub fn render(&self, ctx: &mut DrawCtx<'_>) -> Result<HudOut, u32> {
        for f in 0..FLOORS {
            let fy = (f as f32) * FLOOR_H;
            ctx.draw(
                MeshId::Tile,
                Mat4::translate(0.0, fy - 0.12, 0.0).matmul(Mat4::scale(22.0, 0.24, 2.6)),
                [0.08, 0.1, 0.18, 1.0],
                [0.6, 0.5, 0.0, 0.0],
            )?;
        }
        ctx.draw(
            MeshId::Tile,
            Mat4::translate(ESCAPE_X - 0.6, 0.4, 0.0).matmul(Mat4::scale(2.4, 0.8, 2.0)),
            [0.24, 0.94, 0.98, 1.0],
            [0.8, 0.2, 0.9, 0.0],
        )?;
        for (i, &sx) in SHAFT_X.iter().enumerate() {
            ctx.draw(
                MeshId::Tile,
                Mat4::translate(sx, self.cars[i] + 0.8, 0.0).matmul(Mat4::scale(1.8, 1.8, 1.5)),
                [0.68, 0.55, 0.98, 1.0],
                [0.8, 0.2, 0.5, 0.0],
            )?;
        }
        for d in &self.doors {
            let dy = (d.floor as f32) * FLOOR_H + 0.85;
            ctx.draw(
                MeshId::Tile,
                Mat4::translate(d.x, dy, -0.5).matmul(Mat4::scale(1.1, 1.7, 0.3)),
                if d.open {
                    [0.1, 0.16, 0.2, 1.0]
                } else {
                    [0.98, 0.3, 0.38, 1.0]
                },
                [0.8, 0.2, if d.open { 0.0 } else { 1.1 }, 0.0],
            )?;
        }
        for g in &self.guards {
            ctx.draw(
                MeshId::Enemy,
                Mat4::translate(g.x, (g.floor as f32) * FLOOR_H + 0.75, 0.0)
                    .matmul(Mat4::scale(0.65, 1.4, 0.65)),
                [0.98, 0.35, 0.42, 1.0],
                [0.8, 0.2, 0.6, 0.0],
            )?;
        }
        for b in &self.bolts {
            ctx.draw(
                MeshId::Beam,
                Mat4::translate(b.x, b.y, 0.0).matmul(Mat4::scale(0.2, 0.2, 0.2)),
                if b.friendly {
                    [0.24, 0.94, 0.98, 1.0]
                } else {
                    [0.98, 0.3, 0.38, 1.0]
                },
                [0.9, 0.2, 1.4, 0.0],
            )?;
        }
        let ph = if self.crouch { 0.85 } else { 1.45 };
        ctx.draw(
            MeshId::Craft,
            Mat4::translate(self.x, self.y + ph * 0.5, 0.0).matmul(Mat4::scale(0.7, ph, 0.7)),
            if self.aegis_t > 0.0 {
                [0.9, 0.96, 1.0, 1.0]
            } else {
                [0.25, 0.94, 0.72, 1.0]
            },
            [0.9, 0.2, 1.1, 0.0],
        )?;
        Ok(HudOut {
            m: [
                format!("{}", self.intel_remaining()),
                format!("F{}", self.floor + 1),
                format!("{}", self.score),
                format!("T{}", self.stage),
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
                "Summit Lift | Intel {} | Score {}",
                self.intel_remaining(),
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
    fn summit_lift_initializes_rides_fires_aegis_and_fork_undos() {
        let mut g = LiftGame::new(20261231);
        let (mut aud, mut pulse) = (Vec::new(), 0.0);
        assert!(g.intel_remaining() >= 4);
        assert!(g.guards.len() >= 4);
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
