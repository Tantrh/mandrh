//! `Summit Dive` — 3D Neon Abyss Rescue submarine game for Mandrh OS.

use crate::math::Mat4;
use crate::protocol::{
    AudioCue, HELD_DOWN, HELD_LEFT, HELD_RIGHT, HELD_UP, IN_ACT_1, IN_ACT_2, IN_ACT_3, IN_ACT_LEFT,
    IN_ACT_RIGHT, IN_ACT_SPACE, IN_ACT_U, MeshId,
};
use crate::{DrawCtx, FrameInput, HudOut};

const MAX_STAGE: u8 = 3;
const MAX_CREW: u32 = 6;
const MIN_X: f32 = -12.0;
const MAX_X: f32 = 12.0;
const MIN_Y: f32 = 0.8;
const MAX_Y: f32 = 9.0;
const SURFACE_Y: f32 = 8.4;

#[derive(Clone, Copy)]
struct Bolt {
    x: f32,
    y: f32,
    vx: f32,
    friendly: bool,
}

#[derive(Clone, Copy)]
struct Diver {
    x: f32,
    y: f32,
    vx: f32,
}

#[derive(Clone, Copy)]
struct Hazard {
    x: f32,
    y: f32,
    vx: f32,
    is_sub: bool,
    cd: f32,
}

#[derive(Clone)]
struct Snap {
    score: u32,
    lives: i32,
    x: f32,
    y: f32,
    o2: f32,
    crew: u32,
    rescued: u32,
    divers: Vec<Diver>,
    hazards: Vec<Hazard>,
}

/// Deterministic `Summit Dive` state.
pub struct DiveGame {
    stage: u8,
    score: u32,
    lives: i32,
    x: f32,
    y: f32,
    facing: f32,
    o2: f32,
    crew: u32,
    rescued: u32,
    target_rescues: u32,
    aegis_t: f32,
    aegis_ready: bool,
    undo_used: bool,
    snap: Option<Snap>,
    divers: Vec<Diver>,
    hazards: Vec<Hazard>,
    bolts: Vec<Bolt>,
    won: bool,
    over: bool,
    caption: &'static str,
    prev_act: u8,
}

impl DiveGame {
    pub fn new(_utc_day: u32) -> Self {
        let mut g = Self {
            stage: 1,
            score: 0,
            lives: 3,
            x: 0.0,
            y: 6.8,
            facing: 1.0,
            o2: 100.0,
            crew: 0,
            rescued: 0,
            target_rescues: 6,
            aegis_t: 0.0,
            aegis_ready: true,
            undo_used: false,
            snap: None,
            divers: Vec::new(),
            hazards: Vec::new(),
            bolts: Vec::new(),
            won: false,
            over: false,
            caption: "A/D swim, W/S/2 dive or surface, Space/1 torpedo, 3 Aegis Sonar, U Fork-Undo.",
            prev_act: 0,
        };
        g.load_stage(1);
        g
    }

    #[cfg(test)]
    fn bolt_count(&self) -> usize {
        self.bolts.len()
    }

    #[cfg(test)]
    fn hazard_count(&self) -> usize {
        self.hazards.len()
    }

    fn load_stage(&mut self, stage: u8) {
        self.stage = stage.min(MAX_STAGE);
        self.x = 0.0;
        self.y = 6.8;
        self.facing = 1.0;
        self.o2 = 100.0;
        self.crew = 0;
        self.rescued = 0;
        self.target_rescues = 4 + u32::from(self.stage) * 2;
        self.aegis_t = 0.0;
        self.divers.clear();
        self.hazards.clear();
        self.bolts.clear();
        for i in 0..3 {
            let dir = if i % 2 == 0 { 1.0 } else { -1.0 };
            self.divers.push(Diver {
                x: if dir > 0.0 {
                    -8.5 + (i as f32) * 3.0
                } else {
                    8.5 - (i as f32) * 2.5
                },
                y: 2.2 + (i as f32) * 1.9,
                vx: dir * 1.8,
            });
        }
        let n_haz = 3 + usize::from(self.stage);
        for i in 0..n_haz {
            let dir = if i % 2 == 0 { -1.0 } else { 1.0 };
            self.hazards.push(Hazard {
                x: if dir > 0.0 { -10.5 } else { 10.5 },
                y: 1.8 + ((i % 4) as f32) * 1.65,
                vx: dir * (2.6 + f32::from(self.stage - 1) * 0.45 + (i as f32) * 0.15),
                is_sub: i % 2 == 1,
                cd: 1.6 + (i as f32) * 0.35,
            });
        }
    }

    fn save_snap(&mut self) {
        self.snap = Some(Snap {
            score: self.score,
            lives: self.lives,
            x: self.x,
            y: self.y,
            o2: self.o2,
            crew: self.crew,
            rescued: self.rescued,
            divers: self.divers.clone(),
            hazards: self.hazards.clone(),
        });
    }

    fn lose_life(&mut self, msg: &'static str, aud: &mut Vec<u8>) {
        self.lives -= 1;
        crate::push_cue(aud, AudioCue::CoreHit);
        if self.lives <= 0 {
            self.over = true;
            self.caption = "Hull lost. Press R to relaunch submarine.";
        } else {
            self.x = 0.0;
            self.y = 6.8;
            self.o2 = 100.0;
            self.crew = self.crew.saturating_sub(1);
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
            self.o2 = s.o2;
            self.crew = s.crew;
            self.rescued = s.rescued;
            self.divers = s.divers;
            self.hazards = s.hazards;
            self.bolts.clear();
            self.aegis_t = 0.0;
            self.over = false;
            self.won = false;
            self.undo_used = true;
            self.caption = "Fork-Undo restored dive snapshot.";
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
        let dx: f32 = if go_l {
            -1.0
        } else if go_r {
            1.0
        } else {
            0.0
        };
        let dy: f32 = if go_u {
            1.0
        } else if go_d {
            -1.0
        } else {
            0.0
        };
        if dx != 0.0 {
            self.facing = dx;
            self.x = (self.x + dx * 7.6 * dt).clamp(MIN_X, MAX_X);
        }
        if dy != 0.0 {
            self.y = (self.y + dy * 6.0 * dt).clamp(MIN_Y, MAX_Y);
        }

        if (fresh & (IN_ACT_1 | IN_ACT_SPACE)) != 0 {
            self.save_snap();
            self.bolts.push(Bolt {
                x: self.x + self.facing * 0.9,
                y: self.y,
                vx: self.facing * 18.0,
                friendly: true,
            });
            crate::push_cue(aud, AudioCue::FirePcr);
        }

        if (fresh & IN_ACT_3) != 0 && self.aegis_ready {
            self.save_snap();
            self.aegis_ready = false;
            self.aegis_t = 3.5;
            self.o2 = (self.o2 + 35.0).min(100.0);
            self.score += 180;
            self.bolts.retain(|b| b.friendly);
            self.caption = "Aegis Sonar active: torpedoes cleared, hazards stunned, +35% O2.";
            *pulse = 1.0;
            crate::push_cue(aud, AudioCue::Upgrade);
        }

        if self.y >= SURFACE_Y {
            self.o2 = (self.o2 + 52.0 * dt).min(100.0);
            if self.crew > 0 {
                let n = self.crew;
                let bonus = if n >= MAX_CREW { 300 } else { 0 };
                self.score += n * 150 + bonus;
                self.rescued += n;
                self.crew = 0;
                crate::push_cue(aud, AudioCue::WaveClear);
                self.caption = if bonus > 0 {
                    "Full hull delivered! +300 surface bonus."
                } else {
                    "Divers surfaced and oxygen refilled."
                };
                if self.rescued >= self.target_rescues {
                    self.score += 900;
                    crate::push_cue(aud, AudioCue::Victory);
                    if self.stage < MAX_STAGE {
                        self.load_stage(self.stage + 1);
                    } else {
                        self.won = true;
                        self.caption = "All sectors rescued! Abyss victory.";
                    }
                    return;
                }
            }
        } else {
            self.o2 = (self.o2 - (4.0 + f32::from(self.stage - 1) * 0.5) * dt).max(0.0);
            if self.o2 <= 0.0 {
                self.lose_life("Oxygen depleted! Relaunching at surface.", aud);
                return;
            }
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
                if let Some(hi) = self
                    .hazards
                    .iter()
                    .position(|h| (h.x - b.x).abs() < 1.1 && (h.y - b.y).abs() < 0.85)
                {
                    let is_sub = self.hazards[hi].is_sub;
                    self.bolts.swap_remove(bi);
                    self.hazards.swap_remove(hi);
                    self.score += if is_sub { 140 } else { 90 };
                    crate::push_cue(aud, AudioCue::FireSpire);
                    continue;
                }
            } else if self.aegis_t <= 0.0
                && (b.x - self.x).abs() < 0.9
                && (b.y - self.y).abs() < 0.6
            {
                self.lose_life("Struck by patrol torpedo! Hull breached.", aud);
                return;
            }
            bi += 1;
        }

        let mut di = 0;
        while di < self.divers.len() {
            self.divers[di].x += self.divers[di].vx * dt;
            if self.divers[di].x < MIN_X + 0.6 || self.divers[di].x > MAX_X - 0.6 {
                self.divers[di].vx = -self.divers[di].vx;
            }
            if self.crew < MAX_CREW
                && (self.divers[di].x - self.x).abs() < 1.1
                && (self.divers[di].y - self.y).abs() < 0.85
            {
                self.crew += 1;
                self.score += 100;
                self.divers.swap_remove(di);
                crate::push_cue(aud, AudioCue::Build);
                self.caption = if self.crew >= MAX_CREW {
                    "Hull full! Surface to deliver divers."
                } else {
                    "Diver aboard! Keep rescuing or surface for O2."
                };
                continue;
            }
            di += 1;
        }

        if self.divers.len() < 3 {
            let dir = if self.x >= 0.0 { 1.0 } else { -1.0 };
            self.divers.push(Diver {
                x: if dir > 0.0 { MIN_X + 0.8 } else { MAX_X - 0.8 },
                y: 2.0 + ((self.score / 50) % 5) as f32 * 1.15,
                vx: dir * 1.8,
            });
        }

        for h in &mut self.hazards {
            if self.aegis_t <= 0.0 {
                h.x += h.vx * dt;
                if h.x < MIN_X + 0.7 || h.x > MAX_X - 0.7 {
                    h.vx = -h.vx;
                }
                if h.is_sub {
                    h.cd -= dt;
                    if h.cd <= 0.0 && (h.y - self.y).abs() < 1.6 && self.bolts.len() < 20 {
                        h.cd = 2.6;
                        let bv = if self.x >= h.x { 10.5 } else { -10.5 };
                        self.bolts.push(Bolt {
                            x: h.x,
                            y: h.y,
                            vx: bv,
                            friendly: false,
                        });
                    }
                }
                if (h.x - self.x).abs() < 1.05 && (h.y - self.y).abs() < 0.7 {
                    self.lose_life("Collided with abyss hazard! Relaunching.", aud);
                    return;
                }
            }
        }
    }

    pub fn render(&self, ctx: &mut DrawCtx<'_>) -> Result<HudOut, u32> {
        // Seafloor & water surface bands
        ctx.draw(
            MeshId::Tile,
            Mat4::translate(0.0, 0.25, -0.4).matmul(Mat4::scale(26.0, 0.5, 4.0)),
            [0.06, 0.14, 0.22, 1.0],
            [0.5, 0.6, 0.0, 0.0],
        )?;
        ctx.draw(
            MeshId::Tile,
            Mat4::translate(0.0, SURFACE_Y + 0.55, 0.0).matmul(Mat4::scale(26.0, 0.22, 2.2)),
            [0.18, 0.88, 0.96, 1.0],
            [0.8, 0.2, 0.75, 0.0],
        )?;
        if self.aegis_t > 0.0 {
            ctx.draw(
                MeshId::Ring,
                Mat4::translate(self.x, self.y, 0.0).matmul(Mat4::scale(2.8, 1.8, 1.8)),
                [0.24, 0.94, 0.98, 1.0],
                [0.9, 0.15, 1.3, 0.0],
            )?;
        }
        for d in &self.divers {
            ctx.draw(
                MeshId::Ball,
                Mat4::translate(d.x, d.y, 0.0).matmul(Mat4::scale(0.55, 0.75, 0.55)),
                [0.98, 0.88, 0.25, 1.0],
                [0.8, 0.25, 0.8, 0.0],
            )?;
        }
        for h in &self.hazards {
            ctx.draw(
                MeshId::Enemy,
                Mat4::translate(h.x, h.y, 0.0).matmul(Mat4::scale(
                    if h.is_sub { 1.35 } else { 0.95 },
                    if h.is_sub { 0.65 } else { 0.52 },
                    0.65,
                )),
                if h.is_sub {
                    [0.98, 0.28, 0.36, 1.0]
                } else {
                    [0.96, 0.55, 0.22, 1.0]
                },
                [0.8, 0.25, 0.65, 0.0],
            )?;
        }
        for b in &self.bolts {
            ctx.draw(
                MeshId::Beam,
                Mat4::translate(b.x, b.y, 0.0).matmul(Mat4::scale(0.55, 0.18, 0.18)),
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
            Mat4::translate(self.x, self.y, 0.0).matmul(Mat4::scale(1.45, 0.68, 0.8)),
            if self.aegis_t > 0.0 {
                [0.9, 0.96, 1.0, 1.0]
            } else {
                [0.25, 0.94, 0.72, 1.0]
            },
            [0.9, 0.2, 1.1, 0.0],
        )?;
        Ok(HudOut {
            m: [
                format!("{}/{}", self.crew, MAX_CREW),
                format!("{}%", self.o2.round() as i32),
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
                "Summit Dive | Crew {}/{} | O2 {}% | Score {}",
                self.crew,
                MAX_CREW,
                self.o2.round() as i32,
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
    fn summit_dive_initializes_swims_fires_aegis_and_fork_undos() {
        let mut g = DiveGame::new(20270101);
        let (mut aud, mut pulse) = (Vec::new(), 0.0);
        assert!(g.hazard_count() >= 4);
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
