//! `Summit Rover` — 3D Neon Lunar Patrol buggy game for Mandrh OS.

use crate::math::Mat4;
use crate::protocol::{
    AudioCue, HELD_LEFT, HELD_RIGHT, HELD_UP, IN_ACT_1, IN_ACT_2, IN_ACT_3, IN_ACT_LEFT,
    IN_ACT_RIGHT, IN_ACT_SPACE, IN_ACT_U, MeshId,
};
use crate::{DrawCtx, FrameInput, HudOut};

const MAX_STAGE: u8 = 3;
const BASE_SPD: f32 = 8.0;
const JUMP_VY: f32 = 10.5;
const GRAV: f32 = 24.0;
const VIEW_AHEAD: f32 = 20.0;

#[derive(Clone, Copy)]
struct Bolt {
    x: f32,
    y: f32,
    vx: f32,
    vy: f32,
}

#[derive(Clone, Copy)]
struct Crater {
    x: f32,
    w: f32,
}

#[derive(Clone, Copy)]
struct Ufo {
    x: f32,
    y: f32,
    vx: f32,
}

#[derive(Clone)]
struct Snap {
    score: u32,
    lives: i32,
    dist: f32,
    ry: f32,
    vy: f32,
    boulders: Vec<f32>,
    craters: Vec<Crater>,
    ufos: Vec<Ufo>,
}

#[inline]
fn sector_len(stage: u8) -> f32 {
    120.0 + f32::from(stage - 1) * 30.0
}

/// Deterministic `Summit Rover` state.
pub struct RoverGame {
    stage: u8,
    score: u32,
    lives: i32,
    dist: f32,
    ry: f32,
    vy: f32,
    spd: f32,
    aegis_t: f32,
    aegis_ready: bool,
    undo_used: bool,
    snap: Option<Snap>,
    bolts: Vec<Bolt>,
    boulders: Vec<f32>,
    craters: Vec<Crater>,
    ufos: Vec<Ufo>,
    won: bool,
    over: bool,
    caption: &'static str,
    prev_act: u8,
}

impl RoverGame {
    pub fn new(_utc_day: u32) -> Self {
        let mut g = Self {
            stage: 1,
            score: 0,
            lives: 3,
            dist: 0.0,
            ry: 0.0,
            vy: 0.0,
            spd: BASE_SPD,
            aegis_t: 0.0,
            aegis_ready: true,
            undo_used: false,
            snap: None,
            bolts: Vec::new(),
            boulders: Vec::new(),
            craters: Vec::new(),
            ufos: Vec::new(),
            won: false,
            over: false,
            caption: "A/D speed, W/2 jump craters, Space/1 twin cannon, 3 Aegis Boost, U Fork-Undo.",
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
    fn jumping(&self) -> bool {
        self.ry > 0.0 || self.vy > 0.0
    }

    fn load_stage(&mut self, stage: u8) {
        self.stage = stage.min(MAX_STAGE);
        self.dist = 0.0;
        self.ry = 0.0;
        self.vy = 0.0;
        self.spd = BASE_SPD + f32::from(self.stage - 1) * 1.2;
        self.aegis_t = 0.0;
        self.bolts.clear();
        self.boulders.clear();
        self.craters.clear();
        self.ufos.clear();
        let len = sector_len(self.stage);
        let (mut x, mut k) = (14.0f32, 0u32);
        while x < len - 10.0 {
            if k.is_multiple_of(3) {
                self.craters.push(Crater {
                    x,
                    w: 1.9 + f32::from(self.stage - 1) * 0.25,
                });
            } else {
                self.boulders.push(x);
            }
            if k.is_multiple_of(2) {
                self.ufos.push(Ufo {
                    x: x + 2.0,
                    y: 4.8 + ((k % 3) as f32) * 0.9,
                    vx: if k.is_multiple_of(4) { 2.2 } else { -2.2 },
                });
            }
            x += 9.5;
            k += 1;
        }
        self.snap = Some(Snap {
            score: self.score,
            lives: self.lives,
            dist: self.dist,
            ry: self.ry,
            vy: self.vy,
            boulders: self.boulders.clone(),
            craters: self.craters.clone(),
            ufos: self.ufos.clone(),
        });
    }

    fn lose_life(&mut self, msg: &'static str, aud: &mut Vec<u8>) {
        self.lives -= 1;
        aud.push(AudioCue::CoreHit as u8);
        if self.lives <= 0 {
            self.over = true;
            self.caption = "Rover lost. Press R to restart patrol.";
        } else {
            self.load_stage(self.stage);
            self.caption = msg;
        }
    }

    pub fn tick(&mut self, inp: FrameInput, aud: &mut Vec<u8>, pulse: &mut f32) {
        let dt = inp.dt.clamp(0.0, 0.05);
        let edges = inp.act & !self.prev_act;
        self.prev_act = inp.act;
        if (edges & IN_ACT_U) != 0
            && !self.undo_used
            && let Some(sn) = self.snap.take()
        {
            self.score = sn.score;
            self.lives = sn.lives;
            self.dist = sn.dist;
            self.ry = sn.ry;
            self.vy = sn.vy;
            self.boulders = sn.boulders;
            self.craters = sn.craters;
            self.ufos = sn.ufos;
            self.bolts.clear();
            self.aegis_t = 0.0;
            self.aegis_ready = true;
            self.undo_used = true;
            self.over = false;
            self.won = false;
            self.caption = "Fork-Undo restored lunar checkpoint.";
            aud.push(AudioCue::Build as u8);
            return;
        }
        if self.won || self.over {
            return;
        }
        self.aegis_t = (self.aegis_t - dt).max(0.0);
        if (edges & IN_ACT_3) != 0 && self.aegis_ready {
            self.aegis_ready = false;
            self.aegis_t = 3.5;
            self.score += 150;
            *pulse = 1.0;
            let ahead = self.dist + VIEW_AHEAD;
            self.boulders.retain(|&bx| bx < self.dist || bx > ahead);
            self.ufos.retain(|u| u.x < self.dist || u.x > ahead);
            self.caption = "Aegis Boost: shield active and sector swept (3.5s).";
            aud.push(AudioCue::FireRail as u8);
        }
        if (edges & (IN_ACT_1 | IN_ACT_SPACE)) != 0 {
            self.bolts.push(Bolt {
                x: self.dist + 0.9,
                y: self.ry + 0.45,
                vx: self.spd + 20.0,
                vy: 0.0,
            });
            self.bolts.push(Bolt {
                x: self.dist,
                y: self.ry + 0.9,
                vx: self.spd * 0.25,
                vy: 16.0,
            });
            aud.push(AudioCue::FirePcr as u8);
        }
        if ((edges & IN_ACT_2) != 0 || (inp.held & HELD_UP) != 0) && self.ry <= 0.001 {
            self.vy = JUMP_VY;
            aud.push(AudioCue::FirePcr as u8);
        }
        let base = BASE_SPD + f32::from(self.stage - 1) * 1.2;
        self.spd = if (edges & IN_ACT_RIGHT) != 0 || (inp.held & HELD_RIGHT) != 0 {
            base + 4.0
        } else if (edges & IN_ACT_LEFT) != 0 || (inp.held & HELD_LEFT) != 0 {
            (base - 3.5).max(3.5)
        } else {
            base
        };
        self.dist += self.spd * dt;
        if self.ry > 0.0 || self.vy > 0.0 {
            self.ry += self.vy * dt;
            self.vy -= GRAV * dt;
            if self.ry <= 0.0 {
                self.ry = 0.0;
                self.vy = 0.0;
            }
        }
        for b in &mut self.bolts {
            b.x += b.vx * dt;
            b.y += b.vy * dt;
        }
        self.bolts
            .retain(|b| b.x < self.dist + VIEW_AHEAD + 4.0 && b.y < 12.0);
        let mut bi = 0;
        while bi < self.boulders.len() {
            let bx = self.boulders[bi];
            if let Some(pos) = self
                .bolts
                .iter()
                .position(|b| (b.x - bx).abs() < 0.85 && b.y < 1.35)
            {
                self.bolts.swap_remove(pos);
                self.boulders.swap_remove(bi);
                self.score += 100;
                aud.push(AudioCue::FireSpire as u8);
                continue;
            }
            if (bx - self.dist).abs() < 0.75 && self.ry < 0.85 && self.aegis_t <= 0.0 {
                self.lose_life("Struck boulder! Retrying sector.", aud);
                return;
            }
            bi += 1;
        }
        let mut ui = 0;
        while ui < self.ufos.len() {
            let u = &mut self.ufos[ui];
            u.x += u.vx * dt;
            if (u.x - (self.dist + 8.0)).abs() > 14.0 {
                u.vx = -u.vx;
            }
            let (ux, uy) = (u.x, u.y);
            if let Some(pos) = self
                .bolts
                .iter()
                .position(|b| (b.x - ux).abs() < 1.0 && (b.y - uy).abs() < 0.85)
            {
                self.bolts.swap_remove(pos);
                self.ufos.swap_remove(ui);
                self.score += 200;
                aud.push(AudioCue::FireSpire as u8);
                continue;
            }
            ui += 1;
        }
        if self.ry <= 0.05
            && self.aegis_t <= 0.0
            && self
                .craters
                .iter()
                .any(|c| self.dist >= c.x && self.dist <= c.x + c.w)
        {
            self.lose_life("Fell into lunar crater! Retrying sector.", aud);
            return;
        }
        if self.dist >= sector_len(self.stage) {
            aud.push(AudioCue::Victory as u8);
            if self.stage < MAX_STAGE {
                self.load_stage(self.stage + 1);
                self.caption = "Sector cleared! Advancing lunar patrol.";
            } else {
                self.won = true;
                self.caption = "All lunar sectors cleared! Summit Rover victory.";
            }
        }
    }

    pub fn render(&self, ctx: &mut DrawCtx<'_>) -> Result<HudOut, u32> {
        ctx.draw(
            MeshId::Tile,
            Mat4::translate(6.0, -0.45, 0.0).matmul(Mat4::scale(34.0, 0.45, 3.2)),
            [0.08, 0.11, 0.22, 1.0],
            [0.2, 0.3, 0.0, 0.0],
        )?;
        for c in &self.craters {
            let rx = c.x - self.dist + c.w * 0.5;
            if !(-6.0..=VIEW_AHEAD + 4.0).contains(&rx) {
                continue;
            }
            ctx.draw(
                MeshId::Tile,
                Mat4::translate(rx, -0.1, 0.0).matmul(Mat4::scale(c.w, 0.18, 2.0)),
                [0.02, 0.02, 0.04, 1.0],
                [0.1, 0.1, 0.0, 0.0],
            )?;
        }
        for &bx in &self.boulders {
            let rx = bx - self.dist;
            if !(-6.0..=VIEW_AHEAD + 4.0).contains(&rx) {
                continue;
            }
            ctx.draw(
                MeshId::Tile,
                Mat4::translate(rx, 0.42, 0.0).matmul(Mat4::scale(0.85, 0.85, 0.85)),
                [0.95, 0.35, 0.45, 1.0],
                [0.9, 0.2, 1.0, 0.0],
            )?;
        }
        for u in &self.ufos {
            let rx = u.x - self.dist;
            if !(-6.0..=VIEW_AHEAD + 4.0).contains(&rx) {
                continue;
            }
            ctx.draw(
                MeshId::Enemy,
                Mat4::translate(rx, u.y, 0.0).matmul(Mat4::scale(1.1, 0.42, 0.7)),
                [0.98, 0.76, 0.24, 1.0],
                [0.9, 0.2, 1.0, 0.0],
            )?;
        }
        for b in &self.bolts {
            ctx.draw(
                MeshId::Beam,
                Mat4::translate(b.x - self.dist, b.y, 0.0).matmul(Mat4::scale(0.24, 0.24, 0.24)),
                [0.24, 0.94, 0.98, 1.0],
                [0.9, 0.2, 1.2, 0.0],
            )?;
        }
        ctx.draw(
            MeshId::Craft,
            Mat4::translate(0.0, self.ry + 0.42, 0.0).matmul(Mat4::scale(1.3, 0.62, 0.85)),
            if self.aegis_t > 0.0 {
                [0.9, 0.96, 1.0, 1.0]
            } else {
                [0.25, 0.94, 0.72, 1.0]
            },
            [0.9, 0.2, 1.1, 0.0],
        )?;
        let pct = ((self.dist / sector_len(self.stage)) * 100.0).clamp(0.0, 100.0) as u32;
        Ok(HudOut {
            m: [
                format!("{pct}%"),
                format!("{}", self.lives),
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
            summary: format!("Summit Rover | Dist {pct}% | Score {}", self.score),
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
    fn summit_rover_initializes_jumps_fires_aegis_and_fork_undos() {
        let mut g = RoverGame::new(20261231);
        let (mut aud, mut pulse) = (Vec::new(), 0.0);
        assert!(g.craters.len() + g.boulders.len() + g.ufos.len() >= 5);
        let mut jmp = idle();
        jmp.act = IN_ACT_2;
        g.tick(jmp, &mut aud, &mut pulse);
        assert!(g.jumping());
        let mut fire = idle();
        fire.act = IN_ACT_1;
        g.tick(fire, &mut aud, &mut pulse);
        assert!(g.bolt_count() >= 2);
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
