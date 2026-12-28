//! `Summit Invade` — 3D Neon Formation Invaders for Mandrh OS.

use crate::math::Mat4;
use crate::protocol::{
    AudioCue, HELD_LEFT, HELD_RIGHT, HELD_SPACE, IN_ACT_3, IN_ACT_LEFT, IN_ACT_RIGHT, IN_ACT_SPACE,
    IN_ACT_U, MeshId,
};
use crate::{DrawCtx, FrameInput, HudOut};

const ROWS: usize = 5;
const COLS: usize = 8;
const INVADERS: usize = ROWS * COLS;
const BUNKERS: usize = 4;
const BUNKER_COLS: usize = 3;
const BUNKER_ROWS: usize = 2;
const BUNKER_CELLS: usize = BUNKERS * BUNKER_COLS * BUNKER_ROWS;
const DECK_HALF_W: f32 = 7.4;
const PLAYER_Z: f32 = 6.2;
const BUNKER_Z: f32 = 4.1;
const FORM_X0: f32 = -4.9;
const FORM_Z0: f32 = -5.6;

#[derive(Clone, Copy)]
struct Bolt {
    x: f32,
    z: f32,
    vz: f32,
    friendly: bool,
}

#[derive(Clone, Copy)]
struct Raider {
    idx: usize,
    x: f32,
    z: f32,
    t: f32,
}

#[derive(Clone, Copy)]
struct UndoSnap {
    player_x: f32,
    alive: [bool; INVADERS],
    bunkers: [u8; BUNKER_CELLS],
    form_ox: f32,
    form_oz: f32,
    form_dir: f32,
    score: u32,
    lives: u8,
}

fn bunker_pos(b: usize, r: usize, c: usize) -> [f32; 2] {
    let bx = -5.1 + (b as f32) * 3.4;
    [
        bx + (c as f32 - 1.0) * 0.56,
        BUNKER_Z + (r as f32 - 0.5) * 0.48,
    ]
}

pub struct InvadeGame {
    sector: u8,
    player_x: f32,
    alive: [bool; INVADERS],
    bunkers: [u8; BUNKER_CELLS],
    form_ox: f32,
    form_oz: f32,
    form_dir: f32,
    step_cd: f32,
    fire_cd: f32,
    enemy_cd: f32,
    dive_cd: f32,
    ufo_cd: f32,
    ufo_x: Option<f32>,
    ufo_dir: f32,
    raider: Option<Raider>,
    bolts: Vec<Bolt>,
    score: u32,
    lives: u8,
    aegis_t: f32,
    aegis_cd: f32,
    shield_t: f32,
    undo_used: bool,
    snap: UndoSnap,
    rng: u64,
    won: bool,
    over: bool,
    caption: String,
}

impl InvadeGame {
    pub fn new(utc_day: u32) -> Self {
        let alive = [true; INVADERS];
        let bunkers = [2u8; BUNKER_CELLS];
        let snap = UndoSnap {
            player_x: 0.0,
            alive,
            bunkers,
            form_ox: 0.0,
            form_oz: 0.0,
            form_dir: 1.0,
            score: 0,
            lives: 3,
        };
        Self {
            sector: 1,
            player_x: 0.0,
            alive,
            bunkers,
            form_ox: 0.0,
            form_oz: 0.0,
            form_dir: 1.0,
            step_cd: 0.40,
            fire_cd: 0.0,
            enemy_cd: 0.90,
            dive_cd: 3.4,
            ufo_cd: 6.5,
            ufo_x: None,
            ufo_dir: 1.0,
            raider: None,
            bolts: Vec::with_capacity(32),
            score: 0,
            lives: 3,
            aegis_t: 0.0,
            aegis_cd: 0.0,
            shield_t: 0.0,
            undo_used: false,
            snap,
            rng: u64::from(utc_day).wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ 0x0049_4E56,
            won: false,
            over: false,
            caption: "A/D strafe, Space fire, 3 Aegis Dome, U Fork-Undo.".to_owned(),
        }
    }

    fn next_u32(&mut self) -> u32 {
        self.rng = self
            .rng
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        (self.rng >> 32) as u32
    }

    fn save_snap(&mut self) {
        self.snap = UndoSnap {
            player_x: self.player_x,
            alive: self.alive,
            bunkers: self.bunkers,
            form_ox: self.form_ox,
            form_oz: self.form_oz,
            form_dir: self.form_dir,
            score: self.score,
            lives: self.lives,
        };
    }

    fn inv_pos(&self, idx: usize) -> [f32; 2] {
        [
            FORM_X0 + self.form_ox + ((idx % COLS) as f32) * 1.4,
            FORM_Z0 + self.form_oz + ((idx / COLS) as f32) * 1.15,
        ]
    }

    fn remaining(&self) -> usize {
        self.alive.iter().filter(|&&a| a).count()
    }

    fn hurt(&mut self, aud: &mut Vec<u8>, pulse: &mut f32) {
        if self.shield_t > 0.0 {
            return;
        }
        self.lives = self.lives.saturating_sub(1);
        self.shield_t = 1.4;
        aud.push(AudioCue::CoreHit as u8);
        *pulse = 0.85;
        if self.lives == 0 {
            self.over = true;
            self.caption = "Carrier breached! Press R or Restart.".to_owned();
        } else {
            self.caption = "Shield hit! Regroup and clear formation.".to_owned();
        }
    }

    pub fn tick(&mut self, inp: FrameInput, aud: &mut Vec<u8>, pulse: &mut f32) {
        if self.won || self.over {
            return;
        }
        let dt = inp.dt.clamp(0.0, 0.05);
        self.fire_cd = (self.fire_cd - dt).max(0.0);
        self.aegis_t = (self.aegis_t - dt).max(0.0);
        self.aegis_cd = (self.aegis_cd - dt).max(0.0);
        self.shield_t = (self.shield_t - dt).max(0.0);

        if (inp.act & IN_ACT_U) != 0 && !self.undo_used {
            self.undo_used = true;
            self.player_x = self.snap.player_x;
            self.alive = self.snap.alive;
            self.bunkers = self.snap.bunkers;
            self.form_ox = self.snap.form_ox;
            self.form_oz = self.snap.form_oz;
            self.form_dir = self.snap.form_dir;
            self.score = self.snap.score;
            self.lives = self.snap.lives;
            self.bolts.clear();
            self.raider = None;
            self.caption = "Fork-Undo restored wave checkpoint.".to_owned();
            aud.push(AudioCue::Upgrade as u8);
            return;
        }

        if (inp.act & IN_ACT_3) != 0 && self.aegis_cd <= 0.0 {
            self.save_snap();
            self.aegis_t = 3.8;
            self.aegis_cd = 6.5;
            for c in &mut self.bunkers {
                if *c < 2 {
                    *c = c.saturating_add(1);
                }
            }
            self.caption = "Aegis Dome online! Bolts intercepted and bunkers patched.".to_owned();
            aud.push(AudioCue::Build as u8);
            *pulse = 0.7;
        }

        let left = (inp.act & IN_ACT_LEFT) != 0 || (inp.held & HELD_LEFT) != 0;
        let right = (inp.act & IN_ACT_RIGHT) != 0 || (inp.held & HELD_RIGHT) != 0;
        let dir = f32::from(right) - f32::from(left);
        self.player_x =
            (self.player_x + dir * 9.5 * dt).clamp(-DECK_HALF_W + 0.65, DECK_HALF_W - 0.65);

        let fire = (inp.act & IN_ACT_SPACE) != 0 || (inp.held & HELD_SPACE) != 0;
        if fire && self.fire_cd <= 0.0 && self.bolts.iter().filter(|b| b.friendly).count() < 6 {
            self.bolts.push(Bolt {
                x: self.player_x,
                z: PLAYER_Z - 0.6,
                vz: -16.5,
                friendly: true,
            });
            self.fire_cd = 0.22;
            aud.push(AudioCue::FirePcr as u8);
        }

        let left_cnt = self.remaining();
        if left_cnt > 0 {
            self.step_cd -= dt;
            if self.step_cd <= 0.0 {
                let ratio = (left_cnt as f32) / (INVADERS as f32);
                self.step_cd = (0.11 + ratio * 0.34 - f32::from(self.sector - 1) * 0.03).max(0.085);
                let dx = self.form_dir * 0.46;
                let mut min_x = f32::MAX;
                let mut max_x = f32::MIN;
                for i in 0..INVADERS {
                    if self.alive[i] {
                        let nx = self.inv_pos(i)[0] + dx;
                        min_x = min_x.min(nx);
                        max_x = max_x.max(nx);
                    }
                }
                if min_x < -DECK_HALF_W + 0.65 || max_x > DECK_HALF_W - 0.65 {
                    self.form_dir = -self.form_dir;
                    self.form_oz += 0.40;
                    if (0..INVADERS).any(|i| self.alive[i] && self.inv_pos(i)[1] >= BUNKER_Z - 0.35)
                    {
                        self.over = true;
                        self.caption = "Formation overran bunkers! Press R.".to_owned();
                        return;
                    }
                } else {
                    self.form_ox += dx;
                }
            }
        }

        self.enemy_cd -= dt;
        if self.enemy_cd <= 0.0 && self.bolts.len() < 24 {
            let pick = (self.next_u32() as usize) % INVADERS;
            for off in 0..INVADERS {
                let i = (pick + off) % INVADERS;
                if self.alive[i] {
                    let p = self.inv_pos(i);
                    self.bolts.push(Bolt {
                        x: p[0],
                        z: p[1] + 0.45,
                        vz: 8.4 + f32::from(self.sector - 1) * 1.1,
                        friendly: false,
                    });
                    break;
                }
            }
            self.enemy_cd = (1.15 - f32::from(self.sector - 1) * 0.14).max(0.55);
        }

        self.dive_cd -= dt;
        if self.raider.is_none() && self.dive_cd <= 0.0 {
            let start = (self.next_u32() as usize) % INVADERS;
            for off in 0..INVADERS {
                let idx = (start + off) % INVADERS;
                if self.alive[idx] {
                    let p = self.inv_pos(idx);
                    self.raider = Some(Raider {
                        idx,
                        x: p[0],
                        z: p[1],
                        t: 0.0,
                    });
                    break;
                }
            }
            self.dive_cd = 4.2;
        }
        if let Some(mut rd) = self.raider {
            if !self.alive[rd.idx] {
                self.raider = None;
            } else {
                rd.t += dt;
                let home = self.inv_pos(rd.idx);
                rd.x = (home[0] + (rd.t * 3.6).sin() * 2.2)
                    .clamp(-DECK_HALF_W + 0.6, DECK_HALF_W - 0.6);
                rd.z = home[1] + (rd.t * 1.05).sin() * (PLAYER_Z - home[1] + 0.4);
                if (rd.x - self.player_x).hypot(rd.z - PLAYER_Z) < 0.72 {
                    self.raider = None;
                    self.hurt(aud, pulse);
                } else if rd.t >= core::f32::consts::PI / 1.05 {
                    self.raider = None;
                } else {
                    self.raider = Some(rd);
                }
            }
        }

        if let Some(ux) = self.ufo_x {
            let nx = ux + self.ufo_dir * 4.2 * dt;
            if nx.abs() > DECK_HALF_W + 1.8 {
                self.ufo_x = None;
                self.ufo_cd = 8.5;
            } else {
                self.ufo_x = Some(nx);
            }
        } else {
            self.ufo_cd -= dt;
            if self.ufo_cd <= 0.0 {
                self.ufo_dir = if (self.next_u32() & 1) == 0 {
                    1.0
                } else {
                    -1.0
                };
                self.ufo_x = Some(-self.ufo_dir * (DECK_HALF_W + 1.4));
            }
        }

        let bolts = core::mem::take(&mut self.bolts);
        let mut next = Vec::with_capacity(bolts.len());
        for mut b in bolts {
            b.z += b.vz * dt;
            if !(-8.2..=8.0).contains(&b.z) {
                continue;
            }
            if !b.friendly
                && self.aegis_t > 0.0
                && (b.x - self.player_x).hypot(b.z - PLAYER_Z) < 1.9
            {
                continue;
            }
            let mut hit = false;
            for bi in 0..BUNKERS {
                for r in 0..BUNKER_ROWS {
                    for c in 0..BUNKER_COLS {
                        let idx = (bi * BUNKER_ROWS + r) * BUNKER_COLS + c;
                        if self.bunkers[idx] == 0 {
                            continue;
                        }
                        let bp = bunker_pos(bi, r, c);
                        if (b.x - bp[0]).abs() < 0.34 && (b.z - bp[1]).abs() < 0.30 {
                            self.bunkers[idx] -= 1;
                            hit = true;
                            break;
                        }
                    }
                    if hit {
                        break;
                    }
                }
                if hit {
                    break;
                }
            }
            if hit {
                continue;
            }
            if b.friendly {
                if let Some(ux) = self.ufo_x
                    && (b.x - ux).abs() < 0.85
                    && (b.z + 6.9).abs() < 0.72
                {
                    self.ufo_x = None;
                    self.score += 150;
                    self.caption = "Command UFO destroyed! +150".to_owned();
                    aud.push(AudioCue::FireSpire as u8);
                    continue;
                }
                if let Some(rd) = self.raider
                    && (b.x - rd.x).abs() < 0.58
                    && (b.z - rd.z).abs() < 0.58
                {
                    self.alive[rd.idx] = false;
                    self.raider = None;
                    self.score += 50;
                    aud.push(AudioCue::FireRail as u8);
                    continue;
                }
                let mut struck = false;
                for i in 0..INVADERS {
                    if !self.alive[i] {
                        continue;
                    }
                    let p = self.inv_pos(i);
                    if (b.x - p[0]).abs() < 0.52 && (b.z - p[1]).abs() < 0.52 {
                        self.alive[i] = false;
                        self.score += if i / COLS == 0 { 30 } else { 15 };
                        aud.push(AudioCue::FireRail as u8);
                        struck = true;
                        break;
                    }
                }
                if !struck {
                    next.push(b);
                }
            } else if (b.x - self.player_x).abs() < 0.58 && (b.z - PLAYER_Z).abs() < 0.55 {
                self.hurt(aud, pulse);
            } else {
                next.push(b);
            }
        }
        self.bolts = next;

        if self.remaining() == 0 {
            self.score += 250;
            if self.sector >= 3 {
                self.won = true;
                self.caption = "All 3 formations cleared! Victory!".to_owned();
                aud.push(AudioCue::Victory as u8);
            } else {
                self.sector += 1;
                self.alive = [true; INVADERS];
                self.form_ox = 0.0;
                self.form_oz = f32::from(self.sector - 1) * 0.55;
                self.form_dir = 1.0;
                self.save_snap();
                self.caption = "Wave cleared! Next formation incoming.".to_owned();
                aud.push(AudioCue::WaveClear as u8);
            }
        }
    }

    pub fn render(&self, ctx: &mut DrawCtx<'_>) -> Result<HudOut, u32> {
        let eye = [
            ctx.cam_angle.sin() * 4.5,
            11.4,
            15.6 + ctx.cam_angle.cos() * 1.4,
        ];
        ctx.camera(eye, [0.0, 0.4, 0.2], 0.65)?;
        ctx.draw_solid(
            MeshId::Tile,
            Mat4::translate(0.0, -0.34, 0.2).matmul(Mat4::scale(16.0, 0.45, 16.4)),
            [0.06, 0.08, 0.12, 1.0],
            [0.10, 0.04, 0.20, 0.0],
        )?;
        for i in 0..INVADERS {
            if !self.alive[i] || self.raider.is_some_and(|rd| rd.idx == i) {
                continue;
            }
            let r = i / COLS;
            let p = self.inv_pos(i);
            let col = if r == 0 {
                [0.98, 0.65, 0.18, 1.0]
            } else if r <= 2 {
                [0.98, 0.30, 0.48, 1.0]
            } else {
                [0.22, 0.94, 0.62, 1.0]
            };
            ctx.draw(
                MeshId::Enemy,
                Mat4::translate(p[0], 0.56, p[1]).matmul(Mat4::scale(0.50, 0.44, 0.50)),
                col,
                [0.80, 0.20, 0.65, 0.0],
            )?;
        }
        if let Some(rd) = self.raider {
            ctx.draw(
                MeshId::Enemy,
                Mat4::translate(rd.x, 0.72, rd.z).matmul(Mat4::scale(0.62, 0.50, 0.62)),
                [0.99, 0.34, 0.32, 1.0],
                [0.95, 0.30, 0.90, 0.0],
            )?;
        }
        if let Some(ux) = self.ufo_x {
            ctx.draw_solid(
                MeshId::Ring,
                Mat4::translate(ux, 0.85, -6.9).matmul(Mat4::scale(1.1, 0.25, 0.85)),
                [0.98, 0.65, 0.18, 1.0],
                [0.95, 0.30, 0.90, 0.0],
            )?;
        }
        for bi in 0..BUNKERS {
            for r in 0..BUNKER_ROWS {
                for c in 0..BUNKER_COLS {
                    let hp = self.bunkers[(bi * BUNKER_ROWS + r) * BUNKER_COLS + c];
                    if hp == 0 {
                        continue;
                    }
                    let bp = bunker_pos(bi, r, c);
                    ctx.draw_solid(
                        MeshId::Tile,
                        Mat4::translate(bp[0], 0.26, bp[1]).matmul(Mat4::scale(
                            0.48,
                            if hp == 2 { 0.52 } else { 0.30 },
                            0.38,
                        )),
                        if hp == 2 {
                            [0.22, 0.94, 0.62, 1.0]
                        } else {
                            [0.98, 0.65, 0.18, 1.0]
                        },
                        [0.55, 0.15, 0.45, 0.0],
                    )?;
                }
            }
        }
        ctx.draw(
            MeshId::Ball,
            Mat4::translate(self.player_x, 0.48, PLAYER_Z).matmul(Mat4::scale(0.68, 0.44, 0.68)),
            if self.shield_t > 0.0 {
                [0.98, 0.65, 0.18, 1.0]
            } else {
                [0.49, 0.83, 0.99, 1.0]
            },
            [0.92, 0.28, 0.85, 0.0],
        )?;
        if self.aegis_t > 0.0 {
            ctx.draw_solid(
                MeshId::Ring,
                Mat4::translate(self.player_x, 0.48, PLAYER_Z).matmul(Mat4::scale(1.8, 0.16, 1.8)),
                [0.32, 0.92, 1.0, 1.0],
                [0.95, 0.30, 0.90, 0.0],
            )?;
        }
        for b in &self.bolts {
            ctx.draw(
                MeshId::Ball,
                Mat4::translate(b.x, 0.48, b.z).matmul(Mat4::scale(0.16, 0.16, 0.44)),
                if b.friendly {
                    [0.32, 0.92, 1.0, 1.0]
                } else {
                    [0.99, 0.34, 0.32, 1.0]
                },
                [0.95, 0.35, 0.95, 0.0],
            )?;
        }

        let left = self.remaining();
        let grade = if self.won {
            "S"
        } else if self.score >= 500 {
            "A"
        } else if self.score >= 200 {
            "B"
        } else {
            "C"
        };
        Ok(HudOut {
            m: [
                format!("{left}/{INVADERS}"),
                self.lives.to_string(),
                self.score.to_string(),
                format!("W{}", self.sector),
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
                "Summit Invade | Left {left}/{INVADERS} | Lives {} | Score {}",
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
    fn invade_fire_aegis_and_fork_undo_work() {
        let mut g = InvadeGame::new(20261228);
        let mut aud = Vec::new();
        let mut pulse = 0.0;
        let mut inp = idle();
        inp.act = IN_ACT_SPACE | IN_ACT_3;
        g.tick(inp, &mut aud, &mut pulse);
        assert!(!g.bolts.is_empty());
        assert!(g.aegis_t > 0.0);
        let mut undo = idle();
        undo.act = IN_ACT_U;
        g.tick(undo, &mut aud, &mut pulse);
        assert!(g.undo_used);
        assert!(g.bolts.is_empty());
    }
}
