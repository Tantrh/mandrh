//! `Summit Disc` — 3D Neon Disc dual-court arena duel for Mandrh OS.

use crate::math::Mat4;
use crate::protocol::{
    AudioCue, HELD_LEFT, HELD_RIGHT, IN_ACT_1, IN_ACT_2, IN_ACT_3, IN_ACT_LEFT, IN_ACT_RIGHT,
    IN_ACT_SPACE, IN_ACT_U, MeshId,
};
use crate::{DrawCtx, FrameInput, HudOut};

const MAX_TIER: u8 = 3;
const ARENA_HALF_X: f32 = 6.2;
const PLAYER_Z: f32 = -5.6;
const AI_Z: f32 = 5.6;

#[derive(Clone, Copy)]
struct Disc {
    x: f32,
    z: f32,
    vx: f32,
    vz: f32,
    friendly: bool,
    bounces: u8,
}

#[derive(Clone)]
struct Snap {
    score: u32,
    lives: i32,
    px: f32,
    ai_x: f32,
    player_shields: [bool; 3],
    ai_shields: [bool; 3],
}

/// Deterministic `Summit Disc` state.
pub struct DiscGame {
    tier: u8,
    score: u32,
    lives: i32,
    px: f32,
    ai_x: f32,
    ai_dir: f32,
    player_shields: [bool; 3],
    ai_shields: [bool; 3],
    throw_cd: f32,
    parry_t: f32,
    ai_cd: f32,
    aegis_t: f32,
    aegis_ready: bool,
    undo_used: bool,
    snap: Option<Snap>,
    discs: Vec<Disc>,
    won: bool,
    over: bool,
    caption: &'static str,
    prev_act: u8,
}

impl DiscGame {
    pub fn new(_utc_day: u32) -> Self {
        let mut g = Self {
            tier: 1,
            score: 0,
            lives: 3,
            px: 0.0,
            ai_x: 0.0,
            ai_dir: 1.0,
            player_shields: [true; 3],
            ai_shields: [true; 3],
            throw_cd: 0.0,
            parry_t: 0.0,
            ai_cd: 1.3,
            aegis_t: 0.0,
            aegis_ready: true,
            undo_used: false,
            snap: None,
            discs: Vec::new(),
            won: false,
            over: false,
            caption: "A/D move deck, Space/1 throw disc, 2 parry, 3 Aegis Deflect, U Fork-Undo.",
            prev_act: 0,
        };
        g.load_tier(1);
        g
    }

    pub fn ai_shields_left(&self) -> usize {
        self.ai_shields.iter().filter(|&&s| s).count()
    }

    #[cfg(test)]
    fn disc_count(&self) -> usize {
        self.discs.len()
    }

    fn load_tier(&mut self, tier: u8) {
        self.tier = tier.min(MAX_TIER);
        self.px = 0.0;
        self.ai_x = 0.0;
        self.ai_dir = 1.0;
        self.player_shields = [true; 3];
        self.ai_shields = [true; 3];
        self.throw_cd = 0.0;
        self.parry_t = 0.0;
        self.ai_cd = (1.4 - f32::from(self.tier - 1) * 0.2).max(0.75);
        self.aegis_t = 0.0;
        self.discs.clear();
    }

    fn save_snap(&mut self) {
        self.snap = Some(Snap {
            score: self.score,
            lives: self.lives,
            px: self.px,
            ai_x: self.ai_x,
            player_shields: self.player_shields,
            ai_shields: self.ai_shields,
        });
    }

    fn slot_for_x(x: f32) -> usize {
        if x < -1.9 {
            0
        } else if x > 1.9 {
            2
        } else {
            1
        }
    }

    fn lose_life(&mut self, msg: &'static str, aud: &mut Vec<u8>) {
        self.lives -= 1;
        crate::push_cue(aud, AudioCue::CoreHit);
        if self.lives <= 0 {
            self.over = true;
            self.caption = "Deck breached! Press R to restart Tier 1.";
        } else {
            self.player_shields = [true; 3];
            self.discs.retain(|d| d.friendly);
            self.caption = msg;
        }
    }

    fn advance_tier(&mut self, aud: &mut Vec<u8>) {
        self.score += 500 + u32::from(self.tier) * 150;
        crate::push_cue(aud, AudioCue::Victory);
        if self.tier >= MAX_TIER {
            self.won = true;
            self.caption = "All Arena Champions defeated! Disc duel victory.";
        } else {
            let next = self.tier + 1;
            self.load_tier(next);
            self.caption = "Tier cleared! Advancing to faster Champion.";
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
            self.px = sn.px;
            self.ai_x = sn.ai_x;
            self.player_shields = sn.player_shields;
            self.ai_shields = sn.ai_shields;
            self.discs.clear();
            self.aegis_t = 0.0;
            self.caption = "Fork-Undo restored the pre-deflect arena snapshot.";
            crate::push_cue(aud, AudioCue::Upgrade);
            return;
        }

        if edge & IN_ACT_3 != 0 && self.aegis_ready {
            self.save_snap();
            self.aegis_ready = false;
            self.aegis_t = 3.0;
            for d in &mut self.discs {
                if !d.friendly {
                    d.friendly = true;
                    d.vz = d.vz.abs() * 1.4;
                    d.vx = -d.vx * 1.2;
                }
            }
            if let Some(sh) = self.ai_shields.iter_mut().find(|s| **s) {
                *sh = false;
                self.score += 200;
            }
            self.caption = "Aegis Deflect online! Enemy discs reversed and shield cracked.";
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
        self.px = (self.px + steer * 7.5 * dt).clamp(-ARENA_HALF_X + 0.8, ARENA_HALF_X - 0.8);

        self.throw_cd = (self.throw_cd - dt).max(0.0);
        self.parry_t = (self.parry_t - dt).max(0.0);
        if edge & (IN_ACT_1 | IN_ACT_SPACE) != 0 && self.throw_cd == 0.0 {
            if self.snap.is_none() {
                self.save_snap();
            }
            self.throw_cd = 0.25;
            self.discs.push(Disc {
                x: self.px,
                z: PLAYER_Z + 0.8,
                vx: steer * 5.2,
                vz: 13.0 + f32::from(self.tier - 1) * 1.5,
                friendly: true,
                bounces: 3,
            });
            crate::push_cue(aud, AudioCue::FireRail);
        }
        if edge & IN_ACT_2 != 0 {
            self.parry_t = 0.45;
            crate::push_cue(aud, AudioCue::Build);
        }

        let ai_spd = 3.4 + f32::from(self.tier - 1) * 0.9;
        self.ai_x += self.ai_dir * ai_spd * dt;
        if self.ai_x > ARENA_HALF_X - 1.0 {
            self.ai_x = ARENA_HALF_X - 1.0;
            self.ai_dir = -1.0;
        } else if self.ai_x < -ARENA_HALF_X + 1.0 {
            self.ai_x = -ARENA_HALF_X + 1.0;
            self.ai_dir = 1.0;
        }
        self.ai_cd -= dt;
        if self.ai_cd <= 0.0 && self.discs.len() < 10 {
            self.ai_cd = (1.6 - f32::from(self.tier - 1) * 0.2).max(0.85);
            self.discs.push(Disc {
                x: self.ai_x,
                z: AI_Z - 0.8,
                vx: (self.px - self.ai_x).clamp(-6.5, 6.5),
                vz: -(10.5 + f32::from(self.tier - 1) * 1.4),
                friendly: false,
                bounces: 2,
            });
        }

        let mut tier_cleared = false;
        let mut hit_player = false;
        let mut di = 0;
        while di < self.discs.len() {
            let mut d = self.discs[di];
            d.x += d.vx * dt;
            d.z += d.vz * dt;
            if d.x <= -ARENA_HALF_X || d.x >= ARENA_HALF_X {
                d.x = d.x.clamp(-ARENA_HALF_X, ARENA_HALF_X);
                d.vx = -d.vx;
                if d.friendly {
                    self.score += 75;
                }
                if d.bounces == 0 {
                    self.discs.swap_remove(di);
                    continue;
                }
                d.bounces -= 1;
            }
            if d.friendly && d.z >= AI_Z - 0.6 {
                let slot = Self::slot_for_x(d.x);
                if self.ai_shields[slot] {
                    self.ai_shields[slot] = false;
                    self.score += 200;
                    crate::push_cue(aud, AudioCue::Build);
                    if self.ai_shields_left() == 0 {
                        tier_cleared = true;
                    }
                    self.discs.swap_remove(di);
                    continue;
                }
                if (d.x - self.ai_x).abs() < 1.5 || self.ai_shields_left() == 0 {
                    self.score += 250;
                    tier_cleared = true;
                }
                self.discs.swap_remove(di);
                continue;
            }
            if !d.friendly && d.z <= PLAYER_Z + 0.6 {
                let parry_ok =
                    self.aegis_t > 0.0 || (self.parry_t > 0.0 && (d.x - self.px).abs() < 1.9);
                if parry_ok {
                    d.friendly = true;
                    d.vz = d.vz.abs() * 1.4;
                    d.vx = -d.vx * 1.1;
                    self.score += 150;
                    self.discs[di] = d;
                    crate::push_cue(aud, AudioCue::Upgrade);
                    di += 1;
                    continue;
                }
                let slot = Self::slot_for_x(d.x);
                if self.player_shields[slot] {
                    self.player_shields[slot] = false;
                    self.discs.swap_remove(di);
                    continue;
                }
                if (d.x - self.px).abs() < 1.4 || d.z < PLAYER_Z - 0.9 {
                    hit_player = true;
                }
                self.discs.swap_remove(di);
                continue;
            }
            if d.z > AI_Z + 3.0 || d.z < PLAYER_Z - 3.0 {
                self.discs.swap_remove(di);
                continue;
            }
            self.discs[di] = d;
            di += 1;
        }
        if tier_cleared {
            self.advance_tier(aud);
        } else if hit_player {
            self.lose_life("Player shield breached! Reserve shields restored.", aud);
        }
    }

    pub fn render(&self, ctx: &mut DrawCtx<'_>) -> Result<HudOut, u32> {
        // Dual-court floor & side bank walls
        ctx.draw(
            MeshId::Tile,
            Mat4::translate(0.0, -0.35, 0.0).matmul(Mat4::scale(ARENA_HALF_X * 2.1, 0.25, 13.5)),
            [0.12, 0.10, 0.20, 1.0],
            [0.25, 0.5, 0.1, 0.0],
        )?;
        for side in [-1.0f32, 1.0] {
            ctx.draw(
                MeshId::Tile,
                Mat4::translate(side * (ARENA_HALF_X + 0.3), 0.5, 0.0)
                    .matmul(Mat4::scale(0.35, 1.1, 13.5)),
                [0.24, 0.92, 0.98, 1.0],
                [0.8, 0.25, 0.7, 0.0],
            )?;
        }
        // Barrier shields
        for slot in 0..3usize {
            let sx = (slot as f32 - 1.0) * 3.8;
            if self.ai_shields[slot] {
                ctx.draw(
                    MeshId::Tile,
                    Mat4::translate(sx, 0.65, AI_Z - 0.5).matmul(Mat4::scale(3.1, 1.0, 0.28)),
                    [0.98, 0.32, 0.48, 1.0],
                    [0.85, 0.25, 0.85, 0.0],
                )?;
            }
            if self.player_shields[slot] {
                ctx.draw(
                    MeshId::Tile,
                    Mat4::translate(sx, 0.65, PLAYER_Z + 0.5).matmul(Mat4::scale(3.1, 1.0, 0.28)),
                    [0.26, 0.94, 0.76, 1.0],
                    [0.85, 0.25, 0.75, 0.0],
                )?;
            }
        }
        // Champion and player craft
        ctx.draw(
            MeshId::Craft,
            Mat4::translate(self.ai_x, 0.65, AI_Z).matmul(Mat4::scale(0.95, 0.55, 0.95)),
            [0.98, 0.32, 0.46, 1.0],
            [0.9, 0.2, 1.1, 0.0],
        )?;
        if self.aegis_t > 0.0 || self.parry_t > 0.0 {
            ctx.draw(
                MeshId::Ring,
                Mat4::translate(self.px, 0.65, PLAYER_Z).matmul(Mat4::scale(1.6, 1.6, 1.6)),
                [0.24, 0.94, 0.98, 1.0],
                [0.9, 0.15, 1.3, 0.0],
            )?;
        }
        ctx.draw(
            MeshId::Craft,
            Mat4::translate(self.px, 0.65, PLAYER_Z).matmul(Mat4::scale(0.95, 0.55, 0.95)),
            if self.aegis_t > 0.0 {
                [0.92, 0.96, 1.0, 1.0]
            } else {
                [0.28, 0.95, 0.74, 1.0]
            },
            [0.9, 0.2, 1.1, 0.0],
        )?;
        for d in &self.discs {
            ctx.draw(
                MeshId::Ball,
                Mat4::translate(d.x, 0.65, d.z).matmul(Mat4::scale(0.55, 0.18, 0.55)),
                if d.friendly {
                    [0.24, 0.94, 0.98, 1.0]
                } else {
                    [0.98, 0.42, 0.24, 1.0]
                },
                [0.9, 0.2, 1.4, 0.0],
            )?;
        }
        Ok(HudOut {
            m: [
                format!("{}/3", self.ai_shields_left()),
                format!("{}", self.lives),
                format!("{}", self.score),
                format!("T{}", self.tier),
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
                "Summit Disc | Shields {}/3 | Score {}",
                self.ai_shields_left(),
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
    fn summit_disc_initializes_throws_aegis_and_fork_undos() {
        let mut g = DiscGame::new(20270101);
        let (mut aud, mut pulse) = (Vec::new(), 0.0);
        assert_eq!(g.ai_shields_left(), 3);
        let mut throw_in = idle();
        throw_in.act = IN_ACT_1;
        g.tick(throw_in, &mut aud, &mut pulse);
        assert!(g.disc_count() >= 1);
        let mut aegis = idle();
        aegis.act = IN_ACT_3;
        g.tick(aegis, &mut aud, &mut pulse);
        assert!(g.aegis_t > 0.0);
        assert_eq!(g.ai_shields_left(), 2);
        let mut undo = idle();
        undo.act = IN_ACT_U;
        g.tick(undo, &mut aud, &mut pulse);
        assert!(g.undo_used);
        assert_eq!(g.disc_count(), 0);
        assert_eq!(g.aegis_t, 0.0);
        assert_eq!(g.ai_shields_left(), 3);
    }
}
