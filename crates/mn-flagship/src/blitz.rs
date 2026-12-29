//! `Summit Blitz` — 3D Neon Arena Blitz for Mandrh OS.

use crate::math::Mat4;
use crate::protocol::{
    AudioCue, HELD_DOWN, HELD_LEFT, HELD_RIGHT, HELD_SPACE, HELD_UP, IN_ACT_3, IN_ACT_LEFT,
    IN_ACT_RIGHT, IN_ACT_SPACE, IN_ACT_U, MeshId,
};
use crate::{DrawCtx, FrameInput, HudOut};

const HALF_W: f32 = 10.4;
const HALF_H: f32 = 5.6;
const MAX_WAVE: u8 = 3;
const MAX_BOLTS: usize = 36;
const FIRE_CD: f32 = 0.14;
const BOLT_SPEED: f32 = 17.5;

#[inline]
fn rescue_chain_score(rescued: u32) -> u32 {
    match rescued {
        0 => 0,
        1 => 500,
        2 => 1_000,
        3 => 1_500,
        _ => 2_000,
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FoeKind {
    Grunt,
    Hulk,
    Electrode,
}

#[derive(Clone, Copy)]
struct Foe {
    kind: FoeKind,
    x: f32,
    y: f32,
    vx: f32,
    vy: f32,
}

#[derive(Clone, Copy)]
struct Ally {
    x: f32,
    y: f32,
    vx: f32,
    vy: f32,
}

#[derive(Clone, Copy)]
struct Bolt {
    x: f32,
    y: f32,
    vx: f32,
    vy: f32,
    ttl: f32,
}

#[derive(Clone)]
struct Checkpoint {
    score: u32,
    lives: i32,
    px: f32,
    py: f32,
    foes: Vec<Foe>,
    allies: Vec<Ally>,
}

/// Deterministic `Summit Blitz` state.
pub struct BlitzGame {
    seed: u64,
    rng: u64,
    wave: u8,
    score: u32,
    lives: i32,
    rescued: u32,
    px: f32,
    py: f32,
    aim_x: f32,
    aim_y: f32,
    fire_cd: f32,
    shield_t: f32,
    aegis_t: f32,
    aegis_cd: f32,
    foes: Vec<Foe>,
    allies: Vec<Ally>,
    bolts: Vec<Bolt>,
    undo_used: bool,
    undo_snap: Option<Checkpoint>,
    time_s: f32,
    won: bool,
    over: bool,
    caption: String,
}

impl BlitzGame {
    pub fn new(utc_day: u32) -> Self {
        let seed = u64::from(utc_day).wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ 0x424C_4954;
        let mut g = Self {
            seed,
            rng: seed.max(1),
            wave: 1,
            score: 0,
            lives: 3,
            rescued: 0,
            px: 0.0,
            py: 0.0,
            aim_x: 1.0,
            aim_y: 0.0,
            fire_cd: 0.0,
            shield_t: 1.4,
            aegis_t: 0.0,
            aegis_cd: 0.0,
            foes: Vec::with_capacity(28),
            allies: Vec::with_capacity(8),
            bolts: Vec::with_capacity(MAX_BOLTS),
            undo_used: false,
            undo_snap: None,
            time_s: 0.0,
            won: false,
            over: false,
            caption: "WASD/Arrows move and aim, Space fires plasma, 3 Aegis Nova, U Fork-Undo."
                .to_owned(),
        };
        g.load_wave(1);
        g
    }

    fn next_rand(&mut self) -> u64 {
        let mut x = self.rng;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.rng = x.max(1);
        self.rng
    }

    fn rand_unit(&mut self) -> f32 {
        ((self.next_rand() & 0xFFFF) as f32 / 65535.0) * 2.0 - 1.0
    }

    fn spawn_safe_xy(&mut self, min_dist: f32) -> (f32, f32) {
        for _ in 0..16 {
            let x = self.rand_unit() * (HALF_W - 1.2);
            let y = self.rand_unit() * (HALF_H - 0.9);
            if (x - self.px).hypot(y - self.py) >= min_dist {
                return (x, y);
            }
        }
        (HALF_W - 1.5, HALF_H - 1.2)
    }

    fn load_wave(&mut self, wave: u8) {
        self.wave = wave.clamp(1, MAX_WAVE);
        self.px = 0.0;
        self.py = 0.0;
        self.aim_x = 1.0;
        self.aim_y = 0.0;
        self.fire_cd = 0.0;
        self.shield_t = 1.4;
        self.rescued = 0;
        self.foes.clear();
        self.allies.clear();
        self.bolts.clear();

        let grunts = 6 + usize::from(self.wave - 1) * 3;
        let hulks = 1 + usize::from(self.wave - 1);
        let electrodes = 3 + usize::from(self.wave - 1);
        let allies = 3 + usize::from(self.wave - 1);

        for _ in 0..grunts {
            let (x, y) = self.spawn_safe_xy(3.6);
            self.foes.push(Foe {
                kind: FoeKind::Grunt,
                x,
                y,
                vx: 0.0,
                vy: 0.0,
            });
        }
        for _ in 0..hulks {
            let (x, y) = self.spawn_safe_xy(4.8);
            self.foes.push(Foe {
                kind: FoeKind::Hulk,
                x,
                y,
                vx: 0.0,
                vy: 0.0,
            });
        }
        for _ in 0..electrodes {
            let (x, y) = self.spawn_safe_xy(3.2);
            self.foes.push(Foe {
                kind: FoeKind::Electrode,
                x,
                y,
                vx: 0.0,
                vy: 0.0,
            });
        }
        for _ in 0..allies {
            let (x, y) = self.spawn_safe_xy(2.6);
            let vx = self.rand_unit() * 0.9;
            let vy = self.rand_unit() * 0.9;
            self.allies.push(Ally { x, y, vx, vy });
        }
        self.undo_used = false;
        self.undo_snap = Some(Checkpoint {
            score: self.score,
            lives: self.lives,
            px: self.px,
            py: self.py,
            foes: self.foes.clone(),
            allies: self.allies.clone(),
        });
    }

    fn grunts_remaining(&self) -> usize {
        self.foes
            .iter()
            .filter(|f| f.kind == FoeKind::Grunt)
            .count()
    }

    fn lose_life(&mut self, aud: &mut Vec<u8>, pulse: &mut f32) {
        if self.shield_t > 0.0 || self.aegis_t > 0.0 {
            return;
        }
        self.lives -= 1;
        *pulse = 1.0;
        crate::push_cue(aud, AudioCue::CoreHit);
        self.px = 0.0;
        self.py = 0.0;
        self.shield_t = 2.0;
        if self.lives <= 0 {
            self.over = true;
            self.caption = "Overrun in the arena! Press R to restart.".to_owned();
        } else {
            self.caption = "Hit! Respawned with brief shield.".to_owned();
        }
    }

    fn fire_bolts(&mut self, aud: &mut Vec<u8>) {
        let base_ang = self.aim_y.atan2(self.aim_x);
        let spread = self.aegis_t > 0.0;
        let angles: &[f32] = if spread { &[-0.22, 0.0, 0.22] } else { &[0.0] };
        for &da in angles {
            if self.bolts.len() >= MAX_BOLTS {
                break;
            }
            let a = base_ang + da;
            self.bolts.push(Bolt {
                x: self.px + a.cos() * 0.65,
                y: self.py + a.sin() * 0.65,
                vx: a.cos() * BOLT_SPEED,
                vy: a.sin() * BOLT_SPEED,
                ttl: 1.1,
            });
        }
        self.fire_cd = FIRE_CD;
        crate::push_cue(aud, AudioCue::FirePcr);
    }

    pub fn restart(&mut self) {
        self.rng = self.seed.max(1);
        self.score = 0;
        self.lives = 3;
        self.aegis_t = 0.0;
        self.aegis_cd = 0.0;
        self.won = false;
        self.over = false;
        self.load_wave(1);
        self.caption = "Summit Blitz restarted — clear all Grunts!".to_owned();
    }

    pub fn tick(&mut self, inp: FrameInput, aud: &mut Vec<u8>, pulse: &mut f32) {
        let dt = inp.dt.clamp(0.0, 0.05);
        self.time_s += dt;
        self.fire_cd = (self.fire_cd - dt).max(0.0);
        self.shield_t = (self.shield_t - dt).max(0.0);
        self.aegis_t = (self.aegis_t - dt).max(0.0);
        self.aegis_cd = (self.aegis_cd - dt).max(0.0);

        if (inp.act & IN_ACT_U) != 0
            && !self.undo_used
            && let Some(snap) = self.undo_snap.clone()
        {
            self.score = snap.score;
            self.lives = snap.lives;
            self.px = snap.px;
            self.py = snap.py;
            self.foes = snap.foes;
            self.allies = snap.allies;
            self.bolts.clear();
            self.aegis_t = 0.0;
            self.over = false;
            self.undo_used = true;
            self.caption = "Fork-Undo restored wave checkpoint.".to_owned();
            crate::push_cue(aud, AudioCue::Build);
            return;
        }
        if self.won || self.over {
            return;
        }
        if (inp.act & IN_ACT_3) != 0 && self.aegis_cd <= 0.0 {
            self.aegis_t = 3.6;
            self.shield_t = self.shield_t.max(3.6);
            self.aegis_cd = 9.0;
            let px = self.px;
            let py = self.py;
            let before = self.foes.len();
            self.foes
                .retain(|f| f.kind == FoeKind::Hulk || (f.x - px).hypot(f.y - py) > 4.8);
            self.score += (before.saturating_sub(self.foes.len()) as u32) * 120;
            *pulse = 0.8;
            crate::push_cue(aud, AudioCue::Upgrade);
            self.caption = "Aegis Nova active — blast clear + 3-way spread!".to_owned();
        }

        let mut mx = 0.0f32;
        let mut my = 0.0f32;
        if (inp.held & HELD_LEFT) != 0 || (inp.act & IN_ACT_LEFT) != 0 {
            mx -= 1.0;
        }
        if (inp.held & HELD_RIGHT) != 0 || (inp.act & IN_ACT_RIGHT) != 0 {
            mx += 1.0;
        }
        if (inp.held & HELD_UP) != 0 {
            my += 1.0;
        }
        if (inp.held & HELD_DOWN) != 0 {
            my -= 1.0;
        }
        let mlen = mx.hypot(my);
        if mlen > 0.01 {
            mx /= mlen;
            my /= mlen;
            self.aim_x = mx;
            self.aim_y = my;
        }
        self.px = (self.px + mx * 5.8 * dt).clamp(-(HALF_W - 0.55), HALF_W - 0.55);
        self.py = (self.py + my * 5.8 * dt).clamp(-(HALF_H - 0.55), HALF_H - 0.55);

        if ((inp.act & IN_ACT_SPACE) != 0 || (inp.held & HELD_SPACE) != 0) && self.fire_cd <= 0.0 {
            self.fire_bolts(aud);
        }

        let mut bi = 0;
        while bi < self.bolts.len() {
            let mut b = self.bolts[bi];
            b.x += b.vx * dt;
            b.y += b.vy * dt;
            b.ttl -= dt;
            if b.ttl <= 0.0 || b.x.abs() > HALF_W || b.y.abs() > HALF_H {
                self.bolts.swap_remove(bi);
                continue;
            }
            let mut consumed = false;
            let mut fi = 0;
            while fi < self.foes.len() {
                let mut f = self.foes[fi];
                if (f.x - b.x).hypot(f.y - b.y) < 0.72 {
                    match f.kind {
                        FoeKind::Grunt => {
                            self.score += 100;
                            crate::push_cue(aud, AudioCue::WaveClear);
                            self.foes.swap_remove(fi);
                            consumed = true;
                            break;
                        }
                        FoeKind::Electrode => {
                            self.score += 50;
                            self.foes.swap_remove(fi);
                            consumed = true;
                            break;
                        }
                        FoeKind::Hulk => {
                            f.x = (f.x + b.vx * 0.045).clamp(-(HALF_W - 0.7), HALF_W - 0.7);
                            f.y = (f.y + b.vy * 0.045).clamp(-(HALF_H - 0.7), HALF_H - 0.7);
                            self.foes[fi] = f;
                            consumed = true;
                            break;
                        }
                    }
                }
                fi += 1;
            }
            if consumed {
                self.bolts.swap_remove(bi);
            } else {
                self.bolts[bi] = b;
                bi += 1;
            }
        }

        let grunt_spd = 2.0 + f32::from(self.wave - 1) * 0.45;
        let hulk_spd = 1.05 + f32::from(self.wave - 1) * 0.2;
        for f in &mut self.foes {
            let dx = self.px - f.x;
            let dy = self.py - f.y;
            let d = dx.hypot(dy).max(0.01);
            match f.kind {
                FoeKind::Grunt => {
                    f.vx = (dx / d) * grunt_spd;
                    f.vy = (dy / d) * grunt_spd;
                    f.x = (f.x + f.vx * dt).clamp(-(HALF_W - 0.6), HALF_W - 0.6);
                    f.y = (f.y + f.vy * dt).clamp(-(HALF_H - 0.6), HALF_H - 0.6);
                }
                FoeKind::Hulk => {
                    f.vx = (dx / d) * hulk_spd;
                    f.vy = (dy / d) * hulk_spd;
                    f.x = (f.x + f.vx * dt).clamp(-(HALF_W - 0.7), HALF_W - 0.7);
                    f.y = (f.y + f.vy * dt).clamp(-(HALF_H - 0.7), HALF_H - 0.7);
                }
                FoeKind::Electrode => {}
            }
        }
        if self
            .foes
            .iter()
            .any(|f| (f.x - self.px).hypot(f.y - self.py) < 0.74)
        {
            self.lose_life(aud, pulse);
            if self.over {
                return;
            }
        }

        let mut ai = 0;
        while ai < self.allies.len() {
            let mut a = self.allies[ai];
            a.x += a.vx * dt;
            a.y += a.vy * dt;
            if a.x.abs() > HALF_W - 0.9 {
                a.x = a.x.clamp(-(HALF_W - 0.9), HALF_W - 0.9);
                a.vx = -a.vx;
            }
            if a.y.abs() > HALF_H - 0.9 {
                a.y = a.y.clamp(-(HALF_H - 0.9), HALF_H - 0.9);
                a.vy = -a.vy;
            }
            if (a.x - self.px).hypot(a.y - self.py) < 0.85 {
                self.rescued = self.rescued.saturating_add(1);
                self.score += rescue_chain_score(self.rescued);
                crate::push_cue(aud, AudioCue::Build);
                self.allies.swap_remove(ai);
                continue;
            }
            self.allies[ai] = a;
            ai += 1;
        }

        if self.grunts_remaining() == 0 {
            self.score += 750 * u32::from(self.wave);
            crate::push_cue(aud, AudioCue::Victory);
            if self.wave >= MAX_WAVE {
                self.won = true;
                self.caption = "All 3 Summit Blitz waves cleared! Press R to replay.".to_owned();
            } else {
                self.load_wave(self.wave + 1);
                self.caption = "Arena cleared! Next wave incoming.".to_owned();
            }
        }
    }

    pub fn render(&self, ctx: &mut DrawCtx<'_>) -> Result<HudOut, u32> {
        let eye = [ctx.cam_angle.sin() * 2.2, 0.3, 18.8];
        ctx.camera(eye, [0.0, 0.0, 0.0], 0.72)?;
        ctx.draw_solid(
            MeshId::Tile,
            Mat4::translate(0.0, 0.0, -0.5).matmul(Mat4::scale(
                HALF_W * 2.0 + 0.6,
                HALF_H * 2.0 + 0.6,
                0.2,
            )),
            [0.04, 0.05, 0.11, 1.0],
            [0.12, 0.85, 0.1, 0.0],
        )?;
        for side in [-1.0f32, 1.0f32] {
            ctx.draw_solid(
                MeshId::Tile,
                Mat4::translate(side * HALF_W, 0.0, 0.15).matmul(Mat4::scale(
                    0.28,
                    HALF_H * 2.0 + 0.4,
                    0.55,
                )),
                [0.22, 0.88, 1.0, 1.0],
                [0.7, 0.3, 0.75, 0.0],
            )?;
            ctx.draw_solid(
                MeshId::Tile,
                Mat4::translate(0.0, side * HALF_H, 0.15).matmul(Mat4::scale(
                    HALF_W * 2.0 + 0.4,
                    0.28,
                    0.55,
                )),
                [0.22, 0.88, 1.0, 1.0],
                [0.7, 0.3, 0.75, 0.0],
            )?;
        }
        for f in &self.foes {
            let (mesh, sc, rgb) = match f.kind {
                FoeKind::Grunt => (MeshId::Enemy, [0.42, 0.42, 0.42], [1.0, 0.26, 0.34, 1.0]),
                FoeKind::Hulk => (MeshId::Boss, [0.72, 0.72, 0.72], [0.34, 0.96, 0.38, 1.0]),
                FoeKind::Electrode => (MeshId::Core, [0.36, 0.36, 0.48], [0.98, 0.34, 0.72, 1.0]),
            };
            ctx.draw_solid(
                mesh,
                Mat4::translate(f.x, f.y, 0.36).matmul(Mat4::scale(sc[0], sc[1], sc[2])),
                rgb,
                [0.9, 0.3, 0.85, 0.0],
            )?;
        }
        for a in &self.allies {
            ctx.draw_solid(
                MeshId::Core,
                Mat4::translate(a.x, a.y, 0.36).matmul(Mat4::scale(0.34, 0.46, 0.34)),
                [0.24, 0.96, 0.56, 1.0],
                [0.95, 0.3, 0.9, 0.0],
            )?;
        }
        for b in &self.bolts {
            ctx.draw_solid(
                MeshId::Ball,
                Mat4::translate(b.x, b.y, 0.36).matmul(Mat4::scale(0.2, 0.2, 0.2)),
                [0.95, 1.0, 0.48, 1.0],
                [1.0, 0.3, 0.95, 0.0],
            )?;
        }
        ctx.draw(
            MeshId::TurretRail,
            Mat4::translate(self.px, self.py, 0.4).matmul(Mat4::scale(0.52, 0.52, 0.36)),
            [0.34, 0.95, 1.0, 1.0],
            [0.7, 0.3, 0.9, 0.0],
        )?;
        if self.aegis_t > 0.0 || self.shield_t > 0.0 {
            ctx.draw_solid(
                MeshId::Ring,
                Mat4::translate(self.px, self.py, 0.42).matmul(Mat4::scale(0.92, 0.92, 0.16)),
                [0.34, 0.95, 1.0, 1.0],
                [0.9, 0.3, 0.85, 0.0],
            )?;
        }
        let grunts = self.grunts_remaining();
        let grade = if self.score >= 3000 {
            "S"
        } else if self.score >= 1500 {
            "A"
        } else if self.score >= 500 {
            "B"
        } else {
            "C"
        };
        Ok(HudOut {
            m: [
                self.lives.to_string(),
                grunts.to_string(),
                self.score.to_string(),
                format!("W{}", self.wave),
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
                "Summit Blitz | Lives {} | Grunts {} | Score {}",
                self.lives, grunts, self.score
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
    fn summit_blitz_initializes_fires_aegis_and_fork_undos() {
        let mut g = BlitzGame::new(20261229);
        let mut aud = Vec::new();
        let mut pulse = 0.0;
        let orig = g.foes.len();
        assert!(orig >= 10);
        let mut inp = idle();
        inp.act = IN_ACT_SPACE | IN_ACT_3;
        g.tick(inp, &mut aud, &mut pulse);
        assert!(!g.bolts.is_empty());
        assert!(g.aegis_t > 0.0);
        let mut undo = idle();
        undo.act = IN_ACT_U;
        g.tick(undo, &mut aud, &mut pulse);
        assert!(g.undo_used);
        assert_eq!(g.foes.len(), orig);
        assert_eq!(g.aegis_t, 0.0);
    }
}
