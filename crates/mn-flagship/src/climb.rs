//! `Summit Climb` — 3D Neon Girder Climb for Mandrh OS.

use crate::math::Mat4;
use crate::protocol::{
    AudioCue, HELD_DOWN, HELD_LEFT, HELD_RIGHT, HELD_SPACE, HELD_UP, IN_ACT_3, IN_ACT_LEFT,
    IN_ACT_RIGHT, IN_ACT_SPACE, IN_ACT_U, MeshId,
};
use crate::{DrawCtx, FrameInput, HudOut};

const HALF_W: f32 = 10.2;
const TIER_COUNT: usize = 5;
const MAX_STAGE: u8 = 3;
const MAX_BARRELS: usize = 12;
const MAX_FLAMES: usize = 6;
const LADDER_SNAP_X: f32 = 0.72;
const GRAVITY: f32 = 19.5;
const JUMP_VY: f32 = 7.4;

const GIRDERS: [(f32, f32, f32); TIER_COUNT] = [
    (-4.4, 0.0, 10.0),
    (-2.2, 1.0, 9.4),
    (0.0, -1.0, 9.4),
    (2.2, 1.0, 9.4),
    (4.35, 0.0, 6.2),
];

const LADDERS: [(usize, f32, bool); 9] = [
    (0, -6.8, false),
    (0, 1.2, true),
    (0, 6.9, false),
    (1, -5.6, false),
    (1, 0.4, false),
    (1, 6.4, false),
    (2, -6.4, false),
    (2, 5.8, false),
    (3, 0.0, false),
];

const HAMMER_SPOT: (usize, f32) = (2, -2.6);
const BOSS_POS: (f32, f32) = (-4.6, 5.15);
const CORE_POS: (f32, f32) = (4.6, 5.1);
const DRUM_POS: (f32, f32) = (-8.8, -3.75);

#[inline]
fn girder_y(tier: usize, x: f32) -> f32 {
    let (base_y, slope, half_span) = GIRDERS[tier.min(TIER_COUNT - 1)];
    base_y + slope * x.clamp(-half_span, half_span) * 0.045
}

#[inline]
fn jump_combo_score(streak: u32) -> u32 {
    match streak {
        0 => 0,
        1 => 100,
        2 => 300,
        3 => 500,
        _ => 800,
    }
}

#[derive(Clone, Copy)]
struct Barrel {
    x: f32,
    y: f32,
    vx: f32,
    vy: f32,
    tier: usize,
    descending: bool,
    jumped: bool,
}

#[derive(Clone, Copy)]
struct FlameFoe {
    x: f32,
    y: f32,
    vx: f32,
    tier: usize,
    phase: f32,
}

#[derive(Clone)]
struct Checkpoint {
    score: u32,
    lives: i32,
    tier: usize,
    px: f32,
    py: f32,
    barrels: Vec<Barrel>,
    flames: Vec<FlameFoe>,
}

/// Deterministic `Summit Climb` state.
pub struct ClimbGame {
    seed: u64,
    rng: u64,
    stage: u8,
    score: u32,
    lives: i32,
    streak: u32,
    tier: usize,
    px: f32,
    py: f32,
    vx: f32,
    vy: f32,
    on_ladder: bool,
    grounded: bool,
    facing: f32,
    shield_t: f32,
    hammer_t: f32,
    hammer_taken: bool,
    aegis_t: f32,
    aegis_cd: f32,
    spawn_t: f32,
    barrels: Vec<Barrel>,
    flames: Vec<FlameFoe>,
    undo_used: bool,
    undo_snap: Option<Checkpoint>,
    time_s: f32,
    won: bool,
    over: bool,
    caption: String,
}

impl ClimbGame {
    pub fn new(utc_day: u32) -> Self {
        let seed = u64::from(utc_day).wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ 0x434C_494D;
        let mut g = Self {
            seed,
            rng: seed.max(1),
            stage: 1,
            score: 0,
            lives: 3,
            streak: 0,
            tier: 0,
            px: -2.0,
            py: girder_y(0, -2.0) + 0.45,
            vx: 0.0,
            vy: 0.0,
            on_ladder: false,
            grounded: true,
            facing: 1.0,
            shield_t: 1.2,
            hammer_t: 0.0,
            hammer_taken: false,
            aegis_t: 0.0,
            aegis_cd: 0.0,
            spawn_t: 0.7,
            barrels: Vec::with_capacity(MAX_BARRELS),
            flames: Vec::with_capacity(MAX_FLAMES),
            undo_used: false,
            undo_snap: None,
            time_s: 0.0,
            won: false,
            over: false,
            caption: "A/D run girders, W/S climb ladders, Space jumps barrels, 3 Aegis Hammer, U Fork-Undo."
                .to_owned(),
        };
        g.load_stage(1);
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

    fn spawn_barrel_at(&mut self, tier: usize, x: f32) {
        if self.barrels.len() >= MAX_BARRELS {
            return;
        }
        let dir = if GIRDERS[tier].1 >= 0.0 { -1.0 } else { 1.0 };
        let speed = 3.0 + f32::from(self.stage - 1) * 0.55;
        self.barrels.push(Barrel {
            x,
            y: girder_y(tier, x) + 0.42,
            vx: dir * speed,
            vy: 0.0,
            tier,
            descending: false,
            jumped: false,
        });
    }

    fn load_stage(&mut self, stage: u8) {
        self.stage = stage.clamp(1, MAX_STAGE);
        self.tier = 0;
        self.px = -2.0;
        self.py = girder_y(0, -2.0) + 0.45;
        self.vx = 0.0;
        self.vy = 0.0;
        self.on_ladder = false;
        self.grounded = true;
        self.facing = 1.0;
        self.shield_t = 1.2;
        self.hammer_t = 0.0;
        self.hammer_taken = false;
        self.streak = 0;
        self.spawn_t = 0.7;
        self.barrels.clear();
        self.flames.clear();
        self.spawn_barrel_at(3, -1.6);
        self.spawn_barrel_at(2, 4.4);
        self.undo_used = false;
        self.undo_snap = Some(Checkpoint {
            score: self.score,
            lives: self.lives,
            tier: self.tier,
            px: self.px,
            py: self.py,
            barrels: self.barrels.clone(),
            flames: self.flames.clone(),
        });
    }

    fn find_ladder_near(&self, want_up: bool) -> Option<usize> {
        let mut best: Option<(usize, f32)> = None;
        for (idx, &(t, lx, broken)) in LADDERS.iter().enumerate() {
            if broken {
                continue;
            }
            let valid_tier = if want_up {
                self.tier == t
            } else {
                self.tier == t + 1
            };
            let span_ok =
                self.py >= girder_y(t, lx) - 0.15 && self.py <= girder_y(t + 1, lx) + 0.85;
            if (!valid_tier && !span_ok) || (self.px - lx).abs() > LADDER_SNAP_X {
                continue;
            }
            let y0 = girder_y(t, lx) + 0.4;
            let y1 = girder_y(t + 1, lx) + 0.4;
            if want_up && self.py >= y1 - 0.05 {
                continue;
            }
            if !want_up && self.py <= y0 + 0.05 {
                continue;
            }
            let d = (self.px - lx).abs();
            if best.is_none_or(|(_, bd)| d < bd) {
                best = Some((idx, d));
            }
        }
        best.map(|(i, _)| i)
    }

    fn nearest_tier(&self) -> usize {
        let mut best = 0;
        let mut best_d = f32::INFINITY;
        for t in 0..TIER_COUNT {
            let d = (self.py - (girder_y(t, self.px) + 0.45)).abs();
            if d < best_d {
                best_d = d;
                best = t;
            }
        }
        best
    }

    fn lose_life(&mut self, aud: &mut Vec<u8>, pulse: &mut f32) {
        if self.shield_t > 0.0 || self.hammer_t > 0.0 || self.aegis_t > 0.0 {
            return;
        }
        self.lives -= 1;
        *pulse = 1.0;
        crate::push_cue(aud, AudioCue::CoreHit);
        self.tier = 0;
        self.px = -2.0;
        self.py = girder_y(0, -2.0) + 0.45;
        self.vx = 0.0;
        self.vy = 0.0;
        self.on_ladder = false;
        self.grounded = true;
        self.shield_t = 2.0;
        self.streak = 0;
        if self.lives <= 0 {
            self.over = true;
            self.caption = "Knocked off the girders! Press R to restart.".to_owned();
        } else {
            self.caption = "Hit by hazard! Respawned with brief shield.".to_owned();
        }
    }

    pub fn restart(&mut self) {
        self.rng = self.seed.max(1);
        self.score = 0;
        self.lives = 3;
        self.aegis_t = 0.0;
        self.aegis_cd = 0.0;
        self.won = false;
        self.over = false;
        self.load_stage(1);
        self.caption = "Summit Climb restarted — reach the Beacon Core!".to_owned();
    }

    pub fn tick(&mut self, inp: FrameInput, aud: &mut Vec<u8>, pulse: &mut f32) {
        let dt = inp.dt.clamp(0.0, 0.05);
        self.time_s += dt;
        self.shield_t = (self.shield_t - dt).max(0.0);
        self.hammer_t = (self.hammer_t - dt).max(0.0);
        self.aegis_t = (self.aegis_t - dt).max(0.0);
        self.aegis_cd = (self.aegis_cd - dt).max(0.0);

        if (inp.act & IN_ACT_U) != 0
            && !self.undo_used
            && let Some(snap) = self.undo_snap.clone()
        {
            self.score = snap.score;
            self.lives = snap.lives;
            self.tier = snap.tier;
            self.px = snap.px;
            self.py = snap.py;
            self.vx = 0.0;
            self.vy = 0.0;
            self.on_ladder = false;
            self.grounded = true;
            self.barrels = snap.barrels;
            self.flames = snap.flames;
            self.aegis_t = 0.0;
            self.hammer_t = 0.0;
            self.over = false;
            self.undo_used = true;
            self.caption = "Fork-Undo restored stage checkpoint.".to_owned();
            crate::push_cue(aud, AudioCue::Build);
            return;
        }
        if self.won || self.over {
            return;
        }
        if (inp.act & IN_ACT_3) != 0 && self.aegis_cd <= 0.0 {
            self.aegis_t = 3.5;
            self.hammer_t = self.hammer_t.max(3.5);
            self.shield_t = self.shield_t.max(3.5);
            self.aegis_cd = 9.0;
            *pulse = 0.8;
            crate::push_cue(aud, AudioCue::Upgrade);
            self.caption = "Aegis Hammer Surge active — smash hazards!".to_owned();
        }

        let left = (inp.held & HELD_LEFT) != 0 || (inp.act & IN_ACT_LEFT) != 0;
        let right = (inp.held & HELD_RIGHT) != 0 || (inp.act & IN_ACT_RIGHT) != 0;
        let up = (inp.held & HELD_UP) != 0;
        let down = (inp.held & HELD_DOWN) != 0;
        let want_jump = (inp.act & IN_ACT_SPACE) != 0 || (inp.held & HELD_SPACE) != 0;

        let mut ladder_dir = 0.0f32;
        if up {
            ladder_dir += 1.0;
        }
        if down {
            ladder_dir -= 1.0;
        }
        if ladder_dir != 0.0 && (self.grounded || self.on_ladder) {
            if let Some(idx) = self.find_ladder_near(ladder_dir > 0.0) {
                let (t, lx, _) = LADDERS[idx];
                self.on_ladder = true;
                self.grounded = false;
                self.px = lx;
                self.vx = 0.0;
                self.vy = 0.0;
                self.py += ladder_dir * 3.5 * dt;
                let bot = girder_y(t, lx) + 0.45;
                let top = girder_y(t + 1, lx) + 0.45;
                if self.py >= top {
                    self.py = top;
                    self.tier = t + 1;
                    self.on_ladder = false;
                    self.grounded = true;
                } else if self.py <= bot {
                    self.py = bot;
                    self.tier = t;
                    self.on_ladder = false;
                    self.grounded = true;
                }
            } else if self.on_ladder && (left || right) {
                self.on_ladder = false;
            }
        }

        if !self.on_ladder {
            let dir = if left {
                -1.0
            } else if right {
                1.0
            } else {
                0.0
            };
            if dir != 0.0 {
                self.facing = dir;
            }
            self.vx = dir * 5.1;
            let span = GIRDERS[self.tier].2.min(HALF_W);
            self.px = (self.px + self.vx * dt).clamp(-span, span);
            if want_jump && self.grounded {
                self.vy = JUMP_VY;
                self.grounded = false;
                crate::push_cue(aud, AudioCue::FirePcr);
            }
            if !self.grounded {
                self.vy -= GRAVITY * dt;
                self.py += self.vy * dt;
                let gy = girder_y(self.tier, self.px) + 0.45;
                if self.vy <= 0.0 && self.py <= gy {
                    self.py = gy;
                    self.vy = 0.0;
                    self.grounded = true;
                }
            } else {
                self.py = girder_y(self.tier, self.px) + 0.45;
                self.tier = self.nearest_tier();
            }
        }

        if !self.hammer_taken {
            let hx = HAMMER_SPOT.1;
            let hy = girder_y(HAMMER_SPOT.0, hx) + 0.72;
            if (self.px - hx).hypot(self.py - hy) < 0.85 {
                self.hammer_taken = true;
                self.hammer_t = 3.5;
                self.score += 150;
                crate::push_cue(aud, AudioCue::Build);
                self.caption = "Neon Hammer grabbed! Smash barrels for +300!".to_owned();
            }
        }

        self.spawn_t -= dt;
        if self.spawn_t <= 0.0 {
            self.spawn_t = (2.35 - f32::from(self.stage - 1) * 0.42).max(1.25);
            self.spawn_barrel_at(3, BOSS_POS.0 + 0.9);
        }

        let hammer_up = self.hammer_t > 0.0 || self.aegis_t > 0.0;
        let mut bi = 0;
        while bi < self.barrels.len() {
            let mut b = self.barrels[bi];
            if b.descending {
                b.vy = -3.8;
                b.y += b.vy * dt;
                let gy = girder_y(b.tier, b.x) + 0.42;
                if b.y <= gy {
                    b.y = gy;
                    b.descending = false;
                    b.vy = 0.0;
                    let dir = if GIRDERS[b.tier].1 >= 0.0 { -1.0 } else { 1.0 };
                    b.vx = dir * (3.1 + f32::from(self.stage - 1) * 0.55);
                }
            } else {
                b.x += b.vx * dt;
                let span = GIRDERS[b.tier].2;
                if b.tier > 0 && (self.next_rand() % 100) < 4 {
                    for &(t, lx, broken) in &LADDERS {
                        if !broken && t + 1 == b.tier && (b.x - lx).abs() < 0.28 {
                            b.x = lx;
                            b.tier = t;
                            b.descending = true;
                            b.vx = 0.0;
                            break;
                        }
                    }
                }
                if !b.descending {
                    if b.x.abs() > span {
                        if b.tier > 0 {
                            b.tier -= 1;
                            b.x = b.x.clamp(-GIRDERS[b.tier].2, GIRDERS[b.tier].2);
                            b.descending = true;
                            b.vx = 0.0;
                        } else {
                            if self.flames.len() < MAX_FLAMES {
                                self.flames.push(FlameFoe {
                                    x: DRUM_POS.0 + 0.8,
                                    y: girder_y(0, DRUM_POS.0 + 0.8) + 0.45,
                                    vx: 2.0 + f32::from(self.stage - 1) * 0.45,
                                    tier: 0,
                                    phase: 0.0,
                                });
                            }
                            self.barrels.swap_remove(bi);
                            continue;
                        }
                    } else {
                        b.y = girder_y(b.tier, b.x) + 0.42;
                    }
                }
            }
            if !b.jumped
                && !self.grounded
                && self.py > b.y + 0.55
                && self.py < b.y + 2.35
                && (self.px - b.x).abs() < 0.72
            {
                b.jumped = true;
                self.streak = self.streak.saturating_add(1);
                self.score += jump_combo_score(self.streak);
                crate::push_cue(aud, AudioCue::Build);
            }
            if (b.x - self.px).hypot(b.y - self.py) < 0.78 {
                if hammer_up {
                    self.score += 300;
                    crate::push_cue(aud, AudioCue::WaveClear);
                    self.barrels.swap_remove(bi);
                    continue;
                }
                self.lose_life(aud, pulse);
                if self.over {
                    return;
                }
            }
            self.barrels[bi] = b;
            bi += 1;
        }

        let mut fi = 0;
        while fi < self.flames.len() {
            let mut f = self.flames[fi];
            f.phase += dt * 6.0;
            f.x += f.vx * dt;
            let span = GIRDERS[f.tier].2 - 0.6;
            if f.x.abs() > span {
                f.x = f.x.clamp(-span, span);
                f.vx = -f.vx;
            }
            f.y = girder_y(f.tier, f.x) + 0.45 + f.phase.sin().abs() * 0.14;
            if (f.x - self.px).hypot(f.y - self.py) < 0.76 {
                if hammer_up {
                    self.score += 400;
                    crate::push_cue(aud, AudioCue::WaveClear);
                    self.flames.swap_remove(fi);
                    continue;
                }
                self.lose_life(aud, pulse);
                if self.over {
                    return;
                }
            }
            self.flames[fi] = f;
            fi += 1;
        }

        if (self.px - CORE_POS.0).hypot(self.py - CORE_POS.1) < 1.1 {
            self.score += 1_000 * u32::from(self.stage);
            crate::push_cue(aud, AudioCue::Victory);
            if self.stage >= MAX_STAGE {
                self.won = true;
                self.caption = "All 3 Summit Climb towers cleared! Press R to replay.".to_owned();
            } else {
                self.load_stage(self.stage + 1);
                self.caption = "Tower cleared! Escalating girder deck.".to_owned();
            }
        }
    }

    pub fn render(&self, ctx: &mut DrawCtx<'_>) -> Result<HudOut, u32> {
        let eye = [ctx.cam_angle.sin() * 2.2, 0.7, 19.4];
        ctx.camera(eye, [0.0, 0.1, 0.0], 0.72)?;
        ctx.draw_solid(
            MeshId::Tile,
            Mat4::translate(0.0, 0.2, -1.2).matmul(Mat4::scale(24.0, 13.5, 0.2)),
            [0.04, 0.05, 0.10, 1.0],
            [0.12, 0.85, 0.1, 0.0],
        )?;
        for (tier, &(_, _, half_span)) in GIRDERS.iter().enumerate() {
            let segs = 10;
            let seg_w = (half_span * 2.0) / segs as f32;
            for s in 0..segs {
                let x = -half_span + (s as f32 + 0.5) * seg_w;
                let y = girder_y(tier, x);
                let col = if tier == TIER_COUNT - 1 {
                    [0.26, 0.56, 0.78, 1.0]
                } else {
                    [0.62, 0.20, 0.34, 1.0]
                };
                ctx.draw_solid(
                    MeshId::Tile,
                    Mat4::translate(x, y, 0.0).matmul(Mat4::scale(seg_w + 0.04, 0.36, 0.92)),
                    col,
                    [0.35, 0.4, 0.55, 0.0],
                )?;
            }
        }
        for &(t, lx, broken) in &LADDERS {
            let y0 = girder_y(t, lx) + 0.2;
            let y1 = girder_y(t + 1, lx) - 0.15;
            let h = y1 - y0;
            let col = if broken {
                [0.35, 0.38, 0.44, 1.0]
            } else {
                [0.22, 0.88, 1.0, 1.0]
            };
            for side in [-0.28f32, 0.28f32] {
                if broken {
                    ctx.draw_solid(
                        MeshId::Beam,
                        Mat4::translate(lx + side, y0 + h * 0.2, 0.08).matmul(Mat4::scale(
                            0.08,
                            h * 0.36,
                            0.08,
                        )),
                        col,
                        [0.45, 0.3, 0.6, 0.0],
                    )?;
                    ctx.draw_solid(
                        MeshId::Beam,
                        Mat4::translate(lx + side, y1 - h * 0.18, 0.08).matmul(Mat4::scale(
                            0.08,
                            h * 0.32,
                            0.08,
                        )),
                        col,
                        [0.45, 0.3, 0.6, 0.0],
                    )?;
                } else {
                    ctx.draw_solid(
                        MeshId::Beam,
                        Mat4::translate(lx + side, y0 + h * 0.5, 0.08)
                            .matmul(Mat4::scale(0.08, h, 0.08)),
                        col,
                        [0.9, 0.3, 0.8, 0.0],
                    )?;
                }
            }
        }
        ctx.draw_solid(
            MeshId::Core,
            Mat4::translate(DRUM_POS.0, DRUM_POS.1, 0.24).matmul(Mat4::scale(0.9, 0.95, 0.9)),
            [0.98, 0.42, 0.22, 1.0],
            [0.7, 0.3, 0.7, 0.0],
        )?;
        ctx.draw_solid(
            MeshId::Boss,
            Mat4::translate(BOSS_POS.0, BOSS_POS.1, 0.32).matmul(Mat4::scale(1.05, 1.05, 0.95)),
            [1.0, 0.26, 0.36, 1.0],
            [0.95, 0.3, 0.9, 0.0],
        )?;
        let cp = 0.55 + (self.time_s * 4.0).sin() * 0.06;
        ctx.draw_solid(
            MeshId::Core,
            Mat4::translate(CORE_POS.0, CORE_POS.1, 0.34).matmul(Mat4::scale(cp, cp * 1.25, cp)),
            [0.24, 0.96, 0.56, 1.0],
            [1.0, 0.3, 0.95, 0.0],
        )?;
        if !self.hammer_taken {
            let hx = HAMMER_SPOT.1;
            let hy = girder_y(HAMMER_SPOT.0, hx) + 0.72 + (self.time_s * 3.5).sin() * 0.08;
            ctx.draw_solid(
                MeshId::Core,
                Mat4::translate(hx, hy, 0.32).matmul(Mat4::scale(0.34, 0.34, 0.34)),
                [0.98, 0.92, 0.28, 1.0],
                [1.0, 0.3, 0.95, 0.0],
            )?;
        }
        for b in &self.barrels {
            ctx.draw_solid(
                MeshId::Ball,
                Mat4::translate(b.x, b.y, 0.36).matmul(Mat4::scale(0.34, 0.34, 0.38)),
                [1.0, 0.56, 0.16, 1.0],
                [0.95, 0.3, 0.9, 0.0],
            )?;
        }
        for f in &self.flames {
            ctx.draw_solid(
                MeshId::Boss,
                Mat4::translate(f.x, f.y, 0.36).matmul(Mat4::scale(0.32, 0.42, 0.32)),
                [0.98, 0.34, 0.72, 1.0],
                [0.95, 0.3, 0.9, 0.0],
            )?;
        }
        ctx.draw(
            MeshId::TurretRail,
            Mat4::translate(self.px, self.py, 0.38).matmul(Mat4::scale(0.48, 0.76, 0.42)),
            [0.34, 0.95, 1.0, 1.0],
            [0.7, 0.3, 0.9, 0.0],
        )?;
        if self.hammer_t > 0.0 || self.aegis_t > 0.0 || self.shield_t > 0.0 {
            ctx.draw_solid(
                MeshId::Ring,
                Mat4::translate(self.px, self.py, 0.4).matmul(Mat4::scale(0.9, 0.9, 0.18)),
                if self.hammer_t > 0.0 || self.aegis_t > 0.0 {
                    [0.98, 0.92, 0.28, 1.0]
                } else {
                    [0.34, 0.95, 1.0, 1.0]
                },
                [0.9, 0.3, 0.85, 0.0],
            )?;
        }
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
                (self.barrels.len() + self.flames.len()).to_string(),
                self.score.to_string(),
                format!("S{}", self.stage),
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
                "Summit Climb | Lives {} | Barrels {} | Score {}",
                self.lives,
                self.barrels.len() + self.flames.len(),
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
    fn summit_climb_initializes_jumps_aegis_and_fork_undos() {
        let mut g = ClimbGame::new(20261229);
        let mut aud = Vec::new();
        let mut pulse = 0.0;
        let orig = g.barrels.len();
        assert!(orig >= 2);
        let mut inp = idle();
        inp.act = IN_ACT_SPACE | IN_ACT_3;
        g.tick(inp, &mut aud, &mut pulse);
        assert!(g.vy > 0.0);
        assert!(g.aegis_t > 0.0);
        let mut undo = idle();
        undo.act = IN_ACT_U;
        g.tick(undo, &mut aud, &mut pulse);
        assert!(g.undo_used);
        assert_eq!(g.barrels.len(), orig);
        assert_eq!(g.aegis_t, 0.0);
    }
}
