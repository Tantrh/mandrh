//! `Summit Defend` — 3D Neon Horizon Defender for Mandrh OS.

use crate::math::Mat4;
use crate::protocol::{
    AudioCue, HELD_DOWN, HELD_LEFT, HELD_RIGHT, HELD_SPACE, HELD_UP, IN_ACT_3, IN_ACT_LEFT,
    IN_ACT_RIGHT, IN_ACT_SPACE, IN_ACT_U, MeshId,
};
use crate::{DrawCtx, FrameInput, HudOut};

const WORLD_W: f32 = 64.0;
const HALF_VIEW: f32 = 12.5;
const SKY_TOP: f32 = 5.4;
const BASE_Y: f32 = -4.2;
const MAX_SECTOR: u8 = 3;
const COLONISTS: usize = 6;

#[inline]
fn wrap_x(x: f32) -> f32 {
    x.rem_euclid(WORLD_W)
}

#[inline]
fn shortest_wrap_dx(from_x: f32, to_x: f32) -> f32 {
    let raw = (to_x - from_x).rem_euclid(WORLD_W);
    if raw >= WORLD_W * 0.5 {
        raw - WORLD_W
    } else {
        raw
    }
}

#[inline]
fn terrain_y(x: f32) -> f32 {
    let w = wrap_x(x) / WORLD_W * core::f32::consts::TAU;
    BASE_Y + 1.15 * (w * 3.0).sin().abs() + 0.45 * (w * 7.0 + 0.6).cos()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ColState {
    Ground,
    Abducted,
    Falling,
    Carried,
    Lost,
}

#[derive(Clone, Copy)]
struct Colonist {
    x: f32,
    y: f32,
    vy: f32,
    fall_peak: f32,
    dir: f32,
    state: ColState,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FoeKind {
    Lander,
    Mutant,
}

#[derive(Clone, Copy)]
struct Foe {
    kind: FoeKind,
    x: f32,
    y: f32,
    vx: f32,
    vy: f32,
    target_col: Option<usize>,
    fire_cd: f32,
}

#[derive(Clone, Copy)]
struct Bolt {
    x: f32,
    y: f32,
    vx: f32,
    vy: f32,
    ttl: f32,
    enemy: bool,
}

#[derive(Clone)]
struct Checkpoint {
    score: u32,
    hulls: u8,
    px: f32,
    py: f32,
    cols: [Colonist; COLONISTS],
    foes: Vec<Foe>,
}

/// Pure-Rust deterministic `Summit Defend` simulation with Aegis Smart Bomb & Fork-Undo.
pub struct DefendGame {
    seed: u64,
    sector: u8,
    score: u32,
    hulls: u8,
    px: f32,
    py: f32,
    vx: f32,
    facing: f32,
    fire_cd: f32,
    shield_t: f32,
    aegis_t: f32,
    aegis_cd: f32,
    cols: [Colonist; COLONISTS],
    foes: Vec<Foe>,
    bolts: Vec<Bolt>,
    undo_used: bool,
    undo_snap: Option<Checkpoint>,
    time_s: f32,
    won: bool,
    over: bool,
    caption: String,
}

impl DefendGame {
    pub fn new(utc_day: u32) -> Self {
        let blank = Colonist {
            x: 0.0,
            y: BASE_Y,
            vy: 0.0,
            fall_peak: BASE_Y,
            dir: 1.0,
            state: ColState::Ground,
        };
        let mut g = Self {
            seed: u64::from(utc_day).wrapping_mul(0x9E37_79B9) ^ 0x4445_464E,
            sector: 1,
            score: 0,
            hulls: 3,
            px: WORLD_W * 0.5,
            py: 0.6,
            vx: 0.0,
            facing: 1.0,
            fire_cd: 0.0,
            shield_t: 1.2,
            aegis_t: 0.0,
            aegis_cd: 0.0,
            cols: [blank; COLONISTS],
            foes: Vec::with_capacity(16),
            bolts: Vec::with_capacity(32),
            undo_used: false,
            undo_snap: None,
            time_s: 0.0,
            won: false,
            over: false,
            caption: String::new(),
        };
        g.load_sector(1);
        g
    }

    fn next_rand(&mut self) -> u64 {
        self.seed = self.seed.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.seed;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn intact_colonists(&self) -> usize {
        self.cols
            .iter()
            .filter(|c| c.state != ColState::Lost)
            .count()
    }

    fn load_sector(&mut self, sector: u8) {
        self.sector = sector.clamp(1, MAX_SECTOR);
        self.px = WORLD_W * 0.5;
        self.py = 0.6;
        self.vx = 0.0;
        self.facing = 1.0;
        self.fire_cd = 0.0;
        self.shield_t = 1.2;
        self.bolts.clear();
        self.foes.clear();
        for (i, c) in self.cols.iter_mut().enumerate() {
            let x = wrap_x(6.0 + i as f32 * (WORLD_W / COLONISTS as f32));
            *c = Colonist {
                x,
                y: terrain_y(x) + 0.35,
                vy: 0.0,
                fall_peak: BASE_Y,
                dir: if i & 1 == 0 { 1.0 } else { -1.0 },
                state: ColState::Ground,
            };
        }
        let n = 6 + usize::from(self.sector - 1) * 3;
        for i in 0..n {
            let fx = wrap_x(self.px + 6.0 + i as f32 * (WORLD_W / n as f32));
            let fy = 1.2 + (self.next_rand() % 30) as f32 * 0.12;
            let fire_cd = 1.5 + (self.next_rand() % 25) as f32 * 0.1;
            self.foes.push(Foe {
                kind: FoeKind::Lander,
                x: fx,
                y: fy.min(SKY_TOP - 0.6),
                vx: if i & 1 == 0 { 1.6 } else { -1.6 },
                vy: -0.55 - f32::from(self.sector - 1) * 0.12,
                target_col: Some(i % COLONISTS),
                fire_cd,
            });
        }
        self.undo_used = false;
        self.undo_snap = Some(Checkpoint {
            score: self.score,
            hulls: self.hulls,
            px: self.px,
            py: self.py,
            cols: self.cols,
            foes: self.foes.clone(),
        });
        self.caption = "A/D thrust, W/S alt, Space fire, [3] Smart Bomb, [U] Fork-Undo.".to_owned();
    }

    fn free_abducted(&mut self, ci: usize) {
        let c = &mut self.cols[ci];
        if c.state == ColState::Abducted {
            c.state = ColState::Falling;
            c.vy = 0.0;
            c.fall_peak = c.y;
        }
    }

    pub fn tick(&mut self, inp: FrameInput, audio: &mut Vec<u8>, pulse: &mut f32) {
        let dt = inp.dt.clamp(0.0, 0.05);
        self.time_s += dt;
        self.fire_cd = (self.fire_cd - dt).max(0.0);
        self.shield_t = (self.shield_t - dt).max(0.0);
        self.aegis_t = (self.aegis_t - dt).max(0.0);
        self.aegis_cd = (self.aegis_cd - dt).max(0.0);
        if self.won || self.over {
            return;
        }
        if (inp.act & IN_ACT_U) != 0
            && !self.undo_used
            && let Some(cp) = self.undo_snap.clone()
        {
            self.score = cp.score;
            self.hulls = cp.hulls;
            self.px = cp.px;
            self.py = cp.py;
            self.cols = cp.cols;
            self.foes = cp.foes;
            self.bolts.clear();
            self.undo_used = true;
            self.aegis_t = 0.0;
            self.caption = "Fork-Undo restored sector checkpoint!".to_owned();
            crate::push_cue(audio, AudioCue::Upgrade);
            return;
        }
        if (inp.act & IN_ACT_3) != 0 && self.aegis_cd <= 0.0 {
            self.aegis_t = 2.6;
            self.shield_t = self.shield_t.max(2.6);
            self.aegis_cd = 9.0;
            let mut i = 0;
            while i < self.foes.len() {
                let f = self.foes[i];
                if shortest_wrap_dx(self.px, f.x).abs() <= HALF_VIEW {
                    if let Some(ci) = f.target_col {
                        self.free_abducted(ci);
                    }
                    self.score = self.score.saturating_add(match f.kind {
                        FoeKind::Lander => 150,
                        FoeKind::Mutant => 250,
                    });
                    self.foes.swap_remove(i);
                } else {
                    i += 1;
                }
            }
            self.bolts.retain(|b| !b.enemy);
            *pulse = 1.0;
            self.caption = "Aegis Smart Bomb cleared visible horizon!".to_owned();
            crate::push_cue(audio, AudioCue::Build);
        }

        let mut ax = 0.0f32;
        if (inp.act & IN_ACT_LEFT) != 0 || (inp.held & HELD_LEFT) != 0 {
            ax = -1.0;
            self.facing = -1.0;
        } else if (inp.act & IN_ACT_RIGHT) != 0 || (inp.held & HELD_RIGHT) != 0 {
            ax = 1.0;
            self.facing = 1.0;
        }
        self.vx = (self.vx + ax * 28.0 * dt) * (1.0 - 2.4 * dt).max(0.0);
        self.vx = self.vx.clamp(-14.5, 14.5);
        self.px = wrap_x(self.px + self.vx * dt);
        let vy = if (inp.held & HELD_UP) != 0 {
            7.2
        } else if (inp.held & HELD_DOWN) != 0 {
            -7.2
        } else {
            0.0
        };
        self.py = (self.py + vy * dt).clamp(terrain_y(self.px) + 0.6, SKY_TOP - 0.65);

        if ((inp.act & IN_ACT_SPACE) != 0 || (inp.held & HELD_SPACE) != 0)
            && self.fire_cd <= 0.0
            && self.bolts.len() < 32
        {
            self.fire_cd = 0.16;
            self.bolts.push(Bolt {
                x: wrap_x(self.px + self.facing * 0.8),
                y: self.py,
                vx: self.facing * 28.0,
                vy: 0.0,
                ttl: 0.65,
                enemy: false,
            });
            crate::push_cue(audio, AudioCue::FirePcr);
        }

        for c in &mut self.cols {
            let gy = terrain_y(c.x) + 0.35;
            match c.state {
                ColState::Ground => {
                    c.x = wrap_x(c.x + c.dir * 0.7 * dt);
                    c.y = terrain_y(c.x) + 0.35;
                }
                ColState::Falling => {
                    c.vy -= 4.2 * dt;
                    c.y += c.vy * dt;
                    if shortest_wrap_dx(self.px, c.x).abs() < 0.85 && (c.y - self.py).abs() < 0.85 {
                        c.state = ColState::Carried;
                        self.score = self.score.saturating_add(500);
                        crate::push_cue(audio, AudioCue::FireSpire);
                    } else if c.y <= gy {
                        if c.fall_peak - gy > 2.4 {
                            c.state = ColState::Lost;
                        } else {
                            c.state = ColState::Ground;
                            c.y = gy;
                            self.score = self.score.saturating_add(250);
                        }
                    }
                }
                ColState::Carried => {
                    c.x = self.px;
                    c.y = self.py - 0.62;
                    if c.y <= terrain_y(c.x) + 0.55 {
                        c.state = ColState::Ground;
                        c.y = terrain_y(c.x) + 0.35;
                        self.score = self.score.saturating_add(500);
                        crate::push_cue(audio, AudioCue::WaveClear);
                    }
                }
                ColState::Abducted | ColState::Lost => {}
            }
        }

        let mut bi = 0;
        let mut hit_hull = false;
        while bi < self.bolts.len() {
            self.bolts[bi].x = wrap_x(self.bolts[bi].x + self.bolts[bi].vx * dt);
            self.bolts[bi].y += self.bolts[bi].vy * dt;
            self.bolts[bi].ttl -= dt;
            let b = self.bolts[bi];
            if b.ttl <= 0.0 || b.y > SKY_TOP + 0.5 || b.y < BASE_Y - 1.0 {
                self.bolts.swap_remove(bi);
                continue;
            }
            if b.enemy {
                if shortest_wrap_dx(self.px, b.x).abs() < 0.68 && (b.y - self.py).abs() < 0.48 {
                    hit_hull = true;
                    self.bolts.swap_remove(bi);
                    continue;
                }
                bi += 1;
                continue;
            }
            let mut hit = false;
            let mut fi = 0;
            while fi < self.foes.len() {
                let f = self.foes[fi];
                if shortest_wrap_dx(b.x, f.x).abs() < 0.72 && (b.y - f.y).abs() < 0.65 {
                    hit = true;
                    if let Some(ci) = f.target_col {
                        self.free_abducted(ci);
                    }
                    self.score = self.score.saturating_add(match f.kind {
                        FoeKind::Lander => 150,
                        FoeKind::Mutant => 250,
                    });
                    self.foes.swap_remove(fi);
                    *pulse = 0.7;
                    crate::push_cue(audio, AudioCue::FireRail);
                    break;
                }
                fi += 1;
            }
            if hit {
                self.bolts.swap_remove(bi);
            } else {
                bi += 1;
            }
        }

        for fi in 0..self.foes.len() {
            let mut f = self.foes[fi];
            match f.kind {
                FoeKind::Lander => {
                    if let Some(ci) = f.target_col {
                        let c = self.cols[ci];
                        if c.state == ColState::Abducted {
                            f.y += 1.45 * dt;
                            self.cols[ci].x = f.x;
                            self.cols[ci].y = f.y - 0.65;
                            if f.y >= SKY_TOP - 0.3 {
                                self.cols[ci].state = ColState::Lost;
                                f.target_col = None;
                                f.kind = FoeKind::Mutant;
                            }
                        } else if c.state == ColState::Ground {
                            let dx = shortest_wrap_dx(f.x, c.x);
                            f.x = wrap_x(f.x + dx.signum() * 1.9 * dt);
                            let gy = terrain_y(c.x) + 0.95;
                            f.y += (gy - f.y).signum() * 1.4 * dt;
                            if dx.abs() < 0.5 && (f.y - gy).abs() < 0.45 {
                                self.cols[ci].state = ColState::Abducted;
                            }
                        } else {
                            f.target_col = None;
                            f.x = wrap_x(f.x + f.vx * dt);
                            f.y = (f.y + f.vy * dt).clamp(terrain_y(f.x) + 1.2, SKY_TOP - 0.6);
                        }
                    } else {
                        f.x = wrap_x(f.x + f.vx * dt);
                        f.y = (f.y + (self.time_s * 1.3 + fi as f32).sin() * 0.8 * dt)
                            .clamp(terrain_y(f.x) + 1.2, SKY_TOP - 0.6);
                    }
                }
                FoeKind::Mutant => {
                    let dx = shortest_wrap_dx(f.x, self.px);
                    let dy = self.py - f.y;
                    f.x = wrap_x(f.x + dx.signum() * (4.6 + f32::from(self.sector - 1) * 0.6) * dt);
                    f.y = (f.y + (dy.signum() * 2.2 + (self.time_s * 7.0).sin() * 2.4) * dt)
                        .clamp(terrain_y(f.x) + 0.9, SKY_TOP - 0.5);
                }
            }
            f.fire_cd -= dt;
            let pdx = shortest_wrap_dx(self.px, f.x);
            if f.fire_cd <= 0.0 && pdx.abs() < HALF_VIEW && self.bolts.len() < 32 {
                f.fire_cd = if f.kind == FoeKind::Mutant { 1.4 } else { 2.8 };
                let dy = self.py - f.y;
                let len = pdx.hypot(dy).max(0.5);
                self.bolts.push(Bolt {
                    x: f.x,
                    y: f.y,
                    vx: (-pdx / len) * 6.8,
                    vy: (dy / len) * 6.8,
                    ttl: 2.2,
                    enemy: true,
                });
            }
            if pdx.abs() < 0.72 && (f.y - self.py).abs() < 0.58 {
                hit_hull = true;
            }
            self.foes[fi] = f;
        }

        if hit_hull && self.shield_t <= 0.0 {
            crate::push_cue(audio, AudioCue::CoreHit);
            *pulse = 1.0;
            self.hulls = self.hulls.saturating_sub(1);
            self.shield_t = 2.0;
            for c in &mut self.cols {
                if c.state == ColState::Carried {
                    c.state = ColState::Falling;
                    c.fall_peak = c.y;
                    c.vy = 0.0;
                }
            }
            if self.hulls == 0 {
                self.over = true;
                self.caption = "All hulls lost! Press R to restart.".to_owned();
            }
            return;
        }

        if self.foes.is_empty() {
            self.score = self
                .score
                .saturating_add(self.intact_colonists() as u32 * 100);
            if self.sector >= MAX_SECTOR {
                self.won = true;
                self.caption = "All 3 Sectors defended!".to_owned();
                crate::push_cue(audio, AudioCue::Victory);
            } else {
                crate::push_cue(audio, AudioCue::WaveClear);
                self.load_sector(self.sector + 1);
            }
        }
    }

    pub fn render(&self, ctx: &mut DrawCtx<'_>) -> Result<HudOut, u32> {
        let eye = [ctx.cam_angle.sin() * 2.2, 1.0, 18.8];
        ctx.camera(eye, [0.0, 0.1, 0.0], 0.72)?;
        for s in -14..=14 {
            let sx = s as f32 * 0.95;
            let hy = terrain_y(self.px + sx);
            let h = (hy - (BASE_Y - 1.5)).max(0.4);
            ctx.draw_solid(
                MeshId::Tile,
                Mat4::translate(sx, BASE_Y - 1.5 + h * 0.5, -0.35)
                    .matmul(Mat4::scale(0.92, h, 0.65)),
                [0.14, 0.24, 0.42, 1.0],
                [0.24, 0.1, 0.35, 0.0],
            )?;
        }
        ctx.draw_solid(
            MeshId::Tile,
            Mat4::translate(0.0, SKY_TOP + 0.65, 0.1).matmul(Mat4::scale(11.2, 1.25, 0.16)),
            [0.05, 0.08, 0.16, 1.0],
            [0.12, 0.05, 0.25, 0.0],
        )?;
        for c in &self.cols {
            if c.state == ColState::Lost {
                continue;
            }
            let dx = shortest_wrap_dx(self.px, c.x);
            let mx = (dx / (WORLD_W * 0.5)) * 5.2;
            ctx.draw_solid(
                MeshId::Ball,
                Mat4::translate(mx, SKY_TOP + 0.26, 0.24).matmul(Mat4::scale(0.11, 0.11, 0.11)),
                [0.24, 0.96, 0.56, 1.0],
                [0.9, 0.3, 0.85, 0.0],
            )?;
            if dx.abs() <= HALF_VIEW {
                ctx.draw_solid(
                    MeshId::Core,
                    Mat4::translate(dx, c.y, 0.22).matmul(Mat4::scale(0.22, 0.44, 0.22)),
                    [0.24, 0.96, 0.56, 1.0],
                    [0.85, 0.3, 0.85, 0.0],
                )?;
            }
        }
        for f in &self.foes {
            let dx = shortest_wrap_dx(self.px, f.x);
            let mx = (dx / (WORLD_W * 0.5)) * 5.2;
            let my = SKY_TOP + 0.65 + (f.y / SKY_TOP) * 0.42;
            let rgb = match f.kind {
                FoeKind::Lander => [0.98, 0.72, 0.22, 1.0],
                FoeKind::Mutant => [1.0, 0.3, 0.5, 1.0],
            };
            ctx.draw_solid(
                MeshId::Ball,
                Mat4::translate(mx, my, 0.25).matmul(Mat4::scale(0.12, 0.12, 0.12)),
                rgb,
                [0.9, 0.3, 0.85, 0.0],
            )?;
            if dx.abs() <= HALF_VIEW {
                ctx.draw_solid(
                    if f.kind == FoeKind::Mutant {
                        MeshId::Boss
                    } else {
                        MeshId::Ball
                    },
                    Mat4::translate(dx, f.y, 0.28).matmul(Mat4::scale(0.46, 0.46, 0.46)),
                    rgb,
                    [0.9, 0.3, 0.85, 0.0],
                )?;
            }
        }
        for b in &self.bolts {
            let dx = shortest_wrap_dx(self.px, b.x);
            if dx.abs() <= HALF_VIEW {
                ctx.draw_solid(
                    MeshId::Beam,
                    Mat4::translate(dx, b.y, 0.3).matmul(Mat4::scale(
                        if b.enemy { 0.2 } else { 0.85 },
                        0.14,
                        0.14,
                    )),
                    if b.enemy {
                        [1.0, 0.35, 0.45, 1.0]
                    } else {
                        [1.0, 0.96, 0.42, 1.0]
                    },
                    [1.0, 0.3, 0.95, 0.0],
                )?;
            }
        }
        ctx.draw(
            MeshId::TurretRail,
            Mat4::translate(0.0, self.py, 0.32).matmul(Mat4::scale(0.62, 0.34, 0.34)),
            [0.34, 0.95, 1.0, 1.0],
            [0.7, 0.3, 0.9, 0.0],
        )?;
        if self.shield_t > 0.0 || self.aegis_t > 0.0 {
            ctx.draw_solid(
                MeshId::Ring,
                Mat4::translate(0.0, self.py, 0.34).matmul(Mat4::scale(0.92, 0.62, 0.16)),
                [0.34, 0.95, 1.0, 1.0],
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
                self.hulls.to_string(),
                self.intact_colonists().to_string(),
                self.score.to_string(),
                format!("S{}", self.sector),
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
                "Summit Defend | Hulls {} | Col {} | Score {}",
                self.hulls,
                self.intact_colonists(),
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
    fn summit_defend_initializes_fires_smart_bomb_and_fork_undos() {
        let mut g = DefendGame::new(20261229);
        let mut aud = Vec::new();
        let mut pulse = 0.0;
        let orig_foes = g.foes.len();
        assert!(orig_foes >= 6);
        let mut inp = idle();
        inp.act = IN_ACT_SPACE | IN_ACT_3;
        g.tick(inp, &mut aud, &mut pulse);
        assert!(g.aegis_t > 0.0);
        let mut undo = idle();
        undo.act = IN_ACT_U;
        g.tick(undo, &mut aud, &mut pulse);
        assert!(g.undo_used);
        assert_eq!(g.foes.len(), orig_foes);
        assert_eq!(g.aegis_t, 0.0);
    }
}
