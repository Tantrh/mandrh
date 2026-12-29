//! `Summit Dig` — 3D Neon Subterranean Dig / Tunneler for Mandrh OS.

use crate::math::Mat4;
use crate::protocol::{
    AudioCue, HELD_DOWN, HELD_LEFT, HELD_RIGHT, HELD_SPACE, HELD_UP, IN_ACT_3, IN_ACT_LEFT,
    IN_ACT_RIGHT, IN_ACT_SPACE, IN_ACT_U, MeshId,
};
use crate::{DrawCtx, FrameInput, HudOut};

const COLS: usize = 13;
const ROWS: usize = 14;
const HALF_W: f32 = (COLS as f32) * 0.5;
const TOP_Y: f32 = (ROWS as f32) * 0.5;
const MAX_SECTOR: u8 = 3;

#[inline]
fn cell_x(col: usize) -> f32 {
    -HALF_W + (col as f32 + 0.5)
}

#[inline]
fn cell_y(row: usize) -> f32 {
    TOP_Y - (row as f32 + 0.5)
}

#[inline]
fn idx(col: usize, row: usize) -> usize {
    row * COLS + col
}

#[inline]
fn pos_to_col(x: f32) -> usize {
    (x + HALF_W).floor().clamp(0.0, (COLS - 1) as f32) as usize
}

#[inline]
fn pos_to_row(y: f32) -> usize {
    (TOP_Y - y).floor().clamp(0.0, (ROWS - 1) as f32) as usize
}

fn crush_bonus(n: u32) -> u32 {
    match n {
        0 => 0,
        1 => 1_000,
        2 => 2_500,
        3 => 4_000,
        _ => 6_000,
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FoeKind {
    Pooka,
    Fygar,
}

#[derive(Clone, Copy)]
struct Foe {
    kind: FoeKind,
    x: f32,
    y: f32,
    dir: (f32, f32),
    inflate: u8,
    deflate_t: f32,
    stun_t: f32,
    ghost_t: f32,
    ghost: bool,
}

#[derive(Clone, Copy, PartialEq)]
enum BoulderState {
    Idle,
    Wobble(f32),
    Falling(u32),
}

#[derive(Clone, Copy)]
struct Boulder {
    col: usize,
    y: f32,
    state: BoulderState,
}

#[derive(Clone)]
struct Checkpoint {
    score: u32,
    lives: u8,
    px: f32,
    py: f32,
    carved: [bool; COLS * ROWS],
    foes: Vec<Foe>,
    boulders: Vec<Boulder>,
}

/// Pure-Rust deterministic `Summit Dig` simulation with Aegis Seismic Pulse & Fork-Undo.
pub struct DigGame {
    seed: u64,
    sector: u8,
    score: u32,
    lives: u8,
    px: f32,
    py: f32,
    facing: (i32, i32),
    pump_t: f32,
    pump_cd: f32,
    carved: [bool; COLS * ROWS],
    foes: Vec<Foe>,
    boulders: Vec<Boulder>,
    aegis_t: f32,
    aegis_cd: f32,
    undo_used: bool,
    undo_snap: Option<Checkpoint>,
    time_s: f32,
    won: bool,
    over: bool,
    caption: String,
}

impl DigGame {
    pub fn new(utc_day: u32) -> Self {
        let mut g = Self {
            seed: u64::from(utc_day).wrapping_mul(0x9E37_79B9) ^ 0x4449_475F,
            sector: 1,
            score: 0,
            lives: 3,
            px: cell_x(COLS / 2),
            py: cell_y(0),
            facing: (1, 0),
            pump_t: 0.0,
            pump_cd: 0.0,
            carved: [false; COLS * ROWS],
            foes: Vec::with_capacity(8),
            boulders: Vec::with_capacity(4),
            aegis_t: 0.0,
            aegis_cd: 0.0,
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

    fn load_sector(&mut self, sector: u8) {
        self.sector = sector.clamp(1, MAX_SECTOR);
        self.carved = [false; COLS * ROWS];
        for c in 0..COLS {
            self.carved[idx(c, 0)] = true;
        }
        for r in 0..=6 {
            self.carved[idx(COLS / 2, r)] = true;
        }
        self.px = cell_x(COLS / 2);
        self.py = cell_y(6);
        self.facing = (1, 0);
        self.pump_t = 0.0;
        self.pump_cd = 0.0;
        self.foes.clear();
        self.boulders.clear();

        let defs = [
            (2usize, 4usize, true, FoeKind::Pooka),
            (9usize, 5usize, false, FoeKind::Fygar),
            (3usize, 10usize, false, FoeKind::Fygar),
            (9usize, 11usize, true, FoeKind::Pooka),
            (6usize, 12usize, true, FoeKind::Fygar),
        ];
        let count = (3 + usize::from(self.sector - 1)).min(defs.len());
        for &(pc, pr, horiz, kind) in defs.iter().take(count) {
            if horiz {
                for dc in 0..3 {
                    self.carved[idx((pc + dc).min(COLS - 1), pr)] = true;
                }
            } else {
                for dr in 0..3 {
                    self.carved[idx(pc, (pr + dr).min(ROWS - 1))] = true;
                }
            }
            let ghost_t = 7.0 + (self.next_rand() % 5) as f32;
            self.foes.push(Foe {
                kind,
                x: cell_x(pc),
                y: cell_y(pr),
                dir: if horiz { (1.0, 0.0) } else { (0.0, -1.0) },
                inflate: 0,
                deflate_t: 0.0,
                stun_t: 0.0,
                ghost_t,
                ghost: false,
            });
        }
        let rocks = [(2usize, 2usize), (10usize, 3usize), (5usize, 8usize)];
        let rn = (2 + usize::from(self.sector - 1)).min(rocks.len());
        for &(rc, rr) in rocks.iter().take(rn) {
            self.boulders.push(Boulder {
                col: rc,
                y: cell_y(rr),
                state: BoulderState::Idle,
            });
        }
        self.undo_used = false;
        self.undo_snap = Some(Checkpoint {
            score: self.score,
            lives: self.lives,
            px: self.px,
            py: self.py,
            carved: self.carved,
            foes: self.foes.clone(),
            boulders: self.boulders.clone(),
        });
        self.caption =
            "WASD/Arrows tunnel, Space pumps, [3] Aegis Seismic, [U] Fork-Undo.".to_owned();
    }

    fn fire_pump(&mut self, audio: &mut Vec<u8>, pulse: &mut f32) {
        if self.pump_cd > 0.0 {
            return;
        }
        self.pump_t = 0.22;
        self.pump_cd = 0.24;
        let (fx, fy) = self.facing;
        let mut i = 0;
        while i < self.foes.len() {
            let f = self.foes[i];
            let dx = f.x - self.px;
            let dy = f.y - self.py;
            let along = dx * fx as f32 + dy * fy as f32;
            let perp = (dx * fy as f32 - dy * fx as f32).abs();
            if along > 0.0 && along <= 2.45 && perp <= 0.68 {
                self.foes[i].inflate = self.foes[i].inflate.saturating_add(1);
                self.foes[i].deflate_t = 1.65;
                self.foes[i].stun_t = 0.9;
                if self.foes[i].inflate >= 3 {
                    let row = pos_to_row(f.y);
                    let tier = 200 + ((row * 4) / ROWS) as u32 * 100;
                    let mul = if f.kind == FoeKind::Fygar { 2 } else { 1 };
                    self.score = self.score.saturating_add(tier * mul);
                    self.foes.swap_remove(i);
                    *pulse = 0.8;
                    crate::push_cue(audio, AudioCue::FireRail);
                    continue;
                }
                crate::push_cue(audio, AudioCue::FireSpire);
            }
            i += 1;
        }
        crate::push_cue(audio, AudioCue::FirePcr);
    }

    pub fn tick(&mut self, inp: FrameInput, audio: &mut Vec<u8>, pulse: &mut f32) {
        let dt = inp.dt.clamp(0.0, 0.05);
        self.time_s += dt;
        self.pump_t = (self.pump_t - dt).max(0.0);
        self.pump_cd = (self.pump_cd - dt).max(0.0);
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
            self.lives = cp.lives;
            self.px = cp.px;
            self.py = cp.py;
            self.carved = cp.carved;
            self.foes = cp.foes;
            self.boulders = cp.boulders;
            self.undo_used = true;
            self.aegis_t = 0.0;
            self.caption = "Fork-Undo restored sector checkpoint!".to_owned();
            crate::push_cue(audio, AudioCue::Upgrade);
            return;
        }
        if (inp.act & IN_ACT_3) != 0 && self.aegis_cd <= 0.0 {
            self.aegis_t = 3.0;
            self.aegis_cd = 8.0;
            for f in &mut self.foes {
                f.stun_t = 3.0;
            }
            for b in &mut self.boulders {
                if b.state == BoulderState::Idle {
                    b.state = BoulderState::Wobble(0.45);
                }
            }
            *pulse = 1.0;
            self.caption = "Aegis Seismic stunned foes and loosened boulders!".to_owned();
            crate::push_cue(audio, AudioCue::Build);
        }

        let (mut mx, mut my) = (0.0f32, 0.0f32);
        if (inp.act & IN_ACT_LEFT) != 0 || (inp.held & HELD_LEFT) != 0 {
            mx = -1.0;
            self.facing = (-1, 0);
        } else if (inp.act & IN_ACT_RIGHT) != 0 || (inp.held & HELD_RIGHT) != 0 {
            mx = 1.0;
            self.facing = (1, 0);
        } else if (inp.held & HELD_UP) != 0 {
            my = 1.0;
            self.facing = (0, 1);
        } else if (inp.held & HELD_DOWN) != 0 {
            my = -1.0;
            self.facing = (0, -1);
        }
        self.px = (self.px + mx * 3.7 * dt).clamp(-HALF_W + 0.45, HALF_W - 0.45);
        self.py = (self.py + my * 3.7 * dt).clamp(-TOP_Y + 0.45, TOP_Y - 0.45);
        let ci = idx(pos_to_col(self.px), pos_to_row(self.py));
        if !self.carved[ci] {
            self.carved[ci] = true;
            self.score = self.score.saturating_add(10);
        }

        if (inp.act & IN_ACT_SPACE) != 0 || (inp.held & HELD_SPACE) != 0 {
            self.fire_pump(audio, pulse);
        }

        let mut bi = 0;
        let mut hit_player = false;
        while bi < self.boulders.len() {
            let mut done = false;
            match self.boulders[bi].state {
                BoulderState::Idle => {
                    let row = pos_to_row(self.boulders[bi].y);
                    if row + 1 < ROWS && self.carved[idx(self.boulders[bi].col, row + 1)] {
                        self.boulders[bi].state = BoulderState::Wobble(0.65);
                    }
                }
                BoulderState::Wobble(t) => {
                    self.boulders[bi].state = if t <= dt {
                        BoulderState::Falling(0)
                    } else {
                        BoulderState::Wobble(t - dt)
                    };
                }
                BoulderState::Falling(mut crushed) => {
                    self.boulders[bi].y -= 6.8 * dt;
                    let bx = cell_x(self.boulders[bi].col);
                    let by = self.boulders[bi].y;
                    let row = pos_to_row(by);
                    self.carved[idx(self.boulders[bi].col, row)] = true;
                    let mut fi = 0;
                    while fi < self.foes.len() {
                        if (self.foes[fi].x - bx).abs() < 0.72
                            && (self.foes[fi].y - by).abs() < 0.72
                        {
                            crushed += 1;
                            self.foes.swap_remove(fi);
                        } else {
                            fi += 1;
                        }
                    }
                    if (self.px - bx).abs() < 0.62 && (self.py - by).abs() < 0.62 {
                        hit_player = true;
                    }
                    if row + 1 >= ROWS || !self.carved[idx(self.boulders[bi].col, row + 1)] {
                        self.score = self.score.saturating_add(crush_bonus(crushed));
                        done = true;
                    } else {
                        self.boulders[bi].state = BoulderState::Falling(crushed);
                    }
                }
            }
            if done {
                self.boulders.swap_remove(bi);
            } else {
                bi += 1;
            }
        }

        for f in &mut self.foes {
            f.stun_t = (f.stun_t - dt).max(0.0);
            if f.inflate > 0 {
                f.deflate_t -= dt;
                if f.deflate_t <= 0.0 {
                    f.inflate -= 1;
                    f.deflate_t = 1.25;
                }
                continue;
            }
            if f.stun_t > 0.0 {
                continue;
            }
            f.ghost_t -= dt;
            if f.ghost_t <= 0.0 {
                f.ghost = !f.ghost;
                f.ghost_t = if f.ghost { 3.2 } else { 7.5 };
            }
            let sp = 1.7 + f32::from(self.sector - 1) * 0.28;
            if f.ghost {
                let dx = self.px - f.x;
                let dy = self.py - f.y;
                let d = (dx * dx + dy * dy).sqrt().max(0.01);
                f.x += (dx / d) * sp * 0.72 * dt;
                f.y += (dy / d) * sp * 0.72 * dt;
            } else {
                let nx = (f.x + f.dir.0 * sp * dt).clamp(-HALF_W + 0.45, HALF_W - 0.45);
                let ny = (f.y + f.dir.1 * sp * dt).clamp(-TOP_Y + 0.45, TOP_Y - 0.45);
                if self.carved[idx(pos_to_col(nx), pos_to_row(ny))] {
                    f.x = nx;
                    f.y = ny;
                } else {
                    f.dir = (-f.dir.0, -f.dir.1);
                }
            }
            if (f.x - self.px).abs() < 0.62 && (f.y - self.py).abs() < 0.62 {
                hit_player = true;
            }
        }

        if hit_player {
            crate::push_cue(audio, AudioCue::CoreHit);
            *pulse = 1.0;
            self.lives = self.lives.saturating_sub(1);
            if self.lives == 0 {
                self.over = true;
                self.caption = "Driller lost! Press R to restart.".to_owned();
            } else {
                self.px = cell_x(COLS / 2);
                self.py = cell_y(0);
            }
            return;
        }

        if self.foes.is_empty() {
            self.score = self.score.saturating_add(500 * u32::from(self.sector));
            if self.sector >= MAX_SECTOR {
                self.won = true;
                self.caption = "All 3 Strata cleared!".to_owned();
                crate::push_cue(audio, AudioCue::Victory);
            } else {
                crate::push_cue(audio, AudioCue::WaveClear);
                self.load_sector(self.sector + 1);
            }
        }
    }

    pub fn render(&self, ctx: &mut DrawCtx<'_>) -> Result<HudOut, u32> {
        let eye = [ctx.cam_angle.sin() * 2.5, 0.8, 19.2];
        ctx.camera(eye, [0.0, -0.3, 0.0], 0.72)?;
        for r in 1..ROWS {
            let band = ((r - 1) * 4) / (ROWS - 1);
            let rgb = match band {
                0 => [0.28, 0.62, 0.48, 1.0],
                1 => [0.76, 0.56, 0.22, 1.0],
                2 => [0.72, 0.28, 0.32, 1.0],
                _ => [0.34, 0.22, 0.54, 1.0],
            };
            for c in 0..COLS {
                if !self.carved[idx(c, r)] {
                    ctx.draw_solid(
                        MeshId::Tile,
                        Mat4::translate(cell_x(c), cell_y(r), 0.0)
                            .matmul(Mat4::scale(0.98, 0.98, 0.7)),
                        rgb,
                        [0.14, 0.04, 0.2, 0.0],
                    )?;
                }
            }
        }
        for b in &self.boulders {
            let shake = if let BoulderState::Wobble(_) = b.state {
                (self.time_s * 42.0).sin() * 0.07
            } else {
                0.0
            };
            ctx.draw_solid(
                MeshId::Core,
                Mat4::translate(cell_x(b.col) + shake, b.y, 0.22)
                    .matmul(Mat4::scale(0.44, 0.44, 0.44)),
                [0.64, 0.68, 0.76, 1.0],
                [0.35, 0.2, 0.55, 0.0],
            )?;
        }
        for f in &self.foes {
            let s = 0.36 + f32::from(f.inflate) * 0.11;
            let rgb = if f.ghost {
                [0.92, 0.94, 1.0, 1.0]
            } else if f.kind == FoeKind::Fygar {
                [0.98, 0.62, 0.22, 1.0]
            } else {
                [1.0, 0.38, 0.66, 1.0]
            };
            ctx.draw_solid(
                if f.kind == FoeKind::Fygar {
                    MeshId::Boss
                } else {
                    MeshId::Ball
                },
                Mat4::translate(f.x, f.y, 0.26).matmul(Mat4::scale(s, s, s)),
                rgb,
                [0.85, 0.3, 0.85, 0.0],
            )?;
        }
        ctx.draw(
            MeshId::TurretRail,
            Mat4::translate(self.px, self.py, 0.28).matmul(Mat4::scale(0.46, 0.46, 0.42)),
            [0.34, 0.95, 1.0, 1.0],
            [0.6, 0.3, 0.85, 0.0],
        )?;
        if self.pump_t > 0.0 {
            let (fx, fy) = self.facing;
            ctx.draw_solid(
                MeshId::Beam,
                Mat4::translate(self.px + fx as f32 * 1.15, self.py + fy as f32 * 1.15, 0.3)
                    .matmul(Mat4::scale(
                        if fx != 0 { 1.9 } else { 0.12 },
                        if fy != 0 { 1.9 } else { 0.12 },
                        0.12,
                    )),
                [1.0, 0.96, 0.4, 1.0],
                [1.0, 0.3, 0.95, 0.0],
            )?;
        }
        if self.aegis_t > 0.0 {
            ctx.draw_solid(
                MeshId::Ring,
                Mat4::translate(self.px, self.py, 0.32).matmul(Mat4::scale(0.85, 0.85, 0.14)),
                [0.98, 0.78, 0.28, 1.0],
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
                self.foes.len().to_string(),
                self.lives.to_string(),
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
                "Summit Dig | Foes {} | Lives {} | Score {}",
                self.foes.len(),
                self.lives,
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
    fn dig_pumps_seismic_and_fork_undo_work() {
        let mut g = DigGame::new(20261229);
        let mut aud = Vec::new();
        let mut pulse = 0.0;
        let orig_foes = g.foes.len();
        assert!(orig_foes >= 3);
        let mut inp = idle();
        inp.act = IN_ACT_SPACE | IN_ACT_3;
        g.tick(inp, &mut aud, &mut pulse);
        assert!(g.pump_t > 0.0);
        assert!(g.aegis_t > 0.0);
        let mut undo = idle();
        undo.act = IN_ACT_U;
        g.tick(undo, &mut aud, &mut pulse);
        assert!(g.undo_used);
        assert_eq!(g.foes.len(), orig_foes);
        assert_eq!(g.aegis_t, 0.0);
    }
}
