//! `Summit Slide` — 3D Neon Ice-Block Slider Arena for Mandrh OS.

use crate::math::Mat4;
use crate::protocol::{
    AudioCue, HELD_DOWN, HELD_LEFT, HELD_RIGHT, HELD_UP, IN_ACT_3, IN_ACT_LEFT, IN_ACT_RIGHT,
    IN_ACT_SPACE, IN_ACT_U, MeshId,
};
use crate::{DrawCtx, FrameInput, HudOut};

const COLS: usize = 13;
const ROWS: usize = 11;
const CELL_COUNT: usize = COLS * ROWS;
const MAX_STAGE: u8 = 3;
const TILE_S: f32 = 1.05;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BlockKind {
    Empty,
    Ice,
    Diamond,
}

#[derive(Clone, Copy)]
struct SlidingBlock {
    x: usize,
    y: usize,
    dx: isize,
    dy: isize,
    kind: BlockKind,
    chain: u32,
}

#[derive(Clone, Copy)]
struct Drone {
    x: usize,
    y: usize,
    dir: u8,
    stun_t: f32,
}

#[derive(Clone)]
struct Checkpoint {
    score: u32,
    lives: i32,
    px: usize,
    py: usize,
    grid: [BlockKind; CELL_COUNT],
    drones: Vec<Drone>,
}

#[inline]
fn cell_idx(x: usize, y: usize) -> usize {
    y * COLS + x
}

#[inline]
fn cell_xy(x: usize, y: usize) -> (f32, f32) {
    let wx = (x as f32 - (COLS - 1) as f32 * 0.5) * TILE_S;
    let wy = ((ROWS - 1) as f32 * 0.5 - y as f32) * TILE_S;
    (wx, wy)
}

#[inline]
fn in_bounds(x: isize, y: isize) -> bool {
    x >= 0 && y >= 0 && x < COLS as isize && y < ROWS as isize
}

fn check_diamond_line(grid: &[BlockKind; CELL_COUNT]) -> bool {
    let mut pts = [(0usize, 0usize); 3];
    let mut n = 0usize;
    for y in 0..ROWS {
        for x in 0..COLS {
            if grid[cell_idx(x, y)] == BlockKind::Diamond && n < 3 {
                pts[n] = (x, y);
                n += 1;
            }
        }
    }
    if n < 3 {
        return false;
    }
    if pts[0].1 == pts[1].1 && pts[1].1 == pts[2].1 {
        let mut xs = [pts[0].0, pts[1].0, pts[2].0];
        xs.sort_unstable();
        xs[0] + 1 == xs[1] && xs[1] + 1 == xs[2]
    } else if pts[0].0 == pts[1].0 && pts[1].0 == pts[2].0 {
        let mut ys = [pts[0].1, pts[1].1, pts[2].1];
        ys.sort_unstable();
        ys[0] + 1 == ys[1] && ys[1] + 1 == ys[2]
    } else {
        false
    }
}

/// Deterministic `Summit Slide` state.
pub struct SlideGame {
    stage: u8,
    score: u32,
    lives: i32,
    px: usize,
    py: usize,
    fdx: isize,
    fdy: isize,
    grid: [BlockKind; CELL_COUNT],
    sliding: Option<SlidingBlock>,
    drones: Vec<Drone>,
    move_cd: f32,
    slide_cd: f32,
    drone_cd: f32,
    aegis_t: f32,
    aegis_ready: bool,
    undo_used: bool,
    checkpoint: Option<Checkpoint>,
    rng: u64,
    won: bool,
    over: bool,
    caption: String,
    prev_act: u8,
}

impl SlideGame {
    pub fn new(utc_day: u32) -> Self {
        let mut g = Self {
            stage: 1,
            score: 0,
            lives: 3,
            px: COLS / 2,
            py: ROWS / 2,
            fdx: 1,
            fdy: 0,
            grid: [BlockKind::Empty; CELL_COUNT],
            sliding: None,
            drones: Vec::new(),
            move_cd: 0.0,
            slide_cd: 0.0,
            drone_cd: 0.34,
            aegis_t: 0.0,
            aegis_ready: true,
            undo_used: false,
            checkpoint: None,
            rng: u64::from(utc_day).wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ 0x511D_E034,
            won: false,
            over: false,
            caption: "Kick ice blocks to crush drones. [3] Aegis Quake, [U] Fork-Undo.".to_owned(),
            prev_act: 0,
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

    #[cfg(test)]
    fn block_count(&self) -> usize {
        self.grid.iter().filter(|&&b| b != BlockKind::Empty).count()
    }

    fn load_stage(&mut self, stage: u8) {
        self.stage = stage;
        self.grid = [BlockKind::Empty; CELL_COUNT];
        self.sliding = None;
        self.drones.clear();
        self.aegis_t = 0.0;
        self.aegis_ready = true;
        self.undo_used = false;
        self.px = COLS / 2;
        self.py = ROWS / 2;
        self.fdx = 1;
        self.fdy = 0;
        for y in 0..ROWS {
            for x in 0..COLS {
                if x.abs_diff(self.px) + y.abs_diff(self.py) <= 1 {
                    continue;
                }
                if self.next_rand() % 100 < 34 {
                    self.grid[cell_idx(x, y)] = BlockKind::Ice;
                }
            }
        }
        self.grid[cell_idx(self.px + 1, self.py)] = BlockKind::Ice;
        self.grid[cell_idx(self.px + 2, self.py)] = BlockKind::Empty;
        self.grid[cell_idx(self.px + 3, self.py)] = BlockKind::Empty;
        for &(dx, dy) in &[(2usize, 2usize), (COLS - 3, 2usize), (2usize, ROWS - 3)] {
            self.grid[cell_idx(dx, dy)] = BlockKind::Diamond;
        }
        for &(sx, sy) in &[(0usize, 0usize), (COLS - 1, 0usize), (0usize, ROWS - 1)] {
            self.grid[cell_idx(sx, sy)] = BlockKind::Empty;
            self.drones.push(Drone {
                x: sx,
                y: sy,
                dir: 0,
                stun_t: 0.0,
            });
        }
        self.save_checkpoint();
        self.caption = format!("Arena {stage}: crush all drones or align 3 diamonds.");
    }

    fn save_checkpoint(&mut self) {
        self.checkpoint = Some(Checkpoint {
            score: self.score,
            lives: self.lives,
            px: self.px,
            py: self.py,
            grid: self.grid,
            drones: self.drones.clone(),
        });
    }

    fn restore_checkpoint(&mut self, aud: &mut Vec<u8>) {
        if self.undo_used {
            return;
        }
        if let Some(cp) = self.checkpoint.clone() {
            self.score = cp.score;
            self.lives = cp.lives;
            self.px = cp.px;
            self.py = cp.py;
            self.grid = cp.grid;
            self.drones = cp.drones;
            self.sliding = None;
            self.aegis_t = 0.0;
            self.over = false;
            self.undo_used = true;
            self.caption = "Fork-Undo restored arena checkpoint.".to_owned();
            aud.push(AudioCue::Upgrade as u8);
        }
    }

    fn trigger_aegis_quake(&mut self, aud: &mut Vec<u8>, pulse: &mut f32) {
        if !self.aegis_ready || self.over || self.won {
            return;
        }
        self.aegis_ready = false;
        self.aegis_t = 3.5;
        for d in &mut self.drones {
            d.stun_t = d.stun_t.max(3.5);
        }
        for dy in -1isize..=1 {
            for dx in -1isize..=1 {
                let nx = self.px as isize + dx;
                let ny = self.py as isize + dy;
                if in_bounds(nx, ny) {
                    let idx = cell_idx(nx as usize, ny as usize);
                    if self.grid[idx] == BlockKind::Ice {
                        self.grid[idx] = BlockKind::Empty;
                    }
                }
            }
        }
        *pulse = 1.0;
        self.caption = "Aegis Quake stunned all drones (3.5s) and cleared adjacent ice.".to_owned();
        aud.push(AudioCue::FireRail as u8);
    }

    fn kick(&mut self, aud: &mut Vec<u8>) {
        if self.sliding.is_some() {
            return;
        }
        let tx = self.px as isize + self.fdx;
        let ty = self.py as isize + self.fdy;
        if !in_bounds(tx, ty) {
            for d in &mut self.drones {
                if (ty < 0 && d.y == 0)
                    || (tx >= COLS as isize && d.x == COLS - 1)
                    || (ty >= ROWS as isize && d.y == ROWS - 1)
                    || (tx < 0 && d.x == 0)
                {
                    d.stun_t = d.stun_t.max(3.0);
                }
            }
            aud.push(AudioCue::Build as u8);
            return;
        }
        let (ux, uy) = (tx as usize, ty as usize);
        let idx = cell_idx(ux, uy);
        let kind = self.grid[idx];
        if kind == BlockKind::Empty {
            return;
        }
        let (bx, by) = (tx + self.fdx, ty + self.fdy);
        if in_bounds(bx, by) && self.grid[cell_idx(bx as usize, by as usize)] == BlockKind::Empty {
            self.grid[idx] = BlockKind::Empty;
            self.sliding = Some(SlidingBlock {
                x: ux,
                y: uy,
                dx: self.fdx,
                dy: self.fdy,
                kind,
                chain: 0,
            });
            self.slide_cd = 0.0;
            aud.push(AudioCue::FirePcr as u8);
        } else if kind == BlockKind::Ice {
            self.grid[idx] = BlockKind::Empty;
            self.score += 30;
            aud.push(AudioCue::WaveClear as u8);
        }
    }

    fn advance_stage(&mut self, bonus: u32, aud: &mut Vec<u8>) {
        self.score += bonus;
        aud.push(AudioCue::Victory as u8);
        if self.stage < MAX_STAGE {
            self.load_stage(self.stage + 1);
        } else {
            self.won = true;
            self.caption = "All ice arenas cleared! Summit Slide victory.".to_owned();
        }
    }

    fn step_sliding(&mut self, aud: &mut Vec<u8>) {
        let Some(mut sb) = self.sliding else {
            return;
        };
        let (nx, ny) = (sb.x as isize + sb.dx, sb.y as isize + sb.dy);
        if !in_bounds(nx, ny) || self.grid[cell_idx(nx as usize, ny as usize)] != BlockKind::Empty {
            self.grid[cell_idx(sb.x, sb.y)] = sb.kind;
            self.sliding = None;
            if sb.kind == BlockKind::Diamond && check_diamond_line(&self.grid) {
                self.advance_stage(5000, aud);
            }
            return;
        }
        sb.x = nx as usize;
        sb.y = ny as usize;
        let mut i = 0;
        while i < self.drones.len() {
            if self.drones[i].x == sb.x && self.drones[i].y == sb.y {
                self.drones.swap_remove(i);
                sb.chain += 1;
                self.score += 400u32.saturating_mul(1u32 << sb.chain.saturating_sub(1).min(4));
                aud.push(AudioCue::FireRail as u8);
            } else {
                i += 1;
            }
        }
        self.sliding = Some(sb);
        if self.drones.is_empty() {
            self.advance_stage(1000, aud);
        }
    }

    pub fn tick(&mut self, inp: FrameInput, aud: &mut Vec<u8>, pulse: &mut f32) {
        let dt = inp.dt.clamp(0.0, 0.05);
        let edge = inp.act & !self.prev_act;
        self.prev_act = inp.act;
        if edge & IN_ACT_U != 0 {
            self.restore_checkpoint(aud);
            return;
        }
        if self.over || self.won {
            return;
        }
        if self.aegis_t > 0.0 {
            self.aegis_t = (self.aegis_t - dt).max(0.0);
        }
        if edge & IN_ACT_SPACE != 0 {
            self.kick(aud);
        }
        if edge & IN_ACT_3 != 0 {
            self.trigger_aegis_quake(aud, pulse);
        }
        self.move_cd = (self.move_cd - dt).max(0.0);
        if self.move_cd <= 0.0 {
            let (dx, dy) = if inp.held & HELD_LEFT != 0 || edge & IN_ACT_LEFT != 0 {
                (-1, 0)
            } else if inp.held & HELD_RIGHT != 0 || edge & IN_ACT_RIGHT != 0 {
                (1, 0)
            } else if inp.held & HELD_UP != 0 {
                (0, -1)
            } else if inp.held & HELD_DOWN != 0 {
                (0, 1)
            } else {
                (0, 0)
            };
            if dx != 0 || dy != 0 {
                self.fdx = dx;
                self.fdy = dy;
                let (nx, ny) = (self.px as isize + dx, self.py as isize + dy);
                if in_bounds(nx, ny)
                    && self.grid[cell_idx(nx as usize, ny as usize)] == BlockKind::Empty
                {
                    self.px = nx as usize;
                    self.py = ny as usize;
                    aud.push(AudioCue::Build as u8);
                }
                self.move_cd = 0.14;
            }
        }
        if self.sliding.is_some() {
            self.slide_cd -= dt;
            if self.slide_cd <= 0.0 {
                self.slide_cd = 0.045;
                self.step_sliding(aud);
            }
        }
        self.drone_cd -= dt;
        if self.drone_cd <= 0.0 {
            self.drone_cd = 0.34;
            let dirs = [(1isize, 0isize), (0, 1), (-1, 0), (0, -1)];
            let mut hit = false;
            for d in &mut self.drones {
                if d.stun_t > 0.0 {
                    d.stun_t = (d.stun_t - 0.34).max(0.0);
                    continue;
                }
                let (dx, dy) = dirs[usize::from(d.dir) % 4];
                let (nx, ny) = (d.x as isize + dx, d.y as isize + dy);
                if in_bounds(nx, ny)
                    && self.grid[cell_idx(nx as usize, ny as usize)] == BlockKind::Empty
                {
                    d.x = nx as usize;
                    d.y = ny as usize;
                } else {
                    d.dir = (d.dir + 1) % 4;
                }
                if d.x == self.px && d.y == self.py {
                    hit = true;
                }
            }
            if hit {
                self.lives -= 1;
                aud.push(AudioCue::CoreHit as u8);
                if self.lives <= 0 {
                    self.over = true;
                    self.caption = "Out of lives. Press U for Fork-Undo or R.".to_owned();
                } else {
                    self.load_stage(self.stage);
                }
            }
        }
    }

    pub fn render(&self, ctx: &mut DrawCtx<'_>) -> Result<HudOut, u32> {
        let eye = [ctx.cam_angle.sin() * 2.1, -0.7, 19.2];
        ctx.camera(eye, [0.0, 0.0, 0.0], 0.56)?;
        ctx.draw_solid(
            MeshId::Tile,
            Mat4::translate(0.0, 0.0, -0.5).matmul(Mat4::scale(14.6, 12.6, 0.2)),
            [0.03, 0.05, 0.10, 1.0],
            [0.18, 0.85, 0.1, 0.0],
        )?;
        for y in 0..ROWS {
            for x in 0..COLS {
                let kind = self.grid[cell_idx(x, y)];
                if kind == BlockKind::Empty {
                    continue;
                }
                let (wx, wy) = cell_xy(x, y);
                let (mesh, col) = if kind == BlockKind::Diamond {
                    (MeshId::Core, [0.36, 0.98, 0.72, 1.0])
                } else {
                    (MeshId::Tile, [0.22, 0.76, 0.98, 1.0])
                };
                ctx.draw_solid(
                    mesh,
                    Mat4::translate(wx, wy, 0.24).matmul(Mat4::scale(0.92, 0.92, 0.58)),
                    col,
                    [0.72, 0.24, 0.88, 0.0],
                )?;
            }
        }
        if let Some(sb) = self.sliding {
            let (wx, wy) = cell_xy(sb.x, sb.y);
            ctx.draw_solid(
                MeshId::Tile,
                Mat4::translate(wx, wy, 0.30).matmul(Mat4::scale(0.95, 0.95, 0.64)),
                [0.82, 0.96, 1.0, 1.0],
                [0.95, 0.2, 0.95, 0.0],
            )?;
        }
        let (px, py) = cell_xy(self.px, self.py);
        ctx.draw(
            MeshId::TurretRail,
            Mat4::translate(px, py, 0.36).matmul(Mat4::scale(0.44, 0.44, 0.44)),
            [0.36, 0.98, 0.92, 1.0],
            [0.88, 0.22, 0.92, 0.0],
        )?;
        for d in &self.drones {
            let (dx, dy) = cell_xy(d.x, d.y);
            ctx.draw_solid(
                MeshId::Enemy,
                Mat4::translate(dx, dy, 0.32).matmul(Mat4::scale(0.42, 0.42, 0.42)),
                if d.stun_t > 0.0 {
                    [0.52, 0.74, 0.96, 1.0]
                } else {
                    [1.0, 0.34, 0.22, 1.0]
                },
                [0.95, 0.2, 0.9, 0.0],
            )?;
        }
        if self.aegis_t > 0.0 {
            ctx.draw_solid(
                MeshId::Ring,
                Mat4::translate(px, py, 0.42).matmul(Mat4::scale(0.9, 0.9, 0.14)),
                [0.36, 0.98, 0.92, 1.0],
                [0.95, 0.25, 0.9, 0.0],
            )?;
        }
        let grade = if self.score >= 5000 {
            "S"
        } else if self.score >= 2000 {
            "A"
        } else if self.score >= 400 {
            "B"
        } else {
            "C"
        };
        Ok(HudOut {
            m: [
                format!("{}", self.lives),
                format!("{}", self.drones.len()),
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
            grade,
            caption: self.caption.clone(),
            won: self.won,
            over: self.over,
            overdrive: self.aegis_t > 0.0,
            summary: format!(
                "Summit Slide | Lives {} | Drones {} | Score {}",
                self.lives,
                self.drones.len(),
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
    fn summit_slide_initializes_kicks_aegis_and_fork_undos() {
        let mut g = SlideGame::new(20261230);
        let mut aud = Vec::new();
        let mut pulse = 0.0;
        let orig_blocks = g.block_count();
        assert!(orig_blocks >= 5);
        let mut kick = idle();
        kick.act = IN_ACT_SPACE;
        g.tick(kick, &mut aud, &mut pulse);
        assert!(g.sliding.is_some());
        let mut aegis = idle();
        aegis.act = IN_ACT_3;
        g.tick(aegis, &mut aud, &mut pulse);
        assert!(g.aegis_t > 0.0);
        let mut undo = idle();
        undo.act = IN_ACT_U;
        g.tick(undo, &mut aud, &mut pulse);
        assert!(g.undo_used);
        assert_eq!(g.block_count(), orig_blocks);
        assert!(g.sliding.is_none());
        assert_eq!(g.aegis_t, 0.0);
    }
}
