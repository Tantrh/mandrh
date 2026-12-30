//! `Summit Slice` — 3D Neon Territory Slice for Mandrh OS.

use crate::math::Mat4;
use crate::protocol::{
    AudioCue, HELD_DOWN, HELD_LEFT, HELD_RIGHT, HELD_SPACE, HELD_UP, IN_ACT_3, IN_ACT_LEFT,
    IN_ACT_RIGHT, IN_ACT_SPACE, IN_ACT_U, MeshId,
};
use crate::{DrawCtx, FrameInput, HudOut};

const GRID_W: usize = 24;
const GRID_H: usize = 14;
const CELL_COUNT: usize = GRID_W * GRID_H;
const CLAIM_TARGET_PCT: u32 = 75;
const MAX_STAGE: u8 = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Cell {
    Open,
    Claimed,
    Trail,
}

#[derive(Clone, Copy)]
struct Sparx {
    idx: usize,
    cw: bool,
}

#[derive(Clone)]
struct Checkpoint {
    score: u32,
    lives: i32,
    gx: usize,
    gy: usize,
    qx: f32,
    qy: f32,
    qvx: f32,
    qvy: f32,
    cells: [Cell; CELL_COUNT],
    sparx: Vec<Sparx>,
}

#[inline]
fn cell_idx(x: usize, y: usize) -> usize {
    y * GRID_W + x
}

#[inline]
fn perimeter_len() -> usize {
    2 * (GRID_W - 1) + 2 * (GRID_H - 1)
}

fn perimeter_xy(idx: usize) -> (usize, usize) {
    let top = GRID_W - 1;
    let right = GRID_H - 1;
    let i = idx % perimeter_len();
    if i < top {
        (i, 0)
    } else if i < top + right {
        (GRID_W - 1, i - top)
    } else if i < 2 * top + right {
        (GRID_W - 1 - (i - top - right), GRID_H - 1)
    } else {
        (0, GRID_H - 1 - (i - 2 * top - right))
    }
}

fn grid_to_world(gx: usize, gy: usize) -> (f32, f32) {
    let x = (gx as f32 - (GRID_W - 1) as f32 * 0.5) * 0.85;
    let y = (gy as f32 - (GRID_H - 1) as f32 * 0.5) * 0.82;
    (x, y)
}

/// Deterministic `Summit Slice` state.
pub struct SliceGame {
    stage: u8,
    score: u32,
    lives: i32,
    gx: usize,
    gy: usize,
    drawing: bool,
    move_cd: f32,
    sparx_cd: f32,
    shield_t: f32,
    aegis_t: f32,
    aegis_cd: f32,
    qx: f32,
    qy: f32,
    qvx: f32,
    qvy: f32,
    cells: [Cell; CELL_COUNT],
    sparx: Vec<Sparx>,
    undo_used: bool,
    undo_snap: Option<Checkpoint>,
    time_s: f32,
    won: bool,
    over: bool,
    caption: String,
}

impl SliceGame {
    pub fn new(utc_day: u32) -> Self {
        let mut g = Self {
            stage: 1,
            score: 0,
            lives: 3,
            gx: GRID_W / 2,
            gy: 0,
            drawing: false,
            move_cd: 0.0,
            sparx_cd: 0.28,
            shield_t: 1.2,
            aegis_t: 0.0,
            aegis_cd: 0.0,
            qx: GRID_W as f32 * 0.5,
            qy: GRID_H as f32 * 0.5,
            qvx: if utc_day.is_multiple_of(2) { 3.1 } else { -3.1 },
            qvy: 2.3,
            cells: [Cell::Open; CELL_COUNT],
            sparx: Vec::with_capacity(4),
            undo_used: false,
            undo_snap: None,
            time_s: 0.0,
            won: false,
            over: false,
            caption: "WASD/Arrows move, Space+dir carves, 3 Aegis Freeze, U Fork-Undo.".to_owned(),
        };
        g.load_stage(1);
        g
    }

    fn load_stage(&mut self, stage: u8) {
        self.stage = stage.clamp(1, MAX_STAGE);
        self.cells = [Cell::Open; CELL_COUNT];
        for x in 0..GRID_W {
            self.cells[cell_idx(x, 0)] = Cell::Claimed;
            self.cells[cell_idx(x, GRID_H - 1)] = Cell::Claimed;
        }
        for y in 0..GRID_H {
            self.cells[cell_idx(0, y)] = Cell::Claimed;
            self.cells[cell_idx(GRID_W - 1, y)] = Cell::Claimed;
        }
        self.gx = GRID_W / 2;
        self.gy = 0;
        self.drawing = false;
        self.move_cd = 0.0;
        self.sparx_cd = (0.28 - f32::from(self.stage - 1) * 0.04).max(0.16);
        self.shield_t = 1.2;
        self.qx = GRID_W as f32 * 0.5;
        self.qy = GRID_H as f32 * 0.52;
        let spd = 1.0 + f32::from(self.stage - 1) * 0.22;
        self.qvx = self.qvx.signum() * 3.1 * spd;
        self.qvy = self.qvy.signum() * 2.3 * spd;
        let perim = perimeter_len();
        self.sparx.clear();
        self.sparx.push(Sparx {
            idx: perim / 2,
            cw: true,
        });
        self.sparx.push(Sparx {
            idx: perim / 2 + 4,
            cw: false,
        });
        if self.stage >= 2 {
            self.sparx.push(Sparx {
                idx: perim / 3,
                cw: true,
            });
        }
        self.undo_used = false;
        self.undo_snap = Some(Checkpoint {
            score: self.score,
            lives: self.lives,
            gx: self.gx,
            gy: self.gy,
            qx: self.qx,
            qy: self.qy,
            qvx: self.qvx,
            qvy: self.qvy,
            cells: self.cells,
            sparx: self.sparx.clone(),
        });
    }

    fn claimed_pct(&self) -> u32 {
        let mut inner_total = 0u32;
        let mut inner_claimed = 0u32;
        for y in 1..(GRID_H - 1) {
            for x in 1..(GRID_W - 1) {
                inner_total += 1;
                if self.cells[cell_idx(x, y)] == Cell::Claimed {
                    inner_claimed += 1;
                }
            }
        }
        if inner_total == 0 {
            return 0;
        }
        (inner_claimed * 100) / inner_total
    }

    fn clear_trail(&mut self) {
        for c in &mut self.cells {
            if *c == Cell::Trail {
                *c = Cell::Open;
            }
        }
        self.drawing = false;
    }

    fn close_trail(&mut self, aud: &mut Vec<u8>) {
        let mut reach = [false; CELL_COUNT];
        let mut stack = Vec::with_capacity(CELL_COUNT);
        let qx = self.qx.round().clamp(1.0, (GRID_W - 2) as f32) as usize;
        let qy = self.qy.round().clamp(1.0, (GRID_H - 2) as f32) as usize;
        let start = cell_idx(qx, qy);
        if self.cells[start] == Cell::Open {
            reach[start] = true;
            stack.push((qx, qy));
        }
        while let Some((x, y)) = stack.pop() {
            let nbrs = [
                (x.wrapping_sub(1), y),
                (x + 1, y),
                (x, y.wrapping_sub(1)),
                (x, y + 1),
            ];
            for (nx, ny) in nbrs {
                if nx < GRID_W && ny < GRID_H {
                    let ni = cell_idx(nx, ny);
                    if !reach[ni] && self.cells[ni] == Cell::Open {
                        reach[ni] = true;
                        stack.push((nx, ny));
                    }
                }
            }
        }
        let mut gained = 0u32;
        for i in 0..CELL_COUNT {
            if self.cells[i] == Cell::Trail || (self.cells[i] == Cell::Open && !reach[i]) {
                self.cells[i] = Cell::Claimed;
                gained += 1;
            }
        }
        self.drawing = false;
        self.score += gained * 20;
        crate::push_cue(aud, AudioCue::WaveClear);
        if self.claimed_pct() >= CLAIM_TARGET_PCT {
            self.score += 1_000 * u32::from(self.stage);
            crate::push_cue(aud, AudioCue::Victory);
            if self.stage >= MAX_STAGE {
                self.won = true;
                self.caption = "All 3 Summit Slice sectors claimed! Press R to replay.".to_owned();
            } else {
                self.load_stage(self.stage + 1);
                self.caption = "Sector claimed! Next grid armed.".to_owned();
            }
        }
    }

    fn lose_life(&mut self, aud: &mut Vec<u8>, pulse: &mut f32) {
        if self.shield_t > 0.0 || self.aegis_t > 0.0 {
            return;
        }
        self.lives -= 1;
        *pulse = 1.0;
        self.clear_trail();
        self.gx = GRID_W / 2;
        self.gy = 0;
        self.shield_t = 1.8;
        crate::push_cue(aud, AudioCue::CoreHit);
        if self.lives <= 0 {
            self.over = true;
            self.caption = "Trail breached! Press R to restart.".to_owned();
        } else {
            self.caption = "Hit! Returned to border with brief shield.".to_owned();
        }
    }

    pub fn tick(&mut self, inp: FrameInput, aud: &mut Vec<u8>, pulse: &mut f32) {
        let dt = inp.dt.clamp(0.0, 0.05);
        self.time_s += dt;
        self.move_cd = (self.move_cd - dt).max(0.0);
        self.sparx_cd = (self.sparx_cd - dt).max(0.0);
        self.shield_t = (self.shield_t - dt).max(0.0);
        self.aegis_t = (self.aegis_t - dt).max(0.0);
        self.aegis_cd = (self.aegis_cd - dt).max(0.0);

        if (inp.act & IN_ACT_U) != 0
            && !self.undo_used
            && let Some(snap) = self.undo_snap.clone()
        {
            self.score = snap.score;
            self.lives = snap.lives;
            self.gx = snap.gx;
            self.gy = snap.gy;
            self.qx = snap.qx;
            self.qy = snap.qy;
            self.qvx = snap.qvx;
            self.qvy = snap.qvy;
            self.cells = snap.cells;
            self.sparx = snap.sparx;
            self.drawing = false;
            self.aegis_t = 0.0;
            self.over = false;
            self.undo_used = true;
            self.caption = "Fork-Undo restored sector checkpoint.".to_owned();
            crate::push_cue(aud, AudioCue::Build);
            return;
        }
        if self.won || self.over {
            return;
        }
        if (inp.act & IN_ACT_3) != 0 && self.aegis_cd <= 0.0 {
            self.aegis_t = 4.0;
            self.aegis_cd = 9.0;
            self.shield_t = self.shield_t.max(4.0);
            *pulse = 0.7;
            crate::push_cue(aud, AudioCue::Upgrade);
            self.caption = "Aegis Freeze active — Qix core and Sparx paused!".to_owned();
        }

        let carve = (inp.held & HELD_SPACE) != 0 || (inp.act & IN_ACT_SPACE) != 0;
        let mut dx: isize = 0;
        let mut dy: isize = 0;
        if (inp.held & HELD_LEFT) != 0 || (inp.act & IN_ACT_LEFT) != 0 {
            dx = -1;
        } else if (inp.held & HELD_RIGHT) != 0 || (inp.act & IN_ACT_RIGHT) != 0 {
            dx = 1;
        } else if (inp.held & HELD_UP) != 0 {
            dy = 1;
        } else if (inp.held & HELD_DOWN) != 0 {
            dy = -1;
        }
        if (dx != 0 || dy != 0) && self.move_cd <= 0.0 {
            let nx = (self.gx as isize + dx).clamp(0, (GRID_W - 1) as isize) as usize;
            let ny = (self.gy as isize + dy).clamp(0, (GRID_H - 1) as isize) as usize;
            let nc = self.cells[cell_idx(nx, ny)];
            match nc {
                Cell::Claimed => {
                    self.gx = nx;
                    self.gy = ny;
                    if self.drawing {
                        self.close_trail(aud);
                        if self.won {
                            return;
                        }
                    }
                    self.move_cd = 0.06;
                }
                Cell::Open => {
                    if carve || self.drawing {
                        if !self.drawing {
                            self.drawing = true;
                            crate::push_cue(aud, AudioCue::FirePcr);
                        }
                        self.gx = nx;
                        self.gy = ny;
                        self.cells[cell_idx(nx, ny)] = Cell::Trail;
                        self.move_cd = 0.075;
                    }
                }
                Cell::Trail => {
                    self.lose_life(aud, pulse);
                    if self.over {
                        return;
                    }
                }
            }
        }

        if self.aegis_t <= 0.0 {
            let nqx = self.qx + self.qvx * dt;
            let nqy = self.qy + self.qvy * dt;
            let rx = nqx.round().clamp(0.0, (GRID_W - 1) as f32) as usize;
            let ry = self.qy.round().clamp(0.0, (GRID_H - 1) as f32) as usize;
            if nqx < 1.0
                || nqx > (GRID_W - 2) as f32
                || self.cells[cell_idx(rx, ry)] == Cell::Claimed
            {
                self.qvx = -self.qvx;
            } else {
                self.qx = nqx;
            }
            let cx = self.qx.round().clamp(0.0, (GRID_W - 1) as f32) as usize;
            let cy = nqy.round().clamp(0.0, (GRID_H - 1) as f32) as usize;
            if nqy < 1.0
                || nqy > (GRID_H - 2) as f32
                || self.cells[cell_idx(cx, cy)] == Cell::Claimed
            {
                self.qvy = -self.qvy;
            } else {
                self.qy = nqy;
            }
            let qix_x = self.qx.round().clamp(0.0, (GRID_W - 1) as f32) as usize;
            let qix_y = self.qy.round().clamp(0.0, (GRID_H - 1) as f32) as usize;
            if self.drawing && self.cells[cell_idx(qix_x, qix_y)] == Cell::Trail {
                self.lose_life(aud, pulse);
                if self.over {
                    return;
                }
            }
            if self.sparx_cd <= 0.0 {
                let perim = perimeter_len();
                for i in 0..self.sparx.len() {
                    let s = &mut self.sparx[i];
                    s.idx = if s.cw {
                        (s.idx + 1) % perim
                    } else {
                        (s.idx + perim - 1) % perim
                    };
                    let (sx, sy) = perimeter_xy(s.idx);
                    if sx == self.gx && sy == self.gy {
                        self.lose_life(aud, pulse);
                        break;
                    }
                }
                self.sparx_cd = (0.28 - f32::from(self.stage - 1) * 0.04).max(0.16);
            }
        }
    }

    pub fn render(&self, ctx: &mut DrawCtx<'_>) -> Result<HudOut, u32> {
        let eye = [ctx.cam_angle.sin() * 2.4, -0.5, 22.8];
        ctx.camera(eye, [0.0, 0.0, 0.0], 0.56)?;
        ctx.draw_solid(
            MeshId::Tile,
            Mat4::translate(0.0, 0.0, -0.45).matmul(Mat4::scale(21.4, 12.6, 0.2)),
            [0.03, 0.04, 0.09, 1.0],
            [0.14, 0.85, 0.1, 0.0],
        )?;
        for y in 0..GRID_H {
            let mut x = 0;
            while x < GRID_W {
                let kind = self.cells[cell_idx(x, y)];
                if kind == Cell::Open {
                    x += 1;
                    continue;
                }
                let start = x;
                while x + 1 < GRID_W && self.cells[cell_idx(x + 1, y)] == kind {
                    x += 1;
                }
                let span = (x - start + 1) as f32;
                let (wx0, wy) = grid_to_world(start, y);
                let (wx1, _) = grid_to_world(x, y);
                let cx = (wx0 + wx1) * 0.5;
                let (col, z) = if kind == Cell::Claimed {
                    ([0.14, 0.58, 0.92, 1.0], 0.18)
                } else {
                    ([1.0, 0.88, 0.28, 1.0], 0.34)
                };
                ctx.draw_solid(
                    MeshId::Tile,
                    Mat4::translate(cx, wy, z).matmul(Mat4::scale(span * 0.84, 0.78, 0.28)),
                    col,
                    [0.7, 0.3, 0.8, 0.0],
                )?;
                x += 1;
            }
        }
        let (qx, qy) = grid_to_world(
            self.qx.round().clamp(0.0, (GRID_W - 1) as f32) as usize,
            self.qy.round().clamp(0.0, (GRID_H - 1) as f32) as usize,
        );
        ctx.draw_solid(
            MeshId::Boss,
            Mat4::translate(qx, qy, 0.55)
                .matmul(Mat4::rotate_z(self.time_s * 1.6))
                .matmul(Mat4::scale(0.85, 0.85, 0.85)),
            if self.aegis_t > 0.0 {
                [0.45, 0.82, 1.0, 1.0]
            } else {
                [1.0, 0.24, 0.42, 1.0]
            },
            [0.95, 0.25, 0.95, 0.0],
        )?;
        for s in &self.sparx {
            let (sx, sy) = perimeter_xy(s.idx);
            let (wx, wy) = grid_to_world(sx, sy);
            ctx.draw_solid(
                MeshId::Enemy,
                Mat4::translate(wx, wy, 0.5).matmul(Mat4::scale(0.45, 0.45, 0.45)),
                [1.0, 0.42, 0.16, 1.0],
                [0.95, 0.2, 0.9, 0.0],
            )?;
        }
        let (px, py) = grid_to_world(self.gx, self.gy);
        ctx.draw(
            MeshId::TurretRail,
            Mat4::translate(px, py, 0.52).matmul(Mat4::scale(0.48, 0.48, 0.42)),
            [0.36, 0.98, 0.92, 1.0],
            [0.85, 0.25, 0.92, 0.0],
        )?;
        if self.aegis_t > 0.0 || self.shield_t > 0.0 {
            ctx.draw_solid(
                MeshId::Ring,
                Mat4::translate(px, py, 0.56).matmul(Mat4::scale(0.85, 0.85, 0.16)),
                [0.36, 0.98, 0.92, 1.0],
                [0.95, 0.25, 0.9, 0.0],
            )?;
        }
        let pct = self.claimed_pct();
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
                format!("{pct}%"),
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
                "Summit Slice | Lives {} | Claimed {}% | Score {}",
                self.lives, pct, self.score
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
    fn summit_slice_initializes_carves_aegis_and_fork_undos() {
        let mut g = SliceGame::new(20261230);
        let mut aud = Vec::new();
        let mut pulse = 0.0;
        let orig_x = g.gx;
        let orig_y = g.gy;
        let mut inp = idle();
        inp.held = HELD_UP | HELD_SPACE;
        inp.act = IN_ACT_3;
        g.tick(inp, &mut aud, &mut pulse);
        assert!(g.aegis_t > 0.0);
        assert!(g.drawing);
        assert_eq!(g.cells[cell_idx(g.gx, g.gy)], Cell::Trail);
        let mut undo = idle();
        undo.act = IN_ACT_U;
        g.tick(undo, &mut aud, &mut pulse);
        assert!(g.undo_used);
        assert_eq!(g.gx, orig_x);
        assert_eq!(g.gy, orig_y);
        assert_eq!(g.aegis_t, 0.0);
        assert!(!g.drawing);
    }
}
