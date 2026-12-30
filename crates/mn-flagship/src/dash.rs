//! `Summit Dash` — 3D Neon Subterranean Cavern Digger for Mandrh OS.

use crate::math::Mat4;
use crate::protocol::{
    AudioCue, HELD_DOWN, HELD_LEFT, HELD_RIGHT, HELD_UP, IN_ACT_3, IN_ACT_LEFT, IN_ACT_RIGHT,
    IN_ACT_U, MeshId,
};
use crate::{DrawCtx, FrameInput, HudOut};

const COLS: usize = 18;
const ROWS: usize = 12;
const CELL_COUNT: usize = COLS * ROWS;
const MAX_STAGE: u8 = 3;
const TILE_S: f32 = 0.88;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tile {
    Empty,
    Dirt,
    Wall,
    Boulder,
    Gem,
    Exit,
}

#[derive(Clone, Copy)]
struct Firefly {
    x: usize,
    y: usize,
    dir: u8,
}

#[derive(Clone)]
struct Checkpoint {
    score: u32,
    lives: i32,
    gems: u32,
    mx: usize,
    my: usize,
    exit_open: bool,
    grid: [Tile; CELL_COUNT],
    flies: Vec<Firefly>,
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
fn is_rounded(t: Tile) -> bool {
    matches!(t, Tile::Boulder | Tile::Gem)
}

/// Deterministic `Summit Dash` state.
pub struct DashGame {
    stage: u8,
    score: u32,
    lives: i32,
    gems: u32,
    quota: u32,
    mx: usize,
    my: usize,
    grid: [Tile; CELL_COUNT],
    falling: [bool; CELL_COUNT],
    flies: Vec<Firefly>,
    exit_pos: (usize, usize),
    exit_open: bool,
    move_cd: f32,
    grav_cd: f32,
    fly_cd: f32,
    aegis_t: f32,
    aegis_ready: bool,
    undo_used: bool,
    checkpoint: Option<Checkpoint>,
    rng: u64,
    time_s: f32,
    won: bool,
    over: bool,
    caption: String,
    prev_act: u8,
}

impl DashGame {
    pub fn new(utc_day: u32) -> Self {
        let mut g = Self {
            stage: 1,
            score: 0,
            lives: 3,
            gems: 0,
            quota: 8,
            mx: 2,
            my: 2,
            grid: [Tile::Dirt; CELL_COUNT],
            falling: [false; CELL_COUNT],
            flies: Vec::new(),
            exit_pos: (COLS - 2, ROWS - 2),
            exit_open: false,
            move_cd: 0.0,
            grav_cd: 0.22,
            fly_cd: 0.30,
            aegis_t: 0.0,
            aegis_ready: true,
            undo_used: false,
            checkpoint: None,
            rng: u64::from(utc_day).wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ 0xD454_CAFE,
            time_s: 0.0,
            won: false,
            over: false,
            caption: "Dig caverns, push boulders, gather gems. [3] Aegis Brace, [U] Fork-Undo."
                .to_owned(),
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
    fn gem_count(&self) -> u32 {
        self.gems
    }

    #[cfg(test)]
    fn boulder_count(&self) -> usize {
        self.grid.iter().filter(|&&t| t == Tile::Boulder).count()
    }

    fn load_stage(&mut self, stage: u8) {
        self.stage = stage;
        self.grid = [Tile::Dirt; CELL_COUNT];
        self.falling = [false; CELL_COUNT];
        self.flies.clear();
        self.gems = 0;
        self.exit_open = false;
        self.aegis_t = 0.0;
        self.aegis_ready = true;
        self.undo_used = false;
        self.quota = 6 + u32::from(stage) * 2;
        self.exit_pos = (COLS - 2, ROWS - 2);
        for x in 0..COLS {
            self.grid[cell_idx(x, 0)] = Tile::Wall;
            self.grid[cell_idx(x, ROWS - 1)] = Tile::Wall;
        }
        for y in 0..ROWS {
            self.grid[cell_idx(0, y)] = Tile::Wall;
            self.grid[cell_idx(COLS - 1, y)] = Tile::Wall;
        }
        for y in 1..(ROWS - 1) {
            for x in 1..(COLS - 1) {
                if (x <= 3 && y <= 3) || (x, y) == self.exit_pos {
                    continue;
                }
                let r = self.next_rand() % 100;
                if r < 14 && y < ROWS - 2 {
                    self.grid[cell_idx(x, y)] = Tile::Boulder;
                } else if r < 26 {
                    self.grid[cell_idx(x, y)] = Tile::Gem;
                } else if r < 34 {
                    self.grid[cell_idx(x, y)] = Tile::Empty;
                }
            }
        }
        self.mx = 2;
        self.my = 2;
        self.grid[cell_idx(2, 2)] = Tile::Empty;
        self.grid[cell_idx(3, 2)] = Tile::Boulder;
        self.grid[cell_idx(1, 2)] = Tile::Gem;
        self.grid[cell_idx(self.exit_pos.0, self.exit_pos.1)] = Tile::Wall;
        self.grid[cell_idx(12, 3)] = Tile::Empty;
        self.grid[cell_idx(13, 3)] = Tile::Empty;
        self.flies.push(Firefly {
            x: 12,
            y: 3,
            dir: 0,
        });
        self.save_checkpoint();
        self.caption = format!("Cavern {stage}: gather {} gems to open exit.", self.quota);
    }

    fn save_checkpoint(&mut self) {
        self.checkpoint = Some(Checkpoint {
            score: self.score,
            lives: self.lives,
            gems: self.gems,
            mx: self.mx,
            my: self.my,
            exit_open: self.exit_open,
            grid: self.grid,
            flies: self.flies.clone(),
        });
    }

    fn restore_checkpoint(&mut self, aud: &mut Vec<u8>) {
        if self.undo_used {
            return;
        }
        if let Some(cp) = self.checkpoint.clone() {
            self.score = cp.score;
            self.lives = cp.lives;
            self.gems = cp.gems;
            self.mx = cp.mx;
            self.my = cp.my;
            self.exit_open = cp.exit_open;
            self.grid = cp.grid;
            self.flies = cp.flies;
            self.falling = [false; CELL_COUNT];
            self.aegis_t = 0.0;
            self.over = false;
            self.undo_used = true;
            self.caption = "Fork-Undo restored cavern checkpoint.".to_owned();
            aud.push(AudioCue::Upgrade as u8);
        }
    }

    fn trigger_aegis_brace(&mut self, aud: &mut Vec<u8>, pulse: &mut f32) {
        if !self.aegis_ready || self.over || self.won {
            return;
        }
        self.aegis_ready = false;
        self.aegis_t = 3.5;
        self.falling = [false; CELL_COUNT];
        let mut converted = 0u32;
        for dy in -1isize..=1 {
            for dx in -1isize..=1 {
                let nx = self.mx as isize + dx;
                let ny = self.my as isize + dy;
                if nx >= 1 && nx < (COLS - 1) as isize && ny >= 1 && ny < (ROWS - 1) as isize {
                    let idx = cell_idx(nx as usize, ny as usize);
                    if self.grid[idx] == Tile::Boulder {
                        self.grid[idx] = Tile::Gem;
                        converted += 1;
                    }
                }
            }
        }
        self.score += converted * 75;
        *pulse = 1.0;
        self.caption = format!("Aegis Brace active (3.5s stasis, {converted} boulders shattered).");
        aud.push(AudioCue::FireRail as u8);
    }

    fn try_move(&mut self, dx: isize, dy: isize, aud: &mut Vec<u8>) {
        let nx = self.mx as isize + dx;
        let ny = self.my as isize + dy;
        if nx < 0 || ny < 0 || nx >= COLS as isize || ny >= ROWS as isize {
            return;
        }
        let (ux, uy) = (nx as usize, ny as usize);
        let idx = cell_idx(ux, uy);
        match self.grid[idx] {
            Tile::Empty => {
                self.mx = ux;
                self.my = uy;
                aud.push(AudioCue::Build as u8);
            }
            Tile::Dirt => {
                self.grid[idx] = Tile::Empty;
                self.mx = ux;
                self.my = uy;
                self.score += 10;
                aud.push(AudioCue::Build as u8);
            }
            Tile::Gem => {
                self.grid[idx] = Tile::Empty;
                self.falling[idx] = false;
                self.mx = ux;
                self.my = uy;
                self.gems += 1;
                self.score += 100;
                aud.push(AudioCue::WaveClear as u8);
                if !self.exit_open && self.gems >= self.quota {
                    self.exit_open = true;
                    self.grid[cell_idx(self.exit_pos.0, self.exit_pos.1)] = Tile::Exit;
                    self.caption = "Quota met! Reach the glowing exit.".to_owned();
                }
            }
            Tile::Boulder if dy == 0 => {
                let bx = nx + dx;
                if bx >= 1 && bx < (COLS - 1) as isize {
                    let bidx = cell_idx(bx as usize, uy);
                    if self.grid[bidx] == Tile::Empty && !self.falling[idx] {
                        self.grid[bidx] = Tile::Boulder;
                        self.grid[idx] = Tile::Empty;
                        self.mx = ux;
                        self.my = uy;
                        aud.push(AudioCue::FirePcr as u8);
                    }
                }
            }
            Tile::Exit if self.exit_open => {
                self.score += 500;
                aud.push(AudioCue::Victory as u8);
                if self.stage < MAX_STAGE {
                    self.load_stage(self.stage + 1);
                } else {
                    self.won = true;
                    self.caption = "All caverns cleared! Summit Dash victory.".to_owned();
                }
            }
            _ => {}
        }
    }

    fn lose_life(&mut self, aud: &mut Vec<u8>) {
        self.lives -= 1;
        aud.push(AudioCue::CoreHit as u8);
        if self.lives <= 0 {
            self.over = true;
            self.caption = "Cavern collapse. Press U for Fork-Undo or R.".to_owned();
        } else {
            self.load_stage(self.stage);
        }
    }

    fn step_gravity(&mut self, aud: &mut Vec<u8>) {
        let mut next_fall = [false; CELL_COUNT];
        let mut hit_miner = false;
        for y in (1..(ROWS - 1)).rev() {
            for x in 1..(COLS - 1) {
                let idx = cell_idx(x, y);
                let tile = self.grid[idx];
                if !is_rounded(tile) {
                    continue;
                }
                let bidx = cell_idx(x, y + 1);
                let below = self.grid[bidx];
                let below_miner = x == self.mx && y + 1 == self.my;
                if below == Tile::Empty && !below_miner {
                    self.grid[bidx] = tile;
                    self.grid[idx] = Tile::Empty;
                    next_fall[bidx] = true;
                } else if self.falling[idx] && below_miner {
                    hit_miner = true;
                } else if is_rounded(below) {
                    if self.grid[cell_idx(x - 1, y)] == Tile::Empty
                        && self.grid[cell_idx(x - 1, y + 1)] == Tile::Empty
                        && !(x - 1 == self.mx && (y == self.my || y + 1 == self.my))
                    {
                        let d = cell_idx(x - 1, y + 1);
                        self.grid[d] = tile;
                        self.grid[idx] = Tile::Empty;
                        next_fall[d] = true;
                    } else if self.grid[cell_idx(x + 1, y)] == Tile::Empty
                        && self.grid[cell_idx(x + 1, y + 1)] == Tile::Empty
                        && !(x + 1 == self.mx && (y == self.my || y + 1 == self.my))
                    {
                        let d = cell_idx(x + 1, y + 1);
                        self.grid[d] = tile;
                        self.grid[idx] = Tile::Empty;
                        next_fall[d] = true;
                    }
                }
            }
        }
        self.falling = next_fall;
        if hit_miner {
            self.lose_life(aud);
        }
    }

    pub fn tick(&mut self, inp: FrameInput, aud: &mut Vec<u8>, pulse: &mut f32) {
        let dt = inp.dt.clamp(0.0, 0.05);
        self.time_s += dt;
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
        if edge & IN_ACT_3 != 0 {
            self.trigger_aegis_brace(aud, pulse);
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
                self.try_move(dx, dy, aud);
                self.move_cd = 0.14;
            }
        }
        if self.aegis_t <= 0.0 {
            self.grav_cd -= dt;
            if self.grav_cd <= 0.0 {
                self.grav_cd = 0.22;
                self.step_gravity(aud);
            }
        }
        self.fly_cd -= dt;
        if self.fly_cd <= 0.0 {
            self.fly_cd = 0.30;
            let dirs = [(1isize, 0isize), (0, 1), (-1, 0), (0, -1)];
            let mut hit = false;
            for f in &mut self.flies {
                let (dx, dy) = dirs[usize::from(f.dir) % 4];
                let nx = (f.x as isize + dx).clamp(1, (COLS - 2) as isize) as usize;
                let ny = (f.y as isize + dy).clamp(1, (ROWS - 2) as isize) as usize;
                if self.grid[cell_idx(nx, ny)] == Tile::Empty {
                    f.x = nx;
                    f.y = ny;
                } else {
                    f.dir = (f.dir + 1) % 4;
                }
                if f.x == self.mx && f.y == self.my {
                    hit = true;
                }
            }
            if hit {
                self.lose_life(aud);
            }
        }
    }

    pub fn render(&self, ctx: &mut DrawCtx<'_>) -> Result<HudOut, u32> {
        let eye = [ctx.cam_angle.sin() * 2.1, -0.6, 18.8];
        ctx.camera(eye, [0.0, 0.0, 0.0], 0.56)?;
        ctx.draw_solid(
            MeshId::Tile,
            Mat4::translate(0.0, 0.0, -0.55).matmul(Mat4::scale(16.4, 11.2, 0.2)),
            [0.03, 0.04, 0.08, 1.0],
            [0.14, 0.85, 0.1, 0.0],
        )?;
        for y in 0..ROWS {
            for x in 0..COLS {
                let (wx, wy) = cell_xy(x, y);
                match self.grid[cell_idx(x, y)] {
                    Tile::Empty => {}
                    Tile::Dirt => ctx.draw_solid(
                        MeshId::Tile,
                        Mat4::translate(wx, wy, 0.0).matmul(Mat4::scale(0.82, 0.82, 0.30)),
                        [0.18, 0.14, 0.22, 1.0],
                        [0.15, 0.82, 0.1, 0.0],
                    )?,
                    Tile::Wall => ctx.draw_solid(
                        MeshId::Tile,
                        Mat4::translate(wx, wy, 0.18).matmul(Mat4::scale(0.84, 0.84, 0.56)),
                        [0.24, 0.38, 0.56, 1.0],
                        [0.65, 0.3, 0.72, 0.0],
                    )?,
                    Tile::Boulder => ctx.draw_solid(
                        MeshId::Ball,
                        Mat4::translate(wx, wy, 0.24).matmul(Mat4::scale(0.38, 0.38, 0.38)),
                        if self.aegis_t > 0.0 {
                            [0.36, 0.94, 1.0, 1.0]
                        } else {
                            [0.62, 0.66, 0.74, 1.0]
                        },
                        [0.78, 0.28, 0.85, 0.0],
                    )?,
                    Tile::Gem => ctx.draw_solid(
                        MeshId::Core,
                        Mat4::translate(wx, wy, 0.26)
                            .matmul(Mat4::rotate_z(self.time_s * 1.4))
                            .matmul(Mat4::scale(0.32, 0.32, 0.42)),
                        [0.20, 0.94, 1.0, 1.0],
                        [0.95, 0.2, 0.95, 0.0],
                    )?,
                    Tile::Exit => ctx.draw_solid(
                        MeshId::Ring,
                        Mat4::translate(wx, wy, 0.30).matmul(Mat4::scale(0.46, 0.46, 0.2)),
                        [0.32, 0.98, 0.58, 1.0],
                        [0.95, 0.2, 0.95, 0.0],
                    )?,
                }
            }
        }
        let (px, py) = cell_xy(self.mx, self.my);
        ctx.draw(
            MeshId::TurretRail,
            Mat4::translate(px, py, 0.36).matmul(Mat4::scale(0.42, 0.42, 0.42)),
            [0.36, 0.98, 0.92, 1.0],
            [0.88, 0.22, 0.92, 0.0],
        )?;
        for f in &self.flies {
            let (fx, fy) = cell_xy(f.x, f.y);
            ctx.draw_solid(
                MeshId::Enemy,
                Mat4::translate(fx, fy, 0.32).matmul(Mat4::scale(0.36, 0.36, 0.36)),
                [1.0, 0.34, 0.22, 1.0],
                [0.95, 0.2, 0.9, 0.0],
            )?;
        }
        if self.aegis_t > 0.0 {
            ctx.draw_solid(
                MeshId::Ring,
                Mat4::translate(px, py, 0.40).matmul(Mat4::scale(0.82, 0.82, 0.14)),
                [0.36, 0.98, 0.92, 1.0],
                [0.95, 0.25, 0.9, 0.0],
            )?;
        }
        let grade = if self.score >= 2400 {
            "S"
        } else if self.score >= 1200 {
            "A"
        } else if self.score >= 400 {
            "B"
        } else {
            "C"
        };
        Ok(HudOut {
            m: [
                format!("{}", self.lives),
                format!("{}/{}", self.gems, self.quota),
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
                "Summit Dash | Lives {} | Gems {}/{} | Score {}",
                self.lives, self.gems, self.quota, self.score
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
    fn summit_dash_initializes_digs_aegis_and_fork_undos() {
        let mut g = DashGame::new(20261230);
        let mut aud = Vec::new();
        let mut pulse = 0.0;
        let orig_boulders = g.boulder_count();
        assert!(orig_boulders >= 1);
        let mut inp = idle();
        inp.held = HELD_LEFT;
        inp.act = IN_ACT_3;
        g.tick(inp, &mut aud, &mut pulse);
        assert!(g.aegis_t > 0.0);
        assert!(g.gem_count() >= 1);
        let mut undo = idle();
        undo.act = IN_ACT_U;
        g.tick(undo, &mut aud, &mut pulse);
        assert!(g.undo_used);
        assert_eq!(g.gem_count(), 0);
        assert_eq!(g.boulder_count(), orig_boulders);
        assert_eq!(g.aegis_t, 0.0);
    }
}
