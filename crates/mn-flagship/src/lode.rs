//! `Summit Lode` — 3D Neon Lode Run vault platformer for Mandrh OS.

use crate::math::Mat4;
use crate::protocol::{
    AudioCue, HELD_DOWN, HELD_LEFT, HELD_RIGHT, HELD_UP, IN_ACT_1, IN_ACT_2, IN_ACT_3, IN_ACT_LEFT,
    IN_ACT_RIGHT, IN_ACT_SPACE, IN_ACT_U, MeshId,
};
use crate::{DrawCtx, FrameInput, HudOut};

const COLS: usize = 14;
const ROWS: usize = 10;
const CELLS: usize = COLS * ROWS;
const MAX_STAGE: u8 = 3;
const PIT_LIFE: f32 = 4.5;

#[derive(Clone, Copy, PartialEq)]
enum Tile {
    Empty,
    Brick,
    Solid,
    Ladder,
    Bar,
    Gold,
    Pit(f32),
}

#[derive(Clone, Copy)]
struct Guard {
    x: usize,
    y: usize,
    dir: isize,
    freeze_t: f32,
    trap_t: f32,
}

#[derive(Clone)]
struct Snap {
    score: u32,
    lives: i32,
    px: usize,
    py: usize,
    dir: isize,
    grid: [Tile; CELLS],
    guards: Vec<Guard>,
    exit_open: bool,
}

#[inline]
fn idx(x: usize, y: usize) -> usize {
    y * COLS + x
}

#[inline]
fn wxy(x: usize, y: usize) -> (f32, f32) {
    (
        (x as f32 - (COLS as f32 - 1.0) * 0.5) * 0.92,
        ((ROWS as f32 - 1.0) * 0.5 - y as f32) * 0.92,
    )
}

/// Deterministic `Summit Lode` state.
pub struct LodeGame {
    stage: u8,
    score: u32,
    lives: i32,
    px: usize,
    py: usize,
    dir: isize,
    grid: [Tile; CELLS],
    guards: Vec<Guard>,
    exit_open: bool,
    move_cd: f32,
    guard_cd: f32,
    aegis_t: f32,
    aegis_ready: bool,
    undo_used: bool,
    snap: Option<Snap>,
    won: bool,
    over: bool,
    caption: &'static str,
    prev_act: u8,
}

impl LodeGame {
    pub fn new(_utc_day: u32) -> Self {
        let mut g = Self {
            stage: 1,
            score: 0,
            lives: 3,
            px: 2,
            py: 8,
            dir: 1,
            grid: [Tile::Empty; CELLS],
            guards: Vec::new(),
            exit_open: false,
            move_cd: 0.0,
            guard_cd: 0.34,
            aegis_t: 0.0,
            aegis_ready: true,
            undo_used: false,
            snap: None,
            won: false,
            over: false,
            caption: "A/D move, W/S climb, 1/Space dig, 3 Aegis Lock, U Fork-Undo.",
            prev_act: 0,
        };
        g.load_stage(1);
        g
    }

    #[cfg(test)]
    fn pit_count(&self) -> usize {
        self.grid
            .iter()
            .filter(|t| matches!(t, Tile::Pit(_)))
            .count()
    }

    fn gold_left(&self) -> usize {
        self.grid.iter().filter(|t| **t == Tile::Gold).count()
    }

    fn save_snap(&mut self) {
        if !self.undo_used {
            self.snap = Some(Snap {
                score: self.score,
                lives: self.lives,
                px: self.px,
                py: self.py,
                dir: self.dir,
                grid: self.grid,
                guards: self.guards.clone(),
                exit_open: self.exit_open,
            });
        }
    }

    fn load_stage(&mut self, stage: u8) {
        self.stage = stage.min(MAX_STAGE);
        self.px = 2;
        self.py = 8;
        self.dir = 1;
        self.grid = [Tile::Empty; CELLS];
        self.guards.clear();
        self.exit_open = false;
        self.aegis_t = 0.0;
        for x in 0..COLS {
            self.grid[idx(x, 9)] = if x == 0 || x == COLS - 1 {
                Tile::Solid
            } else {
                Tile::Brick
            };
        }
        for x in 1..10 {
            self.grid[idx(x, 6)] = Tile::Brick;
        }
        for x in 4..COLS - 1 {
            self.grid[idx(x, 3)] = Tile::Brick;
        }
        for y in 6..9 {
            self.grid[idx(8, y)] = Tile::Ladder;
        }
        for y in 3..6 {
            self.grid[idx(5, y)] = Tile::Ladder;
        }
        for x in 9..13 {
            self.grid[idx(x, 5)] = Tile::Bar;
        }
        self.grid[idx(3, 9)] = Tile::Brick;
        self.grid[idx(3, 8)] = Tile::Empty;
        let spots = [
            (1, 5),
            (3, 5),
            (7, 5),
            (6, 2),
            (9, 2),
            (11, 2),
            (11, 8),
            (12, 8),
            (4, 2),
            (10, 8),
        ];
        let want = (6 + usize::from(self.stage - 1) * 2).min(spots.len());
        for &(gx, gy) in spots.iter().take(want) {
            self.grid[idx(gx, gy)] = Tile::Gold;
        }
        let gsp = [(7, 5), (10, 2), (12, 2), (6, 2)];
        for (i, &(sx, sy)) in gsp
            .iter()
            .take((1 + usize::from(self.stage)).min(4))
            .enumerate()
        {
            self.guards.push(Guard {
                x: sx,
                y: sy,
                dir: if i.is_multiple_of(2) { -1 } else { 1 },
                freeze_t: 0.0,
                trap_t: 0.0,
            });
        }
        self.save_snap();
    }

    fn dig(&mut self, aud: &mut Vec<u8>) {
        let Some(tx) = self.px.checked_add_signed(self.dir) else {
            return;
        };
        let ty = self.py + 1;
        if tx < COLS
            && ty < ROWS
            && self.grid[idx(tx, self.py)] == Tile::Empty
            && self.grid[idx(tx, ty)] == Tile::Brick
        {
            self.grid[idx(tx, ty)] = Tile::Pit(PIT_LIFE);
            aud.push(AudioCue::FirePcr as u8);
        }
    }

    fn lose_life(&mut self, aud: &mut Vec<u8>) {
        self.lives -= 1;
        aud.push(AudioCue::CoreHit as u8);
        if self.lives <= 0 {
            self.over = true;
            self.caption = "Vault run ended. Press R to restart.";
        } else {
            self.load_stage(self.stage);
            self.caption = "Caught by sentry! Retrying vault deck.";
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
            self.px = sn.px;
            self.py = sn.py;
            self.dir = sn.dir;
            self.grid = sn.grid;
            self.guards = sn.guards;
            self.exit_open = sn.exit_open;
            self.aegis_t = 0.0;
            self.aegis_ready = true;
            self.undo_used = true;
            self.over = false;
            self.won = false;
            self.caption = "Fork-Undo restored vault checkpoint.";
            aud.push(AudioCue::Build as u8);
            return;
        }
        if self.won || self.over {
            return;
        }
        self.aegis_t = (self.aegis_t - dt).max(0.0);
        self.move_cd = (self.move_cd - dt).max(0.0);
        for cell in 0..CELLS {
            if let Tile::Pit(t) = self.grid[cell] {
                let rem = t - dt;
                if rem <= 0.0 {
                    self.grid[cell] = Tile::Brick;
                    let (cx, cy) = (cell % COLS, cell / COLS);
                    if self.px == cx && self.py == cy {
                        self.lose_life(aud);
                        return;
                    }
                    for g in &mut self.guards {
                        if g.x == cx && g.y == cy {
                            g.x = 7;
                            g.y = 0;
                            g.trap_t = 0.0;
                        }
                    }
                } else {
                    self.grid[cell] = Tile::Pit(rem);
                }
            }
        }
        if (edges & IN_ACT_3) != 0 && self.aegis_ready {
            self.aegis_ready = false;
            self.aegis_t = 3.5;
            self.score += 150;
            *pulse = 1.0;
            for g in &mut self.guards {
                g.freeze_t = g.freeze_t.max(3.5);
            }
            self.caption = "Aegis Lock: sentries frozen and vault shield active.";
            aud.push(AudioCue::FireRail as u8);
        }
        if (edges & (IN_ACT_1 | IN_ACT_SPACE)) != 0 {
            self.dig(aud);
        }
        if self.move_cd <= 0.0 {
            let (mut nx, mut ny) = (self.px, self.py);
            let mut moved = false;
            if (edges & IN_ACT_LEFT) != 0 || (inp.held & HELD_LEFT) != 0 {
                self.dir = -1;
                if let Some(x) = self.px.checked_sub(1) {
                    nx = x;
                    moved = true;
                }
            } else if (edges & IN_ACT_RIGHT) != 0 || (inp.held & HELD_RIGHT) != 0 {
                self.dir = 1;
                if self.px + 1 < COLS {
                    nx = self.px + 1;
                    moved = true;
                }
            } else if (edges & IN_ACT_2) != 0 || (inp.held & HELD_UP) != 0 {
                if self.py > 0 && self.grid[idx(self.px, self.py)] == Tile::Ladder {
                    ny = self.py - 1;
                    moved = true;
                }
            } else if (inp.held & HELD_DOWN) != 0 && self.py + 1 < ROWS {
                ny = self.py + 1;
                moved = true;
            }
            if moved && !matches!(self.grid[idx(nx, ny)], Tile::Brick | Tile::Solid) {
                self.px = nx;
                self.py = ny;
                self.move_cd = 0.13;
            }
            if self.grid[idx(self.px, self.py)] == Tile::Gold {
                self.grid[idx(self.px, self.py)] = Tile::Empty;
                self.score += 100;
                aud.push(AudioCue::FireSpire as u8);
                if self.gold_left() == 0 && !self.exit_open {
                    self.exit_open = true;
                    for y in 0..4 {
                        self.grid[idx(12, y)] = Tile::Ladder;
                    }
                    self.caption = "All gold secured! Climb top exit ladder.";
                }
            }
            if self.exit_open && self.py == 0 {
                self.score += 1_000;
                aud.push(AudioCue::Victory as u8);
                if self.stage < MAX_STAGE {
                    self.load_stage(self.stage + 1);
                    self.caption = "Vault cleared! Entering next deck.";
                } else {
                    self.won = true;
                    self.caption = "All vaults cleared! Summit Lode victory.";
                }
                return;
            }
        }
        self.guard_cd -= dt;
        if self.guard_cd <= 0.0 {
            self.guard_cd = 0.34;
            let mut hit = false;
            for g in &mut self.guards {
                if g.freeze_t > 0.0 {
                    g.freeze_t = (g.freeze_t - 0.34).max(0.0);
                    continue;
                }
                if g.trap_t > 0.0 {
                    g.trap_t = (g.trap_t - 0.34).max(0.0);
                    continue;
                }
                if matches!(self.grid[idx(g.x, g.y)], Tile::Pit(_)) {
                    g.trap_t = 2.0;
                    continue;
                }
                if let Some(nx) = g.x.checked_add_signed(g.dir)
                    && nx < COLS
                    && !matches!(self.grid[idx(nx, g.y)], Tile::Brick | Tile::Solid)
                {
                    g.x = nx;
                } else {
                    g.dir = -g.dir;
                }
                if g.x == self.px && g.y == self.py {
                    hit = true;
                }
            }
            if hit && self.aegis_t <= 0.0 {
                self.lose_life(aud);
            }
        }
    }

    pub fn render(&self, ctx: &mut DrawCtx<'_>) -> Result<HudOut, u32> {
        ctx.draw(
            MeshId::Tile,
            Mat4::translate(0.0, 0.0, -0.5).matmul(Mat4::scale(13.5, 9.8, 0.2)),
            [0.04, 0.08, 0.16, 1.0],
            [0.2, 0.3, 0.0, 0.0],
        )?;
        for y in 0..ROWS {
            for x in 0..COLS {
                let (wx, wy) = wxy(x, y);
                let (mesh, s, col) = match self.grid[idx(x, y)] {
                    Tile::Empty | Tile::Pit(_) => continue,
                    Tile::Brick => (MeshId::Tile, [0.84, 0.84, 0.52], [0.95, 0.42, 0.62, 1.0]),
                    Tile::Solid => (MeshId::Tile, [0.88, 0.88, 0.58], [0.35, 0.42, 0.56, 1.0]),
                    Tile::Ladder => (MeshId::Ring, [0.42, 0.82, 0.18], [0.98, 0.82, 0.25, 1.0]),
                    Tile::Bar => (MeshId::Beam, [0.92, 0.12, 0.12], [0.28, 0.92, 0.98, 1.0]),
                    Tile::Gold => (MeshId::Ring, [0.38, 0.38, 0.38], [1.0, 0.84, 0.22, 1.0]),
                };
                ctx.draw(
                    mesh,
                    Mat4::translate(wx, wy, 0.22).matmul(Mat4::scale(s[0], s[1], s[2])),
                    col,
                    [0.85, 0.22, 0.9, 0.0],
                )?;
            }
        }
        for g in &self.guards {
            let (wx, wy) = wxy(g.x, g.y);
            ctx.draw(
                MeshId::Enemy,
                Mat4::translate(wx, wy, 0.38).matmul(Mat4::scale(0.55, 0.62, 0.52)),
                if g.freeze_t > 0.0 {
                    [0.35, 0.85, 1.0, 1.0]
                } else {
                    [1.0, 0.28, 0.32, 1.0]
                },
                [0.9, 0.2, 1.0, 0.0],
            )?;
        }
        let (px, py) = wxy(self.px, self.py);
        ctx.draw(
            MeshId::Craft,
            Mat4::translate(px, py, 0.42).matmul(Mat4::scale(0.52, 0.68, 0.46)),
            if self.aegis_t > 0.0 {
                [0.9, 0.96, 1.0, 1.0]
            } else {
                [0.25, 0.94, 0.72, 1.0]
            },
            [0.9, 0.2, 1.1, 0.0],
        )?;
        let gl = self.gold_left();
        Ok(HudOut {
            m: [
                format!("{gl}"),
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
            summary: format!("Summit Lode | Gold {gl} | Score {}", self.score),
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
    fn summit_lode_initializes_digs_aegis_and_fork_undos() {
        let mut g = LodeGame::new(20261231);
        let (mut aud, mut pulse) = (Vec::new(), 0.0);
        assert!(g.gold_left() >= 6);
        assert_eq!(g.pit_count(), 0);
        let mut dig = idle();
        dig.act = IN_ACT_1;
        g.tick(dig, &mut aud, &mut pulse);
        assert_eq!(g.pit_count(), 1);
        let mut aegis = idle();
        aegis.act = IN_ACT_3;
        g.tick(aegis, &mut aud, &mut pulse);
        assert!(g.aegis_t > 0.0);
        let mut undo = idle();
        undo.act = IN_ACT_U;
        g.tick(undo, &mut aud, &mut pulse);
        assert!(g.undo_used);
        assert_eq!(g.pit_count(), 0);
        assert_eq!(g.aegis_t, 0.0);
    }
}
