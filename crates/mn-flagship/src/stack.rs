//! `Summit Stack` — 3D Tetromino Block-Stacker for Mandrh OS.

use crate::math::Mat4;
use crate::protocol::{
    AudioCue, HELD_DOWN, IN_ACT_1, IN_ACT_2, IN_ACT_3, IN_ACT_LEFT, IN_ACT_RIGHT, IN_ACT_SPACE,
    IN_ACT_U, MeshId,
};
use crate::{DrawCtx, FrameInput, HudOut};

const BOARD_W: usize = 10;
const BOARD_H: usize = 18;
const TARGET_LINES: u32 = 40;
const CELL: f32 = 0.52;

const SHAPES: [[[(i32, i32); 4]; 4]; 7] = [
    [
        [(0, 1), (1, 1), (2, 1), (3, 1)],
        [(2, 0), (2, 1), (2, 2), (2, 3)],
        [(0, 2), (1, 2), (2, 2), (3, 2)],
        [(1, 0), (1, 1), (1, 2), (1, 3)],
    ],
    [
        [(1, 0), (2, 0), (1, 1), (2, 1)],
        [(1, 0), (2, 0), (1, 1), (2, 1)],
        [(1, 0), (2, 0), (1, 1), (2, 1)],
        [(1, 0), (2, 0), (1, 1), (2, 1)],
    ],
    [
        [(1, 0), (0, 1), (1, 1), (2, 1)],
        [(1, 0), (1, 1), (2, 1), (1, 2)],
        [(0, 1), (1, 1), (2, 1), (1, 2)],
        [(1, 0), (0, 1), (1, 1), (1, 2)],
    ],
    [
        [(1, 0), (2, 0), (0, 1), (1, 1)],
        [(1, 0), (1, 1), (2, 1), (2, 2)],
        [(1, 1), (2, 1), (0, 2), (1, 2)],
        [(0, 0), (0, 1), (1, 1), (1, 2)],
    ],
    [
        [(0, 0), (1, 0), (1, 1), (2, 1)],
        [(2, 0), (1, 1), (2, 1), (1, 2)],
        [(0, 1), (1, 1), (1, 2), (2, 2)],
        [(1, 0), (0, 1), (1, 1), (0, 2)],
    ],
    [
        [(0, 0), (0, 1), (1, 1), (2, 1)],
        [(1, 0), (2, 0), (1, 1), (1, 2)],
        [(0, 1), (1, 1), (2, 1), (2, 2)],
        [(1, 0), (1, 1), (0, 2), (1, 2)],
    ],
    [
        [(2, 0), (0, 1), (1, 1), (2, 1)],
        [(1, 0), (1, 1), (1, 2), (2, 2)],
        [(0, 1), (1, 1), (2, 1), (0, 2)],
        [(0, 0), (1, 0), (1, 1), (1, 2)],
    ],
];

const PIECE_RGB: [[f32; 4]; 7] = [
    [0.14, 0.88, 1.00, 1.0],
    [0.98, 0.82, 0.18, 1.0],
    [0.74, 0.36, 0.98, 1.0],
    [0.16, 0.86, 0.52, 1.0],
    [0.96, 0.28, 0.32, 1.0],
    [0.24, 0.56, 0.98, 1.0],
    [0.98, 0.52, 0.16, 1.0],
];

#[derive(Clone)]
struct UndoSnap {
    board: [u8; BOARD_W * BOARD_H],
    kind: u8,
    rot: u8,
    px: i32,
    py: i32,
    lines: u32,
    score: u32,
}

pub struct StackGame {
    board: [u8; BOARD_W * BOARD_H],
    rng: u64,
    bag: [u8; 7],
    bag_idx: usize,
    kind: u8,
    rot: u8,
    px: i32,
    py: i32,
    next_kind: u8,
    hold_kind: Option<u8>,
    hold_used: bool,
    purge_ready: bool,
    undo_used: bool,
    snap: Option<UndoSnap>,
    lines: u32,
    level: u32,
    score: u32,
    fall_t: f32,
    won: bool,
    over: bool,
    caption: String,
}

impl StackGame {
    pub fn new(utc_day: u32) -> Self {
        let mut g = Self {
            board: [0; BOARD_W * BOARD_H],
            rng: (u64::from(utc_day) ^ 0x5EED_CAFE).wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1,
            bag: [0, 1, 2, 3, 4, 5, 6],
            bag_idx: 7,
            kind: 0,
            rot: 0,
            px: 3,
            py: 0,
            next_kind: 1,
            hold_kind: None,
            hold_used: false,
            purge_ready: true,
            undo_used: false,
            snap: None,
            lines: 0,
            level: 1,
            score: 0,
            fall_t: 0.0,
            won: false,
            over: false,
            caption: "A/D shift, 1 Rotate, 2 Hold, 3 Fork-Undo, U Row Purge, Space Hard Drop."
                .to_owned(),
        };
        g.kind = g.draw_bag();
        g.next_kind = g.draw_bag();
        g
    }

    pub fn lines(&self) -> u32 {
        self.lines
    }

    pub fn fill_row_for_test(&mut self, row: usize) {
        if row < BOARD_H {
            for c in 0..BOARD_W {
                self.board[row * BOARD_W + c] = 1;
            }
        }
    }

    fn draw_bag(&mut self) -> u8 {
        if self.bag_idx >= 7 {
            self.bag = [0, 1, 2, 3, 4, 5, 6];
            for i in (1..7).rev() {
                self.rng ^= self.rng << 13;
                self.rng ^= self.rng >> 7;
                self.rng ^= self.rng << 17;
                let j = (self.rng as usize) % (i + 1);
                self.bag.swap(i, j);
            }
            self.bag_idx = 0;
        }
        let k = self.bag[self.bag_idx];
        self.bag_idx += 1;
        k
    }

    fn fits(&self, kind: u8, rot: u8, px: i32, py: i32) -> bool {
        for (ox, oy) in SHAPES[kind as usize][rot as usize] {
            let x = px + ox;
            let y = py + oy;
            if x < 0 || x >= BOARD_W as i32 || y >= BOARD_H as i32 {
                return false;
            }
            if y >= 0 && self.board[(y as usize) * BOARD_W + (x as usize)] != 0 {
                return false;
            }
        }
        true
    }

    fn ghost_y(&self) -> i32 {
        let mut gy = self.py;
        while self.fits(self.kind, self.rot, self.px, gy + 1) {
            gy += 1;
        }
        gy
    }

    fn save_snap(&mut self) {
        if !self.undo_used {
            self.snap = Some(UndoSnap {
                board: self.board,
                kind: self.kind,
                rot: self.rot,
                px: self.px,
                py: self.py,
                lines: self.lines,
                score: self.score,
            });
        }
    }

    fn cell_world(col: usize, row: usize) -> [f32; 3] {
        let x = (col as f32 - (BOARD_W as f32 - 1.0) * 0.5) * CELL;
        let y = (BOARD_H as f32 - 1.0 - row as f32) * CELL + 0.28;
        [x, y, 0.0]
    }

    fn lock_and_spawn(&mut self, audio: &mut Vec<u8>, pulse: &mut f32) {
        for (ox, oy) in SHAPES[self.kind as usize][self.rot as usize] {
            let x = self.px + ox;
            let y = self.py + oy;
            if x >= 0 && x < BOARD_W as i32 && y >= 0 && y < BOARD_H as i32 {
                self.board[(y as usize) * BOARD_W + (x as usize)] = self.kind + 1;
            }
        }
        crate::push_cue(audio, AudioCue::Build);

        let mut cleared = 0u32;
        let mut dst = BOARD_H;
        let mut nb = [0u8; BOARD_W * BOARD_H];
        for src in (0..BOARD_H).rev() {
            if (0..BOARD_W).all(|c| self.board[src * BOARD_W + c] != 0) {
                cleared += 1;
            } else {
                dst -= 1;
                nb[dst * BOARD_W..(dst + 1) * BOARD_W]
                    .copy_from_slice(&self.board[src * BOARD_W..(src + 1) * BOARD_W]);
            }
        }
        if cleared > 0 {
            self.board = nb;
            self.lines += cleared;
            let base = match cleared {
                1 => 100,
                2 => 300,
                3 => 500,
                _ => 800,
            };
            self.score = self.score.saturating_add(base * self.level);
            let nl = 1 + self.lines / 10;
            if nl > self.level {
                self.level = nl;
                self.purge_ready = true;
            }
            *pulse = 0.85;
            crate::push_cue(audio, AudioCue::WaveClear);
            if self.lines >= TARGET_LINES {
                self.won = true;
                self.caption = "STACK CLEARED! 40 lines complete. Press R to replay.".to_owned();
                crate::push_cue(audio, AudioCue::Victory);
                return;
            }
        }

        self.kind = self.next_kind;
        self.next_kind = self.draw_bag();
        self.rot = 0;
        self.px = 3;
        self.py = 0;
        self.hold_used = false;
        self.fall_t = 0.0;
        if !self.fits(self.kind, self.rot, self.px, self.py) {
            self.over = true;
            self.caption = "Well topped out. Press 3 for Fork-Undo or R to restart.".to_owned();
            crate::push_cue(audio, AudioCue::CoreHit);
        }
    }

    fn grade(&self) -> &'static str {
        if self.won {
            "S"
        } else if self.lines >= 20 {
            "A"
        } else if self.lines >= 8 {
            "B"
        } else {
            "C"
        }
    }

    pub fn tick(&mut self, inp: FrameInput, audio: &mut Vec<u8>, pulse: &mut f32) {
        let dt = inp.dt.clamp(0.0, 0.05);
        if (inp.act & IN_ACT_3) != 0
            && !self.undo_used
            && let Some(s) = self.snap.take()
        {
            self.undo_used = true;
            self.board = s.board;
            self.kind = s.kind;
            self.rot = s.rot;
            self.px = s.px;
            self.py = s.py;
            self.lines = s.lines;
            self.score = s.score;
            self.over = false;
            self.caption = "Fork-Undo restored prior drop (1/match used).".to_owned();
            crate::push_cue(audio, AudioCue::WaveClear);
            return;
        }
        if self.won || self.over {
            return;
        }

        if (inp.act & IN_ACT_LEFT) != 0 && self.fits(self.kind, self.rot, self.px - 1, self.py) {
            self.px -= 1;
        }
        if (inp.act & IN_ACT_RIGHT) != 0 && self.fits(self.kind, self.rot, self.px + 1, self.py) {
            self.px += 1;
        }
        if (inp.act & IN_ACT_1) != 0 {
            let nr = (self.rot + 1) % 4;
            for kick in [0, -1, 1, -2, 2] {
                if self.fits(self.kind, nr, self.px + kick, self.py) {
                    self.rot = nr;
                    self.px += kick;
                    crate::push_cue(audio, AudioCue::FirePcr);
                    break;
                }
            }
        }
        if (inp.act & IN_ACT_2) != 0 && !self.hold_used {
            self.hold_used = true;
            let prev = self.kind;
            self.kind = self
                .hold_kind
                .replace(prev)
                .unwrap_or_else(|| self.draw_bag());
            self.rot = 0;
            self.px = 3;
            self.py = 0;
            self.caption = "Piece swapped with Hold slot.".to_owned();
            crate::push_cue(audio, AudioCue::Upgrade);
        }
        if (inp.act & IN_ACT_U) != 0 && self.purge_ready {
            self.purge_ready = false;
            self.save_snap();
            let row = BOARD_H - 1;
            self.board.copy_within(0..row * BOARD_W, BOARD_W);
            self.board[0..BOARD_W].fill(0);
            self.lines += 1;
            self.score = self.score.saturating_add(160);
            *pulse = 0.8;
            self.caption = "Row Purge cleared bottom line (+160).".to_owned();
            crate::push_cue(audio, AudioCue::FireRail);
        }
        if (inp.act & IN_ACT_SPACE) != 0 {
            self.save_snap();
            let gy = self.ghost_y();
            self.score = self.score.saturating_add((gy - self.py).max(0) as u32 * 2);
            self.py = gy;
            self.lock_and_spawn(audio, pulse);
            return;
        }

        let step = if (inp.held & HELD_DOWN) != 0 {
            0.055
        } else {
            (0.68 - (self.level as f32 - 1.0) * 0.08).max(0.12)
        };
        self.fall_t += dt;
        if self.fall_t >= step {
            self.fall_t = 0.0;
            if self.fits(self.kind, self.rot, self.px, self.py + 1) {
                self.py += 1;
            } else {
                self.save_snap();
                self.lock_and_spawn(audio, pulse);
            }
        }
    }

    pub fn render(&self, ctx: &mut DrawCtx<'_>) -> Result<HudOut, u32> {
        let well_h = (BOARD_H as f32) * CELL;
        let well_w = (BOARD_W as f32) * CELL;
        let eye = [ctx.cam_angle.sin() * 2.4, well_h * 0.56, 13.8];
        ctx.clear([0.06, 0.05, 0.09])?;
        ctx.camera(eye, [0.0, well_h * 0.46, 0.0], 0.66)?;

        for s in [-1.0_f32, 1.0_f32] {
            ctx.draw_solid(
                MeshId::Tile,
                Mat4::translate(s * (well_w * 0.5 + 0.22), well_h * 0.5, 0.0).matmul(Mat4::scale(
                    0.24,
                    well_h + 0.3,
                    0.72,
                )),
                [0.24, 0.28, 0.36, 1.0],
                [0.45, 0.42, 0.1, 0.0],
            )?;
        }
        ctx.draw_solid(
            MeshId::Tile,
            Mat4::translate(0.0, -0.04, 0.0).matmul(Mat4::scale(well_w + 0.64, 0.22, 0.78)),
            [0.95, 0.62, 0.18, 1.0],
            [0.7, 0.3, 0.25, 0.0],
        )?;

        for r in 0..BOARD_H {
            for c in 0..BOARD_W {
                let v = self.board[r * BOARD_W + c];
                if v == 0 {
                    continue;
                }
                let p = Self::cell_world(c, r);
                let col = if ctx.cvd {
                    [0.92, 0.88, 0.32, 1.0]
                } else {
                    PIECE_RGB[(v - 1) as usize % 7]
                };
                ctx.draw_solid(
                    MeshId::Tile,
                    Mat4::translate(p[0], p[1], p[2]).matmul(Mat4::scale(
                        CELL * 0.90,
                        CELL * 0.90,
                        CELL * 0.86,
                    )),
                    col,
                    [0.75, 0.24, 0.18, 0.0],
                )?;
            }
        }

        if !self.over && !self.won {
            let gy = self.ghost_y();
            let col = PIECE_RGB[self.kind as usize % 7];
            for (ox, oy) in SHAPES[self.kind as usize][self.rot as usize] {
                let x = self.px + ox;
                let y = gy + oy;
                if (0..BOARD_W as i32).contains(&x) && (0..BOARD_H as i32).contains(&y) {
                    let p = Self::cell_world(x as usize, y as usize);
                    ctx.draw_solid(
                        MeshId::Tile,
                        Mat4::translate(p[0], p[1], p[2] + 0.06).matmul(Mat4::scale(
                            CELL * 0.64,
                            CELL * 0.64,
                            0.10,
                        )),
                        [0.49, 0.83, 0.99, 1.0],
                        [0.9, 0.2, 0.5, 0.0],
                    )?;
                }
                let ay = self.py + oy;
                if (0..BOARD_W as i32).contains(&x) && (0..BOARD_H as i32).contains(&ay) {
                    let p = Self::cell_world(x as usize, ay as usize);
                    ctx.draw_solid(
                        MeshId::Tile,
                        Mat4::translate(p[0], p[1], p[2]).matmul(Mat4::scale(
                            CELL * 0.92,
                            CELL * 0.92,
                            CELL * 0.92,
                        )),
                        col,
                        [0.9, 0.18, 0.3, 0.0],
                    )?;
                }
            }
        }

        let mode = if self.won {
            "WON"
        } else if self.over {
            "OVER"
        } else {
            "PLAY"
        };
        let grade = self.grade();
        Ok(HudOut {
            m: [
                format!("{}/{}", self.lines, TARGET_LINES),
                self.level.to_string(),
                self.score.to_string(),
                if self.hold_kind.is_some() {
                    "HELD"
                } else {
                    "EMPTY"
                }
                .to_owned(),
                if self.purge_ready { "READY" } else { "USED" }.to_owned(),
                if self.undo_used { "USED" } else { "READY" }.to_owned(),
                mode.to_owned(),
            ],
            grade,
            caption: self.caption.clone(),
            won: self.won,
            over: self.over,
            overdrive: self.purge_ready,
            summary: format!(
                "Summit Stack | Lines {}/{} | Lv {} | Score {} | Grade {grade}",
                self.lines, TARGET_LINES, self.level, self.score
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
    fn hard_drop_line_clear_and_fork_undo() {
        let mut g = StackGame::new(20261227);
        let mut aud = Vec::new();
        let mut pulse = 0.0;
        g.fill_row_for_test(17);
        let mut drop = idle();
        drop.act = IN_ACT_SPACE;
        g.tick(drop, &mut aud, &mut pulse);
        assert!(g.lines() >= 1);

        let mut undo = idle();
        undo.act = IN_ACT_3;
        g.tick(undo, &mut aud, &mut pulse);
        assert_eq!(g.lines(), 0);
        assert!(g.undo_used);
    }
}
