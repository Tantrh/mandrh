//! `Summit Push` — 3D Neon Push Sokoban crate-docking puzzle for Mandrh OS.

use crate::math::Mat4;
use crate::protocol::{
    AudioCue, IN_ACT_1, IN_ACT_2, IN_ACT_3, IN_ACT_LEFT, IN_ACT_RIGHT, IN_ACT_SPACE, IN_ACT_U,
    MeshId,
};
use crate::{DrawCtx, FrameInput, HudOut};

const COLS: usize = 7;
const ROWS: usize = 5;
const N: usize = COLS * ROWS;
const WALL: u8 = 1;
const DOCK: u8 = 2;
const BOX: u8 = 4;

#[derive(Clone, Copy)]
struct Snap((usize, usize, u32, u32), [u8; N]);

/// Deterministic `Summit Push` state.
pub struct PushGame {
    stage: u8,
    score: u32,
    moves: u32,
    px: usize,
    py: usize,
    boxes: u32,
    docked: u32,
    aegis_t: f32,
    aegis_ready: bool,
    undo_used: bool,
    snap: Option<Snap>,
    cells: [u8; N],
    won: bool,
    caption: &'static str,
    prev_act: u8,
}

impl PushGame {
    pub fn new(_utc_day: u32) -> Self {
        let mut g = Self {
            stage: 1,
            score: 0,
            moves: 0,
            px: 1,
            py: 2,
            boxes: 0,
            docked: 0,
            aegis_t: 0.0,
            aegis_ready: true,
            undo_used: false,
            snap: None,
            cells: [0; N],
            won: false,
            caption: "A/D X, 2 Y, Space/1 push, 3 Aegis Pull, U Fork-Undo.",
            prev_act: 0,
        };
        g.load_stage(1);
        g
    }

    fn recount(&mut self) {
        self.boxes = self.cells.iter().filter(|&&c| (c & BOX) != 0).count() as u32;
        self.docked = self
            .cells
            .iter()
            .filter(|&&c| (c & (BOX | DOCK)) == (BOX | DOCK))
            .count() as u32;
    }

    fn load_stage(&mut self, stage: u8) {
        self.stage = stage;
        self.cells = [0; N];
        for c in 0..COLS {
            self.cells[c] = WALL;
            self.cells[(ROWS - 1) * COLS + c] = WALL;
        }
        for r in 0..ROWS {
            self.cells[r * COLS] = WALL;
            self.cells[r * COLS + COLS - 1] = WALL;
        }
        if stage == 1 {
            self.cells[2 * COLS + 5] |= DOCK;
            self.cells[3 * COLS + 4] |= DOCK;
            self.cells[2 * COLS + 2] |= BOX;
            self.cells[3 * COLS + 2] |= BOX;
            (self.px, self.py) = (1, 2);
        } else {
            self.cells[2 * COLS + 3] |= WALL;
            self.cells[COLS + 5] |= DOCK;
            self.cells[3 * COLS + 5] |= DOCK;
            self.cells[COLS + 2] |= BOX;
            self.cells[3 * COLS + 2] |= BOX;
            (self.px, self.py) = (1, 1);
        }
        (self.moves, self.aegis_t, self.aegis_ready) = (0, 0.0, true);
        (self.undo_used, self.snap, self.won) = (false, None, false);
        self.recount();
    }

    fn save_snap(&mut self) {
        self.snap = Some(Snap((self.px, self.py, self.moves, self.score), self.cells));
    }

    fn try_step(&mut self, dx: i32, dy: i32, audio: &mut Vec<u8>) {
        let (nx, ny) = (self.px as i32 + dx, self.py as i32 + dy);
        if !(0..COLS as i32).contains(&nx) || !(0..ROWS as i32).contains(&ny) {
            return;
        }
        let ni = ny as usize * COLS + nx as usize;
        if (self.cells[ni] & WALL) != 0 {
            return crate::push_cue(audio, AudioCue::CoreHit);
        }
        if (self.cells[ni] & BOX) != 0 {
            let (bx, by) = (nx + dx, ny + dy);
            if !(0..COLS as i32).contains(&bx) || !(0..ROWS as i32).contains(&by) {
                return;
            }
            let bi = by as usize * COLS + bx as usize;
            if (self.cells[bi] & (WALL | BOX)) != 0 {
                return crate::push_cue(audio, AudioCue::CoreHit);
            }
            if self.snap.is_none() {
                self.save_snap();
            }
            self.cells[ni] &= !BOX;
            self.cells[bi] |= BOX;
            self.score += if (self.cells[bi] & DOCK) != 0 {
                125
            } else {
                25
            };
        } else if self.snap.is_none() {
            self.save_snap();
        }
        (self.px, self.py) = (nx as usize, ny as usize);
        self.moves += 1;
        self.recount();
        crate::push_cue(audio, AudioCue::FirePcr);
    }

    pub fn tick(&mut self, inp: FrameInput, audio: &mut Vec<u8>, pulse: &mut f32) {
        if self.won {
            self.prev_act = inp.act;
            return;
        }
        let fresh = inp.act & !self.prev_act;
        self.prev_act = inp.act;
        if (fresh & IN_ACT_LEFT) != 0 {
            self.try_step(-1, 0, audio);
        }
        if (fresh & IN_ACT_RIGHT) != 0 {
            self.try_step(1, 0, audio);
        }
        if (fresh & IN_ACT_2) != 0 {
            self.try_step(0, 1, audio);
        }
        if (fresh & (IN_ACT_1 | IN_ACT_SPACE)) != 0 {
            if self.snap.is_none() {
                self.save_snap();
            }
            self.try_step(1, 0, audio);
        }
        if (fresh & IN_ACT_3) != 0 && self.aegis_ready {
            if self.snap.is_none() {
                self.save_snap();
            }
            (self.aegis_ready, self.aegis_t, *pulse) = (false, 3.0, 0.9);
            let src = (0..N).find(|&i| (self.cells[i] & BOX) != 0 && (self.cells[i] & DOCK) == 0);
            let dst = (0..N).find(|&i| (self.cells[i] & DOCK) != 0 && (self.cells[i] & BOX) == 0);
            if let (Some(s), Some(d)) = (src, dst) {
                self.cells[s] &= !BOX;
                self.cells[d] |= BOX;
                self.score += 150;
                self.recount();
            }
            self.caption = "Aegis Pull docked a loose crate.";
            crate::push_cue(audio, AudioCue::Upgrade);
        }
        if (fresh & IN_ACT_U) != 0
            && !self.undo_used
            && let Some(Snap((px, py, mv, sc), cells)) = self.snap.take()
        {
            (self.px, self.py, self.moves, self.score, self.cells) = (px, py, mv, sc, cells);
            (self.aegis_t, self.aegis_ready, self.undo_used) = (0.0, true, true);
            self.recount();
            self.caption = "Fork-Undo restored prior floor state.";
            crate::push_cue(audio, AudioCue::WaveClear);
        }
        self.aegis_t = (self.aegis_t - inp.dt).max(0.0);
        if self.boxes > 0 && self.docked >= self.boxes {
            self.score += 400;
            if self.stage < 2 {
                self.load_stage(self.stage + 1);
                self.caption = "Floor docked. Next warehouse.";
                crate::push_cue(audio, AudioCue::WaveClear);
            } else {
                self.won = true;
                self.caption = "All floors docked. Summit Push won.";
                crate::push_cue(audio, AudioCue::Victory);
            }
        }
    }

    pub fn render(&self, ctx: &mut DrawCtx<'_>) -> Result<HudOut, u32> {
        let (cell, ox, oz) = (
            1.65_f32,
            -((COLS - 1) as f32) * 0.825,
            -((ROWS - 1) as f32) * 0.825,
        );
        for r in 0..ROWS {
            for c in 0..COLS {
                let (x, z, b) = (
                    ox + c as f32 * cell,
                    oz + r as f32 * cell,
                    self.cells[r * COLS + c],
                );
                let col = if (b & DOCK) != 0 {
                    [0.24, 0.94, 0.98, 1.0]
                } else {
                    [0.12, 0.16, 0.24, 1.0]
                };
                ctx.draw(
                    MeshId::Tile,
                    Mat4::translate(x, 0.08, z).matmul(Mat4::scale(1.45, 0.16, 1.45)),
                    col,
                    [0.3, 0.65, 0.12, 0.0],
                )?;
                if (b & WALL) != 0 {
                    ctx.draw(
                        MeshId::Core,
                        Mat4::translate(x, 0.56, z).matmul(Mat4::scale(1.25, 0.95, 1.25)),
                        [0.20, 0.26, 0.38, 1.0],
                        [0.2, 0.5, 0.2, 0.0],
                    )?;
                } else if (b & BOX) != 0 {
                    let bc = if (b & DOCK) != 0 {
                        [0.24, 0.96, 0.78, 1.0]
                    } else {
                        [0.98, 0.72, 0.22, 1.0]
                    };
                    ctx.draw(
                        MeshId::Core,
                        Mat4::translate(x, 0.52, z).matmul(Mat4::scale(1.0, 0.85, 1.0)),
                        bc,
                        [0.7, 0.25, 1.0, 0.0],
                    )?;
                }
            }
        }
        let (wx, wz) = (ox + self.px as f32 * cell, oz + self.py as f32 * cell);
        ctx.draw(
            MeshId::Ball,
            Mat4::translate(wx, 0.58, wz).matmul(Mat4::scale(0.6, 0.6, 0.6)),
            [0.92, 0.96, 1.0, 1.0],
            [0.9, 0.2, 1.2, 0.0],
        )?;
        if self.aegis_t > 0.0 {
            ctx.draw(
                MeshId::Ring,
                Mat4::translate(wx, 0.5, wz).matmul(Mat4::scale(1.5, 1.5, 1.5)),
                [0.24, 0.94, 0.98, 1.0],
                [0.9, 0.15, 1.3, 0.0],
            )?;
        }
        let flag = |b: bool| if b { "READY" } else { "USED" }.to_owned();
        let (st, grade) = if self.won {
            ("WON", "S")
        } else if self.score >= 400 {
            ("PLAY", "A")
        } else {
            ("PLAY", "B")
        };
        Ok(HudOut {
            m: [
                format!("{}/{}", self.docked, self.boxes),
                format!("{}", self.moves),
                format!("{}", self.score),
                format!("F{}", self.stage),
                flag(self.aegis_ready),
                flag(!self.undo_used),
                st.to_owned(),
            ],
            grade,
            caption: self.caption.to_owned(),
            won: self.won,
            over: false,
            overdrive: self.aegis_t > 0.0,
            summary: format!(
                "Summit Push | Docked {}/{} | Moves {} | Score {}",
                self.docked, self.boxes, self.moves, self.score
            ),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn summit_push_initializes_moves_aegis_and_fork_undos() {
        let mut g = PushGame::new(20270102);
        let (mut aud, mut pulse) = (Vec::new(), 0.0);
        let inp = |act| FrameInput {
            act,
            direct_pad: 255,
            held: 0,
            cvd: false,
            dt: 1.0 / 60.0,
        };
        assert_eq!((g.boxes, g.docked, g.moves), (2, 0, 0));
        g.tick(inp(IN_ACT_1), &mut aud, &mut pulse);
        assert_eq!(g.moves, 1);
        g.tick(inp(IN_ACT_3), &mut aud, &mut pulse);
        assert!(g.aegis_t > 0.0 && g.docked >= 1);
        g.tick(inp(IN_ACT_U), &mut aud, &mut pulse);
        assert!(g.undo_used && g.moves == 0 && g.aegis_t == 0.0);
    }
}
