//! `Summit Peg` — 3D Neon Peg 5x5 bitmask solitaire puzzle for Mandrh OS.

use crate::math::Mat4;
use crate::protocol::{
    AudioCue, IN_ACT_1, IN_ACT_2, IN_ACT_3, IN_ACT_LEFT, IN_ACT_RIGHT, IN_ACT_SPACE, IN_ACT_U,
    MeshId,
};
use crate::{DrawCtx, FrameInput, HudOut};

const GRID: usize = 5;
const BOARD_MASK: u32 = (1u32 << (GRID * GRID)) - 1;
const MAX_STAGE: u8 = 2;
const DIRS: [(i32, i32); 4] = [(1, 0), (-1, 0), (0, 1), (0, -1)];

struct StageDef {
    pegs: &'static [(usize, usize)],
    cursor: (usize, usize),
    par: u32,
}

const STAGES: [StageDef; MAX_STAGE as usize] = [
    StageDef {
        pegs: &[(0, 2), (1, 0), (2, 1), (3, 1)],
        cursor: (3, 1),
        par: 3,
    },
    StageDef {
        pegs: &[(0, 3), (0, 4), (1, 0), (2, 1), (3, 2), (1, 3), (2, 3)],
        cursor: (0, 4),
        par: 6,
    },
];

#[derive(Clone)]
struct Snap {
    board: u32,
    selected: Option<(usize, usize)>,
    cx: usize,
    cy: usize,
    moves: u32,
    score: u32,
}

/// Deterministic `Summit Peg` state.
pub struct PegGame {
    stage: u8,
    board: u32,
    selected: Option<(usize, usize)>,
    cx: usize,
    cy: usize,
    moves: u32,
    par: u32,
    score: u32,
    aegis_ready: bool,
    aegis_t: f32,
    undo_used: bool,
    snap: Option<Snap>,
    prev_act: u8,
    won: bool,
    caption: &'static str,
}

impl PegGame {
    pub fn new(_utc_day: u32) -> Self {
        let mut g = Self {
            stage: 0,
            board: 0,
            selected: None,
            cx: 0,
            cy: 0,
            moves: 0,
            par: STAGES[0].par,
            score: 0,
            aegis_ready: true,
            aegis_t: 0.0,
            undo_used: false,
            snap: None,
            prev_act: 0,
            won: false,
            caption: "A/D X, 2 Y, Space/1 select or jump, 3 Aegis Jump, U Fork-Undo.",
        };
        g.load_stage(0);
        g
    }

    #[inline]
    fn bit(x: usize, y: usize) -> u32 {
        1u32 << (y * GRID + x)
    }

    #[inline]
    fn has_peg(board: u32, x: usize, y: usize) -> bool {
        x < GRID && y < GRID && (board & Self::bit(x, y)) != 0
    }

    fn peg_count(&self) -> u32 {
        (self.board & BOARD_MASK).count_ones()
    }

    fn load_stage(&mut self, stage: u8) {
        let s = stage.min(MAX_STAGE - 1);
        let def = &STAGES[s as usize];
        self.stage = s;
        self.par = def.par;
        self.board = 0;
        for &(x, y) in def.pegs {
            self.board |= Self::bit(x, y);
        }
        self.selected = None;
        self.cx = def.cursor.0;
        self.cy = def.cursor.1;
        self.moves = 0;
        self.aegis_ready = true;
        self.aegis_t = 0.0;
        self.undo_used = false;
        self.snap = None;
    }

    fn save_snap(&mut self) {
        self.snap = Some(Snap {
            board: self.board,
            selected: self.selected,
            cx: self.cx,
            cy: self.cy,
            moves: self.moves,
            score: self.score,
        });
    }

    fn is_valid_jump(&self, src: (usize, usize), dst: (usize, usize)) -> bool {
        if src.0 >= GRID || src.1 >= GRID || dst.0 >= GRID || dst.1 >= GRID {
            return false;
        }
        let orth = (src.0.abs_diff(dst.0) == 2 && src.1 == dst.1)
            || (src.0 == dst.0 && src.1.abs_diff(dst.1) == 2);
        if !orth {
            return false;
        }
        let mid = ((src.0 + dst.0) / 2, (src.1 + dst.1) / 2);
        Self::has_peg(self.board, src.0, src.1)
            && Self::has_peg(self.board, mid.0, mid.1)
            && !Self::has_peg(self.board, dst.0, dst.1)
    }

    fn apply_jump(&mut self, src: (usize, usize), dst: (usize, usize)) -> bool {
        if !self.is_valid_jump(src, dst) {
            return false;
        }
        if self.snap.is_none() {
            self.save_snap();
        }
        let mid = ((src.0 + dst.0) / 2, (src.1 + dst.1) / 2);
        self.board &= !Self::bit(src.0, src.1);
        self.board &= !Self::bit(mid.0, mid.1);
        self.board |= Self::bit(dst.0, dst.1);
        self.moves += 1;
        self.score += 40;
        true
    }

    fn first_legal_jump(&self) -> Option<((usize, usize), (usize, usize))> {
        for sy in 0..GRID {
            for sx in 0..GRID {
                for (dx, dy) in DIRS {
                    let nx = sx as i32 + dx * 2;
                    let ny = sy as i32 + dy * 2;
                    if (0..GRID as i32).contains(&nx) && (0..GRID as i32).contains(&ny) {
                        let dst = (nx as usize, ny as usize);
                        if self.is_valid_jump((sx, sy), dst) {
                            return Some(((sx, sy), dst));
                        }
                    }
                }
            }
        }
        None
    }

    pub fn tick(&mut self, inp: FrameInput, audio: &mut Vec<u8>, pulse: &mut f32) {
        if self.won {
            self.prev_act = inp.act;
            return;
        }
        let fresh = inp.act & !self.prev_act;
        self.prev_act = inp.act;
        if (fresh & IN_ACT_LEFT) != 0 && self.cx > 0 {
            self.cx -= 1;
        }
        if (fresh & IN_ACT_RIGHT) != 0 && self.cx + 1 < GRID {
            self.cx += 1;
        }
        if (fresh & IN_ACT_2) != 0 {
            self.cy = (self.cy + 1) % GRID;
        }
        if (fresh & (IN_ACT_1 | IN_ACT_SPACE)) != 0 {
            let cur = (self.cx, self.cy);
            if let Some(src) = self.selected {
                if cur == src {
                    self.selected = None;
                } else if self.apply_jump(src, cur) {
                    self.selected = None;
                    self.caption = "Peg jumped and captured.";
                    crate::push_cue(audio, AudioCue::FirePcr);
                } else if Self::has_peg(self.board, cur.0, cur.1) {
                    self.selected = Some(cur);
                } else {
                    self.caption = "Jump two cells over one peg.";
                }
            } else if Self::has_peg(self.board, cur.0, cur.1) {
                self.selected = Some(cur);
                self.caption = "Selected peg. Choose jump landing cell.";
            }
        }
        if (fresh & IN_ACT_3) != 0 && self.aegis_ready {
            if self.snap.is_none() {
                self.save_snap();
            }
            if let Some((src, dst)) = self.first_legal_jump() {
                let _ = self.apply_jump(src, dst);
            }
            self.selected = None;
            self.aegis_ready = false;
            self.aegis_t = 3.0;
            *pulse = 0.9;
            self.score += 100;
            self.caption = "Aegis Jump executed one legal capture.";
            crate::push_cue(audio, AudioCue::Upgrade);
        }
        if (fresh & IN_ACT_U) != 0
            && !self.undo_used
            && let Some(s) = self.snap.take()
        {
            self.board = s.board;
            self.selected = s.selected;
            self.cx = s.cx;
            self.cy = s.cy;
            self.moves = s.moves;
            self.score = s.score;
            self.undo_used = true;
            self.caption = "Fork-Undo restored prior board snapshot.";
        }
        self.aegis_t = (self.aegis_t - inp.dt.clamp(0.0, 0.05)).max(0.0);
        if self.peg_count() == 1 {
            self.score += 400 + self.par.saturating_sub(self.moves) * 50;
            if self.stage + 1 < MAX_STAGE {
                self.load_stage(self.stage + 1);
                self.caption = "Board cleared. Next seven-peg stage.";
                crate::push_cue(audio, AudioCue::WaveClear);
            } else {
                self.won = true;
                self.caption = "Both peg boards cleared. Summit Peg won.";
                crate::push_cue(audio, AudioCue::Victory);
            }
        }
    }

    pub fn render(&self, ctx: &mut DrawCtx<'_>) -> Result<HudOut, u32> {
        let (cell, half) = (1.9_f32, -((GRID - 1) as f32) * 0.95);
        ctx.draw(
            MeshId::Tile,
            Mat4::translate(0.0, -0.2, 0.0).matmul(Mat4::scale(10.8, 0.34, 10.8)),
            [0.08, 0.11, 0.18, 1.0],
            [0.2, 0.5, 0.1, 0.0],
        )?;
        for y in 0..GRID {
            for x in 0..GRID {
                if Self::has_peg(self.board, x, y) {
                    let sel = self.selected == Some((x, y));
                    let (wx, wz) = (half + x as f32 * cell, half + y as f32 * cell);
                    ctx.draw(
                        MeshId::Ball,
                        Mat4::translate(wx, if sel { 0.98 } else { 0.56 }, wz)
                            .matmul(Mat4::scale(0.56, 0.56, 0.56)),
                        if sel {
                            [0.98, 0.86, 0.24, 1.0]
                        } else {
                            [0.22, 0.96, 0.72, 1.0]
                        },
                        [0.8, 0.2, 1.2, 0.0],
                    )?;
                }
            }
        }
        ctx.draw(
            MeshId::Ring,
            Mat4::translate(
                half + self.cx as f32 * cell,
                0.84,
                half + self.cy as f32 * cell,
            )
            .matmul(Mat4::scale(0.96, 0.28, 0.96)),
            [0.98, 0.98, 1.0, 1.0],
            [0.9, 0.15, 1.3, 0.0],
        )?;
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
                format!("{}", self.peg_count()),
                format!("{}/{}", self.moves, self.par),
                format!("{}", self.score),
                format!("P{}", self.stage + 1),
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
                "Summit Peg | Pegs {} | Moves {}/{} | Score {}",
                self.peg_count(),
                self.moves,
                self.par,
                self.score
            ),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn summit_peg_initializes_jumps_aegis_and_fork_undos() {
        let mut g = PegGame::new(20270102);
        let (mut aud, mut pulse) = (Vec::new(), 0.0);
        let inp = |act| FrameInput {
            act,
            direct_pad: 255,
            held: 0,
            cvd: false,
            dt: 1.0 / 60.0,
        };
        assert_eq!((g.peg_count(), g.cx, g.cy, g.moves), (4, 3, 1, 0));
        g.tick(inp(IN_ACT_1), &mut aud, &mut pulse);
        assert_eq!(g.selected, Some((3, 1)));
        g.tick(inp(IN_ACT_LEFT), &mut aud, &mut pulse);
        g.tick(inp(0), &mut aud, &mut pulse);
        g.tick(inp(IN_ACT_LEFT), &mut aud, &mut pulse);
        g.tick(inp(IN_ACT_1), &mut aud, &mut pulse);
        assert_eq!((g.peg_count(), g.moves), (3, 1));
        g.tick(inp(IN_ACT_U), &mut aud, &mut pulse);
        assert!(g.undo_used && g.peg_count() == 4 && g.moves == 0);
        g.tick(inp(IN_ACT_3), &mut aud, &mut pulse);
        assert!(g.aegis_t > 0.0 && g.peg_count() == 3);
    }
}
