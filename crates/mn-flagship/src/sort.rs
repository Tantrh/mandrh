//! `Summit Sort` — 3D Neon Sort Tower of Hanoi puzzle for Mandrh OS.

use crate::math::Mat4;
use crate::protocol::{
    AudioCue, IN_ACT_1, IN_ACT_3, IN_ACT_LEFT, IN_ACT_RIGHT, IN_ACT_SPACE, IN_ACT_U, MeshId,
};
use crate::{DrawCtx, FrameInput, HudOut};

const PEGS: usize = 3;
const MAX_DISKS: usize = 4;
const MAX_STAGE: u8 = 2;
const STAGE_DISKS: [u8; MAX_STAGE as usize] = [3, 4];
const STAGE_PAR: [u32; MAX_STAGE as usize] = [7, 15];

#[derive(Clone)]
struct Snap {
    pegs: [[u8; MAX_DISKS]; PEGS],
    lens: [usize; PEGS],
    held: Option<(u8, usize)>,
    cursor: usize,
    moves: u32,
    score: u32,
}

/// Deterministic `Summit Sort` state.
pub struct SortGame {
    stage: u8,
    disks: u8,
    pegs: [[u8; MAX_DISKS]; PEGS],
    lens: [usize; PEGS],
    held: Option<(u8, usize)>,
    cursor: usize,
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

impl SortGame {
    pub fn new(_utc_day: u32) -> Self {
        let mut g = Self {
            stage: 0,
            disks: STAGE_DISKS[0],
            pegs: [[0; MAX_DISKS]; PEGS],
            lens: [0; PEGS],
            held: None,
            cursor: 0,
            moves: 0,
            par: STAGE_PAR[0],
            score: 0,
            aegis_ready: true,
            aegis_t: 0.0,
            undo_used: false,
            snap: None,
            prev_act: 0,
            won: false,
            caption: "A/D pillar, Space/1 pick or drop, 3 Aegis Lift, U Fork-Undo.",
        };
        g.load_stage(0);
        g
    }

    fn load_stage(&mut self, stage: u8) {
        let s = stage.min(MAX_STAGE - 1);
        self.stage = s;
        self.disks = STAGE_DISKS[s as usize];
        self.par = STAGE_PAR[s as usize];
        self.pegs = [[0; MAX_DISKS]; PEGS];
        self.lens = [0; PEGS];
        for i in 0..self.disks as usize {
            self.pegs[0][i] = self.disks - i as u8;
        }
        self.lens[0] = self.disks as usize;
        self.held = None;
        self.cursor = 0;
        self.moves = 0;
        self.aegis_ready = true;
        self.aegis_t = 0.0;
        self.undo_used = false;
        self.snap = None;
    }

    fn save_snap(&mut self) {
        self.snap = Some(Snap {
            pegs: self.pegs,
            lens: self.lens,
            held: self.held,
            cursor: self.cursor,
            moves: self.moves,
            score: self.score,
        });
    }

    fn push_disk(&mut self, peg: usize, disk: u8) {
        let len = self.lens[peg];
        if len < MAX_DISKS {
            self.pegs[peg][len] = disk;
            self.lens[peg] = len + 1;
        }
    }

    fn pop_disk(&mut self, peg: usize) -> Option<u8> {
        let len = self.lens[peg];
        if len == 0 {
            return None;
        }
        let d = self.pegs[peg][len - 1];
        self.pegs[peg][len - 1] = 0;
        self.lens[peg] = len - 1;
        Some(d)
    }

    fn peg_top(&self, peg: usize) -> Option<u8> {
        let len = self.lens[peg];
        if len == 0 {
            None
        } else {
            Some(self.pegs[peg][len - 1])
        }
    }

    fn step_smallest(&mut self) {
        if let Some((d, src)) = self.held.take() {
            self.push_disk(src, d);
        }
        let Some(p) = (0..PEGS).find(|&p| self.peg_top(p) == Some(1)) else {
            return;
        };
        let dir = if self.disks % 2 == 1 { 2 } else { 1 };
        let next = (p + dir) % PEGS;
        if let Some(d) = self.pop_disk(p) {
            self.push_disk(next, d);
        }
    }

    pub fn tick(&mut self, inp: FrameInput, audio: &mut Vec<u8>, pulse: &mut f32) {
        if self.won {
            self.prev_act = inp.act;
            return;
        }
        let fresh = inp.act & !self.prev_act;
        self.prev_act = inp.act;
        if (fresh & IN_ACT_LEFT) != 0 && self.cursor > 0 {
            self.cursor -= 1;
        }
        if (fresh & IN_ACT_RIGHT) != 0 && self.cursor + 1 < PEGS {
            self.cursor += 1;
        }
        if (fresh & (IN_ACT_1 | IN_ACT_SPACE)) != 0 {
            let c = self.cursor;
            if let Some((disk, src)) = self.held {
                if self.peg_top(c).is_none_or(|top| disk < top) {
                    if self.snap.is_none() {
                        self.save_snap();
                    }
                    self.push_disk(c, disk);
                    self.held = None;
                    if c != src {
                        self.moves += 1;
                        self.score += 20;
                        self.caption = "Disk placed on pillar.";
                        crate::push_cue(audio, AudioCue::FirePcr);
                    } else {
                        self.caption = "Disk returned to origin pillar.";
                    }
                } else {
                    self.caption = "Place smaller disk on larger.";
                }
            } else if self.lens[c] > 0 {
                if self.snap.is_none() {
                    self.save_snap();
                }
                if let Some(disk) = self.pop_disk(c) {
                    self.held = Some((disk, c));
                    self.caption = "Select destination pillar and drop.";
                }
            }
        }
        if (fresh & IN_ACT_3) != 0 && self.aegis_ready {
            if self.snap.is_none() {
                self.save_snap();
            }
            self.step_smallest();
            self.aegis_ready = false;
            self.aegis_t = 3.0;
            *pulse = 0.9;
            self.score += 100;
            self.caption = "Aegis Lift advanced disk 1 along optimal cycle.";
            crate::push_cue(audio, AudioCue::Upgrade);
        }
        if (fresh & IN_ACT_U) != 0
            && !self.undo_used
            && let Some(s) = self.snap.take()
        {
            self.pegs = s.pegs;
            self.lens = s.lens;
            self.held = s.held;
            self.cursor = s.cursor;
            self.moves = s.moves;
            self.score = s.score;
            self.undo_used = true;
            self.caption = "Fork-Undo restored prior tower snapshot.";
        }
        self.aegis_t = (self.aegis_t - inp.dt.clamp(0.0, 0.05)).max(0.0);
        if self.lens[2] == self.disks as usize && self.held.is_none() {
            self.score += 400 + self.par.saturating_sub(self.moves) * 40;
            if self.stage + 1 < MAX_STAGE {
                self.load_stage(self.stage + 1);
                self.caption = "Tower sorted. Next four-disk stage.";
                crate::push_cue(audio, AudioCue::WaveClear);
            } else {
                self.won = true;
                self.caption = "Both towers sorted. Summit Sort won.";
                crate::push_cue(audio, AudioCue::Victory);
            }
        }
    }

    pub fn render(&self, ctx: &mut DrawCtx<'_>) -> Result<HudOut, u32> {
        let peg_x = |p: usize| (p as f32 - 1.0) * 4.2;
        ctx.draw(
            MeshId::Tile,
            Mat4::translate(0.0, -0.22, 0.0).matmul(Mat4::scale(13.2, 0.36, 4.8)),
            [0.08, 0.11, 0.18, 1.0],
            [0.2, 0.5, 0.1, 0.0],
        )?;
        let palette: [[f32; 4]; 4] = [
            [0.22, 0.96, 0.72, 1.0],
            [0.24, 0.80, 0.98, 1.0],
            [0.86, 0.42, 0.96, 1.0],
            [0.98, 0.62, 0.24, 1.0],
        ];
        for p in 0..PEGS {
            let px = peg_x(p);
            let target = p == 2;
            ctx.draw(
                MeshId::Core,
                Mat4::translate(px, 1.5, 0.0).matmul(Mat4::scale(0.28, 3.2, 0.28)),
                if target {
                    [0.22, 0.96, 0.72, 1.0]
                } else {
                    [0.38, 0.44, 0.58, 1.0]
                },
                [0.4, 0.3, 0.8, 0.0],
            )?;
            for (slot, &disk) in self.pegs[p].iter().enumerate().take(self.lens[p]) {
                let d = disk as usize;
                let w = 0.9 + d as f32 * 0.52;
                ctx.draw(
                    MeshId::Core,
                    Mat4::translate(px, 0.34 + slot as f32 * 0.54, 0.0).matmul(Mat4::scale(
                        w,
                        0.42,
                        w * 0.72,
                    )),
                    palette[(d - 1).min(3)],
                    [0.75, 0.2, 1.1, 0.0],
                )?;
            }
        }
        if let Some((disk, _)) = self.held {
            let d = disk as usize;
            let w = 0.9 + d as f32 * 0.52;
            ctx.draw(
                MeshId::Core,
                Mat4::translate(peg_x(self.cursor), 3.7, 0.0).matmul(Mat4::scale(
                    w,
                    0.42,
                    w * 0.72,
                )),
                palette[(d - 1).min(3)],
                [0.85, 0.15, 1.25, 0.0],
            )?;
        }
        ctx.draw(
            MeshId::Ring,
            Mat4::translate(peg_x(self.cursor), 3.35, 0.0).matmul(Mat4::scale(1.05, 0.25, 1.05)),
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
                format!("{}/{}", self.lens[2], self.disks),
                format!("{}/{}", self.moves, self.par),
                format!("{}", self.score),
                format!("T{}", self.stage + 1),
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
                "Summit Sort | Target {}/{} | Moves {}/{} | Score {}",
                self.lens[2], self.disks, self.moves, self.par, self.score
            ),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn summit_sort_initializes_moves_aegis_and_fork_undos() {
        let mut g = SortGame::new(20270102);
        let (mut aud, mut pulse) = (Vec::new(), 0.0);
        let inp = |act| FrameInput {
            act,
            direct_pad: 255,
            held: 0,
            cvd: false,
            dt: 1.0 / 60.0,
        };
        assert_eq!((g.disks, g.lens[0], g.moves, g.par), (3, 3, 0, 7));
        g.tick(inp(IN_ACT_1), &mut aud, &mut pulse);
        assert_eq!(g.held, Some((1, 0)));
        g.tick(inp(IN_ACT_RIGHT), &mut aud, &mut pulse);
        g.tick(inp(0), &mut aud, &mut pulse);
        g.tick(inp(IN_ACT_RIGHT), &mut aud, &mut pulse);
        g.tick(inp(IN_ACT_1), &mut aud, &mut pulse);
        assert_eq!((g.moves, g.peg_top(2)), (1, Some(1)));
        g.tick(inp(IN_ACT_U), &mut aud, &mut pulse);
        assert!(g.undo_used && g.moves == 0 && g.lens[0] == 3);
        g.tick(inp(IN_ACT_3), &mut aud, &mut pulse);
        assert!(g.aegis_t > 0.0 && g.peg_top(2) == Some(1));
    }
}
