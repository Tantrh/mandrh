//! `Summit Hop` — 3D Neon Iso-Pyramid for Mandrh OS.

use crate::math::Mat4;
use crate::protocol::{
    AudioCue, IN_ACT_1, IN_ACT_2, IN_ACT_3, IN_ACT_LEFT, IN_ACT_RIGHT, IN_ACT_SPACE, IN_ACT_U,
    MeshId,
};
use crate::{DrawCtx, FrameInput, HudOut};

const ROWS: usize = 7;
const TILES: usize = ROWS * (ROWS + 1) / 2;
const STEP_X: f32 = 1.32;
const STEP_Y: f32 = 0.86;
const STEP_Z: f32 = 1.16;

#[derive(Clone, Copy)]
struct Hazard {
    row: i32,
    col: i32,
    timer: f32,
    chaser: bool,
}

#[derive(Clone, Copy)]
struct UndoSnap {
    row: i32,
    col: i32,
    tiles: [u8; TILES],
    disc_mask: u8,
    score: u32,
    lives: u8,
}

fn tile_idx(r: i32, c: i32) -> Option<usize> {
    if r < 0 || r >= ROWS as i32 || c < 0 || c > r {
        return None;
    }
    let ru = r as usize;
    Some(ru * (ru + 1) / 2 + c as usize)
}

fn tile_pos(r: i32, c: i32) -> [f32; 3] {
    let (rf, cf) = (r as f32, c as f32);
    [
        (cf - rf * 0.5) * STEP_X,
        (ROWS as f32 - 1.0 - rf) * STEP_Y,
        (rf - 3.0) * STEP_Z,
    ]
}

pub struct HopGame {
    sector: u8,
    row: i32,
    col: i32,
    hop_t: f32,
    tiles: [u8; TILES],
    disc_mask: u8,
    score: u32,
    lives: u8,
    freeze_t: f32,
    freeze_cd: f32,
    shield_t: f32,
    spawn_cd: f32,
    undo_used: bool,
    snap: UndoSnap,
    hazards: Vec<Hazard>,
    rng: u64,
    won: bool,
    over: bool,
    caption: String,
}

impl HopGame {
    pub fn new(utc_day: u32) -> Self {
        let mut tiles = [0u8; TILES];
        tiles[0] = 1;
        let snap = UndoSnap {
            row: 0,
            col: 0,
            tiles,
            disc_mask: 0b11,
            score: 0,
            lives: 3,
        };
        Self {
            sector: 1,
            row: 0,
            col: 0,
            hop_t: 0.0,
            tiles,
            disc_mask: 0b11,
            score: 0,
            lives: 3,
            freeze_t: 0.0,
            freeze_cd: 0.0,
            shield_t: 0.0,
            spawn_cd: 1.6,
            undo_used: false,
            snap,
            hazards: Vec::with_capacity(6),
            rng: u64::from(utc_day).wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ 0x0048_4F50,
            won: false,
            over: false,
            caption: "A Down-L, D Up-R, 1 Up-L, 2 Down-R, 3 Freeze, U Undo, Space Apex.".to_owned(),
        }
    }

    fn next_u32(&mut self) -> u32 {
        self.rng = self
            .rng
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        (self.rng >> 32) as u32
    }

    fn target(&self) -> u8 {
        if self.sector == 2 { 2 } else { 1 }
    }

    fn stamp(&mut self, r: i32, c: i32) {
        let Some(idx) = tile_idx(r, c) else {
            return;
        };
        let tgt = self.target();
        let cur = self.tiles[idx];
        let next = if self.sector == 3 && cur >= tgt {
            tgt - 1
        } else {
            cur.saturating_add(1).min(tgt)
        };
        if next > cur {
            self.score += 25;
        }
        self.tiles[idx] = next;
    }

    fn save_snap(&mut self) {
        self.snap = UndoSnap {
            row: self.row,
            col: self.col,
            tiles: self.tiles,
            disc_mask: self.disc_mask,
            score: self.score,
            lives: self.lives,
        };
    }

    fn reset_sector(&mut self, sector: u8) {
        self.sector = sector;
        self.row = 0;
        self.col = 0;
        self.tiles = [0u8; TILES];
        self.tiles[0] = 1;
        self.disc_mask = 0b11;
        self.hazards.clear();
        self.undo_used = false;
        self.save_snap();
    }

    pub fn tick(&mut self, inp: FrameInput, aud: &mut Vec<u8>, pulse: &mut f32) {
        if self.won || self.over {
            return;
        }
        let dt = inp.dt;
        self.hop_t = (self.hop_t - dt).max(0.0);
        self.freeze_t = (self.freeze_t - dt).max(0.0);
        self.freeze_cd = (self.freeze_cd - dt).max(0.0);
        self.shield_t = (self.shield_t - dt).max(0.0);

        if (inp.act & IN_ACT_U) != 0 && !self.undo_used {
            self.undo_used = true;
            self.row = self.snap.row;
            self.col = self.snap.col;
            self.tiles = self.snap.tiles;
            self.disc_mask = self.snap.disc_mask;
            self.score = self.snap.score;
            self.lives = self.snap.lives;
            self.hazards.clear();
            self.caption = "Fork-Undo restored pyramid checkpoint.".to_owned();
            aud.push(AudioCue::Upgrade as u8);
            return;
        }
        if (inp.act & IN_ACT_3) != 0 && self.freeze_cd <= 0.0 {
            self.save_snap();
            self.freeze_t = 2.6;
            self.freeze_cd = 5.0;
            self.score += 30;
            self.caption = "Time Freeze halted pyramid hazards!".to_owned();
            aud.push(AudioCue::Build as u8);
            *pulse = 0.7;
        }
        if (inp.act & IN_ACT_SPACE) != 0 {
            self.save_snap();
            self.row = 0;
            self.col = 0;
            self.shield_t = 0.7;
            self.stamp(0, 0);
            self.caption = "Apex Warp returned to summit!".to_owned();
            aud.push(AudioCue::FireRail as u8);
        }

        let delta = if (inp.act & IN_ACT_1) != 0 {
            Some((-1, -1))
        } else if (inp.act & IN_ACT_RIGHT) != 0 {
            Some((-1, 0))
        } else if (inp.act & IN_ACT_LEFT) != 0 {
            Some((1, 0))
        } else if (inp.act & IN_ACT_2) != 0 {
            Some((1, 1))
        } else {
            None
        };
        if let Some((dr, dc)) = delta {
            let (nr, nc) = (self.row + dr, self.col + dc);
            if tile_idx(nr, nc).is_some() {
                self.row = nr;
                self.col = nc;
                self.hop_t = 0.16;
                self.stamp(nr, nc);
                aud.push(AudioCue::FirePcr as u8);
            } else if self.row == 4 && self.col == 0 && dr == -1 && (self.disc_mask & 1) != 0 {
                self.disc_mask &= !1;
                self.row = 0;
                self.col = 0;
                self.hazards.clear();
                self.score += 200;
                self.caption = "Left Warp Disc cleared hazards! +200".to_owned();
                aud.push(AudioCue::Build as u8);
            } else if self.row == 4 && self.col == 4 && dr == -1 && (self.disc_mask & 2) != 0 {
                self.disc_mask &= !2;
                self.row = 0;
                self.col = 0;
                self.hazards.clear();
                self.score += 200;
                self.caption = "Right Warp Disc cleared hazards! +200".to_owned();
                aud.push(AudioCue::Build as u8);
            } else if self.shield_t <= 0.0 {
                self.hurt(aud, pulse);
                return;
            }
        }

        if self.freeze_t <= 0.0 {
            self.spawn_cd -= dt;
            let cap = 1 + usize::from(self.sector);
            if self.spawn_cd <= 0.0 && self.hazards.len() < cap {
                let col = (self.next_u32() & 1) as i32;
                self.hazards.push(Hazard {
                    row: 1,
                    col,
                    timer: 0.72,
                    chaser: self.hazards.is_empty(),
                });
                self.spawn_cd = 2.6;
            }
            let (pr, pc) = (self.row, self.col);
            let hazards = core::mem::take(&mut self.hazards);
            let mut next = Vec::with_capacity(hazards.len());
            for mut h in hazards {
                h.timer -= dt;
                if h.timer <= 0.0 {
                    h.timer = 0.72;
                    if h.chaser && h.row >= 4 {
                        let dr = if pr < h.row { -1 } else { 1 };
                        let dc = if pc < h.col {
                            if dr < 0 { -1 } else { 0 }
                        } else if dr < 0 {
                            0
                        } else {
                            1
                        };
                        if tile_idx(h.row + dr, h.col + dc).is_some() {
                            h.row += dr;
                            h.col += dc;
                        } else {
                            continue;
                        }
                    } else {
                        h.row += 1;
                        if (self.next_u32() & 1) != 0 {
                            h.col += 1;
                        }
                        if tile_idx(h.row, h.col).is_none() {
                            continue;
                        }
                    }
                }
                next.push(h);
            }
            self.hazards = next;
        }

        if self.shield_t <= 0.0
            && self
                .hazards
                .iter()
                .any(|h| h.row == self.row && h.col == self.col)
        {
            self.hurt(aud, pulse);
            return;
        }

        let tgt = self.target();
        if self.tiles.iter().all(|&v| v >= tgt) {
            self.score += 400;
            aud.push(AudioCue::WaveClear as u8);
            if self.sector >= 3 {
                self.won = true;
                aud.push(AudioCue::Victory as u8);
                self.caption = "All 3 iso-pyramids cleared! Summit Hop won.".to_owned();
            } else {
                let ns = self.sector + 1;
                self.reset_sector(ns);
                self.caption = format!("Sector {ns} — harder pyramid rules!");
            }
        }
    }

    fn hurt(&mut self, aud: &mut Vec<u8>, pulse: &mut f32) {
        self.lives = self.lives.saturating_sub(1);
        self.hazards.clear();
        self.row = 0;
        self.col = 0;
        self.shield_t = 0.9;
        aud.push(AudioCue::CoreHit as u8);
        *pulse = 0.9;
        if self.lives == 0 {
            self.over = true;
            self.caption = "Pyramid run failed! Press R or Restart.".to_owned();
        } else {
            self.caption = "Hit! Respawned at apex.".to_owned();
        }
    }

    pub fn render(&self, ctx: &mut DrawCtx<'_>) -> Result<HudOut, u32> {
        let eye = [
            ctx.cam_angle.sin() * 4.5,
            9.6,
            12.0 + ctx.cam_angle.cos() * 1.4,
        ];
        ctx.camera(eye, [0.0, 2.2, 0.0], 0.68)?;
        let tgt = self.target();
        for r in 0..ROWS as i32 {
            for c in 0..=r {
                let Some(idx) = tile_idx(r, c) else {
                    continue;
                };
                let p = tile_pos(r, c);
                let v = self.tiles[idx];
                let col = if v >= tgt {
                    [0.22, 0.94, 0.62, 1.0]
                } else if v > 0 {
                    [0.95, 0.65, 0.18, 1.0]
                } else {
                    [0.16, 0.21, 0.30, 1.0]
                };
                ctx.draw_solid(
                    MeshId::Tile,
                    Mat4::translate(p[0], p[1], p[2]).matmul(Mat4::scale(1.08, 0.72, 1.02)),
                    col,
                    [0.45, 0.10, 0.35, 0.0],
                )?;
            }
        }
        for (bit, xoff, c) in [(1u8, -1.25f32, 0), (2u8, 1.25f32, 4)] {
            if (self.disc_mask & bit) != 0 {
                let p = tile_pos(4, c);
                ctx.draw_solid(
                    MeshId::Ring,
                    Mat4::translate(p[0] + xoff, p[1] + 0.18, p[2])
                        .matmul(Mat4::scale(0.75, 0.25, 0.75)),
                    [0.32, 0.92, 1.0, 1.0],
                    [0.95, 0.30, 0.90, 0.0],
                )?;
            }
        }
        let pp = tile_pos(self.row, self.col);
        let arc = (self.hop_t / 0.16).clamp(0.0, 1.0);
        let py = (arc * core::f32::consts::PI).sin() * 0.72;
        ctx.draw(
            MeshId::Ball,
            Mat4::translate(pp[0], pp[1] + 0.72 + py, pp[2]).matmul(Mat4::scale(0.46, 0.46, 0.46)),
            [0.49, 0.83, 0.99, 1.0],
            [0.92, 0.28, 0.85, 0.0],
        )?;
        for h in &self.hazards {
            let hp = tile_pos(h.row, h.col);
            ctx.draw(
                MeshId::Enemy,
                Mat4::translate(hp[0], hp[1] + 0.68, hp[2]).matmul(Mat4::scale(0.38, 0.42, 0.38)),
                if self.freeze_t > 0.0 {
                    [0.32, 0.92, 1.0, 1.0]
                } else {
                    [0.99, 0.34, 0.32, 1.0]
                },
                [0.85, 0.22, 0.65, 0.0],
            )?;
        }

        let lit = self.tiles.iter().filter(|&&v| v >= tgt).count();
        let grade = if self.won {
            "S"
        } else if self.score >= 500 {
            "A"
        } else if self.score >= 200 {
            "B"
        } else {
            "C"
        };
        Ok(HudOut {
            m: [
                format!("{lit}/{TILES}"),
                self.lives.to_string(),
                self.score.to_string(),
                format!("S{}", self.sector),
                if self.freeze_cd <= 0.0 { "READY" } else { "CD" }.to_owned(),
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
            overdrive: self.freeze_t > 0.0,
            summary: format!(
                "Summit Hop | Lit {lit}/{TILES} | Lives {} | Score {}",
                self.lives, self.score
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
    fn hop_flip_freeze_and_fork_undo_work() {
        let mut g = HopGame::new(20261228);
        let mut aud = Vec::new();
        let mut pulse = 0.0;
        let mut inp = idle();
        inp.act = IN_ACT_LEFT | IN_ACT_3;
        g.tick(inp, &mut aud, &mut pulse);
        assert_eq!((g.row, g.col), (1, 0));
        assert!(g.freeze_t > 0.0);
        let mut undo = idle();
        undo.act = IN_ACT_U;
        g.tick(undo, &mut aud, &mut pulse);
        assert!(g.undo_used);
        assert_eq!((g.row, g.col), (0, 0));
    }
}
