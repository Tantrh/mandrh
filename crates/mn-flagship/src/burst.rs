//! `Summit Burst` — 3D Neon Odd-R Hex Orb Cannon for Mandrh OS.

use crate::math::Mat4;
use crate::protocol::{
    AudioCue, HELD_LEFT, HELD_RIGHT, HELD_SPACE, IN_ACT_3, IN_ACT_LEFT, IN_ACT_RIGHT, IN_ACT_SPACE,
    IN_ACT_U, MeshId,
};
use crate::{DrawCtx, FrameInput, HudOut};

const COLS: usize = 8;
const ROWS: usize = 10;
const CELL_COUNT: usize = COLS * ROWS;
const MAX_STAGE: u8 = 3;
const ORB_R: f32 = 0.52;
const ROW_STEP: f32 = 0.92;
const COL_STEP: f32 = 1.08;
const LAUNCH_Y: f32 = -5.1;
const MIN_X: f32 = -4.2;
const MAX_X: f32 = 4.2;
const TOP_Y: f32 = 4.15;
const SHOT_SPEED: f32 = 14.5;
const MAX_ANGLE: f32 = 1.22;

const PALETTE: [[f32; 4]; 6] = [
    [0.14, 0.88, 0.98, 1.0],
    [1.0, 0.30, 0.44, 1.0],
    [0.98, 0.84, 0.22, 1.0],
    [0.32, 0.96, 0.56, 1.0],
    [0.74, 0.42, 1.0, 1.0],
    [1.0, 0.54, 0.16, 1.0],
];

#[derive(Clone)]
struct Checkpoint {
    score: u32,
    shots_left: u8,
    aim: f32,
    cur_color: u8,
    next_color: u8,
    cells: [u8; CELL_COUNT],
}

#[derive(Clone, Copy)]
struct Shot {
    x: f32,
    y: f32,
    vx: f32,
    vy: f32,
    color: u8,
}

#[inline]
fn row_cols(row: usize) -> usize {
    if row % 2 == 1 { COLS - 1 } else { COLS }
}

#[inline]
fn cell_idx(row: usize, col: usize) -> usize {
    row * COLS + col
}

fn cell_pos(row: usize, col: usize) -> (f32, f32) {
    let shift = if row % 2 == 1 { 0.5 } else { 0.0 };
    let x = (col as f32 + shift - (COLS - 1) as f32 * 0.5) * COL_STEP;
    let y = TOP_Y - row as f32 * ROW_STEP;
    (x, y)
}

fn hex_neighbors(row: usize, col: usize) -> [(usize, usize); 6] {
    let odd = row % 2 == 1;
    let mut out = [(usize::MAX, usize::MAX); 6];
    let offsets: [(isize, isize); 6] = if odd {
        [(0, -1), (0, 1), (-1, 0), (-1, 1), (1, 0), (1, 1)]
    } else {
        [(0, -1), (0, 1), (-1, -1), (-1, 0), (1, -1), (1, 0)]
    };
    for (i, (dr, dc)) in offsets.into_iter().enumerate() {
        let nr = row as isize + dr;
        let nc = col as isize + dc;
        if nr >= 0 && (nr as usize) < ROWS && nc >= 0 && (nc as usize) < row_cols(nr as usize) {
            out[i] = (nr as usize, nc as usize);
        }
    }
    out
}

/// Deterministic `Summit Burst` state.
pub struct BurstGame {
    stage: u8,
    score: u32,
    shots_left: u8,
    aim: f32,
    cur_color: u8,
    next_color: u8,
    cells: [u8; CELL_COUNT],
    shot: Option<Shot>,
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

impl BurstGame {
    pub fn new(utc_day: u32) -> Self {
        let mut g = Self {
            stage: 1,
            score: 0,
            shots_left: 24,
            aim: 0.0,
            cur_color: 1,
            next_color: 2,
            cells: [0; CELL_COUNT],
            shot: None,
            aegis_t: 0.0,
            aegis_ready: true,
            undo_used: false,
            checkpoint: None,
            rng: u64::from(utc_day).wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ 0xB529_7A4D,
            time_s: 0.0,
            won: false,
            over: false,
            caption: "Aim odd-r hex orbs, match 3+, drop floating clusters. [3] Aegis Pierce, [U] Fork-Undo.".to_owned(),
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

    fn pick_color(&mut self) -> u8 {
        let colors = (4 + u64::from(self.stage - 1)).min(6);
        (self.next_rand() % colors + 1) as u8
    }

    fn load_stage(&mut self, stage: u8) {
        self.stage = stage;
        self.cells = [0; CELL_COUNT];
        self.shot = None;
        self.shots_left = 22 + stage * 4;
        self.aegis_t = 0.0;
        self.aegis_ready = true;
        self.undo_used = false;
        let fill_rows = (3 + usize::from(stage)).min(6);
        let colors = (4 + u64::from(stage - 1)).min(6);
        for r in 0..fill_rows {
            for c in 0..row_cols(r) {
                let col = ((r * 2 + c + usize::from(stage)) as u64 % colors + 1) as u8;
                self.cells[cell_idx(r, c)] = col;
            }
        }
        self.cur_color = self.pick_color();
        self.next_color = self.pick_color();
        self.save_checkpoint();
        self.caption = format!("Stage {stage}: clear all odd-r hex orbs.");
    }

    fn save_checkpoint(&mut self) {
        self.checkpoint = Some(Checkpoint {
            score: self.score,
            shots_left: self.shots_left,
            aim: self.aim,
            cur_color: self.cur_color,
            next_color: self.next_color,
            cells: self.cells,
        });
    }

    fn restore_checkpoint(&mut self, aud: &mut Vec<u8>) {
        if self.undo_used {
            return;
        }
        if let Some(cp) = self.checkpoint.clone() {
            self.score = cp.score;
            self.shots_left = cp.shots_left;
            self.aim = cp.aim;
            self.cur_color = cp.cur_color;
            self.next_color = cp.next_color;
            self.cells = cp.cells;
            self.shot = None;
            self.aegis_t = 0.0;
            self.over = false;
            self.undo_used = true;
            self.caption = "Fork-Undo restored stage checkpoint.".to_owned();
            aud.push(AudioCue::Upgrade as u8);
        }
    }

    fn orb_count(&self) -> usize {
        self.cells.iter().filter(|&&v| v != 0).count()
    }

    fn trigger_aegis_pierce(&mut self, aud: &mut Vec<u8>, pulse: &mut f32) {
        if !self.aegis_ready || self.over || self.won {
            return;
        }
        self.aegis_ready = false;
        self.aegis_t = 3.5;
        let target_x = self.aim.sin() * 3.4;
        let mut cleared = 0u32;
        for r in 0..ROWS {
            for c in 0..row_cols(r) {
                let idx = cell_idx(r, c);
                if self.cells[idx] != 0 {
                    let (wx, _) = cell_pos(r, c);
                    if (wx - target_x).abs() <= COL_STEP * 0.65 {
                        self.cells[idx] = 0;
                        cleared += 1;
                    }
                }
            }
        }
        let dropped = self.drop_unanchored();
        self.score += cleared * 60 + dropped * 90;
        *pulse = 1.0;
        self.caption = format!("Aegis Pierce cleared {cleared} and dropped {dropped} orbs.");
        aud.push(AudioCue::FireRail as u8);
        self.check_stage_clear(aud);
    }

    fn fire(&mut self, aud: &mut Vec<u8>) {
        if self.shot.is_some() || self.over || self.won || self.shots_left == 0 {
            return;
        }
        self.shots_left -= 1;
        self.shot = Some(Shot {
            x: 0.0,
            y: LAUNCH_Y,
            vx: self.aim.sin() * SHOT_SPEED,
            vy: self.aim.cos() * SHOT_SPEED,
            color: self.cur_color,
        });
        self.cur_color = self.next_color;
        self.next_color = self.pick_color();
        aud.push(AudioCue::FirePcr as u8);
    }

    fn snap_shot(&mut self, s: Shot, aud: &mut Vec<u8>, pulse: &mut f32) {
        let mut best = (0usize, 0usize);
        let mut best_d2 = f32::INFINITY;
        for r in 0..ROWS {
            for c in 0..row_cols(r) {
                if self.cells[cell_idx(r, c)] != 0 {
                    continue;
                }
                let (wx, wy) = cell_pos(r, c);
                let dx = wx - s.x;
                let dy = wy - s.y;
                let d2 = dx * dx + dy * dy;
                if d2 < best_d2 {
                    best_d2 = d2;
                    best = (r, c);
                }
            }
        }
        let (sr, sc) = best;
        self.cells[cell_idx(sr, sc)] = s.color;
        let matched = self.clear_cluster(sr, sc, s.color);
        if matched >= 3 {
            let dropped = self.drop_unanchored();
            self.score += matched * 50 + dropped * 80;
            *pulse = 0.8;
            self.caption = format!("Burst {matched}! Dropped {dropped} unanchored.");
            aud.push(AudioCue::WaveClear as u8);
        } else {
            self.caption = "Orb snapped. Line up a 3+ hex cluster.".to_owned();
            aud.push(AudioCue::Build as u8);
        }
        self.check_stage_clear(aud);
        if !self.won && !self.over && self.shots_left == 0 && self.orb_count() > 0 {
            self.over = true;
            self.caption = "Out of orbs. Press U for Fork-Undo or R to restart.".to_owned();
            aud.push(AudioCue::CoreHit as u8);
        } else if !self.won && sr == ROWS - 1 {
            self.over = true;
            self.caption = "Cluster breached launch line. Press U or R.".to_owned();
            aud.push(AudioCue::CoreHit as u8);
        }
    }

    fn clear_cluster(&mut self, sr: usize, sc: usize, color: u8) -> u32 {
        let mut seen = [false; CELL_COUNT];
        let mut stack = vec![(sr, sc)];
        let mut cluster = Vec::new();
        seen[cell_idx(sr, sc)] = true;
        while let Some((r, c)) = stack.pop() {
            cluster.push((r, c));
            for (nr, nc) in hex_neighbors(r, c) {
                if nr == usize::MAX {
                    continue;
                }
                let nidx = cell_idx(nr, nc);
                if !seen[nidx] && self.cells[nidx] == color {
                    seen[nidx] = true;
                    stack.push((nr, nc));
                }
            }
        }
        if cluster.len() < 3 {
            return 0;
        }
        for &(r, c) in &cluster {
            self.cells[cell_idx(r, c)] = 0;
        }
        cluster.len() as u32
    }

    fn drop_unanchored(&mut self) -> u32 {
        let mut anchored = [false; CELL_COUNT];
        let mut stack = Vec::new();
        for c in 0..row_cols(0) {
            let idx = cell_idx(0, c);
            if self.cells[idx] != 0 {
                anchored[idx] = true;
                stack.push((0usize, c));
            }
        }
        while let Some((r, c)) = stack.pop() {
            for (nr, nc) in hex_neighbors(r, c) {
                if nr == usize::MAX {
                    continue;
                }
                let nidx = cell_idx(nr, nc);
                if !anchored[nidx] && self.cells[nidx] != 0 {
                    anchored[nidx] = true;
                    stack.push((nr, nc));
                }
            }
        }
        let mut dropped = 0u32;
        for r in 0..ROWS {
            for c in 0..row_cols(r) {
                let idx = cell_idx(r, c);
                if self.cells[idx] != 0 && !anchored[idx] {
                    self.cells[idx] = 0;
                    dropped += 1;
                }
            }
        }
        dropped
    }

    fn check_stage_clear(&mut self, aud: &mut Vec<u8>) {
        if self.orb_count() > 0 {
            return;
        }
        self.score += 500 + u32::from(self.shots_left) * 25;
        if self.stage < MAX_STAGE {
            self.load_stage(self.stage + 1);
            aud.push(AudioCue::Victory as u8);
        } else {
            self.won = true;
            self.caption = "All 3 stages cleared! Summit Burst victory.".to_owned();
            aud.push(AudioCue::Victory as u8);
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
        if inp.held & HELD_LEFT != 0 || edge & IN_ACT_LEFT != 0 {
            self.aim = (self.aim - 1.8 * dt).max(-MAX_ANGLE);
        }
        if inp.held & HELD_RIGHT != 0 || edge & IN_ACT_RIGHT != 0 {
            self.aim = (self.aim + 1.8 * dt).min(MAX_ANGLE);
        }
        if edge & IN_ACT_3 != 0 {
            self.trigger_aegis_pierce(aud, pulse);
        }
        if (edge & IN_ACT_SPACE != 0 || inp.held & HELD_SPACE != 0) && self.shot.is_none() {
            self.fire(aud);
        }
        if let Some(mut s) = self.shot {
            s.x += s.vx * dt;
            s.y += s.vy * dt;
            if s.x < MIN_X {
                s.x = MIN_X + (MIN_X - s.x);
                s.vx = s.vx.abs();
                aud.push(AudioCue::Build as u8);
            } else if s.x > MAX_X {
                s.x = MAX_X - (s.x - MAX_X);
                s.vx = -s.vx.abs();
                aud.push(AudioCue::Build as u8);
            }
            let mut hit = s.y >= TOP_Y - 0.15;
            if !hit {
                for r in 0..ROWS {
                    for c in 0..row_cols(r) {
                        if self.cells[cell_idx(r, c)] != 0 {
                            let (wx, wy) = cell_pos(r, c);
                            let dx = wx - s.x;
                            let dy = wy - s.y;
                            if dx * dx + dy * dy <= (ORB_R * 1.88) * (ORB_R * 1.88) {
                                hit = true;
                                break;
                            }
                        }
                    }
                    if hit {
                        break;
                    }
                }
            }
            if hit {
                self.shot = None;
                self.snap_shot(s, aud, pulse);
            } else {
                self.shot = Some(s);
            }
        }
    }

    pub fn render(&self, ctx: &mut DrawCtx<'_>) -> Result<HudOut, u32> {
        let eye = [ctx.cam_angle.sin() * 2.1, -1.0, 17.5];
        ctx.camera(eye, [0.0, -0.4, 0.0], 0.58)?;
        ctx.draw_solid(
            MeshId::Tile,
            Mat4::translate(0.0, -0.4, -0.8).matmul(Mat4::scale(9.6, 10.6, 0.2)),
            [0.03, 0.04, 0.09, 1.0],
            [0.18, 0.85, 0.1, 0.0],
        )?;
        for r in 0..ROWS {
            for c in 0..row_cols(r) {
                let color_id = self.cells[cell_idx(r, c)];
                if color_id == 0 {
                    continue;
                }
                let (wx, wy) = cell_pos(r, c);
                let col = PALETTE[usize::from(color_id - 1) % PALETTE.len()];
                ctx.draw_solid(
                    MeshId::Ball,
                    Mat4::translate(wx, wy, 0.2).matmul(Mat4::scale(ORB_R, ORB_R, ORB_R)),
                    col,
                    [0.82, 0.2, 0.9, 0.0],
                )?;
            }
        }
        // Cannon barrel + current & next orb preview.
        let barrel = Mat4::translate(0.0, LAUNCH_Y, 0.25)
            .matmul(Mat4::rotate_z(-self.aim))
            .matmul(Mat4::scale(0.32, 1.4, 0.32));
        ctx.draw(
            MeshId::TurretRail,
            barrel,
            [0.36, 0.98, 0.92, 1.0],
            [0.88, 0.25, 0.92, 0.0],
        )?;
        let cur_col = PALETTE[usize::from(self.cur_color.saturating_sub(1)) % PALETTE.len()];
        ctx.draw_solid(
            MeshId::Ball,
            Mat4::translate(0.0, LAUNCH_Y, 0.35).matmul(Mat4::scale(
                ORB_R * 0.9,
                ORB_R * 0.9,
                ORB_R * 0.9,
            )),
            cur_col,
            [0.95, 0.2, 0.95, 0.0],
        )?;
        let nxt_col = PALETTE[usize::from(self.next_color.saturating_sub(1)) % PALETTE.len()];
        ctx.draw_solid(
            MeshId::Ball,
            Mat4::translate(1.5, LAUNCH_Y - 0.1, 0.2).matmul(Mat4::scale(0.34, 0.34, 0.34)),
            nxt_col,
            [0.85, 0.22, 0.88, 0.0],
        )?;
        if let Some(s) = self.shot {
            let scol = PALETTE[usize::from(s.color.saturating_sub(1)) % PALETTE.len()];
            ctx.draw_solid(
                MeshId::Ball,
                Mat4::translate(s.x, s.y, 0.35).matmul(Mat4::scale(ORB_R, ORB_R, ORB_R)),
                scol,
                [0.98, 0.18, 0.96, 0.0],
            )?;
        }
        if self.aegis_t > 0.0 {
            ctx.draw_solid(
                MeshId::Ring,
                Mat4::translate(self.aim.sin() * 3.4, 0.0, 0.45)
                    .matmul(Mat4::scale(0.95, 5.2, 0.16)),
                [0.36, 0.98, 0.92, 1.0],
                [0.95, 0.25, 0.9, 0.0],
            )?;
        }
        let orbs = self.orb_count();
        let grade = if self.score >= 2500 {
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
                format!("{orbs}"),
                format!("{}", self.shots_left),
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
                "Summit Burst | Orbs {orbs} | Shots {} | Score {}",
                self.shots_left, self.score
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
    fn summit_burst_initializes_fires_aegis_and_fork_undos() {
        let mut g = BurstGame::new(20261230);
        let mut aud = Vec::new();
        let mut pulse = 0.0;
        let start_orbs = g.orb_count();
        assert!(start_orbs > 0);
        let mut fire = idle();
        fire.act = IN_ACT_SPACE | IN_ACT_3;
        g.tick(fire, &mut aud, &mut pulse);
        assert!(g.shot.is_some());
        assert!(g.aegis_t > 0.0);
        assert!(g.orb_count() < start_orbs);
        let mut undo = idle();
        undo.act = IN_ACT_U;
        g.tick(undo, &mut aud, &mut pulse);
        assert!(g.undo_used);
        assert_eq!(g.orb_count(), start_orbs);
        assert!(g.shot.is_none());
        assert_eq!(g.aegis_t, 0.0);
    }
}
