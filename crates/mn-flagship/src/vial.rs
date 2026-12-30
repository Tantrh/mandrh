//! `Summit Vial` — 3D Neon Vial Purge chamber for Mandrh OS.

use crate::math::Mat4;
use crate::protocol::{
    AudioCue, HELD_DOWN, HELD_LEFT, HELD_RIGHT, HELD_UP, IN_ACT_3, IN_ACT_LEFT, IN_ACT_RIGHT,
    IN_ACT_SPACE, IN_ACT_U, MeshId,
};
use crate::{DrawCtx, FrameInput, HudOut};

const COLS: usize = 8;
const ROWS: usize = 14;
const CELLS: usize = COLS * ROWS;
const MAX_STAGE: u8 = 3;
const TILE_S: f32 = 0.86;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Cell {
    Empty,
    Virus(u8),
    Pill(u8),
}

impl Cell {
    #[inline]
    fn color(self) -> Option<u8> {
        match self {
            Self::Empty => None,
            Self::Virus(c) | Self::Pill(c) => Some(c),
        }
    }
}

#[derive(Clone, Copy)]
struct Pill {
    x: usize,
    y: usize,
    orient: u8,
    c0: u8,
    c1: u8,
}

#[derive(Clone)]
struct Snap {
    score: u32,
    grid: [Cell; CELLS],
    pill: Pill,
}

#[inline]
fn idx(x: usize, y: usize) -> usize {
    y * COLS + x
}

#[inline]
fn xy(x: usize, y: usize) -> (f32, f32) {
    (
        (x as f32 - (COLS - 1) as f32 * 0.5) * TILE_S,
        ((ROWS - 1) as f32 * 0.5 - y as f32) * TILE_S,
    )
}

#[inline]
fn second_pos(x: usize, y: usize, orient: u8) -> Option<(usize, usize)> {
    let (dx, dy) = match orient & 3 {
        0 => (1isize, 0isize),
        1 => (0, 1),
        2 => (-1, 0),
        _ => (0, -1),
    };
    let nx = x.checked_add_signed(dx)?;
    let ny = y.checked_add_signed(dy)?;
    (nx < COLS && ny < ROWS).then_some((nx, ny))
}

/// Deterministic `Summit Vial` state.
pub struct VialGame {
    stage: u8,
    score: u32,
    chain: u32,
    grid: [Cell; CELLS],
    pill: Pill,
    n0: u8,
    n1: u8,
    move_cd: f32,
    fall_cd: f32,
    aegis_t: f32,
    aegis_ready: bool,
    undo_used: bool,
    snap: Option<Snap>,
    rng: u64,
    won: bool,
    over: bool,
    caption: &'static str,
    prev_act: u8,
}

impl VialGame {
    pub fn new(utc_day: u32) -> Self {
        let mut g = Self {
            stage: 1,
            score: 0,
            chain: 0,
            grid: [Cell::Empty; CELLS],
            pill: Pill {
                x: 3,
                y: 1,
                orient: 0,
                c0: 0,
                c1: 1,
            },
            n0: 1,
            n1: 2,
            move_cd: 0.0,
            fall_cd: 0.56,
            aegis_t: 0.0,
            aegis_ready: true,
            undo_used: false,
            snap: None,
            rng: u64::from(utc_day).wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ 0x71A1_E035,
            won: false,
            over: false,
            caption: "A/D move, Space rotate, S drop, 3 Aegis Purge, U Fork-Undo.",
            prev_act: 0,
        };
        g.load_stage(1);
        g
    }

    #[cfg(test)]
    fn virus_count(&self) -> usize {
        self.grid
            .iter()
            .filter(|&&c| matches!(c, Cell::Virus(_)))
            .count()
    }

    fn next_u64(&mut self) -> u64 {
        let mut z = self.rng.wrapping_add(0x9E37_79B9_7F4A_7C15);
        self.rng = z;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn rand_c(&mut self) -> u8 {
        (self.next_u64() % 3) as u8
    }

    fn can_fit(&self, x: usize, y: usize, o: u8) -> bool {
        if x >= COLS || y >= ROWS || self.grid[idx(x, y)] != Cell::Empty {
            return false;
        }
        second_pos(x, y, o).is_some_and(|(x2, y2)| self.grid[idx(x2, y2)] == Cell::Empty)
    }

    fn load_stage(&mut self, stage: u8) {
        self.stage = stage.min(MAX_STAGE);
        self.grid = [Cell::Empty; CELLS];
        self.chain = 0;
        self.aegis_t = 0.0;
        self.fall_cd = 0.56;
        let target = 6 + usize::from(self.stage - 1) * 4;
        let (mut placed, mut guard) = (0usize, 0usize);
        while placed < target && guard < 200 {
            guard += 1;
            let x = (self.next_u64() as usize) % COLS;
            let y = 6 + (self.next_u64() as usize) % (ROWS - 6);
            if self.grid[idx(x, y)] != Cell::Empty {
                continue;
            }
            self.grid[idx(x, y)] = Cell::Virus(self.rand_c());
            placed += 1;
        }
        self.n0 = self.rand_c();
        self.n1 = self.rand_c();
        self.spawn();
        self.snap = Some(Snap {
            score: self.score,
            grid: self.grid,
            pill: self.pill,
        });
    }

    fn spawn(&mut self) {
        let (c0, c1) = (self.n0, self.n1);
        self.n0 = self.rand_c();
        self.n1 = self.rand_c();
        self.pill = Pill {
            x: 3,
            y: 1,
            orient: 0,
            c0,
            c1,
        };
        if !self.can_fit(3, 1, 0) {
            self.over = true;
            self.caption = "Vial neck blocked. Press R to restart.";
        }
    }

    fn purge_runs(&mut self) -> (usize, usize) {
        let mut mark = [false; CELLS];
        for y in 0..ROWS {
            let mut x = 0;
            while x < COLS {
                let Some(c) = self.grid[idx(x, y)].color() else {
                    x += 1;
                    continue;
                };
                let mut e = x + 1;
                while e < COLS && self.grid[idx(e, y)].color() == Some(c) {
                    e += 1;
                }
                if e - x >= 4 {
                    for k in x..e {
                        mark[idx(k, y)] = true;
                    }
                }
                x = e;
            }
        }
        for x in 0..COLS {
            let mut y = 0;
            while y < ROWS {
                let Some(c) = self.grid[idx(x, y)].color() else {
                    y += 1;
                    continue;
                };
                let mut e = y + 1;
                while e < ROWS && self.grid[idx(x, e)].color() == Some(c) {
                    e += 1;
                }
                if e - y >= 4 {
                    for k in y..e {
                        mark[idx(x, k)] = true;
                    }
                }
                y = e;
            }
        }
        let (mut clr, mut vir) = (0, 0);
        for (i, &m) in mark.iter().enumerate() {
            if m {
                if matches!(self.grid[i], Cell::Virus(_)) {
                    vir += 1;
                }
                self.grid[i] = Cell::Empty;
                clr += 1;
            }
        }
        (clr, vir)
    }

    fn settle(&mut self) {
        for x in 0..COLS {
            for y in (0..ROWS - 1).rev() {
                if let Cell::Pill(c) = self.grid[idx(x, y)] {
                    let mut ny = y;
                    while ny + 1 < ROWS && self.grid[idx(x, ny + 1)] == Cell::Empty {
                        ny += 1;
                    }
                    if ny > y {
                        self.grid[idx(x, ny)] = Cell::Pill(c);
                        self.grid[idx(x, y)] = Cell::Empty;
                    }
                }
            }
        }
    }

    fn check_clear(&mut self, aud: &mut Vec<u8>) -> bool {
        if self.grid.iter().any(|&c| matches!(c, Cell::Virus(_))) {
            return false;
        }
        self.score += 1_000;
        aud.push(AudioCue::Victory as u8);
        if self.stage < MAX_STAGE {
            self.load_stage(self.stage + 1);
            self.caption = "Chamber cleared! Advancing vial stage.";
        } else {
            self.won = true;
            self.caption = "All chambers sanitized! Summit Vial victory.";
        }
        true
    }

    fn lock_pill(&mut self, aud: &mut Vec<u8>) {
        self.grid[idx(self.pill.x, self.pill.y)] = Cell::Pill(self.pill.c0);
        if let Some((x2, y2)) = second_pos(self.pill.x, self.pill.y, self.pill.orient) {
            self.grid[idx(x2, y2)] = Cell::Pill(self.pill.c1);
        }
        let mut ch = 0u32;
        loop {
            let (clr, vir) = self.purge_runs();
            if clr == 0 {
                break;
            }
            ch += 1;
            self.score += (clr as u32 * 100 + vir as u32 * 200) * ch;
            aud.push(AudioCue::WaveClear as u8);
            self.settle();
        }
        if ch > 0 {
            self.chain = ch;
            self.caption = "Four-cell run purged!";
        }
        if !self.check_clear(aud) {
            self.spawn();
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
            self.grid = sn.grid;
            self.pill = sn.pill;
            self.aegis_t = 0.0;
            self.aegis_ready = true;
            self.undo_used = true;
            self.over = false;
            self.won = false;
            self.caption = "Fork-Undo restored vial checkpoint.";
            aud.push(AudioCue::Build as u8);
            return;
        }
        if self.won || self.over {
            return;
        }
        self.move_cd = (self.move_cd - dt).max(0.0);
        self.aegis_t = (self.aegis_t - dt).max(0.0);
        if (edges & IN_ACT_3) != 0 && self.aegis_ready {
            self.aegis_ready = false;
            self.aegis_t = 4.0;
            *pulse = 1.0;
            let mut cleared = 0u32;
            for y in (0..ROWS).rev() {
                for x in 0..COLS {
                    if cleared < 2 && matches!(self.grid[idx(x, y)], Cell::Virus(_)) {
                        self.grid[idx(x, y)] = Cell::Empty;
                        cleared += 1;
                    }
                }
            }
            self.score += cleared * 200;
            self.settle();
            self.check_clear(aud);
            self.caption = "Aegis Purge removed lowest viruses (4s slow fall).";
            aud.push(AudioCue::FireRail as u8);
        }
        if (edges & IN_ACT_SPACE) != 0 {
            let next = (self.pill.orient + 1) & 3;
            if self.can_fit(self.pill.x, self.pill.y, next) {
                self.pill.orient = next;
                aud.push(AudioCue::Upgrade as u8);
            }
        }
        if (edges & IN_ACT_LEFT) != 0 || ((inp.held & HELD_LEFT) != 0 && self.move_cd <= 0.0) {
            if let Some(nx) = self.pill.x.checked_sub(1)
                && self.can_fit(nx, self.pill.y, self.pill.orient)
            {
                self.pill.x = nx;
                self.move_cd = 0.11;
            }
        } else if ((edges & IN_ACT_RIGHT) != 0
            || ((inp.held & HELD_RIGHT) != 0 && self.move_cd <= 0.0))
            && self.can_fit(self.pill.x + 1, self.pill.y, self.pill.orient)
        {
            self.pill.x += 1;
            self.move_cd = 0.11;
        }
        if (inp.held & HELD_UP) != 0 {
            while self.can_fit(self.pill.x, self.pill.y + 1, self.pill.orient) {
                self.pill.y += 1;
            }
            self.lock_pill(aud);
            return;
        }
        let step = if (inp.held & HELD_DOWN) != 0 {
            0.06
        } else if self.aegis_t > 0.0 {
            0.90
        } else {
            0.52
        };
        self.fall_cd -= dt;
        if self.fall_cd <= 0.0 {
            self.fall_cd = step;
            if self.can_fit(self.pill.x, self.pill.y + 1, self.pill.orient) {
                self.pill.y += 1;
            } else {
                self.lock_pill(aud);
            }
        }
    }

    fn col(c: u8) -> [f32; 4] {
        match c % 3 {
            0 => [0.95, 0.35, 0.56, 1.0],
            1 => [0.22, 0.88, 0.96, 1.0],
            _ => [0.98, 0.78, 0.24, 1.0],
        }
    }

    pub fn render(&self, ctx: &mut DrawCtx<'_>) -> Result<HudOut, u32> {
        let m = Mat4::translate(0.0, 0.0, -0.45).matmul(Mat4::scale(
            COLS as f32 * TILE_S + 0.5,
            ROWS as f32 * TILE_S + 0.5,
            0.22,
        ));
        ctx.draw(
            MeshId::Tile,
            m,
            [0.06, 0.05, 0.08, 1.0],
            [0.2, 0.4, 0.0, 0.0],
        )?;
        for y in 0..ROWS {
            for x in 0..COLS {
                let (wx, wy) = xy(x, y);
                match self.grid[idx(x, y)] {
                    Cell::Empty => {}
                    Cell::Virus(c) => ctx.draw(
                        MeshId::Ring,
                        Mat4::translate(wx, wy, 0.2).matmul(Mat4::scale(0.38, 0.38, 0.38)),
                        Self::col(c),
                        [0.9, 0.22, 1.0, 0.0],
                    )?,
                    Cell::Pill(c) => ctx.draw(
                        MeshId::Tile,
                        Mat4::translate(wx, wy, 0.2).matmul(Mat4::scale(0.72, 0.72, 0.5)),
                        Self::col(c),
                        [0.85, 0.25, 0.6, 0.0],
                    )?,
                }
            }
        }
        let (x0, y0) = xy(self.pill.x, self.pill.y);
        ctx.draw(
            MeshId::Ball,
            Mat4::translate(x0, y0, 0.3).matmul(Mat4::scale(0.36, 0.36, 0.36)),
            Self::col(self.pill.c0),
            [0.92, 0.2, 1.1, 0.0],
        )?;
        if let Some((sx, sy)) = second_pos(self.pill.x, self.pill.y, self.pill.orient) {
            let (x1, y1) = xy(sx, sy);
            ctx.draw(
                MeshId::Ball,
                Mat4::translate(x1, y1, 0.3).matmul(Mat4::scale(0.36, 0.36, 0.36)),
                Self::col(self.pill.c1),
                [0.92, 0.2, 1.1, 0.0],
            )?;
        }
        let vir = self
            .grid
            .iter()
            .filter(|&&c| matches!(c, Cell::Virus(_)))
            .count();
        Ok(HudOut {
            m: [
                format!("{vir}"),
                format!("{}x", self.chain),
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
            } else if self.score >= 800 {
                "A"
            } else {
                "B"
            },
            caption: self.caption.to_owned(),
            won: self.won,
            over: self.over,
            overdrive: self.aegis_t > 0.0,
            summary: format!("Summit Vial | Viruses {vir} | Score {}", self.score),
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
    fn summit_vial_initializes_rotates_aegis_and_fork_undos() {
        let mut g = VialGame::new(20261230);
        let (mut aud, mut pulse) = (Vec::new(), 0.0);
        let orig = g.virus_count();
        assert!(orig >= 6);
        let mut rot = idle();
        rot.act = IN_ACT_SPACE;
        g.tick(rot, &mut aud, &mut pulse);
        assert_eq!(g.pill.orient, 1);
        let mut aegis = idle();
        aegis.act = IN_ACT_3;
        g.tick(aegis, &mut aud, &mut pulse);
        assert!(g.aegis_t > 0.0);
        assert!(g.virus_count() < orig);
        let mut undo = idle();
        undo.act = IN_ACT_U;
        g.tick(undo, &mut aud, &mut pulse);
        assert!(g.undo_used);
        assert_eq!(g.virus_count(), orig);
        assert_eq!(g.aegis_t, 0.0);
    }
}
