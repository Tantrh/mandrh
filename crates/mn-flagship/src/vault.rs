//! `Summit Vault` — 3D Match-3 Containment Puzzle for Mandrh OS.

use crate::math::{Mat4, Rng};
use crate::protocol::{
    AudioCue, IN_ACT_1, IN_ACT_2, IN_ACT_3, IN_ACT_LEFT, IN_ACT_RIGHT, IN_ACT_SPACE, IN_ACT_U,
    MeshId,
};
use crate::{DrawCtx, FrameInput, HudOut};

const N: usize = 6;
const TYPES: u8 = 5;

pub struct VaultGame {
    rng: Rng,
    grid: [[u8; N]; N],
    sealed: [[bool; N]; N],
    cx: usize,
    cy: usize,
    selected: Option<(usize, usize)>,
    moves: u8,
    score: u32,
    combo: u32,
    pub won: bool,
    pub over: bool,
    caption: String,
}

impl VaultGame {
    pub fn new(utc_day: u32) -> Self {
        let mut g = Self {
            rng: Rng::new(u64::from(utc_day).wrapping_mul(0xC2B2_AE35) ^ 0x5641_554C),
            grid: [[0; N]; N],
            sealed: [[false; N]; N],
            cx: 2,
            cy: 2,
            selected: None,
            moves: 24,
            score: 0,
            combo: 0,
            won: false,
            over: false,
            caption: "A/D col, 1/2 row, Space select/swap, 3 Row Purge, U Reshuffle!".to_owned(),
        };
        g.fill_no_matches();
        for (r, c) in [
            (1, 1),
            (1, 4),
            (2, 2),
            (2, 3),
            (3, 2),
            (3, 3),
            (4, 1),
            (4, 4),
        ] {
            g.sealed[r][c] = true;
        }
        g
    }

    fn fill_no_matches(&mut self) {
        for r in 0..N {
            for c in 0..N {
                let mut t = (self.rng.next_u64() % u64::from(TYPES)) as u8;
                for _ in 0..8 {
                    let h = c >= 2 && self.grid[r][c - 1] == t && self.grid[r][c - 2] == t;
                    let v = r >= 2 && self.grid[r - 1][c] == t && self.grid[r - 2][c] == t;
                    if !h && !v {
                        break;
                    }
                    t = (t + 1) % TYPES;
                }
                self.grid[r][c] = t;
            }
        }
    }

    fn seals_left(&self) -> usize {
        self.sealed
            .iter()
            .flat_map(|row| row.iter())
            .filter(|&&s| s)
            .count()
    }

    fn grade(&self) -> &'static str {
        if self.won && self.moves >= 8 {
            "S"
        } else if self.score >= 2_000 {
            "A"
        } else if self.score >= 1_000 {
            "B"
        } else {
            "C"
        }
    }

    fn clear_matches(&mut self, audio: &mut Vec<u8>) -> u32 {
        let mut total_cleared = 0u32;
        for chain in 0..4 {
            let mut mark = [[false; N]; N];
            for r in 0..N {
                for c in 0..(N - 2) {
                    let t = self.grid[r][c];
                    if t == self.grid[r][c + 1] && t == self.grid[r][c + 2] {
                        mark[r][c] = true;
                        mark[r][c + 1] = true;
                        mark[r][c + 2] = true;
                    }
                }
            }
            for r in 0..(N - 2) {
                for c in 0..N {
                    let t = self.grid[r][c];
                    if t == self.grid[r + 1][c] && t == self.grid[r + 2][c] {
                        mark[r][c] = true;
                        mark[r + 1][c] = true;
                        mark[r + 2][c] = true;
                    }
                }
            }
            let mut cleared = 0u32;
            for r in 0..N {
                for c in 0..N {
                    if mark[r][c] {
                        cleared += 1;
                        self.sealed[r][c] = false;
                        self.grid[r][c] = (self.rng.next_u64() % u64::from(TYPES)) as u8;
                    }
                }
            }
            if cleared == 0 {
                break;
            }
            self.combo = (chain + 1) as u32;
            total_cleared += cleared;
            self.score = self.score.saturating_add(cleared * 65 * self.combo);
            crate::push_cue(audio, AudioCue::FireSpire);
        }
        total_cleared
    }

    fn try_swap(&mut self, a: (usize, usize), b: (usize, usize), audio: &mut Vec<u8>) {
        let dist = a.0.abs_diff(b.0) + a.1.abs_diff(b.1);
        if dist != 1 {
            self.selected = Some(b);
            return;
        }
        let tmp = self.grid[a.0][a.1];
        self.grid[a.0][a.1] = self.grid[b.0][b.1];
        self.grid[b.0][b.1] = tmp;
        self.selected = None;
        self.moves = self.moves.saturating_sub(1);
        let cleared = self.clear_matches(audio);
        if cleared > 0 {
            self.caption = format!("Matched {cleared} crystals! ({}x combo)", self.combo);
        } else {
            // Undo non-matching swap, still counts as spent probe.
            let back = self.grid[a.0][a.1];
            self.grid[a.0][a.1] = self.grid[b.0][b.1];
            self.grid[b.0][b.1] = back;
            self.combo = 0;
            self.caption = "No match — try an adjacent swap!".to_owned();
            crate::push_cue(audio, AudioCue::CoreHit);
        }
        if self.seals_left() == 0 {
            self.won = true;
            self.over = true;
            crate::push_cue(audio, AudioCue::Victory);
            self.caption = format!(
                "VICTORY! Vault seals cleared — Grade {} ({} pts).",
                self.grade(),
                self.score
            );
        } else if self.moves == 0 {
            self.over = true;
            self.won = false;
            self.caption = "OUT OF MOVES — vault remains sealed.".to_owned();
        }
    }

    pub fn tick(&mut self, inp: FrameInput, audio: &mut Vec<u8>, pulse: &mut f32) {
        if self.over {
            return;
        }
        if (inp.direct_pad as usize) < 12 {
            self.cx = (inp.direct_pad as usize) % N;
        }
        if (inp.act & IN_ACT_LEFT) != 0 {
            self.cx = (self.cx + N - 1) % N;
        }
        if (inp.act & IN_ACT_RIGHT) != 0 {
            self.cx = (self.cx + 1) % N;
        }
        if (inp.act & IN_ACT_1) != 0 {
            self.cy = (self.cy + N - 1) % N;
        }
        if (inp.act & IN_ACT_2) != 0 {
            self.cy = (self.cy + 1) % N;
        }
        if (inp.act & IN_ACT_SPACE) != 0 {
            match self.selected {
                None => {
                    self.selected = Some((self.cy, self.cx));
                    self.caption = format!(
                        "Selected ({}, {}) — move adjacent + Space.",
                        self.cx, self.cy
                    );
                    crate::push_cue(audio, AudioCue::Build);
                }
                Some(prev) if prev == (self.cy, self.cx) => {
                    self.selected = None;
                }
                Some(prev) => {
                    self.try_swap(prev, (self.cy, self.cx), audio);
                    *pulse = 0.8;
                }
            }
        }
        if (inp.act & IN_ACT_3) != 0 && self.score >= 250 {
            self.score -= 250;
            for c in 0..N {
                self.sealed[self.cy][c] = false;
                self.grid[self.cy][c] = (self.rng.next_u64() % u64::from(TYPES)) as u8;
            }
            *pulse = 1.0;
            crate::push_cue(audio, AudioCue::WaveClear);
            self.caption = format!("Row {} purged (-250 pts)!", self.cy);
            if self.seals_left() == 0 {
                self.won = true;
                self.over = true;
            }
        }
        if (inp.act & IN_ACT_U) != 0 {
            self.fill_no_matches();
            self.selected = None;
            crate::push_cue(audio, AudioCue::Upgrade);
            self.caption = "Vault matrix reshuffled.".to_owned();
        }
    }

    fn gem_style(t: u8, cvd: bool) -> (MeshId, [f32; 4]) {
        match (t, cvd) {
            (0, false) => (MeshId::Enemy, [0.957, 0.447, 0.714, 1.0]),
            (0, true) => (MeshId::Enemy, [0.98, 0.58, 0.16, 1.0]),
            (1, _) => (MeshId::Ball, [0.49, 0.83, 0.99, 1.0]),
            (2, false) => (MeshId::Ring, [0.753, 0.518, 0.988, 1.0]),
            (2, true) => (MeshId::Ring, [0.95, 0.82, 0.25, 1.0]),
            (3, _) => (MeshId::TurretSpire, [0.34, 0.92, 0.78, 1.0]),
            _ => (MeshId::Core, [0.992, 0.643, 0.686, 1.0]),
        }
    }

    pub fn render(&self, ctx: &mut DrawCtx<'_>) -> Result<HudOut, u32> {
        let eye = [ctx.cam_angle.sin() * 4.0, 9.8, 10.6];
        ctx.clear([0.058, 0.062, 0.11])?;
        ctx.camera(eye, [0.0, 0.0, 0.0], 0.72)?;

        for r in 0..N {
            for c in 0..N {
                let x = (c as f32 - 2.5) * 1.45;
                let z = (r as f32 - 2.5) * 1.45;
                let is_cur = r == self.cy && c == self.cx;
                let is_sel = self.selected == Some((r, c));
                let tile_col = if is_sel {
                    [0.992, 0.643, 0.686, 1.0]
                } else if is_cur {
                    [0.49, 0.83, 0.99, 1.0]
                } else if self.sealed[r][c] {
                    [0.52, 0.18, 0.30, 1.0]
                } else {
                    [0.18, 0.21, 0.30, 1.0]
                };
                ctx.draw(
                    MeshId::Tile,
                    Mat4::translate(x, -0.1, z).matmul(Mat4::scale(1.25, 1.0, 1.25)),
                    tile_col,
                    [
                        if is_cur || is_sel { 0.95 } else { 0.3 },
                        if is_sel { 0.55 } else { 0.12 },
                        0.0,
                        0.0,
                    ],
                )?;
                let (mesh, gcol) = Self::gem_style(self.grid[r][c], ctx.cvd);
                let bob = if ctx.reduced {
                    0.5
                } else {
                    0.5 + (ctx.time_s * 2.5 + (r + c) as f32).sin() * 0.06
                };
                let sc = if is_sel { 1.15 } else { 0.82 };
                ctx.draw(
                    mesh,
                    Mat4::translate(x, bob, z)
                        .matmul(Mat4::rotate_y(if ctx.reduced {
                            0.0
                        } else {
                            ctx.time_s * 0.9
                        }))
                        .matmul(Mat4::scale(sc, sc, sc)),
                    gcol,
                    [0.95, 0.45, 0.0, 0.0],
                )?;
            }
        }
        let seals = self.seals_left();
        let grade = self.grade();
        Ok(HudOut {
            m: [
                self.moves.to_string(),
                seals.to_string(),
                self.score.to_string(),
                format!("{}x", self.combo),
                format!("{},{}", self.cx, self.cy),
                if self.selected.is_some() { "YES" } else { "NO" }.to_owned(),
                if self.score >= 250 { "READY" } else { "LOW" }.to_owned(),
            ],
            grade,
            caption: self.caption.clone(),
            won: self.won,
            over: self.over,
            overdrive: self.combo >= 2,
            summary: format!(
                "Summit Vault | Grade {grade} | Score {} | Seals {seals} | Moves {}",
                self.score, self.moves
            ),
        })
    }
}
