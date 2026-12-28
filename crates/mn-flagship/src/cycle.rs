//! `Summit Cycle` — 3D Neon Light-Cycles Arena for Mandrh OS.

use crate::math::Mat4;
use crate::protocol::{
    AudioCue, IN_ACT_1, IN_ACT_2, IN_ACT_3, IN_ACT_LEFT, IN_ACT_RIGHT, IN_ACT_SPACE, IN_ACT_U,
    MeshId,
};
use crate::{DrawCtx, FrameInput, HudOut};

const GRID: usize = 32;
const CELLS: usize = GRID * GRID;
const CELL: f32 = 0.56;
const HALF: f32 = (GRID as f32) * 0.5;
const DIRS: [(i32, i32); 4] = [(0, -1), (1, 0), (0, 1), (-1, 0)];

#[derive(Clone, Copy)]
struct Unit {
    x: i32,
    z: i32,
    dir: u8,
    alive: bool,
    turn_q: i8,
}

impl Unit {
    const fn new(x: i32, z: i32, dir: u8) -> Self {
        Self {
            x,
            z,
            dir,
            alive: true,
            turn_q: 0,
        }
    }
}

#[derive(Clone)]
struct UndoSnap {
    grid: [u8; CELLS],
    units: [Unit; 4],
    lives: u8,
    score: u32,
}

pub struct CycleGame {
    grid: [u8; CELLS],
    units: [Unit; 4],
    lives: u8,
    score: u32,
    sector: u8,
    step_acc: f32,
    turbo: bool,
    jump_cd: f32,
    rng: u64,
    undo_used: bool,
    snap: Option<UndoSnap>,
    won: bool,
    over: bool,
    caption: String,
}

impl CycleGame {
    pub fn new(utc_day: u32) -> Self {
        let mut g = Self {
            grid: [0; CELLS],
            units: [Unit::new(16, 26, 0); 4],
            lives: 3,
            score: 0,
            sector: 1,
            step_acc: 0.0,
            turbo: false,
            jump_cd: 0.0,
            rng: (u64::from(utc_day) ^ 0x4359_434C_4D4E) | 1,
            undo_used: false,
            snap: None,
            won: false,
            over: false,
            caption: "A/D steer 90 deg, Space Ribbon Jump, 1/2 Turbo, U/3 Fork-Undo.".to_owned(),
        };
        g.reset_round();
        g.snap = Some(UndoSnap {
            grid: g.grid,
            units: g.units,
            lives: g.lives,
            score: g.score,
        });
        g
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.rng;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.rng = x;
        x
    }

    fn reset_round(&mut self) {
        self.grid = [0; CELLS];
        self.step_acc = 0.0;
        self.jump_cd = 0.0;
        self.units = [
            Unit::new(16, 26, 0),
            Unit::new(16, 5, 2),
            Unit::new(5, 16, 1),
            Unit::new(26, 16, 3),
        ];
        for (i, u) in self.units.iter().enumerate() {
            self.grid[Self::idx(u.x, u.z)] = (i + 1) as u8;
        }
    }

    fn idx(x: i32, z: i32) -> usize {
        (z as usize) * GRID + (x as usize)
    }

    fn in_bounds(x: i32, z: i32) -> bool {
        (0..GRID as i32).contains(&x) && (0..GRID as i32).contains(&z)
    }

    fn blocked(&self, x: i32, z: i32) -> bool {
        !Self::in_bounds(x, z) || self.grid[Self::idx(x, z)] != 0
    }

    fn world_xz(x: f32, z: f32) -> (f32, f32) {
        ((x - HALF + 0.5) * CELL, (z - HALF + 0.5) * CELL)
    }

    fn lookahead(&self, x: i32, z: i32, dir: u8) -> i32 {
        let (dx, dz) = DIRS[usize::from(dir)];
        let mut d = 0;
        for s in 1..=6 {
            if self.blocked(x + dx * s, z + dz * s) {
                break;
            }
            d += 1;
        }
        d
    }

    fn alive_rivals(&self) -> usize {
        self.units[1..].iter().filter(|u| u.alive).count()
    }

    pub fn score(&self) -> u32 {
        self.score
    }

    pub fn player_dir(&self) -> u8 {
        self.units[0].dir
    }

    fn step_sim(&mut self, aud: &mut Vec<u8>, pulse: &mut f32) {
        if self.units[0].turn_q != 0 {
            self.units[0].dir =
                (self.units[0].dir as i8 + self.units[0].turn_q).rem_euclid(4) as u8;
            self.units[0].turn_q = 0;
        }
        for i in 1..4 {
            if !self.units[i].alive {
                continue;
            }
            let u = self.units[i];
            let cands = [u.dir, (u.dir + 1) % 4, (u.dir + 3) % 4];
            let mut best = u.dir;
            let mut best_sc = -1i32;
            for d in cands {
                let clr = self.lookahead(u.x, u.z, d);
                let bias = if d == u.dir { 1 } else { 0 };
                let jit = if clr >= 3 && (self.next_u64() & 15) == 0 {
                    2
                } else {
                    0
                };
                let sc = clr * 4 + bias + jit;
                if sc > best_sc {
                    best_sc = sc;
                    best = d;
                }
            }
            self.units[i].dir = best;
        }

        let mut crashed = [false; 4];
        let mut tgt = [(0i32, 0i32); 4];
        for (i, u) in self.units.iter().enumerate() {
            if !u.alive {
                continue;
            }
            let (dx, dz) = DIRS[usize::from(u.dir)];
            let (nx, nz) = (u.x + dx, u.z + dz);
            tgt[i] = (nx, nz);
            if self.blocked(nx, nz) {
                crashed[i] = true;
            }
        }
        for i in 0..4 {
            if !self.units[i].alive || crashed[i] {
                continue;
            }
            for j in (i + 1)..4 {
                if self.units[j].alive && !crashed[j] && tgt[i] == tgt[j] {
                    crashed[i] = true;
                    crashed[j] = true;
                }
            }
        }
        for i in 0..4 {
            if !self.units[i].alive {
                continue;
            }
            if crashed[i] {
                self.units[i].alive = false;
                *pulse = 0.85;
                if i == 0 {
                    self.snap = Some(UndoSnap {
                        grid: self.grid,
                        units: self.units,
                        lives: self.lives,
                        score: self.score,
                    });
                    self.lives = self.lives.saturating_sub(1);
                    aud.push(AudioCue::CoreHit as u8);
                    if self.lives == 0 {
                        self.over = true;
                        self.caption = "Derezzed! Press R to restart.".to_owned();
                    } else {
                        self.caption = "Ribbon impact! Sector resetting.".to_owned();
                        self.reset_round();
                    }
                    return;
                }
                self.score += 150;
                aud.push(AudioCue::WaveClear as u8);
            } else {
                let (nx, nz) = tgt[i];
                self.units[i].x = nx;
                self.units[i].z = nz;
                self.grid[Self::idx(nx, nz)] = (i + 1) as u8;
                if i == 0 {
                    self.score += if self.turbo { 8 } else { 4 };
                }
            }
        }
        if self.alive_rivals() == 0 {
            self.score += 300;
            aud.push(AudioCue::Victory as u8);
            if self.sector >= 3 {
                self.won = true;
                self.caption = "Alpine Grid champion! Press R to replay.".to_owned();
            } else {
                self.sector += 1;
                self.caption = "Sector cleared! Rival speed increased.".to_owned();
                self.reset_round();
            }
        }
    }

    pub fn tick(&mut self, inp: FrameInput, aud: &mut Vec<u8>, pulse: &mut f32) {
        if self.won || self.over {
            return;
        }
        let dt = inp.dt.min(0.05);
        self.jump_cd = (self.jump_cd - dt).max(0.0);

        if (inp.act & IN_ACT_LEFT) != 0 {
            self.units[0].turn_q = -1;
            aud.push(AudioCue::Build as u8);
        } else if (inp.act & IN_ACT_RIGHT) != 0 {
            self.units[0].turn_q = 1;
            aud.push(AudioCue::Build as u8);
        }
        self.turbo =
            (inp.act & (IN_ACT_1 | IN_ACT_2)) != 0 || (inp.held & crate::protocol::HELD_UP) != 0;
        if (inp.act & IN_ACT_SPACE) != 0 && self.jump_cd <= 0.0 && self.units[0].alive {
            let u = self.units[0];
            let (dx, dz) = DIRS[usize::from(u.dir)];
            let (nx, nz) = (u.x + dx * 2, u.z + dz * 2);
            if Self::in_bounds(nx, nz) && self.grid[Self::idx(nx, nz)] == 0 {
                self.units[0].x = nx;
                self.units[0].z = nz;
                self.grid[Self::idx(nx, nz)] = 1;
                self.jump_cd = 2.4;
                self.score += 35;
                *pulse = 0.8;
                self.caption = "Ribbon Jump cleared light-ribbon!".to_owned();
                aud.push(AudioCue::Upgrade as u8);
            }
        }
        if (inp.act & (IN_ACT_U | IN_ACT_3)) != 0
            && !self.undo_used
            && let Some(s) = self.snap.clone()
        {
            self.grid = s.grid;
            self.units = s.units;
            self.lives = s.lives;
            self.score = s.score;
            self.undo_used = true;
            *pulse = 0.9;
            self.caption = "Fork-Undo restored last safe checkpoint.".to_owned();
            aud.push(AudioCue::Upgrade as u8);
        }

        let hz = 8.0 + f32::from(self.sector - 1) * 1.4;
        let step_s = 1.0 / (if self.turbo { hz * 1.55 } else { hz });
        self.step_acc += dt;
        while self.step_acc >= step_s && !self.won && !self.over {
            self.step_acc -= step_s;
            self.step_sim(aud, pulse);
        }
    }

    pub fn render(&self, ctx: &mut DrawCtx<'_>) -> Result<HudOut, u32> {
        let (px, pz) = Self::world_xz(self.units[0].x as f32, self.units[0].z as f32);
        let eye = [
            px * 0.45 + ctx.cam_angle.sin() * 6.0,
            11.4,
            (pz + 9.2).clamp(-4.0, 15.0) + ctx.cam_angle.cos() * 2.0,
        ];
        ctx.camera(eye, [px * 0.5, 0.2, pz], 0.70)?;
        let span = (GRID as f32) * CELL;
        ctx.draw_solid(
            MeshId::Tile,
            Mat4::translate(0.0, -0.14, 0.0).matmul(Mat4::scale(span + 0.6, 0.14, span + 0.6)),
            [0.08, 0.09, 0.15, 1.0],
            [0.30, 0.04, 0.22, 0.0],
        )?;
        let pal = [
            [0.49, 0.83, 0.99, 1.0],
            [0.99, 0.34, 0.32, 1.0],
            [0.99, 0.80, 0.20, 1.0],
            [0.82, 0.42, 0.98, 1.0],
        ];
        for z in 0..GRID {
            for x in 0..GRID {
                let owner = self.grid[z * GRID + x];
                if owner == 0 {
                    continue;
                }
                let (wx, wz) = Self::world_xz(x as f32, z as f32);
                ctx.draw_solid(
                    MeshId::Tile,
                    Mat4::translate(wx, 0.22, wz).matmul(Mat4::scale(
                        CELL * 0.88,
                        0.42,
                        CELL * 0.88,
                    )),
                    pal[(owner - 1) as usize],
                    [0.85, 0.12, 0.65, 0.0],
                )?;
            }
        }
        for (i, u) in self.units.iter().enumerate() {
            if !u.alive {
                continue;
            }
            let (wx, wz) = Self::world_xz(u.x as f32, u.z as f32);
            ctx.draw(
                MeshId::Craft,
                Mat4::translate(wx, 0.34, wz).matmul(Mat4::scale(0.46, 0.46, 0.62)),
                pal[i],
                [0.90, 0.35, 0.85, 0.0],
            )?;
        }
        let grade = if self.won {
            "S"
        } else if self.score >= 600 {
            "A"
        } else if self.score >= 250 {
            "B"
        } else {
            "C"
        };
        Ok(HudOut {
            m: [
                self.alive_rivals().to_string(),
                self.lives.to_string(),
                self.score.to_string(),
                format!("S{}", self.sector),
                if self.jump_cd <= 0.0 { "READY" } else { "CD" }.to_owned(),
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
            overdrive: self.turbo,
            summary: format!(
                "Summit Cycle | Rivals {} | Lives {} | Score {}",
                self.alive_rivals(),
                self.lives,
                self.score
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
    fn steer_turbo_and_ribbon_jump_work() {
        let mut g = CycleGame::new(20261228);
        let mut aud = Vec::new();
        let mut pulse = 0.0;
        let mut inp = idle();
        inp.act = IN_ACT_RIGHT | IN_ACT_1;
        g.tick(inp, &mut aud, &mut pulse);
        for _ in 0..10 {
            let mut t = idle();
            t.act = IN_ACT_1;
            g.tick(t, &mut aud, &mut pulse);
        }
        assert_eq!(g.player_dir(), 1);
        let s0 = g.score();
        assert!(s0 > 0);
        let mut jmp = idle();
        jmp.act = IN_ACT_SPACE;
        g.tick(jmp, &mut aud, &mut pulse);
        assert!(g.score() >= s0 + 35);
    }
}
