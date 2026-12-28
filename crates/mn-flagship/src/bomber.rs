//! `Summit Bomber` — 3D Neon Grid Bomber for Mandrh OS.

use crate::math::Mat4;
use crate::protocol::{
    AudioCue, HELD_DOWN, HELD_LEFT, HELD_RIGHT, HELD_UP, IN_ACT_3, IN_ACT_LEFT, IN_ACT_RIGHT,
    IN_ACT_SPACE, IN_ACT_U, MeshId,
};
use crate::{DrawCtx, FrameInput, HudOut};

const COLS: usize = 11;
const ROWS: usize = 9;
const CELLS: usize = COLS * ROWS;
const CELL_SIZE: f32 = 1.24;
const BOMB_FUSE_S: f32 = 2.1;
const FLAME_LIFE_S: f32 = 0.45;

#[repr(u8)]
#[derive(Clone, Copy, PartialEq, Eq)]
enum Cell {
    Empty = 0,
    Pillar = 1,
    Crate = 2,
}

#[derive(Clone, Copy)]
struct Bomb {
    r: usize,
    c: usize,
    fuse: f32,
    range: usize,
    pass_through: bool,
}

#[derive(Clone, Copy)]
struct Flame {
    r: usize,
    c: usize,
    ttl: f32,
}

#[derive(Clone, Copy)]
struct Drone {
    x: f32,
    z: f32,
    dir: u8,
    speed: f32,
}

#[derive(Clone, Copy)]
struct PowerUp {
    r: usize,
    c: usize,
    kind: u8,
}

#[derive(Clone, Copy)]
struct UndoSnap {
    grid: [Cell; CELLS],
    px: f32,
    pz: f32,
    score: u32,
    lives: u8,
    blast_range: usize,
    bomb_cap: usize,
}

fn cell_idx(r: usize, c: usize) -> usize {
    r * COLS + c
}

fn cell_world(r: usize, c: usize) -> [f32; 2] {
    [
        (c as f32 - (COLS as f32 - 1.0) * 0.5) * CELL_SIZE,
        (r as f32 - (ROWS as f32 - 1.0) * 0.5) * CELL_SIZE,
    ]
}

fn world_to_cell(x: f32, z: f32) -> (usize, usize) {
    let c = ((x / CELL_SIZE) + (COLS as f32 - 1.0) * 0.5)
        .round()
        .clamp(0.0, (COLS - 1) as f32) as usize;
    let r = ((z / CELL_SIZE) + (ROWS as f32 - 1.0) * 0.5)
        .round()
        .clamp(0.0, (ROWS - 1) as f32) as usize;
    (r, c)
}

fn dir_vec(dir: u8) -> (f32, f32) {
    match dir {
        0 => (1.0, 0.0),
        1 => (-1.0, 0.0),
        2 => (0.0, 1.0),
        _ => (0.0, -1.0),
    }
}

pub struct BomberGame {
    sector: u8,
    grid: [Cell; CELLS],
    px: f32,
    pz: f32,
    bombs: Vec<Bomb>,
    flames: Vec<Flame>,
    drones: Vec<Drone>,
    powers: Vec<PowerUp>,
    portal_open: bool,
    score: u32,
    lives: u8,
    bomb_cap: usize,
    blast_range: usize,
    aegis_t: f32,
    aegis_cd: f32,
    shield_t: f32,
    undo_used: bool,
    snap: UndoSnap,
    rng: u64,
    won: bool,
    over: bool,
    caption: String,
}

impl BomberGame {
    pub fn new(utc_day: u32) -> Self {
        let mut g = Self {
            sector: 1,
            grid: [Cell::Empty; CELLS],
            px: 0.0,
            pz: 0.0,
            bombs: Vec::with_capacity(6),
            flames: Vec::with_capacity(48),
            drones: Vec::with_capacity(6),
            powers: Vec::with_capacity(8),
            portal_open: false,
            score: 0,
            lives: 3,
            bomb_cap: 1,
            blast_range: 2,
            aegis_t: 0.0,
            aegis_cd: 0.0,
            shield_t: 0.0,
            undo_used: false,
            snap: UndoSnap {
                grid: [Cell::Empty; CELLS],
                px: 0.0,
                pz: 0.0,
                score: 0,
                lives: 3,
                blast_range: 2,
                bomb_cap: 1,
            },
            rng: u64::from(utc_day).wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ 0x424F_4D42,
            won: false,
            over: false,
            caption: "WASD move, Space drops bomb, 3 Aegis Shield, U Fork-Undo.".to_owned(),
        };
        g.load_sector(1);
        g
    }

    fn next_u32(&mut self) -> u32 {
        self.rng = self.rng.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.rng;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        ((z ^ (z >> 31)) >> 32) as u32
    }

    fn load_sector(&mut self, sector: u8) {
        self.sector = sector;
        self.grid = [Cell::Empty; CELLS];
        self.bombs.clear();
        self.flames.clear();
        self.drones.clear();
        self.powers.clear();
        self.portal_open = false;
        let pct = 50 + u32::from(sector - 1) * 6;
        for r in 0..ROWS {
            for c in 0..COLS {
                if r % 2 == 1 && c % 2 == 1 {
                    self.grid[cell_idx(r, c)] = Cell::Pillar;
                } else {
                    let safe = (r <= 1 && c <= 1) || (r >= ROWS - 2 && c >= COLS - 2);
                    if !safe && (self.next_u32() % 100) < pct {
                        self.grid[cell_idx(r, c)] = Cell::Crate;
                    }
                }
            }
        }
        let spots = [
            (0, COLS - 1),
            (ROWS - 1, 0),
            (ROWS - 1, COLS - 1),
            (4, 6),
            (2, 8),
        ];
        let cnt = (2 + usize::from(sector)).min(spots.len());
        for (i, &(r, c)) in spots.iter().take(cnt).enumerate() {
            self.grid[cell_idx(r, c)] = Cell::Empty;
            if c > 0 && self.grid[cell_idx(r, c - 1)] != Cell::Pillar {
                self.grid[cell_idx(r, c - 1)] = Cell::Empty;
            }
            let w = cell_world(r, c);
            self.drones.push(Drone {
                x: w[0],
                z: w[1],
                dir: ((i + usize::from(sector)) % 4) as u8,
                speed: 2.1 + f32::from(sector - 1) * 0.35,
            });
        }
        let sp = cell_world(0, 0);
        self.px = sp[0];
        self.pz = sp[1];
        self.save_snap();
    }

    fn save_snap(&mut self) {
        self.snap = UndoSnap {
            grid: self.grid,
            px: self.px,
            pz: self.pz,
            score: self.score,
            lives: self.lives,
            blast_range: self.blast_range,
            bomb_cap: self.bomb_cap,
        };
    }

    fn solid(&self, x: f32, z: f32, ignore_pass: bool) -> bool {
        let hw = (COLS as f32) * CELL_SIZE * 0.5 - 0.36;
        let hh = (ROWS as f32) * CELL_SIZE * 0.5 - 0.36;
        if x.abs() > hw || z.abs() > hh {
            return true;
        }
        let (r, c) = world_to_cell(x, z);
        if self.grid[cell_idx(r, c)] != Cell::Empty {
            return true;
        }
        self.bombs
            .iter()
            .any(|b| b.r == r && b.c == c && !(ignore_pass && b.pass_through))
    }

    fn cell_blocked(&self, r: isize, c: isize) -> bool {
        if r < 0 || c < 0 || r >= ROWS as isize || c >= COLS as isize {
            return true;
        }
        let (ru, cu) = (r as usize, c as usize);
        self.grid[cell_idx(ru, cu)] != Cell::Empty
            || self.bombs.iter().any(|b| b.r == ru && b.c == cu)
    }

    fn hurt(&mut self, aud: &mut Vec<u8>, pulse: &mut f32) {
        if self.shield_t > 0.0 || self.won || self.over {
            return;
        }
        self.lives = self.lives.saturating_sub(1);
        self.shield_t = 2.0;
        *pulse = 1.0;
        if self.lives == 0 {
            self.over = true;
            self.caption = "Out of lives! Press R to restart.".to_owned();
        } else {
            let sp = cell_world(0, 0);
            self.px = sp[0];
            self.pz = sp[1];
            self.caption = "Hull hit! Spawn shield active.".to_owned();
        }
        aud.push(AudioCue::CoreHit as u8);
    }

    fn add_flame(&mut self, r: usize, c: usize, q: &mut Vec<Bomb>) {
        if let Some(i) = self.bombs.iter().position(|b| b.r == r && b.c == c) {
            q.push(self.bombs.remove(i));
        }
        if let Some(f) = self.flames.iter_mut().find(|f| f.r == r && f.c == c) {
            f.ttl = FLAME_LIFE_S;
        } else {
            self.flames.push(Flame {
                r,
                c,
                ttl: FLAME_LIFE_S,
            });
        }
    }

    fn detonate(&mut self, mut q: Vec<Bomb>, aud: &mut Vec<u8>, pulse: &mut f32) {
        let mut head = 0usize;
        while head < q.len() {
            let b = q[head];
            head += 1;
            *pulse = 0.85;
            self.add_flame(b.r, b.c, &mut q);
            for (dr, dc) in [(1_isize, 0_isize), (-1, 0), (0, 1), (0, -1)] {
                for step in 1..=b.range {
                    let nr = b.r as isize + dr * step as isize;
                    let nc = b.c as isize + dc * step as isize;
                    if nr < 0 || nc < 0 || nr >= ROWS as isize || nc >= COLS as isize {
                        break;
                    }
                    let (ru, cu) = (nr as usize, nc as usize);
                    let idx = cell_idx(ru, cu);
                    if self.grid[idx] == Cell::Pillar {
                        break;
                    }
                    self.add_flame(ru, cu, &mut q);
                    if self.grid[idx] == Cell::Crate {
                        self.grid[idx] = Cell::Empty;
                        self.score += 25;
                        if (self.next_u32() % 100) < 35 && self.powers.len() < 6 {
                            let kind = (self.next_u32() % 2) as u8;
                            self.powers.push(PowerUp { r: ru, c: cu, kind });
                        }
                        break;
                    }
                }
            }
        }
        aud.push(AudioCue::FireRail as u8);
    }

    pub fn tick(&mut self, inp: FrameInput, aud: &mut Vec<u8>, pulse: &mut f32) {
        if self.won || self.over {
            return;
        }
        let dt = inp.dt.clamp(0.0, 0.05);
        self.aegis_t = (self.aegis_t - dt).max(0.0);
        self.aegis_cd = (self.aegis_cd - dt).max(0.0);
        self.shield_t = (self.shield_t - dt).max(0.0);

        if (inp.act & IN_ACT_U) != 0 && !self.undo_used {
            self.undo_used = true;
            self.grid = self.snap.grid;
            self.px = self.snap.px;
            self.pz = self.snap.pz;
            self.score = self.snap.score;
            self.lives = self.snap.lives;
            self.blast_range = self.snap.blast_range;
            self.bomb_cap = self.snap.bomb_cap;
            self.bombs.clear();
            self.flames.clear();
            self.caption = "Fork-Undo restored sector checkpoint.".to_owned();
            aud.push(AudioCue::Upgrade as u8);
            return;
        }
        if (inp.act & IN_ACT_3) != 0 && self.aegis_cd <= 0.0 {
            self.aegis_t = 3.5;
            self.aegis_cd = 10.0;
            self.caption = "Aegis Blast Shield active (3.5s)!".to_owned();
            aud.push(AudioCue::Build as u8);
        }

        let mut mx = 0.0_f32;
        let mut mz = 0.0_f32;
        if (inp.held & HELD_RIGHT) != 0 || (inp.act & IN_ACT_RIGHT) != 0 {
            mx += 1.0;
        }
        if (inp.held & HELD_LEFT) != 0 || (inp.act & IN_ACT_LEFT) != 0 {
            mx -= 1.0;
        }
        if (inp.held & HELD_DOWN) != 0 {
            mz += 1.0;
        }
        if (inp.held & HELD_UP) != 0 {
            mz -= 1.0;
        }
        if mx != 0.0 || mz != 0.0 {
            let l = mx.hypot(mz);
            let spd = 4.3;
            let nx = self.px + (mx / l) * spd * dt;
            let nz = self.pz + (mz / l) * spd * dt;
            if !self.solid(nx, self.pz, true) {
                self.px = nx;
            }
            if !self.solid(self.px, nz, true) {
                self.pz = nz;
            }
        }
        let (pr, pc) = world_to_cell(self.px, self.pz);
        for b in &mut self.bombs {
            if b.pass_through && (b.r != pr || b.c != pc) {
                b.pass_through = false;
            }
        }
        if (inp.act & IN_ACT_SPACE) != 0
            && self.bombs.len() < self.bomb_cap
            && !self.bombs.iter().any(|b| b.r == pr && b.c == pc)
        {
            self.bombs.push(Bomb {
                r: pr,
                c: pc,
                fuse: BOMB_FUSE_S,
                range: self.blast_range,
                pass_through: true,
            });
            aud.push(AudioCue::FireSpire as u8);
        }
        self.flames.retain_mut(|f| {
            f.ttl -= dt;
            f.ttl > 0.0
        });
        let bombs = core::mem::take(&mut self.bombs);
        let mut ready = Vec::new();
        for mut b in bombs {
            b.fuse -= dt;
            if b.fuse <= 0.0 {
                ready.push(b);
            } else {
                self.bombs.push(b);
            }
        }
        if !ready.is_empty() {
            self.detonate(ready, aud, pulse);
        }

        let drones = core::mem::take(&mut self.drones);
        let mut next_d = Vec::with_capacity(drones.len());
        for mut d in drones {
            let (vx, vz) = dir_vec(d.dir);
            let nx = d.x + vx * d.speed * dt;
            let nz = d.z + vz * d.speed * dt;
            if self.solid(nx + vx * 0.34, nz + vz * 0.34, false) {
                let (r, c) = world_to_cell(d.x, d.z);
                let mut opts = [0u8; 4];
                let mut cnt = 0usize;
                for (dr, dc, dd) in [(0, 1, 0u8), (0, -1, 1), (1, 0, 2), (-1, 0, 3)] {
                    if !self.cell_blocked(r as isize + dr, c as isize + dc) {
                        opts[cnt] = dd;
                        cnt += 1;
                    }
                }
                d.dir = if cnt > 0 {
                    opts[(self.next_u32() as usize) % cnt]
                } else {
                    d.dir ^ 1
                };
            } else {
                d.x = nx;
                d.z = nz;
            }
            let (dr, dc) = world_to_cell(d.x, d.z);
            if self.flames.iter().any(|f| f.r == dr && f.c == dc) {
                self.score += 200;
                aud.push(AudioCue::WaveClear as u8);
            } else {
                if (d.x - self.px).hypot(d.z - self.pz) < 0.68 {
                    self.hurt(aud, pulse);
                }
                next_d.push(d);
            }
        }
        self.drones = next_d;

        let (pr, pc) = world_to_cell(self.px, self.pz);
        if self.aegis_t <= 0.0 && self.flames.iter().any(|f| f.r == pr && f.c == pc) {
            self.hurt(aud, pulse);
        }
        if let Some(i) = self.powers.iter().position(|p| p.r == pr && p.c == pc) {
            let p = self.powers.remove(i);
            if p.kind == 0 {
                self.blast_range = (self.blast_range + 1).min(5);
            } else {
                self.bomb_cap = (self.bomb_cap + 1).min(4);
            }
            self.score += 100;
            aud.push(AudioCue::Upgrade as u8);
        }
        if self.drones.is_empty() && !self.portal_open {
            self.portal_open = true;
            self.score += 300;
            self.caption = "Sector clear! Reach the exit portal.".to_owned();
            aud.push(AudioCue::WaveClear as u8);
        }
        if self.portal_open && pr == ROWS - 1 && pc == COLS - 1 {
            if self.sector >= 3 {
                self.won = true;
                self.score += 1_000;
                self.caption = "Victory! All 3 sectors cleared.".to_owned();
                aud.push(AudioCue::Victory as u8);
            } else {
                self.score += 500;
                self.load_sector(self.sector + 1);
                aud.push(AudioCue::WaveClear as u8);
            }
        }
    }

    pub fn render(&self, ctx: &mut DrawCtx<'_>) -> Result<HudOut, u32> {
        let eye = [
            ctx.cam_angle.sin() * 4.2,
            12.8,
            11.4 + ctx.cam_angle.cos() * 1.2,
        ];
        ctx.camera(eye, [0.0, 0.2, 0.4], 0.62)?;
        ctx.draw_solid(
            MeshId::Tile,
            Mat4::translate(0.0, -0.34, 0.0).matmul(Mat4::scale(14.8, 0.45, 12.2)),
            [0.06, 0.08, 0.12, 1.0],
            [0.10, 0.04, 0.20, 0.0],
        )?;
        for r in 0..ROWS {
            for c in 0..COLS {
                let w = cell_world(r, c);
                match self.grid[cell_idx(r, c)] {
                    Cell::Pillar => {
                        ctx.draw_solid(
                            MeshId::Tile,
                            Mat4::translate(w[0], 0.48, w[1]).matmul(Mat4::scale(1.0, 1.1, 1.0)),
                            [0.32, 0.40, 0.54, 1.0],
                            [0.75, 0.25, 0.65, 0.0],
                        )?;
                    }
                    Cell::Crate => {
                        ctx.draw_solid(
                            MeshId::Core,
                            Mat4::translate(w[0], 0.38, w[1]).matmul(Mat4::scale(0.82, 0.82, 0.82)),
                            [0.98, 0.62, 0.18, 1.0],
                            [0.65, 0.22, 0.55, 0.0],
                        )?;
                    }
                    Cell::Empty => {}
                }
            }
        }
        if self.portal_open {
            let pw = cell_world(ROWS - 1, COLS - 1);
            ctx.draw_solid(
                MeshId::Ring,
                Mat4::translate(pw[0], 0.26, pw[1]).matmul(Mat4::scale(0.9, 0.2, 0.9)),
                [0.22, 0.96, 0.62, 1.0],
                [0.95, 0.30, 0.90, 0.0],
            )?;
        }
        for p in &self.powers {
            let pw = cell_world(p.r, p.c);
            ctx.draw_solid(
                MeshId::Core,
                Mat4::translate(pw[0], 0.42, pw[1]).matmul(Mat4::scale(0.36, 0.36, 0.36)),
                [0.22, 0.96, 0.62, 1.0],
                [0.95, 0.30, 0.90, 0.0],
            )?;
        }
        for b in &self.bombs {
            let bw = cell_world(b.r, b.c);
            ctx.draw(
                MeshId::Ball,
                Mat4::translate(bw[0], 0.38, bw[1]).matmul(Mat4::scale(0.42, 0.42, 0.42)),
                [0.98, 0.56, 0.16, 1.0],
                [0.95, 0.30, 0.90, 0.0],
            )?;
        }
        for f in &self.flames {
            let fw = cell_world(f.r, f.c);
            ctx.draw_solid(
                MeshId::Beam,
                Mat4::translate(fw[0], 0.34, fw[1]).matmul(Mat4::scale(0.88, 0.60, 0.88)),
                [1.0, 0.42, 0.16, 1.0],
                [0.98, 0.35, 0.95, 0.0],
            )?;
        }
        for d in &self.drones {
            ctx.draw_solid(
                MeshId::Enemy,
                Mat4::translate(d.x, 0.48, d.z).matmul(Mat4::scale(0.46, 0.46, 0.46)),
                [0.99, 0.30, 0.36, 1.0],
                [0.95, 0.30, 0.90, 0.0],
            )?;
        }
        ctx.draw(
            MeshId::Craft,
            Mat4::translate(self.px, 0.46, self.pz).matmul(Mat4::scale(0.56, 0.56, 0.56)),
            if self.shield_t > 0.0 {
                [0.98, 0.65, 0.18, 1.0]
            } else {
                [0.49, 0.83, 0.99, 1.0]
            },
            [0.92, 0.28, 0.85, 0.0],
        )?;
        if self.aegis_t > 0.0 {
            ctx.draw_solid(
                MeshId::Ring,
                Mat4::translate(self.px, 0.44, self.pz).matmul(Mat4::scale(0.95, 0.16, 0.95)),
                [0.32, 0.92, 1.0, 1.0],
                [0.95, 0.30, 0.90, 0.0],
            )?;
        }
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
                self.drones.len().to_string(),
                self.lives.to_string(),
                self.score.to_string(),
                format!("S{}", self.sector),
                if self.aegis_cd <= 0.0 { "READY" } else { "CD" }.to_owned(),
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
                "Summit Bomber | Drones {} | Lives {} | Score {}",
                self.drones.len(),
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
    fn bomber_drop_aegis_and_fork_undo_work() {
        let mut g = BomberGame::new(20261229);
        let mut aud = Vec::new();
        let mut pulse = 0.0;
        let mut inp = idle();
        inp.act = IN_ACT_SPACE | IN_ACT_3;
        g.tick(inp, &mut aud, &mut pulse);
        assert_eq!(g.bombs.len(), 1);
        assert!(g.aegis_t > 0.0);
        let mut undo = idle();
        undo.act = IN_ACT_U;
        g.tick(undo, &mut aud, &mut pulse);
        assert!(g.undo_used);
        assert!(g.bombs.is_empty());
    }
}
