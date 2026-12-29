//! `Summit Viper` — 3D Neon Fungal Viper / Centipede Shooter for Mandrh OS.

use crate::math::Mat4;
use crate::protocol::{
    AudioCue, HELD_DOWN, HELD_LEFT, HELD_RIGHT, HELD_SPACE, HELD_UP, IN_ACT_3, IN_ACT_LEFT,
    IN_ACT_RIGHT, IN_ACT_SPACE, IN_ACT_U, MeshId,
};
use crate::{DrawCtx, FrameInput, HudOut};

const COLS: usize = 15;
const ROWS: usize = 16;
const PLAYER_MIN_ROW: usize = 12;
const HALF_W: f32 = 7.5;
const Z_TOP: f32 = -8.0;
const MAX_SECTOR: u8 = 3;
const MAX_BOLTS: usize = 10;

#[inline]
fn col_x(col: usize) -> f32 {
    -HALF_W + (col as f32 + 0.5)
}

#[inline]
fn row_z(row: usize) -> f32 {
    Z_TOP + (row as f32 + 0.5)
}

#[inline]
fn x_to_col(x: f32) -> usize {
    let raw = (x + HALF_W).floor() as i32;
    raw.clamp(0, (COLS - 1) as i32) as usize
}

#[inline]
fn z_to_row(z: f32) -> usize {
    let raw = (z - Z_TOP).floor() as i32;
    raw.clamp(0, (ROWS - 1) as i32) as usize
}

#[derive(Clone, Copy)]
struct Crystal {
    col: usize,
    row: usize,
    hp: u8,
    poisoned: bool,
}

#[derive(Clone, Copy)]
struct ViperSeg {
    col: usize,
    row: usize,
    prev_col: usize,
    prev_row: usize,
    dir: i32,
    is_head: bool,
    poison_dive: bool,
}

#[derive(Clone, Copy)]
struct Bolt {
    x: f32,
    z: f32,
}

#[derive(Clone, Copy)]
struct Spider {
    active: bool,
    x: f32,
    z: f32,
    vx: f32,
    vz: f32,
    turn_t: f32,
}

#[derive(Clone)]
struct Checkpoint {
    score: u32,
    lives: u8,
    px: f32,
    pz: f32,
    crystals: Vec<Crystal>,
    chains: Vec<Vec<ViperSeg>>,
}

/// Pure-Rust deterministic `Summit Viper` simulation with Aegis Sweep Pulse & Fork-Undo.
pub struct ViperGame {
    seed: u64,
    sector: u8,
    score: u32,
    lives: u8,
    px: f32,
    pz: f32,
    fire_cd: f32,
    move_t: f32,
    move_interval: f32,
    crystals: Vec<Crystal>,
    chains: Vec<Vec<ViperSeg>>,
    bolts: Vec<Bolt>,
    spider: Spider,
    spider_cd: f32,
    aegis_t: f32,
    aegis_cd: f32,
    undo_used: bool,
    undo_snap: Option<Checkpoint>,
    time_s: f32,
    won: bool,
    over: bool,
    caption: String,
}

impl ViperGame {
    pub fn new(utc_day: u32) -> Self {
        let mut g = Self {
            seed: u64::from(utc_day).wrapping_mul(0x9E37_79B9) ^ 0x5649_5045,
            sector: 1,
            score: 0,
            lives: 3,
            px: 0.0,
            pz: row_z(ROWS - 2),
            fire_cd: 0.0,
            move_t: 0.0,
            move_interval: 0.21,
            crystals: Vec::with_capacity(64),
            chains: Vec::with_capacity(8),
            bolts: Vec::with_capacity(MAX_BOLTS),
            spider: Spider {
                active: false,
                x: -HALF_W,
                z: row_z(ROWS - 3),
                vx: 3.5,
                vz: 2.0,
                turn_t: 0.5,
            },
            spider_cd: 4.8,
            aegis_t: 0.0,
            aegis_cd: 0.0,
            undo_used: false,
            undo_snap: None,
            time_s: 0.0,
            won: false,
            over: false,
            caption: String::new(),
        };
        g.load_sector(1, true);
        g
    }

    fn next_rand(&mut self) -> u64 {
        self.seed = self.seed.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.seed;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn load_sector(&mut self, sector: u8, reset_crystals: bool) {
        self.sector = sector.clamp(1, MAX_SECTOR);
        self.px = 0.0;
        self.pz = row_z(ROWS - 2);
        self.bolts.clear();
        self.chains.clear();
        self.move_t = 0.0;
        self.move_interval = match self.sector {
            1 => 0.21,
            2 => 0.165,
            _ => 0.13,
        };
        self.spider.active = false;
        self.spider_cd = 4.5 - f32::from(self.sector - 1) * 0.5;
        if reset_crystals {
            self.crystals.clear();
            let count = 24usize + usize::from(self.sector - 1) * 5;
            for idx in 0..count {
                let col = (self.next_rand() as usize) % COLS;
                let row = 1 + ((self.next_rand() as usize) % (PLAYER_MIN_ROW - 2));
                if !self.crystals.iter().any(|c| c.col == col && c.row == row) {
                    let poisoned = self.sector > 1 && idx.is_multiple_of(9);
                    self.crystals.push(Crystal {
                        col,
                        row,
                        hp: 3,
                        poisoned,
                    });
                }
            }
        }
        let segs = 10usize + usize::from(self.sector - 1) * 2;
        let start_col = COLS / 2;
        let mut chain = Vec::with_capacity(segs);
        for i in 0..segs {
            let col = start_col.saturating_sub(i);
            chain.push(ViperSeg {
                col,
                row: 0,
                prev_col: col,
                prev_row: 0,
                dir: 1,
                is_head: i == 0,
                poison_dive: false,
            });
        }
        self.chains.push(chain);
        self.undo_used = false;
        self.undo_snap = Some(Checkpoint {
            score: self.score,
            lives: self.lives,
            px: self.px,
            pz: self.pz,
            crystals: self.crystals.clone(),
            chains: self.chains.clone(),
        });
        self.caption =
            "Move with WASD/Arrows, Space fires, [3] Aegis Sweep, [U] Fork-Undo.".to_owned();
    }

    fn crystal_at(&self, col: usize, row: usize) -> Option<usize> {
        self.crystals
            .iter()
            .position(|c| c.col == col && c.row == row)
    }

    fn petrify_crystal(&mut self, col: usize, row: usize) {
        if row >= ROWS - 1 {
            return;
        }
        if let Some(i) = self.crystal_at(col, row) {
            self.crystals[i].hp = 3;
        } else if self.crystals.len() < 64 {
            let poisoned = self.sector >= 3 && self.crystals.len().is_multiple_of(8);
            self.crystals.push(Crystal {
                col,
                row,
                hp: 3,
                poisoned,
            });
        }
    }

    fn fire(&mut self, audio: &mut Vec<u8>) {
        if self.fire_cd > 0.0 || self.bolts.len() >= MAX_BOLTS {
            return;
        }
        self.bolts.push(Bolt {
            x: self.px,
            z: self.pz - 0.45,
        });
        self.fire_cd = 0.14;
        crate::push_cue(audio, AudioCue::FirePcr);
    }

    fn step_chains(&mut self) {
        let snap: Vec<(usize, usize, bool)> = self
            .crystals
            .iter()
            .map(|c| (c.col, c.row, c.poisoned))
            .collect();
        for chain in &mut self.chains {
            if chain.is_empty() {
                continue;
            }
            for s in chain.iter_mut() {
                s.prev_col = s.col;
                s.prev_row = s.row;
            }
            let head = chain[0];
            let (mut nc, mut nr, mut nd, mut dive) =
                (head.col as i32, head.row, head.dir, head.poison_dive);
            if dive {
                nr = (nr + 1).min(ROWS - 1);
                nd = -nd;
                if nr >= ROWS - 1 {
                    dive = false;
                }
            } else {
                let try_col = nc + nd;
                let wall = try_col < 0 || try_col >= COLS as i32;
                let hit = if !wall {
                    snap.iter()
                        .find(|(cc, cr, _)| *cc == try_col as usize && *cr == nr)
                        .copied()
                } else {
                    None
                };
                if wall || hit.is_some() {
                    if let Some((_, _, true)) = hit {
                        dive = true;
                    }
                    nd = -nd;
                    nr = if nr + 1 < ROWS {
                        nr + 1
                    } else {
                        PLAYER_MIN_ROW
                    };
                } else {
                    nc = try_col;
                }
            }
            chain[0].col = nc.clamp(0, (COLS - 1) as i32) as usize;
            chain[0].row = nr;
            chain[0].dir = nd;
            chain[0].poison_dive = dive;
            for i in 1..chain.len() {
                chain[i].col = chain[i - 1].prev_col;
                chain[i].row = chain[i - 1].prev_row;
                chain[i].dir = chain[i - 1].dir;
            }
        }
    }

    fn hit_viper(&mut self, ci: usize, si: usize, audio: &mut Vec<u8>) {
        let seg = self.chains[ci][si];
        self.score = self
            .score
            .saturating_add(if seg.is_head { 100 } else { 20 });
        self.petrify_crystal(seg.col, seg.row);
        crate::push_cue(audio, AudioCue::FireSpire);

        let mut chain = self.chains.swap_remove(ci);
        let back = chain.split_off(si + 1);
        chain.pop();
        if !chain.is_empty() {
            chain[0].is_head = true;
            self.chains.push(chain);
        }
        if !back.is_empty() {
            let mut rear = back;
            rear[0].is_head = true;
            rear[0].dir = -rear[0].dir;
            self.chains.push(rear);
        }
    }

    pub fn tick(&mut self, inp: FrameInput, audio: &mut Vec<u8>, pulse: &mut f32) {
        let dt = inp.dt.clamp(0.0, 0.05);
        self.time_s += dt;
        self.fire_cd = (self.fire_cd - dt).max(0.0);
        self.aegis_t = (self.aegis_t - dt).max(0.0);
        self.aegis_cd = (self.aegis_cd - dt).max(0.0);
        if self.won || self.over {
            return;
        }
        if (inp.act & IN_ACT_U) != 0
            && !self.undo_used
            && let Some(cp) = self.undo_snap.clone()
        {
            self.score = cp.score;
            self.lives = cp.lives;
            self.px = cp.px;
            self.pz = cp.pz;
            self.crystals = cp.crystals;
            self.chains = cp.chains;
            self.bolts.clear();
            self.undo_used = true;
            self.aegis_t = 0.0;
            self.caption = "Fork-Undo restored sector checkpoint!".to_owned();
            crate::push_cue(audio, AudioCue::Upgrade);
            return;
        }
        if (inp.act & IN_ACT_3) != 0 && self.aegis_cd <= 0.0 {
            self.aegis_t = 3.2;
            self.aegis_cd = 8.0;
            let mut cleared = 0u32;
            self.crystals.retain(|c| {
                if c.hp < 3 || c.poisoned {
                    cleared += 1;
                    false
                } else {
                    true
                }
            });
            self.score = self.score.saturating_add(cleared * 25);
            *pulse = 1.0;
            self.caption = "Aegis Sweep Pulse cleared damaged crystals!".to_owned();
            crate::push_cue(audio, AudioCue::Build);
        }

        let speed = 8.2;
        if (inp.act & IN_ACT_LEFT) != 0 || (inp.held & HELD_LEFT) != 0 {
            self.px -= speed * dt;
        }
        if (inp.act & IN_ACT_RIGHT) != 0 || (inp.held & HELD_RIGHT) != 0 {
            self.px += speed * dt;
        }
        if (inp.held & HELD_UP) != 0 {
            self.pz -= speed * 0.85 * dt;
        }
        if (inp.held & HELD_DOWN) != 0 {
            self.pz += speed * 0.85 * dt;
        }
        self.px = self.px.clamp(-HALF_W + 0.55, HALF_W - 0.55);
        self.pz = self.pz.clamp(row_z(PLAYER_MIN_ROW), row_z(ROWS - 1) - 0.15);

        if (inp.act & IN_ACT_SPACE) != 0 || (inp.held & HELD_SPACE) != 0 {
            self.fire(audio);
        }

        let mut bi = 0;
        while bi < self.bolts.len() {
            self.bolts[bi].z -= 19.0 * dt;
            let b = self.bolts[bi];
            if b.z < Z_TOP - 0.3 {
                self.bolts.swap_remove(bi);
                continue;
            }
            let mut consumed = false;
            'hit_v: for ci in 0..self.chains.len() {
                for si in 0..self.chains[ci].len() {
                    let s = self.chains[ci][si];
                    if (b.x - col_x(s.col)).abs() < 0.52 && (b.z - row_z(s.row)).abs() < 0.52 {
                        self.hit_viper(ci, si, audio);
                        *pulse = (*pulse).max(0.45);
                        consumed = true;
                        break 'hit_v;
                    }
                }
            }
            if !consumed
                && self.spider.active
                && (b.x - self.spider.x).abs() < 0.72
                && (b.z - self.spider.z).abs() < 0.65
            {
                let dist = ((b.x - self.px).powi(2) + (b.z - self.pz).powi(2)).sqrt();
                let bonus = if dist <= 2.0 {
                    900
                } else if dist <= 5.0 {
                    600
                } else {
                    300
                };
                self.score = self.score.saturating_add(bonus);
                self.spider.active = false;
                self.spider_cd = 6.0;
                *pulse = 0.85;
                crate::push_cue(audio, AudioCue::FireRail);
                consumed = true;
            }
            if !consumed {
                let (cc, cr) = (x_to_col(b.x), z_to_row(b.z));
                if let Some(ci) = self.crystal_at(cc, cr) {
                    self.crystals[ci].hp = self.crystals[ci].hp.saturating_sub(1);
                    if self.crystals[ci].hp == 0 {
                        self.crystals.swap_remove(ci);
                        self.score = self.score.saturating_add(10);
                    }
                    consumed = true;
                }
            }
            if consumed {
                self.bolts.swap_remove(bi);
            } else {
                bi += 1;
            }
        }

        let slow_mul = if self.aegis_t > 0.0 { 1.45 } else { 1.0 };
        self.move_t += dt;
        if self.move_t >= self.move_interval * slow_mul {
            self.move_t = 0.0;
            self.step_chains();
        }

        if self.spider.active {
            let sp_mul = if self.aegis_t > 0.0 { 0.55 } else { 1.0 };
            self.spider.turn_t -= dt;
            if self.spider.turn_t <= 0.0 {
                self.spider.vz = if (self.next_rand() & 1) == 0 {
                    2.5
                } else {
                    -2.5
                };
                self.spider.turn_t = 0.55;
            }
            self.spider.x += self.spider.vx * sp_mul * dt;
            self.spider.z = (self.spider.z + self.spider.vz * sp_mul * dt)
                .clamp(row_z(PLAYER_MIN_ROW - 1), row_z(ROWS - 1));
            if self.spider.x.abs() > HALF_W + 0.8 {
                self.spider.active = false;
                self.spider_cd = 5.5;
            }
        } else {
            self.spider_cd -= dt;
            if self.spider_cd <= 0.0 {
                let left = (self.next_rand() & 1) == 0;
                self.spider = Spider {
                    active: true,
                    x: if left { -HALF_W - 0.5 } else { HALF_W + 0.5 },
                    z: row_z(PLAYER_MIN_ROW + 1),
                    vx: if left { 3.6 } else { -3.6 },
                    vz: 2.2,
                    turn_t: 0.45,
                };
            }
        }

        let hit_player = self.chains.iter().flatten().any(|s| {
            (col_x(s.col) - self.px).abs() < 0.62 && (row_z(s.row) - self.pz).abs() < 0.62
        }) || (self.spider.active
            && (self.spider.x - self.px).abs() < 0.7
            && (self.spider.z - self.pz).abs() < 0.62);
        if hit_player {
            crate::push_cue(audio, AudioCue::CoreHit);
            *pulse = 1.0;
            self.lives = self.lives.saturating_sub(1);
            if self.lives == 0 {
                self.over = true;
                self.caption = "Turret breached! Press R to restart.".to_owned();
            } else {
                self.load_sector(self.sector, false);
            }
            return;
        }

        if self.chains.is_empty() {
            self.score = self.score.saturating_add(500 * u32::from(self.sector));
            if self.sector >= MAX_SECTOR {
                self.won = true;
                self.caption = "All 3 Fungal Sectors purged!".to_owned();
                crate::push_cue(audio, AudioCue::Victory);
            } else {
                crate::push_cue(audio, AudioCue::WaveClear);
                self.load_sector(self.sector + 1, true);
            }
        }
    }

    pub fn render(&self, ctx: &mut DrawCtx<'_>) -> Result<HudOut, u32> {
        let eye = [ctx.cam_angle.sin() * 2.5, 16.5, 12.6];
        ctx.camera(eye, [0.0, 0.0, 1.0], 0.72)?;
        ctx.draw_solid(
            MeshId::Tile,
            Mat4::translate(0.0, -0.22, 0.0).matmul(Mat4::scale(
                HALF_W * 2.0 + 0.8,
                0.32,
                ROWS as f32 + 0.6,
            )),
            [0.07, 0.09, 0.16, 1.0],
            [0.08, 0.05, 0.16, 0.0],
        )?;
        ctx.draw_solid(
            MeshId::Tile,
            Mat4::translate(0.0, 0.03, row_z(PLAYER_MIN_ROW) - 0.5).matmul(Mat4::scale(
                HALF_W * 2.0,
                0.06,
                0.08,
            )),
            [0.32, 0.92, 1.0, 1.0],
            [0.45, 0.3, 0.9, 0.0],
        )?;
        for c in &self.crystals {
            let h = 0.25 + f32::from(c.hp) * 0.14;
            let col = if c.poisoned {
                [0.98, 0.34, 0.62, 1.0]
            } else {
                [0.40, 0.92, 0.78, 1.0]
            };
            ctx.draw_solid(
                MeshId::Core,
                Mat4::translate(col_x(c.col), h * 0.5, row_z(c.row))
                    .matmul(Mat4::scale(0.34, h, 0.34)),
                col,
                [0.65, 0.28, 0.75, 0.0],
            )?;
        }
        for chain in &self.chains {
            for (idx, s) in chain.iter().enumerate() {
                let bob = (self.time_s * 7.5 + idx as f32 * 0.6).sin() * 0.05;
                let rgb = if s.is_head {
                    [1.0, 0.42, 0.66, 1.0]
                } else {
                    [0.32, 0.96, 0.90, 1.0]
                };
                ctx.draw_solid(
                    MeshId::Ball,
                    Mat4::translate(col_x(s.col), 0.44 + bob, row_z(s.row)).matmul(Mat4::scale(
                        if s.is_head { 0.46 } else { 0.38 },
                        if s.is_head { 0.46 } else { 0.38 },
                        if s.is_head { 0.46 } else { 0.38 },
                    )),
                    rgb,
                    [0.8, 0.35, 0.85, 0.0],
                )?;
            }
        }
        if self.spider.active {
            ctx.draw_solid(
                MeshId::Boss,
                Mat4::translate(self.spider.x, 0.42, self.spider.z)
                    .matmul(Mat4::scale(0.46, 0.32, 0.42)),
                [0.98, 0.72, 0.24, 1.0],
                [0.85, 0.4, 0.7, 0.0],
            )?;
        }
        for b in &self.bolts {
            ctx.draw_solid(
                MeshId::Beam,
                Mat4::translate(b.x, 0.44, b.z).matmul(Mat4::scale(0.12, 0.12, 0.56)),
                [0.35, 0.98, 1.0, 1.0],
                [1.0, 0.3, 0.9, 0.0],
            )?;
        }
        ctx.draw(
            MeshId::TurretRail,
            Mat4::translate(self.px, 0.38, self.pz).matmul(Mat4::scale(0.58, 0.42, 0.66)),
            [0.82, 0.90, 0.98, 1.0],
            [0.5, 0.3, 0.8, 0.0],
        )?;
        if self.aegis_t > 0.0 {
            ctx.draw_solid(
                MeshId::Ring,
                Mat4::translate(self.px, 0.18, self.pz).matmul(Mat4::scale(0.95, 0.14, 0.95)),
                [0.98, 0.78, 0.28, 1.0],
                [0.9, 0.3, 0.85, 0.0],
            )?;
        }
        let segs: usize = self.chains.iter().map(Vec::len).sum();
        let grade = if self.score >= 2500 {
            "S"
        } else if self.score >= 1200 {
            "A"
        } else if self.score >= 500 {
            "B"
        } else {
            "C"
        };
        Ok(HudOut {
            m: [
                segs.to_string(),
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
                "Summit Viper | Segs {segs} | Lives {} | Score {}",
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
    fn viper_fires_splits_aegis_and_fork_undo_work() {
        let mut g = ViperGame::new(20261229);
        let mut aud = Vec::new();
        let mut pulse = 0.0;
        let orig_segs: usize = g.chains.iter().map(Vec::len).sum();
        assert_eq!(orig_segs, 10);
        g.hit_viper(0, 4, &mut aud);
        assert_eq!(g.chains.len(), 2);
        assert_eq!(g.chains.iter().map(Vec::len).sum::<usize>(), 9);
        let mut inp = idle();
        inp.act = IN_ACT_SPACE | IN_ACT_3;
        g.tick(inp, &mut aud, &mut pulse);
        assert!(!g.bolts.is_empty());
        assert!(g.aegis_t > 0.0);
        let mut undo = idle();
        undo.act = IN_ACT_U;
        g.tick(undo, &mut aud, &mut pulse);
        assert!(g.undo_used);
        assert_eq!(g.chains.iter().map(Vec::len).sum::<usize>(), 10);
    }
}
