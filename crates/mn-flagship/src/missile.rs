//! `Summit Missile` — 3D Neon Sky Shield / Missile Defense for Mandrh OS.

use crate::math::Mat4;
use crate::protocol::{
    AudioCue, HELD_DOWN, HELD_LEFT, HELD_RIGHT, HELD_UP, IN_ACT_3, IN_ACT_LEFT, IN_ACT_RIGHT,
    IN_ACT_SPACE, IN_ACT_U, MeshId,
};
use crate::{DrawCtx, FrameInput, HudOut};

const HALF_W: f32 = 8.4;
const MAX_Y: f32 = 9.0;
const CITY_XS: [f32; 6] = [-6.0, -4.0, -2.0, 2.0, 4.0, 6.0];
const SILO_XS: [f32; 3] = [-7.4, 0.0, 7.4];
const MAX_WARHEADS: usize = 20;
const MAX_BLOOMS: usize = 12;

#[derive(Clone, Copy)]
struct Warhead {
    x: f32,
    y: f32,
    vx: f32,
    vy: f32,
    mirv: bool,
    split_y: f32,
}

#[derive(Clone, Copy)]
struct Bolt {
    x: f32,
    y: f32,
    tx: f32,
    ty: f32,
    speed: f32,
}

#[derive(Clone, Copy)]
struct Bloom {
    x: f32,
    y: f32,
    t: f32,
    max_t: f32,
    max_r: f32,
}

impl Bloom {
    fn radius(self) -> f32 {
        let p = (self.t / self.max_t).clamp(0.0, 1.0);
        if p < 0.45 {
            self.max_r * (p / 0.45)
        } else {
            self.max_r * (1.0 - (p - 0.45) / 0.55)
        }
    }
}

#[derive(Clone, Copy)]
struct UndoSnap {
    cities: [bool; 6],
    ammo: [u16; 3],
    score: u32,
    wave_left: usize,
}

pub struct MissileGame {
    sector: u8,
    cities: [bool; 6],
    ammo: [u16; 3],
    rx: f32,
    ry: f32,
    fire_cd: f32,
    wave_left: usize,
    spawn_cd: f32,
    warheads: Vec<Warhead>,
    bolts: Vec<Bolt>,
    blooms: Vec<Bloom>,
    score: u32,
    aegis_t: f32,
    aegis_cd: f32,
    undo_used: bool,
    snap: UndoSnap,
    rng: u64,
    won: bool,
    over: bool,
    caption: String,
}

impl MissileGame {
    pub fn new(utc_day: u32) -> Self {
        let mut g = Self {
            sector: 1,
            cities: [true; 6],
            ammo: [10; 3],
            rx: 0.0,
            ry: 4.8,
            fire_cd: 0.0,
            wave_left: 0,
            spawn_cd: 0.6,
            warheads: Vec::with_capacity(MAX_WARHEADS),
            bolts: Vec::with_capacity(10),
            blooms: Vec::with_capacity(MAX_BLOOMS),
            score: 0,
            aegis_t: 0.0,
            aegis_cd: 0.0,
            undo_used: false,
            snap: UndoSnap {
                cities: [true; 6],
                ammo: [10; 3],
                score: 0,
                wave_left: 0,
            },
            rng: u64::from(utc_day).wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ 0x4D49_5353,
            won: false,
            over: false,
            caption: "WASD aim, Space fires interceptor, 3 Aegis Dome, U Fork-Undo.".to_owned(),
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

    fn next_f32(&mut self) -> f32 {
        (self.next_u32() as f32) / (u32::MAX as f32)
    }

    fn load_sector(&mut self, sector: u8) {
        self.sector = sector;
        self.ammo = [10; 3];
        self.warheads.clear();
        self.bolts.clear();
        self.blooms.clear();
        self.wave_left = 6 + usize::from(sector) * 4;
        self.spawn_cd = 0.65;
        self.snap = UndoSnap {
            cities: self.cities,
            ammo: self.ammo,
            score: self.score,
            wave_left: self.wave_left,
        };
        self.spawn_warhead();
    }

    fn live_cities(&self) -> usize {
        self.cities.iter().filter(|&&c| c).count()
    }

    fn pick_target_x(&mut self) -> f32 {
        let mut live = [0usize; 6];
        let mut cnt = 0usize;
        for (i, &ok) in self.cities.iter().enumerate() {
            if ok {
                live[cnt] = i;
                cnt += 1;
            }
        }
        if cnt > 0 && !self.next_u32().is_multiple_of(4) {
            let pick = live[(self.next_u32() as usize) % cnt];
            CITY_XS[pick]
        } else {
            SILO_XS[(self.next_u32() as usize) % SILO_XS.len()]
        }
    }

    fn spawn_warhead(&mut self) {
        if self.warheads.len() >= MAX_WARHEADS {
            return;
        }
        let sx = (self.next_f32() * 2.0 - 1.0) * (HALF_W - 0.8);
        let tx = self.pick_target_x();
        let spd = 1.45 + f32::from(self.sector - 1) * 0.35 + self.next_f32() * 0.45;
        let dx = tx - sx;
        let dy = 0.25 - MAX_Y;
        let d = dx.hypot(dy).max(0.01);
        let mirv = self.sector >= 2 && self.next_u32().is_multiple_of(4);
        let split_y = 4.6 + self.next_f32() * 1.8;
        self.warheads.push(Warhead {
            x: sx,
            y: MAX_Y,
            vx: (dx / d) * spd,
            vy: (dy / d) * spd,
            mirv,
            split_y,
        });
    }

    fn pick_silo(&self, tx: f32) -> Option<usize> {
        let mut best: Option<(usize, f32)> = None;
        for (i, &sx) in SILO_XS.iter().enumerate() {
            if self.ammo[i] == 0 {
                continue;
            }
            let d = (sx - tx).abs();
            if best.is_none_or(|(_, bd)| d < bd) {
                best = Some((i, d));
            }
        }
        best.map(|(i, _)| i)
    }

    fn fire(&mut self, aud: &mut Vec<u8>) {
        if self.fire_cd > 0.0 || self.bolts.len() >= 8 {
            return;
        }
        let Some(idx) = self.pick_silo(self.rx) else {
            return;
        };
        self.ammo[idx] = self.ammo[idx].saturating_sub(1);
        self.bolts.push(Bolt {
            x: SILO_XS[idx],
            y: 0.55,
            tx: self.rx,
            ty: self.ry.max(1.2),
            speed: 13.0,
        });
        self.fire_cd = 0.14;
        aud.push(AudioCue::FireSpire as u8);
    }

    pub fn tick(&mut self, inp: FrameInput, aud: &mut Vec<u8>, pulse: &mut f32) {
        if self.won || self.over {
            return;
        }
        let dt = inp.dt.clamp(0.0, 0.05);
        self.fire_cd = (self.fire_cd - dt).max(0.0);
        self.aegis_t = (self.aegis_t - dt).max(0.0);
        self.aegis_cd = (self.aegis_cd - dt).max(0.0);

        if (inp.act & IN_ACT_U) != 0 && !self.undo_used {
            self.undo_used = true;
            self.cities = self.snap.cities;
            self.ammo = self.snap.ammo;
            self.score = self.snap.score;
            self.wave_left = self.snap.wave_left;
            self.warheads.clear();
            self.bolts.clear();
            self.blooms.clear();
            self.caption = "Fork-Undo restored sector checkpoint.".to_owned();
            aud.push(AudioCue::Upgrade as u8);
            return;
        }
        if (inp.act & IN_ACT_3) != 0 && self.aegis_cd <= 0.0 {
            self.aegis_t = 3.2;
            self.aegis_cd = 10.0;
            self.caption = "Aegis City Dome active (3.2s)!".to_owned();
            aud.push(AudioCue::Build as u8);
        }

        if inp.direct_pad < 12 {
            let frac = (f32::from(inp.direct_pad) + 0.5) / 12.0;
            self.rx = (frac * 2.0 - 1.0) * (HALF_W - 0.5);
            self.fire(aud);
        }
        if (inp.held & HELD_LEFT) != 0 || (inp.act & IN_ACT_LEFT) != 0 {
            self.rx = (self.rx - 9.0 * dt).max(-HALF_W + 0.5);
        }
        if (inp.held & HELD_RIGHT) != 0 || (inp.act & IN_ACT_RIGHT) != 0 {
            self.rx = (self.rx + 9.0 * dt).min(HALF_W - 0.5);
        }
        if (inp.held & HELD_UP) != 0 {
            self.ry = (self.ry + 8.0 * dt).min(MAX_Y - 0.6);
        }
        if (inp.held & HELD_DOWN) != 0 {
            self.ry = (self.ry - 8.0 * dt).max(1.2);
        }
        if (inp.act & IN_ACT_SPACE) != 0 {
            self.fire(aud);
        }

        if self.wave_left > 0 {
            self.spawn_cd -= dt;
            if self.spawn_cd <= 0.0 {
                self.spawn_warhead();
                self.wave_left -= 1;
                self.spawn_cd = (1.55 - f32::from(self.sector - 1) * 0.22).max(0.75);
            }
        }

        let mut spawned = Vec::new();
        let incoming = core::mem::take(&mut self.warheads);
        for mut w in incoming {
            w.x += w.vx * dt;
            w.y += w.vy * dt;
            if w.mirv && w.y <= w.split_y && self.warheads.len() + spawned.len() + 2 <= MAX_WARHEADS
            {
                w.mirv = false;
                for _ in 0..2 {
                    let tx = self.pick_target_x();
                    let dx = tx - w.x;
                    let dy = 0.25 - w.y;
                    let d = dx.hypot(dy).max(0.01);
                    let spd = w.vx.hypot(w.vy) * 1.08;
                    spawned.push(Warhead {
                        x: w.x,
                        y: w.y,
                        vx: (dx / d) * spd,
                        vy: (dy / d) * spd,
                        mirv: false,
                        split_y: 0.0,
                    });
                }
            }
            if w.y <= 0.35 {
                if self.aegis_t <= 0.0 {
                    for (i, &cx) in CITY_XS.iter().enumerate() {
                        if self.cities[i] && (w.x - cx).abs() < 0.85 {
                            self.cities[i] = false;
                            break;
                        }
                    }
                    for (i, &sx) in SILO_XS.iter().enumerate() {
                        if (w.x - sx).abs() < 0.72 {
                            self.ammo[i] = self.ammo[i].saturating_sub(4);
                        }
                    }
                }
                *pulse = 0.9;
                aud.push(AudioCue::CoreHit as u8);
                continue;
            }
            self.warheads.push(w);
        }
        self.warheads.extend(spawned);

        let bolts = core::mem::take(&mut self.bolts);
        for mut b in bolts {
            let dx = b.tx - b.x;
            let dy = b.ty - b.y;
            let d = dx.hypot(dy);
            let step = b.speed * dt;
            if d <= step + 0.12 {
                if self.blooms.len() < MAX_BLOOMS {
                    self.blooms.push(Bloom {
                        x: b.tx,
                        y: b.ty,
                        t: 0.0,
                        max_t: 1.0,
                        max_r: 1.65,
                    });
                }
                *pulse = 0.55;
                aud.push(AudioCue::FireRail as u8);
            } else {
                b.x += (dx / d) * step;
                b.y += (dy / d) * step;
                self.bolts.push(b);
            }
        }

        let mut keep = Vec::with_capacity(self.blooms.len());
        for mut bl in core::mem::take(&mut self.blooms) {
            bl.t += dt;
            if bl.t >= bl.max_t {
                continue;
            }
            let r = bl.radius();
            let mut idx = 0;
            while idx < self.warheads.len() {
                let w = self.warheads[idx];
                if (w.x - bl.x).hypot(w.y - bl.y) <= r + 0.22 {
                    self.warheads.swap_remove(idx);
                    self.score += 125;
                    aud.push(AudioCue::WaveClear as u8);
                } else {
                    idx += 1;
                }
            }
            keep.push(bl);
        }
        self.blooms = keep;

        if self.live_cities() == 0 {
            self.over = true;
            self.caption = "All cities lost! Press R to restart.".to_owned();
            return;
        }
        if self.wave_left == 0 && self.warheads.is_empty() && self.bolts.is_empty() {
            self.score +=
                (self.live_cities() as u32) * 200 + u32::from(self.ammo.iter().sum::<u16>()) * 10;
            if self.sector >= 3 {
                self.won = true;
                self.score += 1_000;
                self.caption = "Victory! All 3 sky shield sectors cleared.".to_owned();
                aud.push(AudioCue::Victory as u8);
            } else {
                self.load_sector(self.sector + 1);
                self.caption = format!("Sector {} engaged!", self.sector);
                aud.push(AudioCue::WaveClear as u8);
            }
        }
    }

    pub fn render(&self, ctx: &mut DrawCtx<'_>) -> Result<HudOut, u32> {
        let eye = [ctx.cam_angle.sin() * 3.5, 4.9, 17.6];
        ctx.camera(eye, [0.0, 4.1, 0.0], 0.62)?;
        ctx.draw_solid(
            MeshId::Tile,
            Mat4::translate(0.0, -0.35, 0.0).matmul(Mat4::scale(HALF_W * 2.2, 0.7, 3.0)),
            [0.06, 0.08, 0.14, 1.0],
            [0.10, 0.04, 0.20, 0.0],
        )?;
        for (i, &cx) in CITY_XS.iter().enumerate() {
            let (h, col) = if self.cities[i] {
                (0.84, [0.36, 0.90, 0.98, 1.0])
            } else {
                (0.22, [0.22, 0.14, 0.18, 1.0])
            };
            ctx.draw_solid(
                MeshId::Core,
                Mat4::translate(cx, h * 0.5, 0.0).matmul(Mat4::scale(0.85, h, 0.85)),
                col,
                [0.75, 0.25, 0.65, 0.0],
            )?;
            if self.cities[i] && self.aegis_t > 0.0 {
                ctx.draw_solid(
                    MeshId::Ring,
                    Mat4::translate(cx, 0.88, 0.0).matmul(Mat4::scale(0.85, 0.16, 0.85)),
                    [0.32, 0.96, 1.0, 1.0],
                    [0.95, 0.30, 0.90, 0.0],
                )?;
            }
        }
        for (i, &sx) in SILO_XS.iter().enumerate() {
            ctx.draw_solid(
                MeshId::TurretRail,
                Mat4::translate(sx, 0.45, 0.0).matmul(Mat4::scale(0.7, 0.7, 0.7)),
                if self.ammo[i] > 0 {
                    [0.96, 0.45, 0.72, 1.0]
                } else {
                    [0.24, 0.26, 0.30, 1.0]
                },
                [0.90, 0.28, 0.85, 0.0],
            )?;
        }
        ctx.draw_solid(
            MeshId::Ring,
            Mat4::translate(self.rx, self.ry, 0.2).matmul(Mat4::scale(0.55, 0.55, 0.14)),
            [0.32, 0.94, 1.0, 1.0],
            [0.95, 0.30, 0.90, 0.0],
        )?;
        for w in &self.warheads {
            let s = if w.mirv { 0.30 } else { 0.22 };
            ctx.draw(
                MeshId::Enemy,
                Mat4::translate(w.x, w.y, 0.0).matmul(Mat4::scale(s, s, s)),
                [0.99, 0.32, 0.36, 1.0],
                [0.95, 0.30, 0.90, 0.0],
            )?;
        }
        for b in &self.bolts {
            ctx.draw_solid(
                MeshId::Ball,
                Mat4::translate(b.x, b.y, 0.0).matmul(Mat4::scale(0.16, 0.16, 0.16)),
                [0.36, 0.96, 1.0, 1.0],
                [0.98, 0.35, 0.95, 0.0],
            )?;
        }
        for bl in &self.blooms {
            let r = bl.radius();
            if r > 0.05 {
                ctx.draw_solid(
                    MeshId::Ball,
                    Mat4::translate(bl.x, bl.y, 0.0).matmul(Mat4::scale(r, r, r * 0.65)),
                    [0.98, 0.62, 0.22, 1.0],
                    [0.95, 0.35, 0.95, 0.0],
                )?;
            }
        }
        let grade = if self.won {
            "S"
        } else if self.score >= 700 {
            "A"
        } else if self.score >= 250 {
            "B"
        } else {
            "C"
        };
        Ok(HudOut {
            m: [
                self.live_cities().to_string(),
                self.ammo.iter().sum::<u16>().to_string(),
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
                "Summit Missile | Cities {} | Ammo {} | Score {}",
                self.live_cities(),
                self.ammo.iter().sum::<u16>(),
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
    fn missile_fire_aegis_and_fork_undo_work() {
        let mut g = MissileGame::new(20261229);
        let mut aud = Vec::new();
        let mut pulse = 0.0;
        let mut inp = idle();
        inp.act = IN_ACT_SPACE | IN_ACT_3;
        g.tick(inp, &mut aud, &mut pulse);
        assert_eq!(g.bolts.len(), 1);
        assert!(g.aegis_t > 0.0);
        let mut undo = idle();
        undo.act = IN_ACT_U;
        g.tick(undo, &mut aud, &mut pulse);
        assert!(g.undo_used);
        assert!(g.bolts.is_empty());
    }
}
