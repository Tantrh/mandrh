//! `Summit Raid` — 3D Neon Canyon Raid jet game for Mandrh OS.

use crate::math::Mat4;
use crate::protocol::{
    AudioCue, HELD_DOWN, HELD_LEFT, HELD_RIGHT, HELD_UP, IN_ACT_3, IN_ACT_LEFT, IN_ACT_RIGHT,
    IN_ACT_SPACE, IN_ACT_U, MeshId,
};
use crate::{DrawCtx, FrameInput, HudOut};

const MAX_STAGE: u8 = 3;
const VIEW_LEN: f32 = 22.0;

#[derive(Clone, Copy, PartialEq, Eq)]
enum TKind {
    Chopper,
    Tanker,
    Depot,
    Bridge,
}

#[derive(Clone, Copy)]
struct Target {
    x: f32,
    y: f32,
    vx: f32,
    kind: TKind,
}

#[derive(Clone, Copy)]
struct Bolt {
    x: f32,
    y: f32,
}

#[derive(Clone)]
struct Snap {
    score: u32,
    lives: i32,
    fuel: f32,
    dist: f32,
    px: f32,
    targets: Vec<Target>,
}

#[inline]
fn bounds(y: f32, stage: u8) -> (f32, f32) {
    let c = (y * 0.095).sin() * 2.1 + (y * 0.043 + f32::from(stage)).cos() * 1.1;
    let hw =
        ((5.0 - f32::from(stage - 1) * 0.55).max(3.1) + (y * 0.14).cos() * 0.65).clamp(2.5, 5.8);
    (c - hw, c + hw)
}

#[inline]
fn stage_len(stage: u8) -> f32 {
    85.0 + f32::from(stage - 1) * 25.0
}

/// Deterministic `Summit Raid` state.
pub struct RaidGame {
    stage: u8,
    score: u32,
    lives: i32,
    fuel: f32,
    dist: f32,
    px: f32,
    speed: f32,
    fire_cd: f32,
    aegis_t: f32,
    aegis_ready: bool,
    undo_used: bool,
    snap: Option<Snap>,
    bolts: Vec<Bolt>,
    targets: Vec<Target>,
    rng: u64,
    won: bool,
    over: bool,
    caption: &'static str,
    prev_act: u8,
}

impl RaidGame {
    pub fn new(utc_day: u32) -> Self {
        let mut g = Self {
            stage: 1,
            score: 0,
            lives: 3,
            fuel: 100.0,
            dist: 0.0,
            px: 0.0,
            speed: 8.5,
            fire_cd: 0.0,
            aegis_t: 0.0,
            aegis_ready: true,
            undo_used: false,
            snap: None,
            bolts: Vec::new(),
            targets: Vec::new(),
            rng: u64::from(utc_day).wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ 0xC41D_0036,
            won: false,
            over: false,
            caption: "A/D bank, Space fire, W/S throttle, 3 Aegis Refuel, U Fork-Undo.",
            prev_act: 0,
        };
        g.load_stage(1);
        g
    }

    #[cfg(test)]
    fn bolt_count(&self) -> usize {
        self.bolts.len()
    }

    fn next_u64(&mut self) -> u64 {
        let mut z = self.rng.wrapping_add(0x9E37_79B9_7F4A_7C15);
        self.rng = z;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn load_stage(&mut self, stage: u8) {
        self.stage = stage.min(MAX_STAGE);
        self.dist = 0.0;
        self.fuel = 100.0;
        self.speed = 8.5 + f32::from(self.stage - 1);
        self.aegis_t = 0.0;
        self.bolts.clear();
        self.targets.clear();
        let (l0, r0) = bounds(0.0, self.stage);
        self.px = (l0 + r0) * 0.5;
        let len = stage_len(self.stage);
        let (mut y, mut k) = (10.0f32, 0u32);
        while y < len - 6.0 {
            let (lb, rb) = bounds(y, self.stage);
            let f = ((self.next_u64() % 1000) as f32) / 1000.0;
            let x = lb + 0.8 + f * (rb - lb - 1.6).max(1.2);
            let kind = match k % 4 {
                0 => TKind::Tanker,
                1 => TKind::Depot,
                _ => TKind::Chopper,
            };
            let vx = if kind == TKind::Chopper {
                if k & 1 == 0 { 2.5 } else { -2.5 }
            } else {
                0.0
            };
            self.targets.push(Target { x, y, vx, kind });
            y += 7.0;
            k += 1;
        }
        let (bl, br) = bounds(len, self.stage);
        self.targets.push(Target {
            x: (bl + br) * 0.5,
            y: len,
            vx: 0.0,
            kind: TKind::Bridge,
        });
        self.snap = Some(Snap {
            score: self.score,
            lives: self.lives,
            fuel: self.fuel,
            dist: self.dist,
            px: self.px,
            targets: self.targets.clone(),
        });
    }

    fn lose_life(&mut self, msg: &'static str, aud: &mut Vec<u8>) {
        self.lives -= 1;
        aud.push(AudioCue::CoreHit as u8);
        if self.lives <= 0 {
            self.over = true;
            self.caption = "Canyon sortie lost. Press R to restart.";
        } else {
            self.load_stage(self.stage);
            self.caption = msg;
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
            self.lives = sn.lives;
            self.fuel = sn.fuel;
            self.dist = sn.dist;
            self.px = sn.px;
            self.targets = sn.targets;
            self.bolts.clear();
            self.aegis_t = 0.0;
            self.aegis_ready = true;
            self.undo_used = true;
            self.over = false;
            self.won = false;
            self.caption = "Fork-Undo restored canyon checkpoint.";
            aud.push(AudioCue::Build as u8);
            return;
        }
        if self.won || self.over {
            return;
        }
        self.fire_cd = (self.fire_cd - dt).max(0.0);
        self.aegis_t = (self.aegis_t - dt).max(0.0);
        if (edges & IN_ACT_3) != 0 && self.aegis_ready {
            self.aegis_ready = false;
            self.aegis_t = 3.5;
            self.fuel = 100.0;
            self.score += 150;
            *pulse = 1.0;
            self.caption = "Aegis Refuel restored tank and hull shield (3.5s).";
            aud.push(AudioCue::FireRail as u8);
        }
        if (edges & IN_ACT_SPACE) != 0 {
            self.bolts.push(Bolt {
                x: self.px,
                y: self.dist + 1.0,
            });
            aud.push(AudioCue::FirePcr as u8);
        }
        let steer = if (edges & IN_ACT_LEFT) != 0 || (inp.held & HELD_LEFT) != 0 {
            -7.5
        } else if (edges & IN_ACT_RIGHT) != 0 || (inp.held & HELD_RIGHT) != 0 {
            7.5
        } else {
            0.0
        };
        self.speed = if (inp.held & HELD_UP) != 0 {
            13.0
        } else if (inp.held & HELD_DOWN) != 0 {
            5.0
        } else {
            8.5 + f32::from(self.stage - 1)
        };
        self.px += steer * dt;
        self.dist += self.speed * dt;
        self.fuel -= (4.0 + self.speed * 0.25) * dt;
        let (lb, rb) = bounds(self.dist, self.stage);
        if self.px <= lb + 0.5 || self.px >= rb - 0.5 {
            if self.aegis_t > 0.0 {
                self.px = self.px.clamp(lb + 0.55, rb - 0.55);
            } else {
                self.lose_life("Clipped canyon wall! Retrying sector.", aud);
                return;
            }
        }
        for b in &mut self.bolts {
            b.y += 28.0 * dt;
        }
        self.bolts.retain(|b| b.y < self.dist + VIEW_LEN + 2.0);
        let (mut hit, mut cleared_bridge) = (false, false);
        let mut i = 0;
        while i < self.targets.len() {
            let t = &mut self.targets[i];
            if t.vx != 0.0 {
                t.x += t.vx * dt;
                let (tl, tr) = bounds(t.y, self.stage);
                if t.x < tl + 0.7 || t.x > tr - 0.7 {
                    t.vx = -t.vx;
                }
            }
            let (tx, ty, tk) = (t.x, t.y, t.kind);
            let hw = if tk == TKind::Bridge { 3.2 } else { 0.85 };
            if let Some(bi) = self
                .bolts
                .iter()
                .position(|b| (b.x - tx).abs() < hw && (b.y - ty).abs() < 0.95)
            {
                self.bolts.swap_remove(bi);
                self.targets.swap_remove(i);
                self.score += match tk {
                    TKind::Chopper => 60,
                    TKind::Tanker => 30,
                    TKind::Depot => 80,
                    TKind::Bridge => {
                        cleared_bridge = true;
                        500
                    }
                };
                aud.push(AudioCue::FireSpire as u8);
                if cleared_bridge {
                    break;
                }
                continue;
            }
            if (ty - self.dist).abs() < 0.95 && (tx - self.px).abs() < hw {
                if tk == TKind::Depot {
                    self.fuel = (self.fuel + 55.0 * dt).min(100.0);
                } else if self.aegis_t <= 0.0 {
                    hit = true;
                    break;
                }
            }
            i += 1;
        }
        if cleared_bridge || self.dist > stage_len(self.stage) + 1.5 {
            aud.push(AudioCue::Victory as u8);
            if self.stage < MAX_STAGE {
                self.load_stage(self.stage + 1);
                self.caption = "Bridge breached! Next canyon sector.";
            } else {
                self.won = true;
                self.caption = "All canyon bridges breached! Summit Raid victory.";
            }
        } else if hit {
            self.lose_life("Hostile impact! Retrying sector.", aud);
        } else if self.fuel <= 0.0 {
            self.lose_life("Fuel depleted! Retrying sector.", aud);
        }
    }

    pub fn render(&self, ctx: &mut DrawCtx<'_>) -> Result<HudOut, u32> {
        for s in 0..10 {
            let ry = -1.5 + s as f32 * 2.2;
            let (lb, rb) = bounds(self.dist + ry, self.stage);
            ctx.draw(
                MeshId::Tile,
                Mat4::translate((lb + rb) * 0.5, ry, -0.45).matmul(Mat4::scale(rb - lb, 2.25, 0.2)),
                [0.05, 0.12, 0.24, 1.0],
                [0.2, 0.4, 0.0, 0.0],
            )?;
        }
        for t in &self.targets {
            let ry = t.y - self.dist;
            if !(-2.0..=VIEW_LEN).contains(&ry) {
                continue;
            }
            let (mesh, sx, col) = match t.kind {
                TKind::Chopper => (MeshId::Enemy, 0.7, [0.95, 0.35, 0.45, 1.0]),
                TKind::Tanker => (MeshId::Tile, 1.0, [0.98, 0.75, 0.22, 1.0]),
                TKind::Depot => (MeshId::Ring, 0.65, [0.22, 0.92, 0.96, 1.0]),
                TKind::Bridge => (MeshId::Tile, 6.2, [0.95, 0.62, 0.18, 1.0]),
            };
            ctx.draw(
                mesh,
                Mat4::translate(t.x, ry, 0.25).matmul(Mat4::scale(sx, 0.7, 0.5)),
                col,
                [0.9, 0.22, 1.0, 0.0],
            )?;
        }
        for b in &self.bolts {
            ctx.draw(
                MeshId::Beam,
                Mat4::translate(b.x, b.y - self.dist, 0.35).matmul(Mat4::scale(0.16, 0.65, 0.16)),
                [0.25, 0.95, 1.0, 1.0],
                [0.9, 0.2, 1.2, 0.0],
            )?;
        }
        ctx.draw(
            MeshId::Craft,
            Mat4::translate(self.px, 0.0, 0.45).matmul(Mat4::scale(0.55, 0.85, 0.32)),
            if self.aegis_t > 0.0 {
                [0.9, 0.95, 1.0, 1.0]
            } else {
                [0.96, 0.42, 0.62, 1.0]
            },
            [0.9, 0.2, 1.1, 0.0],
        )?;
        let fp = self.fuel.round().clamp(0.0, 100.0) as u32;
        Ok(HudOut {
            m: [
                format!("{fp}%"),
                format!("{}", self.lives),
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
            } else if self.score >= 500 {
                "A"
            } else {
                "B"
            },
            caption: self.caption.to_owned(),
            won: self.won,
            over: self.over,
            overdrive: self.aegis_t > 0.0,
            summary: format!("Summit Raid | Fuel {fp}% | Score {}", self.score),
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
    fn summit_raid_initializes_fires_aegis_and_fork_undos() {
        let mut g = RaidGame::new(20261230);
        let (mut aud, mut pulse) = (Vec::new(), 0.0);
        assert!(g.targets.len() >= 5);
        let mut fire = idle();
        fire.act = IN_ACT_SPACE;
        g.tick(fire, &mut aud, &mut pulse);
        assert!(g.bolt_count() >= 1);
        let mut aegis = idle();
        aegis.act = IN_ACT_3;
        g.tick(aegis, &mut aud, &mut pulse);
        assert!(g.aegis_t > 0.0);
        let mut undo = idle();
        undo.act = IN_ACT_U;
        g.tick(undo, &mut aud, &mut pulse);
        assert!(g.undo_used);
        assert_eq!(g.bolt_count(), 0);
        assert_eq!(g.aegis_t, 0.0);
    }
}
