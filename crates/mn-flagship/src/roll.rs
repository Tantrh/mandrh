//! `Summit Roll` — 3D Neon Marble Sky-Run for Mandrh OS.

use crate::math::Mat4;
use crate::protocol::{
    AudioCue, IN_ACT_1, IN_ACT_2, IN_ACT_3, IN_ACT_LEFT, IN_ACT_RIGHT, IN_ACT_SPACE, IN_ACT_U,
    MeshId,
};
use crate::{DrawCtx, FrameInput, HudOut};

const MARBLE_R: f32 = 0.42;
const GRAVITY: f32 = 22.0;
const FALL_Y: f32 = -3.8;

#[derive(Clone, Copy)]
struct SlabSpec {
    cx: f32,
    cz: f32,
    hx: f32,
    hz: f32,
    amp_x: f32,
    freq: f32,
}

impl SlabSpec {
    const fn fixed(cx: f32, cz: f32, hx: f32, hz: f32) -> Self {
        Self {
            cx,
            cz,
            hx,
            hz,
            amp_x: 0.0,
            freq: 0.0,
        }
    }

    const fn moving(cx: f32, cz: f32, hx: f32, hz: f32, amp_x: f32, freq: f32) -> Self {
        Self {
            cx,
            cz,
            hx,
            hz,
            amp_x,
            freq,
        }
    }

    fn center_x(&self, t: f32) -> f32 {
        if self.amp_x > 0.0 {
            self.cx + (t * self.freq).sin() * self.amp_x
        } else {
            self.cx
        }
    }
}

#[derive(Clone, Copy)]
struct StageDef {
    name: &'static str,
    slabs: &'static [SlabSpec],
    bumpers: &'static [(f32, f32, f32)],
    boosts: &'static [(f32, f32)],
    gems: &'static [(f32, f32)],
    goal: (f32, f32),
}

const S0_SLABS: &[SlabSpec] = &[
    SlabSpec::fixed(0.0, -3.0, 3.0, 6.0),
    SlabSpec::fixed(0.0, -14.0, 2.1, 6.0),
    SlabSpec::moving(0.0, -24.5, 2.0, 4.5, 1.4, 1.15),
    SlabSpec::fixed(0.0, -34.0, 3.2, 5.5),
];
const S0_BUMPERS: &[(f32, f32, f32)] = &[(-1.2, -13.0, 0.55), (1.2, -16.5, 0.55)];
const S0_BOOSTS: &[(f32, f32)] = &[(0.0, -5.5), (0.0, -30.5)];
const S0_GEMS: &[(f32, f32)] = &[
    (0.0, -2.5),
    (-1.4, -7.0),
    (1.4, -10.5),
    (0.0, -14.5),
    (0.0, -24.5),
    (0.0, -32.0),
];

const S1_SLABS: &[SlabSpec] = &[
    SlabSpec::fixed(0.0, -2.5, 2.8, 5.0),
    SlabSpec::fixed(-2.2, -12.0, 2.0, 5.5),
    SlabSpec::moving(0.0, -21.5, 1.9, 4.2, 2.4, 1.35),
    SlabSpec::fixed(2.2, -31.0, 2.0, 5.5),
    SlabSpec::fixed(0.0, -40.5, 3.0, 4.8),
];
const S1_BUMPERS: &[(f32, f32, f32)] =
    &[(-2.2, -11.5, 0.58), (2.2, -30.5, 0.58), (0.0, -38.0, 0.52)];
const S1_BOOSTS: &[(f32, f32)] = &[(0.0, -4.5), (-2.2, -14.5), (2.2, -33.5)];
const S1_GEMS: &[(f32, f32)] = &[
    (0.0, -2.0),
    (-2.2, -9.5),
    (-2.2, -14.0),
    (0.0, -21.5),
    (2.2, -28.5),
    (2.2, -33.0),
    (0.0, -39.0),
];

const S2_SLABS: &[SlabSpec] = &[
    SlabSpec::fixed(0.0, -2.5, 2.6, 4.8),
    SlabSpec::moving(-1.0, -11.5, 1.7, 4.4, 2.0, 1.55),
    SlabSpec::fixed(0.0, -21.0, 1.6, 5.8),
    SlabSpec::moving(1.0, -31.0, 1.7, 4.4, 2.2, 1.75),
    SlabSpec::fixed(0.0, -41.5, 2.8, 6.0),
];
const S2_BUMPERS: &[(f32, f32, f32)] = &[
    (-0.9, -19.0, 0.52),
    (0.9, -23.0, 0.52),
    (-1.4, -39.0, 0.58),
    (1.4, -39.0, 0.58),
];
const S2_BOOSTS: &[(f32, f32)] = &[(0.0, -4.2), (0.0, -20.5), (0.0, -37.2)];
const S2_GEMS: &[(f32, f32)] = &[
    (0.0, -2.0),
    (-1.0, -11.5),
    (0.0, -17.5),
    (0.0, -22.5),
    (1.0, -31.0),
    (-1.2, -37.5),
    (1.2, -37.5),
    (0.0, -41.0),
];

const STAGES: [StageDef; 3] = [
    StageDef {
        name: "NEON VIADUCT",
        slabs: S0_SLABS,
        bumpers: S0_BUMPERS,
        boosts: S0_BOOSTS,
        gems: S0_GEMS,
        goal: (0.0, -36.5),
    },
    StageDef {
        name: "TWIN BRIDGE",
        slabs: S1_SLABS,
        bumpers: S1_BUMPERS,
        boosts: S1_BOOSTS,
        gems: S1_GEMS,
        goal: (0.0, -43.0),
    },
    StageDef {
        name: "SKY GAUNTLET",
        slabs: S2_SLABS,
        bumpers: S2_BUMPERS,
        boosts: S2_BOOSTS,
        gems: S2_GEMS,
        goal: (0.0, -44.5),
    },
];

#[derive(Clone, Copy)]
struct UndoSnap {
    x: f32,
    y: f32,
    z: f32,
    vx: f32,
    vy: f32,
    vz: f32,
    gem_mask: u16,
    score: u32,
    lives: u8,
}

pub struct RollGame {
    stage: usize,
    time_s: f32,
    x: f32,
    y: f32,
    z: f32,
    vx: f32,
    vy: f32,
    vz: f32,
    grounded: bool,
    gem_mask: u16,
    score: u32,
    lives: u8,
    hop_cd: f32,
    boost_cd: f32,
    brake: bool,
    undo_used: bool,
    snap: UndoSnap,
    won: bool,
    over: bool,
    caption: String,
}

impl RollGame {
    pub fn new(_utc_day: u32) -> Self {
        let snap = UndoSnap {
            x: 0.0,
            y: 0.0,
            z: 0.0,
            vx: 0.0,
            vy: 0.0,
            vz: 0.0,
            gem_mask: 0,
            score: 0,
            lives: 3,
        };
        Self {
            stage: 0,
            time_s: 0.0,
            x: 0.0,
            y: 0.0,
            z: 0.0,
            vx: 0.0,
            vy: 0.0,
            vz: 0.0,
            grounded: true,
            gem_mask: 0,
            score: 0,
            lives: 3,
            hop_cd: 0.0,
            boost_cd: 0.0,
            brake: false,
            undo_used: false,
            snap,
            won: false,
            over: false,
            caption: "A/D steer, 1 Roll Forward, 2 Brake, Space Alpine Hop, U/3 Fork-Undo."
                .to_owned(),
        }
    }

    fn save_snap(&mut self) {
        self.snap = UndoSnap {
            x: self.x,
            y: self.y,
            z: self.z,
            vx: self.vx,
            vy: self.vy,
            vz: self.vz,
            gem_mask: self.gem_mask,
            score: self.score,
            lives: self.lives,
        };
    }

    fn support_slab(&self) -> Option<&'static SlabSpec> {
        STAGES[self.stage].slabs.iter().find(|s| {
            let cx = s.center_x(self.time_s);
            (self.x - cx).abs() <= s.hx + MARBLE_R * 0.55
                && (self.z - s.cz).abs() <= s.hz + MARBLE_R * 0.55
        })
    }

    fn respawn_stage(&mut self) {
        self.x = 0.0;
        self.y = 0.0;
        self.z = 0.0;
        self.vx = 0.0;
        self.vy = 0.0;
        self.vz = 0.0;
        self.grounded = true;
    }

    pub fn tick(&mut self, inp: FrameInput, aud: &mut Vec<u8>, pulse: &mut f32) {
        if self.won || self.over {
            return;
        }
        let dt = inp.dt;
        self.time_s += dt;
        self.hop_cd = (self.hop_cd - dt).max(0.0);
        self.boost_cd = (self.boost_cd - dt).max(0.0);

        if (inp.act & (IN_ACT_U | IN_ACT_3)) != 0 && !self.undo_used {
            let s = self.snap;
            self.x = s.x;
            self.y = s.y;
            self.z = s.z;
            self.vx = s.vx;
            self.vy = s.vy;
            self.vz = s.vz;
            self.gem_mask = s.gem_mask;
            self.score = s.score;
            self.lives = s.lives;
            self.grounded = true;
            self.undo_used = true;
            *pulse = 0.65;
            self.caption = "Fork-Undo restored pre-fall snapshot.".to_owned();
            aud.push(AudioCue::Upgrade as u8);
            return;
        }

        if (inp.act & IN_ACT_SPACE) != 0 && self.grounded && self.hop_cd <= 0.0 {
            self.save_snap();
            self.vy = 8.4;
            self.grounded = false;
            self.hop_cd = 0.9;
            self.score += 15;
            *pulse = 0.45;
            self.caption = "Alpine Hop!".to_owned();
            aud.push(AudioCue::Build as u8);
        }

        let mut ax = 0.0_f32;
        let mut az = 0.0_f32;
        if (inp.act & IN_ACT_LEFT) != 0 || (inp.held & 1) != 0 {
            ax -= 1.0;
        }
        if (inp.act & IN_ACT_RIGHT) != 0 || (inp.held & 2) != 0 {
            ax += 1.0;
        }
        if (inp.act & IN_ACT_1) != 0 || (inp.held & 4) != 0 {
            az -= 1.0;
        }
        self.brake = (inp.act & IN_ACT_2) != 0;
        if self.brake {
            az += 0.65;
        }
        let accel = if self.brake { 22.0 } else { 18.0 };
        let drag = if self.brake { 0.84_f32 } else { 0.96_f32 };
        self.vx = (self.vx + ax * accel * dt) * drag.powf(dt * 60.0);
        self.vz = (self.vz + az * accel * dt) * drag.powf(dt * 60.0);
        self.x += self.vx.clamp(-14.0, 14.0) * dt;
        self.z += self.vz.clamp(-16.0, 14.0) * dt;

        if self.support_slab().is_some() && self.y <= 0.05 && self.vy <= 0.0 {
            self.y = 0.0;
            self.vy = 0.0;
            self.grounded = true;
        } else {
            self.vy -= GRAVITY * dt;
            self.y += self.vy * dt;
            self.grounded = false;
        }

        if self.y < FALL_Y {
            self.lives = self.lives.saturating_sub(1);
            aud.push(AudioCue::CoreHit as u8);
            if self.lives == 0 {
                self.over = true;
                self.caption = "Off the ridge! Press R or Restart.".to_owned();
            } else {
                self.respawn_stage();
                self.caption = "Respawned at start pad. Press U for Fork-Undo.".to_owned();
            }
            return;
        }

        let def = &STAGES[self.stage];
        for &(bx, bz, br) in def.bumpers {
            let (dx, dz) = (self.x - bx, self.z - bz);
            let d = (dx * dx + dz * dz).sqrt();
            if self.y < 1.1 && d < MARBLE_R + br && d > 1e-4 {
                let (nx, nz) = (dx / d, dz / d);
                self.x = bx + nx * (MARBLE_R + br);
                self.z = bz + nz * (MARBLE_R + br);
                self.vx = nx * 9.5;
                self.vz = nz * 9.5;
                self.score += 25;
                aud.push(AudioCue::CoreHit as u8);
            }
        }
        if self.boost_cd <= 0.0 && self.grounded {
            for &(px, pz) in def.boosts {
                if (self.x - px).abs() < 1.15 && (self.z - pz).abs() < 1.15 {
                    self.vz -= 9.5;
                    self.boost_cd = 0.55;
                    self.score += 50;
                    *pulse = 0.55;
                    aud.push(AudioCue::Upgrade as u8);
                    break;
                }
            }
        }
        for (idx, &(gx, gz)) in def.gems.iter().enumerate() {
            if (self.gem_mask & (1 << idx)) == 0 {
                let (dx, dz) = (self.x - gx, self.z - gz);
                if self.y < 1.6 && dx * dx + dz * dz <= 0.95 * 0.95 {
                    self.gem_mask |= 1 << idx;
                    self.score += 100 + (self.stage as u32) * 25;
                    aud.push(AudioCue::FireSpire as u8);
                }
            }
        }
        let (dx, dz) = (self.x - def.goal.0, self.z - def.goal.1);
        if self.y > -0.5 && dx * dx + dz * dz <= 1.85 * 1.85 {
            self.score += 350;
            aud.push(AudioCue::Victory as u8);
            if self.stage + 1 >= STAGES.len() {
                self.won = true;
                self.caption = "Sky-Run mastered! All 3 alpine courses cleared.".to_owned();
            } else {
                self.stage += 1;
                self.gem_mask = 0;
                self.undo_used = false;
                self.respawn_stage();
                self.save_snap();
                self.caption = STAGES[self.stage].name.to_owned();
            }
        }
    }

    pub fn render(&self, ctx: &mut DrawCtx<'_>) -> Result<HudOut, u32> {
        let def = &STAGES[self.stage];
        let eye = [
            self.x * 0.72 + ctx.cam_angle.sin() * 4.5,
            6.2 + self.y.max(0.0) * 0.4,
            self.z + 8.6 + ctx.cam_angle.cos() * 1.5,
        ];
        ctx.camera(eye, [self.x * 0.8, 0.25, self.z - 4.2], 0.74)?;

        for s in def.slabs {
            let cx = s.center_x(self.time_s);
            let col = if s.amp_x > 0.0 {
                [0.24, 0.34, 0.52, 1.0]
            } else {
                [0.09, 0.11, 0.18, 1.0]
            };
            ctx.draw_solid(
                MeshId::Tile,
                Mat4::translate(cx, -0.14, s.cz).matmul(Mat4::scale(s.hx * 2.0, 0.22, s.hz * 2.0)),
                col,
                [0.32, 0.06, 0.25, 0.0],
            )?;
        }
        for &(bx, bz, br) in def.bumpers {
            ctx.draw_solid(
                MeshId::Core,
                Mat4::translate(bx, 0.42, bz).matmul(Mat4::scale(br * 1.4, 0.85, br * 1.4)),
                [0.99, 0.34, 0.32, 1.0],
                [0.85, 0.15, 0.55, 0.0],
            )?;
        }
        for &(px, pz) in def.boosts {
            ctx.draw_solid(
                MeshId::Tile,
                Mat4::translate(px, 0.04, pz).matmul(Mat4::scale(1.8, 0.08, 1.4)),
                [0.22, 0.94, 0.62, 1.0],
                [0.92, 0.10, 0.60, 0.0],
            )?;
        }
        for (idx, &(gx, gz)) in def.gems.iter().enumerate() {
            if (self.gem_mask & (1 << idx)) == 0 {
                let bob = 0.68 + (self.time_s * 3.0 + idx as f32).sin() * 0.14;
                ctx.draw_solid(
                    MeshId::Core,
                    Mat4::translate(gx, bob, gz).matmul(Mat4::scale(0.45, 0.55, 0.45)),
                    [0.99, 0.80, 0.20, 1.0],
                    [0.90, 0.25, 0.70, 0.0],
                )?;
            }
        }
        ctx.draw_solid(
            MeshId::Ring,
            Mat4::translate(def.goal.0, 0.92, def.goal.1).matmul(Mat4::scale(1.6, 1.6, 0.45)),
            [0.22, 0.94, 0.62, 1.0],
            [0.95, 0.18, 0.75, 0.0],
        )?;
        ctx.draw(
            MeshId::Ball,
            Mat4::translate(self.x, self.y + MARBLE_R, self.z).matmul(Mat4::scale(
                MARBLE_R * 2.0,
                MARBLE_R * 2.0,
                MARBLE_R * 2.0,
            )),
            [0.49, 0.83, 0.99, 1.0],
            [0.92, 0.28, 0.85, 0.0],
        )?;

        let gems = self.gem_mask.count_ones();
        let grade = if self.won {
            "S"
        } else if self.score >= 700 {
            "A"
        } else if self.score >= 300 {
            "B"
        } else {
            "C"
        };
        Ok(HudOut {
            m: [
                gems.to_string(),
                self.lives.to_string(),
                self.score.to_string(),
                format!("S{}", self.stage + 1),
                if self.hop_cd <= 0.0 { "READY" } else { "CD" }.to_owned(),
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
            overdrive: self.brake,
            summary: format!(
                "Summit Roll | Gems {gems} | Lives {} | Score {}",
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
    fn roll_hop_and_fork_undo_work() {
        let mut g = RollGame::new(20261228);
        let mut aud = Vec::new();
        let mut pulse = 0.0;
        let mut inp = idle();
        inp.act = IN_ACT_SPACE;
        g.tick(inp, &mut aud, &mut pulse);
        assert!(g.y > 0.0);
        assert!(g.score >= 15);
        for _ in 0..20 {
            let mut t = idle();
            t.held = 4;
            g.tick(t, &mut aud, &mut pulse);
        }
        assert!(g.z < -0.5);
        let mut u = idle();
        u.act = IN_ACT_U;
        g.tick(u, &mut aud, &mut pulse);
        assert!(g.undo_used);
        assert!((g.z - 0.0).abs() < 1e-4);
    }
}
