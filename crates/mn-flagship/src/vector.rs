//! `Summit Vector` — 3D Isometric Drift Racer for Mandrh OS.

use crate::math::Mat4;
use crate::protocol::{
    AudioCue, HELD_LEFT, HELD_RIGHT, HELD_SPACE, IN_ACT_1, IN_ACT_2, IN_ACT_3, IN_ACT_LEFT,
    IN_ACT_RIGHT, IN_ACT_SPACE, IN_ACT_U, MeshId,
};
use crate::{DrawCtx, FrameInput, HudOut};

const TRACK_RX: f32 = 8.4;
const TRACK_RZ: f32 = 5.4;
const GATE_COUNT: usize = 6;

pub struct VectorGame {
    theta: f32,
    lane: f32,
    speed: f32,
    lap: u8,
    gates_hit: u32,
    last_gate: usize,
    boost: f32,
    drift_charge: f32,
    score: u32,
    ghost_on: bool,
    ghost_theta: f32,
    overclock_t: f32,
    elapsed: f32,
    pub won: bool,
    pub over: bool,
    caption: String,
}

impl VectorGame {
    pub fn new(_utc_day: u32) -> Self {
        Self {
            theta: 0.0,
            lane: 0.0,
            speed: 0.58,
            lap: 1,
            gates_hit: 0,
            last_gate: GATE_COUNT,
            boost: 100.0,
            drift_charge: 0.0,
            score: 0,
            ghost_on: true,
            ghost_theta: 0.0,
            overclock_t: 0.0,
            elapsed: 0.0,
            won: false,
            over: false,
            caption: "Hold A/D to steer, Space/1 Nitro, 2 Drift, 3 Toggle Fork-World Ghost!"
                .to_owned(),
        }
    }

    fn pos_on_track(theta: f32, lane: f32) -> [f32; 3] {
        [
            (TRACK_RX + lane) * theta.cos(),
            0.25,
            (TRACK_RZ + lane) * theta.sin(),
        ]
    }

    fn grade(&self) -> &'static str {
        if self.won && self.elapsed <= 34.0 {
            "S"
        } else if self.score >= 1_800 {
            "A"
        } else if self.score >= 900 {
            "B"
        } else {
            "C"
        }
    }

    pub fn tick(&mut self, inp: FrameInput, audio: &mut Vec<u8>, pulse: &mut f32) {
        if self.over {
            return;
        }
        let dt = inp.dt;
        self.elapsed += dt;
        self.overclock_t = (self.overclock_t - dt).max(0.0);

        let steer_l = (inp.held & HELD_LEFT) != 0 || (inp.act & IN_ACT_LEFT) != 0;
        let steer_r = (inp.held & HELD_RIGHT) != 0 || (inp.act & IN_ACT_RIGHT) != 0;
        let drifting = (inp.act & IN_ACT_2) != 0;
        if (inp.act & IN_ACT_3) != 0 {
            self.ghost_on = !self.ghost_on;
            self.caption = if self.ghost_on {
                "Fork-World Ghost pace craft visible."
            } else {
                "Fork-World Ghost hidden."
            }
            .to_owned();
        }
        if (inp.act & IN_ACT_U) != 0 && self.boost >= 45.0 {
            self.boost -= 45.0;
            self.overclock_t = 3.0;
            *pulse = 1.0;
            crate::push_cue(audio, AudioCue::Upgrade);
            self.caption = "Apex Overclock active — +35% speed for 3s!".to_owned();
        }
        if steer_l {
            self.lane = (self.lane - dt * 4.4).max(-1.6);
        }
        if steer_r {
            self.lane = (self.lane + dt * 4.4).min(1.6);
        }
        if drifting {
            self.drift_charge = (self.drift_charge + 24.0).min(100.0);
            self.boost = (self.boost + 18.0).min(100.0);
            self.score = self.score.saturating_add(40);
            crate::push_cue(audio, AudioCue::FirePcr);
            self.caption = "Drift charged +18 nitro!".to_owned();
        } else {
            self.drift_charge = (self.drift_charge - dt * 12.0).max(0.0);
        }

        let boosting = ((inp.held & HELD_SPACE) != 0 || (inp.act & (IN_ACT_SPACE | IN_ACT_1) != 0))
            && self.boost > 5.0;
        let mut target_spd = 0.62 - self.lane.abs() * 0.05;
        if boosting {
            target_spd += 0.44;
            self.boost = (self.boost - dt * 34.0).max(0.0);
            *pulse = 0.6;
            crate::push_cue(audio, AudioCue::FireRail);
        } else {
            self.boost = (self.boost + dt * 12.0).min(100.0);
        }
        if self.overclock_t > 0.0 {
            target_spd += 0.25;
        }
        self.speed += (target_spd - self.speed) * (dt * 4.0).min(1.0);

        let prev_theta = self.theta;
        self.theta += self.speed * dt;
        self.ghost_theta += 0.66 * dt;

        // Check apex nitro gates.
        let norm_t = self.theta % core::f32::consts::TAU;
        let gate_idx = ((norm_t / core::f32::consts::TAU) * GATE_COUNT as f32) as usize;
        if gate_idx != self.last_gate {
            let gate_lane = if gate_idx.is_multiple_of(2) {
                -0.7
            } else {
                0.7
            };
            if (self.lane - gate_lane).abs() < 1.1 {
                self.gates_hit += 1;
                self.boost = (self.boost + 25.0).min(100.0);
                self.score = self.score.saturating_add(150);
                crate::push_cue(audio, AudioCue::WaveClear);
                self.caption = format!("Apex Gate {} cleared! +25 boost.", self.gates_hit);
            }
            self.last_gate = gate_idx;
        }

        if prev_theta < f32::from(self.lap) * core::f32::consts::TAU
            && self.theta >= f32::from(self.lap) * core::f32::consts::TAU
        {
            self.score = self.score.saturating_add(300);
            if self.lap >= 3 {
                self.won = true;
                self.over = true;
                crate::push_cue(audio, AudioCue::Victory);
                self.caption = format!(
                    "FINISH! 3 laps complete in {:.1}s — Grade {}.",
                    self.elapsed,
                    self.grade()
                );
            } else {
                self.lap += 1;
                crate::push_cue(audio, AudioCue::Build);
                self.caption = format!("LAP {}/3!", self.lap);
            }
        }
    }

    pub fn render(&self, ctx: &mut DrawCtx<'_>) -> Result<HudOut, u32> {
        let p = Self::pos_on_track(self.theta, self.lane);
        let eye = [ctx.cam_angle.sin() * 2.5, 13.8, 13.2];
        ctx.clear([0.062, 0.072, 0.118])?;
        ctx.camera(eye, [0.0, 0.0, 0.0], 0.74)?;

        // Track surface tiles around ellipse.
        for i in 0..32 {
            let a = (i as f32 / 32.0) * core::f32::consts::TAU;
            let tp = Self::pos_on_track(a, 0.0);
            let tangent = -a.sin().atan2(a.cos());
            ctx.draw(
                MeshId::Tile,
                Mat4::translate(tp[0], -0.1, tp[2])
                    .matmul(Mat4::rotate_y(tangent))
                    .matmul(Mat4::scale(3.6, 1.0, 2.2)),
                if i == 0 {
                    [0.992, 0.643, 0.686, 1.0]
                } else {
                    [0.18, 0.21, 0.30, 1.0]
                },
                [0.25, if i == 0 { 0.45 } else { 0.04 }, 0.0, 0.0],
            )?;
        }
        // Apex nitro gates.
        for gi in 0..GATE_COUNT {
            let ga = (gi as f32 / GATE_COUNT as f32) * core::f32::consts::TAU;
            let gl = if gi.is_multiple_of(2) { -0.7 } else { 0.7 };
            let gp = Self::pos_on_track(ga, gl);
            ctx.draw(
                MeshId::Ring,
                Mat4::translate(gp[0], 0.85, gp[2])
                    .matmul(Mat4::rotate_y(ga))
                    .matmul(Mat4::scale(0.85, 0.85, 0.85)),
                if ctx.cvd {
                    [0.95, 0.82, 0.25, 1.0]
                } else {
                    [0.49, 0.83, 0.99, 1.0]
                },
                [0.9, 0.48, 0.0, 0.0],
            )?;
        }
        // Center alpine beacon.
        ctx.draw(
            MeshId::Core,
            Mat4::translate(0.0, 0.0, 0.0).matmul(Mat4::scale(1.4, 1.8, 1.4)),
            [0.753, 0.518, 0.988, 1.0],
            [0.8, 0.3, 0.0, 0.0],
        )?;
        // Fork-World Ghost pace craft.
        if self.ghost_on {
            let gp = Self::pos_on_track(self.ghost_theta, 0.0);
            let yaw =
                -(TRACK_RZ * self.ghost_theta.cos()).atan2(-TRACK_RX * self.ghost_theta.sin());
            ctx.draw(
                MeshId::Craft,
                Mat4::translate(gp[0], gp[1] + 0.1, gp[2])
                    .matmul(Mat4::rotate_y(yaw))
                    .matmul(Mat4::scale(0.95, 0.95, 0.95)),
                [0.49, 0.83, 0.99, 0.55],
                [0.6, 0.5, 0.0, 0.0],
            )?;
        }
        // Player craft.
        let yaw = -(TRACK_RZ * self.theta.cos()).atan2(-TRACK_RX * self.theta.sin());
        ctx.draw(
            MeshId::Craft,
            Mat4::translate(p[0], p[1] + 0.12, p[2])
                .matmul(Mat4::rotate_y(yaw))
                .matmul(Mat4::rotate_z(self.lane * -0.18))
                .matmul(Mat4::scale(1.08, 1.08, 1.08)),
            if self.overclock_t > 0.0 {
                [0.992, 0.643, 0.686, 1.0]
            } else {
                [0.957, 0.447, 0.714, 1.0]
            },
            [1.0, 0.55, 0.0, 0.0],
        )?;
        let kmh = (self.speed * 340.0).round() as u32;
        let gap = (self.theta - self.ghost_theta) * 10.0;
        let grade = self.grade();
        Ok(HudOut {
            m: [
                format!("{}/3", self.lap),
                format!("{kmh}"),
                format!("{:.0}%", self.boost),
                self.score.to_string(),
                self.gates_hit.to_string(),
                format!("{gap:+.1}m"),
                format!("{:.0}%", self.drift_charge),
            ],
            grade,
            caption: self.caption.clone(),
            won: self.won,
            over: self.over,
            overdrive: self.overclock_t > 0.0,
            summary: format!(
                "Summit Vector | Lap {}/3 | Grade {grade} | Score {} | {kmh} km/h",
                self.lap, self.score
            ),
        })
    }
}
