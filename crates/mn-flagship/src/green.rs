//! `Summit Green` — 3D Isometric Mini-Golf for Mandrh OS.

use crate::math::Mat4;
use crate::protocol::{
    AudioCue, HELD_DOWN, HELD_LEFT, HELD_RIGHT, HELD_UP, IN_ACT_1, IN_ACT_2, IN_ACT_3, IN_ACT_LEFT,
    IN_ACT_RIGHT, IN_ACT_SPACE, IN_ACT_U, MeshId,
};
use crate::{DrawCtx, FrameInput, HudOut};

const HALF_W: f32 = 5.4;
const HALF_Z: f32 = 7.4;

struct HoleDef {
    par: u8,
    tee: [f32; 2],
    cup: [f32; 2],
    bumpers: [[f32; 2]; 2],
    warp_a: [f32; 2],
    warp_b: [f32; 2],
}

const HOLES: [HoleDef; 3] = [
    HoleDef {
        par: 3,
        tee: [0.0, 5.4],
        cup: [0.0, -5.2],
        bumpers: [[-1.6, 0.2], [1.6, 0.2]],
        warp_a: [-3.4, 2.2],
        warp_b: [3.4, -2.6],
    },
    HoleDef {
        par: 4,
        tee: [-3.2, 5.4],
        cup: [3.2, -5.2],
        bumpers: [[0.0, 1.5], [0.0, -2.0]],
        warp_a: [-3.2, -2.8],
        warp_b: [2.8, 2.6],
    },
    HoleDef {
        par: 4,
        tee: [3.2, 5.4],
        cup: [-3.0, -5.4],
        bumpers: [[1.2, 0.8], [-1.2, -1.6]],
        warp_a: [3.6, -1.0],
        warp_b: [-2.6, 2.8],
    },
];

pub struct GreenGame {
    hole: usize,
    strokes: u8,
    total_strokes: u32,
    bx: f32,
    bz: f32,
    vx: f32,
    vz: f32,
    last_lie: [f32; 2],
    mulligan_used: bool,
    aim: f32,
    power: f32,
    fine_aim: bool,
    warp_cd: f32,
    pub won: bool,
    pub over: bool,
    caption: String,
}

impl GreenGame {
    pub fn new(_utc_day: u32) -> Self {
        let t = HOLES[0].tee;
        Self {
            hole: 0,
            strokes: 0,
            total_strokes: 0,
            bx: t[0],
            bz: t[1],
            vx: 0.0,
            vz: 0.0,
            last_lie: t,
            mulligan_used: false,
            aim: 0.0,
            power: 0.65,
            fine_aim: false,
            warp_cd: 0.0,
            won: false,
            over: false,
            caption: "A/D aim, 1/2 power, Space putt, 3 Mulligan, U Fine-Aim!".to_owned(),
        }
    }

    fn is_moving(&self) -> bool {
        self.vx * self.vx + self.vz * self.vz > 0.02
    }

    fn grade(&self) -> &'static str {
        if self.won && self.total_strokes <= 9 {
            "S"
        } else if self.won && self.total_strokes <= 11 {
            "A"
        } else if self.total_strokes <= 14 {
            "B"
        } else {
            "C"
        }
    }

    fn load_hole(&mut self, idx: usize) {
        let t = HOLES[idx].tee;
        self.hole = idx;
        self.strokes = 0;
        self.bx = t[0];
        self.bz = t[1];
        self.vx = 0.0;
        self.vz = 0.0;
        self.last_lie = t;
        self.mulligan_used = false;
        self.warp_cd = 0.0;
        self.aim = 0.0;
    }

    pub fn tick(&mut self, inp: FrameInput, audio: &mut Vec<u8>, pulse: &mut f32) {
        if self.over {
            return;
        }
        let dt = inp.dt;
        self.warp_cd = (self.warp_cd - dt).max(0.0);

        if (inp.act & IN_ACT_U) != 0 {
            self.fine_aim = !self.fine_aim;
            self.caption = if self.fine_aim {
                "Fine-Aim enabled (0.4x turn rate)."
            } else {
                "Standard aim speed."
            }
            .to_owned();
        }
        if (inp.act & IN_ACT_3) != 0 && !self.mulligan_used && self.strokes > 0 {
            self.mulligan_used = true;
            self.bx = self.last_lie[0];
            self.bz = self.last_lie[1];
            self.vx = 0.0;
            self.vz = 0.0;
            self.strokes = self.strokes.saturating_sub(1);
            self.total_strokes = self.total_strokes.saturating_sub(1);
            crate::push_cue(audio, AudioCue::Build);
            self.caption = "Mulligan used — ball reset to prior lie.".to_owned();
        }

        let turn_rate = if self.fine_aim { 0.85 } else { 2.1 };
        if (inp.held & HELD_LEFT) != 0 || (inp.act & IN_ACT_LEFT) != 0 {
            self.aim -= dt * turn_rate;
        }
        if (inp.held & HELD_RIGHT) != 0 || (inp.act & IN_ACT_RIGHT) != 0 {
            self.aim += dt * turn_rate;
        }
        if (inp.held & HELD_UP) != 0 || (inp.act & IN_ACT_1) != 0 {
            self.power = (self.power + dt * 0.75).min(1.0);
        }
        if (inp.held & HELD_DOWN) != 0 || (inp.act & IN_ACT_2) != 0 {
            self.power = (self.power - dt * 0.75).max(0.2);
        }

        if (inp.act & IN_ACT_SPACE) != 0 && !self.is_moving() {
            let speed = 4.2 + self.power * 9.8;
            self.last_lie = [self.bx, self.bz];
            self.vx = self.aim.sin() * speed;
            self.vz = -self.aim.cos() * speed;
            self.strokes = self.strokes.saturating_add(1);
            self.total_strokes = self.total_strokes.saturating_add(1);
            *pulse = 0.7;
            crate::push_cue(audio, AudioCue::FirePcr);
            self.caption = format!("Putt #{} ({:.0}% power)!", self.strokes, self.power * 100.0);
        }

        if !self.is_moving() {
            return;
        }
        self.bx += self.vx * dt;
        self.bz += self.vz * dt;
        let damp = (1.0 - dt * 1.45).max(0.0);
        self.vx *= damp;
        self.vz *= damp;

        // Arena wall reflections.
        if self.bx < -HALF_W + 0.35 {
            self.bx = -HALF_W + 0.35;
            self.vx = self.vx.abs() * 0.85;
            crate::push_cue(audio, AudioCue::FireSpire);
        }
        if self.bx > HALF_W - 0.35 {
            self.bx = HALF_W - 0.35;
            self.vx = -self.vx.abs() * 0.85;
            crate::push_cue(audio, AudioCue::FireSpire);
        }
        if self.bz < -HALF_Z + 0.35 {
            self.bz = -HALF_Z + 0.35;
            self.vz = self.vz.abs() * 0.85;
            crate::push_cue(audio, AudioCue::FireSpire);
        }
        if self.bz > HALF_Z - 0.35 {
            self.bz = HALF_Z - 0.35;
            self.vz = -self.vz.abs() * 0.85;
            crate::push_cue(audio, AudioCue::FireSpire);
        }

        let h = &HOLES[self.hole];
        // IOMMU bumper posts.
        for &[px, pz] in &h.bumpers {
            let dx = self.bx - px;
            let dz = self.bz - pz;
            let d = (dx * dx + dz * dz).sqrt();
            if d < 0.92 && d > 0.001 {
                let nx = dx / d;
                let nz = dz / d;
                self.bx = px + nx * 0.95;
                self.bz = pz + nz * 0.95;
                let spd = (self.vx * self.vx + self.vz * self.vz).sqrt().max(4.0);
                self.vx = nx * spd * 1.08;
                self.vz = nz * spd * 1.08;
                *pulse = 0.8;
                crate::push_cue(audio, AudioCue::FireRail);
            }
        }
        // PCR-11 Warp Pad pair.
        if self.warp_cd <= 0.0 {
            let da = (self.bx - h.warp_a[0]).hypot(self.bz - h.warp_a[1]);
            let db = (self.bx - h.warp_b[0]).hypot(self.bz - h.warp_b[1]);
            if da < 0.72 {
                self.bx = h.warp_b[0];
                self.bz = h.warp_b[1];
                self.warp_cd = 1.2;
                *pulse = 1.0;
                crate::push_cue(audio, AudioCue::WaveClear);
                self.caption = "PCR-11 Warp Pad triggered!".to_owned();
            } else if db < 0.72 {
                self.bx = h.warp_a[0];
                self.bz = h.warp_a[1];
                self.warp_cd = 1.2;
                *pulse = 1.0;
                crate::push_cue(audio, AudioCue::WaveClear);
                self.caption = "PCR-11 Warp Pad triggered!".to_owned();
            }
        }
        // Cup capture.
        let dc = (self.bx - h.cup[0]).hypot(self.bz - h.cup[1]);
        let spd = (self.vx * self.vx + self.vz * self.vz).sqrt();
        if dc < 0.62 && spd < 6.2 {
            if self.hole + 1 >= HOLES.len() {
                self.won = true;
                self.over = true;
                crate::push_cue(audio, AudioCue::Victory);
                self.caption = format!(
                    "VICTORY! 3 holes sunk in {} strokes — Grade {}.",
                    self.total_strokes,
                    self.grade()
                );
            } else {
                let next = self.hole + 1;
                crate::push_cue(audio, AudioCue::Upgrade);
                self.caption = format!(
                    "Hole {} sunk in {} strokes! Advancing to Hole {}/3.",
                    self.hole + 1,
                    self.strokes,
                    next + 1
                );
                self.load_hole(next);
            }
        } else if !self.is_moving() {
            self.vx = 0.0;
            self.vz = 0.0;
        }
    }

    pub fn render(&self, ctx: &mut DrawCtx<'_>) -> Result<HudOut, u32> {
        let h = &HOLES[self.hole];
        let eye = [ctx.cam_angle.sin() * 3.5, 11.8, 12.2];
        ctx.clear([0.048, 0.072, 0.095])?;
        ctx.camera(eye, [0.0, 0.0, -0.3], 0.72)?;

        // Alpine green turf & walls.
        ctx.draw(
            MeshId::Tile,
            Mat4::translate(0.0, -0.25, 0.0).matmul(Mat4::scale(11.4, 0.7, 15.6)),
            [0.12, 0.30, 0.25, 1.0],
            [0.3, 0.06, 0.0, 0.0],
        )?;
        for sx in [-HALF_W, HALF_W] {
            ctx.draw(
                MeshId::Tile,
                Mat4::translate(sx, 0.28, 0.0).matmul(Mat4::scale(0.45, 2.6, 15.6)),
                [0.49, 0.83, 0.99, 1.0],
                [0.7, 0.22, 0.0, 0.0],
            )?;
        }
        // Warp pads.
        for wp in [h.warp_a, h.warp_b] {
            ctx.draw(
                MeshId::Ring,
                Mat4::translate(wp[0], 0.08, wp[1])
                    .matmul(Mat4::rotate_x(1.57))
                    .matmul(Mat4::scale(0.68, 0.68, 0.68)),
                [0.753, 0.518, 0.988, 1.0],
                [1.0, 0.55, 0.0, 0.0],
            )?;
        }
        // Bumper posts.
        for &[px, pz] in &h.bumpers {
            ctx.draw(
                MeshId::TurretPcr,
                Mat4::translate(px, 0.0, pz).matmul(Mat4::scale(1.15, 0.95, 1.15)),
                if ctx.cvd {
                    [0.95, 0.82, 0.25, 1.0]
                } else {
                    [0.957, 0.447, 0.714, 1.0]
                },
                [0.95, 0.45, 0.0, 0.0],
            )?;
        }
        // Cup & flag spire.
        ctx.draw(
            MeshId::Ring,
            Mat4::translate(h.cup[0], 0.06, h.cup[1])
                .matmul(Mat4::rotate_x(1.57))
                .matmul(Mat4::scale(0.58, 0.58, 0.58)),
            [0.992, 0.643, 0.686, 1.0],
            [1.0, 0.6, 0.0, 0.0],
        )?;
        ctx.draw(
            MeshId::Core,
            Mat4::translate(h.cup[0], 0.0, h.cup[1]).matmul(Mat4::scale(0.22, 1.1, 0.22)),
            [0.992, 0.643, 0.686, 1.0],
            [1.0, 0.5, 0.0, 0.0],
        )?;
        // Aim guide beam when stationary.
        if !self.is_moving() && !self.over {
            let len = 1.4 + self.power * 2.8;
            ctx.draw_solid(
                MeshId::Beam,
                Mat4::translate(self.bx, 0.28, self.bz)
                    .matmul(Mat4::rotate_y(core::f32::consts::PI - self.aim))
                    .matmul(Mat4::scale(1.0, 1.0, len)),
                [0.34, 0.92, 0.78, 1.0],
                [1.0, 0.95, 0.0, 0.0],
            )?;
        }
        // Golf ball.
        ctx.draw(
            MeshId::Ball,
            Mat4::translate(self.bx, 0.30, self.bz).matmul(Mat4::scale(0.95, 0.95, 0.95)),
            [0.96, 0.98, 1.0, 1.0],
            [1.0, 0.8, 0.0, 0.0],
        )?;

        let deg = (self.aim.to_degrees() % 360.0).round() as i32;
        let grade = self.grade();
        Ok(HudOut {
            m: [
                format!("{}/3", self.hole + 1),
                h.par.to_string(),
                self.strokes.to_string(),
                self.total_strokes.to_string(),
                format!("{:.0}%", self.power * 100.0),
                format!("{deg}deg"),
                if self.is_moving() { "ROLL" } else { "AIM" }.to_owned(),
            ],
            grade,
            caption: self.caption.clone(),
            won: self.won,
            over: self.over,
            overdrive: self.is_moving(),
            summary: format!(
                "Summit Green | Hole {}/3 | Grade {grade} | Total {} strokes",
                self.hole + 1,
                self.total_strokes
            ),
        })
    }
}
