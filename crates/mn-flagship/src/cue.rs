//! `Summit Cue` — 3D Isometric Billiards for Mandrh OS.

use crate::math::Mat4;
use crate::protocol::{
    AudioCue, HELD_DOWN, HELD_LEFT, HELD_RIGHT, HELD_UP, IN_ACT_1, IN_ACT_2, IN_ACT_3, IN_ACT_LEFT,
    IN_ACT_RIGHT, IN_ACT_SPACE, IN_ACT_U, MeshId,
};
use crate::{DrawCtx, FrameInput, HudOut};

const HALF_W: f32 = 5.0;
const HALF_Z: f32 = 8.2;
const BALL_R: f32 = 0.34;
const POCKET_R: f32 = 0.62;
const KITCHEN: [f32; 2] = [0.0, 4.4];
const SUBSTEPS: usize = 4;

const POCKETS: [[f32; 2]; 6] = [
    [-4.85, -8.05],
    [4.85, -8.05],
    [-4.85, 8.05],
    [4.85, 8.05],
    [-4.95, 0.0],
    [4.95, 0.0],
];

struct RackDef {
    par_shots: u32,
    positions: &'static [[f32; 2]],
}

const RACK_1: [[f32; 2]; 4] = [[0.0, -3.4], [-0.72, -4.15], [0.72, -4.15], [0.0, -4.9]];

const RACK_2: [[f32; 2]; 6] = [
    [0.0, -3.1],
    [-0.4, -3.82],
    [0.4, -3.82],
    [-0.8, -4.54],
    [0.0, -4.54],
    [0.8, -4.54],
];

const RACK_3: [[f32; 2]; 8] = [
    [0.0, -2.9],
    [-0.42, -3.62],
    [0.42, -3.62],
    [-0.84, -4.34],
    [0.0, -4.34],
    [0.84, -4.34],
    [-0.42, -5.06],
    [0.42, -5.06],
];

const RACKS: [RackDef; 3] = [
    RackDef {
        par_shots: 6,
        positions: &RACK_1,
    },
    RackDef {
        par_shots: 8,
        positions: &RACK_2,
    },
    RackDef {
        par_shots: 10,
        positions: &RACK_3,
    },
];

const BALL_PALETTE: [[f32; 4]; 8] = [
    [0.98, 0.78, 0.22, 1.0],
    [0.32, 0.72, 0.98, 1.0],
    [0.96, 0.42, 0.36, 1.0],
    [0.72, 0.48, 0.98, 1.0],
    [0.96, 0.56, 0.24, 1.0],
    [0.28, 0.86, 0.62, 1.0],
    [0.94, 0.46, 0.72, 1.0],
    [0.82, 0.86, 0.94, 1.0],
];

const BALL_PALETTE_CVD: [[f32; 4]; 8] = [
    [0.95, 0.88, 0.20, 1.0],
    [0.25, 0.62, 0.98, 1.0],
    [0.92, 0.52, 0.14, 1.0],
    [0.64, 0.76, 0.96, 1.0],
    [0.98, 0.72, 0.36, 1.0],
    [0.16, 0.46, 0.78, 1.0],
    [0.88, 0.60, 0.82, 1.0],
    [0.94, 0.94, 0.96, 1.0],
];

#[derive(Clone, Copy)]
struct Ball {
    x: f32,
    z: f32,
    vx: f32,
    vz: f32,
    active: bool,
    is_cue: bool,
    banked: bool,
    color_idx: u8,
}

#[derive(Clone)]
struct UndoSnap {
    balls: Vec<Ball>,
    shots: u32,
    score: u32,
}

pub struct CueGame {
    rack: usize,
    shots: u32,
    total_shots: u32,
    score: u32,
    aim: f32,
    power: f32,
    fine_aim: bool,
    undo_used: bool,
    scratched: bool,
    scratch_banner: bool,
    balls: Vec<Ball>,
    snapshot: Option<UndoSnap>,
    pub won: bool,
    pub over: bool,
    caption: String,
}

impl CueGame {
    pub fn new(_utc_day: u32) -> Self {
        let mut g = Self {
            rack: 0,
            shots: 0,
            total_shots: 0,
            score: 0,
            aim: 0.0,
            power: 0.70,
            fine_aim: false,
            undo_used: false,
            scratched: false,
            scratch_banner: false,
            balls: Vec::with_capacity(9),
            snapshot: None,
            won: false,
            over: false,
            caption: "A/D aim, 1/2 power, Space shoot, 3 Fork-Undo, U Fine-Aim!".to_owned(),
        };
        g.load_rack(0);
        g
    }

    fn load_rack(&mut self, idx: usize) {
        self.rack = idx;
        self.shots = 0;
        self.undo_used = false;
        self.scratched = false;
        self.scratch_banner = false;
        self.aim = 0.0;
        self.snapshot = None;
        self.balls.clear();
        self.balls.push(Ball {
            x: KITCHEN[0],
            z: KITCHEN[1],
            vx: 0.0,
            vz: 0.0,
            active: true,
            is_cue: true,
            banked: false,
            color_idx: 0,
        });
        for (i, &[px, pz]) in RACKS[idx].positions.iter().enumerate() {
            self.balls.push(Ball {
                x: px,
                z: pz,
                vx: 0.0,
                vz: 0.0,
                active: true,
                is_cue: false,
                banked: false,
                color_idx: (i % BALL_PALETTE.len()) as u8,
            });
        }
    }

    fn any_moving(&self) -> bool {
        self.balls
            .iter()
            .any(|b| b.active && (b.vx * b.vx + b.vz * b.vz > 0.025))
    }

    fn remaining_targets(&self) -> usize {
        self.balls.iter().filter(|b| b.active && !b.is_cue).count()
    }

    fn grade(&self) -> &'static str {
        let total_par: u32 = RACKS.iter().map(|r| r.par_shots).sum();
        if self.won && self.total_shots <= total_par {
            "S"
        } else if self.won && self.total_shots <= total_par + 6 {
            "A"
        } else if self.score >= 400 {
            "B"
        } else {
            "C"
        }
    }

    fn take_shot(&mut self, audio: &mut Vec<u8>, pulse: &mut f32) {
        if self.any_moving() || self.over {
            return;
        }
        self.snapshot = Some(UndoSnap {
            balls: self.balls.clone(),
            shots: self.shots,
            score: self.score,
        });
        for b in &mut self.balls {
            if !b.is_cue {
                b.banked = false;
            }
        }
        let speed = 5.0 + self.power * 13.5;
        if let Some(cue) = self.balls.iter_mut().find(|b| b.is_cue) {
            cue.active = true;
            cue.vx = self.aim.sin() * speed;
            cue.vz = -self.aim.cos() * speed;
        }
        self.shots = self.shots.saturating_add(1);
        self.total_shots = self.total_shots.saturating_add(1);
        self.scratch_banner = false;
        *pulse = 0.72;
        crate::push_cue(audio, AudioCue::FirePcr);
        self.caption = format!("Shot #{} ({:.0}% power)!", self.shots, self.power * 100.0);
    }

    fn restore_undo(&mut self, audio: &mut Vec<u8>) {
        if self.undo_used {
            return;
        }
        let Some(snap) = self.snapshot.take() else {
            return;
        };
        let shot_diff = self.shots.saturating_sub(snap.shots);
        self.balls = snap.balls;
        self.shots = snap.shots;
        self.total_shots = self.total_shots.saturating_sub(shot_diff);
        self.score = snap.score;
        self.scratched = false;
        self.scratch_banner = false;
        self.undo_used = true;
        crate::push_cue(audio, AudioCue::Build);
        self.caption = "Fork-Undo restored pre-shot rack state (1/rack).".to_owned();
    }

    fn resolve_ball_collisions(&mut self, audio: &mut Vec<u8>, pulse: &mut f32) {
        let min_dist = BALL_R * 2.0;
        let n = self.balls.len();
        for i in 0..n {
            if !self.balls[i].active {
                continue;
            }
            for j in (i + 1)..n {
                if !self.balls[j].active {
                    continue;
                }
                let dx = self.balls[j].x - self.balls[i].x;
                let dz = self.balls[j].z - self.balls[i].z;
                let dist_sq = dx * dx + dz * dz;
                if dist_sq >= min_dist * min_dist || dist_sq <= 1e-6 {
                    continue;
                }
                let dist = dist_sq.sqrt();
                let nx = dx / dist;
                let nz = dz / dist;
                let overlap = (min_dist - dist) * 0.505;
                self.balls[i].x -= nx * overlap;
                self.balls[i].z -= nz * overlap;
                self.balls[j].x += nx * overlap;
                self.balls[j].z += nz * overlap;

                let rvx = self.balls[j].vx - self.balls[i].vx;
                let rvz = self.balls[j].vz - self.balls[i].vz;
                let rel_norm = rvx * nx + rvz * nz;
                if rel_norm >= 0.0 {
                    continue;
                }
                let impulse = -0.96 * rel_norm;
                self.balls[i].vx -= nx * impulse;
                self.balls[i].vz -= nz * impulse;
                self.balls[j].vx += nx * impulse;
                self.balls[j].vz += nz * impulse;
                if impulse > 1.8 {
                    *pulse = (*pulse).max(0.45);
                    crate::push_cue(audio, AudioCue::FireSpire);
                }
            }
        }
    }

    fn step_physics(&mut self, dt: f32, audio: &mut Vec<u8>, pulse: &mut f32) {
        let sub_dt = dt / (SUBSTEPS as f32);
        let wall_x = HALF_W - BALL_R;
        let wall_z = HALF_Z - BALL_R;

        for _ in 0..SUBSTEPS {
            let damp = (1.0 - sub_dt * 1.15).max(0.0);
            for b in &mut self.balls {
                if !b.active {
                    continue;
                }
                b.x += b.vx * sub_dt;
                b.z += b.vz * sub_dt;
                b.vx *= damp;
                b.vz *= damp;

                // Skip cushion clamping when entering a pocket mouth so straight-in pots stay unbanked.
                let near_pocket = POCKETS
                    .iter()
                    .any(|&[px, pz]| (b.x - px).hypot(b.z - pz) < POCKET_R);
                if near_pocket {
                    continue;
                }

                // Cushion bounce with Capability Ricochet flag on object balls.
                if b.x < -wall_x {
                    b.x = -wall_x;
                    b.vx = b.vx.abs() * 0.84;
                    if !b.is_cue {
                        b.banked = true;
                    }
                    crate::push_cue(audio, AudioCue::FireRail);
                } else if b.x > wall_x {
                    b.x = wall_x;
                    b.vx = -b.vx.abs() * 0.84;
                    if !b.is_cue {
                        b.banked = true;
                    }
                    crate::push_cue(audio, AudioCue::FireRail);
                }
                if b.z < -wall_z {
                    b.z = -wall_z;
                    b.vz = b.vz.abs() * 0.84;
                    if !b.is_cue {
                        b.banked = true;
                    }
                    crate::push_cue(audio, AudioCue::FireRail);
                } else if b.z > wall_z {
                    b.z = wall_z;
                    b.vz = -b.vz.abs() * 0.84;
                    if !b.is_cue {
                        b.banked = true;
                    }
                    crate::push_cue(audio, AudioCue::FireRail);
                }
            }

            self.resolve_ball_collisions(audio, pulse);

            // Pocket capture checks.
            for b in &mut self.balls {
                if !b.active {
                    continue;
                }
                let pocketed = POCKETS
                    .iter()
                    .any(|&[px, pz]| (b.x - px).hypot(b.z - pz) < POCKET_R);
                if !pocketed {
                    continue;
                }
                b.active = false;
                b.vx = 0.0;
                b.vz = 0.0;
                if b.is_cue {
                    self.scratched = true;
                    self.scratch_banner = true;
                    self.score = self.score.saturating_sub(50);
                    crate::push_cue(audio, AudioCue::CoreHit);
                    self.caption = "SCRATCH! Cue ball returns to kitchen (-50 pts).".to_owned();
                } else {
                    let pts = if b.banked { 200 } else { 100 };
                    self.score = self.score.saturating_add(pts);
                    *pulse = 0.9;
                    crate::push_cue(audio, AudioCue::Upgrade);
                    self.caption = if b.banked {
                        "Capability Ricochet! 2x bank pot (+200 pts).".to_owned()
                    } else {
                        "Target pocketed (+100 pts).".to_owned()
                    };
                }
            }
        }

        if !self.any_moving() {
            for b in &mut self.balls {
                b.vx = 0.0;
                b.vz = 0.0;
            }
            if self.scratched {
                self.scratched = false;
                if let Some(cue) = self.balls.iter_mut().find(|b| b.is_cue) {
                    cue.active = true;
                    cue.x = KITCHEN[0];
                    cue.z = KITCHEN[1];
                }
            }
            if self.remaining_targets() == 0 {
                if self.rack + 1 >= RACKS.len() {
                    self.won = true;
                    self.over = true;
                    crate::push_cue(audio, AudioCue::Victory);
                    self.caption = format!(
                        "VICTORY! 3 racks cleared in {} shots — Grade {}.",
                        self.total_shots,
                        self.grade()
                    );
                } else {
                    let next = self.rack + 1;
                    crate::push_cue(audio, AudioCue::WaveClear);
                    self.caption =
                        format!("Rack {} cleared! Advancing to Rack {}/3.", next, next + 1);
                    self.load_rack(next);
                }
            }
        }
    }

    pub fn tick(&mut self, inp: FrameInput, audio: &mut Vec<u8>, pulse: &mut f32) {
        if self.over {
            return;
        }
        let dt = inp.dt;

        if (inp.act & IN_ACT_U) != 0 {
            self.fine_aim = !self.fine_aim;
            self.caption = if self.fine_aim {
                "Fine-Aim enabled (0.4x turn rate)."
            } else {
                "Standard aim speed."
            }
            .to_owned();
        }
        if (inp.act & IN_ACT_3) != 0 {
            self.restore_undo(audio);
        }

        let turn_rate = if self.fine_aim { 0.72 } else { 1.8 };
        if (inp.held & HELD_LEFT) != 0 || (inp.act & IN_ACT_LEFT) != 0 {
            self.aim -= dt * turn_rate;
        }
        if (inp.held & HELD_RIGHT) != 0 || (inp.act & IN_ACT_RIGHT) != 0 {
            self.aim += dt * turn_rate;
        }
        if (inp.held & HELD_UP) != 0 || (inp.act & IN_ACT_1) != 0 {
            self.power = (self.power + dt * 0.7).min(1.0);
        }
        if (inp.held & HELD_DOWN) != 0 || (inp.act & IN_ACT_2) != 0 {
            self.power = (self.power - dt * 0.7).max(0.25);
        }
        if (inp.act & IN_ACT_SPACE) != 0 {
            self.take_shot(audio, pulse);
        }

        if self.any_moving() {
            self.step_physics(dt, audio, pulse);
        }
    }

    fn ray_first_rail(&self, ox: f32, oz: f32, dx: f32, dz: f32) -> (f32, f32, f32, f32) {
        let wx = HALF_W - BALL_R;
        let wz = HALF_Z - BALL_R;
        let mut best_t = 22.0_f32;
        let mut nx = 0.0_f32;
        let mut nz = 0.0_f32;

        if dx > 1e-4 {
            let t = (wx - ox) / dx;
            if t > 0.0 && t < best_t {
                best_t = t;
                nx = -1.0;
                nz = 0.0;
            }
        } else if dx < -1e-4 {
            let t = (-wx - ox) / dx;
            if t > 0.0 && t < best_t {
                best_t = t;
                nx = 1.0;
                nz = 0.0;
            }
        }
        if dz > 1e-4 {
            let t = (wz - oz) / dz;
            if t > 0.0 && t < best_t {
                best_t = t;
                nx = 0.0;
                nz = -1.0;
            }
        } else if dz < -1e-4 {
            let t = (-wz - oz) / dz;
            if t > 0.0 && t < best_t {
                best_t = t;
                nx = 0.0;
                nz = 1.0;
            }
        }
        (ox + dx * best_t, oz + dz * best_t, nx, nz)
    }

    pub fn render(&self, ctx: &mut DrawCtx<'_>) -> Result<HudOut, u32> {
        let eye = [ctx.cam_angle.sin() * 3.8, 12.6, 13.0];
        ctx.clear([0.042, 0.056, 0.078])?;
        ctx.camera(eye, [0.0, 0.0, -0.4], 0.72)?;

        // Basalt apron and dark-slate playing felt.
        ctx.draw(
            MeshId::Tile,
            Mat4::translate(0.0, -0.42, 0.0).matmul(Mat4::scale(11.6, 0.9, 18.0)),
            [0.09, 0.11, 0.15, 1.0],
            [0.5, 0.12, 0.0, 0.0],
        )?;
        ctx.draw(
            MeshId::Tile,
            Mat4::translate(0.0, -0.18, 0.0).matmul(Mat4::scale(10.0, 0.36, 16.4)),
            [0.10, 0.24, 0.28, 1.0],
            [0.35, 0.08, 0.0, 0.0],
        )?;
        // Warm brass/amber cushion rails.
        for sx in [-HALF_W - 0.22, HALF_W + 0.22] {
            ctx.draw(
                MeshId::Tile,
                Mat4::translate(sx, 0.24, 0.0).matmul(Mat4::scale(0.44, 0.72, 16.8)),
                [0.82, 0.62, 0.28, 1.0],
                [0.75, 0.24, 0.0, 0.0],
            )?;
        }
        for sz in [-HALF_Z - 0.22, HALF_Z + 0.22] {
            ctx.draw(
                MeshId::Tile,
                Mat4::translate(0.0, 0.24, sz).matmul(Mat4::scale(10.88, 0.72, 0.44)),
                [0.82, 0.62, 0.28, 1.0],
                [0.75, 0.24, 0.0, 0.0],
            )?;
        }
        // Six glowing pocket rings.
        for &[px, pz] in &POCKETS {
            ctx.draw(
                MeshId::Ring,
                Mat4::translate(px, 0.06, pz)
                    .matmul(Mat4::rotate_x(1.57))
                    .matmul(Mat4::scale(0.62, 0.62, 0.62)),
                [0.992, 0.643, 0.686, 1.0],
                [1.0, 0.65, 0.0, 0.0],
            )?;
        }

        // Balls.
        let palette = if ctx.cvd {
            &BALL_PALETTE_CVD
        } else {
            &BALL_PALETTE
        };
        for b in &self.balls {
            if !b.active {
                continue;
            }
            let color = if b.is_cue {
                [0.97, 0.98, 1.0, 1.0]
            } else {
                palette[(b.color_idx as usize) % palette.len()]
            };
            ctx.draw(
                MeshId::Ball,
                Mat4::translate(b.x, 0.28, b.z).matmul(Mat4::scale(0.92, 0.92, 0.92)),
                color,
                [1.0, 0.78, 0.0, 0.0],
            )?;
        }

        // Tapered cue stick, dotted aim guide, and X-Ray rail reflection preview.
        if !self.any_moving()
            && !self.over
            && let Some(cue) = self.balls.iter().find(|b| b.is_cue && b.active)
        {
            let dx = self.aim.sin();
            let dz = -self.aim.cos();
            let pullback = 0.75 + self.power * 1.1;
            let cx = cue.x - dx * pullback;
            let cz = cue.z - dz * pullback;
            ctx.draw_solid(
                MeshId::Beam,
                Mat4::translate(cx, 0.34, cz)
                    .matmul(Mat4::rotate_y(core::f32::consts::PI - self.aim))
                    .matmul(Mat4::scale(0.65, 0.65, -2.4)),
                [0.92, 0.74, 0.42, 1.0],
                [0.9, 0.35, 0.0, 0.0],
            )?;

            // Dotted aim line ahead of cue ball.
            for step in 1..=6 {
                let dist = step as f32 * 0.72;
                let ax = cue.x + dx * dist;
                let az = cue.z + dz * dist;
                if ax.abs() > HALF_W - BALL_R || az.abs() > HALF_Z - BALL_R {
                    break;
                }
                ctx.draw_solid(
                    MeshId::Tile,
                    Mat4::translate(ax, 0.14, az).matmul(Mat4::scale(0.14, 0.08, 0.14)),
                    [0.34, 0.92, 0.78, 1.0],
                    [1.0, 0.92, 0.0, 0.0],
                )?;
            }

            // X-Ray Laser Reflection preview showing first rail bounce.
            if ctx.xray {
                let (hx, hz, nx, nz) = self.ray_first_rail(cue.x, cue.z, dx, dz);
                let dot = dx * nx + dz * nz;
                let rdx = dx - 2.0 * dot * nx;
                let rdz = dz - 2.0 * dot * nz;
                ctx.draw_solid(
                    MeshId::Ring,
                    Mat4::translate(hx, 0.18, hz)
                        .matmul(Mat4::rotate_x(1.57))
                        .matmul(Mat4::scale(0.32, 0.32, 0.32)),
                    [0.49, 0.83, 0.99, 1.0],
                    [1.0, 0.95, 0.0, 0.0],
                )?;
                for step in 1..=5 {
                    let dist = step as f32 * 0.75;
                    let bx = hx + rdx * dist;
                    let bz = hz + rdz * dist;
                    if bx.abs() > HALF_W - BALL_R || bz.abs() > HALF_Z - BALL_R {
                        break;
                    }
                    ctx.draw_solid(
                        MeshId::Tile,
                        Mat4::translate(bx, 0.16, bz).matmul(Mat4::scale(0.16, 0.10, 0.16)),
                        [0.49, 0.83, 0.99, 1.0],
                        [1.0, 0.95, 0.0, 0.0],
                    )?;
                }
            }
        }

        let deg = (self.aim.to_degrees() % 360.0).round() as i32;
        let mode = if self.won {
            "WON"
        } else if self.any_moving() {
            "ROLL"
        } else if self.scratch_banner {
            "SCRATCH"
        } else {
            "AIM"
        };
        let grade = self.grade();
        Ok(HudOut {
            m: [
                format!("{}/3", self.rack + 1),
                self.remaining_targets().to_string(),
                self.shots.to_string(),
                self.score.to_string(),
                format!("{:.0}%", self.power * 100.0),
                format!("{deg}deg"),
                mode.to_owned(),
            ],
            grade,
            caption: self.caption.clone(),
            won: self.won,
            over: self.over,
            overdrive: self.any_moving(),
            summary: format!(
                "Summit Cue | Rack {}/3 | Score {} | Shots {} | Grade {grade}",
                self.rack + 1,
                self.score,
                self.total_shots
            ),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn idle_input() -> FrameInput {
        FrameInput {
            act: 0,
            direct_pad: 255,
            held: 0,
            cvd: false,
            dt: 1.0 / 60.0,
        }
    }

    #[test]
    fn break_shot_transfers_velocity_to_rack() {
        let mut g = CueGame::new(20261227);
        let mut audio = Vec::new();
        let mut pulse = 0.0;
        let mut shoot = idle_input();
        shoot.act = IN_ACT_SPACE;
        g.power = 0.9;
        g.tick(shoot, &mut audio, &mut pulse);
        for _ in 0..90 {
            g.tick(idle_input(), &mut audio, &mut pulse);
        }
        let target_moved = g.balls[1..]
            .iter()
            .zip(RACK_1.iter())
            .any(|(b, &orig)| (b.x - orig[0]).hypot(b.z - orig[1]) > 0.1 || !b.active);
        assert!(target_moved);
        assert_eq!(g.shots, 1);
    }

    #[test]
    fn pocket_scores_standard_and_double_for_bank() {
        let mut g = CueGame::new(20261227);
        let mut audio = Vec::new();
        let mut pulse = 0.0;
        g.balls[1].x = POCKETS[0][0] + 0.1;
        g.balls[1].z = POCKETS[0][1] + 0.1;
        g.balls[1].banked = false;
        g.step_physics(1.0 / 60.0, &mut audio, &mut pulse);
        assert_eq!(g.score, 100);

        g.balls[2].x = POCKETS[1][0] - 0.1;
        g.balls[2].z = POCKETS[1][1] + 0.1;
        g.balls[2].banked = true;
        g.step_physics(1.0 / 60.0, &mut audio, &mut pulse);
        assert_eq!(g.score, 300);
    }

    #[test]
    fn scratch_resets_cue_ball_and_applies_penalty() {
        let mut g = CueGame::new(20261227);
        g.score = 120;
        let mut audio = Vec::new();
        let mut pulse = 0.0;
        g.balls[0].x = POCKETS[2][0] + 0.1;
        g.balls[0].z = POCKETS[2][1] - 0.1;
        g.step_physics(1.0 / 60.0, &mut audio, &mut pulse);
        assert_eq!(g.score, 70);
        assert!(g.balls[0].active);
        assert!((g.balls[0].x - KITCHEN[0]).abs() < 0.01);
        assert!((g.balls[0].z - KITCHEN[1]).abs() < 0.01);
        assert!(g.scratch_banner);
    }

    #[test]
    fn fork_undo_restores_pre_shot_state_once_per_rack() {
        let mut g = CueGame::new(20261227);
        let mut audio = Vec::new();
        let mut pulse = 0.0;
        let orig_x = g.balls[0].x;
        let orig_z = g.balls[0].z;

        let mut shoot = idle_input();
        shoot.act = IN_ACT_SPACE;
        g.tick(shoot, &mut audio, &mut pulse);
        for _ in 0..20 {
            g.tick(idle_input(), &mut audio, &mut pulse);
        }
        assert_eq!(g.shots, 1);

        let mut undo = idle_input();
        undo.act = IN_ACT_3;
        g.tick(undo, &mut audio, &mut pulse);
        assert_eq!(g.shots, 0);
        assert!((g.balls[0].x - orig_x).abs() < 0.001);
        assert!((g.balls[0].z - orig_z).abs() < 0.001);
        assert!(g.undo_used);

        g.tick(shoot, &mut audio, &mut pulse);
        g.tick(undo, &mut audio, &mut pulse);
        assert_eq!(g.shots, 1);
    }

    #[test]
    fn clearing_all_three_racks_sets_won() {
        let mut g = CueGame::new(20261227);
        let mut audio = Vec::new();
        let mut pulse = 0.0;
        for rack in 0..3 {
            assert_eq!(g.rack, rack);
            for b in &mut g.balls {
                if !b.is_cue {
                    b.active = false;
                }
            }
            g.step_physics(1.0 / 60.0, &mut audio, &mut pulse);
        }
        assert!(g.won);
        assert!(g.over);
    }
}
