//! `Summit Bowl` — 3D Ten-Pin Bowling for Mandrh OS.

use crate::math::Mat4;
use crate::protocol::{
    AudioCue, HELD_DOWN, HELD_LEFT, HELD_RIGHT, HELD_UP, IN_ACT_1, IN_ACT_2, IN_ACT_3, IN_ACT_LEFT,
    IN_ACT_RIGHT, IN_ACT_SPACE, IN_ACT_U, MeshId,
};
use crate::{DrawCtx, FrameInput, HudOut};

const LANE_HW: f32 = 1.95;
const GUTTER_X: f32 = 2.38;
const BALL_R: f32 = 0.28;
const PIN_R: f32 = 0.16;
const START_Z: f32 = 8.4;
const HEADPIN_Z: f32 = -7.6;
const END_Z: f32 = -11.4;
const SUBSTEPS: usize = 3;

#[derive(Clone, Copy)]
struct Pin {
    x: f32,
    z: f32,
    vx: f32,
    vz: f32,
    tilt: f32,
    vtilt: f32,
    standing: bool,
    counted: bool,
}

#[derive(Clone)]
struct UndoSnap {
    pins: [Pin; 10],
    rolls: [u8; 21],
    roll_n: usize,
    frame_idx: u8,
    ball_in_frame: u8,
    bonus_score: u32,
    aim_x: f32,
    spin: f32,
}

fn rack_pins() -> [Pin; 10] {
    let mut pins = [Pin {
        x: 0.0,
        z: 0.0,
        vx: 0.0,
        vz: 0.0,
        tilt: 0.0,
        vtilt: 0.0,
        standing: true,
        counted: false,
    }; 10];
    let dx = 0.78_f32;
    let dz = 0.68_f32;
    let mut i = 0usize;
    for row in 0..4 {
        for col in 0..=row {
            pins[i].x = ((col as f32) - (row as f32) * 0.5) * dx;
            pins[i].z = HEADPIN_Z - (row as f32) * dz;
            i += 1;
        }
    }
    pins
}

pub fn tenpin_score(rolls: &[u8; 21], roll_n: usize) -> u32 {
    let mut total = 0_u32;
    let mut i = 0usize;
    for _ in 0..10 {
        if i >= roll_n {
            break;
        }
        let r0 = u32::from(rolls[i]);
        if r0 == 10 {
            let b1 = u32::from(rolls.get(i + 1).copied().unwrap_or(0));
            let b2 = u32::from(rolls.get(i + 2).copied().unwrap_or(0));
            total += 10 + b1 + b2;
            i += 1;
        } else {
            let r1 = u32::from(rolls.get(i + 1).copied().unwrap_or(0));
            if r0 + r1 == 10 {
                let b = u32::from(rolls.get(i + 2).copied().unwrap_or(0));
                total += 10 + b;
            } else {
                total += r0 + r1;
            }
            i += 2;
        }
    }
    total
}

pub struct BowlGame {
    pins: [Pin; 10],
    bx: f32,
    bz: f32,
    vx: f32,
    vz: f32,
    rolling: bool,
    in_gutter: bool,
    aim_x: f32,
    spin: f32,
    power: f32,
    fine_aim: bool,
    undo_used: bool,
    snap: Option<UndoSnap>,
    rolls: [u8; 21],
    roll_n: usize,
    frame_idx: u8,
    ball_in_frame: u8,
    bonus_score: u32,
    roll_pins: u8,
    settle_t: f32,
    won: bool,
    over: bool,
    caption: String,
}

impl BowlGame {
    pub fn new(_utc_day: u32) -> Self {
        Self {
            pins: rack_pins(),
            bx: 0.0,
            bz: START_Z,
            vx: 0.0,
            vz: 0.0,
            rolling: false,
            in_gutter: false,
            aim_x: 0.0,
            spin: 0.0,
            power: 0.78,
            fine_aim: false,
            undo_used: false,
            snap: None,
            rolls: [0; 21],
            roll_n: 0,
            frame_idx: 0,
            ball_in_frame: 0,
            bonus_score: 0,
            roll_pins: 0,
            settle_t: 0.0,
            won: false,
            over: false,
            caption: "A/D aim & hook, 1/2 power, Space bowl, 3 Fork-Undo (1/game), U Fine-Aim."
                .to_owned(),
        }
    }

    pub fn standing_pins(&self) -> u8 {
        self.pins.iter().filter(|p| p.standing).count() as u8
    }

    pub fn score(&self) -> u32 {
        tenpin_score(&self.rolls, self.roll_n) + self.bonus_score
    }

    fn grade(&self) -> &'static str {
        let s = self.score();
        if s >= 200 {
            "S"
        } else if s >= 140 {
            "A"
        } else if s >= 90 {
            "B"
        } else {
            "C"
        }
    }

    fn save_snap(&mut self) {
        self.snap = Some(UndoSnap {
            pins: self.pins,
            rolls: self.rolls,
            roll_n: self.roll_n,
            frame_idx: self.frame_idx,
            ball_in_frame: self.ball_in_frame,
            bonus_score: self.bonus_score,
            aim_x: self.aim_x,
            spin: self.spin,
        });
    }

    fn finish_roll(&mut self, audio: &mut Vec<u8>, pulse: &mut f32) {
        let knocked = self.roll_pins.min(10);
        if self.roll_n < 21 {
            self.rolls[self.roll_n] = knocked;
            self.roll_n += 1;
        }
        self.rolling = false;
        let standing = self.standing_pins();
        if self.frame_idx < 9 {
            if self.ball_in_frame == 0 && knocked == 10 {
                self.bonus_score += 25;
                self.frame_idx += 1;
                self.pins = rack_pins();
                self.caption = "STRIKE! +25 Capability Spare bonus.".to_owned();
                *pulse = 0.85;
                crate::push_cue(audio, AudioCue::Victory);
            } else if self.ball_in_frame == 0 {
                self.ball_in_frame = 1;
                self.pins
                    .iter_mut()
                    .filter(|p| !p.standing)
                    .for_each(|p| p.counted = true);
                self.caption = if standing == 0 {
                    "Spare line clear!".to_owned()
                } else {
                    "Second ball: convert the spare.".to_owned()
                };
            } else {
                self.frame_idx += 1;
                self.ball_in_frame = 0;
                if standing == 0 {
                    self.bonus_score += 15;
                    self.caption = "SPARE! +15 Capability Spare bonus.".to_owned();
                    *pulse = 0.55;
                    crate::push_cue(audio, AudioCue::WaveClear);
                } else {
                    self.caption = format!("Frame {} ready.", self.frame_idx + 1);
                }
                self.pins = rack_pins();
            }
        } else {
            let f10_done = (self.ball_in_frame == 1 && self.rolls[self.roll_n - 2] + knocked < 10)
                || self.ball_in_frame >= 2;
            if f10_done {
                self.won = true;
                self.over = true;
                self.caption = format!(
                    "10 frames complete! Final score {} (Grade {}).",
                    self.score(),
                    self.grade()
                );
                crate::push_cue(audio, AudioCue::Victory);
            } else {
                self.ball_in_frame += 1;
                if standing == 0 {
                    self.pins = rack_pins();
                    self.caption = "Frame 10 bonus roll! Full rack.".to_owned();
                } else {
                    self.pins
                        .iter_mut()
                        .filter(|p| !p.standing)
                        .for_each(|p| p.counted = true);
                    self.caption = "Frame 10 roll continues.".to_owned();
                }
            }
        }
        self.bx = self.aim_x;
        self.bz = START_Z;
        self.vx = 0.0;
        self.vz = 0.0;
    }

    pub fn step_physics(&mut self, dt: f32, audio: &mut Vec<u8>, pulse: &mut f32) {
        let sub = dt / SUBSTEPS as f32;
        for _ in 0..SUBSTEPS {
            if !self.rolling {
                break;
            }
            if self.in_gutter {
                let target = if self.bx < 0.0 { -GUTTER_X } else { GUTTER_X };
                self.bx += (target - self.bx) * 10.0 * sub;
                self.vx = 0.0;
            } else {
                self.vx += self.spin * 2.3 * sub;
                self.vx *= 1.0 - (0.35 * sub);
            }
            self.bx += self.vx * sub;
            self.bz += self.vz * sub;
            self.vz *= 1.0 - (0.04 * sub);

            if !self.in_gutter
                && self.bz > HEADPIN_Z - 1.5
                && self.bx.abs() > LANE_HW - BALL_R * 0.4
            {
                self.in_gutter = true;
                self.caption = "Gutter ball! Press 3 for Fork-Undo (1/game).".to_owned();
                crate::push_cue(audio, AudioCue::CoreHit);
            }

            if !self.in_gutter {
                let min_bp = BALL_R + PIN_R;
                let mut any_hit = false;
                for p in &mut self.pins {
                    if !p.standing {
                        continue;
                    }
                    let dx = p.x - self.bx;
                    let dz = p.z - self.bz;
                    let dist = dx.hypot(dz);
                    if dist < min_bp {
                        let nx = if dist > 1e-4 { dx / dist } else { 0.0 };
                        let nz = if dist > 1e-4 { dz / dist } else { -1.0 };
                        p.standing = false;
                        p.vx += nx * 5.6 + self.vx * 0.65;
                        p.vz += nz * 7.2 + self.vz * 0.72;
                        p.vtilt = 8.4;
                        self.vx -= nx * 0.3;
                        self.roll_pins += 1;
                        any_hit = true;
                    }
                }
                if any_hit {
                    *pulse = (*pulse).max(0.35);
                    crate::push_cue(audio, AudioCue::FirePcr);
                }
            }

            let min_pp = PIN_R * 2.7;
            let snap = self.pins;
            for i in 0..10 {
                if !self.pins[i].standing {
                    continue;
                }
                for (j, other) in snap.iter().enumerate() {
                    if i == j || other.standing || other.counted {
                        continue;
                    }
                    let dx = self.pins[i].x - other.x;
                    let dz = self.pins[i].z - other.z;
                    if dx.hypot(dz) < min_pp && other.vx.hypot(other.vz) > 1.0 {
                        self.pins[i].standing = false;
                        self.pins[i].vx = other.vx * 0.75 + dx * 2.8;
                        self.pins[i].vz = other.vz * 0.75 + dz * 2.8;
                        self.pins[i].vtilt = 7.4;
                        self.roll_pins += 1;
                        break;
                    }
                }
            }

            for p in &mut self.pins {
                if !p.standing && !p.counted {
                    p.x += p.vx * sub;
                    p.z += p.vz * sub;
                    p.vx *= 1.0 - (2.4 * sub).min(0.9);
                    p.vz *= 1.0 - (2.4 * sub).min(0.9);
                    p.tilt = (p.tilt + p.vtilt * sub).min(1.57);
                }
            }

            if self.bz <= END_Z {
                self.settle_t += sub;
                if self.settle_t >= 0.42 {
                    self.finish_roll(audio, pulse);
                }
            }
        }
    }

    pub fn tick(&mut self, inp: FrameInput, audio: &mut Vec<u8>, pulse: &mut f32) {
        if (inp.act & IN_ACT_U) != 0 {
            self.fine_aim = !self.fine_aim;
            self.caption = if self.fine_aim {
                "Fine-Aim ON: precision approach & hook."
            } else {
                "Fine-Aim OFF: standard sweep speed."
            }
            .to_owned();
            crate::push_cue(audio, AudioCue::Build);
        }

        if (inp.act & IN_ACT_3) != 0
            && !self.undo_used
            && !self.won
            && let Some(sn) = self.snap.take()
        {
            self.pins = sn.pins;
            self.rolls = sn.rolls;
            self.roll_n = sn.roll_n;
            self.frame_idx = sn.frame_idx;
            self.ball_in_frame = sn.ball_in_frame;
            self.bonus_score = sn.bonus_score;
            self.aim_x = sn.aim_x;
            self.spin = sn.spin;
            self.bx = sn.aim_x;
            self.bz = START_Z;
            self.vx = 0.0;
            self.vz = 0.0;
            self.rolling = false;
            self.in_gutter = false;
            self.roll_pins = 0;
            self.settle_t = 0.0;
            self.undo_used = true;
            self.caption = "Fork-Undo restored pre-roll state (1/1 used).".to_owned();
            crate::push_cue(audio, AudioCue::Upgrade);
            return;
        }

        if self.won {
            return;
        }

        if !self.rolling {
            let aim_rate = if self.fine_aim { 0.75 } else { 1.9 } * inp.dt;
            let spin_rate = if self.fine_aim { 0.4 } else { 1.0 } * inp.dt;
            if (inp.held & HELD_LEFT) != 0 || (inp.act & IN_ACT_LEFT) != 0 {
                self.aim_x = (self.aim_x - aim_rate).clamp(-1.65, 1.65);
                self.spin = (self.spin - spin_rate).clamp(-1.0, 1.0);
            }
            if (inp.held & HELD_RIGHT) != 0 || (inp.act & IN_ACT_RIGHT) != 0 {
                self.aim_x = (self.aim_x + aim_rate).clamp(-1.65, 1.65);
                self.spin = (self.spin + spin_rate).clamp(-1.0, 1.0);
            }
            if (inp.act & IN_ACT_1) != 0 || (inp.held & HELD_UP) != 0 {
                self.power = (self.power + 0.08).clamp(0.45, 1.0);
            }
            if (inp.act & IN_ACT_2) != 0 || (inp.held & HELD_DOWN) != 0 {
                self.power = (self.power - 0.08).clamp(0.45, 1.0);
            }
            self.bx = self.aim_x;

            if (inp.act & IN_ACT_SPACE) != 0 {
                self.save_snap();
                let speed = 11.5 + self.power * 7.2;
                self.bx = self.aim_x;
                self.bz = START_Z;
                self.vx = -self.spin * 0.42;
                self.vz = -speed;
                self.rolling = true;
                self.in_gutter = false;
                self.roll_pins = 0;
                self.settle_t = 0.0;
                crate::push_cue(audio, AudioCue::FireSpire);
            }
        } else {
            self.step_physics(inp.dt, audio, pulse);
        }
    }

    pub fn render(&self, ctx: &mut DrawCtx<'_>) -> Result<HudOut, u32> {
        let cam_z = if self.rolling {
            (self.bz + 9.2).clamp(-1.0, 14.8)
        } else {
            14.8
        };
        let eye = [
            self.bx * 0.25 + ctx.cam_angle.sin() * 2.2,
            5.4,
            cam_z + ctx.cam_angle.cos() * 0.8,
        ];
        let target = [0.0, 0.2, HEADPIN_Z + 1.4];
        ctx.clear([0.06, 0.07, 0.10])?;
        ctx.camera(eye, target, 0.68)?;

        // Basalt lane deck & amber gutters.
        ctx.draw_solid(
            MeshId::Tile,
            Mat4::translate(0.0, -0.06, -1.6).matmul(Mat4::scale(LANE_HW * 2.0, 0.12, 22.0)),
            [0.24, 0.26, 0.32, 1.0],
            [0.18, 0.45, 0.0, 0.0],
        )?;
        for s in [-1.0_f32, 1.0_f32] {
            ctx.draw_solid(
                MeshId::Tile,
                Mat4::translate(s * GUTTER_X, -0.10, -1.6).matmul(Mat4::scale(0.62, 0.16, 22.0)),
                [0.08, 0.09, 0.12, 1.0],
                [0.05, 0.8, 0.0, 0.0],
            )?;
            ctx.draw_solid(
                MeshId::Tile,
                Mat4::translate(s * (GUTTER_X + 0.44), 0.18, -1.6)
                    .matmul(Mat4::scale(0.18, 0.36, 22.0)),
                [0.95, 0.62, 0.14, 1.0],
                [0.7, 0.35, 0.25, 0.0],
            )?;
        }

        // Aim & X-Ray pocket trajectory line.
        if !self.rolling && !self.won {
            let steps = if ctx.xray || self.fine_aim { 9 } else { 5 };
            for i in 1..=steps {
                let t = i as f32 / (steps + 1) as f32;
                let gx = (self.aim_x + self.spin * t * 1.15).clamp(-LANE_HW + 0.2, LANE_HW - 0.2);
                let gz = START_Z - t * (START_Z - HEADPIN_Z);
                ctx.draw_solid(
                    MeshId::Tile,
                    Mat4::translate(gx, 0.08, gz).matmul(Mat4::scale(0.18, 0.08, 0.18)),
                    if ctx.xray {
                        [0.49, 0.83, 0.99, 1.0]
                    } else {
                        [0.98, 0.72, 0.20, 1.0]
                    },
                    [0.9, 0.2, 0.5, 0.0],
                )?;
            }
        }

        // Ball.
        let ball_col = if ctx.cvd {
            [0.95, 0.88, 0.20, 1.0]
        } else {
            [0.98, 0.58, 0.16, 1.0]
        };
        ctx.draw_solid(
            MeshId::Ball,
            Mat4::translate(self.bx, BALL_R + 0.02, self.bz)
                .matmul(Mat4::scale(BALL_R, BALL_R, BALL_R)),
            ball_col,
            [0.95, 0.18, 0.35, 0.0],
        )?;

        // 10 pins.
        for p in &self.pins {
            if p.counted {
                continue;
            }
            ctx.draw_solid(
                MeshId::Enemy,
                Mat4::translate(p.x, 0.42, p.z)
                    .matmul(Mat4::rotate_x(p.tilt))
                    .matmul(Mat4::scale(0.24, 0.64, 0.24)),
                [0.94, 0.96, 0.98, 1.0],
                [0.82, 0.28, 0.12, 0.0],
            )?;
        }

        let mode = if self.won {
            "WON"
        } else if self.rolling {
            "ROLL"
        } else if self.fine_aim {
            "FINE"
        } else {
            "AIM"
        };
        let grade = self.grade();
        Ok(HudOut {
            m: [
                format!("{}/10", self.frame_idx + 1),
                self.standing_pins().to_string(),
                self.score().to_string(),
                format!("{:.0}%", self.power * 100.0),
                format!("{:+.1}", self.spin),
                if self.undo_used { "USED" } else { "READY" }.to_owned(),
                mode.to_owned(),
            ],
            grade,
            caption: self.caption.clone(),
            won: self.won,
            over: self.over,
            overdrive: self.rolling,
            summary: format!(
                "Summit Bowl | Frame {}/10 | Score {} | Pins {} | Grade {grade}",
                self.frame_idx + 1,
                self.score(),
                self.standing_pins()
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
    fn perfect_and_spare_scoring_match_tenpin_rules() {
        let mut perfect = [0u8; 21];
        for s in perfect.iter_mut().take(12) {
            *s = 10;
        }
        assert_eq!(tenpin_score(&perfect, 12), 300);

        let mut spares = [0u8; 21];
        for s in spares.iter_mut() {
            *s = 5;
        }
        assert_eq!(tenpin_score(&spares, 21), 150);
    }

    #[test]
    fn roll_knocks_pins_and_fork_undo_restores_once() {
        let mut g = BowlGame::new(20261227);
        let mut audio = Vec::new();
        let mut pulse = 0.0;
        let mut bowl = idle();
        bowl.act = IN_ACT_SPACE;
        g.tick(bowl, &mut audio, &mut pulse);
        for _ in 0..80 {
            g.tick(idle(), &mut audio, &mut pulse);
        }
        assert!(g.standing_pins() < 10 || g.frame_idx > 0);

        let mut undo = idle();
        undo.act = IN_ACT_3;
        g.tick(undo, &mut audio, &mut pulse);
        assert!(g.undo_used);
        assert_eq!(g.standing_pins(), 10);
        assert_eq!(g.frame_idx, 0);

        g.tick(bowl, &mut audio, &mut pulse);
        assert!(g.rolling);
        g.tick(undo, &mut audio, &mut pulse);
        assert!(g.rolling, "second Fork-Undo must be ignored");
    }

    #[test]
    fn gutter_ball_triggers_when_aimed_at_edge() {
        let mut g = BowlGame::new(20261227);
        g.aim_x = 1.9;
        let mut audio = Vec::new();
        let mut pulse = 0.0;
        let mut bowl = idle();
        bowl.act = IN_ACT_SPACE;
        g.tick(bowl, &mut audio, &mut pulse);
        for _ in 0..20 {
            g.tick(idle(), &mut audio, &mut pulse);
        }
        assert!(g.in_gutter);
    }
}
