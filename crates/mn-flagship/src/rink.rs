//! `Summit Rink` — 3D Air Hockey for Mandrh OS.

use crate::math::Mat4;
use crate::protocol::{
    AudioCue, HELD_DOWN, HELD_LEFT, HELD_RIGHT, HELD_UP, IN_ACT_1, IN_ACT_2, IN_ACT_3, IN_ACT_LEFT,
    IN_ACT_RIGHT, IN_ACT_SPACE, IN_ACT_U, MeshId,
};
use crate::{DrawCtx, FrameInput, HudOut};

const RINK_HW: f32 = 3.2;
const RINK_HL: f32 = 5.4;
const GOAL_HW: f32 = 1.15;
const PUCK_R: f32 = 0.28;
const MALLET_R: f32 = 0.44;
const MAX_GOALS: u8 = 7;
const MAX_SPEED: f32 = 15.5;
const MIN_SPEED: f32 = 3.2;
const SUBSTEPS: usize = 3;

#[derive(Clone, Copy)]
struct UndoSnap {
    px: f32,
    pz: f32,
    pvx: f32,
    pvz: f32,
    mx: f32,
    mz: f32,
    player_goals: u8,
    ai_goals: u8,
    score: u32,
}

pub struct RinkGame {
    px: f32,
    pz: f32,
    pvx: f32,
    pvz: f32,
    mx: f32,
    mz: f32,
    mvx: f32,
    mvz: f32,
    ax: f32,
    az: f32,
    avx: f32,
    avz: f32,
    dash_t: f32,
    dash_cd: f32,
    shield_t: f32,
    shield_cd: f32,
    fine_aim: bool,
    overclock: bool,
    undo_used: bool,
    snap: Option<UndoSnap>,
    player_goals: u8,
    ai_goals: u8,
    score: u32,
    serve_wait: f32,
    won: bool,
    over: bool,
    caption: String,
}

impl RinkGame {
    pub fn new(_utc_day: u32) -> Self {
        Self {
            px: 0.0,
            pz: 0.0,
            pvx: 2.0,
            pvz: 3.4,
            mx: 0.0,
            mz: 3.8,
            mvx: 0.0,
            mvz: 0.0,
            ax: 0.0,
            az: -3.8,
            avx: 0.0,
            avz: 0.0,
            dash_t: 0.0,
            dash_cd: 0.0,
            shield_t: 0.0,
            shield_cd: 0.0,
            fine_aim: false,
            overclock: false,
            undo_used: false,
            snap: None,
            player_goals: 0,
            ai_goals: 0,
            score: 0,
            serve_wait: 0.0,
            won: false,
            over: false,
            caption: "First to 7. A/D/W/S steer, Space Capability Dash, 1 Fine-Aim, 2 Goal Shield, 3 Fork-Undo.".to_owned(),
        }
    }

    pub fn player_goals(&self) -> u8 {
        self.player_goals
    }

    pub fn ai_goals(&self) -> u8 {
        self.ai_goals
    }

    pub fn puck_pos(&self) -> (f32, f32) {
        (self.px, self.pz)
    }

    pub fn set_puck_for_test(&mut self, x: f32, z: f32, vx: f32, vz: f32) {
        self.px = x;
        self.pz = z;
        self.pvx = vx;
        self.pvz = vz;
        self.serve_wait = 0.0;
    }

    fn save_snap(&mut self) {
        if !self.undo_used {
            self.snap = Some(UndoSnap {
                px: self.px,
                pz: self.pz,
                pvx: self.pvx,
                pvz: self.pvz,
                mx: self.mx,
                mz: self.mz,
                player_goals: self.player_goals,
                ai_goals: self.ai_goals,
                score: self.score,
            });
        }
    }

    fn reset_faceoff(&mut self, to_player: bool) {
        self.px = 0.0;
        self.pz = if to_player { 0.85 } else { -0.85 };
        self.pvx = if (self.player_goals + self.ai_goals) & 1 == 0 {
            1.6
        } else {
            -1.6
        };
        self.pvz = if to_player { 2.8 } else { -2.8 };
        self.mx = 0.0;
        self.mz = 3.8;
        self.ax = 0.0;
        self.az = -3.8;
        self.mvx = 0.0;
        self.mvz = 0.0;
        self.avx = 0.0;
        self.avz = 0.0;
        self.serve_wait = 0.50;
    }

    fn grade(&self) -> &'static str {
        if self.won && self.ai_goals <= 2 {
            "S"
        } else if self.won {
            "A"
        } else if self.player_goals >= 4 {
            "B"
        } else {
            "C"
        }
    }

    fn collide_mallet(
        &mut self,
        mpos: (f32, f32),
        mvel: (f32, f32),
        boost: f32,
        is_player: bool,
        audio: &mut Vec<u8>,
        pulse: &mut f32,
    ) {
        let (mx, mz) = mpos;
        let (mvx, mvz) = mvel;
        let dx = self.px - mx;
        let dz = self.pz - mz;
        let min_d = PUCK_R + MALLET_R;
        let d2 = dx * dx + dz * dz;
        if d2 >= min_d * min_d || d2 < 1e-6 {
            return;
        }
        let d = d2.sqrt();
        let nx = dx / d;
        let nz = dz / d;
        self.px = mx + nx * (min_d + 0.01);
        self.pz = mz + nz * (min_d + 0.01);

        let rel_n = (self.pvx - mvx) * nx + (self.pvz - mvz) * nz;
        if rel_n < 0.0 {
            self.pvx = (self.pvx - 1.92 * rel_n * nx + mvx * 0.42) * boost;
            self.pvz = (self.pvz - 1.92 * rel_n * nz + mvz * 0.42) * boost;
        } else {
            self.pvx += nx * 3.8 * boost + mvx * 0.42;
            self.pvz += nz * 3.8 * boost + mvz * 0.42;
        }
        let spd = (self.pvx * self.pvx + self.pvz * self.pvz).sqrt();
        if spd < MIN_SPEED {
            let s = MIN_SPEED / spd.max(0.01);
            self.pvx *= s;
            self.pvz *= s;
        } else if spd > MAX_SPEED {
            let s = MAX_SPEED / spd;
            self.pvx *= s;
            self.pvz *= s;
        }
        if is_player {
            self.score = self
                .score
                .saturating_add(15 + if boost > 1.1 { 25 } else { 0 });
            *pulse = 0.7;
            crate::push_cue(audio, AudioCue::FirePcr);
        } else {
            crate::push_cue(audio, AudioCue::FireSpire);
        }
    }

    fn step_physics(&mut self, dt: f32, audio: &mut Vec<u8>, pulse: &mut f32) {
        self.px += self.pvx * dt;
        self.pz += self.pvz * dt;
        let drag = (1.0 - 0.16 * dt).max(0.85);
        self.pvx *= drag;
        self.pvz *= drag;

        let boost = if self.dash_t > 0.0 { 1.35 } else { 1.0 };
        self.collide_mallet(
            (self.mx, self.mz),
            (self.mvx, self.mvz),
            boost,
            true,
            audio,
            pulse,
        );
        self.collide_mallet(
            (self.ax, self.az),
            (self.avx, self.avz),
            1.0,
            false,
            audio,
            pulse,
        );

        if self.px < -RINK_HW + PUCK_R {
            self.px = -RINK_HW + PUCK_R;
            self.pvx = self.pvx.abs() * 0.96;
            crate::push_cue(audio, AudioCue::Build);
        } else if self.px > RINK_HW - PUCK_R {
            self.px = RINK_HW - PUCK_R;
            self.pvx = -self.pvx.abs() * 0.96;
            crate::push_cue(audio, AudioCue::Build);
        }

        // Goal Shield blocks player goal crease while active.
        if self.shield_t > 0.0 && self.pz > RINK_HL - 0.45 && self.px.abs() <= GOAL_HW + 0.2 {
            self.pz = RINK_HL - 0.45;
            self.pvz = -self.pvz.abs().max(4.0);
            *pulse = 0.6;
            crate::push_cue(audio, AudioCue::Upgrade);
            return;
        }

        let in_goal = self.px.abs() < GOAL_HW - PUCK_R * 0.45;
        if !in_goal {
            if self.pz < -RINK_HL + PUCK_R {
                self.pz = -RINK_HL + PUCK_R;
                self.pvz = self.pvz.abs() * 0.96;
                crate::push_cue(audio, AudioCue::Build);
            } else if self.pz > RINK_HL - PUCK_R {
                self.pz = RINK_HL - PUCK_R;
                self.pvz = -self.pvz.abs() * 0.96;
                crate::push_cue(audio, AudioCue::Build);
            }
        } else if self.pz < -RINK_HL - PUCK_R * 0.4 {
            self.player_goals = self.player_goals.saturating_add(1);
            self.score = self
                .score
                .saturating_add(250 + if self.overclock { 75 } else { 0 });
            *pulse = 1.0;
            crate::push_cue(audio, AudioCue::WaveClear);
            if self.player_goals >= MAX_GOALS {
                self.won = true;
                self.caption =
                    "GOAL! You won Summit Rink (7 goals). Press R to rematch.".to_owned();
                crate::push_cue(audio, AudioCue::Victory);
            } else {
                self.caption = "GOAL! Player scores — center face-off.".to_owned();
                self.reset_faceoff(false);
            }
        } else if self.pz > RINK_HL + PUCK_R * 0.4 {
            self.save_snap();
            self.ai_goals = self.ai_goals.saturating_add(1);
            *pulse = 0.9;
            crate::push_cue(audio, AudioCue::CoreHit);
            if self.ai_goals >= MAX_GOALS {
                self.over = true;
                self.caption =
                    "CPU reached 7 goals. Press 3 for Fork-Undo or R to rematch.".to_owned();
            } else {
                self.caption = "CPU scores — press 3 for Fork-Undo (1/match) or defend.".to_owned();
                self.reset_faceoff(true);
            }
        }
    }

    pub fn tick(&mut self, inp: FrameInput, audio: &mut Vec<u8>, pulse: &mut f32) {
        let dt = inp.dt.clamp(0.0, 0.05);
        self.dash_t = (self.dash_t - dt).max(0.0);
        self.dash_cd = (self.dash_cd - dt).max(0.0);
        self.shield_t = (self.shield_t - dt).max(0.0);
        self.shield_cd = (self.shield_cd - dt).max(0.0);

        if (inp.act & IN_ACT_1) != 0 {
            self.fine_aim = !self.fine_aim;
            self.caption = if self.fine_aim {
                "Fine-Aim enabled — precision mallet control."
            } else {
                "Fine-Aim disabled — full mallet speed."
            }
            .to_owned();
        }
        if (inp.act & IN_ACT_U) != 0 {
            self.overclock = !self.overclock;
            self.caption = if self.overclock {
                "CPU Overclock enabled (+75 bonus per goal)."
            } else {
                "Standard CPU speed restored."
            }
            .to_owned();
        }
        if (inp.act & IN_ACT_2) != 0 && self.shield_cd <= 0.0 && !self.won {
            self.shield_t = 3.0;
            self.shield_cd = 9.0;
            self.caption = "Goal Shield active (3s) — crease sealed.".to_owned();
            crate::push_cue(audio, AudioCue::Upgrade);
        }
        if (inp.act & IN_ACT_3) != 0
            && !self.undo_used
            && let Some(s) = self.snap.take()
        {
            self.undo_used = true;
            self.px = s.px;
            self.pz = s.pz;
            self.pvx = s.pvx;
            self.pvz = s.pvz;
            self.mx = s.mx;
            self.mz = s.mz;
            self.player_goals = s.player_goals;
            self.ai_goals = s.ai_goals;
            self.score = s.score;
            self.over = false;
            self.serve_wait = 0.0;
            self.caption = "Fork-Undo restored prior rink state (1/match used).".to_owned();
            crate::push_cue(audio, AudioCue::WaveClear);
            return;
        }
        if (inp.act & IN_ACT_SPACE) != 0 && self.dash_cd <= 0.0 && !self.won && !self.over {
            self.dash_t = 0.65;
            self.dash_cd = 2.0;
            self.caption = "Capability Dash armed — 1.35x strike!".to_owned();
            crate::push_cue(audio, AudioCue::FireRail);
        }
        if self.won || self.over {
            return;
        }

        let old_mx = self.mx;
        let old_mz = self.mz;
        let spd = if self.fine_aim {
            4.8
        } else if self.dash_t > 0.0 {
            11.5
        } else {
            8.4
        };
        if (inp.held & HELD_LEFT) != 0 || (inp.act & IN_ACT_LEFT) != 0 {
            self.mx -= spd * dt;
        }
        if (inp.held & HELD_RIGHT) != 0 || (inp.act & IN_ACT_RIGHT) != 0 {
            self.mx += spd * dt;
        }
        if (inp.held & HELD_UP) != 0 {
            self.mz -= spd * dt;
        }
        if (inp.held & HELD_DOWN) != 0 {
            self.mz += spd * dt;
        }
        self.mx = self.mx.clamp(-RINK_HW + MALLET_R, RINK_HW - MALLET_R);
        self.mz = self.mz.clamp(0.45, RINK_HL - MALLET_R);
        if dt > 1e-4 {
            self.mvx = (self.mx - old_mx) / dt;
            self.mvz = (self.mz - old_mz) / dt;
        }

        let old_ax = self.ax;
        let old_az = self.az;
        let ai_spd = if self.overclock { 7.2 } else { 4.8 };
        let tx = if self.pz < 0.0 {
            self.px.clamp(-RINK_HW + MALLET_R, RINK_HW - MALLET_R)
        } else {
            (self.px * 0.65).clamp(-GOAL_HW, GOAL_HW)
        };
        let tz = if self.pz < -0.5 && self.pvz > -1.0 {
            (self.pz - 0.25).clamp(-RINK_HL + MALLET_R, -0.55)
        } else {
            -4.15
        };
        self.ax = (self.ax + (tx - self.ax).clamp(-ai_spd * dt, ai_spd * dt))
            .clamp(-RINK_HW + MALLET_R, RINK_HW - MALLET_R);
        self.az = (self.az + (tz - self.az).clamp(-ai_spd * dt, ai_spd * dt))
            .clamp(-RINK_HL + MALLET_R, -0.45);
        if dt > 1e-4 {
            self.avx = (self.ax - old_ax) / dt;
            self.avz = (self.az - old_az) / dt;
        }

        if self.serve_wait > 0.0 {
            self.serve_wait = (self.serve_wait - dt).max(0.0);
            return;
        }
        let sub = dt / (SUBSTEPS as f32);
        for _ in 0..SUBSTEPS {
            self.step_physics(sub, audio, pulse);
            if self.serve_wait > 0.0 || self.won || self.over {
                break;
            }
        }
    }

    pub fn render(&self, ctx: &mut DrawCtx<'_>) -> Result<HudOut, u32> {
        let eye = [
            self.mx * 0.16 + ctx.cam_angle.sin() * 2.0,
            8.8,
            10.2 + ctx.cam_angle.cos() * 0.8,
        ];
        ctx.clear([0.06, 0.05, 0.09])?;
        ctx.camera(eye, [0.0, 0.2, -0.4], 0.66)?;

        // Obsidian ice deck & center line.
        ctx.draw_solid(
            MeshId::Tile,
            Mat4::translate(0.0, -0.06, 0.0).matmul(Mat4::scale(
                RINK_HW * 2.0,
                0.12,
                RINK_HL * 2.0,
            )),
            [0.20, 0.26, 0.36, 1.0],
            [0.22, 0.35, 0.08, 0.0],
        )?;
        ctx.draw_solid(
            MeshId::Tile,
            Mat4::translate(0.0, 0.02, 0.0).matmul(Mat4::scale(RINK_HW * 2.0, 0.04, 0.10)),
            [0.49, 0.83, 0.99, 1.0],
            [0.9, 0.2, 0.5, 0.0],
        )?;
        for s in [-1.0_f32, 1.0_f32] {
            ctx.draw_solid(
                MeshId::Tile,
                Mat4::translate(s * (RINK_HW + 0.18), 0.18, 0.0).matmul(Mat4::scale(
                    0.24,
                    0.38,
                    RINK_HL * 2.0,
                )),
                [0.95, 0.62, 0.18, 1.0],
                [0.7, 0.3, 0.25, 0.0],
            )?;
            let wing = RINK_HW - GOAL_HW;
            for gz in [-RINK_HL - 0.14, RINK_HL + 0.14] {
                ctx.draw_solid(
                    MeshId::Tile,
                    Mat4::translate(s * (GOAL_HW + wing * 0.5), 0.20, gz)
                        .matmul(Mat4::scale(wing, 0.42, 0.26)),
                    [0.32, 0.36, 0.44, 1.0],
                    [0.5, 0.4, 0.1, 0.0],
                )?;
            }
        }
        if self.shield_t > 0.0 {
            ctx.draw_solid(
                MeshId::Tile,
                Mat4::translate(0.0, 0.20, RINK_HL - 0.15).matmul(Mat4::scale(
                    GOAL_HW * 2.0,
                    0.28,
                    0.14,
                )),
                [0.24, 0.96, 0.72, 1.0],
                [0.95, 0.18, 0.6, 0.0],
            )?;
        }
        if ctx.xray || self.fine_aim {
            for i in 1..=6 {
                let t = (i as f32) * 0.10;
                let gx = (self.px + self.pvx * t).clamp(-RINK_HW + PUCK_R, RINK_HW - PUCK_R);
                let gz = (self.pz + self.pvz * t).clamp(-RINK_HL, RINK_HL);
                ctx.draw_solid(
                    MeshId::Tile,
                    Mat4::translate(gx, 0.08, gz).matmul(Mat4::scale(0.16, 0.06, 0.16)),
                    [0.49, 0.83, 0.99, 1.0],
                    [0.9, 0.2, 0.5, 0.0],
                )?;
            }
        }

        // Puck + player/AI mallets.
        let pcol = if self.dash_t > 0.0 {
            [0.98, 0.86, 0.22, 1.0]
        } else {
            [0.95, 0.96, 0.98, 1.0]
        };
        ctx.draw_solid(
            MeshId::Ball,
            Mat4::translate(self.px, 0.12, self.pz).matmul(Mat4::scale(PUCK_R, 0.14, PUCK_R)),
            pcol,
            [0.9, 0.18, 0.35, 0.0],
        )?;
        let mcol = if ctx.cvd {
            [0.95, 0.88, 0.20, 1.0]
        } else {
            [0.22, 0.86, 1.0, 1.0]
        };
        for (x, z, col) in [
            (self.mx, self.mz, mcol),
            (self.ax, self.az, [1.0, 0.34, 0.28, 1.0]),
        ] {
            ctx.draw_solid(
                MeshId::Enemy,
                Mat4::translate(x, 0.20, z).matmul(Mat4::scale(MALLET_R, 0.24, MALLET_R)),
                col,
                [0.85, 0.22, 0.2, 0.0],
            )?;
        }

        let mode = if self.won {
            "WON"
        } else if self.dash_t > 0.0 {
            "DASH"
        } else if self.shield_t > 0.0 {
            "SHLD"
        } else if self.fine_aim {
            "FINE"
        } else {
            "PLAY"
        };
        let grade = self.grade();
        Ok(HudOut {
            m: [
                self.player_goals.to_string(),
                self.ai_goals.to_string(),
                self.score.to_string(),
                if self.dash_cd <= 0.0 { "READY" } else { "CD" }.to_owned(),
                if self.shield_cd <= 0.0 {
                    "READY"
                } else {
                    "ON/CD"
                }
                .to_owned(),
                if self.undo_used { "USED" } else { "READY" }.to_owned(),
                mode.to_owned(),
            ],
            grade,
            caption: self.caption.clone(),
            won: self.won,
            over: self.over,
            overdrive: self.dash_t > 0.0,
            summary: format!(
                "Summit Rink | YOU {} - {} CPU | Score {} | Grade {grade}",
                self.player_goals, self.ai_goals, self.score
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
    fn wall_bounce_goal_scoring_and_fork_undo() {
        let mut g = RinkGame::new(20261227);
        let mut aud = Vec::new();
        let mut pulse = 0.0;
        g.set_puck_for_test(3.0, 0.0, 8.0, 0.0);
        for _ in 0..8 {
            g.tick(idle(), &mut aud, &mut pulse);
        }
        assert!(g.puck_pos().0 < 3.0);

        g.set_puck_for_test(0.0, 5.2, 0.0, 14.0);
        for _ in 0..6 {
            g.tick(idle(), &mut aud, &mut pulse);
        }
        assert_eq!(g.ai_goals(), 1);

        let mut undo = idle();
        undo.act = IN_ACT_3;
        g.tick(undo, &mut aud, &mut pulse);
        assert_eq!(g.ai_goals(), 0);
        assert!(g.undo_used);

        g.set_puck_for_test(0.0, -5.2, 0.0, -14.0);
        for _ in 0..6 {
            g.tick(idle(), &mut aud, &mut pulse);
        }
        assert_eq!(g.player_goals(), 1);
    }
}
