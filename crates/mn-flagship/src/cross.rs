//! `Summit Cross` — 3D Neon Lane-Hopper for Mandrh OS.

use crate::math::Mat4;
use crate::protocol::{
    AudioCue, IN_ACT_1, IN_ACT_2, IN_ACT_3, IN_ACT_LEFT, IN_ACT_RIGHT, IN_ACT_SPACE, IN_ACT_U,
    MeshId,
};
use crate::{DrawCtx, FrameInput, HudOut};

const ROWS: usize = 14;
const HALF_W: f32 = 7.5;
const LANE_Z: f32 = 1.65;

#[derive(Clone, Copy)]
struct LaneCfg {
    speed: f32,
    count: usize,
    span: f32,
    gap: f32,
}

const LANES: [LaneCfg; ROWS] = [
    LaneCfg {
        speed: 0.0,
        count: 0,
        span: 0.0,
        gap: 0.0,
    },
    LaneCfg {
        speed: 3.1,
        count: 3,
        span: 1.5,
        gap: 5.5,
    },
    LaneCfg {
        speed: -4.2,
        count: 2,
        span: 2.0,
        gap: 7.4,
    },
    LaneCfg {
        speed: 3.8,
        count: 3,
        span: 1.4,
        gap: 5.4,
    },
    LaneCfg {
        speed: -5.0,
        count: 2,
        span: 1.8,
        gap: 7.8,
    },
    LaneCfg {
        speed: 4.5,
        count: 2,
        span: 1.7,
        gap: 7.2,
    },
    LaneCfg {
        speed: 0.0,
        count: 0,
        span: 0.0,
        gap: 0.0,
    },
    LaneCfg {
        speed: 2.6,
        count: 3,
        span: 2.6,
        gap: 5.6,
    },
    LaneCfg {
        speed: -3.2,
        count: 3,
        span: 2.4,
        gap: 5.8,
    },
    LaneCfg {
        speed: 3.6,
        count: 2,
        span: 3.0,
        gap: 7.4,
    },
    LaneCfg {
        speed: -2.9,
        count: 3,
        span: 2.5,
        gap: 5.7,
    },
    LaneCfg {
        speed: 3.9,
        count: 2,
        span: 2.8,
        gap: 7.6,
    },
    LaneCfg {
        speed: -6.8,
        count: 1,
        span: 3.6,
        gap: 16.0,
    },
    LaneCfg {
        speed: 0.0,
        count: 0,
        span: 0.0,
        gap: 0.0,
    },
];

#[derive(Clone, Copy)]
struct UndoSnap {
    px: f32,
    row: usize,
    score: u32,
    lives: u8,
    gem_mask: u8,
}

pub struct CrossGame {
    sector: u8,
    world_t: f32,
    px: f32,
    row: usize,
    max_row: usize,
    hop_t: f32,
    gem_mask: u8,
    score: u32,
    lives: u8,
    leap_cd: f32,
    shield_t: f32,
    undo_used: bool,
    snap: UndoSnap,
    won: bool,
    over: bool,
    caption: String,
}

impl CrossGame {
    pub fn new(_utc_day: u32) -> Self {
        Self {
            sector: 1,
            world_t: 0.0,
            px: 0.0,
            row: 0,
            max_row: 0,
            hop_t: 0.0,
            gem_mask: 0,
            score: 0,
            lives: 3,
            leap_cd: 0.0,
            shield_t: 0.0,
            undo_used: false,
            snap: UndoSnap {
                px: 0.0,
                row: 0,
                score: 0,
                lives: 3,
                gem_mask: 0,
            },
            won: false,
            over: false,
            caption: "A/D sidestep, 1 Forward, 2 Back, Space Alpine Leap, U/3 Fork-Undo."
                .to_owned(),
        }
    }

    fn row_z(r: usize) -> f32 {
        -(r as f32) * LANE_Z
    }

    fn is_river(r: usize) -> bool {
        (7..=11).contains(&r)
    }

    fn is_traffic(r: usize) -> bool {
        (1..=5).contains(&r) || r == 12
    }

    fn lane_speed(&self, r: usize) -> f32 {
        LANES[r].speed * (1.0 + f32::from(self.sector.saturating_sub(1)) * 0.22)
    }

    fn entity_x(&self, r: usize, idx: usize) -> f32 {
        let cfg = LANES[r];
        let wrap = (HALF_W + cfg.span) * 2.0;
        let raw = (idx as f32) * cfg.gap + (r as f32) * 1.9 + self.world_t * self.lane_speed(r);
        raw.rem_euclid(wrap) - (HALF_W + cfg.span)
    }

    fn save_snap(&mut self) {
        self.snap = UndoSnap {
            px: self.px,
            row: self.row,
            score: self.score,
            lives: self.lives,
            gem_mask: self.gem_mask,
        };
    }

    fn hurt(&mut self, msg: &str, aud: &mut Vec<u8>) {
        self.lives = self.lives.saturating_sub(1);
        aud.push(AudioCue::CoreHit as u8);
        if self.lives == 0 {
            self.over = true;
            self.caption = "Crossing failed! Press R or Restart.".to_owned();
        } else {
            self.px = 0.0;
            self.row = 0;
            self.hop_t = 0.0;
            self.caption = msg.to_owned();
        }
    }

    pub fn tick(&mut self, inp: FrameInput, aud: &mut Vec<u8>, pulse: &mut f32) {
        if self.won || self.over {
            return;
        }
        let dt = inp.dt;
        self.world_t += dt;
        self.hop_t = (self.hop_t - dt).max(0.0);
        self.leap_cd = (self.leap_cd - dt).max(0.0);
        self.shield_t = (self.shield_t - dt).max(0.0);

        if (inp.act & (IN_ACT_U | IN_ACT_3)) != 0 && !self.undo_used {
            let s = self.snap;
            self.px = s.px;
            self.row = s.row;
            self.score = s.score;
            self.lives = s.lives;
            self.gem_mask = s.gem_mask;
            self.undo_used = true;
            *pulse = 0.6;
            self.caption = "Fork-Undo restored prior lane snapshot.".to_owned();
            aud.push(AudioCue::Upgrade as u8);
            return;
        }

        if (inp.act & IN_ACT_SPACE) != 0 && self.leap_cd <= 0.0 {
            self.save_snap();
            self.row = (self.row + 2).min(ROWS - 1);
            if self.row > self.max_row {
                self.score += ((self.row - self.max_row) as u32) * 20;
                self.max_row = self.row;
            }
            self.leap_cd = 2.6;
            self.shield_t = 0.45;
            self.hop_t = 0.16;
            self.score += 25;
            *pulse = 0.45;
            self.caption = "Alpine Leap!".to_owned();
            aud.push(AudioCue::Build as u8);
        } else {
            let mut moved = false;
            if (inp.act & IN_ACT_LEFT) != 0 {
                self.px = (self.px - 1.35).clamp(-6.4, 6.4);
                moved = true;
            } else if (inp.act & IN_ACT_RIGHT) != 0 {
                self.px = (self.px + 1.35).clamp(-6.4, 6.4);
                moved = true;
            }
            if (inp.act & IN_ACT_1) != 0 && self.row + 1 < ROWS {
                self.save_snap();
                self.row += 1;
                if self.row > self.max_row {
                    self.score += 20;
                    self.max_row = self.row;
                }
                moved = true;
            } else if (inp.act & IN_ACT_2) != 0 && self.row > 0 {
                self.row -= 1;
                moved = true;
            }
            if moved {
                self.hop_t = 0.16;
                aud.push(AudioCue::Build as u8);
            }
        }

        if self.row == 6 {
            for (i, &gx) in [-4.0_f32, 0.0, 4.0].iter().enumerate() {
                if (self.gem_mask & (1 << i)) == 0 && (self.px - gx).abs() < 1.0 {
                    self.gem_mask |= 1 << i;
                    self.score += 100;
                    aud.push(AudioCue::FireSpire as u8);
                }
            }
        }

        if Self::is_traffic(self.row) && self.shield_t <= 0.0 {
            let cfg = LANES[self.row];
            for idx in 0..cfg.count {
                if (self.px - self.entity_x(self.row, idx)).abs() < cfg.span * 0.5 + 0.34 {
                    self.hurt("Traffic impact! Back to start curb.", aud);
                    return;
                }
            }
        }

        if Self::is_river(self.row) {
            let cfg = LANES[self.row];
            let mut on_raft = false;
            for idx in 0..cfg.count {
                if (self.px - self.entity_x(self.row, idx)).abs() <= cfg.span * 0.5 + 0.30 {
                    on_raft = true;
                    self.px = (self.px + self.lane_speed(self.row) * dt).clamp(-6.8, 6.8);
                    break;
                }
            }
            if !on_raft && self.shield_t <= 0.0 && self.hop_t <= 0.02 {
                self.hurt("Glacier splash! Back to start curb.", aud);
                return;
            }
        }

        if self.row == ROWS - 1 {
            self.score += 300;
            aud.push(AudioCue::Victory as u8);
            if self.sector >= 3 {
                self.won = true;
                self.caption = "All 3 crossings cleared! Summit Cross mastered.".to_owned();
            } else {
                self.sector += 1;
                self.px = 0.0;
                self.row = 0;
                self.max_row = 0;
                self.gem_mask = 0;
                self.undo_used = false;
                self.save_snap();
                self.caption = format!("Sector {} — faster traffic & currents!", self.sector);
            }
        }
    }

    pub fn render(&self, ctx: &mut DrawCtx<'_>) -> Result<HudOut, u32> {
        let pz = Self::row_z(self.row);
        let eye = [
            self.px * 0.5 + ctx.cam_angle.sin() * 4.0,
            10.6,
            pz + 9.4 + ctx.cam_angle.cos() * 1.5,
        ];
        ctx.camera(eye, [self.px * 0.5, 0.2, pz - 3.2], 0.70)?;

        for (r, &cfg) in LANES.iter().enumerate() {
            let rz = Self::row_z(r);
            let col = if Self::is_river(r) {
                [0.08, 0.32, 0.54, 1.0]
            } else if Self::is_traffic(r) {
                [0.07, 0.08, 0.13, 1.0]
            } else if r == ROWS - 1 {
                [0.20, 0.85, 0.55, 1.0]
            } else {
                [0.14, 0.18, 0.26, 1.0]
            };
            ctx.draw_solid(
                MeshId::Tile,
                Mat4::translate(0.0, -0.10, rz).matmul(Mat4::scale(
                    HALF_W * 2.0,
                    0.18,
                    LANE_Z * 0.94,
                )),
                col,
                [0.28, 0.05, 0.20, 0.0],
            )?;
            for idx in 0..cfg.count {
                let ex = self.entity_x(r, idx);
                if Self::is_river(r) {
                    ctx.draw_solid(
                        MeshId::Tile,
                        Mat4::translate(ex, 0.08, rz).matmul(Mat4::scale(cfg.span, 0.22, 0.92)),
                        [0.95, 0.65, 0.18, 1.0],
                        [0.55, 0.10, 0.35, 0.0],
                    )?;
                } else {
                    ctx.draw_solid(
                        MeshId::Craft,
                        Mat4::translate(ex, 0.36, rz).matmul(Mat4::scale(
                            cfg.span * 0.6,
                            0.44,
                            0.78,
                        )),
                        [0.99, 0.34, 0.32, 1.0],
                        [0.85, 0.18, 0.55, 0.0],
                    )?;
                }
            }
        }
        ctx.draw_solid(
            MeshId::Ring,
            Mat4::translate(0.0, 0.9, Self::row_z(ROWS - 1)).matmul(Mat4::scale(1.6, 1.6, 0.42)),
            [0.22, 0.94, 0.62, 1.0],
            [0.95, 0.18, 0.75, 0.0],
        )?;
        let arc = (self.hop_t / 0.16).clamp(0.0, 1.0);
        let py = (arc * core::f32::consts::PI).sin() * 0.85;
        ctx.draw(
            MeshId::Ball,
            Mat4::translate(self.px, 0.38 + py, pz).matmul(Mat4::scale(0.62, 0.62, 0.62)),
            [0.49, 0.83, 0.99, 1.0],
            [0.92, 0.28, 0.85, 0.0],
        )?;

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
                format!("{}/{}", self.row, ROWS - 1),
                self.lives.to_string(),
                self.score.to_string(),
                format!("S{}", self.sector),
                if self.leap_cd <= 0.0 { "READY" } else { "CD" }.to_owned(),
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
            overdrive: self.shield_t > 0.0,
            summary: format!(
                "Summit Cross | Row {}/{} | Lives {} | Score {}",
                self.row,
                ROWS - 1,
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
    fn cross_hop_leap_and_fork_undo_work() {
        let mut g = CrossGame::new(20261228);
        let mut aud = Vec::new();
        let mut pulse = 0.0;
        let mut inp = idle();
        inp.act = IN_ACT_1;
        g.tick(inp, &mut aud, &mut pulse);
        assert_eq!(g.row, 1);
        let mut leap = idle();
        leap.act = IN_ACT_SPACE;
        g.tick(leap, &mut aud, &mut pulse);
        assert_eq!(g.row, 3);
        let mut u = idle();
        u.act = IN_ACT_U;
        g.tick(u, &mut aud, &mut pulse);
        assert!(g.undo_used);
        assert_eq!(g.row, 1);
    }
}
