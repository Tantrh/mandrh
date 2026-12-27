//! `Summit Maze` — 3D Neon Corridor Maze for Mandrh OS.

use crate::math::Mat4;
use crate::protocol::{
    AudioCue, IN_ACT_1, IN_ACT_2, IN_ACT_3, IN_ACT_LEFT, IN_ACT_RIGHT, IN_ACT_SPACE, IN_ACT_U,
    MeshId,
};
use crate::{DrawCtx, FrameInput, HudOut};

const W: usize = 15;
const H: usize = 13;
const CELL: f32 = 0.86;
const MAP: [&str; H] = [
    "###############",
    "#P.....#.....P#",
    "#.###.###.###.#",
    "#.............#",
    "#.###.#.#.###.#",
    "#.....#.#.....#",
    "  ###.# #.###  ",
    "#.....#.#.....#",
    "#.###.###.###.#",
    "#...#..@..#...#",
    "###.#.###.#.###",
    "#P...........P#",
    "###############",
];
const DIRS: [(i32, i32); 4] = [(1, 0), (-1, 0), (0, -1), (0, 1)];

#[derive(Clone, Copy)]
struct Drone {
    x: f32,
    z: f32,
    dir: u8,
    home_x: i32,
    home_z: i32,
    eaten: bool,
}

#[derive(Clone)]
struct UndoSnap {
    px: f32,
    pz: f32,
    lives: u8,
    score: u32,
}

pub struct MazeGame {
    walls: [bool; W * H],
    pellets: [u8; W * H],
    px: f32,
    pz: f32,
    pdir: u8,
    want_dir: u8,
    lives: u8,
    pellets_left: u32,
    score: u32,
    emp_t: f32,
    dash_t: f32,
    dash_cd: f32,
    fright_t: f32,
    shield_t: f32,
    undo_used: bool,
    snap: Option<UndoSnap>,
    won: bool,
    over: bool,
    caption: String,
    drones: [Drone; 4],
}

impl MazeGame {
    pub fn new(_utc_day: u32) -> Self {
        let mut g = Self {
            walls: [false; W * H],
            pellets: [0; W * H],
            px: 7.0,
            pz: 9.0,
            pdir: 0,
            want_dir: 0,
            lives: 3,
            pellets_left: 0,
            score: 0,
            emp_t: 0.0,
            dash_t: 0.0,
            dash_cd: 0.0,
            fright_t: 0.0,
            shield_t: 0.0,
            undo_used: false,
            snap: None,
            won: false,
            over: false,
            caption: "A/D turn L/R, 1/2 turn Up/Down, Space Dash, U EMP Freeze, 3 Fork-Undo."
                .to_owned(),
            drones: [
                Drone {
                    x: 7.0,
                    z: 4.0,
                    dir: 0,
                    home_x: 7,
                    home_z: 6,
                    eaten: false,
                },
                Drone {
                    x: 6.0,
                    z: 6.0,
                    dir: 1,
                    home_x: 6,
                    home_z: 6,
                    eaten: false,
                },
                Drone {
                    x: 8.0,
                    z: 6.0,
                    dir: 0,
                    home_x: 8,
                    home_z: 6,
                    eaten: false,
                },
                Drone {
                    x: 7.0,
                    z: 5.0,
                    dir: 2,
                    home_x: 7,
                    home_z: 5,
                    eaten: false,
                },
            ],
        };
        for (r, row) in MAP.iter().enumerate() {
            for (c, ch) in row.bytes().enumerate() {
                let i = r * W + c;
                g.walls[i] = ch == b'#';
                g.pellets[i] = match ch {
                    b'.' => 1,
                    b'P' => 2,
                    _ => 0,
                };
                if g.pellets[i] > 0 {
                    g.pellets_left += 1;
                }
                if ch == b'@' {
                    g.px = c as f32;
                    g.pz = r as f32;
                }
            }
        }
        g.snap = Some(UndoSnap {
            px: g.px,
            pz: g.pz,
            lives: g.lives,
            score: g.score,
        });
        g
    }

    fn is_wall(walls: &[bool; W * H], cx: i32, cz: i32) -> bool {
        if !(0..H as i32).contains(&cz) {
            return true;
        }
        if cz == 6 && !(0..W as i32).contains(&cx) {
            return false;
        }
        !(0..W as i32).contains(&cx) || walls[cz as usize * W + cx as usize]
    }

    fn world_xz(gx: f32, gz: f32) -> (f32, f32) {
        (
            (gx - (W as f32 - 1.0) * 0.5) * CELL,
            (gz - (H as f32 - 1.0) * 0.5) * CELL,
        )
    }

    fn collect(&mut self, i: usize, aud: &mut Vec<u8>, pulse: &mut f32) {
        let kind = self.pellets[i];
        if kind == 0 {
            return;
        }
        self.pellets[i] = 0;
        self.pellets_left = self.pellets_left.saturating_sub(1);
        if kind == 2 {
            self.score += 50;
            self.fright_t = 7.0;
            *pulse = 1.0;
            self.caption = "Power Core collected! Patrol Drones vulnerable.".to_owned();
            aud.push(AudioCue::WaveClear as u8);
        } else {
            self.score += 10;
            aud.push(AudioCue::Build as u8);
        }
        if self.pellets_left == 0 {
            self.won = true;
            self.score += 500;
            self.caption = "Alpine sector cleared! Press R to replay.".to_owned();
            aud.push(AudioCue::Victory as u8);
        }
    }

    pub fn score(&self) -> u32 {
        self.score
    }
    pub fn pellets_left(&self) -> u32 {
        self.pellets_left
    }
    pub fn fright_active(&self) -> bool {
        self.fright_t > 0.0
    }
    pub fn set_player_for_test(&mut self, x: f32, z: f32) {
        self.px = x;
        self.pz = z;
    }

    pub fn tick(&mut self, inp: FrameInput, aud: &mut Vec<u8>, pulse: &mut f32) {
        if self.won || self.over {
            return;
        }
        let dt = inp.dt.min(0.05);
        self.emp_t = (self.emp_t - dt).max(0.0);
        self.dash_t = (self.dash_t - dt).max(0.0);
        self.dash_cd = (self.dash_cd - dt).max(0.0);
        self.fright_t = (self.fright_t - dt).max(0.0);
        self.shield_t = (self.shield_t - dt).max(0.0);

        if (inp.act & IN_ACT_RIGHT) != 0 {
            self.want_dir = 0;
        } else if (inp.act & IN_ACT_LEFT) != 0 {
            self.want_dir = 1;
        } else if (inp.act & IN_ACT_1) != 0 {
            self.want_dir = 2;
        } else if (inp.act & IN_ACT_2) != 0 {
            self.want_dir = 3;
        }
        if (inp.act & IN_ACT_SPACE) != 0 && self.dash_cd <= 0.0 {
            self.dash_t = 1.1;
            self.dash_cd = 6.0;
            *pulse = 0.85;
            self.caption = "Capability Dash active!".to_owned();
            aud.push(AudioCue::Upgrade as u8);
        }
        if (inp.act & IN_ACT_U) != 0 && self.emp_t <= 0.0 {
            self.emp_t = 3.2;
            *pulse = 0.9;
            self.caption = "EMP Freeze online! Drones halted.".to_owned();
            aud.push(AudioCue::WaveClear as u8);
        }
        if (inp.act & IN_ACT_3) != 0
            && !self.undo_used
            && let Some(s) = self.snap.clone()
        {
            self.px = s.px;
            self.pz = s.pz;
            self.lives = s.lives;
            self.score = s.score;
            self.shield_t = 2.0;
            self.undo_used = true;
            self.caption = "Fork-Undo restored last safe checkpoint.".to_owned();
            aud.push(AudioCue::Upgrade as u8);
        }

        let spd = if self.dash_t > 0.0 { 7.0 } else { 4.5 };
        let (cx, cz) = (self.px.round(), self.pz.round());
        if (self.px - cx).abs() < 0.14 && (self.pz - cz).abs() < 0.14 {
            let (wx, wz) = DIRS[self.want_dir as usize];
            if !Self::is_wall(&self.walls, cx as i32 + wx, cz as i32 + wz) {
                self.pdir = self.want_dir;
            }
        }
        let (dx, dz) = DIRS[self.pdir as usize];
        let (nx, nz) = (
            self.px + dx as f32 * spd * dt,
            self.pz + dz as f32 * spd * dt,
        );
        let tx = if dx > 0 { nx.ceil() } else { nx.floor() } as i32;
        let tz = if dz > 0 { nz.ceil() } else { nz.floor() } as i32;
        if !Self::is_wall(&self.walls, tx, tz) {
            self.px = nx;
            self.pz = nz;
        } else {
            self.px = cx;
            self.pz = cz;
        }
        if self.px < -0.5 {
            self.px = W as f32 - 0.5;
        } else if self.px > W as f32 - 0.5 {
            self.px = -0.5;
        }
        let ix = self.px.round().clamp(0.0, (W - 1) as f32) as usize;
        let iz = self.pz.round().clamp(0.0, (H - 1) as f32) as usize;
        self.collect(iz * W + ix, aud, pulse);

        let walls = self.walls;
        let (px, pz, fright, emp) = (self.px, self.pz, self.fright_t > 0.0, self.emp_t > 0.0);
        let mut hit = false;
        let mut eaten = 0u32;
        for (di, d) in self.drones.iter_mut().enumerate() {
            if emp && !d.eaten {
                continue;
            }
            let dspd = if d.eaten {
                5.2
            } else if fright {
                1.9
            } else {
                2.9
            };
            let (gx, gz) = (d.x.round() as i32, d.z.round() as i32);
            if d.eaten && gx == d.home_x && gz == d.home_z {
                d.eaten = false;
            }
            if (d.x - gx as f32).abs() < 0.14 && (d.z - gz as f32).abs() < 0.14 {
                let (tx, tz) = if d.eaten {
                    (d.home_x as f32, d.home_z as f32)
                } else if di % 2 == 0 {
                    (px, pz)
                } else {
                    (W as f32 - 1.0 - px, H as f32 - 1.0 - pz)
                };
                let mut best = d.dir;
                let mut best_d = if fright && !d.eaten { -1.0 } else { 1e9 };
                for k in 0..4u8 {
                    let (vx, vz) = DIRS[k as usize];
                    let (nx, nz) = (gx + vx, gz + vz);
                    if Self::is_wall(&walls, nx, nz) {
                        continue;
                    }
                    let dist = (nx as f32 - tx).powi(2) + (nz as f32 - tz).powi(2);
                    if (fright && !d.eaten && dist > best_d)
                        || ((!fright || d.eaten) && dist < best_d)
                    {
                        best_d = dist;
                        best = k;
                    }
                }
                d.dir = best;
            }
            let (vx, vz) = DIRS[d.dir as usize];
            let (nx, nz) = (d.x + vx as f32 * dspd * dt, d.z + vz as f32 * dspd * dt);
            if !Self::is_wall(&walls, nx.round() as i32, nz.round() as i32) {
                d.x = nx.clamp(0.0, (W - 1) as f32);
                d.z = nz.clamp(0.0, (H - 1) as f32);
            }
            if (d.x - px).hypot(d.z - pz) < 0.56 && !d.eaten {
                if fright {
                    d.eaten = true;
                    eaten += 1;
                } else if self.shield_t <= 0.0 {
                    hit = true;
                }
            }
        }
        if eaten > 0 {
            self.score += eaten * 250;
            *pulse = 0.9;
            self.caption = "Patrol Drone disabled! +250.".to_owned();
            aud.push(AudioCue::WaveClear as u8);
        }
        if hit {
            self.snap = Some(UndoSnap {
                px: self.px,
                pz: self.pz,
                lives: self.lives,
                score: self.score,
            });
            self.lives = self.lives.saturating_sub(1);
            self.shield_t = 2.0;
            *pulse = 1.0;
            aud.push(AudioCue::CoreHit as u8);
            if self.lives == 0 {
                self.over = true;
                self.caption = "Containment lost! Press R to restart.".to_owned();
            } else {
                self.px = 7.0;
                self.pz = 9.0;
                self.caption = "Drone contact! Shield active.".to_owned();
            }
        }
    }

    pub fn render(&self, ctx: &mut DrawCtx<'_>) -> Result<HudOut, u32> {
        let eye = [ctx.cam_angle.sin() * 14.0, 12.2, ctx.cam_angle.cos() * 11.0];
        ctx.camera(eye, [0.0, 0.0, 0.3], 0.72)?;
        ctx.draw_solid(
            MeshId::Tile,
            Mat4::translate(0.0, -0.18, 0.0).matmul(Mat4::scale(
                W as f32 * CELL + 0.8,
                0.16,
                H as f32 * CELL + 0.8,
            )),
            [0.09, 0.10, 0.16, 1.0],
            [0.32, 0.04, 0.25, 0.0],
        )?;
        for r in 0..H {
            for c in 0..W {
                let i = r * W + c;
                let (wx, wz) = Self::world_xz(c as f32, r as f32);
                if self.walls[i] {
                    ctx.draw(
                        MeshId::Tile,
                        Mat4::translate(wx, 0.32, wz).matmul(Mat4::scale(
                            CELL * 0.92,
                            0.64,
                            CELL * 0.92,
                        )),
                        [0.24, 0.27, 0.38, 1.0],
                        [0.82, 0.06, 0.45, 0.0],
                    )?;
                    ctx.draw_solid(
                        MeshId::Tile,
                        Mat4::translate(wx, 0.66, wz).matmul(Mat4::scale(
                            CELL * 0.72,
                            0.06,
                            CELL * 0.72,
                        )),
                        [0.99, 0.64, 0.69, 1.0],
                        [0.4, 0.42, 0.6, 0.0],
                    )?;
                } else if self.pellets[i] == 1 {
                    ctx.draw_solid(
                        MeshId::Ball,
                        Mat4::translate(wx, 0.20, wz).matmul(Mat4::scale(0.18, 0.18, 0.18)),
                        [0.99, 0.85, 0.34, 1.0],
                        [0.5, 0.55, 0.8, 0.0],
                    )?;
                } else if self.pellets[i] == 2 {
                    ctx.draw_solid(
                        MeshId::Ring,
                        Mat4::translate(wx, 0.24, wz).matmul(Mat4::scale(0.46, 0.22, 0.46)),
                        [0.49, 0.83, 0.99, 1.0],
                        [0.8, 0.75, 0.9, 0.0],
                    )?;
                }
            }
        }
        let (pwx, pwz) = Self::world_xz(self.px, self.pz);
        let pcol = if self.shield_t > 0.0 || self.dash_t > 0.0 {
            [0.34, 0.94, 0.72, 1.0]
        } else {
            [0.99, 0.82, 0.20, 1.0]
        };
        ctx.draw_solid(
            MeshId::Ball,
            Mat4::translate(pwx, 0.36, pwz).matmul(Mat4::scale(0.56, 0.56, 0.56)),
            pcol,
            [0.88, 0.48, 0.92, 0.0],
        )?;
        let dcols = [
            [0.98, 0.30, 0.40, 1.0],
            [0.96, 0.54, 0.84, 1.0],
            [0.49, 0.83, 0.99, 1.0],
            [0.99, 0.66, 0.24, 1.0],
        ];
        for (di, d) in self.drones.iter().enumerate() {
            let (gx, gz) = Self::world_xz(d.x, d.z);
            let col = if d.eaten {
                [0.86, 0.92, 1.0, 1.0]
            } else if self.fright_t > 0.0 || self.emp_t > 0.0 {
                [0.30, 0.56, 1.0, 1.0]
            } else {
                dcols[di]
            };
            ctx.draw(
                MeshId::Core,
                Mat4::translate(gx, 0.40, gz).matmul(Mat4::scale(0.54, 0.62, 0.54)),
                col,
                [0.85, 0.42, 0.75, 0.0],
            )?;
        }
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
                self.pellets_left.to_string(),
                self.lives.to_string(),
                self.score.to_string(),
                if self.dash_t > 0.0 {
                    "ON"
                } else if self.dash_cd <= 0.0 {
                    "READY"
                } else {
                    "CD"
                }
                .to_owned(),
                if self.emp_t > 0.0 { "ON" } else { "READY" }.to_owned(),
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
            overdrive: self.fright_t > 0.0 || self.dash_t > 0.0,
            summary: format!(
                "Summit Maze | Left {} | Lives {} | Score {}",
                self.pellets_left, self.lives, self.score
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
    fn power_core_dash_and_emp_work() {
        let mut g = MazeGame::new(20261228);
        let mut aud = Vec::new();
        let mut pulse = 0.0;
        g.set_player_for_test(1.0, 1.0);
        let mut inp = idle();
        inp.act = IN_ACT_SPACE | IN_ACT_U;
        g.tick(inp, &mut aud, &mut pulse);
        assert!(g.fright_active());
        assert!(g.emp_t > 0.0);
        assert!(g.dash_t > 0.0);
    }
}
