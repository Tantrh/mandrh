//! `Summit Lock` — 3D Neon Lock 4-ring coupled tumbler dial puzzle for Mandrh OS.

use crate::math::Mat4;
use crate::protocol::{
    AudioCue, IN_ACT_1, IN_ACT_2, IN_ACT_3, IN_ACT_LEFT, IN_ACT_RIGHT, IN_ACT_SPACE, IN_ACT_U,
    MeshId,
};
use crate::{DrawCtx, FrameInput, HudOut};

const RINGS: usize = 4;
const SLOTS: u8 = 8;
const MAX_STAGE: u8 = 2;
const STAGE_1: &[(usize, i8)] = &[(0, 1), (1, 1), (2, 1), (3, 1)];
const STAGE_2: &[(usize, i8)] = &[(0, 1), (1, 1), (2, 1), (3, 1), (0, 1)];

#[derive(Clone, Copy)]
struct Snap([u8; RINGS], usize, u32, u32);

/// Deterministic `Summit Lock` state.
pub struct LockGame {
    stage: u8,
    score: u32,
    moves: u32,
    par: u32,
    active: usize,
    pos: [u8; RINGS],
    aegis_t: f32,
    aegis_ready: bool,
    undo_used: bool,
    snap: Option<Snap>,
    won: bool,
    caption: &'static str,
    prev_act: u8,
}

impl LockGame {
    pub fn new(_utc_day: u32) -> Self {
        let mut g = Self {
            stage: 1,
            score: 0,
            moves: 0,
            par: STAGE_1.len() as u32,
            active: 0,
            pos: [0; RINGS],
            aegis_t: 0.0,
            aegis_ready: true,
            undo_used: false,
            snap: None,
            won: false,
            caption: "A/D rotate, 2 next ring, Space/1 180 flip, 3 Aegis Pin, U Fork-Undo.",
            prev_act: 0,
        };
        g.load_stage(1);
        g
    }

    fn shift(v: u8, d: i8) -> u8 {
        ((i32::from(v) + i32::from(d)).rem_euclid(i32::from(SLOTS))) as u8
    }

    fn apply_turn(&mut self, r: usize, d: i8) {
        self.pos[r % RINGS] = Self::shift(self.pos[r % RINGS], d);
        if self.stage == 2 {
            let n = (r + 1) % RINGS;
            self.pos[n] = Self::shift(self.pos[n], d);
        }
    }

    fn load_stage(&mut self, stage: u8) {
        self.stage = stage;
        self.pos = [0; RINGS];
        let pat = if stage == 1 { STAGE_1 } else { STAGE_2 };
        for &(r, d) in pat {
            self.apply_turn(r, d);
        }
        (self.par, self.moves, self.active) = (pat.len() as u32, 0, 0);
        (self.aegis_t, self.aegis_ready, self.undo_used) = (0.0, true, false);
        (self.snap, self.won) = (None, false);
    }

    fn save_snap(&mut self) {
        self.snap = Some(Snap(self.pos, self.active, self.moves, self.score));
    }

    fn aligned(&self) -> u32 {
        self.pos.iter().filter(|&&p| p == 0).count() as u32
    }

    pub fn tick(&mut self, inp: FrameInput, audio: &mut Vec<u8>, pulse: &mut f32) {
        if self.won {
            self.prev_act = inp.act;
            return;
        }
        let fresh = inp.act & !self.prev_act;
        self.prev_act = inp.act;
        if (fresh & IN_ACT_LEFT) != 0 {
            if self.snap.is_none() {
                self.save_snap();
            }
            self.apply_turn(self.active, -1);
            self.moves += 1;
            self.score += 15;
            crate::push_cue(audio, AudioCue::FirePcr);
        }
        if (fresh & IN_ACT_RIGHT) != 0 {
            if self.snap.is_none() {
                self.save_snap();
            }
            self.apply_turn(self.active, 1);
            self.moves += 1;
            self.score += 15;
            crate::push_cue(audio, AudioCue::FirePcr);
        }
        if (fresh & IN_ACT_2) != 0 {
            self.active = (self.active + 1) % RINGS;
            crate::push_cue(audio, AudioCue::FirePcr);
        }
        if (fresh & (IN_ACT_1 | IN_ACT_SPACE)) != 0 {
            if self.snap.is_none() {
                self.save_snap();
            }
            self.pos[self.active] = Self::shift(self.pos[self.active], 4);
            self.moves += 1;
            self.score += 15;
            crate::push_cue(audio, AudioCue::FirePcr);
        }
        if (fresh & IN_ACT_3) != 0 && self.aegis_ready {
            if self.snap.is_none() {
                self.save_snap();
            }
            self.pos[self.active] = 0;
            (self.aegis_ready, self.aegis_t, *pulse) = (false, 3.0, 0.9);
            self.score += 100;
            self.caption = "Aegis Pin locked the active tumbler at zero.";
            crate::push_cue(audio, AudioCue::Upgrade);
        }
        if (fresh & IN_ACT_U) != 0
            && !self.undo_used
            && let Some(Snap(pos, act, mv, sc)) = self.snap.take()
        {
            (self.pos, self.active, self.moves, self.score) = (pos, act, mv, sc);
            (self.aegis_t, self.aegis_ready, self.undo_used) = (0.0, true, true);
            self.caption = "Fork-Undo restored prior tumbler dial.";
            crate::push_cue(audio, AudioCue::WaveClear);
        }
        self.aegis_t = (self.aegis_t - inp.dt).max(0.0);
        if self.aligned() == RINGS as u32 {
            self.score += 400 + self.par.saturating_sub(self.moves) * 50;
            if self.stage < MAX_STAGE {
                self.load_stage(self.stage + 1);
                self.caption = "Vault unlocked. Next coupled dial.";
                crate::push_cue(audio, AudioCue::WaveClear);
            } else {
                self.won = true;
                self.caption = "All tumbler vaults unlocked. Summit Lock won.";
                crate::push_cue(audio, AudioCue::Victory);
            }
        }
    }

    pub fn render(&self, ctx: &mut DrawCtx<'_>) -> Result<HudOut, u32> {
        ctx.draw(
            MeshId::Tile,
            Mat4::translate(0.0, -0.18, 0.0).matmul(Mat4::scale(12.6, 0.32, 12.6)),
            [0.08, 0.11, 0.18, 1.0],
            [0.2, 0.5, 0.1, 0.0],
        )?;
        ctx.draw(
            MeshId::Core,
            Mat4::translate(0.0, 0.25, -3.5).matmul(Mat4::scale(0.22, 0.24, 5.2)),
            [0.24, 0.96, 0.84, 1.0],
            [0.85, 0.2, 1.2, 0.0],
        )?;
        for (r, &p) in self.pos.iter().enumerate() {
            let rad = 1.65 + r as f32 * 1.15;
            let aligned = p == 0;
            let is_act = r == self.active;
            let col = if aligned {
                [0.22, 0.96, 0.72, 1.0]
            } else if is_act {
                [0.98, 0.82, 0.24, 1.0]
            } else {
                [0.20, 0.32, 0.52, 1.0]
            };
            ctx.draw(
                MeshId::Ring,
                Mat4::translate(0.0, 0.18 + if is_act { 0.1 } else { 0.0 }, 0.0)
                    .matmul(Mat4::scale(rad, 0.16, rad)),
                col,
                [0.7, 0.25, if is_act || aligned { 1.1 } else { 0.35 }, 0.0],
            )?;
            let ang = (f32::from(p) / f32::from(SLOTS)) * core::f32::consts::TAU;
            ctx.draw(
                MeshId::Ball,
                Mat4::translate(ang.sin() * rad, 0.48, -ang.cos() * rad)
                    .matmul(Mat4::scale(0.45, 0.45, 0.45)),
                col,
                [0.85, 0.2, 1.2, 0.0],
            )?;
        }
        let flag = |b: bool| if b { "READY" } else { "USED" }.to_owned();
        let (st, grade) = if self.won {
            ("WON", "S")
        } else if self.score >= 400 {
            ("PLAY", "A")
        } else {
            ("PLAY", "B")
        };
        Ok(HudOut {
            m: [
                format!("{}/{}", self.aligned(), RINGS),
                format!("{}/{}", self.moves, self.par),
                format!("{}", self.score),
                format!("V{}", self.stage),
                flag(self.aegis_ready),
                flag(!self.undo_used),
                st.to_owned(),
            ],
            grade,
            caption: self.caption.to_owned(),
            won: self.won,
            over: false,
            overdrive: self.aegis_t > 0.0,
            summary: format!(
                "Summit Lock | Aligned {}/{} | Moves {}/{} | Score {}",
                self.aligned(),
                RINGS,
                self.moves,
                self.par,
                self.score
            ),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn summit_lock_initializes_rotates_aegis_and_fork_undos() {
        let mut g = LockGame::new(20270102);
        let (mut aud, mut pulse) = (Vec::new(), 0.0);
        let inp = |act| FrameInput {
            act,
            direct_pad: 255,
            held: 0,
            cvd: false,
            dt: 1.0 / 60.0,
        };
        assert_eq!((g.aligned(), g.moves, g.par), (0, 0, 4));
        g.tick(inp(IN_ACT_RIGHT), &mut aud, &mut pulse);
        assert_eq!((g.pos[0], g.moves), (2, 1));
        g.tick(inp(IN_ACT_1), &mut aud, &mut pulse);
        assert_eq!(g.pos[0], 6);
        g.tick(inp(IN_ACT_3), &mut aud, &mut pulse);
        assert!(g.aegis_t > 0.0 && g.aligned() == 1);
        g.tick(inp(IN_ACT_U), &mut aud, &mut pulse);
        assert!(g.undo_used && g.moves == 0 && g.aligned() == 0 && g.aegis_t == 0.0);
    }
}
