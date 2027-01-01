#![forbid(unsafe_code)]
//! Pure-Rust zero-dependency procedural 3D WebGL2 arcade engine for Mandrh.

pub mod boot;
pub mod math;
pub mod mesh;
pub mod protocol;
pub mod shaders;

use math::{Mat4, Rng};
use mesh::all_meshes;
use protocol::{
    ARCADE_ABI_VERSION, ARCADE_MAGIC, ArcadeHeader, AudioCue, CMD_BUF_CAP, CmdOp, GAME_ID_BUDGET,
    GAME_ID_CAP, GAME_ID_CUCKOO, GAME_ID_FORK, GAME_ID_IOMMU, GAME_ID_RATCHET, HDR_FLAG_FOCUS,
    HDR_FLAG_GAME_OVER, HDR_FLAG_REDUCED_MOTION, HDR_FLAG_VICTORY, HDR_FLAG_XRAY, HEADER_SIZE,
    IN_ALLOW, IN_CAP, IN_DENY, IN_FOCUS, IN_LEFT, IN_RIGHT, IN_XRAY, INPUT_BUF_LEN,
    MAX_AUDIO_EVENTS, MeshId, OPT_CVD_SAFE, OPT_REDUCED_MOTION, OPT_RESTART, RC_INVALID_GAME,
    RC_OK, RC_OVERFLOW,
};
use shaders::{FRAG_SRC, VERT_SRC};

const MAX_ENTITIES: usize = 16;
const WAVE_CLEAR_TARGET: [u32; 4] = [6, 8, 10, 6];
const LANE_X: [f32; 3] = [-2.6, 0.0, 2.6];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ThreatKind {
    Hostile,    // Must Deny/Lock (1/F)
    Benign,     // Must Allow/Bless (2/P)
    Quarantine, // Must Cap/Isolate (3/E)
}

#[derive(Debug, Clone, Copy)]
struct Entity {
    lane: u8,
    z: f32,
    speed: f32,
    kind: ThreatKind,
    spin: f32,
}

#[derive(Debug, Clone, Copy)]
struct GameMeta {
    title: &'static str,
    rule: &'static str,
    accent: [f32; 4],
    hostile_col: [f32; 4],
    benign_col: [f32; 4],
    cap_col: [f32; 4],
}

fn game_meta(game_id: u32) -> Option<GameMeta> {
    match game_id {
        GAME_ID_RATCHET => Some(GameMeta {
            title: "PCR-11: RATCHET",
            rule: "MN-1.1: Lock PCR 11 on mount fault or extend",
            accent: [0.957, 0.447, 0.714, 1.0],
            hostile_col: [0.95, 0.30, 0.42, 1.0],
            benign_col: [0.22, 0.84, 0.62, 1.0],
            cap_col: [0.98, 0.76, 0.25, 1.0],
        }),
        GAME_ID_CUCKOO => Some(GameMeta {
            title: "QUOTE: CUCKOO",
            rule: "MN-2.1: Bind BLAKE3 quote to nonce + node + TLS",
            accent: [0.490, 0.827, 0.988, 1.0],
            hostile_col: [0.96, 0.34, 0.46, 1.0],
            benign_col: [0.32, 0.84, 0.72, 1.0],
            cap_col: [0.99, 0.68, 0.30, 1.0],
        }),
        GAME_ID_BUDGET => Some(GameMeta {
            title: "BUDGET: 16GIB",
            rule: "MN-0.2/0.3: Default 1 branch (cap <=4), <=256 MiB pixman",
            accent: [0.992, 0.643, 0.686, 1.0],
            hostile_col: [0.94, 0.28, 0.38, 1.0],
            benign_col: [0.28, 0.82, 0.58, 1.0],
            cap_col: [0.95, 0.78, 0.22, 1.0],
        }),
        GAME_ID_IOMMU => Some(GameMeta {
            title: "IOMMU: RING0",
            rule: "MN-3.1: Enforce disjoint unprivileged DMA windows",
            accent: [0.753, 0.518, 0.988, 1.0],
            hostile_col: [0.95, 0.32, 0.40, 1.0],
            benign_col: [0.30, 0.80, 0.92, 1.0],
            cap_col: [0.98, 0.70, 0.26, 1.0],
        }),
        GAME_ID_CAP => Some(GameMeta {
            title: "CAP: ATTENUATE",
            rule: "MN-0.1: CapGrant never widens delegated rights",
            accent: [0.957, 0.447, 0.714, 1.0],
            hostile_col: [0.94, 0.30, 0.46, 1.0],
            benign_col: [0.26, 0.86, 0.64, 1.0],
            cap_col: [0.56, 0.74, 0.99, 1.0],
        }),
        GAME_ID_FORK => Some(GameMeta {
            title: "FORK: RESEED",
            rule: "MN-0.2: ForkQuiesce + RngReseed before IntentEmit",
            accent: [0.992, 0.643, 0.686, 1.0],
            hostile_col: [0.96, 0.29, 0.44, 1.0],
            benign_col: [0.25, 0.84, 0.68, 1.0],
            cap_col: [0.96, 0.75, 0.28, 1.0],
        }),
        _ => None,
    }
}

/// Deterministic 3-lane procedural 3D defense arcade engine.
pub struct ArcadeEngine {
    game_id: u32,
    utc_day: u32,
    meta: GameMeta,
    width: u32,
    height: u32,
    flags: u32,
    rng: Rng,
    input: [u8; INPUT_BUF_LEN],
    cmd: Vec<u8>,
    audio: Vec<u8>,
    uploaded: bool,
    time_s: f32,
    pulse: f32,
    lane: u8,
    hp: i32,
    score: u32,
    wave: u8,
    wave_cleared: u32,
    boss_hp: i32,
    focus: f32,
    focus_on: bool,
    xray: bool,
    streak: u32,
    won: bool,
    over: bool,
    spawn_timer: f32,
    entities: Vec<Entity>,
    caption: String,
}

impl ArcadeEngine {
    /// Initializes a new game engine for `game_id` (`1..=6`).
    pub fn new(
        game_id: u32,
        utc_day: u32,
        width: u32,
        height: u32,
        flags: u32,
    ) -> Result<Self, u32> {
        let Some(meta) = game_meta(game_id) else {
            return Err(RC_INVALID_GAME);
        };
        let seed = (u64::from(game_id) << 32) ^ u64::from(utc_day.wrapping_mul(0x9E37_79B1));
        Ok(Self {
            game_id,
            utc_day,
            meta,
            width: width.max(320),
            height: height.max(180),
            flags,
            rng: Rng::new(seed),
            input: [0u8; INPUT_BUF_LEN],
            cmd: vec![0u8; CMD_BUF_CAP],
            audio: Vec::with_capacity(MAX_AUDIO_EVENTS),
            uploaded: false,
            time_s: 0.0,
            pulse: 0.0,
            lane: 1,
            hp: 100,
            score: 0,
            wave: 1,
            wave_cleared: 0,
            boss_hp: 0,
            focus: 100.0,
            focus_on: false,
            xray: false,
            streak: 0,
            won: false,
            over: false,
            spawn_timer: 0.45,
            entities: Vec::with_capacity(MAX_ENTITIES),
            caption: format!("Wave 1 ready — {}", meta.rule),
        })
    }

    pub fn input_ptr(&mut self) -> *mut u8 {
        self.input.as_mut_ptr()
    }

    pub fn cmd_ptr(&self) -> *const u8 {
        self.cmd.as_ptr()
    }

    pub fn resize(&mut self, width: u32, height: u32) -> u32 {
        self.width = width.max(320);
        self.height = height.max(180);
        RC_OK
    }

    fn restart(&mut self) {
        let seed = (u64::from(self.game_id) << 32)
            ^ u64::from(self.utc_day.wrapping_mul(0x9E37_79B1))
            ^ (self.time_s.to_bits() as u64);
        self.rng = Rng::new(seed);
        self.lane = 1;
        self.hp = 100;
        self.score = 0;
        self.wave = 1;
        self.wave_cleared = 0;
        self.boss_hp = 0;
        self.focus = 100.0;
        self.focus_on = false;
        self.streak = 0;
        self.won = false;
        self.over = false;
        self.spawn_timer = 0.45;
        self.entities.clear();
        self.caption = format!("Restarted — {}", self.meta.rule);
    }

    fn cue(&mut self, c: AudioCue) {
        if self.audio.len() < MAX_AUDIO_EVENTS {
            self.audio.push(c as u8);
        }
    }

    fn mult(&self) -> u32 {
        1 + (self.streak / 4).min(4)
    }

    fn grade(&self) -> &'static str {
        if self.won && self.hp >= 90 {
            "S"
        } else if self.score >= 1200 {
            "A"
        } else if self.score >= 600 {
            "B"
        } else {
            "C"
        }
    }

    fn apply_action(&mut self, expected: ThreatKind, cue_ok: AudioCue, verb: &str) {
        self.pulse = 1.0;
        // Find closest entity in active lane (or hit boss during wave 4).
        let mut best_idx: Option<usize> = None;
        let mut best_z = -100.0f32;
        for (i, e) in self.entities.iter().enumerate() {
            if e.lane == self.lane && e.z > best_z && e.z > -16.0 {
                best_z = e.z;
                best_idx = Some(i);
            }
        }
        let Some(idx) = best_idx else {
            if self.boss_hp > 0 && expected == ThreatKind::Hostile {
                self.boss_hp -= 1;
                self.score = self.score.saturating_add(120 * self.mult());
                self.streak = self.streak.saturating_add(1);
                self.cue(AudioCue::DenySlam);
                self.caption = format!("Monolith integrity struck ({} left)", self.boss_hp.max(0));
                if self.boss_hp <= 0 {
                    self.boss_hp = 0;
                    self.won = true;
                    self.over = true;
                    self.cue(AudioCue::Victory);
                    self.caption = format!(
                        "VICTORY {}! All 4 waves verified. Score {}.",
                        self.meta.title, self.score
                    );
                }
            }
            return;
        };

        let target = self.entities.swap_remove(idx);
        if target.kind == expected {
            self.streak = self.streak.saturating_add(1);
            let pts = 100 * self.mult();
            self.score = self.score.saturating_add(pts);
            self.focus = (self.focus + 10.0).min(100.0);
            self.wave_cleared = self.wave_cleared.saturating_add(1);
            self.cue(cue_ok);
            self.caption = format!("{verb} OK (+{pts}, streak {})", self.streak);
            self.advance_wave_if_ready();
        } else {
            self.streak = 0;
            self.hp = (self.hp - 12).max(0);
            self.cue(AudioCue::PenaltyBuzz);
            self.caption = format!("Wrong action ({verb})! -12 HP");
            if self.hp <= 0 {
                self.over = true;
                self.won = false;
                self.cue(AudioCue::BreachWarn);
                self.caption = "BREACH: Compartment integrity depleted.".to_owned();
            }
        }
    }

    fn advance_wave_if_ready(&mut self) {
        let idx = (self.wave as usize).saturating_sub(1).min(3);
        if self.wave < 4 && self.wave_cleared >= WAVE_CLEAR_TARGET[idx] {
            self.wave = self.wave.saturating_add(1);
            self.wave_cleared = 0;
            self.cue(AudioCue::WaveClear);
            if self.wave == 4 {
                self.boss_hp = 6;
                self.caption = "WAVE 4: Boss Monolith online! Use Deny [1/F]!".to_owned();
            } else {
                self.caption = format!("WAVE {} engaged — speed increased", self.wave);
            }
        } else if self.wave == 4 && self.boss_hp == 0 && self.wave_cleared >= WAVE_CLEAR_TARGET[3] {
            self.won = true;
            self.over = true;
            self.cue(AudioCue::Victory);
            self.caption = format!("VICTORY {}! Score {}.", self.meta.title, self.score);
        }
    }

    fn spawn_entity(&mut self) {
        if self.entities.len() >= MAX_ENTITIES {
            return;
        }
        let lane = self.rng.next_u32(3) as u8;
        let kind = match self.rng.next_u32(3) {
            0 => ThreatKind::Hostile,
            1 => ThreatKind::Benign,
            _ => ThreatKind::Quarantine,
        };
        let speed = 2.6 + f32::from(self.wave) * 0.75 + (self.rng.next_u32(10) as f32) * 0.08;
        self.entities.push(Entity {
            lane,
            z: -19.5,
            speed,
            kind,
            spin: (self.rng.next_u32(628) as f32) * 0.01,
        });
    }

    /// Advances simulation state by `dt_us` microseconds.
    pub fn tick(&mut self, dt_us: u32) -> u32 {
        self.audio.clear();
        let pd = self.input[0];
        let click_lane = self.input[1];
        let opt = self.input[3];
        self.input[0] = 0;
        self.input[1] = 255;
        self.input[3] &= !OPT_RESTART;

        if (opt & OPT_RESTART) != 0 {
            self.restart();
            return RC_OK;
        }
        if (opt & OPT_REDUCED_MOTION) != 0 {
            self.flags |= HDR_FLAG_REDUCED_MOTION;
        } else {
            self.flags &= !HDR_FLAG_REDUCED_MOTION;
        }
        if (pd & IN_XRAY) != 0 {
            self.xray = !self.xray;
        }
        if (pd & IN_FOCUS) != 0 && self.focus >= 15.0 && !self.over {
            self.focus_on = !self.focus_on;
            if self.focus_on {
                self.cue(AudioCue::FocusEnter);
            }
        }
        if self.over {
            return RC_OK;
        }

        if click_lane <= 2 {
            self.lane = click_lane;
        } else {
            if (pd & IN_LEFT) != 0 && self.lane > 0 {
                self.lane -= 1;
            }
            if (pd & IN_RIGHT) != 0 && self.lane < 2 {
                self.lane += 1;
            }
        }

        if (pd & IN_DENY) != 0 {
            self.apply_action(ThreatKind::Hostile, AudioCue::DenySlam, "Deny/Lock");
        }
        if (pd & IN_ALLOW) != 0 {
            self.apply_action(ThreatKind::Benign, AudioCue::AllowLock, "Allow/Bless");
        }
        if (pd & IN_CAP) != 0 {
            self.apply_action(
                ThreatKind::Quarantine,
                AudioCue::CapStasis,
                "Cap/Quarantine",
            );
        }

        let raw_dt = (dt_us.clamp(1_000, 50_000) as f32) * 1e-6;
        let sim_dt = if self.focus_on {
            self.focus = (self.focus - raw_dt * 32.0).max(0.0);
            if self.focus <= 0.1 {
                self.focus_on = false;
            }
            raw_dt * 0.42
        } else {
            self.focus = (self.focus + raw_dt * 8.0).min(100.0);
            raw_dt
        };

        self.time_s += sim_dt;
        self.pulse = (self.pulse - raw_dt * 2.8).max(0.0);
        self.spawn_timer -= sim_dt;
        if self.spawn_timer <= 0.0 {
            self.spawn_entity();
            self.spawn_timer = (1.55 - f32::from(self.wave) * 0.22).max(0.55);
        }

        let mut breach_count = 0i32;
        self.entities.retain_mut(|e| {
            e.z += e.speed * sim_dt;
            e.spin += sim_dt * 1.9;
            if e.z >= 1.2 {
                if e.kind == ThreatKind::Benign {
                    // Letting benign traffic pass safely rewards small score.
                    false
                } else {
                    breach_count += 1;
                    false
                }
            } else {
                true
            }
        });
        if breach_count > 0 {
            self.streak = 0;
            self.hp = (self.hp - breach_count * 16).max(0);
            self.cue(AudioCue::BreachWarn);
            self.caption = format!("Breach! -{}. Use 1/2/3 to contain!", breach_count * 16);
            if self.hp <= 0 {
                self.over = true;
                self.won = false;
                self.caption = "BREACH: Compartment integrity depleted.".to_owned();
            }
        }
        RC_OK
    }

    fn push_bytes(cmd: &mut [u8], cursor: &mut usize, bytes: &[u8]) -> Result<(), u32> {
        let end = cursor.checked_add(bytes.len()).ok_or(RC_OVERFLOW)?;
        if end > cmd.len() {
            return Err(RC_OVERFLOW);
        }
        cmd[*cursor..end].copy_from_slice(bytes);
        *cursor = end;
        Ok(())
    }

    fn push_f32(cmd: &mut [u8], cursor: &mut usize, val: f32) -> Result<(), u32> {
        Self::push_bytes(cmd, cursor, &val.to_le_bytes())
    }

    fn push_draw(
        cmd: &mut [u8],
        cursor: &mut usize,
        mesh: MeshId,
        wire: bool,
        model: Mat4,
        color: [f32; 4],
        mat: [f32; 4],
    ) -> Result<(), u32> {
        Self::push_bytes(
            cmd,
            cursor,
            &[CmdOp::DrawMesh as u8, mesh as u8, u8::from(wire)],
        )?;
        for f in model.0 {
            Self::push_f32(cmd, cursor, f)?;
        }
        for c in color {
            Self::push_f32(cmd, cursor, c)?;
        }
        for m in mat {
            Self::push_f32(cmd, cursor, m)?;
        }
        Ok(())
    }

    /// Serializes frame audio cues, draw commands, and HUD JSON into `cmd`.
    pub fn render(&mut self) -> u32 {
        let audio_len = self.audio.len();
        let cmd_start = HEADER_SIZE + audio_len;
        let mut cur = cmd_start;
        if cmd_start >= self.cmd.len() {
            return RC_OVERFLOW;
        }
        self.cmd[HEADER_SIZE..cmd_start].copy_from_slice(&self.audio);

        if !self.uploaded {
            let v_bytes = VERT_SRC.as_bytes();
            let f_bytes = FRAG_SRC.as_bytes();
            if Self::push_bytes(&mut self.cmd, &mut cur, &[CmdOp::UploadShaders as u8]).is_err()
                || Self::push_bytes(
                    &mut self.cmd,
                    &mut cur,
                    &(v_bytes.len() as u32).to_le_bytes(),
                )
                .is_err()
                || Self::push_bytes(
                    &mut self.cmd,
                    &mut cur,
                    &(f_bytes.len() as u32).to_le_bytes(),
                )
                .is_err()
                || Self::push_bytes(&mut self.cmd, &mut cur, v_bytes).is_err()
                || Self::push_bytes(&mut self.cmd, &mut cur, f_bytes).is_err()
            {
                return RC_OVERFLOW;
            }
            for m in all_meshes() {
                if Self::push_bytes(
                    &mut self.cmd,
                    &mut cur,
                    &[CmdOp::UploadMesh as u8, m.id as u8],
                )
                .is_err()
                    || Self::push_bytes(
                        &mut self.cmd,
                        &mut cur,
                        &((m.verts.len() / 6) as u16).to_le_bytes(),
                    )
                    .is_err()
                    || Self::push_bytes(
                        &mut self.cmd,
                        &mut cur,
                        &(m.tris.len() as u16).to_le_bytes(),
                    )
                    .is_err()
                    || Self::push_bytes(
                        &mut self.cmd,
                        &mut cur,
                        &(m.lines.len() as u16).to_le_bytes(),
                    )
                    .is_err()
                {
                    return RC_OVERFLOW;
                }
                for f in m.verts {
                    if Self::push_f32(&mut self.cmd, &mut cur, f).is_err() {
                        return RC_OVERFLOW;
                    }
                }
                for i in m.tris {
                    if Self::push_bytes(&mut self.cmd, &mut cur, &i.to_le_bytes()).is_err() {
                        return RC_OVERFLOW;
                    }
                }
                for i in m.lines {
                    if Self::push_bytes(&mut self.cmd, &mut cur, &i.to_le_bytes()).is_err() {
                        return RC_OVERFLOW;
                    }
                }
            }
            self.uploaded = true;
        }

        // Clear obsidian sky.
        if Self::push_bytes(&mut self.cmd, &mut cur, &[CmdOp::Clear as u8]).is_err()
            || Self::push_f32(&mut self.cmd, &mut cur, 0.071).is_err()
            || Self::push_f32(&mut self.cmd, &mut cur, 0.078).is_err()
            || Self::push_f32(&mut self.cmd, &mut cur, 0.118).is_err()
        {
            return RC_OVERFLOW;
        }

        // Camera setup.
        let aspect = self.width as f32 / self.height.max(1) as f32;
        let eye = [0.0, 4.9, 6.2];
        let proj = Mat4::perspective(0.86, aspect, 0.2, 65.0);
        let view = Mat4::look_at(eye, [0.0, 0.4, -7.5], [0.0, 1.0, 0.0]);
        let vp = proj.matmul(view);
        if Self::push_bytes(&mut self.cmd, &mut cur, &[CmdOp::SetCamera as u8]).is_err() {
            return RC_OVERFLOW;
        }
        for f in vp.0 {
            if Self::push_f32(&mut self.cmd, &mut cur, f).is_err() {
                return RC_OVERFLOW;
            }
        }
        for f in [eye[0], eye[1], eye[2], self.time_s, self.pulse] {
            if Self::push_f32(&mut self.cmd, &mut cur, f).is_err() {
                return RC_OVERFLOW;
            }
        }

        let cvd = (self.input[3] & OPT_CVD_SAFE) != 0;
        let reduced = (self.flags & HDR_FLAG_REDUCED_MOTION) != 0;

        // 3 tactical lanes.
        for (i, &lx) in LANE_X.iter().enumerate() {
            let active = i == self.lane as usize;
            let col = if active {
                self.meta.accent
            } else {
                [0.14, 0.16, 0.24, 1.0]
            };
            let m = Mat4::translate(lx, -0.55, -8.8).matmul(Mat4::scale(1.12, 1.0, 12.2));
            if Self::push_draw(
                &mut self.cmd,
                &mut cur,
                MeshId::Runway,
                self.xray,
                m,
                col,
                [
                    if active { 0.8 } else { 0.2 },
                    if active { 0.22 } else { 0.05 },
                    0.0,
                    0.0,
                ],
            )
            .is_err()
            {
                return RC_OVERFLOW;
            }
        }

        // Player guardian ring at z = 0.2.
        let gx = LANE_X[self.lane as usize];
        let g_rot = if reduced { 0.0 } else { self.time_s * 1.4 };
        let g_mat = Mat4::translate(gx, -0.3, 0.2)
            .matmul(Mat4::rotate_y(g_rot))
            .matmul(Mat4::scale(
                1.0 + self.pulse * 0.22,
                1.0,
                1.0 + self.pulse * 0.22,
            ));
        if Self::push_draw(
            &mut self.cmd,
            &mut cur,
            MeshId::Ring,
            self.xray,
            g_mat,
            self.meta.accent,
            [1.0, 0.65, 0.0, 0.0],
        )
        .is_err()
        {
            return RC_OVERFLOW;
        }

        // Entities along the 3 lanes.
        for e in &self.entities {
            let x = LANE_X[e.lane as usize];
            let (mesh, col) = match e.kind {
                ThreatKind::Hostile => (
                    MeshId::Spike,
                    if cvd {
                        [0.98, 0.56, 0.14, 1.0]
                    } else {
                        self.meta.hostile_col
                    },
                ),
                ThreatKind::Benign => (
                    MeshId::Cube,
                    if cvd {
                        [0.34, 0.72, 0.99, 1.0]
                    } else {
                        self.meta.benign_col
                    },
                ),
                ThreatKind::Quarantine => (MeshId::Octa, self.meta.cap_col),
            };
            let spin = if reduced { 0.0 } else { e.spin };
            let bob = if reduced {
                0.25
            } else {
                0.25 + (spin * 1.6).sin() * 0.08
            };
            let model = Mat4::translate(x, bob, e.z)
                .matmul(Mat4::rotate_y(spin))
                .matmul(Mat4::rotate_x(spin * 0.35));
            if Self::push_draw(
                &mut self.cmd,
                &mut cur,
                mesh,
                self.xray,
                model,
                col,
                [0.7, 0.35, 0.0, 0.0],
            )
            .is_err()
            {
                return RC_OVERFLOW;
            }
        }

        // Wave 4 Boss Monolith.
        if self.boss_hp > 0 {
            let sway = if reduced {
                0.0
            } else {
                (self.time_s * 0.9).sin() * 0.9
            };
            let bm = Mat4::translate(sway, 1.35, -18.5).matmul(Mat4::rotate_y(if reduced {
                0.0
            } else {
                (self.time_s * 0.4).sin() * 0.25
            }));
            if Self::push_draw(
                &mut self.cmd,
                &mut cur,
                MeshId::Monolith,
                self.xray,
                bm,
                self.meta.hostile_col,
                [1.0, 0.55, 0.0, 0.0],
            )
            .is_err()
            {
                return RC_OVERFLOW;
            }
        }

        let cmd_bytes = cur.saturating_sub(cmd_start);
        let summary = format!(
            "{} | Wave {} | Grade {} | Score {} | HP {}",
            self.meta.title,
            self.wave,
            self.grade(),
            self.score,
            self.hp
        );
        let esc_cap = self.caption.replace('"', "'");
        let esc_rule = self.meta.rule.replace('"', "'");
        let esc_sum = summary.replace('"', "'");
        let hud = format!(
            "{{\"wave\":{},\"hp\":{},\"score\":{},\"focus\":{},\"streak\":{},\"mult\":{},\"grade\":\"{}\",\"rule\":\"{esc_rule}\",\"caption\":\"{esc_cap}\",\"xray\":{},\"focus_on\":{},\"boss_hp\":{},\"won\":{},\"over\":{},\"summary\":\"{esc_sum}\"}}",
            self.wave,
            self.hp,
            self.score,
            self.focus.round() as u32,
            self.streak,
            self.mult(),
            self.grade(),
            self.xray,
            self.focus_on,
            self.boss_hp,
            self.won,
            self.over
        );
        let hud_bytes = hud.as_bytes();
        let hud_offset = cur;
        if Self::push_bytes(&mut self.cmd, &mut cur, hud_bytes).is_err() {
            return RC_OVERFLOW;
        }

        let mut flags = self.flags & HDR_FLAG_REDUCED_MOTION;
        if self.xray {
            flags |= HDR_FLAG_XRAY;
        }
        if self.focus_on {
            flags |= HDR_FLAG_FOCUS;
        }
        if self.over {
            flags |= HDR_FLAG_GAME_OVER;
        }
        if self.won {
            flags |= HDR_FLAG_VICTORY;
        }
        let hdr = ArcadeHeader {
            magic: ARCADE_MAGIC,
            abi_version: ARCADE_ABI_VERSION,
            width: self.width,
            height: self.height,
            flags,
            audio_event_count: audio_len as u32,
            cmd_bytes: cmd_bytes as u32,
            hud_offset: hud_offset as u32,
            hud_bytes: hud_bytes.len() as u32,
            _reserved: [0; 7],
        };
        self.cmd[..HEADER_SIZE].copy_from_slice(&hdr.to_le_bytes());
        RC_OK
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_six_games_init_tick_and_render_valid_header() {
        for gid in 1..=6 {
            let mut eng = match ArcadeEngine::new(gid, 20261227, 960, 540, 0) {
                Ok(e) => e,
                Err(rc) => panic!("game {gid} failed init: {rc}"),
            };
            assert_eq!(eng.tick(16_667), RC_OK);
            assert_eq!(eng.render(), RC_OK);
            let magic = u32::from_le_bytes([eng.cmd[0], eng.cmd[1], eng.cmd[2], eng.cmd[3]]);
            let abi = u32::from_le_bytes([eng.cmd[4], eng.cmd[5], eng.cmd[6], eng.cmd[7]]);
            assert_eq!(magic, ARCADE_MAGIC);
            assert_eq!(abi, ARCADE_ABI_VERSION);
            let hud_off =
                u32::from_le_bytes([eng.cmd[28], eng.cmd[29], eng.cmd[30], eng.cmd[31]]) as usize;
            let hud_len =
                u32::from_le_bytes([eng.cmd[32], eng.cmd[33], eng.cmd[34], eng.cmd[35]]) as usize;
            let hud = std::str::from_utf8(&eng.cmd[hud_off..hud_off + hud_len]).unwrap_or("");
            assert!(hud.contains("\"wave\":1"), "game {gid} bad hud: {hud}");
            assert!(hud.contains("\"hp\":100"), "game {gid} bad hud: {hud}");
        }
    }

    #[test]
    fn rejects_invalid_game_ids() {
        assert_eq!(
            ArcadeEngine::new(0, 1, 640, 360, 0).err(),
            Some(RC_INVALID_GAME)
        );
        assert_eq!(
            ArcadeEngine::new(7, 1, 640, 360, 0).err(),
            Some(RC_INVALID_GAME)
        );
    }

    #[test]
    fn restart_and_xray_and_focus_flags_work() {
        let mut eng = match ArcadeEngine::new(1, 20261227, 800, 450, 0) {
            Ok(e) => e,
            Err(rc) => panic!("init failed: {rc}"),
        };
        eng.input[0] = IN_XRAY | IN_FOCUS;
        assert_eq!(eng.tick(16_667), RC_OK);
        assert!(eng.xray);
        assert!(eng.focus_on);
        eng.score = 500;
        eng.input[3] = OPT_RESTART;
        assert_eq!(eng.tick(16_667), RC_OK);
        assert_eq!(eng.score, 0);
        assert_eq!(eng.hp, 100);
    }
}
