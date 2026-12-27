#![forbid(unsafe_code)]
//! Pure-Rust zero-dependency 3D WebGL2 `Summit Bastion` Tower Defense engine.

pub mod boot;
pub mod math;
pub mod mesh;
pub mod protocol;
pub mod shaders;

use math::{Mat4, Rng};
use mesh::all_meshes;
use protocol::{
    AudioCue, CMD_BUF_CAP, COST_PCR, COST_RAIL, COST_SPIRE, CmdOp, FLAGSHIP_ABI_VERSION,
    FLAGSHIP_MAGIC, FlagshipHeader, GAME_ID_SUMMIT, HDR_FLAG_GAME_OVER, HDR_FLAG_OVERDRIVE,
    HDR_FLAG_REDUCED_MOTION, HDR_FLAG_VICTORY, HDR_FLAG_XRAY, HEADER_SIZE, IN_BUILD_PCR,
    IN_BUILD_RAIL, IN_BUILD_SPIRE, IN_NEXT_PAD, IN_OVERDRIVE, IN_PREV_PAD, IN_UPGRADE, IN_XRAY,
    INPUT_BUF_LEN, MAX_AUDIO_EVENTS, MeshId, OPT_CVD_SAFE, OPT_REDUCED_MOTION, OPT_RESTART,
    RC_INVALID_GAME, RC_OK, RC_OVERFLOW,
};
use shaders::{FRAG_SRC, VERT_SRC};

const WAYPOINTS: [[f32; 2]; 8] = [
    [-7.5, -5.5],
    [-3.0, -5.5],
    [-3.0, -1.5],
    [-6.0, -1.5],
    [-6.0, 2.5],
    [-1.0, 2.5],
    [-1.0, -2.5],
    [5.5, -2.5],
];

const PAD_POS: [[f32; 2]; 12] = [
    [-5.0, -3.5],
    [-1.2, -5.5],
    [-1.2, -3.5],
    [-4.5, 0.5],
    [-7.5, 0.5],
    [-4.0, 4.2],
    [-1.0, 4.2],
    [1.0, 2.0],
    [1.0, -0.5],
    [2.2, -4.5],
    [3.8, -0.5],
    [3.8, -4.5],
];

const MAX_ENEMIES: usize = 32;
const WAVE_ENEMIES: [u8; 6] = [5, 7, 9, 11, 13, 8];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TurretKind {
    PcrLock,
    BlakeSpire,
    IommuRail,
}

impl TurretKind {
    const fn cost(self) -> u32 {
        match self {
            Self::PcrLock => COST_PCR,
            Self::BlakeSpire => COST_SPIRE,
            Self::IommuRail => COST_RAIL,
        }
    }

    const fn mesh(self) -> MeshId {
        match self {
            Self::PcrLock => MeshId::TurretPcr,
            Self::BlakeSpire => MeshId::TurretSpire,
            Self::IommuRail => MeshId::TurretRail,
        }
    }

    const fn color(self, cvd: bool) -> [f32; 4] {
        match (self, cvd) {
            (Self::PcrLock, false) => [0.957, 0.447, 0.714, 1.0],
            (Self::PcrLock, true) => [0.98, 0.58, 0.16, 1.0],
            (Self::BlakeSpire, false) => [0.490, 0.827, 0.988, 1.0],
            (Self::BlakeSpire, true) => [0.34, 0.72, 0.99, 1.0],
            (Self::IommuRail, false) => [0.753, 0.518, 0.988, 1.0],
            (Self::IommuRail, true) => [0.95, 0.82, 0.25, 1.0],
        }
    }

    const fn base_range(self) -> f32 {
        match self {
            Self::PcrLock => 3.8,
            Self::BlakeSpire => 4.6,
            Self::IommuRail => 6.4,
        }
    }

    const fn base_dmg(self) -> f32 {
        match self {
            Self::PcrLock => 12.0,
            Self::BlakeSpire => 18.0,
            Self::IommuRail => 48.0,
        }
    }

    const fn fire_period(self) -> f32 {
        match self {
            Self::PcrLock => 0.75,
            Self::BlakeSpire => 0.42,
            Self::IommuRail => 1.15,
        }
    }

    const fn cue(self) -> AudioCue {
        match self {
            Self::PcrLock => AudioCue::FirePcr,
            Self::BlakeSpire => AudioCue::FireSpire,
            Self::IommuRail => AudioCue::FireRail,
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct Turret {
    kind: TurretKind,
    tier: u8,
    cooldown: f32,
}

#[derive(Debug, Clone, Copy)]
struct Enemy {
    wp: usize,
    x: f32,
    z: f32,
    hp: f32,
    max_hp: f32,
    speed: f32,
    slow_t: f32,
    boss: bool,
}

#[derive(Debug, Clone, Copy)]
struct BeamFx {
    ax: f32,
    az: f32,
    bx: f32,
    bz: f32,
    color: [f32; 4],
    ttl: f32,
}

/// Pure-Rust 3D WebGL2 `Summit Bastion` tower defense engine.
pub struct FlagshipEngine {
    utc_day: u32,
    width: u32,
    height: u32,
    flags: u32,
    rng: Rng,
    input: [u8; INPUT_BUF_LEN],
    cmd: Vec<u8>,
    audio: Vec<u8>,
    uploaded: bool,
    time_s: f32,
    cam_angle: f32,
    pulse: f32,
    core_hp: i32,
    budget: u32,
    score: u32,
    wave: u8,
    to_spawn: u8,
    spawn_timer: f32,
    selected_pad: usize,
    pads: [Option<Turret>; 12],
    enemies: Vec<Enemy>,
    beams: Vec<BeamFx>,
    overdrive_t: f32,
    overdrive_cd: f32,
    xray: bool,
    won: bool,
    over: bool,
    caption: String,
}

impl FlagshipEngine {
    /// Initializes `Summit Bastion` (`game_id = 1`).
    pub fn new(
        game_id: u32,
        utc_day: u32,
        width: u32,
        height: u32,
        flags: u32,
    ) -> Result<Self, u32> {
        if game_id != GAME_ID_SUMMIT {
            return Err(RC_INVALID_GAME);
        }
        let mut pads = [None; 12];
        // Starter turret on Pad 0 so defenses engage immediately.
        pads[0] = Some(Turret {
            kind: TurretKind::PcrLock,
            tier: 1,
            cooldown: 0.2,
        });
        let mut input = [0u8; INPUT_BUF_LEN];
        input[1] = 255;
        Ok(Self {
            utc_day,
            width: width.max(320),
            height: height.max(180),
            flags,
            rng: Rng::new(u64::from(utc_day).wrapping_mul(0x9E37_79B9) ^ 0x534D_5442),
            input,
            cmd: vec![0u8; CMD_BUF_CAP],
            audio: Vec::with_capacity(MAX_AUDIO_EVENTS),
            uploaded: false,
            time_s: 0.0,
            cam_angle: 0.52,
            pulse: 0.0,
            core_hp: 100,
            budget: 140,
            score: 0,
            wave: 1,
            to_spawn: WAVE_ENEMIES[0],
            spawn_timer: 0.6,
            selected_pad: 1,
            pads,
            enemies: Vec::with_capacity(MAX_ENEMIES),
            beams: Vec::with_capacity(16),
            overdrive_t: 0.0,
            overdrive_cd: 0.0,
            xray: false,
            won: false,
            over: false,
            caption: "Wave 1 incoming! Place PCR-11 [1], BLAKE3 [2], or IOMMU [3].".to_owned(),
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

    fn cue(&mut self, c: AudioCue) {
        if self.audio.len() < MAX_AUDIO_EVENTS {
            self.audio.push(c as u8);
        }
    }

    fn restart(&mut self) {
        self.input.fill(0);
        self.input[1] = 255;
        self.rng = Rng::new(
            u64::from(self.utc_day).wrapping_mul(0x9E37_79B9) ^ (self.time_s.to_bits() as u64),
        );
        self.core_hp = 100;
        self.budget = 140;
        self.score = 0;
        self.wave = 1;
        self.to_spawn = WAVE_ENEMIES[0];
        self.spawn_timer = 0.6;
        self.selected_pad = 1;
        self.pads = [None; 12];
        self.pads[0] = Some(Turret {
            kind: TurretKind::PcrLock,
            tier: 1,
            cooldown: 0.2,
        });
        self.enemies.clear();
        self.beams.clear();
        self.overdrive_t = 0.0;
        self.overdrive_cd = 0.0;
        self.won = false;
        self.over = false;
        self.caption = "Bastion reset — defend the Ring-0 Core!".to_owned();
    }

    fn try_build(&mut self, kind: TurretKind) {
        let idx = self.selected_pad;
        if self.pads[idx].is_some() {
            self.caption = format!("Pad {idx} occupied — press U to upgrade.");
            return;
        }
        let cost = kind.cost();
        if self.budget < cost {
            self.caption = format!("Need {cost} budget (have {}).", self.budget);
            return;
        }
        self.budget -= cost;
        self.pads[idx] = Some(Turret {
            kind,
            tier: 1,
            cooldown: 0.1,
        });
        self.pulse = 1.0;
        self.cue(AudioCue::Build);
        self.caption = format!("Deployed {kind:?} on Pad {idx}!");
    }

    fn try_upgrade(&mut self) {
        let idx = self.selected_pad;
        let Some(mut t) = self.pads[idx] else {
            self.caption = format!("Pad {idx} empty — build first [1/2/3].");
            return;
        };
        if t.tier >= 3 {
            self.caption = format!("Pad {idx} already at Tier 3.");
            return;
        }
        let cost = t.kind.cost() / 2 + u32::from(t.tier) * 20;
        if self.budget < cost {
            self.caption = format!("Upgrade needs {cost} (have {}).", self.budget);
            return;
        }
        self.budget -= cost;
        t.tier += 1;
        self.pads[idx] = Some(t);
        self.pulse = 1.0;
        self.cue(AudioCue::Upgrade);
        self.caption = format!("Upgraded Pad {idx} {:?} to Tier {}!", t.kind, t.tier);
    }

    fn spawn_enemy(&mut self, boss: bool) {
        if self.enemies.len() >= MAX_ENEMIES {
            return;
        }
        let hp = if boss {
            420.0
        } else {
            32.0 + f32::from(self.wave) * 16.0 + ((self.rng.next_u64() % 12) as f32)
        };
        let speed = if boss {
            1.15
        } else {
            1.65 + f32::from(self.wave) * 0.22
        };
        self.enemies.push(Enemy {
            wp: 1,
            x: WAYPOINTS[0][0],
            z: WAYPOINTS[0][1],
            hp,
            max_hp: hp,
            speed,
            slow_t: 0.0,
            boss,
        });
    }

    fn grade(&self) -> &'static str {
        if self.won && self.core_hp >= 90 {
            "S"
        } else if self.score >= 1600 {
            "A"
        } else if self.score >= 800 {
            "B"
        } else {
            "C"
        }
    }

    /// Advances simulation by `dt_us` microseconds.
    pub fn tick(&mut self, dt_us: u32) -> u32 {
        self.audio.clear();
        let act = self.input[0];
        let direct_pad = self.input[1];
        let orbit = self.input[2];
        let opt = self.input[3];
        self.input[0] = 0;
        self.input[1] = 255;
        self.input[2] = 0;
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
        if (act & IN_XRAY) != 0 {
            self.xray = !self.xray;
        }
        let dt = (dt_us.clamp(1_000, 50_000) as f32) * 1e-6;
        if orbit == 1 {
            self.cam_angle -= dt * 1.4;
        } else if orbit == 2 {
            self.cam_angle += dt * 1.4;
        }
        if self.over {
            return RC_OK;
        }

        if (direct_pad as usize) < 12 {
            self.selected_pad = direct_pad as usize;
        } else {
            if (act & IN_PREV_PAD) != 0 {
                self.selected_pad = (self.selected_pad + 11) % 12;
            }
            if (act & IN_NEXT_PAD) != 0 {
                self.selected_pad = (self.selected_pad + 1) % 12;
            }
        }
        if (act & IN_BUILD_PCR) != 0 {
            self.try_build(TurretKind::PcrLock);
        }
        if (act & IN_BUILD_SPIRE) != 0 {
            self.try_build(TurretKind::BlakeSpire);
        }
        if (act & IN_BUILD_RAIL) != 0 {
            self.try_build(TurretKind::IommuRail);
        }
        if (act & IN_UPGRADE) != 0 {
            self.try_upgrade();
        }
        if (act & IN_OVERDRIVE) != 0 && self.overdrive_cd <= 0.0 {
            self.overdrive_t = 5.0;
            self.overdrive_cd = 16.0;
            self.pulse = 1.0;
            self.caption = "OVERDRIVE ENGAGED — 2x fire rate for 5s!".to_owned();
        }

        self.time_s += dt;
        self.pulse = (self.pulse - dt * 2.4).max(0.0);
        self.overdrive_t = (self.overdrive_t - dt).max(0.0);
        self.overdrive_cd = (self.overdrive_cd - dt).max(0.0);
        self.beams.retain_mut(|b| {
            b.ttl -= dt;
            b.ttl > 0.0
        });

        // Spawner.
        if self.to_spawn > 0 {
            self.spawn_timer -= dt;
            if self.spawn_timer <= 0.0 {
                let spawn_boss = self.wave == 6 && self.to_spawn == 1;
                self.spawn_enemy(spawn_boss);
                self.to_spawn -= 1;
                self.spawn_timer = (1.35 - f32::from(self.wave) * 0.12).max(0.55);
            }
        }

        // Move enemies along waypoints.
        let mut core_dmg = 0i32;
        for e in &mut self.enemies {
            e.slow_t = (e.slow_t - dt).max(0.0);
            let spd = if e.slow_t > 0.0 {
                e.speed * 0.45
            } else {
                e.speed
            };
            if let Some(&[tx, tz]) = WAYPOINTS.get(e.wp) {
                let dx = tx - e.x;
                let dz = tz - e.z;
                let dist = (dx * dx + dz * dz).sqrt();
                if dist <= spd * dt + 0.05 {
                    e.x = tx;
                    e.z = tz;
                    e.wp += 1;
                } else {
                    e.x += dx / dist * spd * dt;
                    e.z += dz / dist * spd * dt;
                }
            }
        }
        self.enemies.retain(|e| {
            if e.wp >= WAYPOINTS.len() {
                core_dmg += if e.boss { 45 } else { 14 };
                false
            } else {
                true
            }
        });
        if core_dmg > 0 {
            self.core_hp = (self.core_hp - core_dmg).max(0);
            self.cue(AudioCue::CoreHit);
            self.caption = format!("Ring-0 Core hit! -{core_dmg} HP");
            if self.core_hp <= 0 {
                self.over = true;
                self.won = false;
                self.caption = "BREACH: Ring-0 Core compromised.".to_owned();
                return RC_OK;
            }
        }

        // Turret targeting & firing.
        let cvd = (self.input[3] & OPT_CVD_SAFE) != 0;
        let rate_mult = if self.overdrive_t > 0.0 { 2.0 } else { 1.0 };
        let mut pending_cues = Vec::new();
        for (i, slot) in self.pads.iter_mut().enumerate() {
            let Some(t) = slot.as_mut() else {
                continue;
            };
            t.cooldown -= dt * rate_mult;
            if t.cooldown > 0.0 {
                continue;
            }
            let [px, pz] = PAD_POS[i];
            let range = t.kind.base_range() + f32::from(t.tier - 1) * 0.7;
            let mut best: Option<(usize, usize)> = None;
            for (ei, e) in self.enemies.iter().enumerate() {
                let d2 = (e.x - px) * (e.x - px) + (e.z - pz) * (e.z - pz);
                if d2 <= range * range && best.is_none_or(|(_, wp)| e.wp > wp) {
                    best = Some((ei, e.wp));
                }
            }
            if let Some((ei, _)) = best {
                let dmg = t.kind.base_dmg() * (1.0 + f32::from(t.tier - 1) * 0.55);
                let e = &mut self.enemies[ei];
                e.hp -= dmg;
                if matches!(t.kind, TurretKind::PcrLock) {
                    e.slow_t = 2.0;
                }
                self.beams.push(BeamFx {
                    ax: px,
                    az: pz,
                    bx: e.x,
                    bz: e.z,
                    color: t.kind.color(cvd),
                    ttl: 0.14,
                });
                t.cooldown = t.kind.fire_period();
                pending_cues.push(t.kind.cue());
            }
        }
        for c in pending_cues {
            self.cue(c);
        }

        // Remove killed enemies & award budget/score.
        let mut kills = 0u32;
        let mut boss_killed = false;
        self.enemies.retain(|e| {
            if e.hp <= 0.0 {
                kills += 1;
                if e.boss {
                    boss_killed = true;
                }
                false
            } else {
                true
            }
        });
        if kills > 0 {
            let reward =
                kills * (12 + u32::from(self.wave) * 2) + if boss_killed { 120 } else { 0 };
            self.budget = self.budget.saturating_add(reward);
            self.score = self.score.saturating_add(reward * 8);
        }

        // Wave progression.
        if self.to_spawn == 0 && self.enemies.is_empty() {
            if self.wave >= 6 {
                self.won = true;
                self.over = true;
                self.cue(AudioCue::Victory);
                self.caption = format!(
                    "VICTORY! Summit Bastion holds! Grade {} ({} pts).",
                    self.grade(),
                    self.score
                );
            } else {
                self.wave += 1;
                self.to_spawn = WAVE_ENEMIES[(self.wave as usize - 1).min(5)];
                self.budget = self.budget.saturating_add(45);
                self.spawn_timer = 1.0;
                self.cue(AudioCue::WaveClear);
                self.caption = if self.wave == 6 {
                    "WAVE 6: Siege Monolith approaching!"
                } else {
                    "Wave cleared! +45 budget."
                }
                .to_owned();
            }
        }
        RC_OK
    }

    fn push_bytes(cmd: &mut [u8], cur: &mut usize, b: &[u8]) -> Result<(), u32> {
        let end = cur.checked_add(b.len()).ok_or(RC_OVERFLOW)?;
        if end > cmd.len() {
            return Err(RC_OVERFLOW);
        }
        cmd[*cur..end].copy_from_slice(b);
        *cur = end;
        Ok(())
    }

    fn push_f32(cmd: &mut [u8], cur: &mut usize, v: f32) -> Result<(), u32> {
        Self::push_bytes(cmd, cur, &v.to_le_bytes())
    }

    fn push_draw(
        cmd: &mut [u8],
        cur: &mut usize,
        mesh: MeshId,
        wire: bool,
        model: Mat4,
        color: [f32; 4],
        mat: [f32; 4],
    ) -> Result<(), u32> {
        Self::push_bytes(
            cmd,
            cur,
            &[CmdOp::DrawMesh as u8, mesh as u8, u8::from(wire)],
        )?;
        for f in model.0 {
            Self::push_f32(cmd, cur, f)?;
        }
        for c in color {
            Self::push_f32(cmd, cur, c)?;
        }
        for m in mat {
            Self::push_f32(cmd, cur, m)?;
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
            let vb = VERT_SRC.as_bytes();
            let fb = FRAG_SRC.as_bytes();
            if Self::push_bytes(&mut self.cmd, &mut cur, &[CmdOp::UploadShaders as u8]).is_err()
                || Self::push_bytes(&mut self.cmd, &mut cur, &(vb.len() as u32).to_le_bytes())
                    .is_err()
                || Self::push_bytes(&mut self.cmd, &mut cur, &(fb.len() as u32).to_le_bytes())
                    .is_err()
                || Self::push_bytes(&mut self.cmd, &mut cur, vb).is_err()
                || Self::push_bytes(&mut self.cmd, &mut cur, fb).is_err()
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

        if Self::push_bytes(&mut self.cmd, &mut cur, &[CmdOp::Clear as u8]).is_err()
            || Self::push_f32(&mut self.cmd, &mut cur, 0.071).is_err()
            || Self::push_f32(&mut self.cmd, &mut cur, 0.078).is_err()
            || Self::push_f32(&mut self.cmd, &mut cur, 0.118).is_err()
        {
            return RC_OVERFLOW;
        }

        let aspect = self.width as f32 / self.height.max(1) as f32;
        let radius = 15.5;
        let eye = [
            self.cam_angle.sin() * radius * 0.55 - 0.8,
            11.4,
            self.cam_angle.cos() * radius,
        ];
        let proj = Mat4::perspective(0.78, aspect, 0.5, 90.0);
        let view = Mat4::look_at(eye, [-0.8, 0.2, -0.8], [0.0, 1.0, 0.0]);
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

        // Canyon road tiles connecting waypoints.
        for seg in WAYPOINTS.windows(2) {
            let (ax, az) = (seg[0][0], seg[0][1]);
            let (bx, bz) = (seg[1][0], seg[1][1]);
            let steps = ((bx - ax).abs() + (bz - az).abs()).round().max(1.0) as usize;
            for s in 0..=steps {
                let t = s as f32 / steps as f32;
                let m = Mat4::translate(ax + (bx - ax) * t, -0.1, az + (bz - az) * t);
                if Self::push_draw(
                    &mut self.cmd,
                    &mut cur,
                    MeshId::Tile,
                    self.xray,
                    m,
                    [0.18, 0.21, 0.30, 1.0],
                    [0.2, 0.04, 0.0, 0.0],
                )
                .is_err()
                {
                    return RC_OVERFLOW;
                }
            }
        }

        // Ring-0 Core at final waypoint.
        let core_m = Mat4::translate(5.5, 0.0, -2.5).matmul(Mat4::rotate_y(if reduced {
            0.0
        } else {
            self.time_s * 0.25
        }));
        if Self::push_draw(
            &mut self.cmd,
            &mut cur,
            MeshId::Core,
            self.xray,
            core_m,
            [0.957, 0.447, 0.714, 1.0],
            [1.0, 0.48, 0.0, 0.0],
        )
        .is_err()
        {
            return RC_OVERFLOW;
        }

        // 12 buildable pads and turrets.
        let mut turret_count = 0u32;
        for (i, &[px, pz]) in PAD_POS.iter().enumerate() {
            let sel = i == self.selected_pad;
            let pad_col = if sel {
                [0.992, 0.643, 0.686, 1.0]
            } else {
                [0.24, 0.27, 0.38, 1.0]
            };
            let pm = Mat4::translate(px, 0.02, pz).matmul(Mat4::scale(
                if sel { 1.15 } else { 0.96 },
                1.0,
                if sel { 1.15 } else { 0.96 },
            ));
            if Self::push_draw(
                &mut self.cmd,
                &mut cur,
                MeshId::Tile,
                self.xray,
                pm,
                pad_col,
                [
                    if sel { 1.0 } else { 0.3 },
                    if sel { 0.42 } else { 0.06 },
                    0.0,
                    0.0,
                ],
            )
            .is_err()
            {
                return RC_OVERFLOW;
            }
            if let Some(t) = self.pads[i] {
                turret_count += 1;
                let sc = 0.85 + f32::from(t.tier) * 0.16;
                let tm = Mat4::translate(px, 0.08, pz).matmul(Mat4::scale(sc, sc, sc));
                if Self::push_draw(
                    &mut self.cmd,
                    &mut cur,
                    t.kind.mesh(),
                    self.xray,
                    tm,
                    t.kind.color(cvd),
                    [0.9, 0.28 + f32::from(t.tier) * 0.08, 0.0, 0.0],
                )
                .is_err()
                {
                    return RC_OVERFLOW;
                }
            }
        }

        // Enemies.
        for e in &self.enemies {
            let hp_ratio = (e.hp / e.max_hp).clamp(0.1, 1.0);
            let col = if e.slow_t > 0.0 {
                [0.49, 0.83, 0.99, 1.0]
            } else if e.boss {
                [0.96, 0.24, 0.38, 1.0]
            } else {
                [0.94, 0.36 + hp_ratio * 0.18, 0.42, 1.0]
            };
            let bob = if reduced {
                0.45
            } else {
                0.45 + (self.time_s * 3.8 + e.x).sin() * 0.08
            };
            let em = Mat4::translate(e.x, bob, e.z).matmul(Mat4::rotate_y(if reduced {
                0.0
            } else {
                self.time_s * 2.0
            }));
            if Self::push_draw(
                &mut self.cmd,
                &mut cur,
                if e.boss { MeshId::Boss } else { MeshId::Enemy },
                self.xray,
                em,
                col,
                [0.85, 0.35, 0.0, 0.0],
            )
            .is_err()
            {
                return RC_OVERFLOW;
            }
        }

        // Active laser beams.
        for b in &self.beams {
            let dx = b.bx - b.ax;
            let dz = b.bz - b.az;
            let len = (dx * dx + dz * dz).sqrt().max(0.1);
            let yaw = dx.atan2(dz);
            let bm = Mat4::translate(b.ax, 0.72, b.az)
                .matmul(Mat4::rotate_y(yaw))
                .matmul(Mat4::scale(1.0, 1.0, len));
            if Self::push_draw(
                &mut self.cmd,
                &mut cur,
                MeshId::Beam,
                false,
                bm,
                b.color,
                [1.0, 1.0, 0.0, 0.0],
            )
            .is_err()
            {
                return RC_OVERFLOW;
            }
        }

        let cmd_bytes = cur.saturating_sub(cmd_start);
        let summary = format!(
            "Summit Bastion | Wave {}/6 | Grade {} | Score {} | Core {} HP",
            self.wave,
            self.grade(),
            self.score,
            self.core_hp
        );
        let esc_cap = self.caption.replace('"', "'");
        let esc_sum = summary.replace('"', "'");
        let od_label = if self.overdrive_t > 0.0 {
            "ACTIVE"
        } else if self.overdrive_cd > 0.0 {
            "COOLING"
        } else {
            "READY"
        };
        let hud = format!(
            "{{\"wave\":{},\"hp\":{},\"budget\":{},\"score\":{},\"turrets\":{},\"pad\":{},\"overdrive\":\"{od_label}\",\"grade\":\"{}\",\"caption\":\"{esc_cap}\",\"won\":{},\"over\":{},\"summary\":\"{esc_sum}\"}}",
            self.wave,
            self.core_hp,
            self.budget,
            self.score,
            turret_count,
            self.selected_pad,
            self.grade(),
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
        if self.overdrive_t > 0.0 {
            flags |= HDR_FLAG_OVERDRIVE;
        }
        if self.over {
            flags |= HDR_FLAG_GAME_OVER;
        }
        if self.won {
            flags |= HDR_FLAG_VICTORY;
        }
        let hdr = FlagshipHeader {
            magic: FLAGSHIP_MAGIC,
            abi_version: FLAGSHIP_ABI_VERSION,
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
    fn summit_bastion_init_build_upgrade_and_render() {
        assert_eq!(
            FlagshipEngine::new(2, 20261227, 800, 450, 0).err(),
            Some(RC_INVALID_GAME)
        );
        let mut eng = match FlagshipEngine::new(GAME_ID_SUMMIT, 20261227, 960, 540, 0) {
            Ok(e) => e,
            Err(rc) => panic!("init failed: {rc}"),
        };
        // Build BLAKE3 Spire on Pad 1, then upgrade it.
        eng.input[0] = IN_BUILD_SPIRE;
        assert_eq!(eng.tick(16_667), RC_OK);
        assert!(eng.pads[1].is_some());
        eng.input[0] = IN_UPGRADE;
        assert_eq!(eng.tick(16_667), RC_OK);
        assert_eq!(eng.pads[1].map(|t| t.tier), Some(2));
        eng.input[0] = IN_OVERDRIVE | IN_XRAY;
        assert_eq!(eng.tick(16_667), RC_OK);
        assert!(eng.overdrive_t > 0.0);
        assert!(eng.xray);
        assert_eq!(eng.render(), RC_OK);
        let magic = u32::from_le_bytes([eng.cmd[0], eng.cmd[1], eng.cmd[2], eng.cmd[3]]);
        assert_eq!(magic, FLAGSHIP_MAGIC);
        let hud_off =
            u32::from_le_bytes([eng.cmd[28], eng.cmd[29], eng.cmd[30], eng.cmd[31]]) as usize;
        let hud_len =
            u32::from_le_bytes([eng.cmd[32], eng.cmd[33], eng.cmd[34], eng.cmd[35]]) as usize;
        let hud = std::str::from_utf8(&eng.cmd[hud_off..hud_off + hud_len]).unwrap_or("");
        assert!(hud.contains("\"turrets\":2"));
        assert!(hud.contains("\"overdrive\":\"ACTIVE\""));
        eng.input[3] = OPT_RESTART;
        assert_eq!(eng.tick(16_667), RC_OK);
        assert_eq!(eng.budget, 140);
    }
}
