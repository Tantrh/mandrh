//! `Summit Bastion` — 3D Tactical Tower Defense for Mandrh OS.

use crate::math::{Mat4, Rng};
use crate::protocol::{
    AudioCue, COST_PCR, COST_RAIL, COST_SPIRE, IN_BUILD_PCR, IN_BUILD_RAIL, IN_BUILD_SPIRE,
    IN_NEXT_PAD, IN_OVERDRIVE, IN_PREV_PAD, IN_UPGRADE, MeshId,
};
use crate::{DrawCtx, FrameInput, HudOut};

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

pub struct SummitGame {
    rng: Rng,
    core_hp: i32,
    budget: u32,
    score: u32,
    wave: u8,
    to_spawn: u8,
    spawn_timer: f32,
    pub selected_pad: usize,
    pads: [Option<Turret>; 12],
    enemies: Vec<Enemy>,
    beams: Vec<BeamFx>,
    pub overdrive_t: f32,
    overdrive_cd: f32,
    pub won: bool,
    pub over: bool,
    caption: String,
}

impl SummitGame {
    pub fn new(utc_day: u32) -> Self {
        let mut pads = [None; 12];
        pads[0] = Some(Turret {
            kind: TurretKind::PcrLock,
            tier: 1,
            cooldown: 0.2,
        });
        Self {
            rng: Rng::new(u64::from(utc_day).wrapping_mul(0x9E37_79B9) ^ 0x534D_5442),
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
            won: false,
            over: false,
            caption: "Wave 1 incoming! Place PCR-11 [1], BLAKE3 [2], or IOMMU [3].".to_owned(),
        }
    }

    pub fn budget(&self) -> u32 {
        self.budget
    }

    pub fn pad_tier(&self, idx: usize) -> Option<u8> {
        self.pads.get(idx).and_then(|s| s.map(|t| t.tier))
    }

    fn try_build(&mut self, kind: TurretKind, audio: &mut Vec<u8>, pulse: &mut f32) {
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
        *pulse = 1.0;
        crate::push_cue(audio, AudioCue::Build);
        self.caption = format!("Deployed {kind:?} on Pad {idx}!");
    }

    fn try_upgrade(&mut self, audio: &mut Vec<u8>, pulse: &mut f32) {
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
        *pulse = 1.0;
        crate::push_cue(audio, AudioCue::Upgrade);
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

    pub fn tick(&mut self, inp: FrameInput, audio: &mut Vec<u8>, pulse: &mut f32) {
        if self.over {
            return;
        }
        if (inp.direct_pad as usize) < 12 {
            self.selected_pad = inp.direct_pad as usize;
        } else {
            if (inp.act & IN_PREV_PAD) != 0 {
                self.selected_pad = (self.selected_pad + 11) % 12;
            }
            if (inp.act & IN_NEXT_PAD) != 0 {
                self.selected_pad = (self.selected_pad + 1) % 12;
            }
        }
        if (inp.act & IN_BUILD_PCR) != 0 {
            self.try_build(TurretKind::PcrLock, audio, pulse);
        }
        if (inp.act & IN_BUILD_SPIRE) != 0 {
            self.try_build(TurretKind::BlakeSpire, audio, pulse);
        }
        if (inp.act & IN_BUILD_RAIL) != 0 {
            self.try_build(TurretKind::IommuRail, audio, pulse);
        }
        if (inp.act & IN_UPGRADE) != 0 {
            self.try_upgrade(audio, pulse);
        }
        if (inp.act & IN_OVERDRIVE) != 0 && self.overdrive_cd <= 0.0 {
            self.overdrive_t = 5.0;
            self.overdrive_cd = 16.0;
            *pulse = 1.0;
            self.caption = "OVERDRIVE ENGAGED — 2x fire rate for 5s!".to_owned();
        }
        let dt = inp.dt;
        self.overdrive_t = (self.overdrive_t - dt).max(0.0);
        self.overdrive_cd = (self.overdrive_cd - dt).max(0.0);
        self.beams.retain_mut(|b| {
            b.ttl -= dt;
            b.ttl > 0.0
        });
        if self.to_spawn > 0 {
            self.spawn_timer -= dt;
            if self.spawn_timer <= 0.0 {
                let spawn_boss = self.wave == 6 && self.to_spawn == 1;
                self.spawn_enemy(spawn_boss);
                self.to_spawn -= 1;
                self.spawn_timer = (1.35 - f32::from(self.wave) * 0.12).max(0.55);
            }
        }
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
            crate::push_cue(audio, AudioCue::CoreHit);
            self.caption = format!("Ring-0 Core hit! -{core_dmg} HP");
            if self.core_hp <= 0 {
                self.over = true;
                self.won = false;
                self.caption = "BREACH: Ring-0 Core compromised.".to_owned();
                return;
            }
        }
        let rate_mult = if self.overdrive_t > 0.0 { 2.0 } else { 1.0 };
        for (i, slot) in self.pads.iter_mut().enumerate() {
            let Some(t) = slot.as_mut() else { continue };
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
                    color: t.kind.color(inp.cvd),
                    ttl: 0.14,
                });
                t.cooldown = t.kind.fire_period();
                crate::push_cue(audio, t.kind.cue());
            }
        }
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
        if self.to_spawn == 0 && self.enemies.is_empty() {
            if self.wave >= 6 {
                self.won = true;
                self.over = true;
                crate::push_cue(audio, AudioCue::Victory);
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
                crate::push_cue(audio, AudioCue::WaveClear);
                self.caption = if self.wave == 6 {
                    "WAVE 6: Siege Monolith approaching!"
                } else {
                    "Wave cleared! +45 budget."
                }
                .to_owned();
            }
        }
    }

    pub fn render(&self, ctx: &mut DrawCtx<'_>) -> Result<HudOut, u32> {
        let radius = 15.5;
        let eye = [
            ctx.cam_angle.sin() * radius * 0.55 - 0.8,
            11.4,
            ctx.cam_angle.cos() * radius,
        ];
        ctx.clear([0.071, 0.078, 0.118])?;
        ctx.camera(eye, [-0.8, 0.2, -0.8], 0.78)?;
        for seg in WAYPOINTS.windows(2) {
            let (ax, az) = (seg[0][0], seg[0][1]);
            let (bx, bz) = (seg[1][0], seg[1][1]);
            let steps = ((bx - ax).abs() + (bz - az).abs()).round().max(1.0) as usize;
            for s in 0..=steps {
                let t = s as f32 / steps as f32;
                let m = Mat4::translate(ax + (bx - ax) * t, -0.1, az + (bz - az) * t);
                ctx.draw(
                    MeshId::Tile,
                    m,
                    [0.18, 0.21, 0.30, 1.0],
                    [0.2, 0.04, 0.0, 0.0],
                )?;
            }
        }
        let rot = if ctx.reduced { 0.0 } else { ctx.time_s * 0.25 };
        ctx.draw(
            MeshId::Core,
            Mat4::translate(5.5, 0.0, -2.5).matmul(Mat4::rotate_y(rot)),
            [0.957, 0.447, 0.714, 1.0],
            [1.0, 0.48, 0.0, 0.0],
        )?;
        let mut turret_count = 0u32;
        for (i, &[px, pz]) in PAD_POS.iter().enumerate() {
            let sel = i == self.selected_pad;
            let pad_col = if sel {
                [0.992, 0.643, 0.686, 1.0]
            } else {
                [0.24, 0.27, 0.38, 1.0]
            };
            let sc = if sel { 1.15 } else { 0.96 };
            ctx.draw(
                MeshId::Tile,
                Mat4::translate(px, 0.02, pz).matmul(Mat4::scale(sc, 1.0, sc)),
                pad_col,
                [
                    if sel { 1.0 } else { 0.3 },
                    if sel { 0.42 } else { 0.06 },
                    0.0,
                    0.0,
                ],
            )?;
            if let Some(t) = self.pads[i] {
                turret_count += 1;
                let s = 0.85 + f32::from(t.tier) * 0.16;
                ctx.draw(
                    t.kind.mesh(),
                    Mat4::translate(px, 0.08, pz).matmul(Mat4::scale(s, s, s)),
                    t.kind.color(ctx.cvd),
                    [0.9, 0.28 + f32::from(t.tier) * 0.08, 0.0, 0.0],
                )?;
            }
        }
        for e in &self.enemies {
            let hp_ratio = (e.hp / e.max_hp).clamp(0.1, 1.0);
            let col = if e.slow_t > 0.0 {
                [0.49, 0.83, 0.99, 1.0]
            } else if e.boss {
                [0.96, 0.24, 0.38, 1.0]
            } else {
                [0.94, 0.36 + hp_ratio * 0.18, 0.42, 1.0]
            };
            let bob = if ctx.reduced {
                0.45
            } else {
                0.45 + (ctx.time_s * 3.8 + e.x).sin() * 0.08
            };
            let ry = if ctx.reduced { 0.0 } else { ctx.time_s * 2.0 };
            ctx.draw(
                if e.boss { MeshId::Boss } else { MeshId::Enemy },
                Mat4::translate(e.x, bob, e.z).matmul(Mat4::rotate_y(ry)),
                col,
                [0.85, 0.35, 0.0, 0.0],
            )?;
        }
        for b in &self.beams {
            let dx = b.bx - b.ax;
            let dz = b.bz - b.az;
            let len = (dx * dx + dz * dz).sqrt().max(0.1);
            let bm = Mat4::translate(b.ax, 0.72, b.az)
                .matmul(Mat4::rotate_y(dx.atan2(dz)))
                .matmul(Mat4::scale(1.0, 1.0, len));
            ctx.draw_solid(MeshId::Beam, bm, b.color, [1.0, 1.0, 0.0, 0.0])?;
        }
        let od = if self.overdrive_t > 0.0 {
            "ACTIVE"
        } else if self.overdrive_cd > 0.0 {
            "COOLING"
        } else {
            "READY"
        };
        let grade = self.grade();
        Ok(HudOut {
            m: [
                self.wave.to_string(),
                self.core_hp.to_string(),
                self.budget.to_string(),
                self.score.to_string(),
                turret_count.to_string(),
                self.selected_pad.to_string(),
                od.to_owned(),
            ],
            grade,
            caption: self.caption.clone(),
            won: self.won,
            over: self.over,
            overdrive: self.overdrive_t > 0.0,
            summary: format!(
                "Summit Bastion | Wave {}/6 | Grade {grade} | Score {} | Core {} HP",
                self.wave, self.score, self.core_hp
            ),
        })
    }
}
