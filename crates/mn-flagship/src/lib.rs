#![forbid(unsafe_code)]
//! Pure-Rust zero-dependency 3D WebGL2 engine for the 10-game Mandrh Flagship Suite.

pub mod beam;
pub mod blitz;
pub mod bomber;
pub mod boot;
pub mod bowl;
pub mod breaker;
pub mod burst;
pub mod chef;
pub mod climb;
pub mod cross;
pub mod cue;
pub mod cycle;
pub mod dash;
pub mod defend;
pub mod dig;
pub mod disc;
pub mod dive;
pub mod dome;
pub mod flip;
pub mod fort;
pub mod green;
pub mod heli;
pub mod hop;
pub mod invade;
pub mod joust;
pub mod lander;
pub mod latch;
pub mod lift;
pub mod lock;
pub mod lode;
pub mod math;
pub mod maze;
pub mod mesh;
pub mod meteor;
pub mod missile;
pub mod pair;
pub mod peg;
pub mod pipe;
pub mod protocol;
pub mod push;
pub mod raid;
pub mod rally;
pub mod ridge;
pub mod rink;
pub mod roll;
pub mod rover;
pub mod sentinel;
pub mod serve;
pub mod shaders;
pub mod slice;
pub mod slide;
pub mod sort;
pub mod stack;
pub mod summit;
pub mod sweep;
pub mod tank;
pub mod vault;
pub mod vector;
pub mod vial;
pub mod viper;
pub mod vortex;

use beam::BeamGame;
use blitz::BlitzGame;
use bomber::BomberGame;
use bowl::BowlGame;
use breaker::BreakerGame;
use burst::BurstGame;
use chef::ChefGame;
use climb::ClimbGame;
use cross::CrossGame;
use cue::CueGame;
use cycle::CycleGame;
use dash::DashGame;
use defend::DefendGame;
use dig::DigGame;
use disc::DiscGame;
use dive::DiveGame;
use dome::DomeGame;
use flip::FlipGame;
use fort::FortGame;
use green::GreenGame;
use heli::HeliGame;
use hop::HopGame;
use invade::InvadeGame;
use joust::JoustGame;
use lander::LanderGame;
use latch::LatchGame;
use lift::LiftGame;
use lock::LockGame;
use lode::LodeGame;
use math::Mat4;
use maze::MazeGame;
use mesh::all_meshes;
use meteor::MeteorGame;
use missile::MissileGame;
use pair::PairGame;
use peg::PegGame;
use pipe::PipeGame;
use protocol::{
    AudioCue, CMD_BUF_CAP, CmdOp, FLAGSHIP_ABI_VERSION, FLAGSHIP_MAGIC, FlagshipHeader,
    GAME_ID_BEAM, GAME_ID_BLITZ, GAME_ID_BOMBER, GAME_ID_BOWL, GAME_ID_BREAKER, GAME_ID_BURST,
    GAME_ID_CHEF, GAME_ID_CLIMB, GAME_ID_CROSS, GAME_ID_CUE, GAME_ID_CYCLE, GAME_ID_DASH,
    GAME_ID_DEFEND, GAME_ID_DIG, GAME_ID_DISC, GAME_ID_DIVE, GAME_ID_DOME, GAME_ID_FLIP,
    GAME_ID_FORT, GAME_ID_GREEN, GAME_ID_HELI, GAME_ID_HOP, GAME_ID_INVADE, GAME_ID_JOUST,
    GAME_ID_LANDER, GAME_ID_LATCH, GAME_ID_LIFT, GAME_ID_LOCK, GAME_ID_LODE, GAME_ID_MAZE,
    GAME_ID_METEOR, GAME_ID_MISSILE, GAME_ID_PAIR, GAME_ID_PEG, GAME_ID_PIPE, GAME_ID_PUSH,
    GAME_ID_RAID, GAME_ID_RALLY, GAME_ID_RIDGE, GAME_ID_RINK, GAME_ID_ROLL, GAME_ID_ROVER,
    GAME_ID_SENTINEL, GAME_ID_SERVE, GAME_ID_SLICE, GAME_ID_SLIDE, GAME_ID_SORT, GAME_ID_STACK,
    GAME_ID_SUMMIT, GAME_ID_SWEEP, GAME_ID_TANK, GAME_ID_VAULT, GAME_ID_VECTOR, GAME_ID_VIAL,
    GAME_ID_VIPER, GAME_ID_VORTEX, HDR_FLAG_GAME_OVER, HDR_FLAG_OVERDRIVE, HDR_FLAG_REDUCED_MOTION,
    HDR_FLAG_VICTORY, HDR_FLAG_XRAY, HEADER_SIZE, IN_ACT_XRAY, INPUT_BUF_LEN, MAX_AUDIO_EVENTS,
    MeshId, OPT_CVD_SAFE, OPT_REDUCED_MOTION, OPT_RESTART, RC_INVALID_GAME, RC_OK, RC_OVERFLOW,
};
use push::PushGame;
use raid::RaidGame;
use rally::RallyGame;
use ridge::RidgeGame;
use rink::RinkGame;
use roll::RollGame;
use rover::RoverGame;
use sentinel::SentinelGame;
use serve::ServeGame;
use shaders::{FRAG_SRC, VERT_SRC};
use slice::SliceGame;
use slide::SlideGame;
use sort::SortGame;
use stack::StackGame;
use summit::SummitGame;
use sweep::SweepGame;
use tank::TankGame;
use vault::VaultGame;
use vector::VectorGame;
use vial::VialGame;
use viper::ViperGame;
use vortex::VortexGame;

/// Static page & catalog metadata shared between `mn-flagship` and `mn-site`.
pub struct FlagshipMeta {
    pub id: u32,
    pub slug: &'static str,
    pub title: &'static str,
    pub genre: &'static str,
    pub eyebrow: &'static str,
    pub card_desc: &'static str,
    pub lead: &'static str,
    pub controls_hint: &'static str,
    pub hud_labels: [&'static str; 7],
    pub hud_defaults: [&'static str; 7],
    pub buttons: [(&'static str, u8); 7],
    pub drill_idx: usize,
}

/// Canonical catalog of all 34 Mandrh 3D WebGL2 Flagship games (Vyuha 34-Genre Suite).
#[allow(clippy::large_const_arrays)]
pub const FLAGSHIP_GAMES: [FlagshipMeta; 56] = [
    FlagshipMeta {
        id: GAME_ID_RIDGE,
        slug: "ridge",
        title: "Summit Ridge",
        genre: "Runner (3D)",
        eyebrow: "VYUHA RUNNER · ALPINE CORRIDOR (3D)",
        card_desc: "Race 1500m across Mandrh's 3-lane alpine rail corridor dodging DMA monoliths with Phase Shield, Sprint, and Shard Magnet.",
        lead: "Sprint 1,500 meters through Mandrh's high-altitude rail corridor. Switch lanes, jump DMA monoliths, and trigger Phase Shield to deliver the core.",
        controls_hint: "Keys: A/D switch lanes, Space jump, 1 Phase Shield, 2 Overdrive Sprint, 3 Shard Magnet, U Repair (300 pts), Q/E Orbit, X X-Ray, M Mute, R Restart.",
        hud_labels: [
            "Dist", "Shield", "Score", "Shards", "Lane", "Phase", "Sprint",
        ],
        hud_defaults: ["0m", "100", "0", "0", "C", "READY", "1X"],
        buttons: [
            ("Lane L [A]", 1),
            ("Lane R [D]", 2),
            ("[1] Phase", 4),
            ("[2] Sprint", 8),
            ("[3] Magnet", 16),
            ("[U] Repair", 32),
            ("[Space] Jump", 64),
        ],
        drill_idx: 0,
    },
    FlagshipMeta {
        id: GAME_ID_VAULT,
        slug: "vault",
        title: "Summit Vault",
        genre: "Match-3 (3D)",
        eyebrow: "VYUHA MATCH-3 · CONTAINMENT PUZZLE (3D)",
        card_desc: "Match 3D capability crystals across a 6x6 matrix to break 8 TPM seals within 24 moves with Row Purge and Reshuffle.",
        lead: "Clear eight TPM containment seals inside a 6x6 3D crystal matrix. Chain adjacent matches before your 24-move budget expires.",
        controls_hint: "Keys: A/D column, 1/2 row, Space select/swap adjacent crystal, 3 Row Purge (250 pts), U Reshuffle, Q/E Orbit, X X-Ray, M Mute, R Restart.",
        hud_labels: [
            "Moves", "Seals", "Score", "Combo", "Cursor", "Select", "Purge",
        ],
        hud_defaults: ["24", "8", "0", "0x", "2,2", "NO", "LOW"],
        buttons: [
            ("Col L [A]", 1),
            ("Col R [D]", 2),
            ("[1] Row Up", 4),
            ("[2] Row Dn", 8),
            ("[3] Purge", 16),
            ("[U] Shuffle", 32),
            ("[Space] Swap", 64),
        ],
        drill_idx: 1,
    },
    FlagshipMeta {
        id: GAME_ID_BREAKER,
        slug: "breaker",
        title: "Summit Breaker",
        genre: "Brick-Breaker (3D)",
        eyebrow: "VYUHA BREAKER · BRICK-BREAKER (3D)",
        card_desc: "Shatter 3 levels of armored PCR bricks with twin lasers, Wide Paddle, Multi-Ball split, Slow-Field, and Catch Shield.",
        lead: "Breach three reinforced hypervisor brick walls with kinetic spheres, twin paddle lasers, and multi-ball splits.",
        controls_hint: "Keys: A/D steer paddle, Space fire laser, 1 Wide Paddle, 2 Multi-Ball Split, 3 Slow-Field, U Catch Shield, Q/E Orbit, X X-Ray, M Mute, R Restart.",
        hud_labels: [
            "Level", "Lives", "Score", "Bricks", "Combo", "Balls", "Laser",
        ],
        hud_defaults: ["1/3", "3", "0", "24", "0x", "1", "READY"],
        buttons: [
            ("Left [A]", 1),
            ("Right [D]", 2),
            ("[1] Wide", 4),
            ("[2] Split", 8),
            ("[3] Slow", 16),
            ("[U] Catch", 32),
            ("[Space] Laser", 64),
        ],
        drill_idx: 2,
    },
    FlagshipMeta {
        id: GAME_ID_SUMMIT,
        slug: "summit",
        title: "Summit Bastion",
        genre: "Tower Defense (3D)",
        eyebrow: "VYUHA TD QUARTET · TOWER DEFENSE (3D)",
        card_desc: "Defend Mandrh's terraced Ring-0 Core across 6 escalating waves with PCR-11 Locks, BLAKE3 Spires, and IOMMU Rail batteries.",
        lead: "Defend Mandrh's terraced Ring-0 Core along an alpine canyon across six escalating waves. Deploy PCR-11 Locks, BLAKE3 Spires, and IOMMU Rail batteries to shatter the Wave 6 Siege Monolith.",
        controls_hint: "Keys: A/D or Arrows select pad, 1 PCR-11 (40), 2 BLAKE3 (60), 3 IOMMU (90), U Upgrade, Space Overdrive, Q/E Orbit, X X-Ray, M Mute, R Restart.",
        hud_labels: [
            "Wave",
            "Core HP",
            "Budget",
            "Score",
            "Turrets",
            "Pad",
            "Overdrive",
        ],
        hud_defaults: ["1", "100", "140", "0", "1", "1", "READY"],
        buttons: [
            ("← Prev Pad", 1),
            ("Next Pad →", 2),
            ("[1] PCR-11 (40)", 4),
            ("[2] BLAKE3 (60)", 8),
            ("[3] IOMMU (90)", 16),
            ("[U] Upgrade", 32),
            ("[Space] Overdrive", 64),
        ],
        drill_idx: 0,
    },
    FlagshipMeta {
        id: GAME_ID_LATCH,
        slug: "latch",
        title: "Summit Latch",
        genre: "Pinball (3D)",
        eyebrow: "VYUHA PINBALL QUARTET · PINBALL (3D)",
        card_desc: "3D Tactical Pinball with BLAKE3 bumpers, PCR-11 drop targets, Quarantine Multi-Ball split, and Drain Shield recovery.",
        lead: "Master an inclined obsidian pinball deck guarded by PCR-11 drop targets and BLAKE3 ring bumpers. Lock all three targets to unleash Quarantine Multi-Ball.",
        controls_hint: "Keys: A/D or Arrows fire flippers, Space or 3 Plunger, 1/2 Nudge left/right, U Re-arm Shield (300 pts), Q/E Orbit, X X-Ray, M Mute, R Restart.",
        hud_labels: [
            "Balls", "Score", "Combo", "In Play", "Targets", "Shield", "Mode",
        ],
        hud_defaults: ["3", "0", "1x", "1", "3", "ON", "SINGLE"],
        buttons: [
            ("Flip Left [A]", 1),
            ("Flip Right [D]", 2),
            ("[1] Nudge L", 4),
            ("[2] Nudge R", 8),
            ("[3] Plunger", 16),
            ("[U] Shield", 32),
            ("[Space] Launch", 64),
        ],
        drill_idx: 1,
    },
    FlagshipMeta {
        id: GAME_ID_VECTOR,
        slug: "vector",
        title: "Summit Vector",
        genre: "Drift Racer (3D)",
        eyebrow: "VYUHA DRIFT QUARTET · DRIFT RACER (3D)",
        card_desc: "3D isometric drift racer with alpine banked turns, apex nitro gates, and a Fork-World Ghost pace craft.",
        lead: "Race three high-speed laps around Mandrh's alpine ring circuit against a Fork-World Ghost pace craft. Clip alternating apex gates to chain nitro and drift charge.",
        controls_hint: "Keys: A/D or Arrows steer lane, Space/1 Nitro Boost, 2 Drift Charge, 3 Toggle Ghost, U Apex Overclock, Q/E Orbit, X X-Ray, M Mute, R Restart.",
        hud_labels: ["Lap", "Speed", "Boost", "Score", "Gates", "Ghost", "Drift"],
        hud_defaults: ["1/3", "197", "100%", "0", "0", "+0.0m", "0%"],
        buttons: [
            ("Steer L [A]", 1),
            ("Steer R [D]", 2),
            ("[1] Nitro", 4),
            ("[2] Drift", 8),
            ("[3] Ghost", 16),
            ("[U] Overclock", 32),
            ("[Space] Boost", 64),
        ],
        drill_idx: 2,
    },
    FlagshipMeta {
        id: GAME_ID_SENTINEL,
        slug: "sentinel",
        title: "Summit Sentinel",
        genre: "Rail-Shooter (3D)",
        eyebrow: "VYUHA STAR QUARTET · RAIL-SHOOTER (3D)",
        card_desc: "3D orbital rail-shooter with Twin/Spread plasma rails, IOMMU EMP pulses, Barrel Rolls, and a Sector 4 Dreadnought boss.",
        lead: "Pilot a Ring-0 Interdictor through four escalating orbital sectors. Toggle Spread rails, trigger IOMMU EMP pulses, and neutralize the Sector 4 Dreadnought.",
        controls_hint: "Keys: A/D/W/S or Arrows bank, Space Fire, 1 Barrel Roll, 2 Spread Toggle, 3 IOMMU EMP, U Upgrade (500 pts), Q/E Orbit, X X-Ray, M Mute, R Restart.",
        hud_labels: [
            "Sector", "Shield", "Score", "Kills", "Weapon", "Pattern", "EMP",
        ],
        hud_defaults: ["1/4", "100", "0", "0", "T1", "TWIN", "READY"],
        buttons: [
            ("Bank L [A]", 1),
            ("Bank R [D]", 2),
            ("[1] Roll", 4),
            ("[2] Spread", 8),
            ("[3] EMP", 16),
            ("[U] Upgrade", 32),
            ("[Space] Fire", 64),
        ],
        drill_idx: 3,
    },
    FlagshipMeta {
        id: GAME_ID_GREEN,
        slug: "green",
        title: "Summit Green",
        genre: "Mini-Golf (3D)",
        eyebrow: "VYUHA GOLF QUARTET · MINI-GOLF (3D)",
        card_desc: "3D isometric mini-golf across 3 alpine holes with PCR-11 Warp Pads, IOMMU bumpers, Fine-Aim, and Mulligan recovery.",
        lead: "Sink three alpine holes under par using PCR-11 Warp Pads, banked walls, and IOMMU bumper rebounds.",
        controls_hint: "Keys: A/D aim, 1/2 power, Space putt, 3 Mulligan (1/hole), U Fine-Aim toggle, Q/E Orbit, X X-Ray, M Mute, R Restart.",
        hud_labels: ["Hole", "Par", "Strokes", "Total", "Power", "Angle", "Mode"],
        hud_defaults: ["1/3", "3", "0", "0", "65%", "0deg", "AIM"],
        buttons: [
            ("Aim L [A]", 1),
            ("Aim R [D]", 2),
            ("[1] Pow +", 4),
            ("[2] Pow -", 8),
            ("[3] Mulligan", 16),
            ("[U] Fine-Aim", 32),
            ("[Space] Putt", 64),
        ],
        drill_idx: 4,
    },
    FlagshipMeta {
        id: GAME_ID_CUE,
        slug: "cue",
        title: "Summit Cue",
        genre: "Billiards (3D)",
        eyebrow: "VYUHA CUE QUARTET · BILLIARDS (3D)",
        card_desc: "3D isometric billiards across 3 racks with Capability Ricochet bank bonus, Fork-Undo, Fine-Aim, and X-Ray Laser Reflection.",
        lead: "Clear three basalt-and-slate racks using Capability Ricochet rail banks, Fork-Undo recovery, and X-Ray laser reflection previews.",
        controls_hint: "Keys: A/D aim, 1/2 power, Space shoot, 3 Fork-Undo (1/rack), U Fine-Aim toggle, Q/E Orbit, X X-Ray, M Mute, R Restart.",
        hud_labels: ["Rack", "Balls", "Shots", "Score", "Power", "Angle", "Mode"],
        hud_defaults: ["1/3", "4", "0", "0", "70%", "0deg", "AIM"],
        buttons: [
            ("Aim L [A]", 1),
            ("Aim R [D]", 2),
            ("[1] Pow +", 4),
            ("[2] Pow -", 8),
            ("[3] Undo", 16),
            ("[U] Fine-Aim", 32),
            ("[Space] Shoot", 64),
        ],
        drill_idx: 5,
    },
    FlagshipMeta {
        id: GAME_ID_BOWL,
        slug: "bowl",
        title: "Summit Bowl",
        genre: "Bowling (3D)",
        eyebrow: "VYUHA BOWL QUARTET · BOWLING (3D)",
        card_desc: "3D ten-pin bowling across 10 frames with Capability Spare bonus, Fork-Undo, Fine-Aim, and X-Ray pocket guide.",
        lead: "Roll ten regulation frames down Mandrh's basalt lane with hook spin, domino pin scatter, Fork-Undo recovery, and X-Ray pocket guidance.",
        controls_hint: "Keys: A/D aim & hook, 1/2 power, Space bowl, 3 Fork-Undo (1/game), U Fine-Aim toggle, Q/E Orbit, X X-Ray, M Mute, R Restart.",
        hud_labels: ["Frame", "Pins", "Score", "Power", "Hook", "Undo", "Mode"],
        hud_defaults: ["1/10", "10", "0", "78%", "+0.0", "READY", "AIM"],
        buttons: [
            ("Aim L [A]", 1),
            ("Aim R [D]", 2),
            ("[1] Pow +", 4),
            ("[2] Pow -", 8),
            ("[3] Undo", 16),
            ("[U] Fine-Aim", 32),
            ("[Space] Bowl", 64),
        ],
        drill_idx: 5,
    },
    FlagshipMeta {
        id: GAME_ID_RINK,
        slug: "rink",
        title: "Summit Rink",
        genre: "Air Hockey (3D)",
        eyebrow: "VYUHA HOCKEY QUARTET · AIR HOCKEY (3D)",
        card_desc: "3D air hockey with Capability Dash, Fine-Aim, Goal Shield, Fork-Undo (1/match), and X-Ray puck preview.",
        lead: "Win a first-to-7 air hockey match across Mandrh's iced basalt rink using Capability Dash bursts, Goal Shield defense, and Fork-Undo.",
        controls_hint: "Keys: A/D/W/S steer mallet, Space Capability Dash, 1 Fine-Aim, 2 Goal Shield, 3 Fork-Undo (1/match), U CPU Overclock, Q/E Orbit, X X-Ray, M Mute, R Restart.",
        hud_labels: ["YOU", "CPU", "Score", "Dash", "Shield", "Undo", "Mode"],
        hud_defaults: ["0", "0", "0", "READY", "READY", "READY", "PLAY"],
        buttons: [
            ("Left [A]", 1),
            ("Right [D]", 2),
            ("[1] Fine-Aim", 4),
            ("[2] Shield", 8),
            ("[3] Undo", 16),
            ("[U] Overclock", 32),
            ("[Space] Dash", 64),
        ],
        drill_idx: 5,
    },
    FlagshipMeta {
        id: GAME_ID_STACK,
        slug: "stack",
        title: "Summit Stack",
        genre: "Stacker (3D)",
        eyebrow: "VYUHA STACKER QUARTET · STACKER (3D)",
        card_desc: "3D tetromino block-stacker with Hold slot, Row Purge, Fork-Undo (1/match), and X-Ray landing guide.",
        lead: "Clear 40 lines inside Mandrh's basalt stacker well using wall-kicked rotations, Hold swap, Row Purge, and Fork-Undo.",
        controls_hint: "Keys: A/D shift, 1 Rotate, 2 Hold, 3 Fork-Undo (1/match), U Row Purge, Space Hard Drop, Q/E Orbit, X X-Ray, M Mute, R Restart.",
        hud_labels: ["Lines", "Level", "Score", "Hold", "Purge", "Undo", "Mode"],
        hud_defaults: ["0/40", "1", "0", "EMPTY", "READY", "READY", "PLAY"],
        buttons: [
            ("Left [A]", 1),
            ("Right [D]", 2),
            ("[1] Rotate", 4),
            ("[2] Hold", 8),
            ("[3] Undo", 16),
            ("[U] Purge", 32),
            ("[Space] Drop", 64),
        ],
        drill_idx: 5,
    },
    FlagshipMeta {
        id: GAME_ID_MAZE,
        slug: "maze",
        title: "Summit Maze",
        genre: "Neon Maze (3D)",
        eyebrow: "VYUHA MAZE QUARTET · NEON MAZE (3D)",
        card_desc: "3D neon corridor maze with wraparound tunnels, Power Cores, EMP Freeze, Capability Dash, and Fork-Undo.",
        lead: "Clear the alpine fortress maze while evading four Patrol Drones with Capability Dash, EMP Freeze, and Fork-Undo.",
        controls_hint: "Keys: A/D turn L/R, 1/2 turn Up/Down, Space Dash, U EMP Freeze, 3 Fork-Undo (1/match), Q/E Orbit, X X-Ray, M Mute, R Restart.",
        hud_labels: ["Left", "Lives", "Score", "Dash", "EMP", "Undo", "Mode"],
        hud_defaults: ["0", "3", "0", "READY", "READY", "READY", "PLAY"],
        buttons: [
            ("Left [A]", 1),
            ("Right [D]", 2),
            ("[1] Up", 4),
            ("[2] Down", 8),
            ("[3] Undo", 16),
            ("[U] EMP", 32),
            ("[Space] Dash", 64),
        ],
        drill_idx: 5,
    },
    FlagshipMeta {
        id: GAME_ID_CYCLE,
        slug: "cycle",
        title: "Summit Cycle",
        genre: "Light-Cycles (3D)",
        eyebrow: "VYUHA CYCLES QUARTET · NEON LIGHT-CYCLES (3D)",
        card_desc: "3D neon light-cycles arena with solid light-ribbons, 3 AI rivals, Ribbon Jump, Turbo, and Fork-Undo.",
        lead: "Outlast three AI Light-Cycles across a 32x32 alpine grid with Ribbon Jump, Turbo overdrive, and Fork-Undo.",
        controls_hint: "Keys: A/D steer 90 deg, Space Ribbon Jump, 1/2 Turbo, U/3 Fork-Undo, Q/E Orbit, X X-Ray, M Mute, R Restart.",
        hud_labels: [
            "Rivals", "Lives", "Score", "Sector", "Jump", "Undo", "State",
        ],
        hud_defaults: ["3", "3", "0", "S1", "READY", "READY", "PLAY"],
        buttons: [
            ("Turn L [A]", 1),
            ("Turn R [D]", 2),
            ("[1] Turbo", 4),
            ("[2] Boost", 8),
            ("[3] Undo", 16),
            ("[U] Fork-Undo", 32),
            ("[Space] Jump", 64),
        ],
        drill_idx: 0,
    },
    FlagshipMeta {
        id: GAME_ID_ROLL,
        slug: "roll",
        title: "Summit Roll",
        genre: "Marble Sky-Run (3D)",
        eyebrow: "VYUHA SKY-RUN QUARTET · MARBLE SKY-RUN (3D)",
        card_desc: "3D neon marble sky-run with moving bridges, bumpers, boost pads, data-gems, Alpine Hop, and Fork-Undo.",
        lead: "Roll across three escalating alpine sky-courses collecting data-gems with Alpine Hop, Brake/Grip, and Fork-Undo recovery.",
        controls_hint: "Keys: A/D steer, 1 Roll Forward, 2 Brake, Space Alpine Hop, U/3 Fork-Undo, Q/E Orbit, X X-Ray, M Mute, R Restart.",
        hud_labels: ["Gems", "Lives", "Score", "Stage", "Hop", "Undo", "State"],
        hud_defaults: ["0", "3", "0", "S1", "READY", "READY", "PLAY"],
        buttons: [
            ("Left [A]", 1),
            ("Right [D]", 2),
            ("[1] Roll", 4),
            ("[2] Brake", 8),
            ("[3] Undo", 16),
            ("[U] Fork-Undo", 32),
            ("[Space] Hop", 64),
        ],
        drill_idx: 1,
    },
    FlagshipMeta {
        id: GAME_ID_CROSS,
        slug: "cross",
        title: "Summit Cross",
        genre: "Neon Lane-Hopper (3D)",
        eyebrow: "VYUHA LANE-HOPPER QUARTET · NEON LANE-HOPPER (3D)",
        card_desc: "3D neon lane-hopper with hover-traffic, glacier river rafts, Alpine Leap, and Fork-Undo.",
        lead: "Cross three escalating neon highways and glacier rivers using Alpine Leap and Fork-Undo recovery.",
        controls_hint: "Keys: A/D sidestep, 1 Forward, 2 Back, Space Alpine Leap, U/3 Fork-Undo, Q/E Orbit, X X-Ray, M Mute, R Restart.",
        hud_labels: ["Row", "Lives", "Score", "Sector", "Leap", "Undo", "State"],
        hud_defaults: ["0/13", "3", "0", "S1", "READY", "READY", "PLAY"],
        buttons: [
            ("Left [A]", 1),
            ("Right [D]", 2),
            ("[1] Fwd", 4),
            ("[2] Back", 8),
            ("[3] Undo", 16),
            ("[U] Fork-Undo", 32),
            ("[Space] Leap", 64),
        ],
        drill_idx: 2,
    },
    FlagshipMeta {
        id: GAME_ID_TANK,
        slug: "tank",
        title: "Summit Tank",
        genre: "Tank Arena (3D)",
        eyebrow: "VYUHA TANK QUARTET · NEON TANK ARENA (3D)",
        card_desc: "3D neon tank arena with ricochet shells, cover monoliths, patrol tanks, Aegis Shield, and Fork-Undo.",
        lead: "Clear three escalating tank arena sectors using ricochet bank shots, Aegis Shield reflection, and Fork-Undo recovery.",
        controls_hint: "Keys: A/D steer, 1 Fwd, 2 Rev, 3 Aegis Shield, U Fork-Undo, Space Fire, Q/E Orbit, X X-Ray, M Mute, R Restart.",
        hud_labels: [
            "Foes", "Lives", "Score", "Sector", "Shield", "Undo", "State",
        ],
        hud_defaults: ["3", "3", "0", "S1", "READY", "READY", "PLAY"],
        buttons: [
            ("Left [A]", 1),
            ("Right [D]", 2),
            ("[1] Fwd", 4),
            ("[2] Rev", 8),
            ("[3] Shield", 16),
            ("[U] Fork-Undo", 32),
            ("[Space] Fire", 64),
        ],
        drill_idx: 3,
    },
    FlagshipMeta {
        id: GAME_ID_HOP,
        slug: "hop",
        title: "Summit Hop",
        genre: "Iso-Pyramid (3D)",
        eyebrow: "VYUHA ISO-PYRAMID QUARTET · NEON ISO-PYRAMID (3D)",
        card_desc: "3D neon iso-pyramid with stepped cubes, Warp Discs, chasing orbs, Time Freeze, and Fork-Undo.",
        lead: "Illuminate three stepped neon pyramids using flank Warp Discs, Time Freeze, and Fork-Undo recovery.",
        controls_hint: "Keys: A Down-L, D Up-R, 1 Up-L, 2 Down-R, 3 Time Freeze, U Fork-Undo, Space Apex Warp, Q/E Orbit, X X-Ray, M Mute, R Restart.",
        hud_labels: ["Lit", "Lives", "Score", "Sector", "Freeze", "Undo", "State"],
        hud_defaults: ["1/28", "3", "0", "S1", "READY", "READY", "PLAY"],
        buttons: [
            ("Down-L [A]", 1),
            ("Up-R [D]", 2),
            ("[1] Up-L", 4),
            ("[2] Down-R", 8),
            ("[3] Freeze", 16),
            ("[U] Fork-Undo", 32),
            ("[Space] Apex", 64),
        ],
        drill_idx: 4,
    },
    FlagshipMeta {
        id: GAME_ID_INVADE,
        slug: "invade",
        title: "Summit Invade",
        genre: "Formation Invaders (3D)",
        eyebrow: "VYUHA INVADERS QUARTET · NEON FORMATION INVADERS (3D)",
        card_desc: "3D neon formation invaders with diving raiders, destructible bunkers, Aegis Dome, and Fork-Undo.",
        lead: "Defend the carrier deck against three escalating 40-ship waves with Aegis Dome and Fork-Undo recovery.",
        controls_hint: "Keys: A/D strafe, Space fire plasma, 3 Aegis Dome, U Fork-Undo, Q/E Orbit, X X-Ray, M Mute, R Restart.",
        hud_labels: ["Left", "Lives", "Score", "Wave", "Aegis", "Undo", "State"],
        hud_defaults: ["40/40", "3", "0", "W1", "READY", "READY", "PLAY"],
        buttons: [
            ("Left [A]", 1),
            ("Right [D]", 2),
            ("[Space] Fire", 64),
            ("[3] Aegis", 16),
            ("[U] Fork-Undo", 32),
            ("X-Ray [X]", 128),
            ("Pause", 0),
        ],
        drill_idx: 5,
    },
    FlagshipMeta {
        id: GAME_ID_BOMBER,
        slug: "bomber",
        title: "Summit Bomber",
        genre: "Grid Bomber (3D)",
        eyebrow: "VYUHA BOMBER QUARTET · NEON GRID BOMBER (3D)",
        card_desc: "3D neon grid bomber with destructible crates, chain blasts, hover-drones, Aegis Shield, and Fork-Undo.",
        lead: "Clear three neon grid sectors with chain bombs, Aegis Blast Shield, and Fork-Undo recovery.",
        controls_hint: "Keys: WASD move, Space drop bomb, 3 Aegis Shield, U Fork-Undo, Q/E Orbit, X X-Ray, M Mute, R Restart.",
        hud_labels: [
            "Drones", "Lives", "Score", "Sector", "Aegis", "Undo", "State",
        ],
        hud_defaults: ["3", "3", "0", "S1", "READY", "READY", "PLAY"],
        buttons: [
            ("Left [A]", 1),
            ("Right [D]", 2),
            ("[Space] Bomb", 64),
            ("[3] Aegis", 16),
            ("[U] Fork-Undo", 32),
            ("X-Ray [X]", 128),
            ("Pause", 0),
        ],
        drill_idx: 4,
    },
    FlagshipMeta {
        id: GAME_ID_METEOR,
        slug: "meteor",
        title: "Summit Meteor",
        genre: "Vector Meteor Field (3D)",
        eyebrow: "VYUHA METEOR QUARTET · NEON VECTOR METEOR FIELD (3D)",
        card_desc: "3D toroidal meteor field with splitting asteroids, hostile saucer, Aegis Hull Shield, and Fork-Undo.",
        lead: "Clear three toroidal meteor sectors using inertial thrust, Aegis Hull Shield, and Fork-Undo recovery.",
        controls_hint: "Keys: A/D rotate, W thrust, S brake, Space fire, 3 Aegis Hull Shield, U Fork-Undo, Q/E Orbit, X X-Ray, M Mute, R Restart.",
        hud_labels: [
            "Rocks", "Lives", "Score", "Sector", "Aegis", "Undo", "State",
        ],
        hud_defaults: ["4", "3", "0", "S1", "READY", "READY", "PLAY"],
        buttons: [
            ("Rotate L [A]", 1),
            ("Rotate R [D]", 2),
            ("[Space] Fire", 64),
            ("[3] Aegis", 16),
            ("[U] Fork-Undo", 32),
            ("X-Ray [X]", 128),
            ("Pause", 0),
        ],
        drill_idx: 3,
    },
    FlagshipMeta {
        id: GAME_ID_MISSILE,
        slug: "missile",
        title: "Summit Missile",
        genre: "Sky Shield (3D)",
        eyebrow: "VYUHA SKY SHIELD QUARTET · NEON SKY SHIELD (3D)",
        card_desc: "3D missile defense with 6 geodesic cities, MIRV splitters, Aegis Dome, and Fork-Undo.",
        lead: "Protect six geodesic cities across three missile defense sectors with Aegis City Dome and Fork-Undo.",
        controls_hint: "Keys: WASD aim reticle, Space fire interceptor, 3 Aegis City Dome, U Fork-Undo, Q/E Orbit, X X-Ray, M Mute, R Restart.",
        hud_labels: [
            "Cities", "Ammo", "Score", "Sector", "Aegis", "Undo", "State",
        ],
        hud_defaults: ["6", "30", "0", "S1", "READY", "READY", "PLAY"],
        buttons: [
            ("Aim L [A]", 1),
            ("Aim R [D]", 2),
            ("[Space] Fire", 64),
            ("[3] Aegis", 16),
            ("[U] Fork-Undo", 32),
            ("X-Ray [X]", 128),
            ("Pause", 0),
        ],
        drill_idx: 2,
    },
    FlagshipMeta {
        id: GAME_ID_LANDER,
        slug: "lander",
        title: "Summit Lander",
        genre: "Lunar Lander (3D)",
        eyebrow: "VYUHA LUNAR LANDER QUARTET · NEON LUNAR LANDER (3D)",
        card_desc: "3D lunar descent with crosswind, finite fuel, 3 landing pads, Aegis Cushion, and Fork-Undo.",
        lead: "Touch down softly across three lunar sectors using Aegis Retro-Cushion and Fork-Undo recovery.",
        controls_hint: "Keys: A/D tilt, W/Space thrust, S level, 3 Aegis Cushion, U Fork-Undo, Q/E Orbit, X X-Ray, M Mute, R Restart.",
        hud_labels: ["Fuel", "Lives", "Score", "Sector", "Aegis", "Undo", "State"],
        hud_defaults: ["100%", "3", "0", "S1", "READY", "READY", "PLAY"],
        buttons: [
            ("Tilt L [A]", 1),
            ("Tilt R [D]", 2),
            ("[Space] Thrust", 64),
            ("[3] Cushion", 16),
            ("[U] Fork-Undo", 32),
            ("X-Ray [X]", 128),
            ("Pause", 0),
        ],
        drill_idx: 1,
    },
    FlagshipMeta {
        id: GAME_ID_VIPER,
        slug: "viper",
        title: "Summit Viper",
        genre: "Fungal Viper (3D)",
        eyebrow: "VYUHA FUNGAL VIPER QUARTET · NEON FUNGAL VIPER (3D)",
        card_desc: "3D centipede shooter with splitting viper chains, fungal crystals, spider bonus, Aegis Sweep, and Fork-Undo.",
        lead: "Purge three fungal sectors with splitting viper chains, Aegis Sweep Pulse, and Fork-Undo recovery.",
        controls_hint: "Keys: WASD/Arrows move turret, Space fires, 3 Aegis Sweep, U Fork-Undo, Q/E Orbit, X X-Ray, M Mute, R Restart.",
        hud_labels: ["Segs", "Lives", "Score", "Sector", "Aegis", "Undo", "State"],
        hud_defaults: ["10", "3", "0", "S1", "READY", "READY", "PLAY"],
        buttons: [
            ("Left [A]", 1),
            ("Right [D]", 2),
            ("[Space] Fire", 64),
            ("[3] Sweep", 16),
            ("[U] Fork-Undo", 32),
            ("X-Ray [X]", 128),
            ("Pause", 0),
        ],
        drill_idx: 2,
    },
    FlagshipMeta {
        id: GAME_ID_VORTEX,
        slug: "vortex",
        title: "Summit Vortex",
        genre: "Web Vortex (3D)",
        eyebrow: "VYUHA WEB VORTEX QUARTET · NEON WEB VORTEX (3D)",
        card_desc: "3D geometric tube shooter with 12-lane web tunnels, Flippers, Tankers, Pulsars, Aegis Superzapper, and Fork-Undo.",
        lead: "Clear three radial web tunnels with Aegis Superzapper and Fork-Undo recovery.",
        controls_hint: "Keys: A/D orbits rim, Space fires, 3 Aegis Superzapper, U Fork-Undo, Q/E Orbit, X X-Ray, M Mute, R Restart.",
        hud_labels: ["Left", "Lives", "Score", "Sector", "Aegis", "Undo", "State"],
        hud_defaults: ["13", "3", "0", "S1", "READY", "READY", "PLAY"],
        buttons: [
            ("Orbit L [A]", 1),
            ("Orbit R [D]", 2),
            ("[Space] Fire", 64),
            ("[3] Zapper", 16),
            ("[U] Fork-Undo", 32),
            ("X-Ray [X]", 128),
            ("Pause", 0),
        ],
        drill_idx: 1,
    },
    FlagshipMeta {
        id: GAME_ID_DIG,
        slug: "dig",
        title: "Summit Dig",
        genre: "Subterranean Dig (3D)",
        eyebrow: "VYUHA SUBTERRANEAN DIG QUARTET · NEON SUBTERRANEAN DIG (3D)",
        card_desc: "3D subterranean tunneler with mineral strata, inflation harpoon, falling boulders, Aegis Seismic, and Fork-Undo.",
        lead: "Carve through three mineral strata using Aegis Seismic Pulse and Fork-Undo recovery.",
        controls_hint: "Keys: WASD/Arrows tunnel, Space pumps, 3 Aegis Seismic, U Fork-Undo, Q/E Orbit, X X-Ray, M Mute, R Restart.",
        hud_labels: ["Foes", "Lives", "Score", "Sector", "Aegis", "Undo", "State"],
        hud_defaults: ["3", "3", "0", "S1", "READY", "READY", "PLAY"],
        buttons: [
            ("Left [A]", 1),
            ("Right [D]", 2),
            ("[Space] Pump", 64),
            ("[3] Seismic", 16),
            ("[U] Fork-Undo", 32),
            ("X-Ray [X]", 128),
            ("Pause", 0),
        ],
        drill_idx: 2,
    },
    FlagshipMeta {
        id: GAME_ID_DEFEND,
        slug: "defend",
        title: "Summit Defend",
        genre: "Horizon Defender (3D)",
        eyebrow: "VYUHA HORIZON DEFENDER QUARTET · NEON HORIZON DEFENDER (3D)",
        card_desc: "3D wrap-around planet defender with colonist rescue, Landers, Mutants, minimap radar, Aegis Smart Bomb, and Fork-Undo.",
        lead: "Protect colonists across a wrap-around horizon with Aegis Smart Bomb and Fork-Undo recovery.",
        controls_hint: "Keys: A/D thrust, W/S altitude, Space fires, 3 Smart Bomb, U Fork-Undo, Q/E Orbit, X X-Ray, M Mute, R Restart.",
        hud_labels: ["Hulls", "Cols", "Score", "Sector", "Aegis", "Undo", "State"],
        hud_defaults: ["3", "6", "0", "S1", "READY", "READY", "PLAY"],
        buttons: [
            ("Left [A]", 1),
            ("Right [D]", 2),
            ("[Space] Fire", 64),
            ("[3] Smart Bomb", 16),
            ("[U] Fork-Undo", 32),
            ("X-Ray [X]", 128),
            ("Pause", 0),
        ],
        drill_idx: 2,
    },
    FlagshipMeta {
        id: GAME_ID_JOUST,
        slug: "joust",
        title: "Summit Joust",
        genre: "Sky Joust (3D)",
        eyebrow: "VYUHA SKY JOUST QUARTET · NEON SKY JOUST (3D)",
        card_desc: "3D aerial lance dueler with suspended neon platforms, hatching eggs, Aegis Lance Surge, and Fork-Undo.",
        lead: "Win height-based lance duels across suspended neon platforms using Aegis Lance Surge and Fork-Undo.",
        controls_hint: "Keys: A/D steer, Space/W flap, S dive, 3 Aegis Lance, U Fork-Undo, Q/E Orbit, X X-Ray, M Mute, R Restart.",
        hud_labels: ["Lives", "Foes", "Score", "Wave", "Aegis", "Undo", "State"],
        hud_defaults: ["3", "4", "0", "W1", "READY", "READY", "PLAY"],
        buttons: [
            ("Left [A]", 1),
            ("Right [D]", 2),
            ("[Space] Flap", 64),
            ("[3] Aegis Lance", 16),
            ("[U] Fork-Undo", 32),
            ("X-Ray [X]", 128),
            ("Pause", 0),
        ],
        drill_idx: 2,
    },
    FlagshipMeta {
        id: GAME_ID_CLIMB,
        slug: "climb",
        title: "Summit Climb",
        genre: "Girder Climb (3D)",
        eyebrow: "VYUHA GIRDER CLIMB QUARTET · NEON GIRDER CLIMB (3D)",
        card_desc: "3D neon girder climber with sloped decks, plasma ladders, rolling energy barrels, Aegis Hammer Surge, and Fork-Undo.",
        lead: "Ascend sloped neon girders, dodge rolling energy barrels, and reach the Beacon Core with Aegis Hammer Surge and Fork-Undo.",
        controls_hint: "Keys: A/D run girders, W/S climb ladders, Space jump, 3 Aegis Hammer, U Fork-Undo, Q/E Orbit, X X-Ray, M Mute, R Restart.",
        hud_labels: [
            "Lives", "Barrels", "Score", "Stage", "Aegis", "Undo", "State",
        ],
        hud_defaults: ["3", "2", "0", "S1", "READY", "READY", "PLAY"],
        buttons: [
            ("Left [A]", 1),
            ("Right [D]", 2),
            ("[Space] Jump", 64),
            ("[3] Aegis Hammer", 16),
            ("[U] Fork-Undo", 32),
            ("X-Ray [X]", 128),
            ("Pause", 0),
        ],
        drill_idx: 2,
    },
    FlagshipMeta {
        id: GAME_ID_BLITZ,
        slug: "blitz",
        title: "Summit Blitz",
        genre: "Arena Blitz (3D)",
        eyebrow: "VYUHA ARENA BLITZ QUARTET · NEON ARENA BLITZ (3D)",
        card_desc: "3D neon arena survivor with Grunt drones, knockback Hulks, Electrode pylons, Aegis Nova, and Fork-Undo.",
        lead: "Hold the obsidian arena against Grunt drones and Hulks while rescuing allies with Aegis Nova and Fork-Undo.",
        controls_hint: "Keys: WASD/Arrows move and aim, Space fire, 3 Aegis Nova, U Fork-Undo, Q/E Orbit, X X-Ray, M Mute, R Restart.",
        hud_labels: ["Lives", "Grunts", "Score", "Wave", "Aegis", "Undo", "State"],
        hud_defaults: ["3", "6", "0", "W1", "READY", "READY", "PLAY"],
        buttons: [
            ("Left [A]", 1),
            ("Right [D]", 2),
            ("[Space] Fire", 64),
            ("[3] Aegis Nova", 16),
            ("[U] Fork-Undo", 32),
            ("X-Ray [X]", 128),
            ("Pause", 0),
        ],
        drill_idx: 2,
    },
    FlagshipMeta {
        id: GAME_ID_SLICE,
        slug: "slice",
        title: "Summit Slice",
        genre: "Territory Slice (3D)",
        eyebrow: "TANTRH TERRITORY SLICE QUARTET · NEON TERRITORY SLICE (3D)",
        card_desc: "3D neon territory slicer with perimeter Sparx drones, roaming Qix core, flood-fill claims, Aegis Freeze, and Fork-Undo.",
        lead: "Carve obsidian territory away from the roaming Qix core while evading Sparx drones using Aegis Freeze and Fork-Undo.",
        controls_hint: "Keys: WASD/Arrows move, Space+dir carve, 3 Aegis Freeze, U Fork-Undo, Q/E Orbit, X X-Ray, M Mute, R Restart.",
        hud_labels: [
            "Lives", "Claimed", "Score", "Stage", "Aegis", "Undo", "State",
        ],
        hud_defaults: ["3", "0%", "0", "S1", "READY", "READY", "PLAY"],
        buttons: [
            ("Left [A]", 1),
            ("Right [D]", 2),
            ("[Space] Carve", 64),
            ("[3] Aegis Freeze", 16),
            ("[U] Fork-Undo", 32),
            ("X-Ray [X]", 128),
            ("Pause", 0),
        ],
        drill_idx: 2,
    },
    FlagshipMeta {
        id: GAME_ID_BURST,
        slug: "burst",
        title: "Summit Burst",
        genre: "Orb Burst (3D)",
        eyebrow: "TANTRH ORB BURST QUARTET · NEON ORB BURST (3D)",
        card_desc: "3D neon odd-r hex orb cannon with bank-shot bounces, 3+ cluster clears, ceiling drops, Aegis Pierce, and Fork-Undo.",
        lead: "Bank refractive orbs across an odd-r hex lattice, sever floating clusters, and trigger Aegis Pierce or Fork-Undo.",
        controls_hint: "Keys: A/D or Left/Right aim, Space fire, 3 Aegis Pierce, U Fork-Undo, Q/E Orbit, X X-Ray, M Mute, R Restart.",
        hud_labels: ["Orbs", "Shots", "Score", "Stage", "Aegis", "Undo", "State"],
        hud_defaults: ["38", "26", "0", "S1", "READY", "READY", "PLAY"],
        buttons: [
            ("Aim L [A]", 1),
            ("Aim R [D]", 2),
            ("[Space] Fire", 64),
            ("[3] Aegis", 16),
            ("[U] Undo", 32),
            ("[1] Nudge", 4),
            ("[2] Nudge", 8),
        ],
        drill_idx: 2,
    },
    FlagshipMeta {
        id: GAME_ID_DASH,
        slug: "dash",
        title: "Summit Dash",
        genre: "Gem Dash (3D)",
        eyebrow: "TANTRH GEM DASH QUARTET · NEON GEM DASH (3D)",
        card_desc: "3D neon subterranean cavern digger with falling boulders, diagonal rolls, gem quota exit, Aegis Brace, and Fork-Undo.",
        lead: "Dig subterranean caverns, push boulders, dodge fireflies, and unlock the exit using Aegis Brace and Fork-Undo.",
        controls_hint: "Keys: WASD/Arrows dig and push, 3 Aegis Brace, U Fork-Undo, Q/E Orbit, X X-Ray, M Mute, R Restart.",
        hud_labels: ["Lives", "Gems", "Score", "Stage", "Aegis", "Undo", "State"],
        hud_defaults: ["3", "0/8", "0", "S1", "READY", "READY", "PLAY"],
        buttons: [
            ("Left [A]", 1),
            ("Right [D]", 2),
            ("[3] Aegis", 16),
            ("[U] Undo", 32),
            ("[1] Nudge", 4),
            ("[2] Nudge", 8),
            ("[Space] Act", 64),
        ],
        drill_idx: 2,
    },
    FlagshipMeta {
        id: GAME_ID_SLIDE,
        slug: "slide",
        title: "Summit Slide",
        genre: "Ice Slide (3D)",
        eyebrow: "TANTRH ICE SLIDE QUARTET · NEON ICE SLIDE (3D)",
        card_desc: "3D neon ice-block slider arena with kickable sliding blocks, drone crushes, diamond triad bonus, Aegis Quake, and Fork-Undo.",
        lead: "Kick ice blocks across the neon arena, crush patrol drones, and align three diamonds with Aegis Quake and Fork-Undo.",
        controls_hint: "Keys: WASD/Arrows move, Space kick/shatter, 3 Aegis Quake, U Fork-Undo, Q/E Orbit, X X-Ray, M Mute, R Restart.",
        hud_labels: [
            "Lives", "Drones", "Score", "Stage", "Aegis", "Undo", "State",
        ],
        hud_defaults: ["3", "3", "0", "S1", "READY", "READY", "PLAY"],
        buttons: [
            ("Left [A]", 1),
            ("Right [D]", 2),
            ("[Space] Kick", 64),
            ("[3] Aegis", 16),
            ("[U] Undo", 32),
            ("[1] Nudge", 4),
            ("[2] Nudge", 8),
        ],
        drill_idx: 2,
    },
    FlagshipMeta {
        id: GAME_ID_VIAL,
        slug: "vial",
        title: "Summit Vial",
        genre: "Vial Purge (3D)",
        eyebrow: "TANTRH VIAL PURGE QUARTET · NEON VIAL PURGE (3D)",
        card_desc: "3D neon capsule-and-virus purge chamber with 4-cell run clears, gravity cascades, Aegis Purge, and Fork-Undo.",
        lead: "Rotate twin-color capsules to purge four-cell virus runs with Aegis Purge and Fork-Undo.",
        controls_hint: "Keys: A/D move, Space rotate, S soft-drop, W hard-drop, 3 Aegis Purge, U Fork-Undo, R Restart.",
        hud_labels: [
            "Viruses", "Chain", "Score", "Stage", "Aegis", "Undo", "State",
        ],
        hud_defaults: ["6", "0x", "0", "S1", "READY", "READY", "PLAY"],
        buttons: [
            ("Left [A]", 1),
            ("Right [D]", 2),
            ("[Space] Rot", 64),
            ("[3] Aegis", 16),
            ("[U] Undo", 32),
            ("[1] Drop", 4),
            ("[2] Hard", 8),
        ],
        drill_idx: 2,
    },
    FlagshipMeta {
        id: GAME_ID_RAID,
        slug: "raid",
        title: "Summit Raid",
        genre: "Canyon Raid (3D)",
        eyebrow: "TANTRH CANYON RAID QUARTET · NEON CANYON RAID (3D)",
        card_desc: "3D vertical-scrolling canyon jet raid with banking channels, fuel depots, bridge runs, Aegis Refuel, and Fork-Undo.",
        lead: "Bank through winding canyon channels, shoot bridges and hostiles, with Aegis Refuel and Fork-Undo.",
        controls_hint: "Keys: A/D bank, Space fire, W/S throttle, 3 Aegis Refuel, U Fork-Undo, R Restart.",
        hud_labels: ["Fuel", "Lives", "Score", "Sector", "Aegis", "Undo", "State"],
        hud_defaults: ["100%", "3", "0", "S1", "READY", "READY", "PLAY"],
        buttons: [
            ("Left [A]", 1),
            ("Right [D]", 2),
            ("[Space] Fire", 64),
            ("[3] Aegis", 16),
            ("[U] Undo", 32),
            ("[1] Slow", 4),
            ("[2] Fast", 8),
        ],
        drill_idx: 2,
    },
    FlagshipMeta {
        id: GAME_ID_LODE,
        slug: "lode",
        title: "Summit Lode",
        genre: "Lode Run (3D)",
        eyebrow: "TANTRH LODE RUN QUARTET · NEON LODE RUN (3D)",
        card_desc: "3D neon dig-and-escape vault platformer with brick pits, patrolling sentries, gold exits, Aegis Lock, and Fork-Undo.",
        lead: "Dig brick pits to trap sentries, claim every vault gold bar, and escape with Aegis Lock and Fork-Undo.",
        controls_hint: "Keys: A/D move, W/S climb, 1/Space dig, 3 Aegis Lock, U Fork-Undo, R Restart.",
        hud_labels: ["Gold", "Lives", "Score", "Deck", "Aegis", "Undo", "State"],
        hud_defaults: ["6", "3", "0", "S1", "READY", "READY", "PLAY"],
        buttons: [
            ("Left [A]", 1),
            ("Right [D]", 2),
            ("[Space] Dig", 64),
            ("[3] Aegis", 16),
            ("[U] Undo", 32),
            ("[1] Dig", 4),
            ("[2] Climb", 8),
        ],
        drill_idx: 2,
    },
    FlagshipMeta {
        id: GAME_ID_ROVER,
        slug: "rover",
        title: "Summit Rover",
        genre: "Lunar Patrol (3D)",
        eyebrow: "TANTRH LUNAR PATROL QUARTET · NEON LUNAR PATROL (3D)",
        card_desc: "3D side-scrolling lunar patrol buggy with crater jumps, boulders, saucers, twin cannons, Aegis Boost, and Fork-Undo.",
        lead: "Jump lunar craters, shoot boulders and saucers with twin cannons, and activate Aegis Boost or Fork-Undo.",
        controls_hint: "Keys: A/D speed, W/2 jump, Space/1 twin cannon, 3 Aegis Boost, U Fork-Undo, R Restart.",
        hud_labels: ["Dist", "Lives", "Score", "Sector", "Aegis", "Undo", "State"],
        hud_defaults: ["0%", "3", "0", "S1", "READY", "READY", "PLAY"],
        buttons: [
            ("Slow [A]", 1),
            ("Fast [D]", 2),
            ("[Space] Fire", 64),
            ("[3] Aegis", 16),
            ("[U] Undo", 32),
            ("[1] Fire", 4),
            ("[2] Jump", 8),
        ],
        drill_idx: 2,
    },
    FlagshipMeta {
        id: GAME_ID_HELI,
        slug: "heli",
        title: "Summit Heli",
        genre: "Choplifter (3D)",
        eyebrow: "TANTRH CHOPLIFTER QUARTET · NEON CHOPLIFTER (3D)",
        card_desc: "3D side-view rescue helicopter with bunker cracking, hostage airlift, AA tanks, drones, Aegis Lift, and Fork-Undo.",
        lead: "Crack bunkers, board freed hostages, return to Home Base, and activate Aegis Lift or Fork-Undo.",
        controls_hint: "Keys: A/D fly, W/S/2 climb, Space/1 cannon, 3 Aegis Lift, U Fork-Undo, R Restart.",
        hud_labels: [
            "Saved", "Cabin", "Score", "Sector", "Aegis", "Undo", "State",
        ],
        hud_defaults: ["0/6", "0/8", "0", "S1", "READY", "READY", "PLAY"],
        buttons: [
            ("Left [A]", 1),
            ("Right [D]", 2),
            ("[Space] Fire", 64),
            ("[3] Aegis", 16),
            ("[U] Undo", 32),
            ("[1] Fire", 4),
            ("[2] Climb", 8),
        ],
        drill_idx: 2,
    },
    FlagshipMeta {
        id: GAME_ID_LIFT,
        slug: "lift",
        title: "Summit Lift",
        genre: "Elevator Action (3D)",
        eyebrow: "TANTRH ELEVATOR ACTION QUARTET · NEON ELEVATOR ACTION (3D)",
        card_desc: "3D multi-floor skyscraper spy heist with elevator shafts, red intel doors, guards, Aegis Blackout, and Fork-Undo.",
        lead: "Ride elevator shafts, breach red intel doors, dodge or duck security fire, and activate Aegis Blackout or Fork-Undo.",
        controls_hint: "Keys: A/D move, W/S/2 ride lifts, Space/1 pulse, 3 Aegis Blackout, U Fork-Undo, R Restart.",
        hud_labels: ["Intel", "Floor", "Score", "Tower", "Aegis", "Undo", "State"],
        hud_defaults: ["4", "F5", "0", "T1", "READY", "READY", "PLAY"],
        buttons: [
            ("Left [A]", 1),
            ("Right [D]", 2),
            ("[Space] Fire", 64),
            ("[3] Aegis", 16),
            ("[U] Undo", 32),
            ("[1] Fire", 4),
            ("[2] Up", 8),
        ],
        drill_idx: 2,
    },
    FlagshipMeta {
        id: GAME_ID_DIVE,
        slug: "dive",
        title: "Summit Dive",
        genre: "Abyss Rescue (3D)",
        eyebrow: "TANTRH ABYSS RESCUE QUARTET · NEON ABYSS RESCUE (3D)",
        card_desc: "3D deep-sea submarine rescue with oxygen surfacing, divers, sharks, patrol subs, Aegis Sonar, and Fork-Undo.",
        lead: "Board stranded divers, surface before O2 depletes, fire torpedoes, and activate Aegis Sonar or Fork-Undo.",
        controls_hint: "Keys: A/D swim, W/S/2 dive or surface, Space/1 torpedo, 3 Aegis Sonar, U Fork-Undo, R Restart.",
        hud_labels: ["Crew", "O2", "Score", "Sector", "Aegis", "Undo", "State"],
        hud_defaults: ["0/6", "100%", "0", "S1", "READY", "READY", "PLAY"],
        buttons: [
            ("Left [A]", 1),
            ("Right [D]", 2),
            ("[Space] Fire", 64),
            ("[3] Aegis", 16),
            ("[U] Undo", 32),
            ("[1] Fire", 4),
            ("[2] Up", 8),
        ],
        drill_idx: 2,
    },
    FlagshipMeta {
        id: GAME_ID_DOME,
        slug: "dome",
        title: "Summit Dome",
        genre: "Star Castle (3D)",
        eyebrow: "TANTRH STAR CASTLE QUARTET · NEON STAR CASTLE (3D)",
        card_desc: "3D orbital ring siege with 3 concentric counter-rotating shields, central plasma core, homing mines, Aegis Lance, and Fork-Undo.",
        lead: "Rotate and thrust outside the rotating shields, breach all 3 concentric rings, and activate Aegis Lance or Fork-Undo.",
        controls_hint: "Keys: A/D rotate, W/2 thrust, Space/1 plasma, 3 Aegis Lance, U Fork-Undo, R Restart.",
        hud_labels: ["Segs", "Mines", "Score", "Wave", "Aegis", "Undo", "State"],
        hud_defaults: ["36/36", "0", "0", "W1", "READY", "READY", "PLAY"],
        buttons: [
            ("Left [A]", 1),
            ("Right [D]", 2),
            ("[Space] Fire", 64),
            ("[3] Aegis", 16),
            ("[U] Undo", 32),
            ("[1] Fire", 4),
            ("[2] Thrust", 8),
        ],
        drill_idx: 2,
    },
    FlagshipMeta {
        id: GAME_ID_FORT,
        slug: "fort",
        title: "Summit Fort",
        genre: "Fortress (3D)",
        eyebrow: "TANTRH FORTRESS QUARTET · NEON FORTRESS (3D)",
        card_desc: "3D isometric fortress trench assault with deck altitude shadow, barrier gates, fuel silos, turrets, Aegis Phase, and Fork-Undo.",
        lead: "Match deck shadow to clear barrier gate gaps, destroy fuel silos and turrets, and trigger Aegis Phase or Fork-Undo.",
        controls_hint: "Keys: A/D lane, W/S altitude, Space/1 fire, 3 Aegis Phase, U Fork-Undo, R Restart.",
        hud_labels: [
            "Fuel", "Targets", "Score", "Sector", "Aegis", "Undo", "State",
        ],
        hud_defaults: ["100%", "0/6", "0", "S1", "READY", "READY", "PLAY"],
        buttons: [
            ("Left [A]", 1),
            ("Right [D]", 2),
            ("[Space] Fire", 64),
            ("[3] Aegis", 16),
            ("[U] Undo", 32),
            ("[1] Fire", 4),
            ("[2] Climb", 8),
        ],
        drill_idx: 2,
    },
    FlagshipMeta {
        id: GAME_ID_DISC,
        slug: "disc",
        title: "Summit Disc",
        genre: "Neon Disc (3D)",
        eyebrow: "TANTRH NEON DISC QUARTET · NEON DISC (3D)",
        card_desc: "3D dual-court light-disc duel with bank-shot ricochets, shatterable barrier shields, parry deflects, Aegis Deflect, and Fork-Undo.",
        lead: "Bank discs off neon walls to shatter Champion shields, time parries, and trigger Aegis Deflect or Fork-Undo.",
        controls_hint: "Keys: A/D move deck, Space/1 throw disc, 2 parry, 3 Aegis Deflect, U Fork-Undo, R Restart.",
        hud_labels: [
            "Shields", "Lives", "Score", "Tier", "Aegis", "Undo", "State",
        ],
        hud_defaults: ["3/3", "3", "0", "T1", "READY", "READY", "PLAY"],
        buttons: [
            ("Left [A]", 1),
            ("Right [D]", 2),
            ("[Space] Throw", 64),
            ("[3] Aegis", 16),
            ("[U] Undo", 32),
            ("[1] Throw", 4),
            ("[2] Parry", 8),
        ],
        drill_idx: 2,
    },
    FlagshipMeta {
        id: GAME_ID_CHEF,
        slug: "chef",
        title: "Summit Chef",
        genre: "Neon Chef (3D)",
        eyebrow: "TANTRH NEON CHEF QUARTET · NEON CHEF (3D)",
        card_desc: "3D multi-floor girder kitchen slab-cascade platformer with ladders, pepper cloud stuns, chasing drones, Aegis Pepper, and Fork-Undo.",
        lead: "Step across burger slab segments to drop cascading layers, stun drones with pepper, and trigger Aegis Pepper or Fork-Undo.",
        controls_hint: "Keys: A/D walk, 2 climb ladder, Space/1 pepper cloud, 3 Aegis Pepper, U Fork-Undo, R Restart.",
        hud_labels: [
            "Seated", "Pepper", "Score", "Service", "Aegis", "Undo", "State",
        ],
        hud_defaults: ["0/12", "4", "0", "S1", "READY", "READY", "PLAY"],
        buttons: [
            ("Left [A]", 1),
            ("Right [D]", 2),
            ("[Space] Pepper", 64),
            ("[3] Aegis", 16),
            ("[U] Undo", 32),
            ("[1] Pepper", 4),
            ("[2] Climb", 8),
        ],
        drill_idx: 2,
    },
    FlagshipMeta {
        id: GAME_ID_SERVE,
        slug: "serve",
        title: "Summit Serve",
        genre: "Neon Serve (3D)",
        eyebrow: "TANTRH NEON SERVE QUARTET · NEON SERVE (3D)",
        card_desc: "3D parallel-counter synth-bar arcade with advancing patrons, sliding energy mugs, returning empty catches, Aegis Tap, and Fork-Undo.",
        lead: "Shift across four synth-bar counters, pour mugs to push patrons back, catch returning empties, and trigger Aegis Tap or Fork-Undo.",
        controls_hint: "Keys: A/D slide, 2 switch bar, Space/1 pour mug, 3 Aegis Tap, U Fork-Undo, R Restart.",
        hud_labels: [
            "Served", "Caught", "Score", "Shift", "Aegis", "Undo", "State",
        ],
        hud_defaults: ["0/8", "0", "0", "S1", "READY", "READY", "PLAY"],
        buttons: [
            ("Left [A]", 1),
            ("Right [D]", 2),
            ("[Space] Pour", 64),
            ("[3] Aegis", 16),
            ("[U] Undo", 32),
            ("[1] Pour", 4),
            ("[2] Bar", 8),
        ],
        drill_idx: 2,
    },
    FlagshipMeta {
        id: GAME_ID_RALLY,
        slug: "rally",
        title: "Summit Rally",
        genre: "Neon Rally (3D)",
        eyebrow: "TANTRH NEON RALLY QUARTET · NEON RALLY (3D)",
        card_desc: "3D maze-chase flag-rally arcade with fuel budgets, smoke screens, pursuing chasers, Aegis Smoke, and Fork-Undo.",
        lead: "Collect circuit flags under a fuel budget, stun chasers with smoke screens, and trigger Aegis Smoke or Fork-Undo.",
        controls_hint: "Keys: A/D steer, 2 turn, Space/1 smoke screen, 3 Aegis Smoke, U Fork-Undo, R Restart.",
        hud_labels: [
            "Flags", "Fuel", "Score", "Circuit", "Aegis", "Undo", "State",
        ],
        hud_defaults: ["0/8", "100%", "0", "C1", "READY", "READY", "PLAY"],
        buttons: [
            ("Left [A]", 1),
            ("Right [D]", 2),
            ("[Space] Smoke", 64),
            ("[3] Aegis", 16),
            ("[U] Undo", 32),
            ("[1] Smoke", 4),
            ("[2] Turn", 8),
        ],
        drill_idx: 2,
    },
    FlagshipMeta {
        id: GAME_ID_PIPE,
        slug: "pipe",
        title: "Summit Pipe",
        genre: "Neon Pipe (3D)",
        eyebrow: "TANTRH NEON PIPE QUARTET · NEON PIPE (3D)",
        card_desc: "3D conduit routing grid with plasma fluid flow, cross-pipe bonuses, Aegis Freeze, and Fork-Undo.",
        lead: "Route plasma through connected conduits, earn cross-pipe bonuses, and trigger Aegis Freeze or Fork-Undo.",
        controls_hint: "Keys: A/D move X, 2 move Y, Space/1 place, 3 Aegis Freeze, U Fork-Undo, R Restart.",
        hud_labels: ["Flow", "Placed", "Score", "Stage", "Aegis", "Undo", "State"],
        hud_defaults: ["0/7", "0", "0", "S1", "READY", "READY", "PLAY"],
        buttons: [
            ("Left [A]", 1),
            ("Right [D]", 2),
            ("[Space] Place", 64),
            ("[3] Aegis", 16),
            ("[U] Undo", 32),
            ("[1] Place", 4),
            ("[2] Row", 8),
        ],
        drill_idx: 2,
    },
    FlagshipMeta {
        id: GAME_ID_SWEEP,
        slug: "sweep",
        title: "Summit Sweep",
        genre: "Neon Sweep (3D)",
        eyebrow: "TANTRH NEON SWEEP QUARTET · NEON SWEEP (3D)",
        card_desc: "3D hazard-grid minesweeper defusal arcade with flood reveal, Aegis Probe, and Fork-Undo.",
        lead: "Clear safe sectors without detonating mines, and trigger Aegis Probe or Fork-Undo.",
        controls_hint: "Keys: A/D move X, 2 move Y, Space/1 reveal, 3 Aegis Probe, U Fork-Undo, R Restart.",
        hud_labels: ["Safe", "Mines", "Score", "Stage", "Aegis", "Undo", "State"],
        hud_defaults: ["0/29", "6", "0", "S1", "READY", "READY", "PLAY"],
        buttons: [
            ("Left [A]", 1),
            ("Right [D]", 2),
            ("[Space] Reveal", 64),
            ("[3] Aegis", 16),
            ("[U] Undo", 32),
            ("[1] Reveal", 4),
            ("[2] Row", 8),
        ],
        drill_idx: 2,
    },
    FlagshipMeta {
        id: GAME_ID_PUSH,
        slug: "push",
        title: "Summit Push",
        genre: "Neon Push (3D)",
        eyebrow: "TANTRH NEON PUSH QUARTET · NEON PUSH (3D)",
        card_desc: "3D Sokoban warehouse crate-docking puzzle with Aegis Pull and Fork-Undo.",
        lead: "Push crates onto dock pads, pull loose crates with Aegis Pull, or restore via Fork-Undo.",
        controls_hint: "Keys: A/D X, 2 Y, Space/1 push, 3 Aegis Pull, U Fork-Undo, R Restart.",
        hud_labels: [
            "Docked", "Moves", "Score", "Floor", "Aegis", "Undo", "State",
        ],
        hud_defaults: ["0/2", "0", "0", "F1", "READY", "READY", "PLAY"],
        buttons: [
            ("Left [A]", 1),
            ("Right [D]", 2),
            ("[Space] Push", 64),
            ("[3] Aegis", 16),
            ("[U] Undo", 32),
            ("[1] Push", 4),
            ("[2] Down", 8),
        ],
        drill_idx: 2,
    },
    FlagshipMeta {
        id: GAME_ID_FLIP,
        slug: "flip",
        title: "Summit Flip",
        genre: "Neon Flip (3D)",
        eyebrow: "TANTRH NEON FLIP QUARTET · NEON FLIP (3D)",
        card_desc: "3D 5x5 Lights-Out relay matrix toggle puzzle with Aegis Single and Fork-Undo.",
        lead: "Toggle orthogonal relay crosses until every matrix sector goes dark, or use Aegis Single.",
        controls_hint: "Keys: A/D X, 2 Y, Space/1 flip, 3 Aegis Single, U Fork-Undo, R Restart.",
        hud_labels: ["Lit", "Moves", "Score", "Sector", "Aegis", "Undo", "State"],
        hud_defaults: ["0", "0/3", "0", "S1", "READY", "READY", "PLAY"],
        buttons: [
            ("Left [A]", 1),
            ("Right [D]", 2),
            ("[Space] Flip", 64),
            ("[3] Aegis", 16),
            ("[U] Undo", 32),
            ("[1] Flip", 4),
            ("[2] Down", 8),
        ],
        drill_idx: 2,
    },
    FlagshipMeta {
        id: GAME_ID_LOCK,
        slug: "lock",
        title: "Summit Lock",
        genre: "Neon Lock (3D)",
        eyebrow: "TANTRH NEON LOCK QUARTET · NEON LOCK (3D)",
        card_desc: "3D 4-ring coupled tumbler dial puzzle with Aegis Pin and Fork-Undo.",
        lead: "Rotate coupled tumbler rings to slot zero, snap with Aegis Pin, or restore via Fork-Undo.",
        controls_hint: "Keys: A/D rotate, 2 next ring, Space/1 180 flip, 3 Aegis Pin, U Fork-Undo, R Restart.",
        hud_labels: [
            "Aligned", "Moves", "Score", "Vault", "Aegis", "Undo", "State",
        ],
        hud_defaults: ["0/4", "0/4", "0", "V1", "READY", "READY", "PLAY"],
        buttons: [
            ("Left [A]", 1),
            ("Right [D]", 2),
            ("[Space] 180", 64),
            ("[3] Aegis", 16),
            ("[U] Undo", 32),
            ("[1] 180", 4),
            ("[2] Ring", 8),
        ],
        drill_idx: 2,
    },
    FlagshipMeta {
        id: GAME_ID_BEAM,
        slug: "beam",
        title: "Summit Beam",
        genre: "Neon Beam (3D)",
        eyebrow: "TANTRH NEON BEAM QUARTET · NEON BEAM (3D)",
        card_desc: "3D 6x6 laser-mirror optical routing puzzle with Aegis Align and Fork-Undo.",
        lead: "Flip mirror vanes to lock the receptor beam, align via Aegis Align, or restore via Fork-Undo.",
        controls_hint: "Keys: A/D X, 2 Y, Space/1 flip mirror, 3 Aegis Align, U Fork-Undo, R Restart.",
        hud_labels: [
            "Aligned", "Moves", "Score", "Bench", "Aegis", "Undo", "State",
        ],
        hud_defaults: ["0/2", "0/2", "0", "B1", "READY", "READY", "PLAY"],
        buttons: [
            ("Left [A]", 1),
            ("Right [D]", 2),
            ("[Space] Flip", 64),
            ("[3] Aegis", 16),
            ("[U] Undo", 32),
            ("[1] Flip", 4),
            ("[2] Down", 8),
        ],
        drill_idx: 2,
    },
    FlagshipMeta {
        id: GAME_ID_SORT,
        slug: "sort",
        title: "Summit Sort",
        genre: "Neon Sort (3D)",
        eyebrow: "TANTRH NEON SORT QUARTET · NEON SORT (3D)",
        card_desc: "3D 3-pillar Tower of Hanoi disk sort puzzle with Aegis Lift and Fork-Undo.",
        lead: "Move all disks to the target pillar, step via Aegis Lift, or restore via Fork-Undo.",
        controls_hint: "Keys: A/D pillar, Space/1 pick or drop, 3 Aegis Lift, U Fork-Undo, R Restart.",
        hud_labels: [
            "Target", "Moves", "Score", "Tower", "Aegis", "Undo", "State",
        ],
        hud_defaults: ["0/3", "0/7", "0", "T1", "READY", "READY", "PLAY"],
        buttons: [
            ("Left [A]", 1),
            ("Right [D]", 2),
            ("[Space] Pick", 64),
            ("[3] Aegis", 16),
            ("[U] Undo", 32),
            ("[1] Drop", 4),
            ("[R] Reset", 128),
        ],
        drill_idx: 2,
    },
    FlagshipMeta {
        id: GAME_ID_PEG,
        slug: "peg",
        title: "Summit Peg",
        genre: "Neon Peg (3D)",
        eyebrow: "TANTRH NEON PEG QUARTET · NEON PEG (3D)",
        card_desc: "3D 5x5 peg solitaire jump-capture puzzle with Aegis Jump and Fork-Undo.",
        lead: "Jump pegs over neighbors until one remains, step via Aegis Jump, or restore via Fork-Undo.",
        controls_hint: "Keys: A/D X, 2 Y, Space/1 select or jump, 3 Aegis Jump, U Fork-Undo, R Restart.",
        hud_labels: ["Pegs", "Moves", "Score", "Board", "Aegis", "Undo", "State"],
        hud_defaults: ["4", "0/3", "0", "P1", "READY", "READY", "PLAY"],
        buttons: [
            ("Left [A]", 1),
            ("Right [D]", 2),
            ("[Space] Jump", 64),
            ("[3] Aegis", 16),
            ("[U] Undo", 32),
            ("[1] Pick", 4),
            ("[2] Down", 8),
        ],
        drill_idx: 2,
    },
    FlagshipMeta {
        id: GAME_ID_PAIR,
        slug: "pair",
        title: "Summit Pair",
        genre: "Neon Pair (3D)",
        eyebrow: "TANTRH NEON PAIR QUARTET · NEON PAIR (3D)",
        card_desc: "3D 4x3/4x4 memory pair-match matrix with Aegis Scan and Fork-Undo.",
        lead: "Flip tiles to match every symbol pair, scan via Aegis Scan, or restore via Fork-Undo.",
        controls_hint: "Keys: A/D X, 2 Y, Space/1 flip tile, 3 Aegis Scan, U Fork-Undo, R Restart.",
        hud_labels: ["Pairs", "Moves", "Score", "Grid", "Aegis", "Undo", "State"],
        hud_defaults: ["0/6", "0/9", "0", "M1", "READY", "READY", "PLAY"],
        buttons: [
            ("Left [A]", 1),
            ("Right [D]", 2),
            ("[Space] Flip", 64),
            ("[3] Aegis", 16),
            ("[U] Undo", 32),
            ("[1] Flip", 4),
            ("[2] Down", 8),
        ],
        drill_idx: 2,
    },
];

pub(crate) fn push_cue(audio: &mut Vec<u8>, c: AudioCue) {
    if audio.len() < MAX_AUDIO_EVENTS {
        audio.push(c as u8);
    }
}

/// Per-frame normalized input passed into every game engine.
#[derive(Debug, Clone, Copy)]
pub struct FrameInput {
    pub act: u8,
    pub direct_pad: u8,
    pub held: u8,
    pub cvd: bool,
    pub dt: f32,
}

/// Uniform HUD telemetry returned by every game engine's `render`.
pub struct HudOut {
    pub m: [String; 7],
    pub grade: &'static str,
    pub caption: String,
    pub won: bool,
    pub over: bool,
    pub overdrive: bool,
    pub summary: String,
}

/// Shared WebGL2 command buffer emitter passed to every game's `render`.
pub struct DrawCtx<'a> {
    cmd: &'a mut [u8],
    cur: &'a mut usize,
    pub xray: bool,
    pub cvd: bool,
    pub reduced: bool,
    pub width: u32,
    pub height: u32,
    pub time_s: f32,
    pub cam_angle: f32,
    pub pulse: f32,
}

impl<'a> DrawCtx<'a> {
    fn push_bytes(&mut self, b: &[u8]) -> Result<(), u32> {
        let end = self.cur.checked_add(b.len()).ok_or(RC_OVERFLOW)?;
        if end > self.cmd.len() {
            return Err(RC_OVERFLOW);
        }
        self.cmd[*self.cur..end].copy_from_slice(b);
        *self.cur = end;
        Ok(())
    }

    fn push_f32(&mut self, v: f32) -> Result<(), u32> {
        self.push_bytes(&v.to_le_bytes())
    }

    pub fn clear(&mut self, rgb: [f32; 3]) -> Result<(), u32> {
        self.push_bytes(&[CmdOp::Clear as u8])?;
        for c in rgb {
            self.push_f32(c)?;
        }
        Ok(())
    }

    pub fn camera(&mut self, eye: [f32; 3], target: [f32; 3], fovy: f32) -> Result<(), u32> {
        let aspect = self.width as f32 / self.height.max(1) as f32;
        let vp = Mat4::perspective(fovy, aspect, 0.5, 90.0).matmul(Mat4::look_at(
            eye,
            target,
            [0.0, 1.0, 0.0],
        ));
        self.push_bytes(&[CmdOp::SetCamera as u8])?;
        for f in vp.0 {
            self.push_f32(f)?;
        }
        for f in [eye[0], eye[1], eye[2], self.time_s, self.pulse] {
            self.push_f32(f)?;
        }
        Ok(())
    }

    pub fn draw(
        &mut self,
        mesh: MeshId,
        model: Mat4,
        color: [f32; 4],
        mat: [f32; 4],
    ) -> Result<(), u32> {
        self.push_mesh(mesh, self.xray, model, color, mat)
    }

    pub fn draw_solid(
        &mut self,
        mesh: MeshId,
        model: Mat4,
        color: [f32; 4],
        mat: [f32; 4],
    ) -> Result<(), u32> {
        self.push_mesh(mesh, false, model, color, mat)
    }

    fn push_mesh(
        &mut self,
        mesh: MeshId,
        wire: bool,
        model: Mat4,
        color: [f32; 4],
        mat: [f32; 4],
    ) -> Result<(), u32> {
        self.push_bytes(&[CmdOp::DrawMesh as u8, mesh as u8, u8::from(wire)])?;
        for f in model.0 {
            self.push_f32(f)?;
        }
        for c in color {
            self.push_f32(c)?;
        }
        for m in mat {
            self.push_f32(m)?;
        }
        Ok(())
    }
}

enum GameState {
    Ridge(RidgeGame),
    Vault(VaultGame),
    Breaker(BreakerGame),
    Summit(SummitGame),
    Latch(LatchGame),
    Vector(VectorGame),
    Sentinel(SentinelGame),
    Green(GreenGame),
    Cue(CueGame),
    Bowl(Box<BowlGame>),
    Rink(Box<RinkGame>),
    Stack(Box<StackGame>),
    Maze(Box<MazeGame>),
    Cycle(Box<CycleGame>),
    Roll(Box<RollGame>),
    Cross(Box<CrossGame>),
    Tank(Box<TankGame>),
    Hop(Box<HopGame>),
    Invade(Box<InvadeGame>),
    Bomber(Box<BomberGame>),
    Meteor(Box<MeteorGame>),
    Missile(Box<MissileGame>),
    Lander(Box<LanderGame>),
    Viper(Box<ViperGame>),
    Vortex(Box<VortexGame>),
    Dig(Box<DigGame>),
    Defend(Box<DefendGame>),
    Joust(Box<JoustGame>),
    Climb(Box<ClimbGame>),
    Blitz(Box<BlitzGame>),
    Slice(Box<SliceGame>),
    Burst(Box<BurstGame>),
    Dash(Box<DashGame>),
    Slide(Box<SlideGame>),
    Vial(Box<VialGame>),
    Raid(Box<RaidGame>),
    Lode(Box<LodeGame>),
    Rover(Box<RoverGame>),
    Heli(Box<HeliGame>),
    Lift(Box<LiftGame>),
    Dive(Box<DiveGame>),
    Dome(Box<DomeGame>),
    Fort(Box<FortGame>),
    Disc(Box<DiscGame>),
    Chef(Box<ChefGame>),
    Serve(Box<ServeGame>),
    Rally(Box<RallyGame>),
    Pipe(Box<PipeGame>),
    Sweep(Box<SweepGame>),
    Push(Box<PushGame>),
    Flip(Box<FlipGame>),
    Lock(Box<LockGame>),
    Beam(Box<BeamGame>),
    Sort(Box<SortGame>),
    Peg(Box<PegGame>),
    Pair(Box<PairGame>),
}

impl GameState {
    fn from_id(game_id: u32, utc_day: u32) -> Result<Self, u32> {
        match game_id {
            GAME_ID_SUMMIT => Ok(Self::Summit(SummitGame::new(utc_day))),
            GAME_ID_LATCH => Ok(Self::Latch(LatchGame::new(utc_day))),
            GAME_ID_VECTOR => Ok(Self::Vector(VectorGame::new(utc_day))),
            GAME_ID_SENTINEL => Ok(Self::Sentinel(SentinelGame::new(utc_day))),
            GAME_ID_RIDGE => Ok(Self::Ridge(RidgeGame::new(utc_day))),
            GAME_ID_VAULT => Ok(Self::Vault(VaultGame::new(utc_day))),
            GAME_ID_BREAKER => Ok(Self::Breaker(BreakerGame::new(utc_day))),
            GAME_ID_GREEN => Ok(Self::Green(GreenGame::new(utc_day))),
            GAME_ID_CUE => Ok(Self::Cue(CueGame::new(utc_day))),
            GAME_ID_BOWL => Ok(Self::Bowl(Box::new(BowlGame::new(utc_day)))),
            GAME_ID_RINK => Ok(Self::Rink(Box::new(RinkGame::new(utc_day)))),
            GAME_ID_STACK => Ok(Self::Stack(Box::new(StackGame::new(utc_day)))),
            GAME_ID_MAZE => Ok(Self::Maze(Box::new(MazeGame::new(utc_day)))),
            GAME_ID_CYCLE => Ok(Self::Cycle(Box::new(CycleGame::new(utc_day)))),
            GAME_ID_ROLL => Ok(Self::Roll(Box::new(RollGame::new(utc_day)))),
            GAME_ID_CROSS => Ok(Self::Cross(Box::new(CrossGame::new(utc_day)))),
            GAME_ID_TANK => Ok(Self::Tank(Box::new(TankGame::new(utc_day)))),
            GAME_ID_HOP => Ok(Self::Hop(Box::new(HopGame::new(utc_day)))),
            GAME_ID_INVADE => Ok(Self::Invade(Box::new(InvadeGame::new(utc_day)))),
            GAME_ID_BOMBER => Ok(Self::Bomber(Box::new(BomberGame::new(utc_day)))),
            GAME_ID_METEOR => Ok(Self::Meteor(Box::new(MeteorGame::new(utc_day)))),
            GAME_ID_MISSILE => Ok(Self::Missile(Box::new(MissileGame::new(utc_day)))),
            GAME_ID_LANDER => Ok(Self::Lander(Box::new(LanderGame::new(utc_day)))),
            GAME_ID_VIPER => Ok(Self::Viper(Box::new(ViperGame::new(utc_day)))),
            GAME_ID_VORTEX => Ok(Self::Vortex(Box::new(VortexGame::new(utc_day)))),
            GAME_ID_DIG => Ok(Self::Dig(Box::new(DigGame::new(utc_day)))),
            GAME_ID_DEFEND => Ok(Self::Defend(Box::new(DefendGame::new(utc_day)))),
            GAME_ID_JOUST => Ok(Self::Joust(Box::new(JoustGame::new(utc_day)))),
            GAME_ID_CLIMB => Ok(Self::Climb(Box::new(ClimbGame::new(utc_day)))),
            GAME_ID_BLITZ => Ok(Self::Blitz(Box::new(BlitzGame::new(utc_day)))),
            GAME_ID_SLICE => Ok(Self::Slice(Box::new(SliceGame::new(utc_day)))),
            GAME_ID_BURST => Ok(Self::Burst(Box::new(BurstGame::new(utc_day)))),
            GAME_ID_DASH => Ok(Self::Dash(Box::new(DashGame::new(utc_day)))),
            GAME_ID_SLIDE => Ok(Self::Slide(Box::new(SlideGame::new(utc_day)))),
            GAME_ID_VIAL => Ok(Self::Vial(Box::new(VialGame::new(utc_day)))),
            GAME_ID_RAID => Ok(Self::Raid(Box::new(RaidGame::new(utc_day)))),
            GAME_ID_LODE => Ok(Self::Lode(Box::new(LodeGame::new(utc_day)))),
            GAME_ID_ROVER => Ok(Self::Rover(Box::new(RoverGame::new(utc_day)))),
            GAME_ID_HELI => Ok(Self::Heli(Box::new(HeliGame::new(utc_day)))),
            GAME_ID_LIFT => Ok(Self::Lift(Box::new(LiftGame::new(utc_day)))),
            GAME_ID_DIVE => Ok(Self::Dive(Box::new(DiveGame::new(utc_day)))),
            GAME_ID_DOME => Ok(Self::Dome(Box::new(DomeGame::new(utc_day)))),
            GAME_ID_FORT => Ok(Self::Fort(Box::new(FortGame::new(utc_day)))),
            GAME_ID_DISC => Ok(Self::Disc(Box::new(DiscGame::new(utc_day)))),
            GAME_ID_CHEF => Ok(Self::Chef(Box::new(ChefGame::new(utc_day)))),
            GAME_ID_SERVE => Ok(Self::Serve(Box::new(ServeGame::new(utc_day)))),
            GAME_ID_RALLY => Ok(Self::Rally(Box::new(RallyGame::new(utc_day)))),
            GAME_ID_PIPE => Ok(Self::Pipe(Box::new(PipeGame::new(utc_day)))),
            GAME_ID_SWEEP => Ok(Self::Sweep(Box::new(SweepGame::new(utc_day)))),
            GAME_ID_PUSH => Ok(Self::Push(Box::new(PushGame::new(utc_day)))),
            GAME_ID_FLIP => Ok(Self::Flip(Box::new(FlipGame::new(utc_day)))),
            GAME_ID_LOCK => Ok(Self::Lock(Box::new(LockGame::new(utc_day)))),
            GAME_ID_BEAM => Ok(Self::Beam(Box::new(BeamGame::new(utc_day)))),
            GAME_ID_SORT => Ok(Self::Sort(Box::new(SortGame::new(utc_day)))),
            GAME_ID_PEG => Ok(Self::Peg(Box::new(PegGame::new(utc_day)))),
            GAME_ID_PAIR => Ok(Self::Pair(Box::new(PairGame::new(utc_day)))),
            _ => Err(RC_INVALID_GAME),
        }
    }
}

/// Pure-Rust 3D WebGL2 engine dispatching all 4 Mandrh flagship games.
pub struct FlagshipEngine {
    game_id: u32,
    utc_day: u32,
    width: u32,
    height: u32,
    flags: u32,
    input: [u8; INPUT_BUF_LEN],
    cmd: Vec<u8>,
    audio: Vec<u8>,
    uploaded: bool,
    time_s: f32,
    cam_angle: f32,
    pulse: f32,
    xray: bool,
    game: GameState,
}

impl FlagshipEngine {
    /// Initializes one of the 4 flagship games (`1..=4`).
    pub fn new(
        game_id: u32,
        utc_day: u32,
        width: u32,
        height: u32,
        flags: u32,
    ) -> Result<Self, u32> {
        let game = GameState::from_id(game_id, utc_day)?;
        let mut input = [0u8; INPUT_BUF_LEN];
        input[1] = 255;
        Ok(Self {
            game_id,
            utc_day,
            width: width.max(320),
            height: height.max(180),
            flags,
            input,
            cmd: vec![0u8; CMD_BUF_CAP],
            audio: Vec::with_capacity(MAX_AUDIO_EVENTS),
            uploaded: false,
            time_s: 0.0,
            cam_angle: if game_id == GAME_ID_SUMMIT { 0.52 } else { 0.0 },
            pulse: 0.0,
            xray: false,
            game,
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
        self.input.fill(0);
        self.input[1] = 255;
        self.pulse = 0.0;
        self.time_s = 0.0;
        if let Ok(g) = GameState::from_id(self.game_id, self.utc_day) {
            self.game = g;
        }
    }

    /// Advances simulation by `dt_us` microseconds.
    pub fn tick(&mut self, dt_us: u32) -> u32 {
        self.audio.clear();
        let act = self.input[0];
        let direct_pad = self.input[1];
        let orbit = self.input[2];
        let opt = self.input[3];
        let held = self.input[4];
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
        if (act & IN_ACT_XRAY) != 0 {
            self.xray = !self.xray;
        }
        let dt = (dt_us.clamp(1_000, 50_000) as f32) * 1e-6;
        if orbit == 1 {
            self.cam_angle -= dt * 1.4;
        } else if orbit == 2 {
            self.cam_angle += dt * 1.4;
        }
        self.time_s += dt;
        self.pulse = (self.pulse - dt * 2.4).max(0.0);

        let inp = FrameInput {
            act,
            direct_pad,
            held,
            cvd: (opt & OPT_CVD_SAFE) != 0,
            dt,
        };
        match &mut self.game {
            GameState::Ridge(g) => g.tick(inp, &mut self.audio, &mut self.pulse),
            GameState::Vault(g) => g.tick(inp, &mut self.audio, &mut self.pulse),
            GameState::Breaker(g) => g.tick(inp, &mut self.audio, &mut self.pulse),
            GameState::Summit(g) => g.tick(inp, &mut self.audio, &mut self.pulse),
            GameState::Latch(g) => g.tick(inp, &mut self.audio, &mut self.pulse),
            GameState::Vector(g) => g.tick(inp, &mut self.audio, &mut self.pulse),
            GameState::Sentinel(g) => g.tick(inp, &mut self.audio, &mut self.pulse),
            GameState::Green(g) => g.tick(inp, &mut self.audio, &mut self.pulse),
            GameState::Cue(g) => g.tick(inp, &mut self.audio, &mut self.pulse),
            GameState::Bowl(g) => g.tick(inp, &mut self.audio, &mut self.pulse),
            GameState::Rink(g) => g.tick(inp, &mut self.audio, &mut self.pulse),
            GameState::Stack(g) => g.tick(inp, &mut self.audio, &mut self.pulse),
            GameState::Maze(g) => g.tick(inp, &mut self.audio, &mut self.pulse),
            GameState::Cycle(g) => g.tick(inp, &mut self.audio, &mut self.pulse),
            GameState::Roll(g) => g.tick(inp, &mut self.audio, &mut self.pulse),
            GameState::Cross(g) => g.tick(inp, &mut self.audio, &mut self.pulse),
            GameState::Tank(g) => g.tick(inp, &mut self.audio, &mut self.pulse),
            GameState::Hop(g) => g.tick(inp, &mut self.audio, &mut self.pulse),
            GameState::Invade(g) => g.tick(inp, &mut self.audio, &mut self.pulse),
            GameState::Bomber(g) => g.tick(inp, &mut self.audio, &mut self.pulse),
            GameState::Meteor(g) => g.tick(inp, &mut self.audio, &mut self.pulse),
            GameState::Missile(g) => g.tick(inp, &mut self.audio, &mut self.pulse),
            GameState::Lander(g) => g.tick(inp, &mut self.audio, &mut self.pulse),
            GameState::Viper(g) => g.tick(inp, &mut self.audio, &mut self.pulse),
            GameState::Vortex(g) => g.tick(inp, &mut self.audio, &mut self.pulse),
            GameState::Dig(g) => g.tick(inp, &mut self.audio, &mut self.pulse),
            GameState::Defend(g) => g.tick(inp, &mut self.audio, &mut self.pulse),
            GameState::Joust(g) => g.tick(inp, &mut self.audio, &mut self.pulse),
            GameState::Climb(g) => g.tick(inp, &mut self.audio, &mut self.pulse),
            GameState::Blitz(g) => g.tick(inp, &mut self.audio, &mut self.pulse),
            GameState::Slice(g) => g.tick(inp, &mut self.audio, &mut self.pulse),
            GameState::Burst(g) => g.tick(inp, &mut self.audio, &mut self.pulse),
            GameState::Dash(g) => g.tick(inp, &mut self.audio, &mut self.pulse),
            GameState::Slide(g) => g.tick(inp, &mut self.audio, &mut self.pulse),
            GameState::Vial(g) => g.tick(inp, &mut self.audio, &mut self.pulse),
            GameState::Raid(g) => g.tick(inp, &mut self.audio, &mut self.pulse),
            GameState::Lode(g) => g.tick(inp, &mut self.audio, &mut self.pulse),
            GameState::Rover(g) => g.tick(inp, &mut self.audio, &mut self.pulse),
            GameState::Heli(g) => g.tick(inp, &mut self.audio, &mut self.pulse),
            GameState::Lift(g) => g.tick(inp, &mut self.audio, &mut self.pulse),
            GameState::Dive(g) => g.tick(inp, &mut self.audio, &mut self.pulse),
            GameState::Dome(g) => g.tick(inp, &mut self.audio, &mut self.pulse),
            GameState::Fort(g) => g.tick(inp, &mut self.audio, &mut self.pulse),
            GameState::Disc(g) => g.tick(inp, &mut self.audio, &mut self.pulse),
            GameState::Chef(g) => g.tick(inp, &mut self.audio, &mut self.pulse),
            GameState::Serve(g) => g.tick(inp, &mut self.audio, &mut self.pulse),
            GameState::Rally(g) => g.tick(inp, &mut self.audio, &mut self.pulse),
            GameState::Pipe(g) => g.tick(inp, &mut self.audio, &mut self.pulse),
            GameState::Sweep(g) => g.tick(inp, &mut self.audio, &mut self.pulse),
            GameState::Push(g) => g.tick(inp, &mut self.audio, &mut self.pulse),
            GameState::Flip(g) => g.tick(inp, &mut self.audio, &mut self.pulse),
            GameState::Lock(g) => g.tick(inp, &mut self.audio, &mut self.pulse),
            GameState::Beam(g) => g.tick(inp, &mut self.audio, &mut self.pulse),
            GameState::Sort(g) => g.tick(inp, &mut self.audio, &mut self.pulse),
            GameState::Peg(g) => g.tick(inp, &mut self.audio, &mut self.pulse),
            GameState::Pair(g) => g.tick(inp, &mut self.audio, &mut self.pulse),
        }
        RC_OK
    }

    fn upload_assets(&mut self, cur: &mut usize) -> Result<(), u32> {
        let mut ctx = DrawCtx {
            cmd: &mut self.cmd,
            cur,
            xray: self.xray,
            cvd: false,
            reduced: false,
            width: self.width,
            height: self.height,
            time_s: self.time_s,
            cam_angle: self.cam_angle,
            pulse: self.pulse,
        };
        let vb = VERT_SRC.as_bytes();
        let fb = FRAG_SRC.as_bytes();
        ctx.push_bytes(&[CmdOp::UploadShaders as u8])?;
        ctx.push_bytes(&(vb.len() as u32).to_le_bytes())?;
        ctx.push_bytes(&(fb.len() as u32).to_le_bytes())?;
        ctx.push_bytes(vb)?;
        ctx.push_bytes(fb)?;
        for m in all_meshes() {
            ctx.push_bytes(&[CmdOp::UploadMesh as u8, m.id as u8])?;
            ctx.push_bytes(&((m.verts.len() / 6) as u16).to_le_bytes())?;
            ctx.push_bytes(&(m.tris.len() as u16).to_le_bytes())?;
            ctx.push_bytes(&(m.lines.len() as u16).to_le_bytes())?;
            for f in m.verts {
                ctx.push_f32(f)?;
            }
            for i in m.tris {
                ctx.push_bytes(&i.to_le_bytes())?;
            }
            for i in m.lines {
                ctx.push_bytes(&i.to_le_bytes())?;
            }
        }
        Ok(())
    }

    /// Serializes frame audio cues, draw commands, and uniform HUD JSON into `cmd`.
    pub fn render(&mut self) -> u32 {
        let audio_len = self.audio.len();
        let cmd_start = HEADER_SIZE + audio_len;
        let mut cur = cmd_start;
        if cmd_start >= self.cmd.len() {
            return RC_OVERFLOW;
        }
        self.cmd[HEADER_SIZE..cmd_start].copy_from_slice(&self.audio);

        if !self.uploaded {
            if self.upload_assets(&mut cur).is_err() {
                return RC_OVERFLOW;
            }
            self.uploaded = true;
        }
        let mut ctx = DrawCtx {
            cmd: &mut self.cmd,
            cur: &mut cur,
            xray: self.xray,
            cvd: (self.input[3] & OPT_CVD_SAFE) != 0,
            reduced: (self.flags & HDR_FLAG_REDUCED_MOTION) != 0,
            width: self.width,
            height: self.height,
            time_s: self.time_s,
            cam_angle: self.cam_angle,
            pulse: self.pulse,
        };
        let hud_res = match &self.game {
            GameState::Ridge(g) => g.render(&mut ctx),
            GameState::Vault(g) => g.render(&mut ctx),
            GameState::Breaker(g) => g.render(&mut ctx),
            GameState::Summit(g) => g.render(&mut ctx),
            GameState::Latch(g) => g.render(&mut ctx),
            GameState::Vector(g) => g.render(&mut ctx),
            GameState::Sentinel(g) => g.render(&mut ctx),
            GameState::Green(g) => g.render(&mut ctx),
            GameState::Cue(g) => g.render(&mut ctx),
            GameState::Bowl(g) => g.render(&mut ctx),
            GameState::Rink(g) => g.render(&mut ctx),
            GameState::Stack(g) => g.render(&mut ctx),
            GameState::Maze(g) => g.render(&mut ctx),
            GameState::Cycle(g) => g.render(&mut ctx),
            GameState::Roll(g) => g.render(&mut ctx),
            GameState::Cross(g) => g.render(&mut ctx),
            GameState::Tank(g) => g.render(&mut ctx),
            GameState::Hop(g) => g.render(&mut ctx),
            GameState::Invade(g) => g.render(&mut ctx),
            GameState::Bomber(g) => g.render(&mut ctx),
            GameState::Meteor(g) => g.render(&mut ctx),
            GameState::Missile(g) => g.render(&mut ctx),
            GameState::Lander(g) => g.render(&mut ctx),
            GameState::Viper(g) => g.render(&mut ctx),
            GameState::Vortex(g) => g.render(&mut ctx),
            GameState::Dig(g) => g.render(&mut ctx),
            GameState::Defend(g) => g.render(&mut ctx),
            GameState::Joust(g) => g.render(&mut ctx),
            GameState::Climb(g) => g.render(&mut ctx),
            GameState::Blitz(g) => g.render(&mut ctx),
            GameState::Slice(g) => g.render(&mut ctx),
            GameState::Burst(g) => g.render(&mut ctx),
            GameState::Dash(g) => g.render(&mut ctx),
            GameState::Slide(g) => g.render(&mut ctx),
            GameState::Vial(g) => g.render(&mut ctx),
            GameState::Raid(g) => g.render(&mut ctx),
            GameState::Lode(g) => g.render(&mut ctx),
            GameState::Rover(g) => g.render(&mut ctx),
            GameState::Heli(g) => g.render(&mut ctx),
            GameState::Lift(g) => g.render(&mut ctx),
            GameState::Dive(g) => g.render(&mut ctx),
            GameState::Dome(g) => g.render(&mut ctx),
            GameState::Fort(g) => g.render(&mut ctx),
            GameState::Disc(g) => g.render(&mut ctx),
            GameState::Chef(g) => g.render(&mut ctx),
            GameState::Serve(g) => g.render(&mut ctx),
            GameState::Rally(g) => g.render(&mut ctx),
            GameState::Pipe(g) => g.render(&mut ctx),
            GameState::Sweep(g) => g.render(&mut ctx),
            GameState::Push(g) => g.render(&mut ctx),
            GameState::Flip(g) => g.render(&mut ctx),
            GameState::Lock(g) => g.render(&mut ctx),
            GameState::Beam(g) => g.render(&mut ctx),
            GameState::Sort(g) => g.render(&mut ctx),
            GameState::Peg(g) => g.render(&mut ctx),
            GameState::Pair(g) => g.render(&mut ctx),
        };
        let hud = match hud_res {
            Ok(h) => h,
            Err(rc) => return rc,
        };
        let cmd_bytes = cur.saturating_sub(cmd_start);
        let esc = |s: &str| s.replace('"', "'").replace('\\', "/");
        let hud_json = format!(
            "{{\"m0\":\"{}\",\"m1\":\"{}\",\"m2\":\"{}\",\"m3\":\"{}\",\"m4\":\"{}\",\"m5\":\"{}\",\"m6\":\"{}\",\"grade\":\"{}\",\"caption\":\"{}\",\"won\":{},\"over\":{},\"summary\":\"{}\"}}",
            esc(&hud.m[0]),
            esc(&hud.m[1]),
            esc(&hud.m[2]),
            esc(&hud.m[3]),
            esc(&hud.m[4]),
            esc(&hud.m[5]),
            esc(&hud.m[6]),
            hud.grade,
            esc(&hud.caption),
            hud.won,
            hud.over,
            esc(&hud.summary),
        );
        let hb = hud_json.as_bytes();
        let hud_offset = cur;
        let end = match cur.checked_add(hb.len()) {
            Some(e) if e <= self.cmd.len() => e,
            _ => return RC_OVERFLOW,
        };
        self.cmd[cur..end].copy_from_slice(hb);

        let mut flags = self.flags & HDR_FLAG_REDUCED_MOTION;
        if self.xray {
            flags |= HDR_FLAG_XRAY;
        }
        if hud.overdrive {
            flags |= HDR_FLAG_OVERDRIVE;
        }
        if hud.over {
            flags |= HDR_FLAG_GAME_OVER;
        }
        if hud.won {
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
            hud_bytes: hb.len() as u32,
            _reserved: [0; 7],
        };
        self.cmd[..HEADER_SIZE].copy_from_slice(&hdr.to_le_bytes());
        RC_OK
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use protocol::{HELD_LEFT, HELD_SPACE, IN_BUILD_SPIRE, IN_OVERDRIVE, IN_UPGRADE};

    fn read_hud(eng: &FlagshipEngine) -> String {
        let off = u32::from_le_bytes([eng.cmd[28], eng.cmd[29], eng.cmd[30], eng.cmd[31]]) as usize;
        let len = u32::from_le_bytes([eng.cmd[32], eng.cmd[33], eng.cmd[34], eng.cmd[35]]) as usize;
        std::str::from_utf8(&eng.cmd[off..off + len])
            .unwrap_or("")
            .to_owned()
    }

    #[test]
    fn rejects_invalid_game_ids() {
        assert_eq!(
            FlagshipEngine::new(0, 20261227, 800, 450, 0).err(),
            Some(RC_INVALID_GAME)
        );
        assert_eq!(
            FlagshipEngine::new(57, 20261227, 800, 450, 0).err(),
            Some(RC_INVALID_GAME)
        );
    }

    #[test]
    fn all_ten_flagship_games_init_tick_render_and_restart() {
        for meta in FLAGSHIP_GAMES {
            let mut eng = match FlagshipEngine::new(meta.id, 20261227, 960, 540, 0) {
                Ok(e) => e,
                Err(rc) => panic!("{} init failed: {rc}", meta.slug),
            };
            eng.input[0] = IN_OVERDRIVE | IN_ACT_XRAY;
            eng.input[4] = HELD_LEFT | HELD_SPACE;
            assert_eq!(eng.tick(16_667), RC_OK);
            assert!(eng.xray);
            assert_eq!(eng.render(), RC_OK);
            let magic = u32::from_le_bytes([eng.cmd[0], eng.cmd[1], eng.cmd[2], eng.cmd[3]]);
            assert_eq!(magic, FLAGSHIP_MAGIC);
            let hud = read_hud(&eng);
            assert!(hud.contains("\"m0\":\""), "missing m0 in {hud}");
            assert!(hud.contains("\"grade\":\""), "missing grade in {hud}");
            assert!(hud.contains(meta.title), "missing title in {hud}");
            eng.input[3] = OPT_RESTART;
            assert_eq!(eng.tick(16_667), RC_OK);
            assert_eq!(eng.render(), RC_OK);
        }
    }

    #[test]
    fn summit_bastion_build_upgrade_and_overdrive() {
        let mut eng = match FlagshipEngine::new(GAME_ID_SUMMIT, 20261227, 960, 540, 0) {
            Ok(e) => e,
            Err(rc) => panic!("init failed: {rc}"),
        };
        eng.input[0] = IN_BUILD_SPIRE;
        assert_eq!(eng.tick(16_667), RC_OK);
        eng.input[0] = IN_UPGRADE;
        assert_eq!(eng.tick(16_667), RC_OK);
        if let GameState::Summit(s) = &eng.game {
            assert_eq!(s.pad_tier(1), Some(2));
        } else {
            panic!("wrong state");
        }
        eng.input[0] = IN_OVERDRIVE;
        assert_eq!(eng.tick(16_667), RC_OK);
        assert_eq!(eng.render(), RC_OK);
        let hud = read_hud(&eng);
        assert!(hud.contains("\"m4\":\"2\""));
        assert!(hud.contains("\"m6\":\"ACTIVE\""));
        eng.input[3] = OPT_RESTART;
        assert_eq!(eng.tick(16_667), RC_OK);
        if let GameState::Summit(s) = &eng.game {
            assert_eq!(s.budget(), 140);
        }
    }
}
