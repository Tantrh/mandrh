//! Procedural 3D mesh builders for `Summit Bastion` (`pos3 + normal3` interleaved).

use crate::math::normalize;
use crate::protocol::MeshId;

/// Interleaved vertex (`[px, py, pz, nx, ny, nz]`) and triangle/line index buffers.
pub struct MeshData {
    pub id: MeshId,
    pub verts: Vec<f32>,
    pub tris: Vec<u16>,
    pub lines: Vec<u16>,
}

fn push_face(
    verts: &mut Vec<f32>,
    tris: &mut Vec<u16>,
    lines: &mut Vec<u16>,
    pts: [[f32; 3]; 4],
    n: [f32; 3],
) {
    let base = (verts.len() / 6) as u16;
    for p in pts {
        verts.extend_from_slice(&[p[0], p[1], p[2], n[0], n[1], n[2]]);
    }
    tris.extend_from_slice(&[base, base + 1, base + 2, base, base + 2, base + 3]);
    lines.extend_from_slice(&[
        base,
        base + 1,
        base + 1,
        base + 2,
        base + 2,
        base + 3,
        base + 3,
        base,
    ]);
}

fn push_box(
    verts: &mut Vec<f32>,
    tris: &mut Vec<u16>,
    lines: &mut Vec<u16>,
    center: [f32; 3],
    half: [f32; 3],
) {
    let [cx, cy, cz] = center;
    let [hx, hy, hz] = half;
    push_face(
        verts,
        tris,
        lines,
        [
            [cx - hx, cy - hy, cz + hz],
            [cx + hx, cy - hy, cz + hz],
            [cx + hx, cy + hy, cz + hz],
            [cx - hx, cy + hy, cz + hz],
        ],
        [0.0, 0.0, 1.0],
    );
    push_face(
        verts,
        tris,
        lines,
        [
            [cx + hx, cy - hy, cz - hz],
            [cx - hx, cy - hy, cz - hz],
            [cx - hx, cy + hy, cz - hz],
            [cx + hx, cy + hy, cz - hz],
        ],
        [0.0, 0.0, -1.0],
    );
    push_face(
        verts,
        tris,
        lines,
        [
            [cx - hx, cy - hy, cz - hz],
            [cx - hx, cy - hy, cz + hz],
            [cx - hx, cy + hy, cz + hz],
            [cx - hx, cy + hy, cz - hz],
        ],
        [-1.0, 0.0, 0.0],
    );
    push_face(
        verts,
        tris,
        lines,
        [
            [cx + hx, cy - hy, cz + hz],
            [cx + hx, cy - hy, cz - hz],
            [cx + hx, cy + hy, cz - hz],
            [cx + hx, cy + hy, cz + hz],
        ],
        [1.0, 0.0, 0.0],
    );
    push_face(
        verts,
        tris,
        lines,
        [
            [cx - hx, cy + hy, cz + hz],
            [cx + hx, cy + hy, cz + hz],
            [cx + hx, cy + hy, cz - hz],
            [cx - hx, cy + hy, cz - hz],
        ],
        [0.0, 1.0, 0.0],
    );
    push_face(
        verts,
        tris,
        lines,
        [
            [cx - hx, cy - hy, cz - hz],
            [cx + hx, cy - hy, cz - hz],
            [cx + hx, cy - hy, cz + hz],
            [cx - hx, cy - hy, cz + hz],
        ],
        [0.0, -1.0, 0.0],
    );
}

fn push_tri(
    verts: &mut Vec<f32>,
    tris: &mut Vec<u16>,
    lines: &mut Vec<u16>,
    a: [f32; 3],
    b: [f32; 3],
    c: [f32; 3],
) {
    let ab = [b[0] - a[0], b[1] - a[1], b[2] - a[2]];
    let ac = [c[0] - a[0], c[1] - a[1], c[2] - a[2]];
    let n = normalize([
        ab[1] * ac[2] - ab[2] * ac[1],
        ab[2] * ac[0] - ab[0] * ac[2],
        ab[0] * ac[1] - ab[1] * ac[0],
    ]);
    let base = (verts.len() / 6) as u16;
    for p in [a, b, c] {
        verts.extend_from_slice(&[p[0], p[1], p[2], n[0], n[1], n[2]]);
    }
    tris.extend_from_slice(&[base, base + 1, base + 2]);
    lines.extend_from_slice(&[base, base + 1, base + 1, base + 2, base + 2, base]);
}

fn build_octa(id: MeshId, r: f32, h: f32) -> MeshData {
    let (mut v, mut t, mut l) = (Vec::new(), Vec::new(), Vec::new());
    let top = [0.0, h, 0.0];
    let bot = [0.0, -h * 0.4, 0.0];
    let ring = [[r, 0.0, 0.0], [0.0, 0.0, r], [-r, 0.0, 0.0], [0.0, 0.0, -r]];
    for i in 0..4 {
        let a = ring[i];
        let b = ring[(i + 1) % 4];
        push_tri(&mut v, &mut t, &mut l, top, b, a);
        push_tri(&mut v, &mut t, &mut l, bot, a, b);
    }
    MeshData {
        id,
        verts: v,
        tris: t,
        lines: l,
    }
}

/// Returns all 8 procedural meshes uploaded once per WebGL2 session.
pub fn all_meshes() -> [MeshData; 8] {
    let (mut tv, mut tt, mut tl) = (Vec::new(), Vec::new(), Vec::new());
    push_box(
        &mut tv,
        &mut tt,
        &mut tl,
        [0.0, 0.0, 0.0],
        [0.48, 0.10, 0.48],
    );

    // Terraced Ring-0 Core pyramid.
    let (mut cv, mut ct, mut cl) = (Vec::new(), Vec::new(), Vec::new());
    push_box(
        &mut cv,
        &mut ct,
        &mut cl,
        [0.0, 0.25, 0.0],
        [0.92, 0.25, 0.92],
    );
    push_box(
        &mut cv,
        &mut ct,
        &mut cl,
        [0.0, 0.72, 0.0],
        [0.62, 0.26, 0.62],
    );
    push_box(
        &mut cv,
        &mut ct,
        &mut cl,
        [0.0, 1.22, 0.0],
        [0.30, 0.30, 0.30],
    );

    // Turret 1: PCR-11 Lock pillar.
    let (mut p1v, mut p1t, mut p1l) = (Vec::new(), Vec::new(), Vec::new());
    push_box(
        &mut p1v,
        &mut p1t,
        &mut p1l,
        [0.0, 0.20, 0.0],
        [0.40, 0.20, 0.40],
    );
    push_box(
        &mut p1v,
        &mut p1t,
        &mut p1l,
        [0.0, 0.62, 0.0],
        [0.22, 0.34, 0.22],
    );

    // Turret 2: BLAKE3 Spire.
    let (mut p2v, mut p2t, mut p2l) = (Vec::new(), Vec::new(), Vec::new());
    push_box(
        &mut p2v,
        &mut p2t,
        &mut p2l,
        [0.0, 0.22, 0.0],
        [0.38, 0.22, 0.38],
    );
    let top = [0.0, 1.38, 0.0];
    let ring = [
        [0.24, 0.44, 0.0],
        [0.0, 0.44, 0.24],
        [-0.24, 0.44, 0.0],
        [0.0, 0.44, -0.24],
    ];
    for i in 0..4 {
        push_tri(
            &mut p2v,
            &mut p2t,
            &mut p2l,
            top,
            ring[(i + 1) % 4],
            ring[i],
        );
    }

    // Turret 3: IOMMU Rail battery.
    let (mut p3v, mut p3t, mut p3l) = (Vec::new(), Vec::new(), Vec::new());
    push_box(
        &mut p3v,
        &mut p3t,
        &mut p3l,
        [0.0, 0.24, 0.0],
        [0.44, 0.24, 0.44],
    );
    push_box(
        &mut p3v,
        &mut p3t,
        &mut p3l,
        [-0.14, 0.72, 0.20],
        [0.10, 0.12, 0.56],
    );
    push_box(
        &mut p3v,
        &mut p3t,
        &mut p3l,
        [0.14, 0.72, 0.20],
        [0.10, 0.12, 0.56],
    );

    // Unit beam lance stretched between turret and target along +Z.
    let (mut bv, mut bt, mut bl) = (Vec::new(), Vec::new(), Vec::new());
    push_box(
        &mut bv,
        &mut bt,
        &mut bl,
        [0.0, 0.0, 0.5],
        [0.06, 0.06, 0.5],
    );

    // Siege Monolith boss.
    let (mut mv, mut mt, mut ml) = (Vec::new(), Vec::new(), Vec::new());
    push_box(
        &mut mv,
        &mut mt,
        &mut ml,
        [0.0, 0.90, 0.0],
        [0.68, 0.90, 0.68],
    );
    push_box(
        &mut mv,
        &mut mt,
        &mut ml,
        [0.0, 1.95, 0.0],
        [0.42, 0.25, 0.42],
    );

    [
        MeshData {
            id: MeshId::Tile,
            verts: tv,
            tris: tt,
            lines: tl,
        },
        MeshData {
            id: MeshId::Core,
            verts: cv,
            tris: ct,
            lines: cl,
        },
        MeshData {
            id: MeshId::TurretPcr,
            verts: p1v,
            tris: p1t,
            lines: p1l,
        },
        MeshData {
            id: MeshId::TurretSpire,
            verts: p2v,
            tris: p2t,
            lines: p2l,
        },
        MeshData {
            id: MeshId::TurretRail,
            verts: p3v,
            tris: p3t,
            lines: p3l,
        },
        build_octa(MeshId::Enemy, 0.36, 0.65),
        MeshData {
            id: MeshId::Beam,
            verts: bv,
            tris: bt,
            lines: bl,
        },
        MeshData {
            id: MeshId::Boss,
            verts: mv,
            tris: mt,
            lines: ml,
        },
    ]
}
