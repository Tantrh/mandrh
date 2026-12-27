//! Procedural 3D mesh builders for `mn-flagship` (`pos3 + normal3` interleaved).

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

fn build_ball(id: MeshId, r: f32) -> MeshData {
    let (mut v, mut t, mut l) = (Vec::new(), Vec::new(), Vec::new());
    let segs = 8usize;
    let rings = 4usize;
    for ri in 0..rings {
        let p0 = (ri as f32 / rings as f32 - 0.5) * core::f32::consts::PI;
        let p1 = ((ri + 1) as f32 / rings as f32 - 0.5) * core::f32::consts::PI;
        let (y0, r0) = (p0.sin() * r, p0.cos() * r);
        let (y1, r1) = (p1.sin() * r, p1.cos() * r);
        for si in 0..segs {
            let a0 = (si as f32 / segs as f32) * core::f32::consts::TAU;
            let a1 = ((si + 1) as f32 / segs as f32) * core::f32::consts::TAU;
            let p00 = [a0.cos() * r0, y0, a0.sin() * r0];
            let p10 = [a1.cos() * r0, y0, a1.sin() * r0];
            let p11 = [a1.cos() * r1, y1, a1.sin() * r1];
            let p01 = [a0.cos() * r1, y1, a0.sin() * r1];
            push_tri(&mut v, &mut t, &mut l, p00, p11, p10);
            push_tri(&mut v, &mut t, &mut l, p00, p01, p11);
        }
    }
    MeshData {
        id,
        verts: v,
        tris: t,
        lines: l,
    }
}

fn build_ring(id: MeshId, outer: f32, thick: f32) -> MeshData {
    let (mut v, mut t, mut l) = (Vec::new(), Vec::new(), Vec::new());
    let segs = 8usize;
    for i in 0..segs {
        let a = (i as f32 / segs as f32) * core::f32::consts::TAU;
        let b = ((i + 1) as f32 / segs as f32) * core::f32::consts::TAU;
        let (c0, s0) = (a.cos(), a.sin());
        let (c1, s1) = (b.cos(), b.sin());
        let inner = outer - thick;
        push_face(
            &mut v,
            &mut t,
            &mut l,
            [
                [c0 * inner, s0 * inner, thick * 0.5],
                [c0 * outer, s0 * outer, thick * 0.5],
                [c1 * outer, s1 * outer, thick * 0.5],
                [c1 * inner, s1 * inner, thick * 0.5],
            ],
            [0.0, 0.0, 1.0],
        );
        push_face(
            &mut v,
            &mut t,
            &mut l,
            [
                [c1 * inner, s1 * inner, -thick * 0.5],
                [c1 * outer, s1 * outer, -thick * 0.5],
                [c0 * outer, s0 * outer, -thick * 0.5],
                [c0 * inner, s0 * inner, -thick * 0.5],
            ],
            [0.0, 0.0, -1.0],
        );
        push_face(
            &mut v,
            &mut t,
            &mut l,
            [
                [c0 * outer, s0 * outer, thick * 0.5],
                [c0 * outer, s0 * outer, -thick * 0.5],
                [c1 * outer, s1 * outer, -thick * 0.5],
                [c1 * outer, s1 * outer, thick * 0.5],
            ],
            normalize([(c0 + c1) * 0.5, (s0 + s1) * 0.5, 0.0]),
        );
    }
    MeshData {
        id,
        verts: v,
        tris: t,
        lines: l,
    }
}

/// Returns all 12 procedural meshes uploaded once per WebGL2 session.
pub fn all_meshes() -> [MeshData; 12] {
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

    // Flipper paddle anchored at pivot (x = 0) extending along +X.
    let (mut fv, mut ft, mut fl) = (Vec::new(), Vec::new(), Vec::new());
    push_box(
        &mut fv,
        &mut ft,
        &mut fl,
        [0.85, 0.16, 0.0],
        [0.85, 0.16, 0.16],
    );
    push_box(
        &mut fv,
        &mut ft,
        &mut fl,
        [0.12, 0.22, 0.0],
        [0.24, 0.22, 0.24],
    );

    // Swept-wing 3D craft chassis pointing along -Z.
    let (mut kv, mut kt, mut kl) = (Vec::new(), Vec::new(), Vec::new());
    push_box(
        &mut kv,
        &mut kt,
        &mut kl,
        [0.0, 0.18, 0.0],
        [0.28, 0.14, 0.72],
    );
    push_box(
        &mut kv,
        &mut kt,
        &mut kl,
        [0.0, 0.34, -0.08],
        [0.18, 0.10, 0.34],
    );
    push_box(
        &mut kv,
        &mut kt,
        &mut kl,
        [-0.56, 0.14, 0.24],
        [0.34, 0.06, 0.30],
    );
    push_box(
        &mut kv,
        &mut kt,
        &mut kl,
        [0.56, 0.14, 0.24],
        [0.34, 0.06, 0.30],
    );
    push_box(
        &mut kv,
        &mut kt,
        &mut kl,
        [-0.22, 0.14, 0.76],
        [0.10, 0.10, 0.14],
    );
    push_box(
        &mut kv,
        &mut kt,
        &mut kl,
        [0.22, 0.14, 0.76],
        [0.10, 0.10, 0.14],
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
        build_ball(MeshId::Ball, 0.30),
        MeshData {
            id: MeshId::Flipper,
            verts: fv,
            tris: ft,
            lines: fl,
        },
        MeshData {
            id: MeshId::Craft,
            verts: kv,
            tris: kt,
            lines: kl,
        },
        build_ring(MeshId::Ring, 1.0, 0.18),
    ]
}
