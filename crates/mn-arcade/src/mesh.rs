//! Procedural 3D mesh builders (`pos3 + normal3` interleaved, triangle + wireframe indices).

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

fn build_box(id: MeshId, hx: f32, hy: f32, hz: f32) -> MeshData {
    let (mut v, mut t, mut l) = (Vec::new(), Vec::new(), Vec::new());
    push_face(
        &mut v,
        &mut t,
        &mut l,
        [[-hx, -hy, hz], [hx, -hy, hz], [hx, hy, hz], [-hx, hy, hz]],
        [0.0, 0.0, 1.0],
    );
    push_face(
        &mut v,
        &mut t,
        &mut l,
        [
            [hx, -hy, -hz],
            [-hx, -hy, -hz],
            [-hx, hy, -hz],
            [hx, hy, -hz],
        ],
        [0.0, 0.0, -1.0],
    );
    push_face(
        &mut v,
        &mut t,
        &mut l,
        [
            [-hx, -hy, -hz],
            [-hx, -hy, hz],
            [-hx, hy, hz],
            [-hx, hy, -hz],
        ],
        [-1.0, 0.0, 0.0],
    );
    push_face(
        &mut v,
        &mut t,
        &mut l,
        [[hx, -hy, hz], [hx, -hy, -hz], [hx, hy, -hz], [hx, hy, hz]],
        [1.0, 0.0, 0.0],
    );
    push_face(
        &mut v,
        &mut t,
        &mut l,
        [[-hx, hy, hz], [hx, hy, hz], [hx, hy, -hz], [-hx, hy, -hz]],
        [0.0, 1.0, 0.0],
    );
    push_face(
        &mut v,
        &mut t,
        &mut l,
        [
            [-hx, -hy, -hz],
            [hx, -hy, -hz],
            [hx, -hy, hz],
            [-hx, -hy, hz],
        ],
        [0.0, -1.0, 0.0],
    );
    MeshData {
        id,
        verts: v,
        tris: t,
        lines: l,
    }
}

fn build_octa(id: MeshId, r: f32, h: f32) -> MeshData {
    let (mut v, mut t, mut l) = (Vec::new(), Vec::new(), Vec::new());
    let top = [0.0, h, 0.0];
    let bot = [0.0, -h, 0.0];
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

fn build_spike() -> MeshData {
    let (mut v, mut t, mut l) = (Vec::new(), Vec::new(), Vec::new());
    let top = [0.0, 0.9, 0.0];
    let ring = [
        [0.45, -0.5, 0.0],
        [0.0, -0.5, 0.45],
        [-0.45, -0.5, 0.0],
        [0.0, -0.5, -0.45],
    ];
    for i in 0..4 {
        let a = ring[i];
        let b = ring[(i + 1) % 4];
        push_tri(&mut v, &mut t, &mut l, top, b, a);
        push_tri(&mut v, &mut t, &mut l, [0.0, -0.5, 0.0], a, b);
    }
    MeshData {
        id: MeshId::Spike,
        verts: v,
        tris: t,
        lines: l,
    }
}

fn build_ring() -> MeshData {
    let (mut v, mut t, mut l) = (Vec::new(), Vec::new(), Vec::new());
    let segs = 16usize;
    let outer = 0.88f32;
    let inner = 0.62f32;
    for i in 0..segs {
        let a0 = (i as f32 / segs as f32) * core::f32::consts::TAU;
        let a1 = ((i + 1) as f32 / segs as f32) * core::f32::consts::TAU;
        let (s0, c0) = (a0.sin(), a0.cos());
        let (s1, c1) = (a1.sin(), a1.cos());
        push_face(
            &mut v,
            &mut t,
            &mut l,
            [
                [c0 * inner, 0.08, s0 * inner],
                [c0 * outer, 0.08, s0 * outer],
                [c1 * outer, 0.08, s1 * outer],
                [c1 * inner, 0.08, s1 * inner],
            ],
            [0.0, 1.0, 0.0],
        );
    }
    MeshData {
        id: MeshId::Ring,
        verts: v,
        tris: t,
        lines: l,
    }
}

/// Returns all 6 procedural meshes uploaded once per WebGL2 session.
pub fn all_meshes() -> [MeshData; 6] {
    [
        build_box(MeshId::Cube, 0.55, 0.55, 0.55),
        build_octa(MeshId::Octa, 0.65, 0.72),
        build_spike(),
        build_ring(),
        build_box(MeshId::Runway, 1.0, 0.06, 1.0),
        build_box(MeshId::Monolith, 1.45, 1.8, 0.7),
    ]
}
