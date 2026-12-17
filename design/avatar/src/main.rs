//! Network-heart avatar: a mirror-symmetric heart outline around a scrambled
//! 3D mesh, with seven keyholed nodes.
//!
//! Usage: `cargo run --release -- [seed] > avatar.svg`
//! Without a seed one is picked from the clock; the seed used is written to
//! stderr and into the SVG.

mod pyrandom;

use std::collections::BTreeSet;
use std::f64::consts::PI;
use std::io::{self, Write as _};

use pyrandom::PyRandom;

/// Half of the heart outline (right side, notch to tip) as two cubic Béziers,
/// fitted to the reference emoji-style heart. Units: x 0..28.6 outward,
/// y 0..53 downward; `heart` scales and flips them.
const HALF: [[(f64, f64); 4]; 2] = [
    [(0.0, 7.03), (8.31, -5.93), (28.62, -1.10), (28.62, 18.56)],
    [(28.62, 18.56), (28.62, 35.25), (4.66, 50.40), (0.0, 53.0)],
];
/// Nodes on the outline.
const N_RIM: usize = N_RIM_U32 as usize;
const N_RIM_U32: u32 = 22;
/// Nodes inside the heart.
const N_IN: usize = 14;
/// Interior depth, in heart units either side of the outline plane.
const DEPTH: f64 = 6.0;
/// Camera distance: lower means stronger perspective.
const CAM: f64 = 45.0;
/// Heart units to pixels.
const SCALE: f64 = 10.6;
/// Mirrored keyhole pairs on the outline.
const RIM_KEY_PAIRS: usize = 2;
/// Loose keyholes inside (pairs * 2 + this = 7).
const IN_KEYS: usize = 3;
/// Keyhole node radius at mid depth, pixels.
const KEY_R: f64 = 20.0;
/// Plain node radius at mid depth, pixels.
const NODE_R: f64 = 9.0;
/// Minimum distance between keyholes, pixels.
const MIN_GAP: f64 = 48.0;
/// Links from each interior node to its nearest neighbours.
const NEAR: usize = 4;
/// Links from each interior node to random partners.
const FAR: usize = 2;
/// Links from each outline node into the interior.
const ANCHOR: usize = 2;
/// Samples along the heart curve.
const CURVE_SAMPLES: u32 = 4000;

type P3 = (f64, f64, f64);

fn dist2(a: (f64, f64), b: (f64, f64)) -> f64 {
    (a.0 - b.0).hypot(a.1 - b.1)
}

fn dist3(a: P3, b: P3) -> f64 {
    ((a.0 - b.0).powi(2) + (a.1 - b.1).powi(2) + (a.2 - b.2).powi(2)).sqrt()
}

fn bezier(pts: &[(f64, f64); 4], u: f64) -> (f64, f64) {
    let v = 1.0 - u;
    let weights = [v * v * v, 3.0 * v * v * u, 3.0 * v * u * u, u * u * u];
    weights
        .iter()
        .zip(pts)
        .fold((0.0, 0.0), |acc, (w, p)| (acc.0 + w * p.0, acc.1 + w * p.1))
}

/// Heart outline for t in 0..2π: from the top notch down the right side to
/// the tip, then up the mirrored left side. Half-width 16, y up.
fn heart(t: f64) -> (f64, f64) {
    let frac = t / (2.0 * PI);
    let (along, side) = if frac <= 0.5 {
        (2.0 * frac, 1.0)
    } else {
        (2.0 * (1.0 - frac), -1.0)
    };
    let pt = if along < 0.5 {
        bezier(&HALF[0], 2.0 * along)
    } else {
        bezier(&HALF[1], 2.0 * along - 1.0)
    };
    let scale = 16.0 / 28.62;
    (side * scale * pt.0, 9.3 - scale * pt.1)
}

fn inside(curve: &[(f64, f64)], x: f64, y: f64) -> bool {
    let mut c = false;
    for w in curve.windows(2) {
        let ((x1, y1), (x2, y2)) = (w[0], w[1]);
        if (y1 > y) != (y2 > y) && x < x1 + (y - y1) * (x2 - x1) / (y2 - y1) {
            c = !c;
        }
    }
    c
}

fn f1(v: f64) -> String {
    format!("{v:.1}")
}

/// Undirected links, stored as (lower index, higher index).
type Edges = BTreeSet<(usize, usize)>;

fn link(edges: &mut Edges, a: usize, b: usize) {
    if a != b {
        edges.insert((a.min(b), a.max(b)));
    }
}

/// Samples the heart curve; arc-length table alongside.
fn heart_curve() -> (Vec<(f64, f64)>, Vec<f64>) {
    let curve: Vec<(f64, f64)> = (0..=CURVE_SAMPLES)
        .map(|i| heart(2.0 * PI * f64::from(i) / f64::from(CURVE_SAMPLES)))
        .collect();
    let mut cum = vec![0.0];
    for w in curve.windows(2) {
        cum.push(cum[cum.len() - 1] + dist2(w[0], w[1]));
    }
    (curve, cum)
}

/// 3D nodes (outline first, then interior), all links, and the outline links.
fn mesh(rng: &mut PyRandom) -> (Vec<P3>, Edges, Edges) {
    let (curve, cum) = heart_curve();
    let total = cum[cum.len() - 1];

    // Outline: evenly spaced by arc length, so mirror symmetric.
    let mut verts: Vec<P3> = Vec::new();
    let mut cur = 0;
    for i in 0..N_RIM_U32 {
        let target = total * f64::from(i) / f64::from(N_RIM_U32);
        while cum[cur] < target {
            cur += 1;
        }
        verts.push((curve[cur].0, curve[cur].1, 0.0));
    }

    // Interior: random points in a puffed heart volume.
    let mut inn: Vec<P3> = Vec::new();
    while inn.len() < N_IN {
        let x = rng.uniform(-14.0, 14.0);
        let y = rng.uniform(-17.0, 12.0);
        if !inside(&curve, x / 0.85, y / 0.85) {
            continue;
        }
        // Thicker in the middle, thin toward the outline.
        let edge = curve
            .iter()
            .step_by(40)
            .map(|&c| dist2((x, y), c))
            .fold(f64::INFINITY, f64::min);
        let z = rng.uniform(-1.0, 1.0) * DEPTH * (edge / 6.0).min(1.0);
        let p = (x, y, z);
        if inn.iter().all(|&other| dist3(p, other) > 4.5) {
            inn.push(p);
        }
    }
    verts.extend(inn);

    let interior: Vec<usize> = (N_RIM..N_RIM + N_IN).collect();
    let mut outline = Edges::new();
    for i in 0..N_RIM {
        link(&mut outline, i, (i + 1) % N_RIM);
    }
    let mut edges = outline.clone();
    let nearest = |i: usize| {
        let mut by = interior.clone();
        by.sort_by(|&a, &b| dist3(verts[i], verts[a]).total_cmp(&dist3(verts[i], verts[b])));
        by
    };
    for &i in &interior {
        // Tangled interior.
        for &k in &nearest(i)[1..=NEAR] {
            link(&mut edges, i, k);
        }
        for _ in 0..FAR {
            link(&mut edges, i, rng.choice(&interior));
        }
    }
    for i in 0..N_RIM {
        // Outline anchors into the tangle.
        for &k in &nearest(i)[..ANCHOR] {
            link(&mut edges, i, k);
        }
    }
    (verts, edges, outline)
}

/// Everything the SVG needs: projected nodes and how to draw them.
struct Layout {
    /// Pixel position and perspective factor of each node.
    pts: Vec<[f64; 3]>,
    /// Smallest and largest perspective factor.
    depth: (f64, f64),
    edges: Edges,
    outline: Edges,
    keys: BTreeSet<usize>,
    /// Drawn radius of each node.
    rad: Vec<f64>,
}

impl Layout {
    /// 0 for the farthest node, 1 for the nearest.
    fn near(&self, f: f64) -> f64 {
        (f - self.depth.0) / (self.depth.1 - self.depth.0)
    }
}

/// Straight-on perspective projection to pixels: [x, y, scale factor].
fn project(verts: &[P3]) -> Vec<[f64; 3]> {
    let mut pts: Vec<[f64; 3]> = verts
        .iter()
        .map(|&(x, y, z)| {
            let f = CAM / (CAM - z);
            [x * f, -y * f, f]
        })
        .collect();
    let ymin = pts.iter().map(|p| p[1]).fold(f64::INFINITY, f64::min);
    let ymax = pts.iter().map(|p| p[1]).fold(f64::NEG_INFINITY, f64::max);
    let cy = f64::midpoint(ymin, ymax);
    for p in &mut pts {
        p[0] = 256.0 + p[0] * SCALE;
        p[1] = 256.0 + (p[1] - cy) * SCALE;
    }
    pts
}

/// Keyholes: mirrored pairs on the outline, loose ones inside.
fn pick_keys(rng: &mut PyRandom, pts: &[[f64; 3]]) -> BTreeSet<usize> {
    let xy = |i: usize| (pts[i][0], pts[i][1]);
    let mirror = |i: usize| (N_RIM - i) % N_RIM;
    let mut keys: Vec<usize> = Vec::new();
    let mut cands: Vec<usize> = (1..N_RIM / 2).collect();
    rng.shuffle(&mut cands);
    for i in cands {
        if keys.len() == 2 * RIM_KEY_PAIRS {
            break;
        }
        if [i, mirror(i)]
            .iter()
            .all(|&a| keys.iter().all(|&k| dist2(xy(a), xy(k)) >= MIN_GAP))
        {
            keys.extend([i, mirror(i)]);
        }
    }
    let mut cands: Vec<usize> = (N_RIM..N_RIM + N_IN).collect();
    rng.shuffle(&mut cands);
    for i in cands {
        if keys.len() == 2 * RIM_KEY_PAIRS + IN_KEYS {
            break;
        }
        if keys.iter().all(|&k| dist2(xy(i), xy(k)) >= MIN_GAP) {
            keys.push(i);
        }
    }
    keys.into_iter().collect()
}

/// Pushes interior nodes off anything they overlap; the outline never moves.
fn relax(pts: &mut [[f64; 3]], rad: &[f64]) {
    for _ in 0..300 {
        let mut moved = false;
        for i in N_RIM..N_RIM + N_IN {
            for other in 0..pts.len() {
                if other == i {
                    continue;
                }
                let (dx, dy) = (pts[i][0] - pts[other][0], pts[i][1] - pts[other][1]);
                let d = dx.hypot(dy);
                let d = if d == 0.0 { 0.01 } else { d };
                let need = rad[i] + rad[other] + 8.0;
                if d < need {
                    let share = if other < N_RIM { 1.0 } else { 0.5 };
                    pts[i][0] += dx / d * (need - d) * share + 0.05;
                    pts[i][1] += dy / d * (need - d) * share;
                    moved = true;
                }
            }
        }
        if !moved {
            break;
        }
    }
}

/// Lays out the avatar for `seed`.
fn layout(seed: u64) -> Layout {
    let mut rng = PyRandom::new(seed);
    let (verts, edges, outline) = mesh(&mut rng);
    let mut pts = project(&verts);
    let fmin = pts.iter().map(|p| p[2]).fold(f64::INFINITY, f64::min);
    let fmax = pts.iter().map(|p| p[2]).fold(f64::NEG_INFINITY, f64::max);
    let keys = pick_keys(&mut rng, &pts);
    let mut lay = Layout {
        pts: Vec::new(),
        depth: (fmin, fmax),
        edges,
        outline,
        keys,
        rad: Vec::new(),
    };
    lay.rad = (0..pts.len())
        .map(|i| {
            let base = if lay.keys.contains(&i) { KEY_R } else { NODE_R };
            base * (0.55 + 0.75 * lay.near(pts[i][2]))
        })
        .collect();
    relax(&mut pts, &lay.rad);
    lay.pts = pts;
    lay
}

/// Colours for one avatar style.
struct Style {
    /// Fill inside the heart outline.
    fill: &'static str,
    fill_opacity: f64,
    /// Outline links and nodes.
    ink: &'static str,
    /// Interior links.
    link: &'static str,
    /// iOS 1.0 app-icon tile: glossy rounded square behind a white heart.
    tile: bool,
    /// Crop the canvas to the heart (for a logo), instead of 512 × 512.
    crop: bool,
}

const FLAT: Style = Style {
    fill: "#ffd6dc",
    fill_opacity: 0.55,
    ink: "url(#r)",
    link: "#d8364c",
    tile: false,
    crop: false,
};

/// Logo border width, in canvas units.
const BORDER: f64 = 56.0;

const LOGO: Style = Style {
    fill: "url(#r)",
    fill_opacity: 1.0,
    ink: "#fff",
    link: "#fff",
    tile: false,
    crop: true,
};

const IOS: Style = Style {
    fill: "#fff",
    fill_opacity: 0.16,
    ink: "#fff",
    link: "#fff",
    tile: true,
    crop: false,
};

/// iOS tile: background and gloss gradients, rounded-square clip.
const TILE_DEFS: &str = concat!(
    r#"<linearGradient id="bg" x1="0" y1="0" x2="0" y2="1">"#,
    r##"<stop offset="0" stop-color="#ff6b7d"/><stop offset="0.5" stop-color="#e0283f"/>"##,
    r##"<stop offset="1" stop-color="#8e0e22"/></linearGradient>"##,
    r#"<linearGradient id="gl" x1="0" y1="0" x2="0" y2="1">"#,
    r##"<stop offset="0" stop-color="#fff" stop-opacity="0.42"/>"##,
    r##"<stop offset="1" stop-color="#fff" stop-opacity="0.04"/></linearGradient>"##,
    r#"<clipPath id="tl"><rect x="16" y="16" width="480" height="480" rx="84"/></clipPath>"#
);
/// iOS tile: background, then the heart group, scaled up to fill the tile.
const TILE_START: &str = concat!(
    r#"<g clip-path="url(#tl)"><rect x="16" y="16" width="480" height="480" fill="url(#bg)"/>"#,
    r#"<g transform="translate(256 262) scale(1.15) translate(-256 -256)">"#
);
/// iOS tile: close the heart group, curved gloss over the top half, rim.
const TILE_END: &str = concat!(
    "</g>",
    r#"<path d="M16 16 H496 V230 Q256 300 16 230 Z" fill="url(#gl)"/></g>"#,
    r##"<rect x="17" y="17" width="478" height="478" rx="83" fill="none" "##,
    r##"stroke="#5a0614" stroke-opacity="0.35" stroke-width="2"/>"##
);

/// Polygon through the outline nodes, filled with the style's heart colour.
fn rim_fill(pts: &[[f64; 3]], st: &Style) -> String {
    let rim: Vec<String> = pts[..N_RIM]
        .iter()
        .map(|p| format!("{},{}", f1(p[0]), f1(p[1])))
        .collect();
    // A logo gets a wide border in the fill colour, so the rim nodes sit
    // inside a solid silhouette instead of poking past it.
    let border = if st.crop {
        format!(
            r#" stroke="{}" stroke-width="{BORDER}" stroke-linejoin="round""#,
            st.fill
        )
    } else {
        String::new()
    };
    format!(
        r#"<polygon points="{}" fill="{}" fill-opacity="{:.2}"{border}/>"#,
        rim.join(" "),
        st.fill,
        st.fill_opacity
    )
}

/// Opening `<svg>` tag: the full canvas, or cropped tight around the heart.
fn svg_open(lay: &Layout, st: &Style) -> String {
    if !st.crop {
        return r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512" width="512" height="512">"#.to_owned();
    }
    let (mut x0, mut y0, mut x1, mut y1) = (f64::MAX, f64::MAX, f64::MIN, f64::MIN);
    // Rim nodes reach at least half the border out; others their own radius.
    for (i, (p, r)) in lay.pts.iter().zip(&lay.rad).enumerate() {
        let r = if i < N_RIM { r.max(BORDER / 2.0) } else { *r };
        x0 = x0.min(p[0] - r);
        y0 = y0.min(p[1] - r);
        x1 = x1.max(p[0] + r);
        y1 = y1.max(p[1] + r);
    }
    let pad = 2.0;
    let (w, h) = (x1 - x0 + 2.0 * pad, y1 - y0 + 2.0 * pad);
    format!(
        r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="{} {} {} {}" width="{}" height="{}">"#,
        f1(x0 - pad),
        f1(y0 - pad),
        f1(w),
        f1(h),
        w.round(),
        h.round()
    )
}

/// Builds the avatar SVG for `seed`.
fn render(seed: u64, st: &Style) -> String {
    let lay = layout(seed);
    let pts = &lay.pts;
    let mut out = String::new();
    let mut line = |s: &str| {
        out.push_str(s);
        out.push('\n');
    };
    line(&svg_open(&lay, st));
    line(&format!("<!-- seed {seed} -->"));
    line("<defs>");
    line(concat!(
        r#"<linearGradient id="r" gradientUnits="userSpaceOnUse" x1="256" y1="80" x2="256" y2="440">"#,
        r##"<stop offset="0" stop-color="#ff5a68"/><stop offset="1" stop-color="#b0182d"/></linearGradient>"##
    ));
    line(r#"<g id="kh"><circle cx="0" cy="-5" r="7"/><path d="M-3.5 -1 H3.5 L6 13 H-6 Z"/></g>"#);
    line(concat!(
        r#"<mask id="gap" maskUnits="userSpaceOnUse" x="0" y="0" width="512" height="512">"#,
        r##"<rect width="512" height="512" fill="#fff"/>"##
    ));
    for (i, p) in pts.iter().enumerate() {
        line(&format!(
            r##"<circle cx="{}" cy="{}" r="{}" fill="#000"/>"##,
            f1(p[0]),
            f1(p[1]),
            f1(lay.rad[i] + 4.0)
        ));
    }
    line("</mask>");
    if st.tile {
        line(TILE_DEFS);
    }
    for &i in &lay.keys {
        line(&format!(
            concat!(
                r#"<mask id="k{}" maskUnits="userSpaceOnUse" x="0" y="0" width="512" height="512">"#,
                r##"<rect width="512" height="512" fill="#fff"/>"##,
                r##"<use href="#kh" transform="translate({} {}) scale({:.2})" fill="#000"/></mask>"##
            ),
            i,
            f1(pts[i][0]),
            f1(pts[i][1]),
            lay.rad[i] / KEY_R * 0.8
        ));
    }
    line("</defs>");
    if st.tile {
        line(TILE_START);
    }
    line(&rim_fill(pts, st));
    line(r#"<g mask="url(#gap)">"#);
    let mut ordered: Vec<(usize, usize)> = lay.edges.iter().copied().collect();
    ordered.sort_by(|e, g| (pts[e.0][2] + pts[e.1][2]).total_cmp(&(pts[g.0][2] + pts[g.1][2])));
    for (a, b) in ordered {
        let d = lay.near(f64::midpoint(pts[a][2], pts[b][2]));
        let (w, op, col) = if lay.outline.contains(&(a, b)) {
            (5.0, 1.0, st.ink)
        } else {
            (1.2 + 2.0 * d, 0.3 + 0.5 * d, st.link)
        };
        line(&format!(
            r#"<line x1="{}" y1="{}" x2="{}" y2="{}" stroke="{col}" stroke-width="{w:.2}" stroke-opacity="{op:.2}" stroke-linecap="round"/>"#,
            f1(pts[a][0]),
            f1(pts[a][1]),
            f1(pts[b][0]),
            f1(pts[b][1])
        ));
    }
    line("</g>");
    let mut by_depth: Vec<usize> = (0..pts.len()).collect();
    by_depth.sort_by(|&a, &b| pts[a][2].total_cmp(&pts[b][2]));
    for i in by_depth {
        let mask = if lay.keys.contains(&i) {
            format!(r#" mask="url(#k{i})""#)
        } else {
            String::new()
        };
        line(&format!(
            r#"<circle cx="{}" cy="{}" r="{}" fill="{}" fill-opacity="{:.2}"{mask}/>"#,
            f1(pts[i][0]),
            f1(pts[i][1]),
            f1(lay.rad[i]),
            st.ink,
            0.55 + 0.45 * lay.near(pts[i][2])
        ));
    }
    if st.tile {
        line(TILE_END);
    }
    line("</svg>");
    out
}

fn main() -> io::Result<()> {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let mut style = &FLAT;
    for (flag, st) in [("--ios", &IOS), ("--logo", &LOGO)] {
        if let Some(i) = args.iter().position(|a| a == flag) {
            args.remove(i);
            style = st;
        }
    }
    let seed = if let Some(arg) = args.first() {
        arg.parse().map_err(|e| {
            io::Error::new(io::ErrorKind::InvalidInput, format!("seed {arg:?}: {e}"))
        })?
    } else {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.subsec_nanos());
        u64::from(nanos % 1_000_000)
    };
    io::stdout().write_all(render(seed, style).as_bytes())?;
    writeln!(io::stderr(), "seed {seed}")
}

#[cfg(test)]
mod tests {
    use super::{FLAT, IOS, LOGO, render};

    #[test]
    fn same_seed_same_svg() {
        assert_eq!(render(31_415, &FLAT), render(31_415, &FLAT));
    }

    #[test]
    fn seven_keyholes_and_seed_comment() {
        let svg = render(42, &FLAT);
        assert!(svg.contains("<!-- seed 42 -->"));
        assert_eq!(svg.matches("<mask id=\"k").count(), 7);
    }

    #[test]
    fn ios_style_has_tile_and_gloss() {
        let svg = render(42, &IOS);
        assert!(svg.contains(r#"clip-path="url(#tl)""#));
        assert!(svg.contains(r#"fill="url(#gl)""#));
        assert!(!render(42, &FLAT).contains("url(#gl)"));
    }

    #[test]
    fn logo_is_cropped() {
        assert!(!render(42, &LOGO).contains(r#"viewBox="0 0 512 512""#));
        assert!(render(42, &FLAT).contains(r#"viewBox="0 0 512 512""#));
    }
}
