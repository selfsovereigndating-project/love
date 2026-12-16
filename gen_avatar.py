#!/usr/bin/env python3
"""Network-heart avatar: symmetric perimeter, scrambled 3D interior.
Usage: python3 gen_avatar.py [seed] > avatar.svg"""
import math, random, sys

seed = int(sys.argv[1]) if len(sys.argv) > 1 else random.randrange(10**6)
rng = random.Random(seed)

ROUND = 2.3              # heart roundness (3 = classic pointy)
N_RIM, N_IN = 14, 14     # perimeter nodes, interior nodes
DEPTH = 6.0              # interior depth (heart units, +/-)
CAM = 45                 # camera distance: lower = stronger perspective
SCALE = 10.6
RIM_KEY_PAIRS, IN_KEYS = 2, 3   # 2 mirrored pairs on the rim + 3 loose inside = 7
KEY_R, NODE_R, MIN_GAP = 20, 9, 48
NEAR, FAR, ANCHOR = 4, 2, 2      # links per interior node (nearest, random), rim->interior links

def heart(t):
    s = math.sin(t)
    x = 16 * math.copysign(abs(s) ** ROUND, s)
    y = 13 * math.cos(t) - 5 * math.cos(2 * t) - 2 * math.cos(3 * t) - math.cos(4 * t)
    return x, y - 3

# perimeter: evenly spaced by arc length -> mirror symmetric
M = 4000
curve = [heart(2 * math.pi * i / M) for i in range(M + 1)]
cum = [0.0]
for a, b in zip(curve, curve[1:]):
    cum.append(cum[-1] + math.dist(a, b))
rim, j = [], 0
for i in range(N_RIM):
    while cum[j] < cum[-1] * i / N_RIM:
        j += 1
    rim.append((curve[j][0], curve[j][1], 0.0))

def inside(x, y):
    c = False
    for (x1, y1), (x2, y2) in zip(curve, curve[1:]):
        if (y1 > y) != (y2 > y) and x < x1 + (y - y1) * (x2 - x1) / (y2 - y1):
            c = not c
    return c

# interior: random points in a puffed heart volume
inn = []
while len(inn) < N_IN:
    x, y = rng.uniform(-14, 14), rng.uniform(-17, 12)
    if not inside(x / 0.85, y / 0.85):
        continue
    # thicker in the middle, thin toward the rim
    edge = min(math.dist((x, y), c) for c in curve[::40])
    z = rng.uniform(-1, 1) * DEPTH * min(1, edge / 6)
    p = (x, y, z)
    if all(math.dist(p, q) > 4.5 for q in inn):
        inn.append(p)

V = rim + inn
R = range(N_RIM)
I = range(N_RIM, N_RIM + N_IN)
E = set()
add = lambda a, b: a != b and E.add(tuple(sorted((a, b))))
for i in R:
    add(i, (i + 1) % N_RIM)
outline = set(E)
for i in I:                                  # tangled interior
    by = sorted(I, key=lambda k: math.dist(V[i], V[k]))
    for k in by[1:1 + NEAR]: add(i, k)
    for _ in range(FAR): add(i, rng.choice(list(I)))
for i in R:                                  # rim anchors into the tangle
    for k in sorted(I, key=lambda k: math.dist(V[i], V[k]))[:ANCHOR]: add(i, k)

def proj(p):
    x, y, z = p
    f = CAM / (CAM - z)
    return [x * f, -y * f, f]
Q = [proj(p) for p in V]
cx = 0.0
ys = [q[1] for q in Q]
cy = (min(ys) + max(ys)) / 2
for q in Q:
    q[0] = 256 + (q[0] - cx) * SCALE
    q[1] = 256 + (q[1] - cy) * SCALE
fs = [q[2] for q in Q]
fmin, fmax = min(fs), max(fs)
near = lambda f: (f - fmin) / (fmax - fmin)

# keyholes: mirrored pairs on the rim, loose ones inside
mirror = lambda i: (-i) % N_RIM
keys = []
cands = [i for i in range(1, N_RIM // 2)]
rng.shuffle(cands)
for i in cands:
    if len(keys) == 2 * RIM_KEY_PAIRS: break
    if all(math.dist(Q[a][:2], Q[k][:2]) >= MIN_GAP for a in (i, mirror(i)) for k in keys):
        keys += [i, mirror(i)]
cands = list(I); rng.shuffle(cands)
for i in cands:
    if len(keys) == 2 * RIM_KEY_PAIRS + IN_KEYS: break
    if all(math.dist(Q[i][:2], Q[k][:2]) >= MIN_GAP for k in keys):
        keys.append(i)
keys = set(keys)
rad = lambda i: (KEY_R if i in keys else NODE_R) * (0.55 + 0.75 * near(Q[i][2]))

# push interior nodes off anything they overlap; the rim never moves
for _ in range(300):
    moved = False
    for i in I:
        for j in range(len(Q)):
            if j == i: continue
            dx, dy = Q[i][0] - Q[j][0], Q[i][1] - Q[j][1]
            d = math.hypot(dx, dy) or 0.01
            need = rad(i) + rad(j) + 8
            if d < need:
                share = 1 if j < N_RIM else 0.5
                Q[i][0] += dx / d * (need - d) * share + 0.05
                Q[i][1] += dy / d * (need - d) * share
                moved = True
    if not moved: break

F = lambda v: f'{v:.1f}'
o = ['<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512" width="512" height="512">',
     f'<!-- seed {seed} -->', '<defs>',
     '<linearGradient id="r" gradientUnits="userSpaceOnUse" x1="256" y1="80" x2="256" y2="440">'
     '<stop offset="0" stop-color="#ff5a68"/><stop offset="1" stop-color="#b0182d"/></linearGradient>',
     '<g id="kh"><circle cx="0" cy="-5" r="7"/><path d="M-3.5 -1 H3.5 L6 13 H-6 Z"/></g>',
     '<mask id="gap" maskUnits="userSpaceOnUse" x="0" y="0" width="512" height="512">'
     '<rect width="512" height="512" fill="#fff"/>']
o += [f'<circle cx="{F(q[0])}" cy="{F(q[1])}" r="{F(rad(i) + 4)}" fill="#000"/>' for i, q in enumerate(Q)]
o.append('</mask>')
for i in keys:
    q = Q[i]; s = rad(i) / KEY_R * 0.8
    o.append(f'<mask id="k{i}" maskUnits="userSpaceOnUse" x="0" y="0" width="512" height="512">'
             '<rect width="512" height="512" fill="#fff"/>'
             f'<use href="#kh" transform="translate({F(q[0])} {F(q[1])}) scale({s:.2f})" fill="#000"/></mask>')
o.append('</defs><g mask="url(#gap)">')
for a, b in sorted(E, key=lambda e: Q[e[0]][2] + Q[e[1]][2]):
    d = near((Q[a][2] + Q[b][2]) / 2)
    if (a, b) in outline:
        w, op, col = 5, 1, 'url(#r)'
    else:
        w, op, col = 1.2 + 2 * d, 0.3 + 0.5 * d, '#d8364c'
    o.append(f'<line x1="{F(Q[a][0])}" y1="{F(Q[a][1])}" x2="{F(Q[b][0])}" y2="{F(Q[b][1])}" '
             f'stroke="{col}" stroke-width="{w:.2f}" stroke-opacity="{op:.2f}" stroke-linecap="round"/>')
o.append('</g>')
for i in sorted(range(len(Q)), key=lambda i: Q[i][2]):
    q = Q[i]; m = f' mask="url(#k{i})"' if i in keys else ''
    op = 0.55 + 0.45 * near(q[2])
    o.append(f'<circle cx="{F(q[0])}" cy="{F(q[1])}" r="{F(rad(i))}" fill="url(#r)" fill-opacity="{op:.2f}"{m}/>')
o.append('</svg>')
print('\n'.join(o))
print(f'seed {seed}', file=sys.stderr)
