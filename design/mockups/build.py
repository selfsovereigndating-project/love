#!/usr/bin/env python3
"""Build Love mockups: inline Lucide icons into HTML screens, render PNGs with headless Chrome.

Usage: python3 build.py [name-prefix] [--theme light|dark|night]
"""
import pathlib, re, subprocess, sys

ROOT = pathlib.Path(__file__).resolve().parent
ICONS = pathlib.Path(__file__).resolve().parent / "vendor/lucide/icons"
CHROME = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
CSS = (ROOT / "src/ui.css").read_text()

STATUS = ('<div class="status"><span>9:41</span><span class="r">'
          '<i data-lucide="signal"></i><i data-lucide="wifi"></i><i data-lucide="battery-full"></i></span></div>')
HOME = '<div class="homebar"></div>'
NAV_ITEMS = [("deck", "layers", "Deck"), ("chats", "message-circle", "Chats"),
             ("profile", "user", "Profile"), ("settings", "settings", "Settings")]

def nav(active):
    a = "".join(f'<a class="{"on" if k == active else ""}"><i data-lucide="{i}"></i>{l}</a>'
                for k, i, l in NAV_ITEMS)
    return f'<div class="nav">{a}</div>'

def icon(m):
    name, attrs = m.group(1), m.group(2) or ""
    svg = (ICONS / f"{name}.svg").read_text()
    svg = re.sub(r"<!--.*?-->", "", svg, flags=re.S).strip()
    svg = re.sub(r'\s+width="24"\s+height="24"', "", svg)
    style = re.search(r'style="([^"]*)"', attrs)
    if style:
        svg = svg.replace("<svg", f'<svg style="{style.group(1)}"', 1)
    return svg

THEME = "light"
if "--theme" in sys.argv:
    i = sys.argv.index("--theme"); THEME = sys.argv[i + 1]; del sys.argv[i:i + 2]

# light-only tints written inline in screens, swapped for theme-safe equivalents
TINTS = [("#fff1f2", "rgba(244,63,94,.16)"), ("#ffe4e6", "rgba(244,63,94,.22)"), ("#dcfce7", "rgba(34,197,94,.16)"),
         ("#bbf7d0", "rgba(34,197,94,.35)"), ("#fee2e2", "rgba(239,68,68,.16)"), ("#fecaca", "rgba(239,68,68,.35)"),
         ("#fef2f2", "rgba(239,68,68,.08)"), ("#fef3c7", "rgba(234,179,8,.16)"), ("#fef9c3", "rgba(234,179,8,.16)"),
         ("#fffbeb", "rgba(234,179,8,.1)"), ("#fde68a", "rgba(234,179,8,.35)"), ("#ede9fe", "rgba(139,92,246,.2)"),
         ("#78350f", "#fcd34d"), ("#f5f5f5", "var(--muted)"), ("#f5f5f4", "var(--muted)"), ("#fafafa", "var(--muted)"),
         ("#eef2f3", "var(--muted)"), ("#dfe7e9", "var(--accent)"), ("#d4d4d4", "var(--border)"), ("#e5e5e5", "var(--border)")]

def theme(html):
    if THEME == "light":
        return html
    for a, b in TINTS:
        html = html.replace(a, b)
    html = re.sub(r"background:\s*(#fff\b|#ffffff|white)", "background:var(--card)", html)
    html = html.replace('fill="#0a0a0a"', 'style="fill:var(--foreground)"')
    return html

def build(src):
    body = theme(src.read_text())
    body = body.replace("{{status}}", STATUS).replace("{{home}}", HOME)
    body = re.sub(r"\{\{nav:(\w+)\}\}", lambda m: nav(m.group(1)), body)
    body = re.sub(r'<i data-lucide="([\w-]+)"([^>]*)></i>', icon, body)
    return f'<!DOCTYPE html><html><head><meta charset="utf-8"><style>{CSS}</style></head><body class="t-{THEME}">{body}</body></html>'

SUF = "" if THEME == "light" else "-" + THEME
out = ROOT / ("png" + SUF); out.mkdir(exist_ok=True)
html_dir = ROOT / ("html" + SUF); html_dir.mkdir(exist_ok=True)
ONLY = sys.argv[1] if len(sys.argv) > 1 else ""
for src in sorted((ROOT / "src/screens").glob(ONLY + "*.html")):
    page = html_dir / src.name
    page.write_text(build(src))
    w, h = (470, 924) if src.name.startswith(("m", "gm")) else (1520, 980)
    png = out / (src.stem + ".png")
    subprocess.run([CHROME, "--headless=new", "--disable-gpu", "--hide-scrollbars",
                    "--force-device-scale-factor=2", f"--window-size={w},{h}",
                    f"--screenshot={png}", page.as_uri()],
                   check=True, capture_output=True)
    print("rendered", png.name)
