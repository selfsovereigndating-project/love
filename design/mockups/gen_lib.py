"""Shared shells and components for generated Love mockups (web + mobile from one definition)."""
import pathlib

OUT = pathlib.Path(__file__).resolve().parent / "src/screens"

def I(name, style=""):
    return f'<i data-lucide="{name}"{f" style={chr(34)}{style}{chr(34)}" if style else ""}></i>'

def btn(text, kind="default", icon=None, lg=False, grow=False, style=""):
    cls = f"btn btn-{kind}" + (" btn-lg" if lg else "") + (" grow" if grow else "")
    return f'<a class="{cls}" style="{style}">{I(icon) if icon else ""}{text}</a>'

def card(title="", icon=None, body="", right="", style="", tint=None):
    st = style + (f";border-color:{tint[0]};background:{tint[1]}" if tint else "")
    head = ""
    if title:
        head = (f'<div class="row between"><b class="row gap-2">{I(icon) if icon else ""}{title}</b>{right}</div>')
    return f'<div class="card" style="{st}"><div class="card-c" style="padding-top:14px">{head}<div style="margin-top:{10 if title else 0}px">{body}</div></div></div>'

def toggle(label, sub="", on=False):
    s = f'<div class="xs muted">{sub}</div>' if sub else ""
    return f'<div class="row between gap-3" style="padding:6px 0"><div class="sm">{label}{s}</div><div class="switch{" on" if on else ""}"></div></div>'

def radio(label, sub="", on=False, badge=""):
    b = f' <span class="badge badge-secondary">{badge}</span>' if badge else ""
    border = "2px solid var(--primary)" if on else "1px solid var(--border)"
    dot = ("border:5px solid var(--primary)" if on else "border:1px solid var(--ring)")
    return (f'<div class="row gap-3" style="border:{border};border-radius:10px;padding:10px 12px;margin-bottom:8px">'
            f'<span style="width:16px;height:16px;border-radius:50%;{dot};flex:none"></span>'
            f'<div class="sm"><b>{label}</b>{b}<div class="xs muted">{sub}</div></div></div>')

def check(label, sub="", on=True):
    box = ('<span style="width:18px;height:18px;border-radius:5px;background:var(--primary);display:flex;align-items:center;justify-content:center;flex:none">'
           + I("check", "color:#fff;width:12px;height:12px") + "</span>") if on else \
          '<span style="width:18px;height:18px;border-radius:5px;border:1px solid var(--ring);flex:none"></span>'
    s = f'<div class="xs muted">{sub}</div>' if sub else ""
    return f'<div class="row gap-3" style="padding:6px 0">{box}<div class="sm">{label}{s}</div></div>'

def lrow(lead, title, sub="", right=""):
    return (f'<div class="row gap-3" style="padding:8px 0">{lead}<div class="grow sm" style="min-width:0"><b>{title}</b>'
            f'<div class="xs muted">{sub}</div></div>{right}</div>')

def ic(name, bg="var(--muted)", fg="#525252"):
    return f'<div class="avatar" style="background:{bg}">{I(name, f"color:{fg};width:18px;height:18px")}</div>'

def av(cls=""):
    return f'<div class="photo {cls} avatar"></div>'

def stat(n, label):
    return f'<div><div class="h2">{n}</div><div class="xs muted">{label}</div></div>'

def alert(icon, html, kind=""):
    return f'<div class="alert {kind}">{I(icon)}<div>{html}</div></div>'

def badge(t, kind="secondary"):
    return f'<span class="badge badge-{kind}">{t}</span>'

def chips(items, on=()):
    return '<div class="row gap-2" style="flex-wrap:wrap">' + "".join(
        badge(t, "default" if t in on else "outline") for t in items) + "</div>"

def slider(label, val, pct):
    return (f'<div style="padding:6px 0"><div class="row between sm"><span>{label}</span><span class="muted">{val}</span></div>'
            f'<div class="progress" style="margin-top:6px"><i style="width:{pct}%"></i></div></div>')

def photo(cls="", h=200, extra="", style=""):
    return f'<div class="photo {cls}" style="height:{h}px;border-radius:16px;{style}"><div class="silhouette"></div>{extra}</div>'

def center(icon, title, sub, color="var(--primary)", bg="#fff1f2"):
    return (f'<div class="col" style="align-items:center;text-align:center;gap:10px;padding:10px 0">'
            f'<div style="width:72px;height:72px;border-radius:50%;background:{bg};display:flex;align-items:center;justify-content:center">'
            f'{I(icon, f"color:{color};width:32px;height:32px")}</div>'
            f'<div class="h2">{title}</div><div class="muted" style="max-width:520px">{sub}</div></div>')

def gap(px=12):
    return f'<div style="height:{px}px"></div>'

NAV_WEB = [("deck", "layers", "Today's deck"), ("chats", "message-circle", "Chats"), ("profile", "user", "Profile"),
           ("hood", "network", "Under the hood"), ("settings", "settings", "Settings")]

def web(name, url, title, sub="", left=(), right=(), actions="", nav="deck", raw=None, overlay=None, chrome_extra=""):
    navh = "".join(
        f'<a class="btn {"btn-secondary" if k == nav else "btn-ghost"}" style="justify-content:flex-start">{I(i)}{l}'
        + ('<span class="grow"></span><span class="badge badge-default">2</span>' if k == "chats" else "") + "</a>"
        for k, i, l in NAV_WEB)
    side = (f'<div class="col" style="width:260px;border-right:1px solid var(--border);padding:18px 14px;gap:4px">'
            f'<div class="row gap-2" style="color:var(--primary);font-weight:700;font-size:20px;padding:0 8px 14px">{I("heart")} Love</div>{navh}</div>')
    if raw is None:
        lcol = f'<div class="col gap-3" style="flex:1.2;min-width:0">{"".join(left)}</div>'
        rcol = f'<div class="col gap-3" style="flex:1;min-width:0">{"".join(right)}</div>' if right else ""
        body = f'<div class="row gap-4" style="flex:1;min-height:0;align-items:flex-start">{lcol}{rcol}</div>'
    else:
        body = raw
    head = (f'<div class="row between"><div><div class="h2">{title}</div><div class="sm muted">{sub}</div></div>'
            f'<div class="row gap-2">{actions}</div></div>') if title else ""
    main = f'<div class="col" style="flex:1;padding:22px 32px;gap:16px;min-width:0;overflow:hidden">{head}{body}</div>'
    ov = (f'<div style="position:absolute;inset:0;background:rgba(10,10,10,.55);backdrop-filter:blur(3px);display:flex;'
          f'align-items:center;justify-content:center">{overlay}</div>') if overlay else ""
    html = (f'<div class="browser">{chrome_extra or chrome(url)}'
            f'<div class="row" style="flex:1;min-height:0;align-items:stretch;position:relative">{side}{main}{ov}</div></div>')
    (OUT / f"gw-{name}.html").write_text(html)

def chrome(url):
    return ('<div class="chrome"><span class="dot" style="background:#f87171"></span><span class="dot" style="background:#fbbf24"></span>'
            f'<span class="dot" style="background:#4ade80"></span><div class="url">{I("lock")}{url}</div></div>')

def mob(name, title="", blocks=(), nav=None, back=True, cls="", raw=None, bottom="", top_right=""):
    top = ""
    if title:
        top = (f'<div class="m-top">{btn("", "ghost btn-icon", "chevron-left") if back else "<span style=width:8px></span>"}'
               f'<div class="t grow">{title}</div>{top_right}</div>')
    content = raw if raw is not None else f'<div class="col gap-3">{"".join(blocks)}</div>'
    bot = f'<div style="padding:8px 20px 4px;flex:none">{bottom}</div>' if bottom else ""
    navh = "{{nav:" + nav + "}}" if nav else ""
    html = (f'<div class="phone {cls}">{{{{status}}}}{top}<div class="screen" style="padding:4px 16px 0">{content}</div>'
            f'{bot}{navh}{{{{home}}}}</div>')
    (OUT / f"gm-{name}.html").write_text(html)
