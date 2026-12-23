#!/usr/bin/env python3
"""ViaDigiTech SOC — thème du dashboard : couleurs (sombre / clair), typographie, structure."""

import re

DARK = {
    "bg": "#0f1d24", "bg2": "#12232b", "bg3": "#182c35", "border": "#27414c", "border2": "#3a5966",
    "text": "#e6eef0", "text2": "#b4c5cb", "muted": "#8da3ab", "dim": "#8da3ab",
    "accent": "#338ced", "accent-light": "#86bff7", "accent-bg": "#17385a",
    "crit": "#eb6263", "crit-bg": "#3a2227", "crit-text": "#f7a9a6",
    "warn": "#e0a030", "warn-bg": "#362f1f", "warn-text": "#f0c878",
    "ok": "#3fb58a", "ok-bg": "#17362f", "ok-text": "#86d9b8",
}
LIGHT = {
    "bg": "#edf2f3", "bg2": "#ffffff", "bg3": "#ffffff", "border": "#d3dee1", "border2": "#a9bbc1",
    "text": "#14262e", "text2": "#3b5059", "muted": "#566b74", "dim": "#566b74",
    "accent": "#1f6fc4", "accent-light": "#1a5fa8", "accent-bg": "#dceaf8",
    "crit": "#c93a3b", "crit-bg": "#fbe6e5", "crit-text": "#96201f",
    "warn": "#a86a00", "warn-bg": "#fbefd8", "warn-text": "#7a4c00",
    "ok": "#0b7a55", "ok-bg": "#ddf2ea", "ok-text": "#07593d",
}
for _p in (DARK, LIGHT):   # noms utilisés par l'ancien CSS
    _p.update({"red": _p["crit"], "orange": _p["warn"], "green": _p["ok"]})

# Anciennes couleurs codées en dur → rôle dans le thème
ROLES = {
    "#0a0d14": "bg", "#0d1117": "bg2", "#0f1520": "bg2", "#111827": "bg3", "#1e2942": "border", "#1e293b": "border",
    "#2a3a5c": "border2", "#2d3f5e": "border2", "#334155": "muted", "#475569": "muted", "#64748b": "muted",
    "#94a3b8": "text2", "#cbd5e1": "text2", "#e2e8f0": "text", "#f1f5f9": "text",
    "#6366f1": "accent", "#4338ca": "accent", "#818cf8": "accent", "#3730a3": "accent-bg", "#312e81": "accent-bg", "#1e1b4b": "accent-bg",
    "#a5b4fc": "accent-light", "#a78bfa": "accent-light", "#c4b5fd": "accent-light", "#2e1065": "accent-bg", "#6d28d9": "accent",
    "#a855f7": "accent-light", "#06b6d4": "accent-light",
    "#ef4444": "crit", "#dc2626": "crit", "#991b1b": "crit", "#b91c1c": "crit", "#f87171": "crit-text", "#fca5a5": "crit-text",
    "#450a0a": "crit-bg", "#180808": "crit-bg", "#1a0a0a": "crit-bg", "#1a0000": "crit-bg", "#7f1d1d": "crit-bg",
    "#f59e0b": "warn", "#d97706": "warn", "#f97316": "warn", "#92400e": "warn", "#78350f": "warn",
    "#fcd34d": "warn-text", "#fbbf24": "warn-text", "#451a03": "warn-bg", "#1a1008": "warn-bg",
    "#22c55e": "ok", "#166534": "ok", "#4ade80": "ok-text", "#86efac": "ok-text",
    "#052e16": "ok-bg", "#05160e": "ok-bg", "#0d2318": "ok-bg", "#14532d": "ok-bg",
}
_HEX8 = re.compile(r"#[0-9a-fA-F]{8}\b")
_HEX6 = re.compile(r"#[0-9a-fA-F]{6}(?![0-9a-fA-F])")


def _alpha(m):
    role = ROLES.get(m.group(0)[:7].lower())
    return DARK[role] + m.group(0)[7:] if role else m.group(0)


def _to_vars(css):
    css = re.sub(r"((?:background|border)[a-z-]*:[^;\"'}]*)#334155", r"\1var(--border2)", css)
    css = _HEX8.sub(_alpha, css)
    css = _HEX6.sub(lambda m: f"var(--{ROLES[m.group(0).lower()]})" if m.group(0).lower() in ROLES else m.group(0), css)
    return css.replace("rgba(99,102,241,", "rgba(51,140,237,")


_CANVAS = {"muted": "#7a9099", "text2": "#7a9099", "text": "#7a9099", "border": "rgba(122,144,153,.25)"}


def _to_hex(js):
    """Les graphiques (canvas) ne lisent pas les variables CSS : teintes lisibles dans les deux modes."""
    def sub(m):
        role = ROLES.get(m.group(0).lower())
        return _CANVAS.get(role, DARK[role]) if role else m.group(0)
    return _HEX6.sub(sub, _HEX8.sub(_alpha, js)).replace("rgba(99,102,241,", "rgba(51,140,237,").replace("rgba(239,68,68,", "rgba(235,98,99,")


_STYLE_ATTR = re.compile(r"""style=(\\?["'])(.*?)\1""", re.S)


def _style_attrs(text):
    return _STYLE_ATTR.sub(lambda m: f"style={m.group(1)}{_to_vars(m.group(2))}{m.group(1)}", text)


def _vars(p):
    return ";".join(f"--{k}:{v}" for k, v in p.items())


FONTS = ('<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>'
         '<link href="https://fonts.googleapis.com/css2?family=Archivo:wdth,wght@75..125,400..700&display=swap" rel="stylesheet">')

CSS = """
:root{%s;color-scheme:dark}
body.theme-light{%s;color-scheme:light}
body{font-family:Archivo,system-ui,sans-serif;font-size:14px;line-height:1.45}
button,input,select,textarea{font-family:inherit}
:focus-visible{outline:2px solid var(--accent-light);outline-offset:2px}
h2{font-size:15px;font-weight:600;letter-spacing:0;text-transform:none;color:var(--text);font-stretch:106%%;margin-bottom:12px}
th{text-transform:none;letter-spacing:0;font-size:12px;font-weight:500;text-align:left}
.card{border-radius:8px;padding:18px 20px}
.card:hover{box-shadow:none;border-color:var(--border)}
.card,.grid>*{min-width:0}
.stat-big,.threat-gauge-score{font-family:inherit;font-stretch:112%%;font-weight:600}
.stat-label{font-size:13px;color:var(--text2)}.stat-sub{font-size:12px;color:var(--muted)}
tbody tr:hover{background:color-mix(in srgb,var(--accent) 7%%,transparent)}
.badge{border:0;border-radius:4px}
.badge-red{background:var(--crit-bg);color:var(--crit-text)}.badge-orange{background:var(--warn-bg);color:var(--warn-text)}
.badge-purple{background:var(--accent-bg);color:var(--accent-light)}.badge-green{background:var(--ok-bg);color:var(--ok-text)}
.btn-primary,.btn-danger,.btn-success{border-radius:6px;font-weight:500;background:transparent}
.row .btn-primary,.row .btn-success{padding:0 12px;height:34px;min-height:34px;font-size:13px}
.btn-primary{border:1px solid var(--accent);color:var(--accent-light)}.btn-primary:hover{background:var(--accent-bg);box-shadow:none}
.btn-danger{border:1px solid var(--crit);color:var(--crit-text)}.btn-danger:hover{background:var(--crit-bg)}
.btn-success{border:1px solid var(--ok);color:var(--ok-text)}.btn-success:hover{background:var(--ok-bg)}
.alert-banner{border:0;border-radius:6px;font-weight:500;font-size:14px}
.dot-active{animation:none}
.cmdk-box,.modal-box,.login-box{box-shadow:0 12px 40px rgba(0,0,0,.35)}
.settings-panel,.notif-panel,.nav-drawer{box-shadow:none}
.gauge-bar{background:var(--border)}
body:not(.theme-light) .leaflet-tile{filter:grayscale(1) invert(1) sepia(.35) hue-rotate(160deg) brightness(.95) contrast(.85)}
#geomap{height:420px}

/* ── Structure ── */
.side{position:fixed;inset:0 auto 0 0;width:216px;background:var(--bg2);border-right:1px solid var(--border);display:flex;flex-direction:column;padding:20px 12px;z-index:90;overflow-y:auto}
.side-brand{padding:0 10px 20px;font-size:17px;font-weight:600;font-stretch:112%%;line-height:1.2}
.side-brand small{display:block;font-size:12px;font-weight:400;font-stretch:100%%;color:var(--muted);margin-top:3px}
.side .nav-item{display:flex;align-items:center;gap:11px;width:100%%;padding:9px 10px;margin-bottom:2px;border:0;border-radius:6px;background:none;color:var(--text2);font-size:14px;font-weight:400;text-align:left;cursor:pointer}
.side .nav-item:hover{background:var(--bg3);color:var(--text)}
body.theme-light .side .nav-item:hover{background:var(--bg)}
.side .nav-item.active{background:var(--accent-bg);color:var(--text);font-weight:600;border:0}
.side .nav-item::after{display:none}
.side svg,.tb-btn svg{width:18px;height:18px;stroke:currentColor;fill:none;stroke-width:1.7;stroke-linecap:round;stroke-linejoin:round;flex-shrink:0}
.side-foot{margin-top:auto;padding:14px 10px 0;border-top:1px solid var(--border);font-size:12px;color:var(--muted)}
.side-foot b{display:block;font-size:14px;font-weight:600;color:var(--text);margin-bottom:2px}
.st-dot{display:inline-block;width:7px;height:7px;border-radius:50%%;background:var(--border2);margin-right:5px}
.side .soc-health-badge{display:inline-flex!important;padding:2px 8px!important;border:0!important;font-size:12px!important}
.topbar{background:var(--bg);border-bottom:1px solid var(--border);height:56px;padding:0 28px;gap:12px}
.topbar .age-indicator,.topbar .age-indicator.fresh{color:var(--muted);font-size:13px;padding:0}
.topbar .age-indicator.stale{color:var(--warn-text)}
.topbar-right{gap:8px;padding:0}
.tb-search{display:flex;align-items:center;gap:10px;width:min(340px,32vw);height:36px;padding:0 12px;border:1px solid var(--border);border-radius:6px;background:var(--bg2);color:var(--muted);font-size:14px;cursor:pointer}
.tb-search:hover{border-color:var(--border2)}
.tb-search kbd{margin-left:auto;font:inherit;font-size:12px}
.tb-btn{position:relative;display:inline-flex;align-items:center;justify-content:center;gap:8px;min-width:36px;height:36px;padding:0 9px;border:1px solid var(--border);border-radius:6px;background:none;color:var(--text2);font-size:13px;font-weight:500;cursor:pointer;white-space:nowrap}
.tb-btn:hover{border-color:var(--border2);color:var(--text)}
.tb-btn.ir{border-color:var(--crit);color:var(--crit-text)}.tb-btn.ir:hover{background:var(--crit-bg)}
.main{padding:24px 28px 40px;max-width:1500px;margin:0}
@media(min-width:901px){body{padding-left:216px}.hamburger{display:none}}
@media(max-width:900px){
 .side{display:none}.hamburger{display:inline-flex}.bottom-nav{display:block}
 .topbar{padding:0 14px}.tb-search{width:auto;flex:0 0 36px;padding:0 9px}.tb-search span,.tb-search kbd,.tb-hide{display:none!important}
 .main{padding:16px 14px 96px}
 .bn-item{font-size:11px}
}
.bottom-nav{background:var(--bg2);backdrop-filter:none}

/* ── Panneaux, connexion, incident ── */
.settings-panel *,.notif-panel *,.ir-overlay *,.ir-banner,.login-overlay *{text-transform:none!important;letter-spacing:0!important}
.login-overlay{background:var(--bg)!important}.login-overlay::before,.login-overlay::after{display:none!important}
.login-box{background:var(--bg2)!important;border:1px solid var(--border)!important;border-radius:8px!important;backdrop-filter:none!important;box-shadow:none!important}
.login-box::before,.login-box::after{display:none!important}
.login-box input{background:var(--bg)!important;border:1px solid var(--border2)!important;border-radius:6px!important;color:var(--text)!important;box-shadow:none!important}
.login-box button{background:#1f6fc4!important;color:#fff!important;border-radius:6px!important;box-shadow:none!important}
.login-box svg{filter:none!important}.login-box svg *{stroke:var(--accent)}
.ir-banner{background:var(--crit-bg);color:var(--crit-text);animation:none}
body.ir-active{animation:none}
.ir-header{margin-top:28px;background:var(--bg2)}
.ir-score-big{font-size:56px;font-weight:600;letter-spacing:-1px!important}

/* ── Accueil ── */
.home-head{display:flex;align-items:flex-end;justify-content:space-between;gap:24px;margin-bottom:22px;flex-wrap:wrap}
.home-head h1{font-size:30px;line-height:1.15;font-weight:600;font-stretch:112%%;letter-spacing:-.3px;max-width:36ch;text-wrap:balance}
.home-head p{color:var(--text2);font-size:15px;margin-top:8px;max-width:68ch}
.vitals{display:flex;gap:26px}
.vital{min-width:88px}
.vital-n{font-size:20px;font-weight:600;font-stretch:108%%}
.vital-l{font-size:13px;color:var(--muted)}
.vital-b{height:4px;border-radius:2px;background:var(--border);margin-top:6px;overflow:hidden}
.vital-b i{display:block;height:100%%;border-radius:2px}
.watch{background:var(--bg2);border:1px solid var(--border);border-radius:8px;padding:18px 20px 12px;margin-bottom:24px}
.watch-top{display:flex;justify-content:space-between;align-items:baseline;gap:12px;flex-wrap:wrap}
.lane{display:grid;grid-template-columns:150px 1fr 44px;align-items:center;gap:12px;height:34px}
.lane-l{font-size:13px;color:var(--text2)}
.lane-n{font-size:14px;font-weight:600;text-align:right}
.lane-t{position:relative;height:100%%;border-bottom:1px solid var(--border)}
.mk{position:absolute;top:50%%;width:14px;height:26px;margin:-13px 0 0 -7px;padding:0;border:0;background:none;cursor:default}
.mk::before{content:'';position:absolute;left:5px;top:5px;width:4px;height:16px;border-radius:2px;background:var(--c)}
button.mk{cursor:pointer}
.mk:hover::before,.mk:focus-visible::before{top:1px;height:24px}
.hours{display:grid;grid-template-columns:150px 1fr 44px;gap:12px;font-size:12px;color:var(--muted);height:22px}
.hours div{position:relative}.hours span{position:absolute;top:5px;transform:translateX(-50%%);white-space:nowrap}
.home-cols{display:grid;grid-template-columns:minmax(0,1.55fr) minmax(0,1fr);gap:32px;align-items:start}
.home-cols section{margin-bottom:30px}
.home-cols h2{font-size:17px}
.row{display:grid;gap:4px 14px;padding:14px 0;border-top:1px solid var(--border)}
.todo{grid-template-columns:minmax(0,1fr) auto;align-items:center}
.todo b,.verdict b{font-weight:600}
.row p{color:var(--text2);font-size:13.5px;max-width:70ch;overflow-wrap:anywhere}
.sev{display:inline-block;font-size:12px;font-weight:600;border-radius:4px;padding:1px 7px;margin-right:8px;vertical-align:1px}
.sev-crit{background:var(--crit-bg);color:var(--crit-text)}.sev-warn{background:var(--warn-bg);color:var(--warn-text)}.sev-info{background:var(--accent-bg);color:var(--accent-light)}
.verdict{grid-template-columns:46px minmax(0,1fr) auto}
.verdict time{color:var(--muted);font-size:13px;padding-top:1px}
.ip{font-family:'JetBrains Mono',ui-monospace,monospace;font-size:13px}
.verdict .acts{display:flex;gap:6px;align-items:start}
.verdict .acts button{margin:0}
.ask{background:var(--bg2);border:1px solid var(--border);border-radius:8px;padding:18px 20px}
.ask form{display:flex;gap:8px;margin:10px 0}
.ask input{flex:1;min-width:0;height:40px;padding:0 12px;border:1px solid var(--border2);border-radius:6px;background:var(--bg);color:var(--text);font-size:14px}
.ask form button{height:40px;padding:0 16px;border:0;border-radius:6px;background:#1f6fc4;color:#fff;font-weight:600;cursor:pointer}
.ask form button:disabled{opacity:.6;cursor:wait}
.ask-s{display:block;width:100%%;padding:7px 0;border:0;background:none;color:var(--accent-light);font-size:13.5px;text-align:left;cursor:pointer}
.ask-s:hover{text-decoration:underline}
.ask-r{white-space:pre-wrap;border-left:3px solid var(--accent);padding:2px 0 2px 12px;margin:12px 0 4px;color:var(--text)}
.ask small{display:block;color:var(--muted);font-size:12px;margin-top:8px}
@media(max-width:1100px){.home-cols{grid-template-columns:minmax(0,1fr);gap:0}}
@media(max-width:600px){
 .home-head h1{font-size:25px}.vitals{width:100%%;gap:16px}.vital{flex:1;min-width:0}
 .watch{padding:14px}.lane,.hours{grid-template-columns:86px 1fr 28px;gap:8px}.lane-l{font-size:12px;line-height:1.15}
 .hours span:nth-child(even){display:none}
 .verdict{grid-template-columns:42px minmax(0,1fr)}.verdict .acts{grid-column:2}
}
@media(prefers-reduced-motion:reduce){*,*::before,*::after{animation:none!important;transition:none!important}}
""" % (_vars(DARK), _vars(LIGHT))


from dashboard_decisions import CSS as _DECISIONS_CSS
CSS += _DECISIONS_CSS


# Pictogrammes en tête de titre ou de bouton ; ceux des tableaux (suivis d'une balise) sont lus par le JavaScript
_LEAD_ICON = re.compile(r">(\s*)(?:[\u2190-\u21ff\u2300-\u27bf\u2b00-\u2bff\U0001f300-\U0001faff]\ufe0f?)+\s+(?=[A-ZÀ-Ý])")


def retheme(html):
    """Applique le thème à la page générée : couleurs en dur → variables, puis feuille de style."""
    html = _LEAD_ICON.sub(r">\1", html)
    parts = re.split(r"(<style>.*?</style>|<script>.*?</script>)", html, flags=re.S)
    out, styled = [], False
    for part in parts:
        if part.startswith("<style>"):
            part = _to_vars(part)
            if not styled:
                part = part.replace("</style>", CSS + "</style>")
                styled = True
        elif part.startswith("<script>"):
            part = _to_hex(_style_attrs(part))
        else:
            part = _style_attrs(part)
        out.append(part)
    return "".join(out).replace("</head>", FONTS + "</head>", 1)
