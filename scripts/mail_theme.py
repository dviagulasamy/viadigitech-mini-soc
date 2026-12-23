#!/usr/bin/env python3
"""
ViaDigiTech SOC — modèle commun à tous les mails (rapports, alertes, résumés).

Un mail est décrit une seule fois, par une liste de sections ; le HTML et la version texte en sont tirés.
Tableaux et styles en ligne uniquement : c'est ce que Gmail et Outlook affichent. Aucune image distante.
"""

import os
import smtplib
from datetime import datetime
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from email.utils import formataddr
from html import escape

import soc_stats as st

DASHBOARD = "https://graph.viadigitech.com/soc/"
ARCHIVE   = "/var/www/html/viadigitech-reports/soc/rapports"

INK, TEXT, MUTED, LINE, PAGE, ACCENT = "#14262e", "#3b5059", "#566b74", "#d3dee1", "#edf2f3", "#1a5fa8"
HEAD, HEAD_TEXT, HEAD_MUTED, HEAD_BAR = "#0f1d24", "#c3d1d6", "#93a8b0", "#5aa3ee"
SEV = {  # niveau : (libellé, texte, fond, trait de tête)
    "crit": ("Critique", "#96201f", "#fbe6e5", "#eb6263"),
    "warn": ("À corriger", "#7a4c00", "#fbefd8", "#e0a030"),
    "alert": ("Avertissement", "#7a4c00", "#fbefd8", "#e0a030"),
    "info": ("À surveiller", "#1a5fa8", "#dceaf8", "#338ced"),
    "ok":   ("Normal", "#07593d", "#ddf2ea", "#3fb58a"),
}
FONT = "font-family:Archivo,'Segoe UI',Roboto,Helvetica,Arial,sans-serif"
MONO = "font-family:Consolas,Menlo,'Courier New',monospace"
TBL  = 'role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0"'


def e(x):
    return escape(str(x), quote=True)


def ip_link(ip):
    """Cellule de tableau : adresse IP qui ouvre sa fiche dans le dashboard."""
    return {"ip": str(ip)}


# ── Sections ─────────────────────────────

def _columns(values, dark=True):
    """Histogramme en colonnes : [(étiquette ou '', valeur)]."""
    top = max((v for _, v in values), default=0) or 1
    bar, track, lab = (HEAD_BAR, "#1d343f", HEAD_MUTED) if dark else (ACCENT, "#e3eaec", MUTED)
    w = 100 / max(len(values), 1)
    cells = "".join(
        f'<td valign="bottom" width="{w:.2f}%" height="46" style="height:46px;padding:0 1px;vertical-align:bottom">'
        f'<div title="{v}" style="height:{max(3, round(v / top * 44)) if v else 2}px;background:{bar if v else track};font-size:0;line-height:0">&nbsp;</div></td>'
        for _, v in values)
    labels, i = "", 0
    while i < len(values):
        span = 1
        while i + span < len(values) and not values[i + span][0]:
            span += 1
        labels += f'<td colspan="{span}" align="left" style="{FONT};font-size:11px;color:{lab};padding:5px 1px 0;white-space:nowrap">{e(values[i][0])}</td>'
        i += span
    return f'<table {TBL} style="table-layout:fixed"><tr>{cells}</tr><tr>{labels}</tr></table>'


def _todo(items):
    out = []
    for sev, title, desc, *link in items:
        label, col, bg, _ = SEV[sev]
        more = (f'<div style="padding-top:5px"><a href="{DASHBOARD}#{e(link[0])}" style="{FONT};font-size:13px;color:{ACCENT}">Voir dans le dashboard</a></div>'
                if link and link[0] else "")
        out.append(
            f'<tr><td valign="top" width="104" style="padding:12px 12px 12px 0;border-top:1px solid {LINE}">'
            f'<span style="{FONT};display:inline-block;font-size:12px;font-weight:bold;color:{col};background:{bg};padding:2px 8px;border-radius:4px;white-space:nowrap">{label}</span></td>'
            f'<td valign="top" style="{FONT};padding:12px 0;border-top:1px solid {LINE};font-size:14px;line-height:1.5;color:{TEXT};word-break:break-word">'
            f'<b style="color:{INK}">{e(title)}</b>' + (f'<br>{e(desc)}' if desc else "") + more + '</td></tr>')
    return f'<table {TBL}>{"".join(out)}</table>'


def _stats(items):
    w = 100 / len(items)
    return f'<table {TBL}><tr>' + "".join(
        f'<td valign="top" width="{w:.1f}%" style="{FONT};padding:0 10px 0 0">'
        f'<div style="font-size:26px;line-height:1.15;font-weight:bold;color:{INK}">{e(v)}</div>'
        f'<div style="font-size:13px;line-height:1.4;color:{TEXT};padding-top:3px">{e(label)}</div>'
        + (f'<div style="font-size:12px;line-height:1.4;color:{MUTED};padding-top:2px">{e(sub)}</div>' if sub else "") + '</td>'
        for v, label, sub in items) + '</tr></table>'


def _meters(items):
    """[(nom, pourcentage, détail, seuil d'alerte)]"""
    out = []
    for name, pct, detail, limit in items:
        sev = "crit" if pct >= limit else "warn" if pct >= limit - 10 else "ok"
        p = max(1, min(100, round(pct)))
        rest = f'<td width="{100 - p}%" style="font-size:0;line-height:0">&nbsp;</td>' if p < 100 else ""
        out.append(
            f'<tr><td width="96" style="{FONT};font-size:14px;color:{TEXT};padding:7px 12px 7px 0">{e(name)}</td>'
            f'<td style="padding:7px 0"><table {TBL} style="background:#e3eaec"><tr><td width="{p}%" height="8" style="height:8px;background:{SEV[sev][3]};font-size:0;line-height:0">&nbsp;</td>{rest}</tr></table></td>'
            f'<td width="56" align="right" style="{FONT};font-size:14px;font-weight:bold;color:{INK};padding:7px 0 7px 10px">{pct:.0f}\u00a0%</td>'
            f'<td width="150" style="{FONT};font-size:12px;color:{MUTED};padding:7px 0 7px 14px">{e(detail)}</td></tr>')
    return f'<table {TBL}>{"".join(out)}</table>'


def _cell(c):
    if isinstance(c, dict):
        ip = e(c["ip"])
        return f'<a href="{DASHBOARD}#ip={ip}" style="{MONO};font-size:13px;color:{ACCENT};text-decoration:none;white-space:nowrap">{ip}</a>'
    return e(c)


def _table(headers, rows):
    """Une en-tête qui commence par '>' aligne sa colonne à droite."""
    al = ["right" if h.startswith(">") else "left" for h in headers]
    pad = lambda i: "8px 0 8px 12px" if i else "8px 0"
    head = "".join(f'<th align="{al[i]}" style="{FONT};font-size:12px;font-weight:normal;color:{MUTED};padding:{pad(i)};text-align:{al[i]}">{e(h.lstrip(">"))}</th>'
                   for i, h in enumerate(headers))
    body = "".join("<tr>" + "".join(
        f'<td align="{al[i]}" valign="top" style="{FONT};font-size:13px;line-height:1.45;color:{INK};padding:{pad(i)};border-top:1px solid {LINE};overflow-wrap:break-word">{_cell(c)}</td>'
        for i, c in enumerate(r)) + "</tr>" for r in rows)
    return f'<table width="100%" cellspacing="0" cellpadding="0" border="0"><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>'


def _note(text, foot):
    body = e(text.replace("**", "").strip()).replace("\n", "<br>")
    return (f'<table {TBL}><tr><td style="{FONT};border-left:3px solid {ACCENT};padding:2px 0 2px 14px;font-size:14px;line-height:1.6;color:{INK}">{body}'
            f'<div style="font-size:12px;color:{MUTED};padding-top:8px">{e(foot)}</div></td></tr></table>')


_HTML = {"todo": _todo, "stats": _stats, "meters": _meters, "table": _table, "note": _note,
         "columns": lambda v: _columns(v, dark=False),
         "text": lambda t: f'<div style="{FONT};font-size:14px;line-height:1.6;color:{TEXT}">{e(t)}</div>'}


# ── Version texte ────────────────────────

def _plain(kind, args):
    if kind == "todo":
        return "\n".join(f"- [{SEV[i[0]][0]}] {i[1]}" + (f"\n  {i[2]}" if i[2] else "") for i in args[0])
    if kind == "stats":
        return "\n".join(f"- {label} : {v}" + (f" ({sub})" if sub else "") for v, label, sub in args[0])
    if kind == "meters":
        return "\n".join(f"- {n} : {p:.0f} % ({d})" for n, p, d, _ in args[0])
    if kind == "table":
        return "\n".join("- " + " | ".join(c["ip"] if isinstance(c, dict) else str(c) for c in r) for r in args[1])
    if kind == "columns":
        return ""
    return "\n".join(str(a) for a in args)


# ── Mail complet ─────────────────────────

def build(kind, title, lead, sections, sev="ok", chart=None, chart_title="", screen="", why="", now=None):
    """
    kind     : nature du mail (« Rapport quotidien »)
    sections : [(titre, type, *arguments)], types : todo, stats, meters, table, note, text, columns
    chart    : histogramme de l'en-tête, [(étiquette, valeur)]
    Retourne (html, texte).
    """
    now = now or datetime.now()
    host = os.uname().nodename
    when = f"{st.JOURS[now.weekday()]} {st.date_fr(now)}, {now:%H:%M}"
    url = DASHBOARD + (f"#{screen}" if screen else "")
    sections = [x for x in sections if x]
    chart_html = (f'<tr><td style="padding:22px 0 0"><div style="{FONT};font-size:12px;color:{HEAD_MUTED};padding-bottom:8px">{e(chart_title)}</div>{_columns(chart)}</td></tr>'
                  if chart else "")
    body = "".join(
        f'<tr><td class="px" style="padding:26px 32px 0">'
        f'<h2 style="{FONT};margin:0 0 12px;font-size:17px;line-height:1.3;font-weight:bold;color:{INK}">{e(t)}</h2>{_HTML[k](*args)}</td></tr>'
        for t, k, *args in sections)
    html = f"""<!DOCTYPE html>
<html lang="fr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="color-scheme" content="light"><meta name="supported-color-schemes" content="light"><title>{e(title)}</title>
<style>@media(max-width:520px){{.px{{padding-left:18px!important;padding-right:18px!important}}.h1{{font-size:22px!important}}}}</style></head>
<body style="margin:0;padding:0;background:{PAGE}">
<div style="display:none;max-height:0;overflow:hidden;opacity:0">{e(lead)}</div>
<table {TBL} style="background:{PAGE}"><tr><td align="center" style="padding:20px 8px">
<table {TBL} style="max-width:660px;background:#ffffff">
<tr><td height="5" style="height:5px;background:{SEV[sev][3]};font-size:0;line-height:0">&nbsp;</td></tr>
<tr><td class="px" bgcolor="{HEAD}" style="background:{HEAD};padding:22px 32px 24px"><table {TBL}>
<tr><td style="{FONT};font-size:13px;line-height:1.5;color:{HEAD_MUTED}"><b style="color:#ffffff">SOC ViaDigiTech</b><br>{e(kind)}, {e(when)}</td></tr>
<tr><td class="h1" style="{FONT};padding-top:16px;font-size:26px;line-height:1.22;font-weight:bold;color:#ffffff">{e(title)}</td></tr>
<tr><td style="{FONT};padding-top:8px;font-size:15px;line-height:1.5;color:{HEAD_TEXT}">{e(lead)}</td></tr>
{chart_html}</table></td></tr>
{body}
<tr><td class="px" style="padding:28px 32px 30px"><table role="presentation" cellspacing="0" cellpadding="0" border="0"><tr><td bgcolor="{ACCENT}" style="background:{ACCENT};border-radius:6px">
<a href="{url}" style="{FONT};display:inline-block;padding:12px 20px;font-size:15px;font-weight:bold;color:#ffffff;text-decoration:none">Ouvrir le dashboard</a></td></tr></table></td></tr>
<tr><td class="px" style="{FONT};padding:16px 32px 22px;border-top:1px solid {LINE};font-size:12px;line-height:1.5;color:{MUTED}">{e(why or "Mail automatique du SOC.")} Serveur {e(host)}.</td></tr>
</table></td></tr></table></body></html>"""
    text = f"SOC ViaDigiTech - {kind}, {when}\n\n{title}\n{lead}\n"
    for t, k, *args in sections:
        p = _plain(k, args)
        if p:
            text += f"\n{t}\n{p}\n"
    text += f"\nDashboard : {url}\n{why or 'Mail automatique du SOC.'} Serveur {host}.\n"
    return html, text


def send(subject, html, text, sender, to, timeout=30):
    msg = MIMEMultipart("alternative")
    msg["Subject"] = subject
    msg["From"] = formataddr(("SOC ViaDigiTech", sender))
    msg["To"] = ", ".join(to)
    msg.attach(MIMEText(text, "plain", "utf-8"))
    msg.attach(MIMEText(html, "html", "utf-8"))
    with smtplib.SMTP("localhost", 25, timeout=timeout) as smtp:
        smtp.sendmail(sender, to, msg.as_string())


def archive(kind, html, day=None):
    """Garde une copie du rapport pour l'écran « Rapports ». kind : quotidien, hebdomadaire, mensuel."""
    os.makedirs(ARCHIVE, exist_ok=True)
    path = f"{ARCHIVE}/{(day or datetime.now()):%Y-%m-%d}-{kind}.html"
    with open(path, "w", encoding="utf-8") as f:
        f.write(html.replace("<head>", '<head><base target="_blank">', 1))   # liens hors du cadre
    return path
