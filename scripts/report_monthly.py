#!/usr/bin/env python3
"""
ViaDigiTech SOC — Rapport mensuel (30 jours)
Exécuté le 1er de chaque mois à 7h via cron.
Génère un rapport HTML sur 30 jours + comparatif M-1 vs M, top IPs, graphique 4 semaines.
"""

import os
import re
import json
import fcntl
import smtplib
import subprocess
from datetime import datetime, timedelta
from collections import Counter
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText

import psutil
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import requests

# ─────────────────────────────────────────
# CONFIG
# ─────────────────────────────────────────
LOCK_FILE      = "/tmp/report_monthly.lock"
MAIL_FROM      = os.environ.get("SOC_MAIL_FROM", "secops@yourdomain.com")
MAIL_TO        = os.environ.get("SOC_MAIL_TO", "admin@yourdomain.com").split(",")
DASHBOARD_URL  = "http://graph.viadigitech.com/soc/"
OLLAMA_URL     = "http://localhost:11434/api/generate"
OLLAMA_MODEL   = "qwen3.5:2b"
OLLAMA_TIMEOUT = 300
AUTH_LOG       = "/var/log/auth.log"
AUDIT_LOG      = "/home/ubuntu/secops/audit_actions.csv"
IMGDIR         = "/var/www/html/viadigitech-reports"
IMG_BASE_URL   = "http://graph.viadigitech.com"
OUTPUT_FILE    = "/var/www/html/viadigitech-reports/monthly_report.html"
MAX_LOG_LINES  = 100000

C = {
    "bg":      "#0f1117", "surface": "#1a1d2e", "border": "#2d3154",
    "accent":  "#6366f1", "green":   "#22c55e", "yellow": "#eab308",
    "red":     "#ef4444", "text":    "#e2e8f0", "muted":  "#64748b",
}

TS = datetime.now().strftime("%Y-%m-%d_%H-%M")

# ─────────────────────────────────────────
# COLLECTE
# ─────────────────────────────────────────

def get_system_metrics():
    cpu    = psutil.cpu_percent(interval=2)
    mem    = psutil.virtual_memory()
    disk   = psutil.disk_usage("/")
    swap   = psutil.swap_memory()
    boot   = datetime.fromtimestamp(psutil.boot_time())
    uptime = datetime.now() - boot
    l1, l5, l15 = psutil.getloadavg()
    ncpu   = psutil.cpu_count()
    return {
        "cpu_percent":   cpu,
        "load_1": round(l1, 2), "load_5": round(l5, 2), "load_15": round(l15, 2),
        "cpu_count":     ncpu,
        "mem_total_gb":  round(mem.total / 1e9, 1),
        "mem_used_gb":   round(mem.used / 1e9, 1),
        "mem_percent":   mem.percent,
        "disk_total_gb": round(disk.total / 1e9, 1),
        "disk_used_gb":  round(disk.used / 1e9, 1),
        "disk_percent":  disk.percent,
        "swap_total_gb": round(swap.total / 1e9, 1),
        "swap_used_gb":  round(swap.used / 1e9, 1),
        "uptime_days":   uptime.days,
        "uptime_hours":  uptime.seconds // 3600,
        "boot_time":     boot.strftime("%d/%m/%Y %H:%M"),
    }

def run_cmd(cmd):
    try:
        r = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=10)
        return r.stdout.strip()
    except Exception:
        return ""

def parse_auth_log_period(since_hours=720):
    """Analyse auth.log sur la période donnée (720h = 30 jours)."""
    failed_ips, failed_users, accepted = Counter(), Counter(), []
    since = datetime.now() - timedelta(hours=since_hours)
    total = 0
    if not os.path.exists(AUTH_LOG):
        return failed_ips, failed_users, accepted, total
    with open(AUTH_LOG, "r", errors="ignore") as f:
        lines = f.readlines()[-MAX_LOG_LINES:]
    year = datetime.now().year
    for line in lines:
        try:
            ts = datetime.strptime(f"{year} {line[:15]}", "%Y %b %d %H:%M:%S")
            if ts < since:
                continue
        except Exception:
            continue
        if "Failed password" in line or "Invalid user" in line:
            total += 1
            ip = re.search(r"from (\d+\.\d+\.\d+\.\d+)", line)
            usr = re.search(r"(?:for (?:invalid user )?|Invalid user )(\S+) from", line)
            if ip:
                failed_ips[ip.group(1)] += 1
            if usr:
                failed_users[usr.group(1)] += 1
        elif "Accepted" in line:
            ip  = re.search(r"from (\d+\.\d+\.\d+\.\d+)", line)
            usr = re.search(r"for (\S+) from", line)
            if ip and usr:
                accepted.append({"user": usr.group(1), "ip": ip.group(1), "time": line[:15].strip()})
    return failed_ips, failed_users, accepted, total

def get_fail2ban_bans_period(since_hours=720):
    """Bans fail2ban sur la période (720h = 30 jours)."""
    bans = Counter()
    since = datetime.now() - timedelta(hours=since_hours)
    log = "/var/log/fail2ban.log"
    if not os.path.exists(log):
        return bans
    with open(log, errors="ignore") as f:
        for line in f:
            if "Ban" not in line:
                continue
            try:
                ts = datetime.strptime(line[:19], "%Y-%m-%d %H:%M:%S")
                if ts < since:
                    continue
            except Exception:
                continue
            m = re.search(r"Ban\s+(\d+\.\d+\.\d+\.\d+)", line)
            if m:
                bans[m.group(1)] += 1
    return bans

def get_bans_per_week(weeks=4):
    """Retourne le nombre de bans par semaine sur `weeks` semaines depuis audit_actions.csv."""
    week_bans = Counter()
    if not os.path.exists(AUDIT_LOG):
        return week_bans
    cutoff = (datetime.now() - timedelta(weeks=weeks)).strftime("%Y-%m-%d")
    with open(AUDIT_LOG, errors="ignore") as f:
        for line in f:
            if line.startswith("timestamp"):
                continue
            parts = line.strip().split(",", 4)
            if len(parts) < 3:
                continue
            try:
                d = parts[0][:10]
                if d >= cutoff and ("BAN_AUTO" in parts[2] or "BAN_OLLAMA" in parts[2]):
                    dt = datetime.strptime(d, "%Y-%m-%d")
                    # Numéro de semaine ISO
                    week_label = dt.strftime("S%V\n%d/%m")
                    week_bans[week_label] += 1
            except Exception:
                pass
    return week_bans

def get_top_subnets(audit_days=30, n=10):
    """Retourne les top /24 par nombre de bans depuis audit_actions.csv."""
    subnet_bans = Counter()
    if not os.path.exists(AUDIT_LOG):
        return subnet_bans
    cutoff = (datetime.now() - timedelta(days=audit_days)).isoformat()
    with open(AUDIT_LOG, errors="ignore") as f:
        for line in f:
            if line.startswith("timestamp"):
                continue
            parts = line.strip().split(",", 4)
            if len(parts) < 3:
                continue
            if parts[0] >= cutoff and ("BAN_AUTO" in parts[2] or "BAN_OLLAMA" in parts[2]):
                ip = parts[1]
                subnet = ".".join(ip.split(".")[:3]) + ".0/24"
                subnet_bans[subnet] += 1
    return subnet_bans

def get_audit_monthly(days=30):
    """Dernières actions audit sur 30 jours."""
    rows = []
    if not os.path.exists(AUDIT_LOG):
        return rows
    cutoff = (datetime.now() - timedelta(days=days)).isoformat()
    with open(AUDIT_LOG, errors="ignore") as f:
        lines = f.readlines()
    for line in reversed(lines[1:]):
        parts = line.strip().split(",", 4)
        if len(parts) >= 4 and parts[0] >= cutoff:
            rows.append(parts)
        if len(rows) >= 100:
            break
    return rows

# ─────────────────────────────────────────
# COMPARATIF M-1 vs M
# ─────────────────────────────────────────

def get_period_stats(offset_days, span_days=30):
    """Statistiques SSH pour une période [now - offset_days - span_days, now - offset_days]."""
    end   = datetime.now() - timedelta(days=offset_days)
    start = end - timedelta(days=span_days)
    total = 0
    bans  = 0
    if not os.path.exists(AUTH_LOG):
        return total, bans
    with open(AUTH_LOG, "r", errors="ignore") as f:
        lines = f.readlines()[-MAX_LOG_LINES:]
    year = datetime.now().year
    for line in lines:
        try:
            ts = datetime.strptime(f"{year} {line[:15]}", "%Y %b %d %H:%M:%S")
            if not (start <= ts < end):
                continue
        except Exception:
            continue
        if "Failed password" in line or "Invalid user" in line:
            total += 1
    log = "/var/log/fail2ban.log"
    if os.path.exists(log):
        with open(log, errors="ignore") as f:
            for line in f:
                if "Ban" not in line:
                    continue
                try:
                    ts = datetime.strptime(line[:19], "%Y-%m-%d %H:%M:%S")
                    if not (start <= ts < end):
                        continue
                    if re.search(r"Ban\s+\d+\.\d+\.\d+\.\d+", line):
                        bans += 1
                except Exception:
                    continue
    return total, bans

# ─────────────────────────────────────────
# GRAPHIQUES
# ─────────────────────────────────────────

def _save(fig, name):
    os.makedirs(IMGDIR, exist_ok=True)
    path = f"{IMGDIR}/monthly-{name}-{TS}.png"
    fig.savefig(path, dpi=110, bbox_inches="tight", facecolor=fig.get_facecolor())
    plt.close(fig)
    return f"{IMG_BASE_URL}/monthly-{name}-{TS}.png"

def chart_bans_par_semaine(week_bans):
    """Graphique barres : bans par semaine sur 4 semaines."""
    today = datetime.now().date()
    labels = []
    values = []
    for i in range(3, -1, -1):
        # Lundi de la semaine i semaines en arrière
        monday = today - timedelta(days=today.weekday()) - timedelta(weeks=i)
        label = monday.strftime("S%V\n%d/%m")
        labels.append(label)
        values.append(week_bans.get(label, 0))

    fig, ax = plt.subplots(figsize=(9, 3.5), facecolor=C["surface"])
    ax.set_facecolor(C["surface"])
    max_v = max(values) if values else 1
    colors = [C["red"] if v == max_v and v > 0 else C["accent"] for v in values]
    bars = ax.bar(labels, values, color=colors, width=0.55, edgecolor="none")
    for bar, v in zip(bars, values):
        if v > 0:
            ax.text(bar.get_x() + bar.get_width() / 2, bar.get_height() + max_v * 0.02,
                    str(v), ha="center", va="bottom", color=C["text"], fontsize=10, fontweight="bold")
    ax.set_title("Bans automatiques — 4 dernières semaines", color=C["text"], fontsize=12, fontweight="bold", pad=10)
    ax.tick_params(colors=C["text"], labelsize=9)
    ax.spines[:].set_color(C["border"])
    ax.set_ylabel("Bans", color=C["muted"], fontsize=9)
    fig.tight_layout()
    return _save(fig, "bans_par_semaine")

def chart_top_ips(failed_ips, n=10):
    """Graphique barres horizontales : top IPs attaquantes sur 30 jours."""
    if not failed_ips:
        return None
    top = failed_ips.most_common(n)
    ips, counts = zip(*top)
    fig, ax = plt.subplots(figsize=(9, max(3, len(top) * 0.55)), facecolor=C["surface"])
    ax.set_facecolor(C["surface"])
    colors = [C["red"] if c == max(counts) else C["accent"] for c in counts]
    bars = ax.barh(list(ips), list(counts), color=colors, height=0.6, edgecolor="none")
    for bar, count in zip(bars, counts):
        ax.text(bar.get_width() + max(counts) * 0.01, bar.get_y() + bar.get_height() / 2,
                str(count), va="center", color=C["text"], fontsize=9)
    ax.set_xlabel("Tentatives SSH", color=C["muted"], fontsize=9)
    ax.set_title("Top 10 IPs attaquantes — 30 jours", color=C["text"], fontsize=12, fontweight="bold", pad=10)
    ax.tick_params(colors=C["text"], labelsize=8)
    ax.spines[:].set_color(C["border"])
    ax.set_xlim(0, max(counts) * 1.18)
    ax.invert_yaxis()
    fig.tight_layout()
    return _save(fig, "top_ips")

# ─────────────────────────────────────────
# ANALYSE IA OLLAMA
# ─────────────────────────────────────────

def ollama_query(prompt, timeout=OLLAMA_TIMEOUT):
    try:
        resp = requests.post(OLLAMA_URL,
            json={"model": OLLAMA_MODEL, "prompt": prompt, "stream": False, "think": False},
            timeout=timeout)
        resp.raise_for_status()
        return resp.json().get("response", "").strip()
    except Exception as e:
        return f"[Analyse indisponible : {e}]"

def build_monthly_ai_analysis(metrics, failed_ips, total_attempts,
                               bans, total_m, bans_m, total_m1, bans_m1,
                               top_subnets):
    now = datetime.now()
    mois_nom = now.strftime("%B %Y")

    delta_att  = total_m - total_m1
    delta_bans = bans_m  - bans_m1
    delta_att_txt  = f"+{delta_att}"  if delta_att  >= 0 else str(delta_att)
    delta_bans_txt = f"+{delta_bans}" if delta_bans >= 0 else str(delta_bans)

    top_ips_str = str(failed_ips.most_common(5))
    top_subnets_str = str(top_subnets.most_common(5))

    prompt = f"""IMPORTANT : réponds UNIQUEMENT en français, sans mélanger d'autres langues.

Tu es l'analyste SOC du serveur VPS ViaDigiTech. Voici le bilan mensuel ({mois_nom}) :

MÉTRIQUES ACTUELLES :
- CPU : {metrics['cpu_percent']}% | RAM : {metrics['mem_percent']}% | Disque : {metrics['disk_percent']}%

SÉCURITÉ SSH — 30 DERNIERS JOURS :
- Tentatives totales : {total_attempts}
- IPs uniques : {len(failed_ips)}
- Top 5 IPs attaquantes : {top_ips_str}
- Top 5 sous-réseaux /24 : {top_subnets_str}
- Bans fail2ban total : {sum(bans.values())}

COMPARATIF MOIS PRÉCÉDENT :
- Tentatives SSH : {total_m} ce mois vs {total_m1} le mois précédent ({delta_att_txt})
- Bans fail2ban : {bans_m} ce mois vs {bans_m1} le mois précédent ({delta_bans_txt})

Rédige un bilan mensuel en 4 points numérotés, en français :
1. BILAN GLOBAL : résume le mois en 2 phrases (menace globale, tendance)
2. POINTS CHAUDS : les 2-3 éléments les plus préoccupants ce mois
3. ÉVOLUTION vs M-1 : interprète le comparatif (aggravation / amélioration / stable)
4. RECOMMANDATIONS : 2-3 actions concrètes à envisager pour le mois prochain

Maximum 250 mots. Sois factuel et opérationnel. Signe "— SOC IA ViaDigiTech"."""

    print("  → Synthèse mensuelle IA...")
    return ollama_query(prompt)

# ─────────────────────────────────────────
# TEMPLATE HTML
# ─────────────────────────────────────────

def _color(val, warn=70, crit=85):
    return "#b42318" if val >= crit else ("#854d0e" if val >= warn else "#15803d")

def _dot(val, warn=70, crit=85):
    return "dot-red" if val >= crit else ("dot-yellow" if val >= warn else "dot-green")

def build_html(metrics, failed_ips, total_attempts, accepted,
               bans, week_bans, top_subnets, ai_analysis, charts,
               total_m, bans_m, total_m1, bans_m1):
    now = datetime.now()
    hostname = os.uname().nodename
    mois_nom = now.strftime("%B %Y")
    mois_prev = (now.replace(day=1) - timedelta(days=1)).strftime("%B %Y")

    delta_att  = total_m - total_m1
    delta_bans = bans_m  - bans_m1

    def delta_badge(d):
        if d > 0:
            return f'<span style="color:#b42318">&#9650; +{d}</span>'
        elif d < 0:
            return f'<span style="color:#15803d">&#9660; {d}</span>'
        return '<span style="color:#475569">= 0</span>'

    # Top 10 IPs
    top_ips_rows = "".join(
        f'<tr><td style="color:#475569;width:28px">{i}</td>'
        f'<td style="font-family:monospace;color:#4338ca">{ip}</td>'
        f'<td style="text-align:right;padding-right:16px;font-weight:700;color:#b42318">{cnt}</td></tr>'
        for i, (ip, cnt) in enumerate(failed_ips.most_common(10), 1)
    )

    # Top /24
    top_subnet_rows = "".join(
        f'<tr><td style="color:#475569;width:28px">{i}</td>'
        f'<td style="font-family:monospace;color:#5b21b6">{subnet}</td>'
        f'<td style="text-align:right;padding-right:16px;font-weight:700;color:#9a3412">{cnt}</td></tr>'
        for i, (subnet, cnt) in enumerate(top_subnets.most_common(10), 1)
    )

    # Audit récent
    audit_rows = ""
    for parts in get_audit_monthly(30)[:30]:
        ts = parts[0][11:16] if len(parts[0]) > 15 else parts[0][:10]
        action_color = "#b42318" if "BAN" in parts[2] else "#475569"
        audit_rows += (
            f"<tr><td style='padding:5px;border:1px solid #e2e8f0;color:#475569;font-size:11px'>{parts[0][:10]} {ts}</td>"
            f"<td style='padding:5px;border:1px solid #e2e8f0;font-family:monospace;font-size:11px'>{parts[1]}</td>"
            f"<td style='padding:5px;border:1px solid #e2e8f0;font-size:11px;color:{action_color}'>{parts[2]}</td>"
            f"<td style='padding:5px;border:1px solid #e2e8f0;font-size:11px'>{parts[3]}%</td></tr>"
        )

    def img(url, alt, mt=12):
        return f'<img src="{url}" width="100%" style="border-radius:8px;margin-top:{mt}px;display:block" alt="{alt}">' if url else ""

    def fmt(text):
        return text.replace("\n", "<br>").replace("  ", "&nbsp;&nbsp;")

    cpu_c  = _color(metrics["cpu_percent"], 60, 80)
    mem_c  = _color(metrics["mem_percent"], 70, 85)
    disk_c = _color(metrics["disk_percent"], 75, 88)

    return f"""<!DOCTYPE html>
<html lang="fr">
<head>
<meta charset="UTF-8">
<title>SOC — Rapport Mensuel {mois_nom}</title>
<style>
  *{{box-sizing:border-box;margin:0;padding:0}}
    body{{background:#f1f5f9;font-family:-apple-system,'Segoe UI',Roboto,sans-serif;color:#172033;padding:20px}}
  .w{{max-width:780px;margin:0 auto}}
    .card{{background:#ffffff;border:1px solid #cbd5e1;border-radius:8px;padding:24px;margin-bottom:16px}}
    .title{{font-size:13px;font-weight:600;color:#334155;text-transform:uppercase;letter-spacing:1px;margin-bottom:16px;padding-bottom:10px;border-bottom:1px solid #cbd5e1}}
    .metric{{background:#f8fafc;border:1px solid #cbd5e1;border-radius:8px;padding:14px;text-align:center}}
    .mval{{font-size:22px;font-weight:700;color:#172033}}
    .mlabel{{font-size:11px;color:#334155;margin-top:3px;text-transform:uppercase;letter-spacing:.5px;font-weight:600}}
    .msub{{font-size:11px;color:#475569;margin-top:2px}}
    .pill{{display:inline-flex;align-items:center;gap:6px;background:#f8fafc;border:1px solid #cbd5e1;border-radius:20px;padding:6px 12px;font-size:12px;margin:3px;color:#172033}}
  .dot{{width:7px;height:7px;border-radius:50%}}
  .dot-green{{background:#22c55e;box-shadow:0 0 5px #22c55e}}
  .dot-yellow{{background:#eab308;box-shadow:0 0 5px #eab308}}
  .dot-red{{background:#ef4444;box-shadow:0 0 5px #ef4444}}
  table{{width:100%;border-collapse:collapse;font-size:13px}}
    th{{background:#eaf0f6;padding:9px 10px;text-align:left;color:#334155;font-size:11px;font-weight:700;text-transform:uppercase;letter-spacing:.5px;border-bottom:1px solid #cbd5e1}}
    td{{padding:9px 10px;border-bottom:1px solid #e2e8f0;color:#172033}}
  tr:last-child td{{border-bottom:none}}
    .ai-box{{background:#eff6ff;border:1px solid #c7d2fe;border-left:3px solid #4338ca;border-radius:8px;padding:18px;font-size:13px;line-height:1.75;color:#172033}}
</style>
</head>
<body>
<div class="w">

<!-- HEADER -->
<div class="card" style="border-top:3px solid #5b21b6">
  <div style="display:flex;justify-content:space-between;align-items:flex-start;flex-wrap:wrap;gap:12px">
    <div>
    <div style="font-size:22px;font-weight:700;color:#172033">&#128737; AI SecOps — Rapport Mensuel</div>
    <div style="font-size:13px;color:#334155;margin-top:4px">{hostname} &nbsp;&#183;&nbsp; {mois_nom} &nbsp;&#183;&nbsp; {now.strftime('%d/%m/%Y %H:%M')}</div>
    </div>
    <div style="background:#eaf0f6;border:1px solid #cbd5e1;border-radius:20px;padding:7px 16px;font-size:12px;color:#172033;white-space:nowrap">
      Uptime {metrics['uptime_days']}j {metrics['uptime_hours']}h
    </div>
  </div>
  <div style="margin-top:16px;display:flex;flex-wrap:wrap">
    <span class="pill"><span class="dot {_dot(metrics['cpu_percent'],60,80)}"></span>CPU {metrics['cpu_percent']}%</span>
    <span class="pill"><span class="dot {_dot(metrics['mem_percent'],70,85)}"></span>RAM {metrics['mem_percent']}%</span>
    <span class="pill"><span class="dot {_dot(metrics['disk_percent'],75,88)}"></span>Disque {metrics['disk_percent']}%</span>
    <span class="pill"><span class="dot dot-red"></span>{total_attempts} tentatives SSH (30j)</span>
    <span class="pill"><span class="dot dot-yellow"></span>{sum(bans.values())} bans (30j)</span>
  </div>
</div>

<!-- SYNTHESE IA MENSUELLE -->
<div class="card" style="border-top:3px solid #4338ca">
  <div style="display:flex;align-items:center;gap:10px;margin-bottom:14px">
    <span style="font-size:22px">&#129302;</span>
    <div>
    <div style="font-weight:700;color:#172033;font-size:15px">Bilan du mois de {mois_nom}</div>
    <div style="font-size:11px;color:#4338ca;font-weight:600;letter-spacing:.5px">SYNTHESE MENSUELLE &middot; {OLLAMA_MODEL.upper()}</div>
    </div>
  </div>
  <div class="ai-box">{fmt(ai_analysis)}</div>
</div>

<!-- COMPARATIF M vs M-1 -->
<div class="card">
  <div class="title">&#128202; Comparatif — {mois_nom} vs {mois_prev}</div>
  <div style="display:grid;grid-template-columns:repeat(2,1fr);gap:10px;margin-bottom:16px">
    <div class="metric">
    <div class="mval" style="color:#b42318">{total_m}</div>
      <div class="mlabel">Tentatives SSH (M)</div>
      <div class="msub">{delta_badge(delta_att)} vs M-1 ({total_m1})</div>
    </div>
    <div class="metric">
    <div class="mval" style="color:#854d0e">{bans_m}</div>
      <div class="mlabel">Bans fail2ban (M)</div>
      <div class="msub">{delta_badge(delta_bans)} vs M-1 ({bans_m1})</div>
    </div>
  </div>
</div>

<!-- METRIQUES SYSTEME -->
<div class="card">
  <div class="title">&#128421; Métriques Système (actuelles)</div>
  <div style="display:grid;grid-template-columns:repeat(4,1fr);gap:10px">
    <div class="metric"><div class="mval" style="color:{cpu_c}">{metrics['cpu_percent']}%</div><div class="mlabel">CPU</div><div class="msub">Load {metrics['load_1']}/{metrics['load_5']}</div></div>
    <div class="metric"><div class="mval" style="color:{mem_c}">{metrics['mem_percent']}%</div><div class="mlabel">RAM</div><div class="msub">{metrics['mem_used_gb']}/{metrics['mem_total_gb']} Go</div></div>
    <div class="metric"><div class="mval" style="color:{disk_c}">{metrics['disk_percent']}%</div><div class="mlabel">Disque</div><div class="msub">{metrics['disk_used_gb']}/{metrics['disk_total_gb']} Go</div></div>
    <div class="metric"><div class="mval" style="color:#15803d">{metrics['swap_used_gb']}G</div><div class="mlabel">Swap</div><div class="msub">/{metrics['swap_total_gb']} Go</div></div>
  </div>
</div>

<!-- GRAPHIQUE BANS 4 SEMAINES -->
<div class="card">
  <div class="title">&#128200; Graphique bans automatiques — 4 semaines</div>
  {img(charts.get('bans_par_semaine'), 'Bans 4 semaines', 0)}
</div>

<!-- TOP 10 IPs + TOP /24 -->
<div class="card">
  <div class="title">&#128272; Sécurité SSH — 30 jours</div>
  <div style="display:grid;grid-template-columns:repeat(3,1fr);gap:10px;margin-bottom:16px">
    <div class="metric"><div class="mval" style="color:#b42318">{total_attempts}</div><div class="mlabel">Tentatives</div></div>
    <div class="metric"><div class="mval" style="color:#854d0e">{len(failed_ips)}</div><div class="mlabel">IPs uniques</div></div>
    <div class="metric"><div class="mval" style="color:#15803d">{len(accepted)}</div><div class="mlabel">Connexions légitimes</div></div>
  </div>
  {img(charts.get('top_ips'), 'Top IPs attaquantes')}
  <div style="margin-top:18px">
    <div style="font-size:11px;color:#334155;font-weight:600;text-transform:uppercase;letter-spacing:1px;margin-bottom:8px">Top 10 IPs attaquantes (30 jours)</div>
    <table><thead><tr><th>#</th><th>IP</th><th style="text-align:right;padding-right:16px">Tentatives</th></tr></thead>
    <tbody>{top_ips_rows}</tbody></table>
  </div>
  <div style="margin-top:18px">
    <div style="font-size:11px;color:#334155;font-weight:600;text-transform:uppercase;letter-spacing:1px;margin-bottom:8px">Top 10 sous-réseaux /24 bannés (30 jours)</div>
    <table><thead><tr><th>#</th><th>Sous-réseau</th><th style="text-align:right;padding-right:16px">Bans</th></tr></thead>
    <tbody>{top_subnet_rows}</tbody></table>
  </div>
</div>

<!-- AUDIT ACTIONS -->
{"" if not audit_rows else '<div class="card"><div class="title">&#128269; Audit actions SOC — 30 jours</div><table><thead><tr><th>Horodatage</th><th>IP</th><th>Action</th><th>Score</th></tr></thead><tbody>' + audit_rows + '</tbody></table></div>'}

<!-- FOOTER -->
<div style="text-align:center;margin-top:8px;padding:16px;border-top:1px solid #cbd5e1">
    <a href="{DASHBOARD_URL}" style="display:inline-block;background:#0f766e;border:1px solid #0f766e;color:#ffffff;text-decoration:none;padding:9px 22px;border-radius:6px;font-size:13px;font-weight:600;margin-bottom:12px">
    &#128421; Ouvrir le Dashboard SOC
  </a>
    <div style="font-size:11px;color:#475569;margin-top:8px">
        <span style="color:#334155">AI SecOps Monthly &middot; {hostname} &middot; {mois_nom} &middot; {now.strftime('%d/%m/%Y %H:%M')} &middot; {OLLAMA_MODEL}</span>
  </div>
</div>

</div>
</body>
</html>"""

# ─────────────────────────────────────────
# ENVOI MAIL
# ─────────────────────────────────────────

def send_mail(html, subject):
    msg = MIMEMultipart("alternative")
    msg["Subject"] = subject
    msg["From"]    = MAIL_FROM
    msg["To"]      = ", ".join(MAIL_TO)
    msg.attach(MIMEText(html, "html", "utf-8"))
    with smtplib.SMTP("localhost", 25, timeout=30) as s:
        s.sendmail(MAIL_FROM, MAIL_TO, msg.as_string())

# ─────────────────────────────────────────
# MAIN
# ─────────────────────────────────────────

def main():
    # Lock anti double exécution
    lockf = open(LOCK_FILE, "w")
    try:
        fcntl.flock(lockf, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        print(f"[{datetime.now():%H:%M:%S}] Rapport mensuel déjà en cours — abandon.")
        return

    now = datetime.now()
    mois_nom = now.strftime("%B %Y")
    print(f"[{now:%H:%M:%S}] Rapport mensuel — {mois_nom}")

    print(f"[{now:%H:%M:%S}] Collecte métriques système...")
    metrics = get_system_metrics()

    print(f"[{now:%H:%M:%S}] Analyse logs SSH (30 jours)...")
    failed_ips, failed_users, accepted, total = parse_auth_log_period(720)
    bans = get_fail2ban_bans_period(720)
    week_bans = get_bans_per_week(4)

    print(f"[{now:%H:%M:%S}] Calcul top /24...")
    top_subnets = get_top_subnets(30)

    print(f"[{now:%H:%M:%S}] Comparatif M vs M-1...")
    total_m,  bans_m  = get_period_stats(0,  30)
    total_m1, bans_m1 = get_period_stats(30, 30)

    print(f"[{now:%H:%M:%S}] Génération des graphiques...")
    charts = {
        "bans_par_semaine": chart_bans_par_semaine(week_bans),
        "top_ips":          chart_top_ips(failed_ips),
    }
    print(f"  Graphiques : {[k for k, v in charts.items() if v]}")

    print(f"[{now:%H:%M:%S}] Synthèse mensuelle IA Ollama (peut prendre 1-3 min)...")
    ai_analysis = build_monthly_ai_analysis(
        metrics, failed_ips, total,
        bans, total_m, bans_m, total_m1, bans_m1,
        top_subnets
    )

    print(f"[{now:%H:%M:%S}] Assemblage HTML...")
    html = build_html(
        metrics, failed_ips, total, accepted,
        bans, week_bans, top_subnets, ai_analysis, charts,
        total_m, bans_m, total_m1, bans_m1
    )

    # Sauvegarde locale
    os.makedirs(os.path.dirname(OUTPUT_FILE), exist_ok=True)
    with open(OUTPUT_FILE, "w") as f:
        f.write(html)
    print(f"[{now:%H:%M:%S}] Rapport HTML sauvegardé → {OUTPUT_FILE}")

    # Sujet mail avec niveau de menace
    ban_count = sum(bans.values())
    if ban_count > 400 or total > 8000:
        icon, label = "&#128308;", "CRITIQUE"
    elif ban_count > 200 or total > 4000:
        icon, label = "&#128992;", "ELEVEE"
    elif ban_count > 50 or total > 1000:
        icon, label = "&#128993;", "MODEREE"
    else:
        icon, label = "&#128994;", "NORMALE"

    mois_annee = now.strftime("%B %Y")
    subject = f"[SOC] Rapport mensuel ViaDigiTech — {mois_annee} · Menace {label} · {ban_count} bans · {total} tentatives SSH"
    print(f"[{now:%H:%M:%S}] Envoi mail à {MAIL_TO}...")
    send_mail(html, subject)
    print(f"[{now:%H:%M:%S}] Rapport mensuel envoyé.")

if __name__ == "__main__":
    main()
