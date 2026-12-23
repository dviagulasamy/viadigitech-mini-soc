#!/usr/bin/env python3
"""
ViaDigiTech SOC — Écran « Santé » du dashboard.
Alertes envoyées, prévision disque, exposition des ports, certificats, conteneurs arrêtés.
Lecture seule. Chaque bloc échoue séparément sans casser le dashboard.
"""

import glob
import gzip
import json
import os
import re
import socket
import ssl
import subprocess
from datetime import datetime, timedelta
from html import escape

BASE          = "/home/ubuntu/secops"
METRICS_CSV   = f"{BASE}/metrics_history.csv"
DETECTOR_LOG  = f"{BASE}/detector.log"
ALERT_HISTORY = f"{BASE}/alert_history.jsonl"
CERT_CACHE    = f"{BASE}/cert_cache.json"
DOMAINS       = [f"{d}.viadigitech.com" for d in ("n8n", "graph", "pdf", "soc")]
EXPECTED_PUBLIC = {22, 80, 443, 2222}  # 2222 = honeypot
DISK_LIMIT    = 90
CERT_TTL_H    = 6

RED, ORANGE, GREEN, GREY = "#ef4444", "#f59e0b", "#22c55e", "#94a3b8"


def _run(cmd):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=10).stdout
    except Exception:
        return ""


# ── Alertes ──────────────────────────────

def mails_per_day(days=7):
    """Mails d'alerte par jour, d'après les logs du détecteur (rotation à minuit)."""
    today = datetime.now().date()
    counts = {today - timedelta(days=i): [0, 0] for i in range(days)}
    for path in glob.glob(DETECTOR_LOG + "*"):
        if path == DETECTOR_LOG:
            day = today
        else:
            day = (datetime.fromtimestamp(os.path.getmtime(path)) - timedelta(hours=1)).date()
        if day not in counts:
            continue
        opener = gzip.open if path.endswith(".gz") else open
        with opener(path, "rt", errors="ignore") as f:
            for line in f:
                if line.startswith("Alerte immédiate envoyée"):
                    counts[day][0] += 1
                elif line.startswith("Alerte envoyée"):
                    counts[day][1] += 1
    return [(d, c[0], c[1]) for d, c in sorted(counts.items())]


def recent_alerts(n=8):
    if not os.path.exists(ALERT_HISTORY):
        return []
    rows = []
    with open(ALERT_HISTORY) as f:
        for line in f.readlines()[-n:]:
            try:
                rows.append(json.loads(line))
            except ValueError:
                pass
    return rows[::-1]


# ── Disque ───────────────────────────────

def disk_forecast():
    """Tendance depuis la dernière purge (chute > 2 points). Retourne (actuel, pts/jour, jours restants)."""
    pts = []
    with open(METRICS_CSV) as f:
        for line in f:
            p = line.strip().split(",")
            try:
                pts.append((datetime.strptime(p[0], "%Y-%m-%d %H:%M").timestamp() / 86400, float(p[3])))
            except (ValueError, IndexError):
                pass
    if not pts:
        return None, None, None
    start = 0
    for i in range(1, len(pts)):
        if pts[i - 1][1] - pts[i][1] > 2:
            start = i
    current, seg = pts[-1][1], pts[start:]
    if seg[-1][0] - seg[0][0] < 1:   # moins de 24 h : pas de tendance fiable
        return current, None, None
    mx = sum(x for x, _ in seg) / len(seg)
    my = sum(y for _, y in seg) / len(seg)
    slope = sum((x - mx) * (y - my) for x, y in seg) / sum((x - mx) ** 2 for x, _ in seg)
    left = (DISK_LIMIT - current) / slope if slope > 0.02 and current < DISK_LIMIT else None
    return current, slope, left


# ── Ports ────────────────────────────────

def parse_docker_ports(text):
    """'0.0.0.0:8000->8080/tcp, 0.0.0.0:80-81->80-81/tcp' → {8000: 8080, 80: 80, 81: 81}"""
    out = {}
    for a, b, c, d in re.findall(r":(\d+)(?:-(\d+))?->(\d+)(?:-(\d+))?/tcp", text):
        for i in range(int(b or a) - int(a) + 1):
            out[int(a) + i] = int(c) + i
    return out


def port_exposure(containers):
    """[(port, service, état, paquets bloqués)] ; état : public / expose / bloque / inconnu."""
    docker = {}
    for name, _, ports in containers:
        for host, inner in parse_docker_ports(ports).items():
            docker[host] = (name, inner)

    listening = {}
    for line in _run(["sudo", "-n", "ss", "-H", "-tlnp"]).splitlines():
        cols = line.split()
        if len(cols) < 4:
            continue
        addr, _, port = cols[3].rpartition(":")
        if addr.startswith("127.") or addr == "[::1]" or not port.isdigit():
            continue
        m = re.search(r'\(\("([^"]+)"', line)
        listening[int(port)] = m.group(1) if m else "?"

    chain = _run(["sudo", "-n", "iptables", "-w", "2", "-xvnL", "BLOCK-PUBLIC"])
    dropped = {int(p): int(n) for n, p in re.findall(r"^\s*(\d+)\s+\d+\s+DROP.*ctorigdstport (\d+)", chain, re.M)}
    user_rules = _run(["sudo", "-n", "iptables", "-w", "2", "-S", "DOCKER-USER"])
    jump_ok = "-j BLOCK-PUBLIC" in user_rules
    inner_drop = {int(p) for p in re.findall(r"--dport (\d+) -j DROP", user_rules)}
    ufw = _run(["sudo", "-n", "ufw", "status", "verbose"])
    ufw_known = "Status: active" in ufw
    ufw_open = {int(p) for p in re.findall(r"^(\d+)(?:/tcp)?(?: \([^)]*\))?\s+ALLOW(?: IN)?\s+Anywhere", ufw, re.M)}

    rows = []
    for port, proc in sorted(listening.items()):
        if port in docker:
            name, inner = docker[port]
            blocked = (jump_ok and port in dropped) or inner in inner_drop
            state = "bloque" if blocked else ("expose" if user_rules else "inconnu")
        else:
            name = proc
            state = ("expose" if port in ufw_open else "bloque") if ufw_known else "inconnu"
        if state == "expose" and port in EXPECTED_PUBLIC:
            state = "public"
        rows.append((port, name, state, dropped.get(port)))
    return rows


# ── Certificats ──────────────────────────

def _cert_expiry(domain):
    ctx = ssl.create_default_context()
    with socket.create_connection((domain, 443), timeout=5) as s:
        with ctx.wrap_socket(s, server_hostname=domain) as t:
            return ssl.cert_time_to_seconds(t.getpeercert()["notAfter"])


def certificates():
    """[(domaine, jours restants ou None)] — vérifié au plus toutes les 6 h."""
    now = datetime.now().timestamp()
    try:
        with open(CERT_CACHE) as f:
            cache = json.load(f)
    except (OSError, ValueError):
        cache = {}
    if now - cache.get("checked", 0) > CERT_TTL_H * 3600 or set(cache.get("certs", {})) != set(DOMAINS):
        certs = {}
        for d in DOMAINS:
            try:
                certs[d] = _cert_expiry(d)
            except Exception:
                certs[d] = None
        cache = {"checked": now, "certs": certs}
        with open(CERT_CACHE, "w") as f:
            json.dump(cache, f)
    return [(d, None if e is None else int((e - now) / 86400)) for d, e in cache["certs"].items()]


# ── Conteneurs ───────────────────────────

def all_containers():
    out = _run(["sudo", "-n", "docker", "ps", "-a", "--format", "{{.Names}}\t{{.Status}}\t{{.Ports}}"])
    return [tuple((l + "\t\t").split("\t")[:3]) for l in out.splitlines() if l]


# ── Rendu ────────────────────────────────

def _tile(value, label, sub, color):
    return (f'<div class="card"><div class="stat-big" style="color:{color}">{escape(str(value))}</div>'
            f'<div class="stat-label">{escape(label)}</div><div class="stat-sub">{escape(sub)}</div></div>')


def _pill(text, color):
    return f'<span style="font-size:11px;font-weight:600;color:{color};white-space:nowrap">● {escape(text)}</span>'


def _card(title, body):
    return f'<div class="card" style="min-width:0"><h2>{escape(title)}</h2>{body}</div>'


def _safe(fn, default):
    try:
        return fn()
    except Exception as e:
        print(f"[Santé] {getattr(fn, '__name__', 'bloc')} indisponible : {e}")
        return default


def build_ops_screen():
    containers = _safe(all_containers, [])
    mails      = _safe(mails_per_day, [])
    alerts     = _safe(recent_alerts, [])
    disk, slope, left = _safe(disk_forecast, (None, None, None))
    ports      = _safe(lambda: port_exposure(containers), [])
    certs      = _safe(certificates, [])

    # Tuiles
    today_total = sum(mails[-1][1:]) if mails else "?"
    exposed = [p for p in ports if p[2] == "expose"]
    valid = [d for _, d in certs if d is not None]
    failed = [n for n, d in certs if d is None]
    load = os.getloadavg()[2] / (os.cpu_count() or 1) * 100
    if left is not None:
        disk_val, disk_sub = f"{left:.0f} j", f"avant {DISK_LIMIT}% au rythme actuel ({slope:+.1f} pt/j)"
    elif disk is None:
        disk_val, disk_sub = "?", "pas de mesures"
    elif slope is None:
        disk_val, disk_sub = f"{disk:.0f}%", "tendance dès 24 h de mesures"
    else:
        disk_val, disk_sub = f"{disk:.0f}%", "seuil dépassé" if disk >= DISK_LIMIT else "stable"
    disk_col = GREY if disk is None else RED if disk >= DISK_LIMIT or (left is not None and left < 7) \
        else ORANGE if left is not None and left < 30 else GREEN
    tiles = (
        _tile(today_total, "Mails d'alerte aujourd'hui", "envoyés par le détecteur", GREY) +
        _tile(disk_val, "Prévision disque", disk_sub, disk_col) +
        _tile(len(exposed) if ports else "?", "Ports exposés à vérifier",
              "hors 22, 80, 443 et honeypot", GREY if not ports else RED if exposed else GREEN) +
        _tile(f"{min(valid)} j" if valid else "?", "Prochaine expiration de certificat",
              f"{len(failed)} domaine sans HTTPS valide" if failed else "tous les domaines répondent",
              GREY if not valid else RED if min(valid) < 7 else ORANGE if min(valid) < 21 or failed else GREEN) +
        _tile(f"{load:.0f}%", "Charge CPU sur 15 min", "alerte à partir de 90%",
              RED if load >= 90 else ORANGE if load >= 70 else GREEN)
    )

    # Mails / jour
    top = max((c + r for _, c, r in mails), default=0) or 1
    bars = "".join(
        f'<div style="flex:1;text-align:center;min-width:0" title="{c} critique(s), {r} avertissement(s)">'
        f'<div style="font-size:11px;font-weight:600;margin-bottom:4px">{c + r}</div>'
        f'<div style="height:110px;display:flex;flex-direction:column;justify-content:flex-end">'
        f'<div style="height:{r / top * 100:.0f}%;background:{ORANGE};border-radius:3px 3px 0 0"></div>'
        f'<div style="height:{c / top * 100:.0f}%;background:{RED}"></div></div>'
        f'<div style="font-size:10px;color:var(--muted);margin-top:5px">{d:%d/%m}</div></div>'
        for d, c, r in mails)
    mail_body = (f'<div style="display:flex;gap:8px">{bars}</div>'
                 f'<div style="display:flex;gap:16px;margin-top:10px">{_pill("Critiques", RED)}{_pill("Avertissements", ORANGE)}</div>')

    # Dernières alertes
    if alerts:
        rows = "".join(
            f'<tr><td style="color:var(--muted);font-size:11px;white-space:nowrap">'
            f'{escape(a["ts"][8:10] + "/" + a["ts"][5:7] + " " + a["ts"][11:16])}</td>'
            f'<td>{_pill("Critique" if a["niveau"] == "CRITIQUE" else "Avert.", RED if a["niveau"] == "CRITIQUE" else ORANGE)}</td>'
            f'<td style="font-size:12px;overflow-wrap:anywhere">{escape(a["message"])}</td></tr>' for a in alerts)
        alert_body = f'<div class="table-wrap"><table><tbody>{rows}</tbody></table></div>'
    else:
        alert_body = '<div style="color:var(--muted);font-size:13px">Aucune alerte depuis le début du suivi (23/12/2026).</div>'

    # Ports
    labels = {"public": ("Public (prévu)", GREY), "expose": ("Exposé", RED),
              "bloque": ("Bloqué", GREEN), "inconnu": ("Inconnu", ORANGE)}
    order = {"expose": 0, "inconnu": 1, "public": 2, "bloque": 3}
    rows = "".join(
        f'<tr><td style="font-family:monospace">{p}</td><td style="font-size:12px;overflow-wrap:anywhere">{escape(n)}</td>'
        f'<td>{_pill(*labels[s])}</td><td style="text-align:right">{"—" if k is None else k}</td></tr>'
        for p, n, s, k in sorted(ports, key=lambda x: (order[x[2]], x[0])))
    port_body = ('<div class="table-wrap" style="max-height:420px;overflow-y:auto"><table><thead><tr><th style="text-align:left">Port</th>'
                 '<th style="text-align:left">Service</th><th style="text-align:left">Internet</th>'
                 f'<th style="text-align:right">Paquets rejetés</th></tr></thead><tbody>{rows}</tbody></table></div>'
                 '<div class="stat-sub">D\'après les règles du pare-feu, sans test depuis l\'extérieur.</div>') \
        if ports else '<div style="color:var(--muted);font-size:13px">Pare-feu illisible.</div>'

    # Certificats
    rows = "".join(
        f'<tr><td style="font-size:12px;overflow-wrap:anywhere">{escape(d)}</td><td style="text-align:right">'
        + (_pill("Pas de HTTPS valide", RED) if n is None else
           _pill(f"{n} jours", RED if n < 7 else ORANGE if n < 21 else GREEN)) + '</td></tr>' for d, n in certs)
    cert_body = f'<table><tbody>{rows}</tbody></table>'

    # Conteneurs en défaut
    bad = [(n, s) for n, s, _ in containers if not s.startswith("Up") or "unhealthy" in s]
    if not containers:
        cont_body = '<div style="color:var(--muted);font-size:13px">Docker illisible.</div>'
    elif bad:
        cont_body = '<table><tbody>' + "".join(
            f'<tr><td style="font-size:12px;overflow-wrap:anywhere">{escape(n)}</td>'
            f'<td style="text-align:right">{_pill(s, RED)}</td></tr>' for n, s in bad) + '</tbody></table>'
    else:
        cont_body = f'<div style="color:{GREEN};font-size:13px">Les {len(containers)} conteneurs tournent.</div>'

    return f'''<div class="screen" id="screen-ops">
  <div class="grid g5" style="margin-bottom:14px">{tiles}</div>
  <div class="grid g2 ops-2" style="margin-bottom:14px">
    {_card("Mails d'alerte — 7 jours", mail_body)}
    {_card("Dernières alertes", alert_body)}
  </div>
  <div class="grid g2 ops-2">
    {_card("Exposition des ports", port_body)}
    <div style="display:flex;flex-direction:column;gap:14px;min-width:0">
      {_card("Certificats HTTPS", cert_body)}
      {_card("Conteneurs arrêtés ou en défaut", cont_body)}
    </div>
  </div>
</div>'''


if __name__ == "__main__":
    print(build_ops_screen())
