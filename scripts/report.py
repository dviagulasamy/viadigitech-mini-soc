#!/usr/bin/env python3
"""
AI SecOps Daily Report — ViaDigiTech
Points à traiter, sécurité SSH, état du serveur, commentaire de l'IA locale.
"""

import os
import json
import fcntl
import subprocess
from datetime import datetime, timedelta
from collections import Counter

import psutil
import requests

import dashboard_home as home
import mail_theme as mt
import soc_stats as st

# ─────────────────────────────────────────
# CONFIG
# ─────────────────────────────────────────
LOCK_FILE     = "/tmp/report_daily.lock"
MAIL_FROM     = os.environ.get("SOC_MAIL_FROM", "secops@yourdomain.com")
MAIL_TO       = os.environ.get("SOC_MAIL_TO", "admin@yourdomain.com").split(",")
OLLAMA_URL    = "http://localhost:11434/api/generate"
OLLAMA_MODEL  = "qwen3.5:2b"
OLLAMA_TIMEOUT = 300          # 5 min max pour le prompt long

# ─────────────────────────────────────────
# COLLECTE SYSTÈME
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
        "load_1": round(l1,2), "load_5": round(l5,2), "load_15": round(l15,2),
        "cpu_count":     ncpu,
        "mem_total_gb":  round(mem.total/1e9,1),
        "mem_used_gb":   round(mem.used/1e9,1),
        "mem_percent":   mem.percent,
        "disk_total_gb": round(disk.total/1e9,1),
        "disk_used_gb":  round(disk.used/1e9,1),
        "disk_percent":  disk.percent,
        "swap_total_gb": round(swap.total/1e9,1),
        "swap_used_gb":  round(swap.used/1e9,1),
        "uptime_days":   uptime.days,
        "uptime_hours":  uptime.seconds // 3600,
        "boot_time":     boot.strftime("%d/%m/%Y %H:%M"),
    }


def run_cmd(cmd):
    try:
        r = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=40)
        return r.stdout.strip()
    except: return ""

def get_docker_info():
    # sg docker force le groupe docker même si la session ne l'a pas encore chargé
    raw = run_cmd("sg docker -c \"docker ps --format '{{json .}}'\"")
    if not raw:
        raw = run_cmd("docker ps --format '{{json .}}'")
    containers = []
    for line in raw.splitlines():
        try: containers.append(json.loads(line.strip()))
        except: pass
    return containers


# ─────────────────────────────────────────
# ANALYSE IA — OLLAMA
# ─────────────────────────────────────────

AI_RULES = ("Réponds uniquement en français. Utilise seulement les données fournies, n'invente ni cause, ni pays, ni chiffre. "
            "Ne propose aucune commande et ne conseille jamais de couper l'accès SSH. Pas de titre, pas de liste, pas de gras.")

def ollama_query(prompt, timeout=OLLAMA_TIMEOUT):
    try:
        resp = requests.post(OLLAMA_URL,
            json={"model": OLLAMA_MODEL, "prompt": prompt, "stream": False, "think": False,
                  "options": {"temperature": 0.2, "num_predict": 220}},
            timeout=timeout)
        resp.raise_for_status()
        return resp.json().get("response", "").strip()
    except Exception as e:
        return f"[Analyse indisponible : {e}]"

def build_ai_analysis(metrics, d):
    """Trois textes courts : commentaire du matin (mail), sécurité et performance (dashboard)."""
    cpu15 = metrics["load_15"] / metrics["cpu_count"] * 100
    ssh = (f"SSH sur 24 h : {d['attempts']} tentatives échouées venant de {d['sources']} adresses. "
           f"{d['bans']} adresses bannies automatiquement. "
           f"Connexions réussies de l'administrateur : {len(d['logins'])}.")
    todo = "; ".join(t[1] for t in d["todo"]) or "rien"
    level = "habituelle ou plus calme" if d["attempts"] <= max(30, d["average"] * 1.5) else "plus agitée que d'habitude"

    print("  → Commentaire matinal...")
    mood = {"crit": "un problème urgent est à traiter", "warn": "rien d'urgent, des points sont à corriger"}.get(headline(d["todo"])[0], "tout va bien, rien d'urgent")
    morning = ollama_query(f"Tu rédiges le commentaire du matin pour l'administrateur d'un serveur. {AI_RULES}\n"
                           f"Constat déjà établi : {mood}, activité {level}.\n{ssh}\nPoints à traiter, par ordre d'importance : {todo}.\n"
                           "Écris 2 phrases courtes. La première reprend le constat avec les chiffres SSH exacts, en chiffres. "
                           "La seconde cite le premier point à traiter, sans dire qu'il est urgent si le constat dit le contraire.")
    print("  → Analyse sécurité...")
    security = ollama_query(f"Tu commentes l'activité SSH d'un serveur. {AI_RULES}\nConstat déjà établi : nuit {level}.\n{ssh}\n"
                            "Résume ces chiffres en 2 phrases, sans juger le niveau de sécurité du serveur.")
    # Comparaison de chiffres : calculée ici, le petit modèle local s'y trompe
    use = {"le processeur": min(100, cpu15), "la mémoire": metrics["mem_percent"], "le disque": metrics["disk_percent"]}
    top = max(use, key=use.get)
    perf = (f"La ressource la plus chargée est {top}, à {use[top]:.0f} % (alerte à 90 %). "
            + ("C'est peut-être passager, à vérifier dans l'écran Performance." if use[top] >= 90 and top == "le processeur"
               else "Il faut agir maintenant." if use[top] >= 90 else "À suivre cette semaine." if use[top] >= 80 else "Les ressources sont suffisantes."))
    return morning, security, perf

# ─────────────────────────────────────────
# DONNÉES DU MAIL
# ─────────────────────────────────────────

def services_down():
    try:
        import dashboard
        return [label for label, state in dashboard.get_service_status() if state != "active"]
    except Exception as e:
        print(f"  Services non contrôlés : {e}")
        return []

def collect(metrics, containers):
    now = datetime.now()
    since = now - timedelta(hours=24)
    fails8, logins = home.auth_events(now - timedelta(days=8))
    fails = [f for f in fails8 if f[0] >= since]
    rows = st.decisions(since)
    info = st.summary(rows)
    hours = Counter(int((ts - since).total_seconds() // 3600) for ts, _, _ in fails)
    ctx = {"metrics": {"cpu": metrics["cpu_percent"], "ram": metrics["mem_percent"], "disk": metrics["disk_percent"]},
           "services_down": services_down()}
    chart = []
    for h in range(24):
        t = since + timedelta(hours=h)
        chart.append((f"{t:%H} h" if h % 6 == 0 else "", hours.get(h, 0)))
    return {
        "attempts": len(fails), "sources": len({ip for _, ip, _ in fails}),
        "average": (len(fails8) - len(fails)) / 7, "top": Counter(ip for _, ip, _ in fails),
        "logins": [x for x in logins if x[0] >= since], "bans": info["ips"], "rows": rows,
        "todo": home.todo_list(ctx), "chart": chart, "containers": len(containers),
    }

# ─────────────────────────────────────────
# MAIL
# ─────────────────────────────────────────

def headline(todo):
    crit = sum(1 for t in todo if t[0] == "crit")
    warn = sum(1 for t in todo if t[0] == "warn")
    if crit:
        return "crit", f"{st.s(crit, 'point critique', 'points critiques')} à traiter maintenant"
    if warn:
        return "warn", f"Rien d'urgent, {st.s(warn, 'point')} à corriger"
    return "ok", "Tout est calme, rien à corriger"

def build_mail(metrics, d, ai_morning):
    """Retourne (sujet, html, texte)."""
    now = datetime.now()
    sev, title = headline(d["todo"])
    lead = (f"{st.s(d['attempts'], 'tentative')} de connexion SSH en 24 heures, "
            f"{st.s(d['bans'], 'adresse bannie', 'adresses bannies')} automatiquement.")
    verdicts = {}
    for r in d["rows"]:
        verdicts[r["ip"]] = (home.VERDICT.get(r["action"], r["action"]).replace(" automatiquement", ""), r["cc"])
    try:
        with open(f"{st.BASE}/geo_cache.json") as f:
            geo = json.load(f)
    except (OSError, ValueError):
        geo = {}
    attackers = []
    for ip, n in d["top"].most_common(8):
        verdict, cc = verdicts.get(ip, ("Aucune décision", ""))
        attackers.append([mt.ip_link(ip), st.pays(cc or (geo.get(ip) or {}).get("cc", "")), n, verdict])
    if d["average"] >= 1:
        ratio = d["attempts"] / d["average"]
        trend = "comme d'habitude" if 0.75 <= ratio <= 1.33 else "plus que d'habitude" if ratio > 1 else "moins que d'habitude"
        trend += f" ({d['average']:.0f} par jour)"
    else:
        trend = ""
    cpu15 = min(100, metrics["load_15"] / metrics["cpu_count"] * 100)
    ai_ok = ai_morning and not ai_morning.startswith("[Analyse indisponible")
    sections = [
        ("À traiter", "todo", d["todo"]) if d["todo"] else None,
        ("Sécurité SSH", "stats", [(d["attempts"], "tentatives", trend), (d["sources"], "adresses différentes", ""),
                                   (d["bans"], "adresses bannies", ""), (len(d["logins"]), "connexions réussies", "administrateur")]),
        ("Adresses les plus actives", "table", ["Adresse", "Pays", ">Essais", "Décision"], attackers) if attackers else None,
        ("Connexions réussies", "table", ["Heure", "Compte", "Adresse", ">Fois"],
         [[when, u, mt.ip_link(ip), n] for (when, u, ip), n in
          list(Counter((f"{ts:%d/%m à %H:%M}", u, ip) for ts, ip, u in d["logins"]).items())[-5:]]) if d["logins"] else None,
        ("État du serveur", "meters", [
            ("Processeur", cpu15, "moyenne sur 15 min", 90),
            ("Mémoire", metrics["mem_percent"], f"{metrics['mem_used_gb']} sur {metrics['mem_total_gb']} Go", 90),
            ("Disque", metrics["disk_percent"], f"{metrics['disk_used_gb']} sur {metrics['disk_total_gb']} Go", 90)]),
        ("Commentaire de l'IA", "note", ai_morning, "Rédigé par l'IA du serveur à partir des chiffres ci-dessus. Vérifiez avant d'agir.") if ai_ok
        else ("Commentaire de l'IA", "text", "L'IA du serveur n'a pas répondu ce matin. Le reste du rapport est complet."),
    ]
    html, text = mt.build("Rapport quotidien", title, lead, sections, sev=sev, chart=d["chart"], chart_title="Tentatives SSH par heure",
                          why="Envoyé chaque matin à 7 h UTC. "
                              + (f"{st.s(d['containers'], 'conteneur actif', 'conteneurs actifs')}, " if d["containers"] else "")
                              + f"serveur allumé depuis {metrics['uptime_days']} jours.")
    subject = f"[SOC] {st.date_fr(now, False)} : {title[0].lower() + title[1:]}, {st.s(d['bans'], 'adresse bannie', 'adresses bannies')}".replace("\u00a0", " ")
    return subject, html, text

# ─────────────────────────────────────────
# MAIN
# ─────────────────────────────────────────

def main():
    # ── Lock : empêche le double envoi si le cron spawne deux processus ──
    lockf = open(LOCK_FILE, "w")
    try:
        fcntl.flock(lockf, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        print(f"[{datetime.now():%H:%M:%S}] Rapport déjà en cours — abandon.")
        return

    log = lambda m: print(f"[{datetime.now():%H:%M:%S}] {m}", flush=True)
    log("Collecte...")
    metrics = get_system_metrics()
    data = collect(metrics, get_docker_info())

    log("Analyse IA Ollama (2 à 4 min)...")
    morning, security, perf = build_ai_analysis(metrics, data)

    subject, html, text = build_mail(metrics, data, morning)
    log(f"Envoi à {MAIL_TO}...")
    mt.send(subject, html, text, MAIL_FROM, MAIL_TO)

    with open(f"{st.BASE}/last_report.html", "w") as f:
        f.write(html)
    try:
        mt.archive("quotidien", html)
    except OSError as e:
        log(f"Archive non écrite : {e}")

    # Résumé IA pour le dashboard
    try:
        with open(f"{st.BASE}/last_ai_summary.json") as f:
            summary = json.load(f)
    except (OSError, ValueError):
        summary = {}
    summary.update({"date": datetime.now().strftime("%d/%m/%Y %H:%M"), "morning": morning, "security": security, "perf": perf})
    with open(f"{st.BASE}/last_ai_summary.json", "w") as f:
        json.dump(summary, f, ensure_ascii=False)
    log("✓ Rapport envoyé et sauvegardé.")

if __name__ == "__main__":
    main()
