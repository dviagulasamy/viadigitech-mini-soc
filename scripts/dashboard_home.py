#!/usr/bin/env python3
"""ViaDigiTech SOC — accueil du dashboard : situation, 24 dernières heures, points à traiter, décisions."""

import json
import os
import re
import sqlite3
from datetime import datetime, timedelta
from html import escape

import dashboard_ops as ops

BASE     = "/home/ubuntu/secops"
DB       = f"{BASE}/soc.db"
RAG_LOG  = f"{BASE}/rag_ingest.log"
AUTH     = ("/var/log/auth.log.1", "/var/log/auth.log")
LINK     = {"ops": "Voir dans Santé", "infra": "Voir l'infrastructure", "performance": "Voir la performance"}


def _s(n, one, many=None):
    return f"{n}\u00a0{one if n < 2 else (many or one + 's')}"


# ── Collecte ─────────────────────────────

def auth_events(since):
    """Tentatives SSH et connexions réussies depuis `since` : [(ts, ip, utilisateur)]."""
    fails, logins, now = [], [], datetime.now()
    for path in AUTH:
        if not os.path.exists(path) or datetime.fromtimestamp(os.path.getmtime(path)) < since:
            continue
        with open(path, errors="ignore") as f:
            for line in f:
                bad = "Failed password" in line or "Invalid user" in line
                if not bad and "Accepted " not in line:
                    continue
                m = re.search(r"from (\d+\.\d+\.\d+\.\d+)", line)
                if not m or "sshd" not in line:
                    continue
                try:
                    ts = datetime.strptime(f"{now.year} {line[:15]}", "%Y %b %d %H:%M:%S")
                except ValueError:
                    continue
                if ts > now + timedelta(days=1):
                    ts = ts.replace(year=now.year - 1)
                if ts < since:
                    continue
                if bad:
                    fails.append((ts, m.group(1), ""))
                elif not m.group(1).startswith("10."):
                    u = re.search(r"for (\S+) from", line)
                    logins.append((ts, m.group(1), u.group(1) if u else "?"))
    return fails, logins


def decisions(since=None, limit=None):
    """Décisions du SOC, sans les doublons d'écriture, de la plus récente à la plus ancienne."""
    con = sqlite3.connect(f"file:{DB}?mode=ro", uri=True, timeout=5)
    try:
        rows = con.execute("SELECT ts,ip,action,score,reason,score_breakdown FROM audit_actions "
                           "ORDER BY id DESC LIMIT 400").fetchall()
    finally:
        con.close()
    out, seen = [], set()
    for ts, ip, action, score, reason, brk in rows:
        key = (ts[:16], ip, action)
        try:
            when = datetime.fromisoformat(ts)
        except ValueError:
            continue
        if key in seen or (since and when < since):
            continue
        seen.add(key)
        try:
            brk = json.loads(brk) if brk else {}
        except ValueError:
            brk = {}
        out.append({"ts": when, "ip": ip, "action": action, "score": score, "reason": reason or "", "b": brk})
        if limit and len(out) >= limit:
            break
    return out


def honeypot_hits(since):
    """Le honeypot n'écrit que dans le CSV."""
    hits = []
    with open(f"{BASE}/audit_actions.csv") as f:
        for line in f:
            p = line.split(",", 3)
            if len(p) > 2 and p[2] == "HONEYPOT_HIT":
                try:
                    ts = datetime.fromisoformat(p[0])
                except ValueError:
                    continue
                if ts >= since:
                    hits.append((ts, p[1]))
    return hits


def alerts_since(since):
    """Alertes envoyées : heure et niveau d'après les logs du détecteur, message d'après l'historique."""
    known = [(datetime.fromisoformat(a["ts"]), a["message"]) for a in ops.recent_alerts(200)]
    today, out = datetime.now().date(), []
    for path, day in ((ops.DETECTOR_LOG + ".1", today - timedelta(days=1)), (ops.DETECTOR_LOG, today)):
        if not os.path.exists(path):
            continue
        ts = None
        with open(path, errors="ignore") as f:
            for line in f:
                m = re.match(r"\[(\d\d:\d\d:\d\d)\] Détection", line)
                if m:
                    ts = datetime.combine(day, datetime.strptime(m.group(1), "%H:%M:%S").time())
                elif ts and ts >= since and line.startswith("Alerte") and "envoyée" in line:
                    crit = "immédiate" in line
                    msg = next((t for k, t in known if abs((k - ts).total_seconds()) < 300), "alerte critique" if crit else "avertissement")
                    out.append((ts, "CRITIQUE" if crit else "AVERTISSEMENT", msg))
    return out


def todo_list(ctx):
    """Points qui demandent une action : (gravité, titre, explication, écran)."""
    items = []
    disk, slope, left = ops._safe(ops.disk_forecast, (None, None, None))
    m = ctx["metrics"]
    if m["disk"] >= ops.DISK_LIMIT:
        items.append(("crit", f"Disque plein à {m['disk']:.0f} %", "Libérez de l'espace avant que les services ne s'arrêtent.", "performance"))
    elif left is not None and left < 14:
        items.append(("warn", f"Disque à {ops.DISK_LIMIT} % dans {left:.0f} jours", f"Il se remplit de {slope:.1f} point par jour.", "performance"))
    elif m["disk"] >= 80:
        items.append(("info", f"Disque à {m['disk']:.0f} %", f"L'alerte part à {ops.DISK_LIMIT} %. Cherchez ce qui le remplit avant d'y arriver.", "performance"))
    if m["ram"] >= 90:
        items.append(("crit", f"Mémoire à {m['ram']:.0f} %", "Des services risquent d'être arrêtés par le système.", "performance"))

    containers = ops._safe(ops.all_containers, [])
    for port, name, state, _ in ops._safe(lambda: ops.port_exposure(containers), []):
        if state == "expose":
            items.append(("crit", f"Port {port} ouvert sur Internet", f"{name} est joignable directement, sans passer par le proxy.", "ops"))
    for domain, days in ops._safe(ops.certificates, []):
        if days is None:
            items.append(("warn", f"{domain} n'a pas de HTTPS valide", "Le domaine ne répond pas, ou son certificat est refusé. Vérifiez-le dans Nginx Proxy Manager.", "ops"))
        elif days < 21:
            items.append(("crit" if days < 7 else "warn", f"Le certificat de {domain} expire dans {_s(days, 'jour')}", "Le renouvellement automatique aurait déjà dû passer.", "ops"))
    for name, status, _ in containers:
        if not status.startswith("Up"):
            items.append(("info", f"{name} est arrêté", f"Docker indique « {status} ». Relancez-le ou supprimez-le s'il ne sert plus.", "infra"))
        elif "unhealthy" in status:
            items.append(("warn", f"{name} répond mal", "Son contrôle de santé échoue.", "infra"))
    for label in ctx["services_down"]:
        items.append(("crit", f"{label} ne répond pas", "Ce service participe à la détection ou aux alertes.", "infra"))
    try:
        # Script corrigé depuis la dernière exécution : on attend la suivante pour juger
        fresh = os.path.getmtime(RAG_LOG) > os.path.getmtime(f"{BASE}/rag_ingest.py")
        with open(RAG_LOG) as f:
            last_run = f.read().rpartition("Ingestion RAG")[2]   # seulement la dernière exécution
            if fresh and any(w in last_run for w in ("Traceback", "Erreur", "introuvable", "injoignable")):
                items.append(("warn", "La mémoire IA n'est plus alimentée", "L'envoi du rapport vers AnythingLLM échoue (rag_ingest.log).", "infra"))
    except OSError:
        pass
    order = {"crit": 0, "warn": 1, "info": 2}
    return sorted(items, key=lambda i: order[i[0]])


# ── Rendu ────────────────────────────────

def _explain(d):
    """Résume une décision en une phrase, à partir du détail du score."""
    b, parts = d["b"], []
    if b:
        parts.append(f"réputation AbuseIPDB {b.get('base_score', 0)}/100")
        if b.get("threat_intel_bonus"):
            parts.append("présente dans une liste de menaces")
        if b.get("recurrence_count_7d"):
            parts.append(f"déjà vue {b['recurrence_count_7d']} fois en 7 jours")
        if b.get("country_bonus"):
            parts.append(f"pays à risque ({b.get('country', '?')})")
        if b.get("time_bonus"):
            parts.append("activité nocturne")
        text = "Score " + str(d["score"]) + " : " + ", ".join(parts) + "."
    else:
        text = f"Score {d['score']}. " + d["reason"].split(" | ")[0]
    ai = re.search(r"Ollama: (.+?)(?: \(urgence|$)", d["reason"])
    rule = re.search(r"Règle: (.+)$", d["reason"])
    if rule:
        return text + f" Règle : {rule.group(1).strip()}."
    return text + (f" Avis de l'IA locale : {ai.group(1).strip().rstrip('.')}." if ai else "")


VERDICT = {"BAN_AUTO": "Bannie automatiquement", "BAN_AUTO_REGLE": "Bannie par la règle fixe", "BAN_OLLAMA": "Bannie sur avis de l'IA", "BAN_TEMP": "Bannie temporairement",
           "HONEYPOT_HIT": "Prise au honeypot", "LOW_SLOW": "Attaque lente repérée", "UNBAN": "Débannie",
           "OLLAMA_SURVEILLE": "Mise sous surveillance", "SURVEILLE": "Mise sous surveillance"}


def _lane(label, count, marks):
    return (f'<div class="lane"><div class="lane-l">{label}</div><div class="lane-t">{"".join(marks)}</div>'
            f'<div class="lane-n">{count}</div></div>')


def build_home(ctx):
    now = ctx["now"]
    since = now - timedelta(hours=24)
    m = ctx["metrics"]
    fails8, logins = ops._safe(lambda: auth_events(now - timedelta(days=8)), ([], []))
    fails, logins = [x for x in fails8 if x[0] >= since], [x for x in logins if x[0] >= since]
    usual = (len(fails8) - len(fails)) / 7
    acts   = ops._safe(lambda: decisions(since), [])
    pots   = ops._safe(lambda: honeypot_hits(since), [])
    alerts = ops._safe(lambda: alerts_since(since), [])
    todo   = ops._safe(lambda: todo_list(ctx), [("warn", "Contrôles incomplets", "Consultez dashboard.log.", "infra")])
    latest = ops._safe(lambda: decisions(limit=6), [])
    bans   = [a for a in acts if a["action"].startswith("BAN")]

    def pos(ts):
        return max(0, min(100, (ts - since).total_seconds() / 864))

    def mark(ts, tip, color, ip=None):
        tip = escape(f"{ts:%H:%M} — {tip}", quote=True)
        base = f'class="mk" style="left:{pos(ts):.2f}%;--c:var(--{color})" title="{tip}"'
        if ip and re.fullmatch(r"[\d.]+", ip):
            return f'<button {base} aria-label="{tip}" onclick="openWorkbench(\'{ip}\')"></button>'
        return f'<span {base}></span>'

    # Tentatives regroupées par IP et par tranche de 10 minutes
    groups = {}
    for ts, ip, _ in fails:
        groups.setdefault((ip, int(ts.timestamp() // 600)), []).append(ts)
    lanes = (
        _lane("Tentatives SSH", len(fails), [mark(t[0], f"{ip}, {_s(len(t), 'tentative')}", "muted", ip) for (ip, _), t in groups.items()]) +
        _lane("Adresses bannies", len(bans), [mark(a["ts"], f"{a['ip']} bannie, score {a['score']}", "accent", a["ip"]) for a in bans]) +
        _lane("Honeypot", len(pots), [mark(t, f"{ip} prise au piège", "accent", ip) for t, ip in pots]) +
        _lane("Alertes", len(alerts), [mark(t, msg, "crit" if lvl == "CRITIQUE" else "warn") for t, lvl, msg in alerts]) +
        _lane("Connexions admin", len(logins), [mark(t, f"{u} depuis {ip}", "ok") for t, ip, u in logins])
    )
    ticks, t = [], (since + timedelta(hours=1)).replace(minute=0, second=0, microsecond=0)
    while t < now:
        if t.hour % 3 == 0 and 2 < pos(t) < 98:
            ticks.append(f'<span style="left:{pos(t):.2f}%">{t:%H} h</span>')
        t += timedelta(hours=1)

    # Titre
    crit = sum(1 for i in todo if i[0] == "crit")
    warn = sum(1 for i in todo if i[0] == "warn")
    if crit:
        title = f"{_s(crit, 'point critique', 'points critiques')} à traiter maintenant"
    elif warn:
        title = f"Rien d'urgent, {_s(warn, 'point')}\u00a0à corriger"
    else:
        title = "Tout est calme"
    sources = len({ip for _, ip, _ in fails})
    trend = ""
    if usual >= 1:
        ratio = len(fails) / usual
        trend = ("Le nombre de tentatives est habituel" if 0.75 <= ratio <= 1.33 else
                 "C'est plus agité que d'habitude" if ratio > 1 else "C'est plus calme que d'habitude") + f" ({len(fails)} tentatives, {usual:.0f} par jour en moyenne). "
    summary = (f"En 24 heures, {_s(sources, 'adresse a', 'adresses ont')} tenté d'entrer en SSH et "
               f"{_s(len({a['ip'] for a in bans}), 'a été bannie', 'ont été bannies')}. "
               + trend
               + (f"{_s(len(logins), 'connexion réussie', 'connexions réussies')} de l'administrateur." if logins else "Aucune connexion réussie."))

    def vital(idn, label, value, warn_at, crit_at):
        color = "crit" if value >= crit_at else "warn" if value >= warn_at else "ok"
        return (f'<div class="vital"><div class="vital-n" id="live-{idn}">{value:.0f}%</div><div class="vital-l">{label}</div>'
                f'<div class="vital-b"><i style="width:{min(value, 100):.0f}%;background:var(--{color})"></i></div></div>')
    th = ctx["thresholds"]
    vitals = (vital("cpu", "Processeur", m["cpu"], *th["cpu"]) + vital("ram", "Mémoire", m["ram"], *th["ram"]) +
              vital("disk", "Disque", m["disk"], *th["disk"]))

    names = {"crit": "Critique", "warn": "À corriger", "info": "À surveiller"}
    todo_html = "".join(
        f'<div class="row todo"><div><span class="sev sev-{s}">{names[s]}</span><b>{escape(t)}</b><p>{escape(p)}</p></div>'
        f'<button class="btn-primary" onclick="showScreen(\'{scr}\')">{LINK[scr]}</button></div>' for s, t, p, scr in todo) \
        or '<div class="row"><p>Aucun point ouvert. Les contrôles repassent toutes les 15 minutes.</p></div>'

    rows = []
    for d in latest:
        ip = escape(d["ip"], quote=True)
        day = "" if d["ts"].date() == now.date() else f"<br>{d['ts']:%d/%m}"
        btn = f'<button class="btn-success" onclick="unbanIP(\'{ip}\')">Débannir</button>' if ctx["can_act"] and d["action"].startswith("BAN") else ""
        look = f'<button class="btn-primary" onclick="openWorkbench(\'{ip}\')">Examiner</button>' if re.fullmatch(r"[\d.]+", d["ip"]) else ""
        rows.append(f'<div class="row verdict"><time>{d["ts"]:%H:%M}{day}</time><div><b class="ip">{ip}</b> '
                    f'{escape(VERDICT.get(d["action"], d["action"]))}<p>{escape(_explain(d))}</p></div><div class="acts">{look}{btn}</div></div>')
    verdicts = "".join(rows) or '<div class="row"><p>Aucune décision enregistrée.</p></div>'

    facts = (f"Etat du serveur a {now:%H:%M}: CPU {m['cpu']:.0f}%, RAM {m['ram']:.0f}%, disque {m['disk']:.0f}%. "
             f"24h: {len(fails)} tentatives SSH de {sources} IP, {len(bans)} bans, {len(logins)} connexions admin. "
             f"A traiter: {'; '.join(i[1] for i in todo[:5]) or 'rien'}.")[:600]
    questions = ["Que dois-je traiter en premier ?", "Les attaques des dernières 24 h sont-elles inquiétantes ?", "Résume la situation pour un non-technicien."]
    ask = ""
    if ctx["can_act"]:
        ask = ('<section class="ask"><h2>Interroger le SOC</h2>'
               '<form onsubmit="askHome(event)"><input id="ask-q" maxlength="250" autocomplete="off" aria-label="Votre question" placeholder="Votre question">'
               '<button id="ask-b">Demander</button></form>'
               + "".join(f'<button class="ask-s" onclick="askHome(null,this.textContent)">{escape(q)}</button>' for q in questions) +
               f'<div id="ask-r" class="ask-r" aria-live="polite" hidden></div>'
               f'<small>Réponse en une à deux minutes par l\'IA du serveur. Vérifiez-la avant d\'agir.</small>'
               f'<div id="ask-facts" hidden>{escape(facts)}</div></section>')

    return f'''<div class="screen active" id="screen-overview">
  <div class="home-head"><div><h1>{escape(title)}</h1><p>{escape(summary)}</p></div><div class="vitals">{vitals}</div></div>
  <div class="watch">
    <div class="watch-top"><h2>Les 24 dernières heures</h2></div>
    {lanes}
    <div class="hours"><div></div><div>{"".join(ticks)}</div><div></div></div>
  </div>
  <div class="home-cols">
    <div>
      <section><h2>À traiter</h2>{todo_html}</section>
      <section><h2>Dernières décisions du SOC</h2>{verdicts}<button class="linkish" onclick="showScreen('decisions')">Voir toutes les décisions</button></section>
    </div>
    <div>
      {ask}
      <section style="margin-top:30px"><h2>Bannissements sur 7 jours</h2><div id="histChart" style="height:210px;width:100%"></div></section>
    </div>
  </div>
</div>'''


HOME_JS = r"""
async function askHome(ev,preset){
  if(ev)ev.preventDefault();
  const q=document.getElementById('ask-q'),b=document.getElementById('ask-b'),out=document.getElementById('ask-r');
  if(preset)q.value=preset;
  const text=q.value.trim();
  if(!text||b.disabled)return;
  if(!(localStorage.getItem('soc_api_key')||sessionStorage.getItem('soc_api_key'))){
    showPromptModal('Clé API SOC','Collez votre clé API',v=>{sessionStorage.setItem('soc_api_key',v);askHome(null,text);});
    return;
  }
  b.disabled=true;out.hidden=false;
  const t0=Date.now(),tick=()=>{out.textContent='Analyse en cours, '+Math.round((Date.now()-t0)/1000)+' s';};
  tick();const iv=setInterval(tick,1000);
  let r=null;
  try{r=await apiCall('/analyze',{prompt:document.getElementById('ask-facts').textContent+' Question: '+text+' Réponds en 2 phrases, uniquement avec ces données.'},null);}
  finally{clearInterval(iv);b.disabled=false;}
  out.textContent=r&&r.ok?r.response:"L'IA n'a pas répondu. "+(r&&r.error&&/timed out/i.test(r.error)?'Le serveur est trop chargé, réessayez dans quelques minutes.':'Vérifiez votre clé API dans les paramètres, puis réessayez.');
}
"""
