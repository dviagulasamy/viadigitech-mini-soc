#!/usr/bin/env python3
"""
ViaDigiTech SOC — Détecteur d'alertes temps réel (toutes les 15 min)
Vérifie les seuils critiques et envoie un mail d'alerte si dépassement.
"""

import os
import re
import json
import sys

import subprocess
import psutil
import requests
from datetime import datetime, timedelta
from collections import Counter, defaultdict
import csv

import mail_theme as mt
import soc_stats as st

# F7 — Threat Intelligence feeds
sys.path.insert(0, os.path.dirname(__file__))
try:
    from ti_feeds import check_ip_ti, persist_ti_match
    TI_AVAILABLE = True
except ImportError:
    TI_AVAILABLE = False
    def check_ip_ti(ip):
        return {"matched": False, "sources": [], "tags": [], "score_bonus": 0}
    def persist_ti_match(ip, ti_result):
        pass

# F17 — SQLite
try:
    from soc_db import db_write_audit, db_add_score_history, db_get_stats, db_update_threat_pattern
    DB_AVAILABLE = True
except ImportError:
    DB_AVAILABLE = False
    def db_write_audit(ip, action, score, reason="", score_breakdown=None): pass
    def db_add_score_history(ip, score, action=""): pass
    def db_get_stats(hours=24): return {"avg_score": 0}
    def db_update_threat_pattern(ip, action, score): pass

# ─────────────────────────────────────────
# CONFIG
# ─────────────────────────────────────────
MAIL_FROM        = os.environ.get("SOC_MAIL_FROM", "secops@yourdomain.com")
MAIL_TO          = os.environ.get("SOC_MAIL_TO", "admin@yourdomain.com").split(",")
ABUSEIPDB_KEY    = os.environ.get("ABUSEIPDB_KEY", "")
TELEGRAM_TOKEN   = os.environ.get("TELEGRAM_TOKEN", "")
TELEGRAM_CHAT_ID = os.environ.get("TELEGRAM_CHAT_ID", "")
AUTH_LOG             = "/var/log/auth.log"
STATE_FILE           = "/tmp/soc_detector_state.txt"
AUDIT_LOG              = "/home/ubuntu/secops/audit_actions.csv"
THREAT_PATTERNS_FILE   = "/home/ubuntu/secops/threat_patterns.json"
DIGEST_BUFFER_FILE     = "/home/ubuntu/secops/mail_digest_buffer.json"
TELEGRAM_DIGEST_FILE   = "/home/ubuntu/secops/telegram_digest_buffer.json"
THRESHOLD_ALERT_FILE   = "/tmp/soc_threshold_alert.json"
WINDOW_MIN       = 15   # fenêtre d'analyse en minutes
SYSTEM_REALERT_MIN = 360  # CPU / RAM / disque : au plus une alerte toutes les 6 h
ALERT_HISTORY_FILE = "/home/ubuntu/secops/alert_history.jsonl"  # lu par le dashboard

# Mode : "dryrun" = mail de confirmation, "auto" = ban immédiat
AUTO_BAN_MODE    = "auto"
AUTO_BAN_SCORE   = 80    # score AbuseIPDB minimum pour ban auto

# Seuils d'alerte
SEUILS = {
    "ssh_fails":    20,    # tentatives SSH en 15 min
    "new_bans":      8,    # nouveaux bans Fail2Ban en 15 min (relevé: trop bruyant à 5)
    "cpu_percent":  90,    # charge moyenne 15 min, en % des cœurs
    "ram_percent":  90,    # RAM %
    "disk_percent": 90,    # Disque %
}

# Whitelist IP — chargée depuis SOC_WHITELIST ou soc_config.json (jamais en dur dans le code)
_wl_env = os.environ.get("SOC_WHITELIST", "")
WHITELIST = [ip.strip() for ip in _wl_env.split(",") if ip.strip()] if _wl_env else []

# ─────────────────────────────────────────
# CONCURRENCE OLLAMA
# ─────────────────────────────────────────

def is_report_running():
    """Retourne True si report.py tourne (évite la contention CPU avec Ollama à 7h)."""
    for proc in psutil.process_iter(["pid", "cmdline"]):
        try:
            cmdline = " ".join(proc.info["cmdline"] or [])
            if "report.py" in cmdline and proc.pid != os.getpid():
                return True
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            pass
    return False

def _telegram_post(msg):
    """Envoi direct Telegram (interne)."""
    if not TELEGRAM_TOKEN or not TELEGRAM_CHAT_ID:
        return
    try:
        requests.post(
            f"https://api.telegram.org/bot{TELEGRAM_TOKEN}/sendMessage",
            json={"chat_id": TELEGRAM_CHAT_ID, "text": msg, "parse_mode": "HTML"},
            timeout=5,
        )
    except Exception as e:
        print(f"[Telegram] Erreur : {e}")

def send_telegram(msg):
    """Envoie ou bufferise un message Telegram selon le mode configuré (F16)."""
    if not TELEGRAM_TOKEN or not TELEGRAM_CHAT_ID:
        return
    try:
        with open("/home/ubuntu/secops/soc_config.json") as f:
            cfg = json.load(f)
        tg_mode = cfg.get("telegram_mode", "immediate")
    except Exception:
        tg_mode = "immediate"

    if tg_mode == "digest":
        # Bufferiser le message
        buf = []
        if os.path.exists(TELEGRAM_DIGEST_FILE):
            try:
                with open(TELEGRAM_DIGEST_FILE) as f:
                    buf = json.load(f)
            except Exception:
                buf = []
        buf.append({"ts": datetime.now().isoformat()[:16], "msg": msg})
        with open(TELEGRAM_DIGEST_FILE, "w") as f:
            json.dump(buf, f)
    else:
        _telegram_post(msg)

def flush_telegram_digest():
    """Vide le buffer Telegram digest et envoie un résumé groupé (F16)."""
    if not os.path.exists(TELEGRAM_DIGEST_FILE):
        return
    try:
        with open(TELEGRAM_DIGEST_FILE) as f:
            buf = json.load(f)
    except Exception:
        return
    if not buf:
        return
    try:
        with open("/home/ubuntu/secops/soc_config.json") as f:
            cfg = json.load(f)
        interval_min = int(cfg.get("telegram_digest_interval", 30))
    except Exception:
        interval_min = 30

    # Vérifie si l'intervalle est écoulé depuis le dernier flush
    last_flush_file = "/tmp/soc_tg_last_flush.txt"
    if os.path.exists(last_flush_file):
        try:
            with open(last_flush_file) as f:
                last = datetime.fromisoformat(f.read().strip())
            if (datetime.now() - last).total_seconds() < interval_min * 60:
                return
        except Exception:
            pass

    hostname = os.uname().nodename
    lines = [f"📋 <b>Digest Telegram SOC — {hostname}</b> ({len(buf)} alertes)"]
    for item in buf[-20:]:  # max 20 lignes
        lines.append(f"[{item['ts'][11:]}] {item['msg'][:120]}")
    _telegram_post("\n".join(lines))

    with open(TELEGRAM_DIGEST_FILE, "w") as f:
        json.dump([], f)
    with open(last_flush_file, "w") as f:
        f.write(datetime.now().isoformat())

# ─────────────────────────────────────────
# COLLECTE
# ─────────────────────────────────────────

def get_system():
    return {
        "cpu":  psutil.cpu_percent(interval=1),
        "ram":  psutil.virtual_memory().percent,
        "disk": psutil.disk_usage("/").percent,
        "load15": os.getloadavg()[2],
        "cpu_15min": os.getloadavg()[2] / (os.cpu_count() or 1) * 100,
    }

def get_ssh_fails(since_minutes):
    since = datetime.now() - timedelta(minutes=since_minutes)
    count = 0
    ips = Counter()
    if not os.path.exists(AUTH_LOG):
        return 0, ips
    with open(AUTH_LOG, "r", errors="ignore") as f:
        lines = f.readlines()[-5000:]
    year = datetime.now().year
    for line in lines:
        if "Failed password" not in line and "Invalid user" not in line:
            continue
        try:
            ts = datetime.strptime(line[:15] + f" {year}", "%b %d %H:%M:%S %Y")
        except:
            continue
        if ts >= since:
            count += 1
            m = re.search(r'from\s+(\d+\.\d+\.\d+\.\d+)', line)
            if m and m.group(1) not in WHITELIST:
                ips[m.group(1)] += 1
    return count, ips

def get_new_bans(since_minutes):
    since = datetime.now() - timedelta(minutes=since_minutes)
    bans = []
    ban_log = "/var/log/fail2ban.log"
    if not os.path.exists(ban_log):
        return bans
    with open(ban_log, "r", errors="ignore") as f:
        lines = f.readlines()[-2000:]
    for line in lines:
        if "Ban" not in line:
            continue
        try:
            ts = datetime.strptime(line[:19], "%Y-%m-%d %H:%M:%S")
        except:
            continue
        if ts >= since:
            m = re.search(r'Ban\s+(\d+\.\d+\.\d+\.\d+)', line)
            if m and m.group(1) not in WHITELIST:
                bans.append(m.group(1))
    return bans

# ─────────────────────────────────────────
# ABUSEIPDB — vérification et ban automatique
# ─────────────────────────────────────────

def check_abuseipdb(ip):
    """Retourne le score AbuseIPDB (0-100) et les infos de l'IP."""
    if not ABUSEIPDB_KEY:
        return None
    try:
        r = requests.get(
            "https://api.abuseipdb.com/api/v2/check",
            params={"ipAddress": ip, "maxAgeInDays": 30},
            headers={"Key": ABUSEIPDB_KEY, "Accept": "application/json"},
            timeout=10
        )
        data = r.json().get("data", {})
        return {
            "score":    data.get("abuseConfidenceScore", 0),
            "country":  data.get("countryCode", ""),
            "isp":      data.get("isp", ""),
            "isTor":    data.get("isTor", False),
            "reports":  data.get("totalReports", 0),
        }
    except Exception as e:
        print(f"[AbuseIPDB] Erreur pour {ip}: {e}")
        return None

def ban_ip_fail2ban(ip, jail="sshd"):
    """Bannit une IP via fail2ban-client."""
    try:
        result = subprocess.run(
            ["sudo", "fail2ban-client", "set", jail, "banip", ip],
            capture_output=True, text=True, timeout=10
        )
        return result.returncode == 0
    except Exception as e:
        print(f"[Ban] Erreur: {e}")
        return False

def write_audit(ip, action, score, reason, score_breakdown=None):
    """Enregistre dans CSV legacy + SQLite (F17)."""
    os.makedirs(os.path.dirname(AUDIT_LOG), exist_ok=True)
    header = not os.path.exists(AUDIT_LOG)
    with open(AUDIT_LOG, "a") as f:
        if header:
            f.write("timestamp,ip,action,score,reason\n")
        f.write(f"{datetime.now().isoformat()},{ip},{action},{score},{reason}\n")
    if DB_AVAILABLE:
        db_write_audit(ip, action, score, reason, score_breakdown=score_breakdown)

def load_threat_patterns():
    """Charge le fichier de mémoire des patterns de menace."""
    if not os.path.exists(THREAT_PATTERNS_FILE):
        return {}
    try:
        with open(THREAT_PATTERNS_FILE) as f:
            return json.load(f)
    except Exception:
        return {}

def update_threat_patterns(ip, action, score):
    """Met à jour la mémoire des patterns après chaque action."""
    patterns = load_threat_patterns()
    subnet = ".".join(ip.split(".")[:3]) + ".0/24"

    # Entrée par IP
    if ip not in patterns:
        patterns[ip] = {"first_seen": datetime.now().isoformat()[:10], "bans": 0, "score_max": 0, "actions": []}
    if action in ("BAN_AUTO", "BAN_OLLAMA", "BAN_AUTO_REGLE"):
        patterns[ip]["bans"] += 1
    patterns[ip]["score_max"] = max(patterns[ip].get("score_max", 0), score)
    patterns[ip]["actions"].append({"ts": datetime.now().isoformat()[:16], "action": action})
    patterns[ip]["actions"] = patterns[ip]["actions"][-10:]  # garder 10 dernières
    # F15 — historique de scores (30 derniers)
    if "score_history" not in patterns[ip]:
        patterns[ip]["score_history"] = []
    patterns[ip]["score_history"].append({"ts": datetime.now().isoformat()[:16], "score": score})
    patterns[ip]["score_history"] = patterns[ip]["score_history"][-30:]
    if DB_AVAILABLE:
        db_add_score_history(ip, score, action)
        db_update_threat_pattern(ip, action, score)

    # Entrée par /24
    if subnet not in patterns:
        patterns[subnet] = {"first_seen": datetime.now().isoformat()[:10], "bans": 0, "ips": []}
    if action in ("BAN_AUTO", "BAN_OLLAMA", "BAN_AUTO_REGLE", "BAN_TEMP", "BAN_GEO"):
        patterns[subnet]["bans"] += 1
    if ip not in patterns[subnet]["ips"]:
        patterns[subnet]["ips"].append(ip)
    patterns[subnet]["ips"] = patterns[subnet]["ips"][-20:]

    if DB_AVAILABLE:
        db_update_threat_pattern(subnet, action, 0)

    try:
        with open(THREAT_PATTERNS_FILE, "w") as f:
            json.dump(patterns, f, indent=2, ensure_ascii=False)
    except Exception as e:
        print(f"[Patterns] Erreur écriture: {e}")

GREY_ZONE_MIN_ATTEMPTS = 3   # échecs SSH en 15 min à partir desquels on bannit en zone grise

def grey_zone_decision(ip, attempts, ti_result):
    """
    Règle fixe pour la zone grise (composite 40-69). Retourne (bannir, raison).
    Bannit si : assez de tentatives, IP déjà bannie, ou IP présente dans un feed de menaces.
    """
    if attempts >= GREY_ZONE_MIN_ATTEMPTS:
        return True, f"{attempts} tentatives en 15 min"
    history = load_threat_patterns().get(ip, {})
    if history.get("bans", 0) > 0 or any(
        a.get("action", "").startswith("BAN_") for a in history.get("actions", [])
    ):
        return True, "IP déjà bannie auparavant"
    if ti_result.get("matched"):
        return True, "IP présente dans une liste de menaces"
    return False, f"moins de {GREY_ZONE_MIN_ATTEMPTS} tentatives, jamais bannie, absente des listes de menaces"

# ─────────────────────────────────────────
# F8 — SCORING ADAPTATIF MULTI-FACTEURS
# ─────────────────────────────────────────

HIGH_RISK_COUNTRIES = {"CN", "RU", "KP", "IR", "VN", "TW", "NG", "BR", "UA", "RO"}
MEDIUM_RISK_COUNTRIES = {"TR", "TH", "ID", "PK", "BD", "GH", "MX", "PH"}


def count_ip_in_audit(ip, days=7):
    """Nombre de fois que cette IP apparaît dans l'audit sur les N derniers jours."""
    since = datetime.now() - timedelta(days=days)
    count = 0
    if not os.path.exists(AUDIT_LOG):
        return 0
    try:
        with open(AUDIT_LOG) as f:
            for line in f:
                if ip not in line:
                    continue
                parts = line.strip().split(",", 4)
                if len(parts) < 3 or parts[1].strip() != ip:
                    continue
                try:
                    ts = datetime.fromisoformat(parts[0][:19])
                    if ts >= since:
                        count += 1
                except Exception:
                    pass
    except Exception:
        pass
    return count


def explain_composite_score(base_score, ip, country, ti_result, now=None, recurrence_count=None):
    """Return the exact composite-score components used for a detection decision."""
    ti_bonus = ti_result.get("score_bonus", 0)
    recurrence_count = count_ip_in_audit(ip, days=7) if recurrence_count is None else recurrence_count
    if recurrence_count >= 5:
        recurrence_bonus = 15
    elif recurrence_count >= 3:
        recurrence_bonus = 10
    elif recurrence_count >= 1:
        recurrence_bonus = 4
    else:
        recurrence_bonus = 0

    if country in HIGH_RISK_COUNTRIES:
        country_bonus = 8
    elif country in MEDIUM_RISK_COUNTRIES:
        country_bonus = 4
    else:
        country_bonus = 0

    now = now or datetime.now()
    time_bonus = 5 if now.hour < 6 or now.hour >= 22 or now.weekday() >= 5 else 0
    uncapped_total = base_score + ti_bonus + recurrence_bonus + country_bonus + time_bonus
    final_score = min(uncapped_total, 100)
    return {
        "base_score": base_score,
        "threat_intel_bonus": ti_bonus,
        "recurrence_count_7d": recurrence_count,
        "recurrence_bonus": recurrence_bonus,
        "country": country,
        "country_bonus": country_bonus,
        "time_context": "night_or_weekend" if time_bonus else "normal_hours",
        "time_bonus": time_bonus,
        "uncapped_total": uncapped_total,
        "cap_amount": max(uncapped_total - 100, 0),
        "final_score": final_score,
    }


def compute_composite_score(base_score, ip, country, ti_result):
    """Keep the existing numeric scoring API while sharing its explanation source."""
    return explain_composite_score(base_score, ip, country, ti_result)["final_score"]


# ─────────────────────────────────────────
# F9 — RÉPONSE GRADUÉE
# ─────────────────────────────────────────

BAN_TEMP_SCORE = 70   # score composite ≥ 70 → BAN_TEMP
# AUTO_BAN_SCORE (80) défini en config reste le seuil BAN_AUTO


def enrich_and_act(top_ips):
    """
    Vérifie les top IPs sur AbuseIPDB + TI feeds (F7), calcule le score composite (F8)
    et applique la réponse graduée (F9) :
      composite ≥ AUTO_BAN_SCORE (80) → BAN_AUTO
      composite ≥ BAN_TEMP_SCORE  (70) → BAN_TEMP
      composite ≥ 40               → Ollama décide (zone grise)
      composite < 40               → SURVEILLE
    """
    actions = []
    hostname = os.uname().nodename

    for ip, attempts in top_ips.most_common(5):
        info = check_abuseipdb(ip)
        if not info:
            continue

        abuse_score = info["score"]
        country     = info.get("country", "")

        # F14 — Geo-blocking : ban immédiat si pays bloqué
        try:
            with open("/home/ubuntu/secops/soc_config.json") as _f:
                _cfg = json.load(_f)
            blocked_countries = [c.upper() for c in _cfg.get("blocked_countries", [])]
        except Exception:
            blocked_countries = []
        if country and country.upper() in blocked_countries:
            action = "BAN_GEO"
            write_audit(ip, action, 100, f"Geo-block: pays {country} bloqué ({attempts} tentatives)")
            if AUTO_BAN_MODE == "auto":
                ban_ip_fail2ban(ip)
                update_threat_patterns(ip, action, 100)
            actions.append({"ip": ip, "action": action, "score": 100, "info": info,
                            "reason": f"Geo-block {country}"})
            send_telegram(
                f"🌍 <b>BAN GEO</b>\nIP: <code>{ip}</code>\nPays bloqué: {country}\n"
                f"Serveur: {hostname}"
            )
            print(f"[GeoBlock] {ip} ({country}) → BAN_GEO")
            continue

        # F7 — TI check
        ti_result = check_ip_ti(ip)
        if ti_result.get("matched"):
            persist_ti_match(ip, ti_result)
            ti_tag = f" | TI: {', '.join(ti_result['sources'])} [{', '.join(ti_result['tags'])}]"
        else:
            ti_tag = ""

        # F8 — Score composite
        score_breakdown = explain_composite_score(abuse_score, ip, country, ti_result)
        composite = score_breakdown["final_score"]

        reason = (
            f"{attempts} tentatives, AbuseIPDB {abuse_score}%, "
            f"composite {composite}%, {country}, {info['isp']}{ti_tag}"
        )

        # F9 — Réponse graduée
        if composite >= AUTO_BAN_SCORE:
            # Tier 1 : BAN définitif
            if AUTO_BAN_MODE == "auto":
                success = ban_ip_fail2ban(ip)
                action  = "BAN_AUTO" if success else "BAN_ECHEC"
            else:
                action = "DRYRUN_BAN"
            write_audit(ip, action, composite, reason, score_breakdown=score_breakdown)
            if action == "BAN_AUTO":
                update_threat_patterns(ip, "BAN_AUTO", composite)
            actions.append({"ip": ip, "action": action, "score": composite, "info": info, "reason": reason})
            print(f"[AutoBan] {ip} — composite {composite}% → {action}")
            if action == "BAN_AUTO":
                ti_line = f"\nTI: {', '.join(ti_result['sources'])}" if ti_result.get("matched") else ""
                send_telegram(
                    f"🚨 <b>BAN AUTO</b>\nIP: <code>{ip}</code>\n"
                    f"Score: {composite}% (AbuseIPDB {abuse_score}%){ti_line}\n"
                    f"Serveur: {hostname}"
                )

        elif composite >= BAN_TEMP_SCORE:
            # Tier 2 : BAN temporaire (score élevé mais sous le seuil définitif)
            if AUTO_BAN_MODE == "auto":
                success = ban_ip_fail2ban(ip)
                action  = "BAN_TEMP" if success else "BAN_ECHEC"
            else:
                action = "DRYRUN_BAN_TEMP"
            write_audit(ip, action, composite, reason, score_breakdown=score_breakdown)
            if action == "BAN_TEMP":
                update_threat_patterns(ip, "BAN_TEMP", composite)
            actions.append({"ip": ip, "action": action, "score": composite, "info": info, "reason": reason})
            print(f"[BanTemp] {ip} — composite {composite}% → {action}")
            if action == "BAN_TEMP":
                ti_line = f"\nTI: {', '.join(ti_result['sources'])}" if ti_result.get("matched") else ""
                send_telegram(
                    f"⚠️ <b>BAN TEMPORAIRE</b>\nIP: <code>{ip}</code>\n"
                    f"Score: {composite}%{ti_line}\n"
                    f"Serveur: {hostname}"
                )

        elif composite >= 40:
            # Tier 3 : zone grise → règle fixe
            ban, rule_reason = grey_zone_decision(ip, attempts, ti_result)
            reason_full = f"{reason} | Règle: {rule_reason}"
            if not ban:
                action = "SURVEILLE"
            elif AUTO_BAN_MODE == "auto":
                action = "BAN_AUTO_REGLE" if ban_ip_fail2ban(ip) else "BAN_ECHEC"
            else:
                action = "DRYRUN_BAN_REGLE"

            write_audit(ip, action, composite, reason_full, score_breakdown=score_breakdown)
            if action == "BAN_AUTO_REGLE":
                update_threat_patterns(ip, action, composite)
            actions.append({"ip": ip, "action": action, "score": composite, "info": info, "reason": reason_full})
            print(f"[Regle] {ip} (composite {composite}%) → {action} ({rule_reason})")

        else:
            # Tier 4 : surveillance passive
            actions.append({"ip": ip, "action": "SURVEILLE", "score": composite, "info": info, "reason": reason})

    return actions

# ─────────────────────────────────────────
# DÉDUPLICATION — évite les alertes répétitives
# ─────────────────────────────────────────

def already_alerted(key, minutes=30):
    """Retourne True si une alerte pour cette clé a été envoyée il y a moins de `minutes` min."""
    if not os.path.exists(STATE_FILE):
        return False
    with open(STATE_FILE, "r") as f:
        for line in f:
            parts = line.strip().split("|")
            if len(parts) == 2 and parts[0] == key:
                try:
                    ts = datetime.fromisoformat(parts[1])
                    if datetime.now() - ts < timedelta(minutes=minutes):
                        return True
                except:
                    pass
    return False

def record_alert_history(alertes):
    """Journalise les alertes déclenchées pour le dashboard (500 dernières)."""
    try:
        lines = []
        if os.path.exists(ALERT_HISTORY_FILE):
            with open(ALERT_HISTORY_FILE) as f:
                lines = f.readlines()
        ts = datetime.now().isoformat(timespec="seconds")
        for a in alertes:
            lines.append(json.dumps({"ts": ts, "niveau": a.get("niveau", ""), "message": a.get("message", "")}, ensure_ascii=False) + "\n")
        with open(ALERT_HISTORY_FILE, "w") as f:
            f.writelines(lines[-500:])
    except Exception as e:
        print(f"[Historique] Écriture impossible : {e}")

def mark_alerted(key):
    lines = []
    if os.path.exists(STATE_FILE):
        with open(STATE_FILE, "r") as f:
            lines = [l for l in f.readlines() if not l.startswith(key + "|")]
    lines.append(f"{key}|{datetime.now().isoformat()}\n")
    with open(STATE_FILE, "w") as f:
        f.writelines(lines[-50:])

# ─────────────────────────────────────────
# DIGEST EMAIL — buffer + envoi groupé
# ─────────────────────────────────────────

def load_mail_config():
    """Lit les paramètres email depuis soc_config.json."""
    defaults = {
        "mail_mode": "immediate",
        "mail_digest_hours": 4,
        "mail_types_ban_auto": True,
        "mail_types_ban_temp": True,
        "mail_types_honeypot": True,
        "mail_types_low_slow": True,
        "mail_types_system": True,
    }
    try:
        with open("/home/ubuntu/secops/soc_config.json") as f:
            cfg = json.load(f)
        for k, v in defaults.items():
            defaults[k] = cfg.get(k, v)
    except Exception:
        pass
    return defaults

def _alert_type(alertes, actions):
    """Détermine le type principal d'une liste d'alertes pour le filtre mail_types."""
    types = set()
    for a in actions:
        if a["action"] == "BAN_AUTO":
            types.add("ban_auto")
        elif a["action"] in ("BAN_TEMP", "DRYRUN_BAN"):
            types.add("ban_temp")
    for a in alertes:
        msg = a.get("message", "").lower()
        if "honeypot" in msg:
            types.add("honeypot")
        elif "low" in msg and "slow" in msg:
            types.add("low_slow")
        elif any(k in msg for k in ("cpu", "ram", "disque", "disk")):
            types.add("system")
        elif "ssh" in msg or "ban" in msg:
            types.add("ban_auto")
    return types or {"system"}

def is_mail_type_enabled(cfg, types):
    """Retourne True si au moins un des types est activé dans la config mail."""
    mapping = {
        "ban_auto": "mail_types_ban_auto",
        "ban_temp": "mail_types_ban_temp",
        "honeypot": "mail_types_honeypot",
        "low_slow": "mail_types_low_slow",
        "system":   "mail_types_system",
    }
    return any(cfg.get(mapping.get(t, "mail_types_system"), True) for t in types)

def _mail_type_for_alert(alert):
    message = str(alert.get("message", "")).lower()
    if "honeypot" in message:
        return "honeypot"
    if "low" in message and "slow" in message:
        return "low_slow"
    if any(term in message for term in ("cpu", "ram", "disque", "disk")):
        return "system"
    if "ssh" in message or "ban" in message:
        return "ban_auto"
    return "system"

def _mail_type_for_action(action):
    name = str(action.get("action", "")).upper()
    if name == "BAN_AUTO":
        return "ban_auto"
    if name in ("BAN_TEMP", "DRYRUN_BAN", "DRYRUN_BAN_TEMP"):
        return "ban_temp"
    if "HONEYPOT" in name:
        return "honeypot"
    if "LOW" in name and "SLOW" in name:
        return "low_slow"
    return "system"

def filter_mail_events(alertes, actions, mail_cfg):
    """Apply each configured email category to its own alert or action."""
    enabled = {
        "ban_auto": "mail_types_ban_auto",
        "ban_temp": "mail_types_ban_temp",
        "honeypot": "mail_types_honeypot",
        "low_slow": "mail_types_low_slow",
        "system": "mail_types_system",
    }
    filtered_alerts = [
        alert for alert in alertes
        if mail_cfg.get(enabled[_mail_type_for_alert(alert)], True)
    ]
    filtered_actions = [
        action for action in actions
        if mail_cfg.get(enabled[_mail_type_for_action(action)], True)
    ]
    return filtered_alerts, filtered_actions

def dispatch_alert_emails(alertes, mail_cfg, sys_metrics, ssh_fails, top_ips, new_bans, actions):
    """Envoie les alertes critiques sans délai et regroupe les avertissements si demandé."""
    alertes, actions = filter_mail_events(alertes, actions, mail_cfg)
    if not alertes:
        print("Toutes les alertes sont désactivées dans la configuration email")
        return

    mail_mode = mail_cfg.get("mail_mode", "immediate")
    critical_alerts = [a for a in alertes if a.get("niveau") == "CRITIQUE"]
    routine_alerts = [a for a in alertes if a.get("niveau") != "CRITIQUE"]

    if mail_mode == "digest":
        if critical_alerts:
            send_alert(critical_alerts, sys_metrics, ssh_fails, top_ips, new_bans, actions)
            print(f"{len(critical_alerts)} alerte(s) critique(s) envoyée(s) immédiatement")
        if routine_alerts:
            append_to_digest(routine_alerts, actions, sys_metrics)
        flushed = flush_digest_if_ready(mail_cfg, sys_metrics, ssh_fails, top_ips, new_bans)
        if routine_alerts and not flushed:
            print(f"{len(routine_alerts)} avertissement(s) → mode digest")
        return

    if critical_alerts:
        send_alert(alertes, sys_metrics, ssh_fails, top_ips, new_bans, actions)
        print(f"Alerte immédiate envoyée à {MAIL_TO}")
        return

    if is_report_running():
        print(f"{len(routine_alerts)} alerte(s) → report.py actif, analyse IA ignorée (contention CPU)")
        ai_analysis = None
    elif all("cpu" in a.get("message", "").lower() for a in routine_alerts):
        # Ollama saturerait un CPU déjà chargé : synthèse déterministe
        ai_analysis = None
    else:
        ai_analysis = ollama_alert_analysis(routine_alerts, sys_metrics, ssh_fails, new_bans, actions)
    send_alert(routine_alerts, sys_metrics, ssh_fails, top_ips, new_bans, actions, ai_analysis)
    print(f"Alerte envoyée à {MAIL_TO}")

def append_to_digest(alertes, actions, sys_metrics):
    """Ajoute les alertes au buffer digest."""
    buf = {"last_sent": None, "events": []}
    if os.path.exists(DIGEST_BUFFER_FILE):
        try:
            with open(DIGEST_BUFFER_FILE) as f:
                buf = json.load(f)
        except Exception:
            pass
    if buf.get("last_sent") is None:
        buf["last_sent"] = datetime.now().isoformat()
    for a in alertes:
        buf["events"].append({
            "ts": datetime.now().isoformat(),
            "niveau": a["niveau"],
            "message": a["message"],
        })
    with open(DIGEST_BUFFER_FILE, "w") as f:
        json.dump(buf, f)

def flush_digest_if_ready(mail_cfg, sys_metrics, ssh_fails, top_ips, new_bans):
    """Envoie le digest si l'intervalle est écoulé et qu'il y a des événements."""
    if not os.path.exists(DIGEST_BUFFER_FILE):
        return False
    try:
        with open(DIGEST_BUFFER_FILE) as f:
            buf = json.load(f)
    except Exception:
        return False
    events = buf.get("events", [])
    if not events:
        return False
    last_sent_str = buf.get("last_sent")
    try:
        last_sent = datetime.fromisoformat(last_sent_str)
    except Exception:
        last_sent = datetime.now() - timedelta(hours=999)
    interval_h = int(mail_cfg.get("mail_digest_hours", 4))
    if datetime.now() - last_sent < timedelta(hours=interval_h):
        return False
    # Envoyer le digest
    send_digest_mail(events, sys_metrics, mail_cfg)
    # Réinitialiser le buffer
    with open(DIGEST_BUFFER_FILE, "w") as f:
        json.dump({"last_sent": datetime.now().isoformat(), "events": []}, f)
    return True

def _short(ts):
    """2026-12-23T07:04 -> 23/12 à 07:04"""
    try:
        return f"{datetime.fromisoformat(str(ts)[:19]):%d/%m à %H:%M}"
    except ValueError:
        return str(ts)[:16]

def _mail_sev(level):
    return {"CRITIQUE": "crit", "AVERTISSEMENT": "alert"}.get(level, "info")

def _mail_meters(m):
    rows = [("Processeur", min(100, m.get("cpu_15min", m.get("cpu", 0))), "moyenne sur 15 min" if "cpu_15min" in m else "à l'instant", SEUILS["cpu_percent"]),
            ("Mémoire", m.get("ram", 0), f"alerte à {SEUILS['ram_percent']} %", SEUILS["ram_percent"]),
            ("Disque", m.get("disk", 0), f"alerte à {SEUILS['disk_percent']} %", SEUILS["disk_percent"])]
    return rows

def build_digest_email(events, sys_metrics, mail_cfg, hostname=None, now=None):
    """Build a grouped, responsive digest with escaped event content."""
    now = now or datetime.now()
    interval_h = int(mail_cfg.get("mail_digest_hours", 4))
    critical_count = sum(event.get("niveau") == "CRITIQUE" for event in events)
    warning_count = sum(event.get("niveau") == "AVERTISSEMENT" for event in events)

    grouped = {}
    group_messages = {}
    for event in events:
        level = str(event.get("niveau", "INFO"))
        message = str(event.get("message", "Événement sans détail"))
        ip_match = re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", message)
        identity = ip_match.group(0) if ip_match else message
        key = (level, identity)
        grouped.setdefault(key, []).append(str(event.get("ts", "")))
        group_messages[key] = message

    priority = {"CRITIQUE": 0, "AVERTISSEMENT": 1}
    groups = sorted(grouped.items(), key=lambda item: (priority.get(item[0][0], 2), -len(item[1]), item[0][1]))

    stamps = [str(event.get("ts", "")) for event in events if event.get("ts")]
    period_start = min(stamps) if stamps else now.isoformat()
    period_end = max(stamps) if stamps else now.isoformat()
    messages = " ".join(str(event.get("message", "")).lower() for event in events)
    recommendation = "Examiner les événements prioritaires et les actions dans le dashboard."
    if "disque" in messages or "disk" in messages:
        recommendation = "Vérifier l'espace disque et identifier les répertoires volumineux avant toute purge."
    elif "cpu" in messages or "ram" in messages:
        recommendation = "Vérifier la durée de la hausse et les processus consommateurs avant d'intervenir."
    elif "ssh" in messages or "ban" in messages:
        recommendation = "Examiner les IP récurrentes, le contexte TI et les décisions de bannissement."

    total = len(events)
    parts = []
    if critical_count:
        parts.append(st.s(critical_count, "alerte critique", "alertes critiques"))
    if warning_count:
        parts.append(st.s(warning_count, "avertissement"))
    title = " et ".join(parts) or st.s(total, "événement")
    lead = f"Du {_short(period_start)} au {_short(period_end)}, regroupés par sujet."
    items = []
    for (level, identity), stamps_ in groups[:50]:
        seen = f"Vu {st.s(len(stamps_), 'fois', 'fois')}, " if len(stamps_) > 1 else ""
        items.append((_mail_sev(level), group_messages[(level, identity)],
                      f"{seen}{'dernière fois ' if seen else ''}le {_short(max(stamps_))}" if stamps_ else ""))
    html_body, text_body = mt.build(
        f"Résumé des {interval_h} dernières heures", title, lead,
        [("Ce qui s'est passé", "todo", items),
         ("Par où commencer", "text", recommendation),
         ("État du serveur", "meters", _mail_meters(sys_metrics))],
        sev="crit" if critical_count else "warn", why=f"Résumé envoyé toutes les {interval_h} h.", now=now)
    subject = f"[SOC] {title} en {interval_h} h".replace("\u00a0", " ")
    return subject, html_body, text_body


def send_digest_mail(events, sys_metrics, mail_cfg):
    """Send the digest as HTML with a plain-text alternative."""
    subject, html_body, text_body = build_digest_email(events, sys_metrics, mail_cfg)
    try:
        mt.send(subject, html_body, text_body, MAIL_FROM, MAIL_TO)
        print(f"[Digest] Mail digest envoyé : {len(events)} événements sur {mail_cfg.get('mail_digest_hours', 4)}h")
    except Exception as e:
        print(f"[Digest] Erreur envoi digest : {e}")

# ─────────────────────────────────────────
# ANALYSE IA — OLLAMA (alertes temps réel)
# ─────────────────────────────────────────

def ollama_alert_analysis(alertes, sys_metrics, ssh_fails, new_bans, actions):
    """Génère une analyse IA contextuelle pour le mail d'alerte. Retourne du texte HTML-safe."""
    bans_auto = [a for a in actions if a["action"] in ("BAN_AUTO", "DRYRUN_BAN")]
    bans_detail = ", ".join(
        f"{a['ip']} ({a['info'].get('country','?')}, score {a['score']}%)"
        for a in bans_auto[:5]
    ) if bans_auto else "aucun"

    niveaux = [a["niveau"] for a in alertes]
    has_critical = "CRITIQUE" in niveaux

    prompt = f"""IMPORTANT : réponds UNIQUEMENT en français, sans mélanger d'autres langues.

Tu es un analyste SOC. Une alerte vient d'être déclenchée sur le serveur VPS ViaDigiTech. Analyse la situation et donne une réponse courte et opérationnelle.

CONTEXTE DE L'ALERTE :
- Heure : {datetime.now().strftime('%H:%M')}
- Niveau : {"CRITIQUE" if has_critical else "AVERTISSEMENT"}
- Alertes déclenchées : {[a['message'] for a in alertes]}
- CPU actuel : {sys_metrics['cpu']:.1f}%
- RAM actuelle : {sys_metrics['ram']:.1f}%
- Disque : {sys_metrics['disk']:.1f}%
- Tentatives SSH (15 min) : {ssh_fails}
- Nouveaux bans fail2ban (15 min) : {len(new_bans)}
- IPs bannies via AbuseIPDB : {bans_detail}

Seuils d'alerte : CPU, RAM et disque à 90 %. SSH n'accepte que les clés et les bans sont automatiques.
Utilise seulement ces données, n'invente ni cause ni chiffre. Ne propose aucune commande et ne conseille jamais de couper l'accès SSH.

En 2 ou 3 phrases, sans titre ni liste : ce qui se passe, si c'est grave, et quoi vérifier en premier."""

    try:
        r = requests.post(
            "http://localhost:11434/api/generate",
            json={"model": "qwen3.5:2b", "prompt": prompt, "stream": False, "think": False,
                  "options": {"temperature": 0.2, "num_predict": 200}},
            timeout=120
        )
        return r.json().get("response", "").strip()
    except Exception as e:
        print(f"[Ollama] Analyse indisponible, synthèse déterministe utilisée : {e}")
        return None


# ─────────────────────────────────────────
# ALERTE MAIL
# ─────────────────────────────────────────

def alert_advice(alertes, ssh_fails, new_bans):
    """Par où commencer, sans dépendre de l'IA."""
    messages = " ".join(str(a.get("message", "")).lower() for a in alertes)
    if "disque" in messages or "disk" in messages:
        return "Regardez ce qui remplit le disque avant de supprimer quoi que ce soit."
    if "cpu" in messages or "ram" in messages:
        return "Vérifiez si la hausse dure et quels processus en sont la cause avant d'intervenir."
    if "ssh" in messages or "ban" in messages or ssh_fails or new_bans:
        return "Les bans sont déjà appliqués. Ouvrez la fiche d'une adresse pour voir son historique ou la débannir."
    return "Ouvrez le dashboard pour voir le détail des alertes."


def build_alert_email(alertes, sys_metrics, ssh_fails, top_ips, new_bans, actions=None, ai_analysis=None, now=None):
    """Retourne (sujet, html, texte)."""
    now = now or datetime.now()
    order = {"CRITIQUE": 0, "AVERTISSEMENT": 1}
    alertes = sorted(alertes, key=lambda a: order.get(a["niveau"], 2))
    critical = sum(a["niveau"] == "CRITIQUE" for a in alertes)
    title = str(alertes[0]["message"]) if len(alertes) == 1 or critical == 1 else (
        f"{st.s(critical, 'alerte critique', 'alertes critiques')} à examiner" if critical else f"{st.s(len(alertes), 'avertissement')} à examiner")
    advice = alert_advice(alertes, ssh_fails, new_bans)

    verdicts = {"BAN_AUTO": "Bannie", "BAN_AUTO_REGLE": "Bannie par la règle fixe", "BAN_TEMP": "Bannie temporairement", "BAN_GEO": "Bannie, pays bloqué",
                "BAN_ECHEC": "Échec du ban", "DRYRUN_BAN": "Simulation", "DRYRUN_BAN_TEMP": "Simulation", "DRYRUN_BAN_REGLE": "Simulation"}
    decided = []
    for a in actions or []:
        info = a.get("info", {})
        origin = f"{st.pays(info.get('country', ''))}, {info.get('isp') or 'opérateur inconnu'}" + (", réseau Tor" if info.get("isTor") else "")
        decided.append([mt.ip_link(a["ip"]), origin, a["score"], verdicts.get(a["action"], "Sous surveillance")])
    known = {str(a["ip"]) for a in actions or []}
    others = [[mt.ip_link(ip), n] for ip, n in (top_ips.most_common(5) if top_ips else []) if ip not in known]

    sections = [
        ("Alertes", "todo", [(_mail_sev(a["niveau"]), a["message"], "") for a in alertes]) if len(alertes) > 1 else None,
        ("Par où commencer", "text", advice),
        ("Adresses jugées par le SOC", "table", ["Adresse", "Origine", ">Score", "Décision"], decided) if decided else None,
        ("Autres adresses actives", "table", ["Adresse", ">Tentatives en 15 min"], others) if others else None,
        ("Avis de l'IA", "note", ai_analysis, "Rédigé par l'IA du serveur. Vérifiez avant d'agir.") if ai_analysis else None,
        ("État du serveur", "meters", _mail_meters(sys_metrics)),
    ]
    lead = (f"Détecté à {now:%H:%M}. En 15 minutes : {st.s(ssh_fails, 'échec', 'échecs')} SSH, "
            f"{st.s(len(new_bans), 'nouvelle adresse bannie', 'nouvelles adresses bannies')}.")
    html, text = mt.build("Alerte critique" if critical else "Avertissement", title, lead, sections, sev="crit" if critical else "warn",
                          why="Envoyé par le détecteur, qui contrôle le serveur toutes les 15 minutes."
                              + ("" if AUTO_BAN_MODE == "auto" else " Mode simulation : aucun ban n'est appliqué."), now=now)
    subject = f"[SOC] {'Critique' if critical else 'Avertissement'} : {title}".replace("\u00a0", " ").replace("\n", " ")
    return subject, html, text


def send_alert(alertes, sys_metrics, ssh_fails, top_ips, new_bans, actions=None, ai_analysis=None):
    subject, html, text = build_alert_email(alertes, sys_metrics, ssh_fails, top_ips, new_bans, actions, ai_analysis)
    mt.send(subject, html, text, MAIL_FROM, MAIL_TO, timeout=15)

# ─────────────────────────────────────────
# MAIN
# ─────────────────────────────────────────

def main():
    now = datetime.now()
    print(f"[{now:%H:%M:%S}] Détection en cours...")

    sys_metrics = get_system()
    ssh_fails, top_ips = get_ssh_fails(WINDOW_MIN)
    new_bans = get_new_bans(WINDOW_MIN)

    alertes = []

    if ssh_fails >= SEUILS["ssh_fails"] and not already_alerted("ssh_fails"):
        alertes.append({"niveau": "CRITIQUE", "message": f"{ssh_fails} tentatives SSH en {WINDOW_MIN} min"})
        mark_alerted("ssh_fails")

    if len(new_bans) >= SEUILS["new_bans"] and not already_alerted("new_bans"):
        alertes.append({"niveau": "CRITIQUE", "message": f"{len(new_bans)} nouvelles adresses bannies en {WINDOW_MIN} min"})
        mark_alerted("new_bans")

    # Charge moyenne 15 min : une mesure instantanée capte le pic de démarrage des crons SOC
    if sys_metrics["cpu_15min"] >= SEUILS["cpu_percent"] and not already_alerted("cpu", SYSTEM_REALERT_MIN):
        alertes.append({"niveau": "AVERTISSEMENT", "message": f"Processeur chargé à {sys_metrics['cpu_15min']:.0f} % depuis 15 min (CPU)"})
        mark_alerted("cpu")

    if sys_metrics["ram"] >= SEUILS["ram_percent"] and not already_alerted("ram", SYSTEM_REALERT_MIN):
        alertes.append({"niveau": "AVERTISSEMENT", "message": f"Mémoire à {sys_metrics['ram']:.0f} % (RAM)"})
        mark_alerted("ram")

    if sys_metrics["disk"] >= SEUILS["disk_percent"] and not already_alerted("disk", SYSTEM_REALERT_MIN):
        alertes.append({"niveau": "CRITIQUE", "message": f"Disque à {sys_metrics['disk']:.0f} %, il faut libérer de l'espace"})
        mark_alerted("disk")

    # Enrichissement AbuseIPDB sur les top IPs attaquantes
    actions = []
    if top_ips and ABUSEIPDB_KEY:
        print(f"[{now:%H:%M:%S}] Vérification AbuseIPDB ({len(top_ips)} IPs)...")
        actions = enrich_and_act(top_ips)
        bans_auto = [a for a in actions if a["action"] in ("BAN_AUTO", "DRYRUN_BAN")]
        # Dédup bans_auto : 1 seul mail d'alerte par heure pour les auto-bans
        if bans_auto and not already_alerted("bans_auto_batch", minutes=60):
            mark_alerted("bans_auto_batch")
            for a in bans_auto:
                niveau = "CRITIQUE" if a["action"] == "BAN_AUTO" else "AVERTISSEMENT"
                label = "bannie automatiquement" if a["action"] == "BAN_AUTO" else "à bannir (mode simulation)"
                alertes.append({
                    "niveau": niveau,
                    "message": f"{a['ip']} {label}, score {a['score']} sur 100 ({st.pays(a['info']['country'])}, {a['info']['isp']})"
                })

    if alertes:
        record_alert_history(alertes)
        # Filtre notif_level depuis soc_config.json
        notif_level = "all"
        mail_cfg = load_mail_config()
        try:
            with open("/home/ubuntu/secops/soc_config.json") as _f:
                notif_level = json.load(_f).get("notif_level", "all")
        except Exception:
            pass
        critiques = [a for a in alertes if a["niveau"] == "CRITIQUE"]
        if notif_level == "critical":
            alertes_to_send = [a for a in alertes if a["niveau"] == "CRITIQUE"]
        elif notif_level == "multi":
            alertes_to_send = alertes if len(alertes) >= 2 else []
        else:
            alertes_to_send = alertes

        if alertes_to_send:
            dispatch_alert_emails(
                alertes_to_send,
                mail_cfg,
                sys_metrics,
                ssh_fails,
                top_ips,
                new_bans,
                actions,
            )
        else:
            print(f"[{now:%H:%M:%S}] {len(alertes)} alerte(s) filtrée(s) (niveau: {notif_level})")
        # Telegram toujours sur les critiques, indépendamment du filtre mail
        if critiques:
            hostname = os.uname().nodename
            msg_lines = [f"⚠️ <b>ALERTE SOC — {hostname}</b>"]
            for a in critiques:
                msg_lines.append(f"• {a['message']}")
            msg_lines.append(f"CPU: {sys_metrics['cpu']:.1f}% | RAM: {sys_metrics['ram']:.1f}% | Disk: {sys_metrics['disk']:.1f}%")
            send_telegram("\n".join(msg_lines))
    else:
        # En mode digest, vérifier si un flush est dû même sans nouvelles alertes
        mail_cfg = load_mail_config()
        if mail_cfg.get("mail_mode") == "digest":
            flush_digest_if_ready(mail_cfg, sys_metrics, ssh_fails, top_ips, new_bans)
        print(f"[{now:%H:%M:%S}] Aucune alerte. CPU:{sys_metrics['cpu']:.1f}% CPU15m:{sys_metrics['cpu_15min']:.0f}% RAM:{sys_metrics['ram']:.1f}% Disk:{sys_metrics['disk']:.1f}% SSH:{ssh_fails} Bans:{len(new_bans)}")

    check_subnet_auto_ban()
    check_low_slow()
    check_composite_threshold()
    flush_telegram_digest()

def check_subnet_auto_ban():
    """Ban automatique d'un /24 si ≥ N IPs distinctes bannies dans la dernière heure."""
    try:
        with open("/home/ubuntu/secops/soc_config.json") as f:
            cfg = json.load(f)
        enabled   = cfg.get("subnet_ban_enabled", False)
        threshold = int(cfg.get("subnet_ban_threshold", 3))
    except Exception:
        return

    if not enabled:
        return

    since = datetime.now() - timedelta(hours=1)
    subnet_ips = defaultdict(set)

    if os.path.exists(AUDIT_LOG):
        with open(AUDIT_LOG) as f:
            for line in f:
                if line.startswith("timestamp"):
                    continue
                parts = line.strip().split(",", 4)
                if len(parts) < 3:
                    continue
                if "BAN_AUTO" not in parts[2] and "BAN_OLLAMA" not in parts[2]:
                    continue
                try:
                    ts = datetime.fromisoformat(parts[0][:19])
                    if ts < since:
                        continue
                except Exception:
                    continue
                ip = parts[1].strip()
                ip_parts = ip.split(".")
                if len(ip_parts) == 4:
                    subnet = f"{ip_parts[0]}.{ip_parts[1]}.{ip_parts[2]}.0/24"
                    subnet_ips[subnet].add(ip)

    for subnet, ips in subnet_ips.items():
        if len(ips) < threshold:
            continue
        key = f"subnet_ban_{subnet}"
        if already_alerted(key, minutes=360):
            continue
        try:
            result = subprocess.run(
                ["sudo", "fail2ban-client", "set", "sshd", "banip", subnet],
                capture_output=True, text=True, timeout=10
            )
            if result.returncode == 0:
                top5 = ", ".join(sorted(ips)[:5])
                write_audit(subnet, "BAN_SUBNET24", 100,
                            f"{len(ips)} IPs distinctes en 1h: {top5}")
                mark_alerted(key)
                print(f"[BanSubnet] {subnet} → BAN_SUBNET24 ({len(ips)} IPs: {top5})")
                hostname = os.uname().nodename
                send_telegram(f"🚨 <b>BAN /24</b>\nBloc: <code>{subnet}</code>\n{len(ips)} IPs distinctes bannies en 1h\nServeur: {hostname}")
            else:
                print(f"[BanSubnet] {subnet} → échec: {result.stderr.strip()}")
        except Exception as e:
            print(f"[BanSubnet] Erreur pour {subnet}: {e}")

def check_low_slow():
    """Détecte les attaques SSH étalées sur 24h sous le radar Fail2Ban (10-200 tentatives)."""
    LOW_SLOW_MIN   = 10
    LOW_SLOW_MAX   = 200
    DEDUP_MIN      = 360   # 6h entre deux alertes pour la même IP

    _, ips_24h = get_ssh_fails(24 * 60)
    if not ips_24h:
        return

    try:
        banned_out = subprocess.run(
            ["sudo", "fail2ban-client", "status", "sshd"],
            capture_output=True, text=True, timeout=5
        ).stdout
        banned_now = set()
        for line in banned_out.splitlines():
            if "Banned IP list" in line:
                banned_now = set(line.split(":")[-1].split())
                break
    except Exception:
        banned_now = set()

    suspects = []
    for ip, count in ips_24h.items():
        if count < LOW_SLOW_MIN or count > LOW_SLOW_MAX:
            continue
        if ip in WHITELIST or ip in banned_now:
            continue
        key = f"lowslow_{ip}"
        if already_alerted(key, minutes=DEDUP_MIN):
            continue
        mark_alerted(key)
        suspects.append({"ip": ip, "count": count})

    if not suspects:
        return

    now = datetime.now()
    print(f"[{now:%H:%M:%S}] Low&Slow: {len(suspects)} IP(s) suspectes sur 24h")

    for s in suspects:
        write_audit(s["ip"], "LOW_SLOW", 30,
                    f"Low&Slow: {s['count']} tentatives SSH en 24h sous le radar Fail2Ban")

    top3 = sorted(suspects, key=lambda x: x["count"], reverse=True)[:3]
    lines = "\n".join(f"• <code>{s['ip']}</code> — {s['count']} tentatives" for s in top3)
    hostname = os.uname().nodename
    send_telegram(
        f"🐢 <b>ATTAQUE LOW&SLOW</b>\n"
        f"{len(suspects)} IP(s) sous le radar Fail2Ban (24h)\n"
        f"{lines}\n"
        f"Serveur: {hostname}"
    )


def check_composite_threshold():
    """F18 — Alerte si le score composite moyen des dernières 24h dépasse le seuil configuré."""
    try:
        with open("/home/ubuntu/secops/soc_config.json") as f:
            cfg = json.load(f)
        threshold = int(cfg.get("composite_avg_threshold", 0))
    except Exception:
        return
    if threshold <= 0 or not DB_AVAILABLE:
        return

    stats = db_get_stats(hours=24)
    avg = stats.get("avg_score", 0)
    if avg < threshold:
        return

    # Déduplication : une alerte max par heure
    if os.path.exists(THRESHOLD_ALERT_FILE):
        try:
            with open(THRESHOLD_ALERT_FILE) as f:
                last = datetime.fromisoformat(json.load(f).get("last_alert", "2000-01-01"))
            if (datetime.now() - last).total_seconds() < 3600:
                return
        except Exception:
            pass

    hostname = os.uname().nodename
    msg = (
        f"📊 <b>ALERTE SEUIL COMPOSITE</b>\n"
        f"Score moyen 24h : <b>{avg:.1f}%</b> (seuil : {threshold}%)\n"
        f"Bans : {stats['total_bans']} | Serveur : {hostname}"
    )
    _telegram_post(msg)
    print(f"[ThresholdAlert] Score moyen {avg:.1f}% > seuil {threshold}%")
    with open(THRESHOLD_ALERT_FILE, "w") as f:
        json.dump({"last_alert": datetime.now().isoformat()}, f)


if __name__ == "__main__":
    main()
