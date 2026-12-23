#!/usr/bin/env python3
"""ViaDigiTech SOC — lecture des décisions (soc.db), sans les doublons d'écriture. Commun aux mails et au dashboard."""

import json
import re
import sqlite3
from collections import Counter
from datetime import datetime, timedelta

BASE = "/home/ubuntu/secops"
DB   = f"{BASE}/soc.db"

MOIS  = ("janvier", "février", "mars", "avril", "mai", "juin", "juillet", "août", "septembre", "octobre", "novembre", "décembre")
JOURS = ("lundi", "mardi", "mercredi", "jeudi", "vendredi", "samedi", "dimanche")

PAYS = {
    "AE": "Émirats arabes unis", "AR": "Argentine", "AU": "Australie", "BD": "Bangladesh", "BE": "Belgique", "BG": "Bulgarie",
    "BR": "Brésil", "CA": "Canada", "CH": "Suisse", "CL": "Chili", "CN": "Chine", "CO": "Colombie", "CZ": "Tchéquie",
    "DE": "Allemagne", "DZ": "Algérie", "EC": "Équateur", "EG": "Égypte", "ES": "Espagne", "FI": "Finlande", "FR": "France",
    "GB": "Royaume-Uni", "HK": "Hong Kong", "HU": "Hongrie", "ID": "Indonésie", "IE": "Irlande", "IL": "Israël", "IN": "Inde",
    "IQ": "Irak", "IR": "Iran", "IT": "Italie", "JP": "Japon", "KE": "Kenya", "KH": "Cambodge", "KR": "Corée du Sud",
    "KZ": "Kazakhstan", "LT": "Lituanie", "LV": "Lettonie", "MA": "Maroc", "MD": "Moldavie", "MM": "Birmanie", "MX": "Mexique",
    "MY": "Malaisie", "NG": "Nigeria", "NL": "Pays-Bas", "NP": "Népal", "PA": "Panama", "PE": "Pérou", "PH": "Philippines",
    "PK": "Pakistan", "PL": "Pologne", "PT": "Portugal", "RO": "Roumanie", "RS": "Serbie", "RU": "Russie", "SA": "Arabie saoudite",
    "SC": "Seychelles", "SE": "Suède", "SG": "Singapour", "SI": "Slovénie", "TH": "Thaïlande", "TN": "Tunisie", "TR": "Turquie",
    "TW": "Taïwan", "UA": "Ukraine", "US": "États-Unis", "UZ": "Ouzbékistan", "VE": "Venezuela", "VN": "Viêt Nam", "ZA": "Afrique du Sud",
}


def pays(code):
    return PAYS.get(code, code or "Inconnu")


def date_fr(d, year=True):
    return f"{'1er' if d.day == 1 else d.day} {MOIS[d.month - 1]}" + (f" {d.year}" if year else "")


def s(n, one, many=None):
    """Nombre accordé : s(2, 'ban') -> '2 bans'."""
    return f"{n}\u00a0{one if n < 2 else (many or one + 's')}"


def _parse(reason, brk):
    n = re.match(r"(\d+) tentative", reason)
    m = re.search(r"composite \d+%, ([A-Z]{2})?, ?([^|]*)", reason)
    code = (brk.get("country") or (m.group(1) if m else "") or "")
    if not code:
        g = re.search(r"pays ([A-Z]{2}) ", reason)
        code = g.group(1) if g else ""
    return int(n.group(1)) if n else 0, code, (m.group(2).strip() if m else "")


def decisions(since=None, until=None):
    """Décisions de la plus ancienne à la plus récente."""
    con = sqlite3.connect(f"file:{DB}?mode=ro", uri=True, timeout=5)
    try:
        rows = con.execute(
            "SELECT ts,ip,action,score,reason,score_breakdown FROM audit_actions WHERE ts>=? AND ts<? ORDER BY ts",
            (since.isoformat() if since else "", until.isoformat() if until else "9999")).fetchall()
    finally:
        con.close()
    out, seen = [], set()
    for ts, ip, action, score, reason, brk in rows:
        key = (ts[:16], ip, action)
        if key in seen:
            continue
        seen.add(key)
        try:
            when, brk = datetime.fromisoformat(ts), json.loads(brk) if brk else {}
        except ValueError:
            continue
        n, code, isp = _parse(reason or "", brk)
        out.append({"ts": when, "ip": ip, "action": action, "score": score or 0, "reason": reason or "",
                    "n": n, "cc": code, "isp": isp, "ti": "| TI:" in (reason or "") or bool(brk.get("threat_intel_bonus"))})
    return out


def is_ban(d):
    return d["action"].startswith("BAN_") and d["action"] != "BAN_ECHEC"


def network(ip):
    return ip.rsplit(".", 1)[0] + ".0/24" if ip.count(".") == 3 and "/" not in ip else ip


def summary(rows):
    """Chiffres clés d'une période."""
    bans = [d for d in rows if is_ban(d)]
    nets = {}
    for d in bans:
        nets.setdefault(network(d["ip"]), {"ips": set(), "n": 0, "isp": d["isp"], "cc": d["cc"]})
        nets[network(d["ip"])]["ips"].add(d["ip"])
        nets[network(d["ip"])]["n"] += 1
    return {
        "bans": len(bans),
        "ips": len({d["ip"] for d in bans}),
        "watch": sum(1 for d in rows if "SURVEILLE" in d["action"] or d["action"] == "LOW_SLOW"),
        "days": Counter(d["ts"].date() for d in bans),
        "countries": Counter(d["cc"] for d in bans if d["cc"]),
        "top": Counter(d["ip"] for d in bans),
        "nets": sorted(((k, len(v["ips"]), v["n"], v["isp"], v["cc"]) for k, v in nets.items()), key=lambda x: (-x[1], -x[2])),
        "info": {d["ip"]: (d["cc"], d["isp"]) for d in bans},
    }


def day_series(counter, start, days):
    return [(start + timedelta(days=i), counter.get(start + timedelta(days=i), 0)) for i in range(days)]


def grey_zone():
    """Historique de la zone grise (score 40-69), pour essayer la règle fixe avec d'autres réglages."""
    banned, out = set(), []
    for d in decisions():
        if d["action"] in ("BAN_OLLAMA", "OLLAMA_SURVEILLE", "BAN_AUTO_REGLE") or (d["action"] == "SURVEILLE" and "Règle:" in d["reason"]):
            out.append([d["n"], int(d["ip"] in banned), int(d["ti"])])
        if is_ban(d):
            banned.add(d["ip"])
    return out
