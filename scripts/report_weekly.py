#!/usr/bin/env python3
"""
ViaDigiTech SOC — Rapport hebdomadaire (vendredi 08h00 via cron)
7 derniers jours complets, comparés aux 7 jours précédents.
"""
import fcntl
import os
from datetime import datetime, timedelta

import mail_theme as mt
import soc_stats as st

MAIL_FROM = os.environ.get("SOC_MAIL_FROM", "secops@yourdomain.com")
MAIL_TO   = os.environ.get("SOC_MAIL_TO", "admin@yourdomain.com").split(",")
LOCK_FILE = "/tmp/report_weekly.lock"


def versus(now, before, label="la semaine précédente", than="que la semaine précédente"):
    """« 12 % de plus que la semaine précédente »"""
    if not before:
        return f"aucun point de comparaison avec {label}"
    pct = round((now - before) / before * 100)
    if abs(pct) < 5:
        return f"stable par rapport à {label}"
    return f"{abs(pct)}\u00a0% de {'plus' if pct > 0 else 'moins'} {than}"


def tables(cur):
    """Réseaux et pays les plus actifs, communs aux rapports hebdomadaire et mensuel."""
    nets = [[net, st.pays(cc), isp or "Inconnu", ips] for net, ips, _, isp, cc in cur["nets"][:6] if ips > 1]
    total = max(cur["bans"], 1)
    lands = [[st.pays(cc), n, f"{n / total * 100:.0f}\u00a0%"] for cc, n in cur["countries"].most_common(6)]
    top = [[mt.ip_link(ip), st.pays(cur["info"][ip][0]), cur["info"][ip][1] or "Inconnu", n] for ip, n in cur["top"].most_common(6) if n > 1]
    return [
        ("Réseaux les plus actifs", "table", ["Réseau", "Pays", "Opérateur", ">Adresses"], nets) if nets else None,
        ("Adresses revenues plusieurs fois", "table", ["Adresse", "Pays", "Opérateur", ">Bans"], top) if top else None,
        ("Pays d'origine", "table", ["Pays", ">Bans", ">Part"], lands) if lands else None,
    ]


def build_mail(now=None):
    now = now or datetime.now()
    end = now.replace(hour=0, minute=0, second=0, microsecond=0)
    start = end - timedelta(days=7)
    cur, prev = st.summary(st.decisions(start, end)), st.summary(st.decisions(start - timedelta(days=7), start))
    days = st.day_series(cur["days"], start.date(), 7)
    peak_day, peak = max(days, key=lambda d: d[1])
    trend = versus(cur["bans"], prev["bans"])
    title = f"{st.s(cur['bans'], 'ban')} cette semaine, {trend}" if prev["bans"] else f"{st.s(cur['bans'], 'ban')} cette semaine"
    lead = f"Du {st.date_fr(start, False)} au {st.date_fr(end - timedelta(days=1))}."
    sections = [
        ("La semaine en chiffres", "stats", [(cur["bans"], "bans", f"{prev['bans']} la semaine d'avant"),
                                             (cur["ips"], "adresses différentes", f"{prev['ips']} la semaine d'avant"),
                                             (cur["watch"], "mises sous surveillance", ""),
                                             (peak, "bans au plus fort", f"{st.JOURS[peak_day.weekday()]} {peak_day.day}")]),
        *tables(cur),
    ]
    html, text = mt.build("Rapport hebdomadaire", title, lead, sections, sev="warn" if prev["bans"] and cur["bans"] > prev["bans"] * 1.5 else "ok",
                          chart=[(f"{st.JOURS[d.weekday()][:3]}. {d.day}", n) for d, n in days], chart_title="Bans par jour",
                          screen="decisions", why="Envoyé chaque vendredi à 8 h UTC.", now=now)
    return f"[SOC] Semaine du {st.date_fr(start, False)} : {st.s(cur['bans'], 'ban')}, {trend}".replace("\u00a0", " "), html, text


def main():
    lockf = open(LOCK_FILE, "w")
    try:
        fcntl.flock(lockf, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        print("Lock actif, abandon.")
        return
    subject, html, text = build_mail()
    mt.send(subject, html, text, MAIL_FROM, MAIL_TO)
    mt.archive("hebdomadaire", html)
    print(f"[Weekly] Rapport envoyé à {MAIL_TO}")


if __name__ == "__main__":
    main()
