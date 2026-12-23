#!/usr/bin/env python3
"""
ViaDigiTech SOC — Rapport mensuel (le 1er de chaque mois à 7h via cron)
Mois écoulé, comparé au mois d'avant.
"""
import fcntl
import os
from datetime import datetime, timedelta

import mail_theme as mt
import soc_stats as st
from report_weekly import tables, versus

MAIL_FROM   = os.environ.get("SOC_MAIL_FROM", "secops@yourdomain.com")
MAIL_TO     = os.environ.get("SOC_MAIL_TO", "admin@yourdomain.com").split(",")
LOCK_FILE   = "/tmp/report_monthly.lock"
OUTPUT_FILE = "/var/www/html/viadigitech-reports/monthly_report.html"


def build_mail(now=None):
    now = now or datetime.now()
    end = now.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
    start = (end - timedelta(days=1)).replace(day=1)
    before = (start - timedelta(days=1)).replace(day=1)
    cur, prev = st.summary(st.decisions(start, end)), st.summary(st.decisions(before, start))
    n_days, n_prev = (end - start).days, (start - before).days
    month, last = f"{st.MOIS[start.month - 1]} {start.year}", st.MOIS[before.month - 1]
    days = st.day_series(cur["days"], start.date(), n_days)
    peak_day, peak = max(days, key=lambda d: d[1])
    trend = versus(cur["bans"], prev["bans"], last, f"qu'en {last}")
    title = f"{month.capitalize()} : {st.s(cur['bans'], 'ban')}, {trend}"
    lead = f"{cur['bans'] / n_days:.0f} bans par jour en moyenne, contre {prev['bans'] / n_prev:.0f} en {last}."
    sections = [
        ("Le mois en chiffres", "stats", [(cur["bans"], "bans", f"{prev['bans']} en {last}"), (cur["ips"], "adresses différentes", f"{prev['ips']} en {last}"),
                                          (cur["watch"], "mises sous surveillance", ""), (peak, "bans au plus fort", f"le {st.date_fr(peak_day, False)}")]),
        *tables(cur),
    ]
    html, text = mt.build("Rapport mensuel", title, lead, sections, sev="warn" if prev["bans"] and cur["bans"] > prev["bans"] * 1.5 else "ok",
                          chart=[(f"{d.day}" if d.day in (1, 8, 15, 22, 29) else "", n) for d, n in days], chart_title=f"Bans par jour en {month}",
                          screen="decisions", why="Envoyé le 1er de chaque mois à 7 h UTC.", now=now)
    return f"[SOC] {title}".replace("\u00a0", " "), html, text


def main():
    lockf = open(LOCK_FILE, "w")
    try:
        fcntl.flock(lockf, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        print(f"[{datetime.now():%H:%M:%S}] Rapport mensuel déjà en cours — abandon.")
        return
    subject, html, text = build_mail()
    with open(OUTPUT_FILE, "w") as f:
        f.write(html)
    mt.send(subject, html, text, MAIL_FROM, MAIL_TO)
    mt.archive("mensuel", html)
    print(f"[{datetime.now():%H:%M:%S}] Rapport mensuel envoyé.")


if __name__ == "__main__":
    main()
