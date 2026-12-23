#!/bin/bash
# Lance un script SOC avec les variables de .env (secrets hors de la crontab).
# Usage : run_job.sh script.py
set -euo pipefail
cd /home/ubuntu/secops
set -a
. ./.env
set +a
exec python3 "/home/ubuntu/secops/$1"
