#!/usr/bin/env bash
# Restauration PostgreSQL Soukly (B04) depuis un dump custom.
#
# Usage :
#   DATABASE_URL=postgres://...base-cible... ./scripts/restore-db.sh fichier.dump
#
# SÉCURITÉ : refuse de restaurer si l'URL cible contient
# « prod » sans confirmation explicite SOUKLY_RESTORE_PROD=oui.
# Tester toujours d'abord sur une base jetable, vérifier
# /api/ready + quelques comptes/commandes, puis seulement
# envisager la production (plan de panne : EXPLOITATION.md).
set -euo pipefail

if [ -z "${DATABASE_URL:-}" ]; then
  echo "DATABASE_URL manquant : restauration impossible." >&2
  exit 1
fi
DUMP_FILE="${1:-}"
if [ -z "$DUMP_FILE" ] || [ ! -f "$DUMP_FILE" ]; then
  echo "Usage : DATABASE_URL=... ./scripts/restore-db.sh fichier.dump" >&2
  exit 1
fi
if ! command -v pg_restore >/dev/null 2>&1; then
  echo "pg_restore introuvable : installer postgresql-client-16." >&2
  exit 1
fi
case "$DATABASE_URL" in
  *prod*)
    if [ "${SOUKLY_RESTORE_PROD:-}" != "oui" ]; then
      echo "Cible contenant « prod » refusée sans SOUKLY_RESTORE_PROD=oui." >&2
      exit 1
    fi
    ;;
esac

pg_restore --clean --if-exists --no-owner --no-privileges \
  --dbname="$DATABASE_URL" "$DUMP_FILE"

echo "Restauration terminée depuis $DUMP_FILE."
echo "Vérifier ensuite : GET /api/ready, comptes, dernières commandes."
