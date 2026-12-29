#!/usr/bin/env bash
# Sauvegarde PostgreSQL Soukly (B04) — pg_dump au format custom
# (compressé, restaurable sélectivement avec pg_restore).
#
# Usage :
#   DATABASE_URL=postgres://... ./scripts/backup-db.sh [dossier]
#
# Le dossier par défaut est ./backups (jamais commité : voir
# .gitignore). L'URL n'est jamais affichée. Chiffrer le fichier
# avant tout envoi hors machine, par exemple :
#   gpg --symmetric --cipher-algo AES256 soukly-AAAAMMJJ-HHMMSS.dump
# La planification (cron/Render) et la destination de stockage
# sont une décision d'exploitation de Riad (voir EXPLOITATION.md) :
# ce script ne dépense rien et n'envoie rien nulle part.
set -euo pipefail

if [ -z "${DATABASE_URL:-}" ]; then
  echo "DATABASE_URL manquant : sauvegarde impossible." >&2
  exit 1
fi
if ! command -v pg_dump >/dev/null 2>&1; then
  echo "pg_dump introuvable : installer postgresql-client-16." >&2
  exit 1
fi

OUT_DIR="${1:-./backups}"
mkdir -p "$OUT_DIR"
STAMP="$(date -u +%Y%m%d-%H%M%S)"
OUT_FILE="$OUT_DIR/soukly-$STAMP.dump"

pg_dump --format=custom --no-owner --no-privileges \
  --file="$OUT_FILE" "$DATABASE_URL"

echo "Sauvegarde écrite : $OUT_FILE ($(stat -c%s "$OUT_FILE" 2>/dev/null || stat -f%z "$OUT_FILE") octets)"
echo "Restauration (base JETABLE d'abord, jamais directement en production) :"
echo "  DATABASE_URL=postgres://...base-jetable... ./scripts/restore-db.sh $OUT_FILE"
