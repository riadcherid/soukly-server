// Exploitation (B04, audit ChatGPT 2026-12-28) : readiness,
// configuration du stockage médias et état minimal des services.
// Aucun secret, aucune donnée personnelle dans les réponses :
// seulement des états ('ok' / 'error' / 'configured' /
// 'not_configured'). Le SMS reste volontairement non configuré
// en dernier (décision Riad) : son absence est rapportée, elle
// ne rend pas le service « non prêt » et aucun envoi n'est simulé.
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { isSmsConfigured } from './sms.js';

export const SERVER_VERSION = '0.9.10';

const __dirname = path.dirname(fileURLToPath(import.meta.url));

/// Stockage médias : abstraction de configuration (B04).
/// Aujourd'hui : disque local. En production Render, le
/// filesystem éphémère NE survit PAS à un redéploiement sauf
/// disque persistant monté : pointer MEDIA_STORAGE_DIR sur le
/// point de montage du disque Render (décision/coût Riad, voir
/// EXPLOITATION.md) ou brancher un stockage objet S3-compatible
/// plus tard derrière cette même configuration. Aucun service
/// payant n'est activé par ce code.
/// `persistent` n'est vrai que si l'exploitant le déclare
/// explicitement (MEDIA_STORAGE_PERSISTENT=true) après avoir
/// monté un volume durable — jamais deviné.
export function mediaStorageConfig(env = process.env) {
  const dir = String(env.MEDIA_STORAGE_DIR || '').trim()
    ? path.resolve(String(env.MEDIA_STORAGE_DIR).trim())
    : path.join(__dirname, '..', 'data', 'uploads');
  return {
    provider: 'local',
    dir,
    persistent: String(env.MEDIA_STORAGE_PERSISTENT || '').trim() === 'true',
  };
}

/// Readiness : SELECT 1 sur PostgreSQL (avec délai borné) +
/// état minimal. Seule la base conditionne le 200/503 : sans
/// elle, aucune commande ne peut être conservée. Médias et SMS
/// sont rapportés sans secrets et sans faire échouer la sonde
/// (SMS différé par décision ; médias non persistants = risque
/// documenté, pas une panne immédiate).
export async function checkReadiness({
  query,
  mediaDir = mediaStorageConfig().dir,
  env = process.env,
  timeoutMs = 3000,
} = {}) {
  let database = 'error';
  try {
    await Promise.race([
      query('SELECT 1'),
      new Promise((_, reject) =>
        setTimeout(() => reject(new Error('readiness_timeout')), timeoutMs)),
    ]);
    database = 'ok';
  } catch {
    database = 'error';
  }
  let mediaStorage = 'error';
  try {
    fs.mkdirSync(mediaDir, { recursive: true });
    fs.accessSync(mediaDir, fs.constants.W_OK);
    mediaStorage = 'ok';
  } catch {
    mediaStorage = 'error';
  }
  const ready = database === 'ok';
  return {
    status: ready ? 200 : 503,
    body: {
      ok: ready,
      service: 'soukly-server',
      version: SERVER_VERSION,
      checks: {
        database,
        media_storage: mediaStorage,
        media_persistent: mediaStorageConfig(env).persistent,
        sms: isSmsConfigured(env) ? 'configured' : 'not_configured',
      },
    },
  };
}
