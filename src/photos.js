// Photos produits — upload admin (multipart) et service public des images.
// Comble la lacune notée dans app/README.md : l'appli Flutter admin ne
// pouvait pas envoyer de photo (POST /api/admin/products est en JSON et
// n'accepte qu'une image_key en chaîne), et aucune route ne servait les
// images (photo_url toujours null dans le catalogue).
// Les fichiers vivent sous server/data/uploads/ (dans ~/workspace, donc
// ils survivent à un remplacement de VM, contrairement à Postgres apt).
import { Router } from 'express';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import multer from 'multer';
import { requireAdmin } from './admin.js';
import { get, run } from './db.js';
import { JWT_SECRET, safeEqual } from './security.js';
import { rateLimit } from './rate-limit.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
// B04 : dossier configurable (MEDIA_STORAGE_DIR) pour pointer
// sur un disque persistant Render sans changer le code ; défaut
// historique data/uploads. Voir EXPLOITATION.md (décision Riad).
export const UPLOAD_DIR = process.env.MEDIA_STORAGE_DIR
  ? path.resolve(process.env.MEDIA_STORAGE_DIR)
  : path.join(__dirname, '..', 'data', 'uploads');
fs.mkdirSync(UPLOAD_DIR, { recursive: true });

const MAX_FILE_SIZE = 5 * 1024 * 1024; // 5 Mo

const MIME_TO_EXT = {
  'image/jpeg': '.jpg',
  'image/png': '.png',
  'image/webp': '.webp',
};

const EXT_TO_MIME = {
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.png': 'image/png',
  '.webp': 'image/webp',
};

// URL publique d'une photo à partir de son image_key, null sinon.
export function photoUrl(image_key) {
  if (!image_key) return null;
  return `/api/images/${encodeURIComponent(String(image_key))}`;
}

// S04 : preuves de livraison privées — URL signée courte durée
// (HMAC dérivé du secret serveur, jamais le secret lui-même).
// Sans signature valide, /api/images refuse les fichiers privés.
const PRIVATE_URL_TTL_MS = 2 * 60 * 60 * 1000;
function privateSignature(key, exp) {
  return crypto
    .createHmac('sha256', `soukly-images:${JWT_SECRET}`)
    .update(`${key}.${exp}`)
    .digest('base64url');
}
export function privatePhotoUrl(image_key, now = Date.now(), ttlMs = PRIVATE_URL_TTL_MS) {
  if (!image_key) return null;
  const key = String(image_key);
  const exp = now + ttlMs;
  return `/api/images/${encodeURIComponent(key)}?exp=${exp}&sig=${privateSignature(key, exp)}`;
}
export function isValidPrivateSignature(key, exp, sig, now = Date.now()) {
  const expiry = Number(exp);
  if (!Number.isFinite(expiry) || expiry < now || !sig) return false;
  return safeEqual(String(sig), privateSignature(String(key), expiry));
}

/// Métadonnées d'un fichier uploadé (S04) : propriétaire, usage,
/// visibilité. Best effort journalisé : un échec d'écriture ne
/// doit pas perdre l'upload, mais les usages sensibles (avis,
/// preuve) vérifient ensuite la propriété en base.
export async function registerUploadedFile({
  imageKey, ownerType, ownerId = null, purpose, orderId = null,
  visibility = 'public', db = null, strict = false,
}) {
  if (!imageKey) {
    if (strict) throw new Error('uploaded_file_key_required');
    return;
  }
  try {
    await (db?.run || run)(
      `INSERT INTO uploaded_files
         (image_key, owner_type, owner_id, purpose, order_id, visibility, created_at)
       VALUES ($1, $2, $3, $4, $5, $6, $7)
       ON CONFLICT (image_key) DO UPDATE SET
         owner_type = EXCLUDED.owner_type, owner_id = EXCLUDED.owner_id,
         purpose = EXCLUDED.purpose, order_id = EXCLUDED.order_id,
         visibility = EXCLUDED.visibility`,
      imageKey, ownerType, ownerId, purpose, orderId, visibility,
      new Date().toISOString(),
    );
  } catch (err) {
    // ID-PRIV-01 : usages sensibles (pièce d'identité) en mode
    // strict — l'erreur remonte, jamais avalée en faux succès.
    if (strict) throw err;
    console.error('[photos] métadonnées upload :', err.message);
  }
}

/// ID-PRIV-01-R1 : tombstone durable. Insère la métadonnée si
/// absente (jamais de suppression sans trace), passe privée +
/// deletion_pending. Appelable DANS la transaction métier (db)
/// pour qu'un crash après commit laisse un retry, pas un orphelin.
export async function markSensitiveDeletionPending(imageKey, {
  db = null, purpose = 'sensitive_deletion',
} = {}) {
  if (!imageKey) return;
  const now = new Date().toISOString();
  await (db?.run || run)(
    `INSERT INTO uploaded_files
       (image_key, owner_type, owner_id, purpose, order_id,
        visibility, created_at, deletion_pending,
        deletion_requested_at)
     VALUES ($1, 'system', NULL, $2, NULL, 'private', $3, TRUE, $3)
     ON CONFLICT (image_key) DO UPDATE SET
       visibility = 'private', deletion_pending = TRUE,
       deletion_requested_at =
         COALESCE(uploaded_files.deletion_requested_at, $3)`,
    String(imageKey), purpose, now,
  );
}

/// ID-PRIV-01-R1 : suppression durable d'un fichier sensible.
/// Tombstone d'abord, puis suppression de l'original ET de la
/// variante .quarantined ; succès seulement si les deux sont
/// absents du disque (vérifié). Échec = tombstone conservé,
/// tentatives/erreur journalisées (code seulement, aucune PII),
/// alerte admin visible, retry au démarrage/avant file admin.
export async function deleteSensitiveUploadedFile(imageKey, {
  db = null, dir = UPLOAD_DIR,
} = {}) {
  if (!imageKey) return true;
  const key = String(imageKey);
  const query = db?.run || run;
  await markSensitiveDeletionPending(key, { db });
  await query(
    `UPDATE uploaded_files
        SET deletion_attempts = deletion_attempts + 1,
            deletion_last_attempt_at = $2
      WHERE image_key = $1`,
    key, new Date().toISOString(),
  );
  const fail = async (code) => {
    await query(
      `UPDATE uploaded_files SET deletion_last_error = $2
        WHERE image_key = $1`,
      key, String(code || 'unlink_failed').slice(0, 80),
    ).catch(() => null);
    return false;
  };
  const root = path.resolve(dir);
  const filePath = path.resolve(dir, key);
  if (!filePath.startsWith(root + path.sep) || key.includes('/') ||
      key.includes('\\')) {
    return fail('invalid_key');
  }
  const quarantined = `${filePath}.quarantined`;
  let lastError = null;
  for (const target of [filePath, quarantined]) {
    try {
      await fs.promises.unlink(target);
    } catch (err) {
      if (err.code === 'ENOENT') continue;
      lastError = err;
      if (target === filePath) {
        // Quarantaine inaccessible, puis suppression immédiate.
        try {
          await fs.promises.rename(filePath, quarantined);
          await fs.promises.unlink(quarantined);
          lastError = null;
        } catch (err2) {
          if (err2.code !== 'ENOENT') lastError = err2;
        }
      }
    }
  }
  // Succès prouvé seulement si original ET quarantaine absents.
  for (const target of [filePath, quarantined]) {
    try {
      await fs.promises.access(target);
      return fail(lastError?.code || 'still_present');
    } catch (err) {
      if (err.code !== 'ENOENT') return fail(err.code);
    }
  }
  await query('DELETE FROM uploaded_files WHERE image_key = $1', key);
  return true;
}

/// Retry des suppressions sensibles en attente (tombstones).
/// Appelé au démarrage et avant la file admin identité.
/// Renvoie aussi les échecs restants pour l'alerte admin.
export async function retryPendingSensitiveDeletions() {
  const { all } = await import('./db.js');
  const rows = await all(
    `SELECT image_key FROM uploaded_files
      WHERE deletion_pending = TRUE
      ORDER BY deletion_requested_at NULLS FIRST LIMIT 100`,
  );
  let done = 0;
  const failed = [];
  for (const row of rows) {
    if (await deleteSensitiveUploadedFile(row.image_key)) done += 1;
    else failed.push(row.image_key);
  }
  return { pending: rows.length, done, failed: failed.length };
}

/// Alertes admin : suppressions sensibles toujours en attente
/// (clé technique, tentatives, dernier code d'erreur — aucune
/// PII, aucun contenu).
export async function pendingSensitiveDeletionAlerts() {
  const { all } = await import('./db.js');
  return all(
    `SELECT image_key, purpose, deletion_requested_at,
            deletion_attempts, deletion_last_attempt_at,
            deletion_last_error
       FROM uploaded_files
      WHERE deletion_pending = TRUE
      ORDER BY deletion_requested_at NULLS FIRST LIMIT 100`,
  );
}

/// Supprime le fichier d'une photo uploadée (suppression de la
/// photo de profil, v31). Même validation de clé que le service
/// d'images : caractères sûrs, extension image, jamais de
/// traversée de chemin hors du dossier d'upload. Renvoie true si
/// un fichier a été supprimé, false si la clé est invalide ou le
/// fichier déjà absent (suppression idempotente). `dir` est
/// injectable pour les tests.
export function deleteUploadedPhoto(key, dir = UPLOAD_DIR) {
  if (
    typeof key !== 'string' ||
    !/^[A-Za-z0-9][A-Za-z0-9._-]*$/.test(key) ||
    key.includes('..') ||
    !EXT_TO_MIME[path.extname(key).toLowerCase()]
  ) {
    return false;
  }
  const filePath = path.resolve(dir, key);
  if (!filePath.startsWith(path.resolve(dir) + path.sep)) return false;
  try {
    fs.unlinkSync(filePath);
    return true;
  } catch {
    // Déjà absent ou illisible : la suppression en base reste
    // valable, on ne fait pas échouer la requête pour le disque.
    return false;
  }
}

// Nom unique : horodatage + 8 octets aléatoires + extension selon le type MIME
// (jamais le nom d'origine, pour éviter toute injection de chemin).
const storage = multer.diskStorage({
  destination: UPLOAD_DIR,
  filename: (req, file, cb) => {
    const ext = MIME_TO_EXT[file.mimetype] || '';
    cb(null, `${Date.now()}-${crypto.randomBytes(8).toString('hex')}${ext}`);
  },
});

const upload = multer({
  storage,
  limits: { fileSize: MAX_FILE_SIZE },
  fileFilter: (req, file, cb) => {
    if (MIME_TO_EXT[file.mimetype]) return cb(null, true);
    return cb(new Error('invalid_file_type'));
  },
});

// Middleware d'upload réutilisable (photo de profil client, voir
// auth.js) : même règles que pour les photos produits (JPEG/PNG/WebP,
// 5 Mo max). Le fichier arrive dans `req.file`.
export const photoUpload = upload;

/// Vérifie les octets magiques réels du fichier (audit : avant,
/// seul le type MIME DÉCLARÉ par le client était cru — un fichier
/// quelconque renommé en image était stocké et servi).
export function hasValidImageMagic(buffer, mimeType) {
  if (!buffer || buffer.length < 12) return false;
  if (mimeType === 'image/jpeg') {
    return buffer[0] === 0xff && buffer[1] === 0xd8 && buffer[2] === 0xff;
  }
  if (mimeType === 'image/png') {
    return (
      buffer[0] === 0x89 && buffer[1] === 0x50 && buffer[2] === 0x4e &&
      buffer[3] === 0x47 && buffer[4] === 0x0d && buffer[5] === 0x0a &&
      buffer[6] === 0x1a && buffer[7] === 0x0a
    );
  }
  if (mimeType === 'image/webp') {
    return (
      buffer.toString('ascii', 0, 4) === 'RIFF' &&
      buffer.toString('ascii', 8, 12) === 'WEBP'
    );
  }
  return false;
}

/// Retire les métadonnées EXIF (GPS, appareil) sans réencoder :
/// segment APP1 JPEG, chunk eXIf PNG, chunk EXIF WebP (S04).
export function stripImageExif(buffer, mimeType) {
  try {
    if (mimeType === 'image/jpeg' && buffer.length > 4) {
      const parts = [buffer.subarray(0, 2)];
      let offset = 2;
      while (offset + 4 <= buffer.length) {
        if (buffer[offset] !== 0xff) break;
        const marker = buffer[offset + 1];
        if (marker === 0xda) { parts.push(buffer.subarray(offset)); offset = buffer.length; break; }
        const length = buffer.readUInt16BE(offset + 2);
        if (length < 2 || offset + 2 + length > buffer.length) break;
        const isExif = marker === 0xe1 &&
          buffer.toString('ascii', offset + 4, offset + 10) === 'Exif\0\0';
        if (!isExif) parts.push(buffer.subarray(offset, offset + 2 + length));
        offset += 2 + length;
      }
      if (offset < buffer.length) parts.push(buffer.subarray(offset));
      return Buffer.concat(parts);
    }
    if (mimeType === 'image/png' && buffer.length > 8) {
      const parts = [buffer.subarray(0, 8)];
      let offset = 8;
      while (offset + 12 <= buffer.length) {
        const length = buffer.readUInt32BE(offset);
        const type = buffer.toString('ascii', offset + 4, offset + 8);
        const end = offset + 12 + length;
        if (end > buffer.length) break;
        if (type !== 'eXIf') parts.push(buffer.subarray(offset, end));
        offset = end;
        if (type === 'IEND') break;
      }
      if (offset < buffer.length) parts.push(buffer.subarray(offset));
      return Buffer.concat(parts);
    }
    if (mimeType === 'image/webp' && buffer.length > 12) {
      const parts = [];
      let offset = 12;
      while (offset + 8 <= buffer.length) {
        const type = buffer.toString('ascii', offset, offset + 4);
        const length = buffer.readUInt32LE(offset + 4);
        const end = offset + 8 + length + (length % 2);
        if (end > buffer.length) break;
        if (type !== 'EXIF') parts.push(buffer.subarray(offset, end));
        offset = end;
      }
      const body = Buffer.concat([Buffer.from('WEBP'), ...parts]);
      const header = Buffer.alloc(8);
      header.write('RIFF', 0, 'ascii');
      header.writeUInt32LE(body.length, 4);
      return Buffer.concat([header, body]);
    }
  } catch {
    return buffer;
  }
  return buffer;
}

/// Vérifie la signature réelle du fichier et retire l'EXIF.
/// Fichier invalide = supprimé du disque, renvoie false.
export function validateUploadedPhoto(file) {
  if (!file) return false;
  try {
    const buffer = fs.readFileSync(file.path);
    if (hasValidImageMagic(buffer.subarray(0, 16), file.mimetype)) {
      const clean = stripImageExif(buffer, file.mimetype);
      if (clean.length !== buffer.length) fs.writeFileSync(file.path, clean);
      return true;
    }
  } catch {
    // illisible = invalide
  }
  fs.unlink(file.path, () => {});
  return false;
}

// Traduction d'une erreur d'upload en réponse HTTP JSON.
export function photoUploadError(err) {
  if (err instanceof multer.MulterError && err.code === 'LIMIT_FILE_SIZE') {
    return { status: 400, body: { ok: false, error: 'file_too_large' } };
  }
  if (err.message === 'invalid_file_type') {
    return { status: 400, body: { ok: false, error: 'invalid_file_type' } };
  }
  return { status: 400, body: { ok: false, error: 'upload_error' } };
}

// --- Upload admin (multipart) ---

export const uploadRouter = Router();

// POST /api/admin/upload-photo — envoyer une photo produit.
// Champ multipart : `photo` (JPEG/PNG/WebP, max 5 Mo).
// Réponse : { ok: true, image_key, mime_type, size }.
// L'image_key est ensuite à passer à POST /api/admin/products.
uploadRouter.post('/upload-photo', requireAdmin, rateLimit({ max: 120 }), (req, res) => {
  photoUpload.single('photo')(req, res, (err) => {
    if (err) {
      const { status, body } = photoUploadError(err);
      return res.status(status).json(body);
    }
    if (!req.file) {
      return res.status(400).json({ ok: false, error: 'photo_required' });
    }
    if (!validateUploadedPhoto(req.file)) {
      return res.status(400).json({ ok: false, error: 'invalid_file_type' });
    }
    registerUploadedFile({
      imageKey: req.file.filename, ownerType: 'admin',
      purpose: 'product', visibility: 'public',
    });
    return res.status(201).json({
      ok: true,
      image_key: req.file.filename,
      mime_type: req.file.mimetype,
      size: req.file.size,
    });
  });
});

// --- Service public des images ---

export const imagesRouter = Router();

// GET /api/images/:key — servir une photo uploadée (lecture publique).
// La clé est validée (caractères sûrs uniquement, extension image) pour
// empêcher toute traversée de chemin hors du dossier d'upload.
imagesRouter.get('/:key', async (req, res) => {
  const key = String(req.params.key || '');
  if (!/^[A-Za-z0-9][A-Za-z0-9._-]*$/.test(key) || key.includes('..')) {
    return res.status(404).json({ ok: false, error: 'image_not_found' });
  }
  const ext = path.extname(key).toLowerCase();
  const mime = EXT_TO_MIME[ext];
  if (!mime) {
    return res.status(404).json({ ok: false, error: 'image_not_found' });
  }
  const filePath = path.resolve(UPLOAD_DIR, key);
  if (!filePath.startsWith(path.resolve(UPLOAD_DIR) + path.sep)) {
    return res.status(404).json({ ok: false, error: 'image_not_found' });
  }
  if (!fs.existsSync(filePath)) {
    return res.status(404).json({ ok: false, error: 'image_not_found' });
  }
  // ID-PRIV-01 fail-closed : un fichier n'est servi que si une
  // métadonnée uploaded_files l'autorise, ou une référence
  // publique connue (produit, photo de profil, commerce, avis
  // publié). Orphelin sans métadonnée ni référence = 404,
  // jamais servi. Pièce d'identité et preuve de dépôt = privées,
  // signature courte obligatoire, même sans métadonnée.
  // Suppression en attente (quarantaine) = jamais servie.
  let isPrivate = false;
  try {
    const meta = await get(
      `SELECT visibility, purpose, deletion_pending
         FROM uploaded_files WHERE image_key = $1`, key,
    );
    if (meta?.deletion_pending) {
      return res.status(404).json({ ok: false, error: 'image_not_found' });
    }
    if (meta) {
      isPrivate = meta.visibility === 'private' ||
        meta.purpose === 'identity_document' ||
        meta.purpose === 'dropoff_proof';
    } else {
      const sensitive = await get(
        `SELECT 1 AS found FROM orders WHERE dropoff_photo_key = $1
         UNION ALL
         SELECT 1 FROM customers WHERE identity_image_key = $1
         LIMIT 1`, key,
      );
      if (sensitive) {
        isPrivate = true;
      } else {
        const publicRef = await get(
          `SELECT 1 AS found FROM products WHERE image_key = $1
           UNION ALL SELECT 1 FROM customers WHERE photo_key = $1
           UNION ALL SELECT 1 FROM couriers WHERE photo_key = $1
           UNION ALL SELECT 1 FROM reviews
             WHERE photos @> to_jsonb($1::text) AND moderation_status = 'visible'
           LIMIT 1`, key,
        );
        if (!publicRef) {
          return res.status(404).json({
            ok: false, error: 'image_not_found',
          });
        }
      }
    }
  } catch {
    // Base momentanément illisible : fail closed pour ce fichier.
    return res.status(503).json({ ok: false, error: 'image_unavailable' });
  }
  if (isPrivate &&
      !isValidPrivateSignature(key, req.query.exp, req.query.sig)) {
    return res.status(404).json({ ok: false, error: 'image_not_found' });
  }
  res.setHeader('Content-Type', mime);
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Content-Disposition', 'inline');
  res.setHeader(
    'Cache-Control',
    isPrivate ? 'private, no-store' : 'public, max-age=86400',
  );
  return res.sendFile(filePath);
});
