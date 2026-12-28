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

const __dirname = path.dirname(fileURLToPath(import.meta.url));
export const UPLOAD_DIR = path.join(__dirname, '..', 'data', 'uploads');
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

/// Lit l'en-tête du fichier uploadé et vérifie sa signature.
/// Fichier invalide = supprimé du disque, renvoie false.
export function validateUploadedPhoto(file) {
  if (!file) return false;
  try {
    const fd = fs.openSync(file.path, 'r');
    const header = Buffer.alloc(16);
    const read = fs.readSync(fd, header, 0, 16, 0);
    fs.closeSync(fd);
    if (hasValidImageMagic(header.subarray(0, read), file.mimetype)) {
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
uploadRouter.post('/upload-photo', requireAdmin, (req, res) => {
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
imagesRouter.get('/:key', (req, res) => {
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
  res.setHeader('Content-Type', mime);
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Content-Disposition', 'inline');
  res.setHeader('Cache-Control', 'public, max-age=86400');
  return res.sendFile(filePath);
});
