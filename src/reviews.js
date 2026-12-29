// Notation / évaluation (v30, demande Riad 2026-12-28) — avis
// clients sur le commerce, les produits et le livreur, après une
// commande terminée seulement.
//
// Règles portées ici (le schéma ne fait que les contraintes
// simples) :
// - un avis par commande, par auteur et par entité (contrainte
//   UNIQUE + mise à jour dans la fenêtre de modification) ;
// - modification pendant 48 h après la création, ensuite
//   409 review_locked ;
// - motifs prédéfinis selon la cible et la polarité de la note
//   (note >= 4 : positifs seulement ; note <= 2 : négatifs
//   seulement ; note = 3 : les deux) ;
// - commentaire facultatif (1000 caractères max), jusqu'à 3
//   photos déjà uploadées (POST /api/reviews/photos) ;
// - avis 'masque' (modération admin) exclu des listes publiques,
//   des espaces commerce/livreur et de toutes les moyennes ; avis
//   'signale' toujours affiché tant que l'admin n'a pas tranché ;
// - moyenne affichée avec une décimale, « nouveau » si aucun avis.
//
// Détection d'avis suspects (admin, calculée à la lecture, jamais
// stockée — règles simples et assumées comme telles) :
// - 'rafale' : au moins 3 avis du même auteur dans les 24 h qui
//   précèdent cet avis (lui compris) ;
// - 'lien_ou_telephone' : le commentaire contient une URL ou au
//   moins 8 chiffres (numéro de téléphone probable) ;
// - 'commentaire_duplique' : le même commentaire non vide
//   (insensible à la casse et aux espaces de bord) apparaît sur au
//   moins 2 avis ;
// - 'compte_recent_note_extreme' : compte client créé moins de
//   24 h avant l'avis et note extrême (1 ou 5).
import { Router } from 'express';
import fs from 'node:fs';
import path from 'node:path';
import { all, get, run, transaction } from './db.js';
import { requireAuth, requireVerifiedCustomer } from './auth.js';
import { requireMerchant, requireMerchantBusiness } from './merchants.js';
import { requireCourier } from './courier.js';
import { requireAdmin } from './admin.js';
import { rateLimit } from './rate-limit.js';
import {
  UPLOAD_DIR,
  photoUpload,
  photoUploadError,
  photoUrl,
  registerUploadedFile,
  validateUploadedPhoto,
} from './photos.js';

export const REVIEW_TARGET_TYPES = ['merchant', 'product', 'courier'];
export const REVIEW_EDIT_WINDOW_MS = 48 * 60 * 60 * 1000;
export const REVIEW_COMMENT_MAX_LENGTH = 1000;
export const REVIEW_PHOTOS_MAX = 3;

/// Motifs prédéfinis par cible et polarité : code -> libellé FR.
/// Le serveur ne stocke que les codes ; les libellés partent dans
/// chaque avis sérialisé (tag_labels) pour que l'appli n'ait pas à
/// les redéfinir.
export const REVIEW_TAGS = {
  merchant: {
    positive: {
      produits_frais: 'Produits frais',
      bon_rapport_qualite_prix: 'Bon rapport qualité-prix',
      commande_complete: 'Commande complète',
      preparation_rapide: 'Préparation rapide',
      bon_service: 'Bon service',
    },
    negative: {
      produits_pas_frais: 'Produits pas frais',
      commande_incomplete: 'Commande incomplète',
      preparation_lente: 'Préparation lente',
      prix_eleves: 'Prix élevés',
      mauvais_service: 'Mauvais service',
    },
  },
  product: {
    positive: {
      bonne_qualite: 'Bonne qualité',
      frais: 'Frais',
      bon_gout: 'Bon goût',
      bon_rapport_qualite_prix: 'Bon rapport qualité-prix',
    },
    negative: {
      mauvaise_qualite: 'Mauvaise qualité',
      pas_frais: 'Pas frais',
      mauvais_gout: 'Mauvais goût',
      trop_cher: 'Trop cher',
      quantite_insuffisante: 'Quantité insuffisante',
    },
  },
  courier: {
    positive: {
      rapide: 'Rapide',
      poli: 'Poli',
      soigneux: 'Soigneux',
      a_lheure: "À l'heure",
      bonne_communication: 'Bonne communication',
    },
    negative: {
      en_retard: 'En retard',
      impoli: 'Impoli',
      colis_endommage: 'Colis endommagé',
      mauvaise_communication: 'Mauvaise communication',
      adresse_introuvable: 'Adresse introuvable',
    },
  },
};

/// Libellé d'un code de motif pour une cible, null si inconnu.
export function reviewTagLabel(targetType, code) {
  const sets = REVIEW_TAGS[targetType];
  if (!sets) return null;
  return sets.positive[code] || sets.negative[code] || null;
}

/// Polarité d'un code de motif : 'positive' | 'negative' | null.
export function reviewTagPolarity(targetType, code) {
  const sets = REVIEW_TAGS[targetType];
  if (!sets) return null;
  if (Object.hasOwn(sets.positive, code)) return 'positive';
  if (Object.hasOwn(sets.negative, code)) return 'negative';
  return null;
}

/// Clé photo sûre : même forme que le service d'images
/// (photos.js) — caractères sûrs, extension image, pas de
/// traversée de chemin.
export function isSafePhotoKey(key) {
  return (
    typeof key === 'string' &&
    /^[A-Za-z0-9][A-Za-z0-9._-]*$/.test(key) &&
    !key.includes('..') &&
    /\.(jpe?g|png|webp)$/i.test(key)
  );
}

/// La photo existe-t-elle vraiment dans data/uploads ? (Une clé
/// inventée ne doit pas créer un avis avec une image cassée — ni
/// pointer hors du dossier d'upload.)
function photoKeyExists(key) {
  if (!isSafePhotoKey(key)) return false;
  const filePath = path.resolve(UPLOAD_DIR, key);
  if (!filePath.startsWith(path.resolve(UPLOAD_DIR) + path.sep)) {
    return false;
  }
  return fs.existsSync(filePath);
}

/// S04 : la photo appartient-elle à ce client (upload d'avis
/// enregistré) ? Une clé devinée ou celle d'un autre compte est
/// refusée. `alreadyAttached` couvre l'édition d'un avis existant
/// dont les photos datent d'avant les métadonnées.
export async function customerOwnsReviewPhoto(customerId, key, alreadyAttached = []) {
  if (alreadyAttached.includes(key)) return true;
  const row = await get(
    `SELECT image_key FROM uploaded_files
      WHERE image_key = $1 AND owner_type = 'client'
        AND owner_id = $2 AND purpose = 'review'`,
    key, customerId,
  );
  return Boolean(row);
}

/// Validation pure d'un avis entrant pour une cible donnée.
/// Renvoie { error } ou { fields } (rating, comment, tags,
/// photos normalisés). L'existence des fichiers photo est
/// vérifiée par les routes (disque), pas ici.
export function validateReviewInput(body, targetType) {
  if (!REVIEW_TARGET_TYPES.includes(targetType)) {
    return { error: 'target_type_invalid' };
  }
  const rating = body?.rating;
  if (!Number.isInteger(rating) || rating < 1 || rating > 5) {
    return { error: 'rating_invalid' };
  }
  let comment = null;
  if (body?.comment !== undefined && body.comment !== null) {
    if (typeof body.comment !== 'string') {
      return { error: 'comment_invalid' };
    }
    comment = body.comment.trim() || null;
    if (comment && comment.length > REVIEW_COMMENT_MAX_LENGTH) {
      return { error: 'comment_too_long' };
    }
  }
  const tags = [];
  if (body?.tags !== undefined && body.tags !== null) {
    if (!Array.isArray(body.tags)) return { error: 'tags_invalid' };
    for (const raw of body.tags) {
      if (typeof raw !== 'string') return { error: 'tag_invalid' };
      const code = raw.trim();
      const polarity = reviewTagPolarity(targetType, code);
      if (!polarity) return { error: 'tag_invalid' };
      // Polarité selon la note : >= 4 positifs seulement,
      // <= 2 négatifs seulement, 3 les deux.
      if (rating >= 4 && polarity === 'negative') {
        return { error: 'tag_polarity_invalid' };
      }
      if (rating <= 2 && polarity === 'positive') {
        return { error: 'tag_polarity_invalid' };
      }
      if (!tags.includes(code)) tags.push(code);
    }
  }
  const photos = [];
  if (body?.photos !== undefined && body.photos !== null) {
    if (!Array.isArray(body.photos)) return { error: 'photos_invalid' };
    if (body.photos.length > REVIEW_PHOTOS_MAX) {
      return { error: 'photos_too_many' };
    }
    for (const key of body.photos) {
      if (!isSafePhotoKey(key)) return { error: 'photo_invalid' };
      if (!photos.includes(key)) photos.push(key);
    }
  }
  return { fields: { rating, comment, tags, photos } };
}

/// Moyenne arrondie à une décimale (null si aucune note).
export function roundRatingAverage(value) {
  if (value == null) return null;
  const n = Number(value);
  if (!Number.isFinite(n)) return null;
  return Math.round(n * 10) / 10;
}

/// Résumé depuis un agrégat SQL { count, sum, d1..d5 } (ou une
/// ligne absente). Forme du contrat : average une décimale ou
/// null, distribution '1'..'5', is_new si aucun avis.
export function summaryFromAggregate(targetType, targetId, agg) {
  const count = Number(agg?.count || 0);
  const sum = Number(agg?.sum || 0);
  return {
    target_type: targetType,
    target_id: targetId ?? null,
    average: count > 0 ? roundRatingAverage(sum / count) : null,
    count,
    distribution: {
      1: Number(agg?.d1 || 0),
      2: Number(agg?.d2 || 0),
      3: Number(agg?.d3 || 0),
      4: Number(agg?.d4 || 0),
      5: Number(agg?.d5 || 0),
    },
    is_new: count === 0,
  };
}

/// Résumé pur depuis une liste de notes (tests, petits calculs).
export function summarizeRatings(targetType, targetId, ratings) {
  const agg = { count: 0, sum: 0, d1: 0, d2: 0, d3: 0, d4: 0, d5: 0 };
  for (const rating of ratings || []) {
    if (!Number.isInteger(rating) || rating < 1 || rating > 5) continue;
    agg.count += 1;
    agg.sum += rating;
    agg[`d${rating}`] += 1;
  }
  return summaryFromAggregate(targetType, targetId, agg);
}

/// Fin de la fenêtre de modification (création + 48 h), ISO.
export function editableUntil(createdAt) {
  const t = Date.parse(createdAt);
  if (!Number.isFinite(t)) return null;
  return new Date(t + REVIEW_EDIT_WINDOW_MS).toISOString();
}

/// L'avis est-il encore modifiable à l'instant `now` ?
export function isReviewEditable(createdAt, now = new Date()) {
  const t = Date.parse(createdAt);
  if (!Number.isFinite(t)) return false;
  return now.getTime() - t < REVIEW_EDIT_WINDOW_MS;
}

/// Nom public de l'auteur : prénom + initiale du nom
/// (« Riad C. »), repli « Client Soukly » quand on n'a pas de
/// vrai nom (nom d'utilisateur seul ou compte supprimé).
export function publicReviewerName(row) {
  const first = String(row?.reviewer_first_name || '').trim();
  const last = String(row?.reviewer_last_name || '').trim();
  if (first) {
    return last ? `${first} ${last[0].toUpperCase()}.` : first;
  }
  const full = String(row?.reviewer_full_name || '').trim();
  if (full) {
    const parts = full.split(/\s+/);
    if (parts.length >= 2) {
      return `${parts[0]} ${parts[parts.length - 1][0].toUpperCase()}.`;
    }
    return parts[0];
  }
  return 'Client Soukly';
}

/// Nom complet de l'auteur (admin seulement).
export function fullReviewerName(row) {
  const first = String(row?.reviewer_first_name || '').trim();
  const last = String(row?.reviewer_last_name || '').trim();
  if (first || last) return [first, last].filter(Boolean).join(' ');
  return (
    String(row?.reviewer_full_name || '').trim() ||
    String(row?.reviewer_username || '').trim() ||
    'Client Soukly'
  );
}

function jsonArray(value) {
  if (Array.isArray(value)) return value;
  if (typeof value === 'string') {
    try {
      const parsed = JSON.parse(value);
      return Array.isArray(parsed) ? parsed : [];
    } catch {
      return [];
    }
  }
  return [];
}

/// Sérialise une ligne reviews (jointe avec l'auteur et le libellé
/// de la cible, voir REVIEW_SELECT).
/// B06 — DTO par audience :
/// - 'public' (défaut, listes publiques/commerce/livreur) :
///   minimal, SANS order_id, reviewer_id ni photo_keys (identifiants
///   internes et clés de fichiers ne sortent pas) ;
/// - 'owner' (l'auteur : /reviews/mine, éligibilité, réponse à son
///   propre envoi) : + order_id, photo_keys (pour éditer), statut et
///   motif de modération ;
/// - 'admin' : tout, nom complet.
/// anonymize (espace livreur) retire aussi le nom.
export function serializeReview(
  row,
  { anonymize = false, fullName = false, audience = 'public' } = {},
) {
  const tags = jsonArray(row.tags).filter((t) => typeof t === 'string');
  const photoKeys = jsonArray(row.photos).filter(
    (k) => typeof k === 'string',
  );
  const base = {
    review_id: row.id,
    reviewer_name: anonymize
      ? null
      : fullName
        ? fullReviewerName(row)
        : publicReviewerName(row),
    target_id: row.target_id,
    target_type: row.target_type,
    target_label: row.target_label || '',
    rating: Number(row.rating),
    comment: row.comment || '',
    tags,
    tag_labels: tags
      .map((code) => reviewTagLabel(row.target_type, code))
      .filter(Boolean),
    photos: photoKeys.map((key) => photoUrl(key)),
    merchant_reply: row.merchant_reply || null,
    merchant_reply_at: row.merchant_reply_at || null,
    verified_purchase: true,
    created_at: row.created_at,
    updated_at: row.updated_at,
    editable_until: editableUntil(row.created_at),
  };
  if (audience === 'public') return base;
  return {
    ...base,
    order_id: row.order_id,
    reviewer_id: anonymize ? null : row.reviewer_id,
    reviewer_role: row.reviewer_role,
    photo_keys: photoKeys,
    moderation_status: row.moderation_status,
    moderation_reason: row.moderation_reason || null,
    reports_count: Number(row.reports_count || 0),
  };
}

/// Produits RÉELLEMENT livrés d'une commande (B06) — source unique
/// partagée par l'éligibilité et la validation d'envoi :
/// - ligne collectée (ou encore « à collecter » sur une commande
///   terminée : le commerce n'a pas marqué la collecte, le produit
///   est présumé livré) → le produit commandé ;
/// - ligne manquante AVEC remplacement → le produit de
///   remplacement seulement (pas l'original jamais reçu) ;
/// - ligne manquante sans remplacement → rien ;
/// - ligne manuelle (product_id NULL) → rien (pas un produit du
///   catalogue acheté).
/// Renvoie [{ id, name }] dédupliqués.
export function deliveredProducts(itemRows) {
  const byId = new Map();
  for (const item of itemRows || []) {
    let id = null;
    let name = null;
    if (item.status === 'manquant') {
      if (item.replacement_product_id != null) {
        id = item.replacement_product_id;
        name = item.replacement_product_name || item.replacement_name ||
          null;
      }
    } else if (item.product_id != null) {
      id = item.product_id;
      name = item.product_name || item.name || null;
    }
    if (id != null && !byId.has(id)) byId.set(id, { id, name });
  }
  return [...byId.values()];
}

/// Drapeaux « suspect » d'un avis (règles en tête de fichier).
/// Contexte calculé par l'appelant : author_count_24h (avis du
/// même auteur dans les 24 h précédentes, celui-ci compris),
/// duplicate_comment_count (avis portant le même commentaire),
/// reviewer_created_at (création du compte auteur).
export function suspiciousFlags(review, context = {}) {
  const flags = [];
  if (Number(context.author_count_24h || 0) >= 3) flags.push('rafale');
  const comment = String(review?.comment || '');
  const digitCount = (comment.match(/\d/g) || []).length;
  if (
    /https?:\/\/|www\./i.test(comment) ||
    /\b[a-z0-9-]+\.(com|ca|net|org|io|fr|dz|info|xyz)\b/i.test(comment) ||
    digitCount >= 8
  ) {
    flags.push('lien_ou_telephone');
  }
  if (comment.trim() && Number(context.duplicate_comment_count || 0) >= 2) {
    flags.push('commentaire_duplique');
  }
  const rating = Number(review?.rating);
  const created = Date.parse(review?.created_at);
  const accountCreated = Date.parse(context.reviewer_created_at);
  if (
    (rating === 1 || rating === 5) &&
    Number.isFinite(created) &&
    Number.isFinite(accountCreated) &&
    created - accountCreated >= 0 &&
    created - accountCreated < 24 * 60 * 60 * 1000
  ) {
    flags.push('compte_recent_note_extreme');
  }
  return flags;
}

// --- Accès base ---

/// SELECT commun : avis + auteur (customers, rôle client) +
/// libellé de la cible + nombre de signalements.
const REVIEW_SELECT = `
  SELECT r.*,
    c.first_name AS reviewer_first_name,
    c.last_name AS reviewer_last_name,
    c.name AS reviewer_full_name,
    c.username AS reviewer_username,
    c.created_at AS reviewer_created_at,
    CASE r.target_type
      WHEN 'merchant' THEN m.name
      WHEN 'product' THEN p.name
      WHEN 'courier' THEN COALESCE(co.name, co.username)
    END AS target_label,
    (SELECT COUNT(*)::int FROM review_reports rr
      WHERE rr.review_id = r.id) AS reports_count
  FROM reviews r
  LEFT JOIN customers c
    ON c.id = r.reviewer_id AND r.reviewer_role = 'client'
  LEFT JOIN merchants m
    ON r.target_type = 'merchant' AND m.id = r.target_id
  LEFT JOIN products p
    ON r.target_type = 'product' AND p.id = r.target_id
  LEFT JOIN couriers co
    ON r.target_type = 'courier' AND co.id = r.target_id`;

const SUMMARY_AGGREGATE = `
  COUNT(*)::int AS count,
  COALESCE(SUM(rating), 0)::int AS sum,
  COUNT(*) FILTER (WHERE rating = 1)::int AS d1,
  COUNT(*) FILTER (WHERE rating = 2)::int AS d2,
  COUNT(*) FILTER (WHERE rating = 3)::int AS d3,
  COUNT(*) FILTER (WHERE rating = 4)::int AS d4,
  COUNT(*) FILTER (WHERE rating = 5)::int AS d5`;

/// Résumé d'une cible (avis masqués exclus des calculs).
async function targetSummary(targetType, targetId) {
  const agg = await get(
    `SELECT ${SUMMARY_AGGREGATE} FROM reviews
     WHERE target_type = $1 AND target_id = $2
       AND moderation_status <> 'masque'`,
    targetType,
    targetId,
  );
  return summaryFromAggregate(targetType, targetId, agg);
}

/// Résumés en lot, une seule requête, même ordre que l'entrée
/// (doublons compris).
async function targetSummaries(targets) {
  if (targets.length === 0) return [];
  const values = targets
    .map((_, i) => `($${i * 2 + 1}::text, $${i * 2 + 2}::int)`)
    .join(', ');
  const params = targets.flatMap((t) => [t.target_type, t.target_id]);
  const rows = await all(
    `SELECT t.target_type, t.target_id,
       COUNT(r.id)::int AS count,
       COALESCE(SUM(r.rating), 0)::int AS sum,
       COUNT(r.id) FILTER (WHERE r.rating = 1)::int AS d1,
       COUNT(r.id) FILTER (WHERE r.rating = 2)::int AS d2,
       COUNT(r.id) FILTER (WHERE r.rating = 3)::int AS d3,
       COUNT(r.id) FILTER (WHERE r.rating = 4)::int AS d4,
       COUNT(r.id) FILTER (WHERE r.rating = 5)::int AS d5
     FROM (VALUES ${values}) AS t (target_type, target_id)
     LEFT JOIN reviews r
       ON r.target_type = t.target_type
      AND r.target_id = t.target_id
      AND r.moderation_status <> 'masque'
     GROUP BY t.target_type, t.target_id`,
    ...params,
  );
  const byKey = new Map(
    rows.map((row) => [`${row.target_type}:${row.target_id}`, row]),
  );
  return targets.map((t) =>
    summaryFromAggregate(
      t.target_type,
      t.target_id,
      byKey.get(`${t.target_type}:${t.target_id}`),
    ),
  );
}

/// Cible valide ? { target_type, target_id } ou null.
function parseTarget(targetType, targetId) {
  const id = Number(targetId);
  if (!REVIEW_TARGET_TYPES.includes(targetType)) return null;
  if (!Number.isInteger(id) || id <= 0) return null;
  return { target_type: targetType, target_id: id };
}

function parseLimitOffset(query, { defaultLimit = 20, maxLimit = 100 } = {}) {
  const limitRaw = Number(query.limit);
  const offsetRaw = Number(query.offset);
  return {
    limit:
      Number.isInteger(limitRaw) && limitRaw > 0
        ? Math.min(limitRaw, maxLimit)
        : defaultLimit,
    offset:
      Number.isInteger(offsetRaw) && offsetRaw > 0 ? offsetRaw : 0,
  };
}

/// Relit des avis par id (forme sérialisée), dans l'ordre demandé.
async function serializedReviewsByIds(ids, audience = 'owner') {
  if (ids.length === 0) return [];
  const rows = await all(
    `${REVIEW_SELECT} WHERE r.id = ANY($1::int[])`,
    ids,
  );
  const byId = new Map(rows.map((row) => [row.id, row]));
  return ids
    .map((id) => byId.get(id))
    .filter(Boolean)
    .map((row) => serializeReview(row, { audience }));
}

export const reviewsRouter = Router();

// POST /api/reviews/photos — uploader une photo d'avis
// (multipart, champ `photo`, JPEG/PNG/WebP, 5 Mo max, même infra
// que les photos produits). Réponse 201 { ok, image_key,
// photo_url } ; passer ensuite image_key dans `photos` de l'avis.
reviewsRouter.post(
  '/reviews/photos',
  requireAuth,
  requireVerifiedCustomer,
  rateLimit({ max: 60 }),
  (req, res) => {
    photoUpload.single('photo')(req, res, async (err) => {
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
      await registerUploadedFile({
        imageKey: req.file.filename, ownerType: 'client',
        ownerId: req.customer.id, purpose: 'review',
        visibility: 'public',
      });
      return res.status(201).json({
        ok: true,
        image_key: req.file.filename,
        photo_url: photoUrl(req.file.filename),
      });
    });
  },
);

// GET /api/reviews/eligibility/:orderId — la commande peut-elle
// être évaluée par ce client ? Cibles proposées (commerce,
// livreur, produits de la commande) et avis déjà laissés.
reviewsRouter.get(
  '/reviews/eligibility/:orderId',
  requireAuth,
  requireVerifiedCustomer,
  async (req, res) => {
    const orderId = Number(req.params.orderId);
    const empty = {
      ok: true,
      eligible: false,
      reason: 'order_not_found',
      targets: { merchant: null, courier: null, products: [] },
      my_reviews: [],
    };
    if (!Number.isInteger(orderId) || orderId <= 0) {
      return res.json(empty);
    }
    // Commande d'un autre client = introuvable (on ne révèle pas
    // les commandes des autres).
    const order = await get(
      'SELECT * FROM orders WHERE id = $1 AND customer_id = $2',
      orderId,
      req.customer.id,
    );
    if (!order) return res.json(empty);

    const merchant = order.merchant_id
      ? await get('SELECT id, name FROM merchants WHERE id = $1', order.merchant_id)
      : null;
    const courier = order.courier_id
      ? await get(
          'SELECT id, name, username FROM couriers WHERE id = $1',
          order.courier_id,
        )
      : null;
    const itemRows = await all(
      `SELECT oi.product_id, oi.status, oi.replacement_product_id,
              COALESCE(oi.product_name, p.name) AS product_name,
              COALESCE(oi.replacement_product_name, rp.name)
                AS replacement_product_name
         FROM order_items oi
         LEFT JOIN products p ON p.id = oi.product_id
         LEFT JOIN products rp ON rp.id = oi.replacement_product_id
        WHERE oi.order_id = $1
        ORDER BY oi.id`,
      orderId,
    );
    const productRows = deliveredProducts(itemRows);
    const myRows = await all(
      `${REVIEW_SELECT}
       WHERE r.order_id = $1 AND r.reviewer_id = $2
         AND r.reviewer_role = 'client'
       ORDER BY r.id`,
      orderId,
      req.customer.id,
    );
    const completed = order.status === 'terminee';
    return res.json({
      ok: true,
      eligible: completed,
      reason: completed ? null : 'order_not_completed',
      targets: {
        merchant: merchant ? { id: merchant.id, name: merchant.name } : null,
        courier: courier
          ? { id: courier.id, name: courier.name || courier.username }
          : null,
        products: productRows.map((row) => ({ id: row.id, name: row.name })),
      },
      my_reviews: myRows.map((row) =>
        serializeReview(row, { audience: 'owner' })),
    });
  },
);

// POST /api/reviews — créer ou mettre à jour les avis d'une
// commande terminée, en une transaction atomique. Corps :
// { order_id, reviews: [{ target_type, target_id, rating,
// comment, tags, photos }] }. Un avis déjà existant n'est
// modifiable que dans les 48 h (sinon 409 review_locked, rien
// n'est écrit).
reviewsRouter.post(
  '/reviews',
  requireAuth,
  requireVerifiedCustomer,
  rateLimit({ max: 30 }),
  async (req, res) => {
    const orderId = Number(req.body?.order_id);
    const inputs = req.body?.reviews;
    if (!Number.isInteger(orderId) || orderId <= 0) {
      return res.status(400).json({ ok: false, error: 'order_id_invalid' });
    }
    if (!Array.isArray(inputs) || inputs.length === 0 || inputs.length > 50) {
      return res.status(400).json({ ok: false, error: 'reviews_invalid' });
    }
    const parsed = [];
    const seen = new Set();
    for (const input of inputs) {
      const target = parseTarget(input?.target_type, input?.target_id);
      if (!target) {
        return res.status(400).json({ ok: false, error: 'target_invalid' });
      }
      const key = `${target.target_type}:${target.target_id}`;
      if (seen.has(key)) {
        return res.status(400).json({ ok: false, error: 'duplicate_target' });
      }
      seen.add(key);
      const { error, fields } = validateReviewInput(
        input,
        target.target_type,
      );
      if (error) return res.status(400).json({ ok: false, error });
      for (const photoKey of fields.photos) {
        if (!photoKeyExists(photoKey)) {
          return res.status(400).json({ ok: false, error: 'photo_not_found' });
        }
        if (!await customerOwnsReviewPhoto(req.customer.id, photoKey)) {
          return res.status(403).json({ ok: false, error: 'photo_not_owned' });
        }
      }
      parsed.push({ ...target, fields });
    }

    const now = new Date();
    const nowIso = now.toISOString();
    let reviewIds;
    try {
      reviewIds = await transaction(async (tx) => {
        // Verrou sur la commande : deux envois simultanés du même
        // client se sérialisent, pas de doublon possible.
        const order = await tx.get(
          `SELECT * FROM orders
           WHERE id = $1 AND customer_id = $2 FOR UPDATE`,
          orderId,
          req.customer.id,
        );
        if (!order) {
          const err = new Error('order_not_found');
          err.status = 404;
          throw err;
        }
        if (order.status !== 'terminee') {
          const err = new Error('order_not_completed');
          err.status = 409;
          throw err;
        }
        const itemRows = await tx.all(
          `SELECT product_id, status, replacement_product_id
             FROM order_items WHERE order_id = $1`,
          orderId,
        );
        // B06 : seuls les produits réellement livrés sont notables.
        const productIds = new Set(
          deliveredProducts(itemRows).map((row) => row.id));
        const ids = [];
        for (const { target_type, target_id, fields } of parsed) {
          const validTarget =
            (target_type === 'merchant' &&
              order.merchant_id === target_id) ||
            (target_type === 'courier' && order.courier_id === target_id) ||
            (target_type === 'product' && productIds.has(target_id));
          if (!validTarget) {
            const err = new Error('invalid_target');
            err.status = 400;
            throw err;
          }
          const existing = await tx.get(
            `SELECT * FROM reviews
             WHERE order_id = $1 AND reviewer_id = $2
               AND reviewer_role = 'client'
               AND target_type = $3 AND target_id = $4`,
            orderId,
            req.customer.id,
            target_type,
            target_id,
          );
          if (existing) {
            if (!isReviewEditable(existing.created_at, now)) {
              const err = new Error('review_locked');
              err.status = 409;
              throw err;
            }
            await tx.run(
              `UPDATE reviews
               SET rating = $1, comment = $2, tags = $3::jsonb,
                   photos = $4::jsonb, updated_at = $5
               WHERE id = $6`,
              fields.rating,
              fields.comment,
              JSON.stringify(fields.tags),
              JSON.stringify(fields.photos),
              nowIso,
              existing.id,
            );
            ids.push(existing.id);
          } else {
            const inserted = await tx.run(
              `INSERT INTO reviews
                 (order_id, reviewer_id, reviewer_role, target_id,
                  target_type, rating, comment, tags, photos,
                  created_at, updated_at)
               VALUES ($1, $2, 'client', $3, $4, $5, $6,
                       $7::jsonb, $8::jsonb, $9, $9)
               RETURNING id`,
              orderId,
              req.customer.id,
              target_id,
              target_type,
              fields.rating,
              fields.comment,
              JSON.stringify(fields.tags),
              JSON.stringify(fields.photos),
              nowIso,
            );
            ids.push(inserted.rows[0].id);
          }
        }
        return ids;
      });
    } catch (err) {
      if (err.status) {
        return res
          .status(err.status)
          .json({ ok: false, error: err.message });
      }
      throw err;
    }
    return res.json({
      ok: true,
      reviews: await serializedReviewsByIds(reviewIds),
    });
  },
);

// PATCH /api/reviews/:id — modifier son avis (48 h seulement).
// Partiel : seuls les champs envoyés changent, la polarité des
// motifs est revalidée contre la note finale.
reviewsRouter.patch(
  '/reviews/:id',
  requireAuth,
  requireVerifiedCustomer,
  rateLimit({ max: 30 }),
  async (req, res) => {
    const id = Number(req.params.id);
    if (!Number.isInteger(id) || id <= 0) {
      return res.status(404).json({ ok: false, error: 'review_not_found' });
    }
    const existing = await get(
      `SELECT * FROM reviews
       WHERE id = $1 AND reviewer_id = $2 AND reviewer_role = 'client'`,
      id,
      req.customer.id,
    );
    if (!existing) {
      return res.status(404).json({ ok: false, error: 'review_not_found' });
    }
    if (!isReviewEditable(existing.created_at)) {
      return res.status(409).json({ ok: false, error: 'review_locked' });
    }
    const merged = {
      rating:
        req.body?.rating !== undefined ? req.body.rating : existing.rating,
      comment:
        req.body?.comment !== undefined ? req.body.comment : existing.comment,
      tags: req.body?.tags !== undefined ? req.body.tags : jsonArray(existing.tags),
      photos:
        req.body?.photos !== undefined
          ? req.body.photos
          : jsonArray(existing.photos),
    };
    const { error, fields } = validateReviewInput(
      merged,
      existing.target_type,
    );
    if (error) return res.status(400).json({ ok: false, error });
    for (const photoKey of fields.photos) {
      if (!photoKeyExists(photoKey)) {
        return res.status(400).json({ ok: false, error: 'photo_not_found' });
      }
      if (!await customerOwnsReviewPhoto(
        req.customer.id, photoKey, jsonArray(existing.photos),
      )) {
        return res.status(403).json({ ok: false, error: 'photo_not_owned' });
      }
    }
    await run(
      `UPDATE reviews
       SET rating = $1, comment = $2, tags = $3::jsonb,
           photos = $4::jsonb, updated_at = $5
       WHERE id = $6`,
      fields.rating,
      fields.comment,
      JSON.stringify(fields.tags),
      JSON.stringify(fields.photos),
      new Date().toISOString(),
      id,
    );
    const [review] = await serializedReviewsByIds([id]);
    return res.json({ ok: true, review });
  },
);

// GET /api/reviews/mine — tous les avis du client connecté
// (v31, « Mes évaluations » de Mon compte), du plus récent au
// plus ancien. B06 : les avis MASQUÉS sont inclus pour leur
// auteur, avec moderation_status + moderation_reason (recours
// possible via le support) ; ils restent exclus de toutes les
// listes publiques et moyennes.
reviewsRouter.get('/reviews/mine', requireAuth, requireVerifiedCustomer, async (req, res) => {
  const { limit, offset } = parseLimitOffset(req.query, {
    defaultLimit: 100, maxLimit: 200,
  });
  const rows = await all(
    `${REVIEW_SELECT}
     WHERE r.reviewer_id = $1 AND r.reviewer_role = 'client'
     ORDER BY r.created_at DESC, r.id DESC
     LIMIT $2 OFFSET $3`,
    req.customer.id, limit, offset,
  );
  return res.json({
    ok: true,
    reviews: rows.map((row) =>
      serializeReview(row, { audience: 'owner' })),
  });
});

// GET /api/reviews?target_type&target_id&limit&offset — avis
// publics d'une cible (masqués exclus, signalés inclus), du plus
// récent au plus ancien, avec le résumé de la cible.
reviewsRouter.get('/reviews', async (req, res) => {
  const target = parseTarget(req.query.target_type, req.query.target_id);
  if (!target) {
    return res.status(400).json({ ok: false, error: 'target_invalid' });
  }
  const { limit, offset } = parseLimitOffset(req.query);
  const rows = await all(
    `${REVIEW_SELECT}
     WHERE r.target_type = $1 AND r.target_id = $2
       AND r.moderation_status <> 'masque'
     ORDER BY r.created_at DESC, r.id DESC
     LIMIT $3 OFFSET $4`,
    target.target_type,
    target.target_id,
    limit,
    offset,
  );
  return res.json({
    ok: true,
    reviews: rows.map((row) => serializeReview(row)),
    summary: await targetSummary(target.target_type, target.target_id),
  });
});

// GET /api/reviews/summary?target_type&target_id — moyenne,
// nombre, répartition, « nouveau » ou non.
reviewsRouter.get('/reviews/summary', async (req, res) => {
  const target = parseTarget(req.query.target_type, req.query.target_id);
  if (!target) {
    return res.status(400).json({ ok: false, error: 'target_invalid' });
  }
  return res.json({
    ok: true,
    summary: await targetSummary(target.target_type, target.target_id),
  });
});

// POST /api/reviews/summaries — résumés en lot (listes de
// commerces / produits), 100 cibles max, même ordre en retour.
reviewsRouter.post(
  '/reviews/summaries',
  rateLimit({ max: 120 }),
  async (req, res) => {
    const inputs = req.body?.targets;
    if (!Array.isArray(inputs) || inputs.length > 100) {
      return res.status(400).json({ ok: false, error: 'targets_invalid' });
    }
    const targets = [];
    for (const input of inputs) {
      const target = parseTarget(input?.target_type, input?.target_id);
      if (!target) {
        return res.status(400).json({ ok: false, error: 'target_invalid' });
      }
      targets.push(target);
    }
    return res.json({ ok: true, summaries: await targetSummaries(targets) });
  },
);

// POST /api/reviews/:id/report — signaler un avis abusif. Un
// signalement par client et par avis (409 si déjà signalé par
// lui) ; l'avis passe 'signale' s'il était visible, l'historique
// garde la trace. L'admin tranche ensuite (masquer/restaurer).
reviewsRouter.post(
  '/reviews/:id/report',
  requireAuth,
  requireVerifiedCustomer,
  rateLimit({ max: 30 }),
  async (req, res) => {
    const id = Number(req.params.id);
    if (!Number.isInteger(id) || id <= 0) {
      return res.status(404).json({ ok: false, error: 'review_not_found' });
    }
    let reason = null;
    if (req.body?.reason !== undefined && req.body.reason !== null) {
      if (typeof req.body.reason !== 'string') {
        return res.status(400).json({ ok: false, error: 'reason_invalid' });
      }
      reason = req.body.reason.trim() || null;
      if (reason && reason.length > 500) {
        return res.status(400).json({ ok: false, error: 'reason_too_long' });
      }
    }
    const nowIso = new Date().toISOString();
    let moderationStatus;
    try {
      moderationStatus = await transaction(async (tx) => {
        const review = await tx.get(
          'SELECT * FROM reviews WHERE id = $1 FOR UPDATE',
          id,
        );
        // Avis masqué = déjà retiré, rien à signaler (404 comme
        // s'il n'existait pas, il n'est visible nulle part).
        if (!review || review.moderation_status === 'masque') {
          const err = new Error('review_not_found');
          err.status = 404;
          throw err;
        }
        try {
          await tx.run(
            `INSERT INTO review_reports
               (review_id, reporter_id, reporter_role, reason, created_at)
             VALUES ($1, $2, 'client', $3, $4)`,
            id,
            req.customer.id,
            reason,
            nowIso,
          );
        } catch (err) {
          if (err.code === '23505') {
            const dup = new Error('already_reported');
            dup.status = 409;
            throw dup;
          }
          throw err;
        }
        let status = review.moderation_status;
        if (status === 'visible') {
          status = 'signale';
          await tx.run(
            `UPDATE reviews
             SET moderation_status = 'signale', updated_at = $1
             WHERE id = $2`,
            nowIso,
            id,
          );
        }
        await tx.run(
          `INSERT INTO review_moderation_history
             (review_id, action, actor, reason, created_at)
           VALUES ($1, 'report', $2, $3, $4)`,
          id,
          `client:${req.customer.id}`,
          reason,
          nowIso,
        );
        return status;
      });
    } catch (err) {
      if (err.status) {
        return res
          .status(err.status)
          .json({ ok: false, error: err.message });
      }
      throw err;
    }
    return res.json({ ok: true, moderation_status: moderationStatus });
  },
);

// --- Espace commerce ---

// GET /api/merchants/me/reviews — moyenne du commerce, moyenne
// de l'ensemble de ses produits, répartition des étoiles,
// évolution sur 6 mois (mois sans avis : average null, count 0)
// et avis reçus (commerce + ses produits, masqués exclus).
reviewsRouter.get('/merchants/me/reviews', requireMerchant, async (req, res) => {
  const merchantId = req.merchant.id;
  const { limit, offset } = parseLimitOffset(req.query, {
    defaultLimit: 100,
    maxLimit: 200,
  });
  const summary = await targetSummary('merchant', merchantId);
  const productAgg = await get(
    `SELECT ${SUMMARY_AGGREGATE} FROM reviews
     WHERE target_type = 'product'
       AND moderation_status <> 'masque'
       AND target_id IN (SELECT id FROM products WHERE merchant_id = $1)`,
    merchantId,
  );
  const productSummary = summaryFromAggregate('product', null, productAgg);

  // Évolution : 6 derniers mois (mois courant inclus), cible
  // commerce. created_at est un ISO texte : le mois est le
  // préfixe AAAA-MM.
  const now = new Date();
  const months = [];
  for (let i = 5; i >= 0; i -= 1) {
    const d = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth() - i, 1));
    months.push(d.toISOString().slice(0, 7));
  }
  const evolutionRows = await all(
    `SELECT substring(created_at, 1, 7) AS month,
       COUNT(*)::int AS count,
       COALESCE(SUM(rating), 0)::int AS sum
     FROM reviews
     WHERE target_type = 'merchant' AND target_id = $1
       AND moderation_status <> 'masque'
       AND substring(created_at, 1, 7) >= $2
     GROUP BY month`,
    merchantId,
    months[0],
  );
  const evolutionByMonth = new Map(
    evolutionRows.map((row) => [row.month, row]),
  );
  const evolution = months.map((month) => {
    const row = evolutionByMonth.get(month);
    const count = Number(row?.count || 0);
    return {
      month,
      average:
        count > 0 ? roundRatingAverage(Number(row.sum) / count) : null,
      count,
    };
  });

  const rows = await all(
    `${REVIEW_SELECT}
     WHERE r.moderation_status <> 'masque'
       AND (
         (r.target_type = 'merchant' AND r.target_id = $1)
         OR (r.target_type = 'product' AND p.merchant_id = $1)
       )
     ORDER BY r.created_at DESC, r.id DESC
     LIMIT $2 OFFSET $3`,
    merchantId,
    limit,
    offset,
  );
  return res.json({
    ok: true,
    summary,
    product_summary: productSummary,
    distribution: summary.distribution,
    evolution,
    reviews: rows.map((row) => serializeReview(row)),
  });
});

// PATCH /api/merchants/me/reviews/:id/reply — répondre à un avis
// visant son commerce ou un de ses produits. Réponse vide =
// retirer la réponse. Avis d'un autre commerce ou masqué = 404.
reviewsRouter.patch(
  '/merchants/me/reviews/:id/reply',
  requireMerchant,
  requireMerchantBusiness,
  rateLimit({ max: 60 }),
  async (req, res) => {
    const id = Number(req.params.id);
    if (!Number.isInteger(id) || id <= 0) {
      return res.status(404).json({ ok: false, error: 'review_not_found' });
    }
    if (typeof req.body?.reply !== 'string') {
      return res.status(400).json({ ok: false, error: 'reply_invalid' });
    }
    const reply = req.body.reply.trim();
    if (reply.length > REVIEW_COMMENT_MAX_LENGTH) {
      return res.status(400).json({ ok: false, error: 'reply_too_long' });
    }
    const nowIso = new Date().toISOString();
    const result = await run(
      `UPDATE reviews r
       SET merchant_reply = $1,
           merchant_reply_at = $2,
           updated_at = $3
       WHERE r.id = $4
         AND r.moderation_status <> 'masque'
         AND (
           (r.target_type = 'merchant' AND r.target_id = $5)
           OR (r.target_type = 'product' AND EXISTS (
             SELECT 1 FROM products p
             WHERE p.id = r.target_id AND p.merchant_id = $5
           ))
         )
       RETURNING r.id`,
      reply || null,
      reply ? nowIso : null,
      nowIso,
      id,
      req.merchant.id,
    );
    if (result.rows.length === 0) {
      return res.status(404).json({ ok: false, error: 'review_not_found' });
    }
    const [review] = await serializedReviewsByIds([id], 'public');
    return res.json({ ok: true, review });
  },
);

// --- Espace livreur ---

// GET /api/couriers/me/reviews — sa moyenne, ses points forts
// (motifs positifs) et axes d'amélioration (motifs négatifs),
// et ses avis ANONYMISÉS (ni nom ni id du client).
reviewsRouter.get('/couriers/me/reviews', requireCourier, async (req, res) => {
  const courierId = req.courier.id;
  const { limit, offset } = parseLimitOffset(req.query, {
    defaultLimit: 100,
    maxLimit: 200,
  });
  const summary = await targetSummary('courier', courierId);
  const tagRows = await all(
    `SELECT tag, COUNT(*)::int AS count
     FROM reviews r, jsonb_array_elements_text(r.tags) AS tag
     WHERE r.target_type = 'courier' AND r.target_id = $1
       AND r.moderation_status <> 'masque'
     GROUP BY tag
     ORDER BY count DESC, tag`,
    courierId,
  );
  const strengths = [];
  const improvements = [];
  for (const row of tagRows) {
    const polarity = reviewTagPolarity('courier', row.tag);
    const entry = {
      tag: row.tag,
      label: reviewTagLabel('courier', row.tag),
      count: Number(row.count),
    };
    if (polarity === 'positive') strengths.push(entry);
    else if (polarity === 'negative') improvements.push(entry);
  }
  const rows = await all(
    `${REVIEW_SELECT}
     WHERE r.target_type = 'courier' AND r.target_id = $1
       AND r.moderation_status <> 'masque'
     ORDER BY r.created_at DESC, r.id DESC
     LIMIT $2 OFFSET $3`,
    courierId,
    limit,
    offset,
  );
  return res.json({
    ok: true,
    summary,
    strengths,
    improvements,
    reviews: rows.map((row) => serializeReview(row, { anonymize: true })),
  });
});

// --- Admin (monté sous /api/admin) ---

export const adminReviewsRouter = Router();
adminReviewsRouter.use(requireAdmin);

/// Contexte de détection suspecte en sous-requêtes (voir règles
/// en tête de fichier) : avis du même auteur dans les 24 h
/// précédentes, avis portant le même commentaire.
const SUSPICIOUS_CONTEXT = `
  (SELECT COUNT(*)::int FROM reviews r2
    WHERE r2.reviewer_id = r.reviewer_id
      AND r2.reviewer_role = r.reviewer_role
      AND r2.created_at::timestamptz
            >= r.created_at::timestamptz - interval '24 hours'
      AND r2.created_at::timestamptz <= r.created_at::timestamptz
  ) AS author_count_24h,
  (SELECT COUNT(*)::int FROM reviews r3
    WHERE r.comment IS NOT NULL AND btrim(r.comment) <> ''
      AND lower(btrim(r3.comment)) = lower(btrim(r.comment))
  ) AS duplicate_comment_count`;

function adminReview(row) {
  return {
    ...serializeReview(row, { fullName: true, audience: 'admin' }),
    suspicious_flags: suspiciousFlags(row, {
      author_count_24h: row.author_count_24h,
      duplicate_comment_count: row.duplicate_comment_count,
      reviewer_created_at: row.reviewer_created_at,
    }),
  };
}

// GET /api/admin/reviews — tous les avis (masqués compris),
// filtres : moderation_status, target_type, flagged=1 (signalés :
// statut 'signale' ou au moins un signalement), suspicious=1
// (au moins un drapeau de détection), limit/offset. Nom complet
// de l'auteur et drapeaux suspects inclus.
adminReviewsRouter.get('/reviews', async (req, res) => {
  const clauses = [];
  const params = [];
  const status = String(req.query.moderation_status || '').trim();
  if (status) {
    if (!['visible', 'signale', 'masque'].includes(status)) {
      return res
        .status(400)
        .json({ ok: false, error: 'moderation_status_invalid' });
    }
    params.push(status);
    clauses.push(`r.moderation_status = $${params.length}`);
  }
  const targetType = String(req.query.target_type || '').trim();
  if (targetType) {
    if (!REVIEW_TARGET_TYPES.includes(targetType)) {
      return res.status(400).json({ ok: false, error: 'target_type_invalid' });
    }
    params.push(targetType);
    clauses.push(`r.target_type = $${params.length}`);
  }
  if (String(req.query.flagged || '') === '1') {
    clauses.push(
      `(r.moderation_status = 'signale' OR EXISTS (
         SELECT 1 FROM review_reports rr WHERE rr.review_id = r.id
       ))`,
    );
  }
  const suspiciousOnly = String(req.query.suspicious || '') === '1';
  const { limit, offset } = parseLimitOffset(req.query, {
    defaultLimit: 100,
    maxLimit: 500,
  });
  // Les drapeaux se calculent à la lecture : pour filtrer
  // suspicious=1 on lit un lot plus large (1000 plus récents
  // correspondant aux autres filtres) puis on filtre en mémoire.
  const fetchLimit = suspiciousOnly ? 1000 : limit;
  const fetchOffset = suspiciousOnly ? 0 : offset;
  params.push(fetchLimit, fetchOffset);
  const rows = await all(
    `${REVIEW_SELECT.replace(
      'FROM reviews r',
      `, ${SUSPICIOUS_CONTEXT} FROM reviews r`,
    )}
     ${clauses.length ? `WHERE ${clauses.join(' AND ')}` : ''}
     ORDER BY r.created_at DESC, r.id DESC
     LIMIT $${params.length - 1} OFFSET $${params.length}`,
    ...params,
  );
  let reviews = rows.map(adminReview);
  if (suspiciousOnly) {
    reviews = reviews
      .filter((review) => review.suspicious_flags.length > 0)
      .slice(offset, offset + limit);
  }
  return res.json({ ok: true, reviews });
});

// PATCH /api/admin/reviews/:id/moderate — masquer ('hide') ou
// restaurer ('restore') un avis, avec raison facultative.
// Historique conservé dans review_moderation_history.
adminReviewsRouter.patch(
  '/reviews/:id/moderate',
  rateLimit({ max: 120 }),
  async (req, res) => {
    const id = Number(req.params.id);
    if (!Number.isInteger(id) || id <= 0) {
      return res.status(404).json({ ok: false, error: 'review_not_found' });
    }
    const action = req.body?.action;
    if (action !== 'hide' && action !== 'restore') {
      return res.status(400).json({ ok: false, error: 'action_invalid' });
    }
    let reason = null;
    if (req.body?.reason !== undefined && req.body.reason !== null) {
      if (typeof req.body.reason !== 'string') {
        return res.status(400).json({ ok: false, error: 'reason_invalid' });
      }
      reason = req.body.reason.trim() || null;
      if (reason && reason.length > 500) {
        return res.status(400).json({ ok: false, error: 'reason_too_long' });
      }
    }
    const status = action === 'hide' ? 'masque' : 'visible';
    const nowIso = new Date().toISOString();
    const actor = req.admin?.email || 'admin';
    const updated = await transaction(async (tx) => {
      const result = await tx.run(
        `UPDATE reviews
         SET moderation_status = $1,
             moderation_reason = $2,
             updated_at = $3
         WHERE id = $4
         RETURNING id`,
        status,
        action === 'hide' ? reason : null,
        nowIso,
        id,
      );
      if (result.rows.length === 0) return false;
      await tx.run(
        `INSERT INTO review_moderation_history
           (review_id, action, actor, reason, created_at)
         VALUES ($1, $2, $3, $4, $5)`,
        id,
        action,
        actor,
        reason,
        nowIso,
      );
      return true;
    });
    if (!updated) {
      return res.status(404).json({ ok: false, error: 'review_not_found' });
    }
    const rows = await all(
      `${REVIEW_SELECT.replace(
        'FROM reviews r',
        `, ${SUSPICIOUS_CONTEXT} FROM reviews r`,
      )} WHERE r.id = $1`,
      id,
    );
    return res.json({
      ok: true,
      moderation_status: status,
      review: adminReview(rows[0]),
    });
  },
);

// GET /api/admin/reviews/:id/history — historique de modération
// d'un avis (signalements, masquages, restaurations), du plus
// ancien au plus récent.
adminReviewsRouter.get('/reviews/:id/history', async (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id) || id <= 0) {
    return res.status(404).json({ ok: false, error: 'review_not_found' });
  }
  const review = await get('SELECT id FROM reviews WHERE id = $1', id);
  if (!review) {
    return res.status(404).json({ ok: false, error: 'review_not_found' });
  }
  const history = await all(
    `SELECT id, action, actor, reason, created_at
     FROM review_moderation_history
     WHERE review_id = $1
     ORDER BY id`,
    id,
  );
  return res.json({ ok: true, history });
});
