// Marketplace halal maghrébine — commerces (décision de Riad,
// 2026-12-24) : les marchés / fast-foods / boucheries / pâtisseries
// s'inscrivent eux-mêmes dans l'application, Riad approuve chaque
// commerce, marque « halal vérifié » et fixe la commission ; lui
// prend en charge les livraisons.
//
// Étape 1 (fondation) : inscription (statut en_attente), connexion
// (approuvés seulement), liste publique des approuvés, détail, et
// gestion admin (approuver / refuser / halal / commission).
//
// Étape 2 (espace commerce, ce fichier + orders.js) : le commerce
// gère SES produits (CRUD borné à merchant_id = lui), ses réglages
// (ouvert/fermé, horaires, temps de préparation), voit SES
// commandes et les accepte / refuse / marque prêtes. La commande
// client (orders.js) fige commission et mode de paiement, et
// refuse un commerce fermé.
//
// Mot de passe haché bcrypt comme les clients/livreurs, jeton JWT
// portant `merchant_id` (un jeton client ou livreur ne passe pas
// `requireMerchant`, et inversement).
//
// Informations complètes après approbation (Riad, 2026-12-24) :
// un commerce approuvé doit remplir raison sociale, NEQ, TPS, TVQ,
// responsable, courriel de facturation et coordonnées bancaires.
// Tant que le profil n'est pas complet, il peut se connecter et
// compléter, mais il n'est PAS visible publiquement et ne reçoit
// pas de commandes. Le numéro de compte bancaire est chiffré au
// repos (AES-256-GCM) et n'est jamais renvoyé par l'API (masqué,
// 4 derniers chiffres seulement), ni journalisé.
import crypto from 'node:crypto';
import { Router } from 'express';
import jwt from 'jsonwebtoken';
import { all, get, run, transaction } from './db.js';
import { identityStatusForAccount } from './identity-sync.js';
import { rateLimit } from './rate-limit.js';
import { JWT_SECRET, JWT_VERIFY_OPTIONS, hashPassword, verifyPassword, newPasswordError, secretStrength } from './security.js';
import {
  handleDescribePhoto,
  requireAdmin,
  verifyDangerPassword,
} from './admin.js';
import { queueAccountDecision } from './outbox.js';
import { isValidEmail, normalizeEmail } from './email.js';
import { haversineKm } from './fees.js';
import {
  deliveryFeeCents,
  estimateDistanceMeters,
  getActivePricing,
} from './finance-core.js';
import {
  normalizeCanadianPostalCode,
  normalizeCoordinates,
  normalizeCountry,
  validateFullAddress,
} from './address.js';
import {
  photoUpload,
  photoUploadError,
  registerUploadedFile,
  photoUrl,
  validateUploadedPhoto,
} from './photos.js';
import {
  isLoginBlocked,
  recordLoginFailure,
  resetLoginFailures,
  sessionVersionMatches,
} from './verification.js';

const JWT_EXPIRES_IN = '30d';
// 12 caractères minimum (auth v22) pour les nouvelles inscriptions.
export const PASSWORD_MIN_LENGTH = 12;

// Types de commerce (Riad, 2026-12-28) : un commerce peut cocher
// PLUSIEURS types (ex. un marché qui contient aussi une
// pâtisserie, une boucherie et un fast-food), plus le type
// « Café ». `types` (tableau) est la liste complète ; `type`
// reste le type principal (premier de la liste) pour les anciens
// clients API et les anciens commerces.
export const MERCHANT_TYPES = [
  'marche',
  'fast_food',
  'boucherie',
  'patisserie',
  'cafe',
];

/// Normalise les types demandés : accepte `types` (tableau, nouveau
/// format cases à cocher) et/ou `type` (ancien format choix
/// unique). Union des deux, doublons retirés, ordre canonique
/// MERCHANT_TYPES. Renvoie { types } ou { error } : aucun type =
/// 'types_required', type inconnu / format invalide =
/// 'type_invalid'.
export function normalizeMerchantTypes(body) {
  const raw = [];
  if (body?.types !== undefined) {
    if (!Array.isArray(body.types)) return { error: 'type_invalid' };
    raw.push(...body.types);
  }
  if (body?.type !== undefined && String(body.type || '').trim() !== '') {
    raw.push(body.type);
  }
  const cleaned = raw.map((t) => String(t || '').trim()).filter(Boolean);
  if (cleaned.length === 0) return { error: 'types_required' };
  if (cleaned.some((t) => !MERCHANT_TYPES.includes(t))) {
    return { error: 'type_invalid' };
  }
  return { types: MERCHANT_TYPES.filter((t) => cleaned.includes(t)) };
}

/// Types effectifs d'une ligne commerce : la colonne `types` si
/// elle est remplie, sinon repli sur l'ancien type unique (lignes
/// d'avant la migration, réponses de test).
export function merchantTypesOf(row) {
  const list = Array.isArray(row?.types)
    ? row.types.filter((t) => MERCHANT_TYPES.includes(t))
    : [];
  if (list.length > 0) return MERCHANT_TYPES.filter((t) => list.includes(t));
  return MERCHANT_TYPES.includes(row?.type) ? [row.type] : ['marche'];
}
export const MERCHANT_STATUSES = ['en_attente', 'approuve', 'refuse'];

// --- Profil complet (légal + TPS/TVQ + banque) ---

/// Champs obligatoires pour qu'un commerce approuvé devienne
/// visible publiquement et reçoive des commandes. L'adresse de
/// facturation est facultative (seulement si différente).
export const MERCHANT_PROFILE_REQUIRED_FIELDS = [
  'legal_name',
  'neq',
  'gst_number',
  'qst_number',
  'responsible_name',
  'billing_email',
  'bank_account_holder',
  'bank_institution',
  'bank_transit',
  'bank_account_number',
];

function profileFieldPresent(row, field) {
  if (field === 'bank_account_number') {
    return Boolean(row?.bank_account_ciphertext && row?.bank_account_last4);
  }
  return String(row?.[field] || '').trim() !== '';
}

/// { profile_complete, missing_fields } calculés depuis la ligne.
export function merchantProfileStatus(row) {
  const missing = MERCHANT_PROFILE_REQUIRED_FIELDS.filter(
    (field) => !profileFieldPresent(row, field),
  );
  return { profile_complete: missing.length === 0, missing_fields: missing };
}

export function isMerchantProfileComplete(row) {
  return merchantProfileStatus(row).profile_complete;
}

/// Fragment SQL « profil complet » (mêmes champs que ci-dessus),
/// pour filtrer la liste publique / le détail / les devis.
export const MERCHANT_PROFILE_COMPLETE_SQL = `(
  COALESCE(legal_name, '') <> '' AND COALESCE(neq, '') <> ''
  AND COALESCE(gst_number, '') <> '' AND COALESCE(qst_number, '') <> ''
  AND COALESCE(responsible_name, '') <> ''
  AND COALESCE(billing_email, '') <> ''
  AND COALESCE(bank_account_holder, '') <> ''
  AND COALESCE(bank_institution, '') <> ''
  AND COALESCE(bank_transit, '') <> ''
  AND COALESCE(bank_account_ciphertext, '') <> ''
  AND COALESCE(bank_account_last4, '') <> ''
)`;

/// Fragment SQL « double vérification faite et non suspendu »
/// (auth v22) : un commerce n'est visible publiquement et ne
/// reçoit des commandes que s'il est approuvé, au profil complet,
/// courriel ET téléphone vérifiés, et non suspendu. Les commerces
/// existants avant la v22 sont marqués vérifiés à la migration
/// (grandfather, voir schema.sql).
export const MERCHANT_VERIFIED_SQL = `(
  email_verified_at IS NOT NULL AND phone_verified_at IS NOT NULL
  AND suspended_at IS NULL
)`;

// Chiffrement du numéro de compte : AES-256-GCM, clé dérivée par
// HKDF d'un secret d'environnement, VERSIONNÉE (S07) :
// - « v2:… » = clé dédiée MERCHANT_BANK_ENCRYPTION_KEY (robuste) ;
// - « v1:… » = ancien format (clé dédiée ancienne ou dérivée de
//   JWT_SECRET) — toujours déchiffrable tant que le secret source
//   existe, jamais réécrit de force.
// Rotation préparée sans destruction : définir la clé dédiée, puis
// POST /api/admin/merchants/bank-encryption/migrate (mot de passe
// Zone dangereuse) rechiffre v1 → v2 ligne par ligne ; les lignes
// illisibles sont comptées et laissées intactes. Ne JAMAIS changer
// JWT_SECRET avant cette migration si des v1 existent.
// Sans aucun secret utilisable, on refuse de stocker le numéro
// plutôt que de le garder en clair.
function bankKeyMaterial(secret, env = process.env) {
  if (secret != null) return { material: String(secret), version: 'v1' };
  const dedicated = String(env.MERCHANT_BANK_ENCRYPTION_KEY || '');
  if (dedicated && secretStrength(dedicated) !== 'invalid') {
    return { material: dedicated, version: 'v2' };
  }
  if (env.JWT_SECRET && env.JWT_SECRET !== 'dev-secret-change-me') {
    return { material: env.JWT_SECRET, version: 'v1' };
  }
  return null;
}

function deriveBankKey(material) {
  return Buffer.from(
    crypto.hkdfSync(
      'sha256',
      String(material),
      'soukly-merchant-bank-v1',
      'bank-account-number',
      32,
    ),
  );
}

/// Version de chiffrement qui serait utilisée maintenant
/// ('v2' clé dédiée, 'v1' repli JWT, null aucun secret).
export function bankEncryptionVersion(env = process.env) {
  return bankKeyMaterial(null, env)?.version || null;
}

/// Chiffre un numéro de compte → « v1|v2:<iv>:<tag>:<cipher> »
/// (base64), ou null si aucun secret d'environnement disponible.
export function encryptBankAccountNumber(accountNumber, secret) {
  const source = bankKeyMaterial(secret);
  if (!source) return null;
  const key = deriveBankKey(source.material);
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const encrypted = Buffer.concat([
    cipher.update(String(accountNumber), 'utf8'),
    cipher.final(),
  ]);
  const tag = cipher.getAuthTag();
  return [
    source.version,
    iv.toString('base64'),
    tag.toString('base64'),
    encrypted.toString('base64'),
  ].join(':');
}

/// Déchiffre (usage interne : versements, migration). Jamais exposé
/// par l'API. Essaie la clé dédiée puis le repli JWT (les v1
/// historiques ont pu être chiffrés avec l'une ou l'autre).
/// Renvoie null si format/clés invalides.
export function decryptBankAccountNumber(ciphertext, secret) {
  if (typeof ciphertext !== 'string') return null;
  const parts = ciphertext.split(':');
  if (parts.length !== 4 || !['v1', 'v2'].includes(parts[0])) return null;
  const materials = secret != null
    ? [String(secret)]
    : [
        process.env.MERCHANT_BANK_ENCRYPTION_KEY,
        process.env.JWT_SECRET !== 'dev-secret-change-me'
          ? process.env.JWT_SECRET : null,
      ].filter(Boolean);
  for (const material of materials) {
    try {
      const decipher = crypto.createDecipheriv(
        'aes-256-gcm',
        deriveBankKey(material),
        Buffer.from(parts[1], 'base64'),
      );
      decipher.setAuthTag(Buffer.from(parts[2], 'base64'));
      return Buffer.concat([
        decipher.update(Buffer.from(parts[3], 'base64')),
        decipher.final(),
      ]).toString('utf8');
    } catch {
      // Essayer le matériau suivant.
    }
  }
  return null;
}

/// Rechiffre un ciphertext vers la version courante (v2 si clé
/// dédiée). { status: 'migrated'|'already_current'|'failed'|
/// 'skipped', ciphertext? } — jamais destructif : en cas d'échec
/// l'original est conservé tel quel par l'appelant.
export function reencryptBankAccountNumber(ciphertext) {
  if (bankEncryptionVersion() !== 'v2') {
    return { status: 'skipped', reason: 'dedicated_key_not_configured' };
  }
  if (typeof ciphertext === 'string' && ciphertext.startsWith('v2:') &&
      decryptBankAccountNumber(ciphertext) != null) {
    return { status: 'already_current' };
  }
  const plain = decryptBankAccountNumber(ciphertext);
  if (plain == null) return { status: 'failed' };
  const next = encryptBankAccountNumber(plain);
  if (!next || decryptBankAccountNumber(next) !== plain) {
    return { status: 'failed' };
  }
  return { status: 'migrated', ciphertext: next };
}

/// Migration de chiffrement préparée (S07) : rechiffre toutes les
/// lignes v1 lisibles vers v2, compte le reste sans y toucher.
/// À lancer par l'admin APRÈS avoir défini la clé dédiée, AVANT
/// toute rotation de JWT_SECRET.
export async function migrateMerchantBankEncryption() {
  const rows = await all(
    `SELECT id, bank_account_ciphertext FROM merchants
      WHERE bank_account_ciphertext IS NOT NULL
        AND bank_account_ciphertext <> ''`,
  );
  const counters = {
    total: rows.length, migrated: 0, already_current: 0,
    failed: 0, skipped: 0,
  };
  for (const row of rows) {
    const result = reencryptBankAccountNumber(row.bank_account_ciphertext);
    if (result.status === 'migrated') {
      await run(
        `UPDATE merchants SET bank_account_ciphertext = $1
          WHERE id = $2 AND bank_account_ciphertext = $3`,
        result.ciphertext, row.id, row.bank_account_ciphertext,
      );
      counters.migrated += 1;
    } else if (result.status === 'already_current') {
      counters.already_current += 1;
    } else if (result.status === 'skipped') {
      counters.skipped += 1;
    } else {
      counters.failed += 1;
    }
  }
  return counters;
}

function digitsOnly(value) {
  return String(value || '').replace(/\D/g, '');
}

function normalizeTaxNumber(value) {
  return String(value || '').replace(/[\s-]/g, '').toUpperCase();
}

/// Validation pure d'une mise à jour du profil complet (PUT
/// /merchants/me/profile, partielle : seuls les champs présents
/// sont touchés, chaîne vide = effacer). Renvoie { error } ou
/// { updates } (colonnes SQL ; le numéro de compte arrive déjà
/// chiffré + last4, jamais en clair dans `updates`).
/// Formats usuels, sans bloquer à tort : NEQ 10 chiffres ;
/// TPS 9 chiffres (+ RT0001 facultatif) ; TVQ 10 chiffres
/// (+ TQ0001 facultatif) ; institution 3 chiffres, transit
/// 5 chiffres, compte 7 à 12 chiffres.
export function validateMerchantProfileUpdate(body, secret) {
  const updates = {};
  const text = (field, max, error) => {
    if (body?.[field] === undefined) return null;
    const value = String(body[field] || '').trim();
    if (value.length > max) return error;
    updates[field] = value || null;
    return null;
  };
  let error =
    text('legal_name', 200, 'legal_name_too_long') ||
    text('billing_address', 300, 'billing_address_too_long') ||
    text('responsible_name', 120, 'responsible_name_too_long') ||
    text('bank_account_holder', 120, 'bank_account_holder_too_long');
  if (error) return { error };

  // Adresse complète du commerce (rue, ville, code postal, pays,
  // position GPS choisie sur la carte) : modifiable dans le profil.
  if (body?.address !== undefined) {
    const address = String(body.address || '').trim();
    if (!address) return { error: 'address_required' };
    if (address.length > 300) return { error: 'address_too_long' };
    updates.address = address;
  }
  if (body?.city !== undefined) {
    const city = String(body.city || '').trim();
    if (!city) return { error: 'city_required' };
    if (city.length > 120) return { error: 'city_too_long' };
    updates.city = city;
  }
  if (body?.postal_code !== undefined) {
    const postal = normalizeCanadianPostalCode(body.postal_code);
    if (!postal) return { error: 'postal_invalid' };
    updates.postal_code = postal;
  }
  if (body?.country !== undefined) {
    const country = normalizeCountry(body.country);
    if (!country) return { error: 'country_invalid' };
    updates.country = country;
  }
  if (body?.latitude !== undefined || body?.longitude !== undefined) {
    const coords = normalizeCoordinates(body);
    if (coords.error) return { error: coords.error };
    updates.latitude = coords.latitude;
    updates.longitude = coords.longitude;
  }

  if (body?.neq !== undefined) {
    const neq = digitsOnly(body.neq);
    if (neq && neq.length !== 10) return { error: 'neq_invalid' };
    updates.neq = neq || null;
  }
  if (body?.gst_number !== undefined) {
    const gst = normalizeTaxNumber(body.gst_number);
    if (gst && !/^\d{9}(RT\d{4})?$/.test(gst)) {
      return { error: 'gst_number_invalid' };
    }
    updates.gst_number = gst || null;
  }
  if (body?.qst_number !== undefined) {
    const qst = normalizeTaxNumber(body.qst_number);
    if (qst && !/^\d{10}(TQ\d{4})?$/.test(qst)) {
      return { error: 'qst_number_invalid' };
    }
    updates.qst_number = qst || null;
  }
  if (body?.billing_email !== undefined) {
    const email = normalizeEmail(body.billing_email);
    if (email && !isValidEmail(email)) return { error: 'billing_email_invalid' };
    updates.billing_email = email || null;
  }
  if (body?.bank_institution !== undefined) {
    const institution = digitsOnly(body.bank_institution);
    if (institution && institution.length !== 3) {
      return { error: 'bank_institution_invalid' };
    }
    updates.bank_institution = institution || null;
  }
  if (body?.bank_transit !== undefined) {
    const transit = digitsOnly(body.bank_transit);
    if (transit && transit.length !== 5) return { error: 'bank_transit_invalid' };
    updates.bank_transit = transit || null;
  }
  if (body?.bank_account_number !== undefined) {
    const account = digitsOnly(body.bank_account_number);
    if (!account) {
      updates.bank_account_ciphertext = null;
      updates.bank_account_last4 = null;
    } else {
      if (account.length < 7 || account.length > 12) {
        return { error: 'bank_account_number_invalid' };
      }
      const ciphertext = encryptBankAccountNumber(account, secret);
      if (!ciphertext) return { error: 'bank_encryption_not_configured' };
      updates.bank_account_ciphertext = ciphertext;
      updates.bank_account_last4 = account.slice(-4);
    }
  }
  if (Object.keys(updates).length === 0) return { error: 'nothing_to_update' };
  return { updates };
}

/// Champs de notation (v30) lus depuis l'agrégat joint aux
/// requêtes (rating_average / rating_count, avis masqués exclus) :
/// moyenne une décimale ou null si aucun avis, nombre d'avis.
/// Ligne sans agrégat (ancien appel) = null / 0, jamais undefined.
function ratingFields(row) {
  const average =
    row.rating_average == null ? null : Number(row.rating_average);
  return {
    rating_average:
      average != null && Number.isFinite(average)
        ? Math.round(average * 10) / 10
        : null,
    rating_count: Number(row.rating_count || 0),
  };
}

/// Agrégat de notation par commerce, à joindre (LEFT JOIN) aux
/// requêtes liste/détail : une seule requête, pas de N+1.
const MERCHANT_RATING_JOIN = `
  LEFT JOIN (
    SELECT target_id,
      AVG(rating) AS rating_average,
      COUNT(*)::int AS rating_count
    FROM reviews
    WHERE target_type = 'merchant' AND moderation_status <> 'masque'
    GROUP BY target_id
  ) ra ON ra.target_id = merchants.id`;

/// Vue publique d'un commerce (liste + détail client) : jamais le
/// courriel de connexion, le mot de passe ni la commission.
export function publicMerchant(row) {
  return {
    id: row.id,
    name: row.name,
    // Type principal (rétrocompatible) + liste complète des types
    // cochés (marché + pâtisserie + café…).
    type: merchantTypesOf(row)[0],
    types: merchantTypesOf(row),
    description: row.description || '',
    address: row.address,
    city: row.city,
    postal_code: row.postal_code || null,
    country: row.country || 'Canada',
    phone: row.phone,
    halal_verified: row.halal_verified === true,
    // Étape 2 : ouvert/fermé (défaut ouvert) + temps de
    // préparation annoncé, visibles par le client avant commande.
    is_open: row.is_open !== false,
    prep_time_minutes:
      row.prep_time_minutes == null ? null : Number(row.prep_time_minutes),
    opening_hours: row.opening_hours || null,
    delivery_radius_km:
      row.delivery_radius_km == null ? null : Number(row.delivery_radius_km),
    latitude: row.latitude == null ? null : Number(row.latitude),
    longitude: row.longitude == null ? null : Number(row.longitude),
    // Notation clients (v30) : moyenne une décimale ou null
    // (« Nouveau sur Soukly » côté appli) + nombre d'avis.
    ...ratingFields(row),
    created_at: row.created_at,
  };
}

/// Vue admin / commerce connecté : ajoute courriel, statut,
/// commission et le profil complet (légal, TPS/TVQ, banque
/// MASQUÉE — jamais le numéro de compte complet, ni le texte
/// chiffré, ni le hash du mot de passe).
export function adminMerchant(row) {
  const { profile_complete, missing_fields } = merchantProfileStatus(row);
  return {
    ...publicMerchant(row),
    email: row.email,
    status: row.status,
    commission_pct: Number(row.commission_pct),
    commission_bps_override: row.commission_bps_override ?? null,
    profile_complete,
    missing_fields,
    legal_name: row.legal_name || null,
    neq: row.neq || null,
    gst_number: row.gst_number || null,
    qst_number: row.qst_number || null,
    billing_address: row.billing_address || null,
    responsible_name: row.responsible_name || null,
    billing_email: row.billing_email || null,
    bank_account_holder: row.bank_account_holder || null,
    bank_institution: row.bank_institution || null,
    bank_transit: row.bank_transit || null,
    bank_account_last4: row.bank_account_last4 || null,
    bank_account_masked: row.bank_account_last4
      ? `••••${row.bank_account_last4}`
      : null,
    profile_completed_at: row.profile_completed_at || null,
    // Auth v22 : double vérification + suspension.
    email_verified: Boolean(row.email_verified_at),
    phone_verified: Boolean(row.phone_verified_at),
    suspended: Boolean(row.suspended_at),
    suspended_at: row.suspended_at || null,
    updated_at: row.updated_at,
  };
}

function normalizePhone(phone) {
  return String(phone || '').replace(/\D/g, '');
}

/// Validation pure des champs d'inscription d'un commerce.
/// Renvoie { error } ou { fields } (champs normalisés).
export function validateMerchantRegistration(body) {
  const { types, error: typesError } = normalizeMerchantTypes(body);
  // Adresse complète obligatoire : rue, ville, code postal
  // canadien, pays (Canada par défaut), GPS facultatif.
  const { address: fullAddress, error: addressError } =
    validateFullAddress(body);
  const fields = {
    name: String(body?.name || '').trim(),
    type: types?.[0] || '',
    types: types || [],
    description: String(body?.description || '').trim(),
    address: fullAddress?.address || '',
    city: fullAddress?.city || '',
    postal_code: fullAddress?.postal_code || null,
    country: fullAddress?.country || 'Canada',
    phone: normalizePhone(body?.phone),
    email: normalizeEmail(body?.email),
    password: String(body?.password || ''),
    opening_hours: String(body?.opening_hours || '').trim() || null,
    delivery_radius_km:
      body?.delivery_radius_km == null || body?.delivery_radius_km === ''
        ? null
        : Number(body.delivery_radius_km),
    latitude: fullAddress?.latitude ?? null,
    longitude: fullAddress?.longitude ?? null,
  };
  if (!fields.name) return { error: 'name_required' };
  if (fields.name.length > 200) return { error: 'name_too_long' };
  if (typesError) return { error: typesError };
  if (addressError) return { error: addressError };
  if (fields.opening_hours && fields.opening_hours.length > 200) {
    return { error: 'opening_hours_too_long' };
  }
  if (fields.phone.length < 10 || fields.phone.length > 15) {
    return { error: 'phone_invalid' };
  }
  if (!isValidEmail(fields.email)) return { error: 'email_invalid' };
  const pwError = newPasswordError(fields.password, PASSWORD_MIN_LENGTH);
  if (pwError) return { error: pwError };
  if (fields.description.length > 500) return { error: 'description_too_long' };
  if (
    fields.delivery_radius_km != null &&
    (!Number.isFinite(fields.delivery_radius_km) ||
      fields.delivery_radius_km <= 0 ||
      fields.delivery_radius_km > 100)
  ) {
    return { error: 'delivery_radius_invalid' };
  }
  return { fields };
}

/// Validation pure d'une mise à jour admin (statut / halal /
/// commission). Renvoie { error } ou { updates } (colonnes SQL).
export function validateMerchantAdminUpdate(body) {
  const updates = {};
  if (body?.status !== undefined) {
    if (!MERCHANT_STATUSES.includes(body.status)) {
      return { error: 'status_invalid' };
    }
    updates.status = body.status;
  }
  if (body?.halal_verified !== undefined) {
    if (typeof body.halal_verified !== 'boolean') {
      return { error: 'halal_verified_invalid' };
    }
    updates.halal_verified = body.halal_verified;
  }
  if (body?.commission_pct !== undefined) {
    const pct = Number(body.commission_pct);
    if (!Number.isFinite(pct) || pct < 0 || pct > 50) {
      return { error: 'commission_invalid' };
    }
    updates.commission_pct = Math.round(pct * 100) / 100;
    // Finance v1.0 : un taux posé par l'admin est une exception
    // commerce qui prime sur le tarif global.
    updates.commission_bps_override = Math.round(pct * 100);
  }
  if (body?.commission_bps_override !== undefined) {
    const bps = body.commission_bps_override;
    if (bps !== null &&
        (!Number.isInteger(bps) || bps < 0 || bps > 10000)) {
      return { error: 'commission_invalid' };
    }
    updates.commission_bps_override = bps;
    if (bps != null) updates.commission_pct = bps / 100;
  }
  if (body?.types !== undefined || body?.type !== undefined) {
    const { types, error } = normalizeMerchantTypes(body);
    if (error) return { error };
    updates.types = types;
    updates.type = types[0];
  }
  if (Object.keys(updates).length === 0) return { error: 'nothing_to_update' };
  return { updates };
}

// --- Étape 2 : produits et réglages du commerce ---

export const MERCHANT_PRICE_UNITS = ['piece', 'lb', 'kg'];
const PRODUCT_PRICE_MAX_CENTS = 1000000; // 10 000 $ : borne de sécurité
const DEFAULT_UNIT_BY_PRICE_UNIT = {
  piece: 'la pièce',
  lb: 'la lb',
  kg: 'le kg',
};

/// Sérialiseur produit vu par le commerce (même forme que le
/// catalogue public, + category_key en plus de category). Jamais
/// de prix d'achat : le commerce fixe son prix de vente, la marge
/// Soukly passe par la commission, pas par purchase_price_cents.
export function merchantProduct(row) {
  const priceUnit = row.price_unit || (row.sold_by_weight ? 'lb' : 'piece');
  return {
    id: row.id,
    merchant_id: row.merchant_id ?? null,
    name: row.name,
    description: row.description || '',
    category: row.category_key,
    category_key: row.category_key,
    unit: row.unit,
    price_cents: row.price_cents,
    price_unit: priceUnit,
    sold_by_weight: priceUnit === 'lb' || priceUnit === 'kg',
    on_special: row.on_special === true,
    prepared: row.prepared === true,
    tax_exempt: row.tax_exempt === true,
    deposit_cents: row.deposit_cents ?? 0,
    available: row.available === true,
    image_key: row.image_key ?? null,
    photo_url: photoUrl(row.image_key),
    // Notation clients du produit (v30), même forme que le
    // catalogue public.
    ...ratingFields(row),
  };
}

/// Validation pure d'un produit commerce (création ou PATCH
/// partiel). Renvoie { error } ou { fields } (colonnes SQL).
/// `merchant_id`, `purchase_price_cents`, `tax_exempt`,
/// `deposit_cents` et `on_special` envoyés par le client sont
/// IGNORÉS : le propriétaire est forcé côté serveur, le reste
/// reste du ressort de l'admin. L'existence du rayon
/// (category_key) est vérifiée en base par la route.
/// Prix au poids : comme pour l'admin, price_cents est TOUJOURS
/// le prix au kg stocké (price_unit lb/kg dit seulement comment
/// l'appli l'affiche / le saisit — conversion $/lb → $/kg côté
/// appli avant l'envoi, voir POST /api/admin/products).
export function validateMerchantProductInput(body, { partial = false } = {}) {
  const fields = {};
  const present = (key) => body?.[key] !== undefined;

  if (!partial || present('name')) {
    const name = String(body?.name || '').trim();
    if (!name) return { error: 'name_required' };
    if (name.length > 200) return { error: 'name_too_long' };
    fields.name = name;
  }
  if (present('description')) {
    const description = String(body.description || '').trim();
    if (description.length > 1000) return { error: 'description_too_long' };
    fields.description = description;
  } else if (!partial) {
    fields.description = '';
  }
  // category_key, alias category accepté (forme du catalogue).
  const categoryRaw = present('category_key') ? body.category_key : body?.category;
  if (!partial || categoryRaw !== undefined) {
    const categoryKey = String(categoryRaw || '').trim();
    if (!categoryKey) return { error: 'category_required' };
    if (categoryKey.length > 100) return { error: 'category_invalid' };
    fields.category_key = categoryKey;
  }
  if (!partial || present('price_cents')) {
    const price = body?.price_cents;
    if (
      typeof price === 'boolean' ||
      price == null ||
      price === '' ||
      !Number.isInteger(Number(price)) ||
      Number(price) <= 0 ||
      Number(price) > PRODUCT_PRICE_MAX_CENTS
    ) {
      return { error: 'price_invalid' };
    }
    fields.price_cents = Number(price);
  }
  if (!partial || present('price_unit') || present('sold_by_weight')) {
    let priceUnit = String(body?.price_unit || '').trim();
    if (!priceUnit) {
      // Ancien client : déduit de sold_by_weight, défaut pièce.
      priceUnit = body?.sold_by_weight === true ? 'lb' : 'piece';
    }
    if (!MERCHANT_PRICE_UNITS.includes(priceUnit)) {
      return { error: 'price_unit_invalid' };
    }
    fields.price_unit = priceUnit;
    fields.sold_by_weight = priceUnit === 'lb' || priceUnit === 'kg';
  }
  if (present('unit')) {
    const unit = String(body.unit || '').trim();
    if (!unit || unit.length > 60) return { error: 'unit_invalid' };
    fields.unit = unit;
  } else if (!partial) {
    fields.unit = DEFAULT_UNIT_BY_PRICE_UNIT[fields.price_unit];
  }
  for (const flag of ['available', 'prepared']) {
    if (present(flag)) {
      if (typeof body[flag] !== 'boolean') return { error: `${flag}_invalid` };
      fields[flag] = body[flag];
    } else if (!partial) {
      // Un produit créé par le commerce est vendable tout de suite
      // (available=true) sauf s'il dit le contraire.
      fields[flag] = flag === 'available';
    }
  }
  if (present('image_key')) {
    const imageKey =
      body.image_key == null ? null : String(body.image_key).trim() || null;
    if (
      imageKey != null &&
      (imageKey.length > 200 ||
        !/^[A-Za-z0-9][A-Za-z0-9._-]*$/.test(imageKey) ||
        imageKey.includes('..'))
    ) {
      return { error: 'image_key_invalid' };
    }
    fields.image_key = imageKey;
  } else if (!partial) {
    fields.image_key = null;
  }
  if (partial && Object.keys(fields).length === 0) {
    return { error: 'nothing_to_update' };
  }
  return { fields };
}

/// Validation pure des réglages commerce (PUT
/// /merchants/me/settings, partiel). Renvoie { error } ou
/// { updates } (colonnes SQL). prep_time_minutes : 5 à 180, ou
/// null pour effacer ; opening_hours / description : texte libre
/// borné, chaîne vide = effacer (description retombe à '').
export function validateMerchantSettingsUpdate(body) {
  const updates = {};
  if (body?.is_open !== undefined) {
    if (typeof body.is_open !== 'boolean') return { error: 'is_open_invalid' };
    updates.is_open = body.is_open;
  }
  if (body?.prep_time_minutes !== undefined) {
    if (body.prep_time_minutes == null || body.prep_time_minutes === '') {
      updates.prep_time_minutes = null;
    } else {
      const minutes = Number(body.prep_time_minutes);
      if (!Number.isInteger(minutes) || minutes < 5 || minutes > 180) {
        return { error: 'prep_time_invalid' };
      }
      updates.prep_time_minutes = minutes;
    }
  }
  if (body?.opening_hours !== undefined) {
    const hours = String(body.opening_hours || '').trim();
    if (hours.length > 200) return { error: 'opening_hours_too_long' };
    updates.opening_hours = hours || null;
  }
  if (body?.description !== undefined) {
    const description = String(body.description || '').trim();
    if (description.length > 500) return { error: 'description_too_long' };
    updates.description = description;
  }
  // Types cochés du commerce (marché, fast-food, boucherie,
  // pâtisserie, café — plusieurs possibles, au moins un).
  if (body?.types !== undefined || body?.type !== undefined) {
    const { types, error } = normalizeMerchantTypes(body);
    if (error) return { error };
    updates.types = types;
    updates.type = types[0];
  }
  if (Object.keys(updates).length === 0) return { error: 'nothing_to_update' };
  return { updates };
}

/// Jeton commerce : `role` + `sv` (version de session, auth v22).
/// Durée par défaut 30 jours ; la connexion v2 passe 1 jour sans
/// « se souvenir de moi ».
export function signMerchantToken(merchant, expiresIn = JWT_EXPIRES_IN) {
  return jwt.sign(
    {
      merchant_id: merchant.id,
      role: 'merchant',
      sv: Number(merchant.session_version ?? 0),
    },
    JWT_SECRET,
    { expiresIn },
  );
}

export async function requireMerchant(req, res, next) {
  const header = req.headers.authorization || '';
  const token = header.startsWith('Bearer ') ? header.slice(7) : null;
  if (!token) {
    return res.status(401).json({ ok: false, error: 'auth_required' });
  }
  try {
    const payload = jwt.verify(token, JWT_SECRET, JWT_VERIFY_OPTIONS);
    if (payload.merchant_id == null || (payload.role && payload.role !== 'merchant')) {
      return res.status(401).json({ ok: false, error: 'auth_invalid' });
    }
    const merchant = await get(
      'SELECT * FROM merchants WHERE id = $1',
      payload.merchant_id,
    );
    if (!merchant || !sessionVersionMatches(payload, merchant)) {
      return res.status(401).json({ ok: false, error: 'auth_invalid' });
    }
    if (merchant.suspended_at) {
      return res.status(403).json({ ok: false, error: 'account_suspended' });
    }
    if (merchant.status !== 'approuve') {
      return res.status(401).json({ ok: false, error: 'auth_invalid' });
    }
    const identityStatus = await identityStatusForAccount(merchant);
    if (identityStatus === 'suspended' || identityStatus === 'deleted') {
      return res.status(403).json({ ok: false, error: 'account_suspended' });
    }
    req.merchant = merchant;
    return next();
  } catch {
    return res.status(401).json({ ok: false, error: 'auth_invalid' });
  }
}

/// Garde métier commerce (S03) : double vérification complète
/// pour commandes/demande de livreur/réponses d'avis. Sans
/// téléphone vérifié, le commerce approuvé au courriel prouvé
/// garde les routes de dossier (profil, catalogue) seulement.
export function requireMerchantBusiness(req, res, next) {
  const m = req.merchant;
  if (!m?.email_verified_at || !m?.phone_verified_at) {
    return res.status(403).json({
      ok: false,
      error: 'account_pending_verification',
      needs: [
        ...(!m?.email_verified_at ? ['email'] : []),
        ...(!m?.phone_verified_at ? ['phone'] : []),
      ],
    });
  }
  return next();
}

export const merchantsRouter = Router();

// POST /api/merchants/register — inscription d'un commerce.
// Le compte est créé en_attente : il n'apparaît pas dans la liste
// publique et ne peut pas se connecter tant que Riad ne l'approuve
// pas dans l'admin.
merchantsRouter.post('/merchants/register', rateLimit({ max: 20 }), async (req, res) => {
  const { error, fields } = validateMerchantRegistration(req.body);
  if (error) return res.status(400).json({ ok: false, error });
  const existing = await get(
    'SELECT id FROM merchants WHERE email = $1',
    fields.email,
  );
  if (existing) {
    return res.status(409).json({ ok: false, error: 'email_already_registered' });
  }
  const now = new Date().toISOString();
  let result;
  try {
    result = await run(
      `INSERT INTO merchants
       (name, type, types, description, address, city, postal_code,
        country, phone, email, password_hash, opening_hours,
        delivery_radius_km, latitude, longitude, created_at,
        updated_at)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12,
             $13, $14, $15, $16, $16)
     RETURNING *`,
    fields.name,
    fields.type,
    fields.types,
    fields.description,
    fields.address,
    fields.city,
    fields.postal_code,
    fields.country,
    fields.phone,
    fields.email,
    await hashPassword(fields.password),
    fields.opening_hours,
    fields.delivery_radius_km,
      fields.latitude,
      fields.longitude,
      now,
    );
  } catch (err) {
    if (err.code === '23505') {
      return res.status(409).json({ ok: false, error: 'email_already_registered' });
    }
    throw err;
  }
  return res.status(201).json({
    ok: true,
    status: 'en_attente',
    merchant: adminMerchant(result.rows[0]),
  });
});

// POST /api/merchants/login — connexion commerce (courriel + mot de
// passe). Approuvés seulement : en attente ou refusé = message clair
// (403), mot de passe faux = erreur générique (401).
merchantsRouter.post('/merchants/login', rateLimit({ max: 30 }), async (req, res) => {
  const email = normalizeEmail(req.body?.email);
  const password = String(req.body?.password || '');
  const blockKey = `merchant:${email}`;
  if (await isLoginBlocked(blockKey)) {
    return res.status(429).json({ ok: false, error: 'too_many_attempts' });
  }
  const merchant = await get('SELECT * FROM merchants WHERE email = $1', email);
  if (!merchant || !(await verifyPassword(password, merchant.password_hash))) {
    await recordLoginFailure(blockKey);
    return res.status(401).json({ ok: false, error: 'invalid_credentials' });
  }
  await resetLoginFailures(blockKey);
  if (merchant.status === 'en_attente') {
    return res.status(403).json({ ok: false, error: 'merchant_pending' });
  }
  if (merchant.status === 'refuse') {
    return res.status(403).json({ ok: false, error: 'merchant_refused' });
  }
  if (merchant.suspended_at) {
    return res.status(403).json({ ok: false, error: 'account_suspended' });
  }
  if (!merchant.email_verified_at) {
    // S03 : approuvé mais courriel non prouvé — vérification ou
    // réinitialisation par code courriel d'abord.
    return res.status(403).json({
      ok: false,
      error: 'account_pending_verification',
      needs: ['email'],
    });
  }
  return res.json({
    ok: true,
    token: signMerchantToken(merchant),
    merchant: adminMerchant(merchant),
  });
});

// GET /api/merchants/me — profil du commerce connecté.
merchantsRouter.get('/merchants/me', requireMerchant, (req, res) => {
  return res.json({ ok: true, merchant: adminMerchant(req.merchant) });
});

// GET /api/merchants/me/profile — informations complètes du
// commerce connecté (banque masquée) + champs manquants.
merchantsRouter.get('/merchants/me/profile', requireMerchant, (req, res) => {
  const merchant = adminMerchant(req.merchant);
  return res.json({
    ok: true,
    merchant,
    profile_complete: merchant.profile_complete,
    missing_fields: merchant.missing_fields,
  });
});

// PUT /api/merchants/me/profile — compléter / mettre à jour ses
// informations (légal, TPS/TVQ, banque). Partiel : seuls les
// champs envoyés sont touchés. Le numéro de compte est chiffré
// avant stockage et n'est jamais renvoyé (masqué seulement).
// Quand le profil devient complet, profile_completed_at est
// posé ; s'il redevient incomplet, il est effacé.
merchantsRouter.put('/merchants/me/profile', requireMerchant, async (req, res) => {
  const { error, updates } = validateMerchantProfileUpdate(req.body);
  if (error) return res.status(400).json({ ok: false, error });
  const merged = { ...req.merchant, ...updates };
  const { profile_complete } = merchantProfileStatus(merged);
  updates.profile_completed_at = profile_complete
    ? req.merchant.profile_completed_at || new Date().toISOString()
    : null;
  const setClauses = [];
  const params = [];
  for (const [column, value] of Object.entries(updates)) {
    params.push(value);
    setClauses.push(`${column} = $${params.length}`);
  }
  params.push(new Date().toISOString());
  setClauses.push(`updated_at = $${params.length}`);
  params.push(req.merchant.id);
  const result = await run(
    `UPDATE merchants SET ${setClauses.join(', ')}
     WHERE id = $${params.length} RETURNING *`,
    ...params,
  );
  // S07 : journal des modifications bancaires (noms de champs
  // seulement, jamais de valeur) — les versements futurs pourront
  // exiger une confirmation renforcée (step-up v37).
  const bankFields = Object.keys(updates).filter((k) =>
    k.startsWith('bank_'));
  if (bankFields.length > 0) {
    await run(
      `INSERT INTO security_events
         (role, account_id, event, metadata, created_at)
       VALUES ('merchant', $1, 'bank_details_updated', $2::jsonb, $3)`,
      req.merchant.id,
      JSON.stringify({ fields: bankFields }),
      new Date().toISOString(),
    ).catch((err) =>
      console.error('[merchant] journal banque :', err.message));
  }
  const merchant = adminMerchant(result.rows[0]);
  return res.json({
    ok: true,
    merchant,
    profile_complete: merchant.profile_complete,
    missing_fields: merchant.missing_fields,
  });
});

// --- Étape 2 : espace commerce (ses produits, ses réglages) ---
// Toutes ces routes exigent requireMerchant et ne touchent QUE
// les données du commerce connecté : un produit d'un autre
// commerce (ou historique, merchant_id NULL) répond 404, comme
// s'il n'existait pas.

// PUT /api/merchants/me/settings — ouvrir/fermer, horaires,
// temps de préparation, description. Partiel : seuls les champs
// envoyés sont touchés. is_open=false bloque les nouvelles
// commandes (merchant_closed, voir orders.js) sans cacher le
// commerce de la liste publique.
merchantsRouter.put('/merchants/me/settings', requireMerchant, async (req, res) => {
  const { error, updates } = validateMerchantSettingsUpdate(req.body);
  if (error) return res.status(400).json({ ok: false, error });
  const setClauses = [];
  const params = [];
  for (const [column, value] of Object.entries(updates)) {
    params.push(value);
    setClauses.push(`${column} = $${params.length}`);
  }
  params.push(new Date().toISOString());
  setClauses.push(`updated_at = $${params.length}`);
  params.push(req.merchant.id);
  const result = await run(
    `UPDATE merchants SET ${setClauses.join(', ')}
     WHERE id = $${params.length} RETURNING *`,
    ...params,
  );
  return res.json({ ok: true, merchant: adminMerchant(result.rows[0]) });
});

// GET /api/merchants/me/categories — rayons existants entre
// lesquels le commerce choisit pour ses produits (même liste que
// GET /api/catalog, sans le reste du catalogue).
merchantsRouter.get('/merchants/me/categories', requireMerchant, async (req, res) => {
  const categories = await all(
    'SELECT key, label, sort FROM categories ORDER BY sort',
  );
  return res.json({ ok: true, categories });
});

// POST /api/merchants/me/upload-photo — photo produit (multipart,
// champ `photo`, JPEG/PNG/WebP, 5 Mo max, même infra que l'admin).
// Réponse : { ok, image_key, mime_type, size } ; passer ensuite
// image_key à la création / modification du produit.
merchantsRouter.post('/merchants/me/upload-photo', requireMerchant, rateLimit({ max: 60 }), (req, res) => {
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
      imageKey: req.file.filename, ownerType: 'merchant',
      ownerId: req.merchant.id, purpose: 'product',
      visibility: 'public',
    });
    return res.status(201).json({
      ok: true,
      image_key: req.file.filename,
      mime_type: req.file.mimetype,
      size: req.file.size,
    });
  });
});

// POST /api/merchants/me/ai/describe-photo — proposition IA
// (nom, description, rayon) depuis la photo du produit, même
// moteur que l'admin (clé IA des réglages, v29 demande Riad :
// photo → nom/description/catégorie proposés, modifiables avant
// enregistrement). Limitée : chaque appel coûte un appel IA.
merchantsRouter.post(
  '/merchants/me/ai/describe-photo',
  requireMerchant,
  rateLimit({ max: 30 }),
  handleDescribePhoto,
);

// GET /api/merchants/me/products — ses produits seulement.
// Filtre facultatif : ?available=true|false.
merchantsRouter.get('/merchants/me/products', requireMerchant, async (req, res) => {
  const availableRaw = String(req.query.available || '').trim();
  if (availableRaw && availableRaw !== 'true' && availableRaw !== 'false') {
    return res.status(400).json({ ok: false, error: 'available_invalid' });
  }
  // Notation par produit jointe en agrégat (v30, pas de N+1).
  const productRatingJoin = `
    LEFT JOIN (
      SELECT target_id,
        AVG(rating) AS rating_average,
        COUNT(*)::int AS rating_count
      FROM reviews
      WHERE target_type = 'product' AND moderation_status <> 'masque'
      GROUP BY target_id
    ) ra ON ra.target_id = products.id`;
  const rows = availableRaw
    ? await all(
        `SELECT products.*, ra.rating_average, ra.rating_count
         FROM products ${productRatingJoin}
         WHERE products.merchant_id = $1 AND products.available = $2
         ORDER BY products.id`,
        req.merchant.id,
        availableRaw === 'true',
      )
    : await all(
        `SELECT products.*, ra.rating_average, ra.rating_count
         FROM products ${productRatingJoin}
         WHERE products.merchant_id = $1 ORDER BY products.id`,
        req.merchant.id,
      );
  return res.json({ ok: true, products: rows.map(merchantProduct) });
});

// POST /api/merchants/me/products — créer un produit. Le rayon
// doit exister (GET /merchants/me/categories) ; merchant_id est
// forcé au commerce connecté, quoi que le corps contienne.
merchantsRouter.post('/merchants/me/products', requireMerchant, async (req, res) => {
  const { error, fields } = validateMerchantProductInput(req.body);
  if (error) return res.status(400).json({ ok: false, error });
  const category = await get(
    'SELECT key FROM categories WHERE key = $1',
    fields.category_key,
  );
  if (!category) {
    return res.status(400).json({ ok: false, error: 'category_not_found' });
  }
  // products.id n'est pas SERIAL (catalogue historique) : nouvel id
  // calculé dans la même requête que l'insertion.
  const result = await run(
    `INSERT INTO products
       (id, merchant_id, name, description, category_key, unit,
        price_cents, price_unit, sold_by_weight, available, prepared,
        image_key)
     SELECT COALESCE(MAX(id), 0) + 1, $1, $2, $3, $4, $5, $6, $7, $8,
            $9, $10, $11
     FROM products
     RETURNING *`,
    req.merchant.id,
    fields.name,
    fields.description,
    fields.category_key,
    fields.unit,
    fields.price_cents,
    fields.price_unit,
    fields.sold_by_weight,
    fields.available,
    fields.prepared,
    fields.image_key,
  );
  return res.status(201).json({ ok: true, product: merchantProduct(result.rows[0]) });
});

// PATCH /api/merchants/me/products/:id — modifier SON produit
// (partiel ; available=false pour le retirer de la vente sans le
// supprimer). Produit d'un autre commerce ou historique = 404.
merchantsRouter.patch('/merchants/me/products/:id', requireMerchant, async (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id) || id <= 0) {
    return res.status(404).json({ ok: false, error: 'product_not_found' });
  }
  const { error, fields } = validateMerchantProductInput(req.body, {
    partial: true,
  });
  if (error) return res.status(400).json({ ok: false, error });
  if (fields.category_key !== undefined) {
    const category = await get(
      'SELECT key FROM categories WHERE key = $1',
      fields.category_key,
    );
    if (!category) {
      return res.status(400).json({ ok: false, error: 'category_not_found' });
    }
  }
  const setClauses = [];
  const params = [];
  for (const [column, value] of Object.entries(fields)) {
    params.push(value);
    setClauses.push(`${column} = $${params.length}`);
  }
  params.push(id, req.merchant.id);
  const result = await run(
    `UPDATE products SET ${setClauses.join(', ')}
     WHERE id = $${params.length - 1} AND merchant_id = $${params.length}
     RETURNING *`,
    ...params,
  );
  if (result.rows.length === 0) {
    return res.status(404).json({ ok: false, error: 'product_not_found' });
  }
  return res.json({ ok: true, product: merchantProduct(result.rows[0]) });
});

// DELETE /api/merchants/me/products/:id — supprimer SON produit.
// Référencé par une commande = 409 product_in_use (désactiver
// avec PATCH available=false dans ce cas).
merchantsRouter.delete('/merchants/me/products/:id', requireMerchant, async (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id) || id <= 0) {
    return res.status(404).json({ ok: false, error: 'product_not_found' });
  }
  const product = await get(
    'SELECT id FROM products WHERE id = $1 AND merchant_id = $2',
    id,
    req.merchant.id,
  );
  if (!product) {
    return res.status(404).json({ ok: false, error: 'product_not_found' });
  }
  try {
    await run(
      'DELETE FROM products WHERE id = $1 AND merchant_id = $2',
      id,
      req.merchant.id,
    );
  } catch (err) {
    if (err.code === '23503') {
      return res.status(409).json({ ok: false, error: 'product_in_use' });
    }
    throw err;
  }
  return res.json({ ok: true, deleted_id: id });
});

// GET /api/merchants — liste publique des commerces APPROUVÉS
// dont le profil est COMPLET (légal + TPS/TVQ + banque) : un
// commerce approuvé mais incomplet n'est pas visible.
// Filtres facultatifs : ?city=Laval (insensible à la casse),
// ?type=marche|fast_food|boucherie|patisserie|cafe — un commerce
// multi-types ressort sous CHACUN de ses types cochés.
merchantsRouter.get('/merchants', async (req, res) => {
  const city = String(req.query.city || '').trim();
  const type = String(req.query.type || '').trim();
  if (type && !MERCHANT_TYPES.includes(type)) {
    return res.status(400).json({ ok: false, error: 'type_invalid' });
  }
  const clauses = [
    `status = 'approuve'`,
    MERCHANT_PROFILE_COMPLETE_SQL,
    MERCHANT_VERIFIED_SQL,
  ];
  const params = [];
  if (city) {
    params.push(city);
    clauses.push(`LOWER(city) = LOWER($${params.length})`);
  }
  if (type) {
    params.push(type);
    clauses.push(
      `($${params.length} = ANY(COALESCE(types, ARRAY[type]))` +
        ` OR type = $${params.length})`,
    );
  }
  const rows = await all(
    `SELECT merchants.*, ra.rating_average, ra.rating_count
     FROM merchants ${MERCHANT_RATING_JOIN}
     WHERE ${clauses.join(' AND ')}
     ORDER BY halal_verified DESC, name`,
    ...params,
  );
  return res.json({ ok: true, merchants: rows.map(publicMerchant) });
});

// GET /api/merchants/:id — détail public (approuvés au profil
// complet seulement ; en attente, refusé ou incomplet = 404,
// comme s'il n'existait pas).
merchantsRouter.get('/merchants/:id', async (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id) || id <= 0) {
    return res.status(404).json({ ok: false, error: 'merchant_not_found' });
  }
  const merchant = await get(
    `SELECT merchants.*, ra.rating_average, ra.rating_count
     FROM merchants ${MERCHANT_RATING_JOIN}
     WHERE merchants.id = $1 AND status = 'approuve'
        AND ${MERCHANT_PROFILE_COMPLETE_SQL}
        AND ${MERCHANT_VERIFIED_SQL}`,
    id,
  );
  if (!merchant) {
    return res.status(404).json({ ok: false, error: 'merchant_not_found' });
  }
  return res.json({ ok: true, merchant: publicMerchant(merchant) });
});

// POST /api/merchants/:id/delivery-quote — devis de frais de
// livraison selon la distance commerce → client (Riad,
// 2026-12-24). Corps : { latitude, longitude } du client.
// Réponse : { deliverable, distance_km, delivery_fee_cents }.
// Le checkout par commerce (étape 2) réutilisera ce calcul.
merchantsRouter.post('/merchants/:id/delivery-quote', rateLimit({ max: 120 }), async (req, res) => {
  const id = Number(req.params.id);
  const lat = Number(req.body?.latitude);
  const lng = Number(req.body?.longitude);
  if (
    !Number.isFinite(lat) || lat < -90 || lat > 90 ||
    !Number.isFinite(lng) || lng < -180 || lng > 180
  ) {
    return res.status(400).json({ ok: false, error: 'position_invalid' });
  }
  const merchant = Number.isInteger(id) && id > 0
    ? await get(
        `SELECT * FROM merchants WHERE id = $1 AND status = 'approuve'
        AND ${MERCHANT_PROFILE_COMPLETE_SQL}
        AND ${MERCHANT_VERIFIED_SQL}`,
        id,
      )
    : null;
  if (!merchant) {
    return res.status(404).json({ ok: false, error: 'merchant_not_found' });
  }
  if (merchant.latitude == null || merchant.longitude == null) {
    return res.status(422).json({ ok: false, error: 'merchant_position_missing' });
  }
  const pricing = await getActivePricing();
  const distanceMeters = estimateDistanceMeters(
    { lat: Number(merchant.latitude), lng: Number(merchant.longitude) },
    { lat, lng },
    pricing.params,
  );
  const radiusKm = merchant.delivery_radius_km == null
    ? null : Number(merchant.delivery_radius_km);
  const deliverable = radiusKm == null || distanceMeters / 1000 <= radiusKm;
  return res.json({
    ok: true,
    merchant_id: merchant.id,
    deliverable,
    distance_km: Math.round(distanceMeters / 10) / 100,
    distance_meters: distanceMeters,
    distance_is_estimate: true,
    delivery_fee_cents: deliverable
      ? deliveryFeeCents(distanceMeters, pricing.params) : null,
    pricing_version: pricing.version,
  });
});

// --- Admin (jeton ADMIN_TOKEN, monté sous /api/admin) ---

export const adminMerchantsRouter = Router();
adminMerchantsRouter.use(requireAdmin);

// GET /api/admin/merchants — tous les commerces, ou filtrés par
// statut (?status=en_attente pour la file d'approbation).
adminMerchantsRouter.get('/merchants', async (req, res) => {
  const status = String(req.query.status || '').trim();
  if (status && !MERCHANT_STATUSES.includes(status)) {
    return res.status(400).json({ ok: false, error: 'status_invalid' });
  }
  const rows = status
    ? await all(
        'SELECT * FROM merchants WHERE status = $1 ORDER BY created_at, id',
        status,
      )
    : await all('SELECT * FROM merchants ORDER BY created_at, id');
  return res.json({ ok: true, merchants: rows.map(adminMerchant) });
});

// PATCH /api/admin/merchants/:id — approuver / refuser, marquer
// halal vérifié, fixer la commission (%). Au moins un champ.
adminMerchantsRouter.patch('/merchants/:id', async (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id) || id <= 0) {
    return res.status(404).json({ ok: false, error: 'merchant_not_found' });
  }
  const { error, updates } = validateMerchantAdminUpdate(req.body);
  if (error) return res.status(400).json({ ok: false, error });
  const setClauses = [];
  const params = [];
  for (const [column, value] of Object.entries(updates)) {
    params.push(value);
    setClauses.push(`${column} = $${params.length}`);
  }
  params.push(new Date().toISOString());
  setClauses.push(`updated_at = $${params.length}`);
  params.push(id);
  // NOTIF-02 : décision + événement outbox, même transaction.
  const updated = await transaction(async (db) => {
    const result = await db.run(
      `UPDATE merchants SET ${setClauses.join(', ')}
       WHERE id = $${params.length} RETURNING *`,
      ...params,
    );
    if (result.rows.length === 0) return null;
    if (updates.status) {
      await queueAccountDecision(db, 'merchant', id, updates.status);
    }
    return result.rows[0];
  });
  if (!updated) {
    return res.status(404).json({ ok: false, error: 'merchant_not_found' });
  }
  return res.json({ ok: true, merchant: adminMerchant(updated) });
});

// POST /api/admin/merchants/bank-encryption/migrate — migration
// de chiffrement bancaire v1 → v2 (S07). Exige le mot de passe
// Zone dangereuse ; sans clé dédiée configurée, ne touche à rien
// et le dit. Réponse : compteurs seulement, aucune donnée bancaire.
adminMerchantsRouter.post(
  '/merchants/bank-encryption/migrate',
  async (req, res) => {
    const check = await verifyDangerPassword(req.body?.danger_password);
    if (!check.ok) {
      return res.status(403).json({ ok: false, error: check.error });
    }
    if (bankEncryptionVersion() !== 'v2') {
      return res.status(409).json({
        ok: false,
        error: 'dedicated_key_not_configured',
        message: 'Définir MERCHANT_BANK_ENCRYPTION_KEY (32+ caractères) ' +
          'dans l’environnement avant la migration.',
      });
    }
    const counters = await migrateMerchantBankEncryption();
    return res.json({ ok: true, ...counters });
  },
);
