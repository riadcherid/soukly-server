// Auth v22 (demande de Riad, 2026-12-26) — inscription et
// connexion par rôle (client / commerce / livreur) avec double
// vérification obligatoire courriel + téléphone, mot de passe
// oublié, profil client (suppression, déconnexion partout,
// changement courriel/téléphone avec code), connexion admin
// courriel + mot de passe + MFA courriel, et gestion admin des
// comptes + événements de sécurité.
//
// Contrat API (le Flutter est construit dessus) :
// - erreurs { ok:false, error, message? } en français ;
// - inscription v2 crée le compte EN ATTENTE, envoie le code
//   courriel (6 chiffres, 10 min) et renvoie un verification_token
//   (JWT court) pour les étapes verify-email / send-phone-code /
//   verify-phone / change-phone ;
// - le code SMS part par src/sms.js : sans fournisseur configuré,
//   503 sms_not_configured, aucun faux code, compte créé mais pas
//   activé ;
// - activation client seulement après les deux vérifications ;
//   commerce/livreur : double vérification + approbation admin ;
// - connexion v2 : compte en attente = 403
//   account_pending_verification + verification_token + needs ;
//   remember_me = jeton 30 jours, sinon 1 jour ;
// - sessions invalidables par session_version (voir
//   sessionVersionMatches dans verification.js ; les anciens JWT
//   sans `sv` comptent comme version 0) ;
// - admin : ADMIN_EMAIL + ADMIN_PASSWORD_HASH (bcrypt, env) ou
//   réglage `admin_auth` en base, puis code MFA par courriel,
//   jeton admin 12 h. Aucun endpoint de création d'admin.
//   requireAdmin accepte aussi l'ancien ADMIN_TOKEN.
//
// Les anciens endpoints (auth.js, merchants.js, courier.js)
// restent en service ; seuls les mots de passe des nouvelles
// inscriptions/changements passent à 12 caractères minimum.
import crypto from 'node:crypto';
import { Router } from 'express';
import jwt from 'jsonwebtoken';
import { all, get, run, transaction } from './db.js';
import { rateLimit } from './rate-limit.js';
import { JWT_SECRET, JWT_VERIFY_OPTIONS, hashPassword, verifyPassword, newPasswordError } from './security.js';
import {
  buildSecurityNotificationEmail,
  buildVerificationCodeEmail,
  getEmailSettings,
  isEmailConfigured,
  isValidEmail,
  normalizeEmail,
  sendMail,
} from './email.js';
import {
  CODE_MAX_ATTEMPTS,
  CODE_TTL_MS,
  MAX_CODES_PER_HOUR,
  RESEND_MIN_MS,
  hashVerificationCode,
  matchesVerificationCode,
  isLoginBlocked,
  maskEmail,
  recordLoginFailure,
  resetLoginFailures,
} from './verification.js';
import { isSmsConfigured, sendSms } from './sms.js';
import { publicCustomer, requireAuth, signToken } from './auth.js';
import {
  merchantTypesOf,
  normalizeMerchantTypes,
  adminMerchant,
  merchantProfileStatus,
  signMerchantToken,
} from './merchants.js';
import { publicCourier, signCourierToken } from './courier.js';
import {
  adminEnvConfigured,
  adminSessionVersion,
  getSetting,
  requireAdmin,
} from './admin.js';
import { queueAccountDecision } from './outbox.js';
import {
  anonymizeCustomerData,
  countActiveCustomerOrders,
  exportCustomerData,
} from './privacy-actions.js';
import { validateFullAddress } from './address.js';
import { linkAccountToIdentity } from './identity.js';
import {
  applyVerifiedContactChange,
  revokeAllLinkedSessions,
  setCanonicalPassword,
  syncVerifiedContactToIdentity,
} from './identity-sync.js';


export const PASSWORD_MIN_LENGTH = 12;
export const AUTH_ROLES = ['client', 'merchant', 'courier'];
export const AUTH_LANGUAGES = ['fr', 'en', 'ar'];

export const SMS_NOT_CONFIGURED_MESSAGE =
  'La vérification par SMS arrive bientôt. Votre compte est créé mais pas encore activé.';

const ERROR_MESSAGES = {
  sms_not_configured: SMS_NOT_CONFIGURED_MESSAGE,
  email_not_configured:
    "L'envoi de courriel n'est pas encore configuré. Réessayez plus tard.",
  email_send_failed: "Le courriel n'a pas pu être envoyé. Réessayez.",
  sms_send_failed: "Le SMS n'a pas pu être envoyé. Réessayez.",
  invalid_credentials: 'Courriel ou mot de passe incorrect.',
  too_many_attempts: 'Trop de tentatives. Réessayez dans quelques minutes.',
  code_resend_too_soon: 'Attendez avant de demander un nouveau code.',
  code_rate_limited: 'Trop de codes demandés. Réessayez dans une heure.',
  invalid_code: 'Code incorrect.',
  code_expired: 'Ce code a expiré. Demandez-en un nouveau.',
  code_too_many_attempts: 'Trop de tentatives pour ce code. Demandez-en un nouveau.',
  email_already_registered: 'Un compte existe déjà avec ce courriel.',
  phone_already_registered: 'Un compte existe déjà avec ce numéro de téléphone.',
  password_too_short: 'Le mot de passe doit contenir au moins 12 caractères.',
  password_confirmation_mismatch: 'Les deux mots de passe ne correspondent pas.',
  terms_not_accepted:
    "Vous devez accepter les conditions d'utilisation et la politique de confidentialité.",
  account_pending_verification:
    'Votre compte doit encore être vérifié (courriel et téléphone).',
  account_suspended: 'Ce compte est suspendu. Contactez Soukly.',
  merchant_pending_approval:
    "Votre commerce est en attente d'approbation par Soukly.",
  merchant_refused: "L'inscription de ce commerce a été refusée. Contactez Soukly.",
  courier_pending_approval:
    "Votre compte livreur est en attente d'approbation par Soukly.",
  courier_refused: "L'inscription de ce livreur a été refusée. Contactez Soukly.",
  admin_not_configured: "La connexion administrateur n'est pas encore configurée.",
  role_invalid: 'Type de compte invalide.',
  email_invalid: 'Adresse courriel invalide.',
  phone_invalid: 'Numéro de téléphone invalide.',
  name_required: 'Prénom et nom obligatoires.',
  language_invalid: 'Langue invalide (fr, en ou ar).',
  verification_token_invalid:
    'Session de vérification expirée. Reconnectez-vous pour continuer.',
};

function fail(res, status, error, extra = {}) {
  return res.status(status).json({
    ok: false,
    error,
    ...(ERROR_MESSAGES[error] ? { message: ERROR_MESSAGES[error] } : {}),
    ...extra,
  });
}

// --- Normalisation / validation pure (testable sans base) ---

export function normalizePhoneDigits(phone) {
  return String(phone || '').replace(/\D/g, '');
}

/// Téléphone valide : 10 à 15 chiffres (Canada +1 par défaut côté
/// appli ; le serveur stocke les chiffres, l'envoi SMS convertit
/// en E.164 — voir sms.js toE164).
export function isValidPhone(phone) {
  const digits = normalizePhoneDigits(phone);
  return digits.length >= 10 && digits.length <= 15;
}

/// « +1 514 *** **00 » — jamais le numéro entier dans une réponse
/// de vérification.
export function maskPhone(phone) {
  const digits = normalizePhoneDigits(phone);
  if (digits.length < 4) return '***';
  const last2 = digits.slice(-2);
  if (digits.length === 10) return `+1 ${digits.slice(0, 3)} *** **${last2}`;
  if (digits.length === 11 && digits.startsWith('1')) {
    return `+1 ${digits.slice(1, 4)} *** **${last2}`;
  }
  return `*** **${last2}`;
}

function cleanText(value, max) {
  const text = String(value || '').trim();
  return text.length > max ? null : text;
}

/// Âge en années à partir d'une date AAAA-MM-JJ, ou null si la
/// date est invalide / dans le futur.
export function ageFromDateOfBirth(dateOfBirth, now = new Date()) {
  const match = /^(\d{4})-(\d{2})-(\d{2})$/.exec(String(dateOfBirth || '').trim());
  if (!match) return null;
  const [, y, m, d] = match.map(Number);
  const birth = new Date(Date.UTC(y, m - 1, d));
  if (
    birth.getUTCFullYear() !== y ||
    birth.getUTCMonth() !== m - 1 ||
    birth.getUTCDate() !== d ||
    birth > now
  ) {
    return null;
  }
  let age = now.getUTCFullYear() - y;
  const beforeBirthday =
    now.getUTCMonth() < m - 1 ||
    (now.getUTCMonth() === m - 1 && now.getUTCDate() < d);
  if (beforeBirthday) age -= 1;
  return age;
}

/// Validation pure de l'inscription v2 (POST /auth/v2/register).
/// Renvoie { error } ou { fields } normalisés. Les doublons
/// courriel/téléphone sont vérifiés en base par la route.
export function validateV2Registration(body) {
  const role = String(body?.role || '').trim();
  if (!AUTH_ROLES.includes(role)) return { error: 'role_invalid' };
  if (body?.terms_accepted !== true) return { error: 'terms_not_accepted' };

  const first_name = cleanText(body?.first_name, 80);
  const last_name = cleanText(body?.last_name, 80);
  if (!first_name || !last_name) return { error: 'name_required' };

  const email = normalizeEmail(body?.email);
  if (!isValidEmail(email)) return { error: 'email_invalid' };

  const phone = normalizePhoneDigits(body?.phone);
  if (!isValidPhone(phone)) return { error: 'phone_invalid' };

  const password = String(body?.password || '');
  const pwError = newPasswordError(password, PASSWORD_MIN_LENGTH);
  if (pwError) return { error: pwError };
  if (String(body?.password_confirmation || '') !== password) {
    return { error: 'password_confirmation_mismatch' };
  }

  const languageRaw = String(body?.language || 'fr').trim().toLowerCase();
  if (!AUTH_LANGUAGES.includes(languageRaw)) {
    return { error: 'language_invalid' };
  }

  const fields = {
    role,
    first_name,
    last_name,
    name: `${first_name} ${last_name}`,
    email,
    phone,
    password,
    language: languageRaw,
    merchant: null,
    courier: null,
  };

  if (role === 'merchant') {
    const m = body?.merchant || {};
    // Types cochés (plusieurs possibles, café inclus) ; l'ancien
    // champ `type` unique reste accepté.
    const { types, error: typesError } = normalizeMerchantTypes(m);
    // Adresse complète : rue, ville, code postal, pays (Canada
    // par défaut), position GPS facultative.
    const { address: fullAddress, error: addressError } =
      validateFullAddress(m);
    const merchant = {
      name: cleanText(m.name, 200),
      type: types?.[0] || '',
      types: types || [],
      address: fullAddress?.address || '',
      city: fullAddress?.city || '',
      postal_code: fullAddress?.postal_code || null,
      country: fullAddress?.country || 'Canada',
      latitude: fullAddress?.latitude ?? null,
      longitude: fullAddress?.longitude ?? null,
      description: cleanText(m.description, 500) ?? '',
    };
    if (!merchant.name) return { error: 'name_required' };
    if (typesError) return { error: typesError };
    if (addressError) return { error: addressError };
    if (String(m.description || '').trim().length > 500) {
      return { error: 'description_too_long' };
    }
    fields.merchant = merchant;
  }

  if (role === 'courier') {
    const c = body?.courier || {};
    const date_of_birth = String(c.date_of_birth || '').trim();
    const age = ageFromDateOfBirth(date_of_birth);
    if (age == null) return { error: 'date_of_birth_invalid' };
    if (age < 18) return { error: 'courier_too_young' };
    const { address: fullAddress, error: addressError } =
      validateFullAddress(c);
    const courier = {
      date_of_birth,
      address: fullAddress?.address || '',
      city: fullAddress?.city || '',
      postal_code: fullAddress?.postal_code || null,
      country: fullAddress?.country || 'Canada',
      latitude: fullAddress?.latitude ?? null,
      longitude: fullAddress?.longitude ?? null,
      vehicle_type: cleanText(c.vehicle_type, 60),
      license_number: cleanText(c.license_number, 60) || null,
      insurance_number: cleanText(c.insurance_number, 60) || null,
    };
    if (addressError) return { error: addressError };
    if (!courier.vehicle_type) return { error: 'vehicle_type_required' };
    fields.courier = courier;
  }

  return { fields };
}

/// Vérifications restantes d'un compte : ['email'], ['phone'],
/// les deux, ou [] quand la double vérification est complète.
export function accountNeeds(row) {
  const needs = [];
  if (!row?.email_verified_at) needs.push('email');
  if (!row?.phone_verified_at) needs.push('phone');
  return needs;
}

export function isDoubleVerified(row) {
  return accountNeeds(row).length === 0;
}

// --- Comptes par rôle ---

const ROLE_TABLES = {
  client: 'customers',
  merchant: 'merchants',
  courier: 'couriers',
};

async function loadAccount(role, id) {
  const table = ROLE_TABLES[role];
  if (!table || !Number.isInteger(Number(id))) return null;
  return get(`SELECT * FROM ${table} WHERE id = $1`, Number(id));
}

async function findAccountByEmail(role, email) {
  if (role === 'client') {
    // Le courriel Google/Apple compte aussi comme identifiant.
    return get(
      'SELECT * FROM customers WHERE email = $1 OR google_email = $1',
      email,
    );
  }
  const table = ROLE_TABLES[role];
  if (!table) return null;
  return get(`SELECT * FROM ${table} WHERE email = $1`, email);
}

/// Doublon courriel/téléphone dans le même rôle (le client est
/// global : table customers unique, courriel Google inclus).
/// Renvoie le code d'erreur ou null. `excludeId` pour les
/// changements de courriel/téléphone.
async function duplicateError(role, { email, phone }, excludeId = null) {
  const table = ROLE_TABLES[role];
  if (email) {
    const row =
      role === 'client'
        ? await get(
            'SELECT id FROM customers WHERE (email = $1 OR google_email = $1) AND ($2::int IS NULL OR id <> $2)',
            email,
            excludeId,
          )
        : await get(
            `SELECT id FROM ${table} WHERE email = $1 AND ($2::int IS NULL OR id <> $2)`,
            email,
            excludeId,
          );
    if (row) return 'email_already_registered';
  }
  if (phone) {
    const row = await get(
      `SELECT id FROM ${table} WHERE phone = $1 AND ($2::int IS NULL OR id <> $2)`,
      phone,
      excludeId,
    );
    if (row) return 'phone_already_registered';
  }
  return null;
}

function accountStatusOf(role, row) {
  if (role === 'client') return row.account_status || 'active';
  if (role === 'merchant') return row.suspended_at ? 'suspended' : row.status;
  return row.status || 'approuve';
}

function isSuspended(role, row) {
  if (role === 'client') {
    return row.account_status === 'suspended' || row.account_status === 'deleted';
  }
  if (role === 'merchant') return Boolean(row.suspended_at);
  return row.status === 'suspendu';
}

/// Résumé de compte renvoyé par la connexion v2 (jamais de hash,
/// jamais de coordonnées bancaires).
function accountSummary(role, row) {
  return {
    id: row.id,
    name: row.name || [row.first_name, row.last_name].filter(Boolean).join(' ') || null,
    email: row.email || row.google_email || null,
    phone: row.phone || null,
    email_verified: Boolean(row.email_verified_at),
    phone_verified: Boolean(row.phone_verified_at),
    status: accountStatusOf(role, row),
  };
}

// --- Événements de sécurité ---

/// Journalise un événement de sécurité. Ne lève jamais (un échec
/// de journal ne doit pas bloquer l'authentification) et ne
/// contient jamais de secret ni de code.
export async function logSecurityEvent(
  role, accountId, event, metadata = {}, db = null,
) {
  try {
    await (db?.run || run)(
      `INSERT INTO security_events (role, account_id, event, metadata, created_at)
       VALUES ($1, $2, $3, $4::jsonb, $5)`,
      role || null,
      accountId ?? null,
      event,
      JSON.stringify(metadata || {}),
      new Date().toISOString(),
    );
  } catch (err) {
    console.error('[security-events] échec de journalisation :', err.message);
  }
}

// --- Codes génériques (auth_verification_codes) ---

function timingSafeEqualHex(a, b) {
  const bufA = Buffer.from(String(a), 'hex');
  const bufB = Buffer.from(String(b), 'hex');
  return bufA.length === bufB.length && crypto.timingSafeEqual(bufA, bufB);
}

/// Émet un code à 6 chiffres (hash SHA-256 stocké, jamais le code
/// en clair ni dans les journaux). Renvoi 60 s min et 5 codes/heure
/// max par destination + but ; un nouveau code invalide les anciens
/// non utilisés du même compte + but + canal. Renvoie
/// { ok:true, code, id } — le code ne sert qu'à l'envoi immédiat —
/// ou { ok:false, error, retry_after_seconds? }.
async function issueAuthCode({ channel, purpose, role, accountId, destination }) {
  const now = new Date();
  const nowMs = now.getTime();
  const nowIso = now.toISOString();
  const code = String(crypto.randomInt(100000, 1000000));

  // Audit : limites + invalidation + insertion dans UNE transaction
  // verrouillée par canal+but+destination (advisory lock) — pas de
  // contournement concurrent du renvoi 60 s / plafond 5 par heure.
  return transaction(async (db) => {
    await db.run(
      'SELECT pg_advisory_xact_lock(hashtext($1))',
      `auth-code:${channel}:${purpose}:${destination}`,
    );
    const last = await db.get(
      `SELECT created_at FROM auth_verification_codes
       WHERE destination = $1 AND purpose = $2 AND channel = $3
       ORDER BY created_at DESC LIMIT 1`,
      destination,
      purpose,
      channel,
    );
    if (last) {
      const waitMs = RESEND_MIN_MS - (nowMs - new Date(last.created_at).getTime());
      if (waitMs > 0) {
        return {
          ok: false,
          error: 'code_resend_too_soon',
          retry_after_seconds: Math.ceil(waitMs / 1000),
        };
      }
    }
    const oneHourAgo = new Date(nowMs - 60 * 60 * 1000).toISOString();
    const counted = await db.get(
      `SELECT COUNT(*)::int AS n FROM auth_verification_codes
       WHERE destination = $1 AND purpose = $2 AND channel = $3
         AND created_at >= $4`,
      destination,
      purpose,
      channel,
      oneHourAgo,
    );
    if (counted && counted.n >= MAX_CODES_PER_HOUR) {
      return { ok: false, error: 'code_rate_limited' };
    }
    await db.run(
      `UPDATE auth_verification_codes SET used_at = $1
       WHERE purpose = $2 AND channel = $3 AND used_at IS NULL
         AND role IS NOT DISTINCT FROM $4
         AND account_id IS NOT DISTINCT FROM $5`,
      nowIso,
      purpose,
      channel,
      role || null,
      accountId ?? null,
    );
    const result = await db.run(
      `INSERT INTO auth_verification_codes
         (channel, purpose, role, account_id, destination, destination_hash,
          code_hash, expires_at, attempts, used_at, created_at)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 0, NULL, $9)
       RETURNING id`,
      channel,
      purpose,
      role || null,
      accountId ?? null,
      destination,
      hashVerificationCode(destination),
      hashVerificationCode(code),
      new Date(nowMs + CODE_TTL_MS).toISOString(),
      nowIso,
    );
    return { ok: true, code, id: result.rows[0].id };
  });
}

/// Vérifie un code émis par issueAuthCode. Mêmes erreurs que
/// l'ancienne vérification courriel : invalid_code, code_expired,
/// code_too_many_attempts (5 essais max, usage unique).
/// Renvoie { ok:true, destination } ou { ok:false, error }.
async function verifyAuthCode({ channel, purpose, role, accountId, destination, code }) {
  const nowIso = new Date().toISOString();
  const clauses = [
    'purpose = $1',
    'channel = $2',
    'used_at IS NULL',
    'role IS NOT DISTINCT FROM $3',
    'account_id IS NOT DISTINCT FROM $4',
  ];
  const params = [purpose, channel, role || null, accountId ?? null];
  if (destination) {
    params.push(destination);
    clauses.push(`destination = $${params.length}`);
  }
  const row = await get(
    `SELECT * FROM auth_verification_codes
     WHERE ${clauses.join(' AND ')}
     ORDER BY created_at DESC LIMIT 1`,
    ...params,
  );
  if (!row) return { ok: false, error: 'invalid_code' };

  if (row.expires_at <= nowIso) {
    await run(
      'UPDATE auth_verification_codes SET used_at = $1 WHERE id = $2 AND used_at IS NULL',
      nowIso,
      row.id,
    );
    return { ok: false, error: 'code_expired' };
  }

  // Audit : essai réservé atomiquement (voir verification.js).
  const claimed = await run(
    `UPDATE auth_verification_codes SET attempts = attempts + 1
     WHERE id = $1 AND used_at IS NULL AND attempts < $2
     RETURNING attempts`,
    row.id,
    CODE_MAX_ATTEMPTS,
  );
  if (claimed.rows.length === 0) {
    await run(
      'UPDATE auth_verification_codes SET used_at = $1 WHERE id = $2 AND used_at IS NULL',
      nowIso,
      row.id,
    );
    return { ok: false, error: 'code_too_many_attempts' };
  }
  const attempts = claimed.rows[0].attempts;

  const candidate = String(code || '').trim();
  if (
    !/^\d{6}$/.test(candidate) ||
    !matchesVerificationCode(candidate, row.code_hash)
  ) {
    if (attempts >= CODE_MAX_ATTEMPTS) {
      await run(
        'UPDATE auth_verification_codes SET used_at = $1 WHERE id = $2 AND used_at IS NULL',
        nowIso,
        row.id,
      );
      return { ok: false, error: 'code_too_many_attempts' };
    }
    return { ok: false, error: 'invalid_code' };
  }

  const consumed = await run(
    'UPDATE auth_verification_codes SET used_at = $1 WHERE id = $2 AND used_at IS NULL RETURNING id',
    nowIso,
    row.id,
  );
  if (consumed.rows.length === 0) return { ok: false, error: 'invalid_code' };
  return { ok: true, destination: row.destination };
}

/// Décision pure sur l'état d'un code (testable sans base) :
/// mêmes règles que verifyAuthCode/verifyCode — expiré, plafond
/// d'essais, format. Renvoie le code d'erreur ou null si l'essai
/// peut procéder à la comparaison du hash.
export function verificationCodeStateError(row, nowIso = new Date().toISOString()) {
  if (!row) return 'invalid_code';
  if (row.used_at) return 'invalid_code';
  if (row.expires_at <= nowIso) return 'code_expired';
  if ((row.attempts ?? 0) >= CODE_MAX_ATTEMPTS) return 'code_too_many_attempts';
  return null;
}

function codeErrorResponse(res, result) {
  if (result.error === 'code_resend_too_soon') {
    return fail(res, 429, result.error, {
      retry_after_seconds: result.retry_after_seconds,
    });
  }
  if (result.error === 'code_rate_limited' ||
      result.error === 'code_too_many_attempts') {
    return fail(res, 429, result.error);
  }
  if (result.error === 'email_not_configured' ||
      result.error === 'sms_not_configured') {
    return fail(res, 503, result.error);
  }
  if (result.error === 'email_send_failed' ||
      result.error === 'sms_send_failed') {
    return fail(res, 502, result.error);
  }
  return fail(res, 400, result.error);
}

/// Émet et envoie un code par courriel (Brevo, email.js).
/// email_not_configured est détecté AVANT l'émission pour ne pas
/// brûler le délai de renvoi ; un échec d'envoi retire le code.
async function sendEmailCode({ purpose, role, accountId, email }) {
  const settings = await getEmailSettings();
  if (!isEmailConfigured(settings)) {
    return { ok: false, error: 'email_not_configured' };
  }
  const issued = await issueAuthCode({
    channel: 'email',
    purpose,
    role,
    accountId,
    destination: email,
  });
  if (!issued.ok) return issued;
  const mail = buildVerificationCodeEmail({ purpose, code: issued.code });
  try {
    await sendMail({
      settings,
      to: email,
      subject: mail.subject,
      text: mail.text,
      html: mail.html,
    });
  } catch (err) {
    console.error('[auth-v2] échec d’envoi du code courriel :', err.message);
    await run('DELETE FROM auth_verification_codes WHERE id = $1', issued.id);
    return { ok: false, error: 'email_send_failed' };
  }
  return { ok: true };
}

/// Émet et envoie un code par SMS (sms.js). Sans fournisseur
/// configuré : sms_not_configured, aucun code émis, aucun faux SMS.
async function sendPhoneCode({ purpose, role, accountId, phone }) {
  if (!isSmsConfigured()) return { ok: false, error: 'sms_not_configured' };
  const issued = await issueAuthCode({
    channel: 'sms',
    purpose,
    role,
    accountId,
    destination: phone,
  });
  if (!issued.ok) return issued;
  const sent = await sendSms({
    to: phone,
    body: `Soukly : votre code de vérification est ${issued.code}. Valable 10 minutes. Ne le partagez avec personne.`,
  });
  if (!sent.ok) {
    await run('DELETE FROM auth_verification_codes WHERE id = $1', issued.id);
    return { ok: false, error: sent.error || 'sms_send_failed' };
  }
  return { ok: true };
}

/// Notification de sécurité par courriel (meilleur effort : un
/// échec ne bloque jamais l'opération).
function notifySecurityByEmail(email, event) {
  if (!email) return;
  (async () => {
    const settings = await getEmailSettings();
    if (!isEmailConfigured(settings)) return;
    const mail = buildSecurityNotificationEmail({ event });
    await sendMail({
      settings,
      to: email,
      subject: mail.subject,
      text: mail.text,
      html: mail.html,
    });
  })().catch((err) =>
    console.error('[auth-v2] notification de sécurité :', err.message),
  );
}

// --- Jeton de vérification (étapes inscription / connexion en attente) ---

function signVerificationToken(role, accountId) {
  return jwt.sign(
    { purpose: 'verification', role, account_id: accountId },
    JWT_SECRET,
    { expiresIn: '24h' },
  );
}

/// Résout un verification_token → { role, account } ou null.
async function resolveVerificationToken(token) {
  try {
    const payload = jwt.verify(String(token || ''), JWT_SECRET, JWT_VERIFY_OPTIONS);
    if (payload.purpose !== 'verification' ||
        !AUTH_ROLES.includes(payload.role)) {
      return null;
    }
    const account = await loadAccount(payload.role, payload.account_id);
    if (!account) return null;
    return { role: payload.role, account };
  } catch {
    return null;
  }
}

/// Après une vérification réussie : active le client quand les
/// deux vérifications sont faites (commerce/livreur gardent leur
/// statut d'approbation séparé). Renvoie la ligne à jour.
async function refreshActivation(role, account) {
  if (
    role === 'client' &&
    isDoubleVerified(account) &&
    account.account_status === 'pending_verification'
  ) {
    const result = await run(
      `UPDATE customers SET account_status = 'active'
       WHERE id = $1 RETURNING *`,
      account.id,
    );
    return result.rows[0];
  }
  return account;
}

function verificationState(role, account) {
  const needs = accountNeeds(account);
  return {
    ok: true,
    role,
    account_id: account.id,
    needs,
    activated: needs.length === 0,
    email_verified: Boolean(account.email_verified_at),
    phone_verified: Boolean(account.phone_verified_at),
    status: accountStatusOf(role, account),
    sms_available: isSmsConfigured(),
  };
}

// --- Routes inscription + double vérification ---

export const authV2Router = Router();

// POST /api/auth/v2/register — crée le compte EN ATTENTE de double
// vérification, envoie le code courriel, renvoie le
// verification_token pour les étapes suivantes. Commerce :
// statut en_attente (approbation admin en plus) ; livreur : idem.
// Commission commerce par défaut 12 % (défaut de la table).
authV2Router.post('/auth/v2/register', rateLimit({ max: 20 }), async (req, res) => {
  const { error, fields } = validateV2Registration(req.body);
  if (error) return fail(res, 400, error);

  const duplicate = await duplicateError(fields.role, fields);
  if (duplicate) return fail(res, 409, duplicate);

  // Courriel non configuré : on refuse AVANT de créer le compte
  // pour ne pas laisser un compte orphelin impossible à vérifier.
  const settings = await getEmailSettings();
  if (!isEmailConfigured(settings)) {
    return fail(res, 503, 'email_not_configured');
  }

  const now = new Date().toISOString();
  const passwordHash = await hashPassword(fields.password);
  let account;
  try {
    if (fields.role === 'client') {
      const result = await run(
        `INSERT INTO customers
           (name, first_name, last_name, phone, email, password_hash,
            auth_provider, created_at, language, terms_accepted_at,
            account_status)
         VALUES ($1, $2, $3, $4, $5, $6, 'password', $7, $8, $7,
                 'pending_verification')
         RETURNING *`,
        fields.name,
        fields.first_name,
        fields.last_name,
        fields.phone,
        fields.email,
        passwordHash,
        now,
        fields.language,
      );
      account = result.rows[0];
    } else if (fields.role === 'merchant') {
      const result = await run(
        `INSERT INTO merchants
           (name, type, types, description, address, city,
            postal_code, country, latitude, longitude, phone,
            email, password_hash, responsible_name, language,
            terms_accepted_at, created_at, updated_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11,
                 $12, $13, $14, $15, $16, $16, $16)
         RETURNING *`,
        fields.merchant.name,
        fields.merchant.type,
        fields.merchant.types,
        fields.merchant.description,
        fields.merchant.address,
        fields.merchant.city,
        fields.merchant.postal_code,
        fields.merchant.country,
        fields.merchant.latitude,
        fields.merchant.longitude,
        fields.phone,
        fields.email,
        passwordHash,
        fields.name,
        fields.language,
        now,
      );
      account = result.rows[0];
    } else {
      const result = await run(
        `INSERT INTO couriers
           (name, first_name, last_name, email, phone, password_hash,
            date_of_birth, address, city, postal_code, country,
            latitude, longitude, vehicle_type, license_number,
            insurance_number, status, language, terms_accepted_at,
            created_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11,
                 $12, $13, $14, $15, $16, 'en_attente', $17, $18, $18)
         RETURNING *`,
        fields.name,
        fields.first_name,
        fields.last_name,
        fields.email,
        fields.phone,
        passwordHash,
        fields.courier.date_of_birth,
        fields.courier.address,
        fields.courier.city,
        fields.courier.postal_code,
        fields.courier.country,
        fields.courier.latitude,
        fields.courier.longitude,
        fields.courier.vehicle_type,
        fields.courier.license_number,
        fields.courier.insurance_number,
        fields.language,
        now,
      );
      account = result.rows[0];
    }
  } catch (err) {
    // Course entre le contrôle de doublon et l'insertion.
    if (err.code === '23505') {
      const detail = String(err.detail || err.constraint || '');
      return fail(
        res,
        409,
        detail.includes('phone')
          ? 'phone_already_registered'
          : 'email_already_registered',
      );
    }
    throw err;
  }

  await logSecurityEvent(fields.role, account.id, 'register');
  // Identité unique (v28) : rattacher le nouveau compte dès sa
  // création (best effort — l'inscription ne doit jamais échouer
  // à cause du rattachement, refait à la première session).
  try {
    await linkAccountToIdentity(fields.role, account.id, 'register');
  } catch (err) {
    console.error('[identity] rattachement inscription :', err.message);
  }
  const sent = await sendEmailCode({
    purpose: 'register',
    role: fields.role,
    accountId: account.id,
    email: fields.email,
  });
  return res.status(201).json({
    ok: true,
    role: fields.role,
    account_id: account.id,
    email_masked: maskEmail(fields.email),
    phone_masked: maskPhone(fields.phone),
    verification_token: signVerificationToken(fields.role, account.id),
    needs: ['email', 'phone'],
    sms_available: isSmsConfigured(),
    email_code_sent: sent.ok,
    ...(sent.ok ? {} : { email_error: sent.error }),
    status: accountStatusOf(fields.role, account),
  });
});

// Étapes de vérification : le verification_token identifie le
// compte en attente (24 h ; la connexion en réémet un au besoin).
async function verificationContext(req, res) {
  const resolved = await resolveVerificationToken(req.body?.verification_token);
  if (!resolved) {
    fail(res, 401, 'verification_token_invalid');
    return null;
  }
  if (isSuspended(resolved.role, resolved.account)) {
    fail(res, 403, 'account_suspended');
    return null;
  }
  return resolved;
}

// POST /api/auth/v2/verify-email { verification_token, code }
authV2Router.post('/auth/v2/verify-email', rateLimit({ max: 30 }), async (req, res) => {
  const ctx = await verificationContext(req, res);
  if (!ctx) return;
  const { role, account } = ctx;
  if (account.email_verified_at) {
    return res.json(verificationState(role, account));
  }
  const verified = await verifyAuthCode({
    channel: 'email',
    purpose: 'register',
    role,
    accountId: account.id,
    destination: account.email,
    code: req.body?.code,
  });
  if (!verified.ok) return codeErrorResponse(res, verified);
  const table = ROLE_TABLES[role];
  const result = await run(
    `UPDATE ${table} SET email_verified_at = $1 WHERE id = $2 RETURNING *`,
    new Date().toISOString(),
    account.id,
  );
  await logSecurityEvent(role, account.id, 'email_verified');
  // S01/S02 : courriel prouvé -> rattachement à l'identité de ce
  // courriel (ou libération si elle était non prouvée) + synchro.
  try {
    await linkAccountToIdentity(role, account.id, 'email_verified');
  } catch (err) {
    console.error('[identity] rattachement après vérification :', err.message);
  }
  const updated = await refreshActivation(role, result.rows[0]);
  return res.json(verificationState(role, updated));
});

// POST /api/auth/v2/resend-email { verification_token }
authV2Router.post('/auth/v2/resend-email', rateLimit({ max: 20 }), async (req, res) => {
  const ctx = await verificationContext(req, res);
  if (!ctx) return;
  const { role, account } = ctx;
  if (account.email_verified_at) {
    return res.json({ ...verificationState(role, account), code_sent: false });
  }
  const sent = await sendEmailCode({
    purpose: 'register',
    role,
    accountId: account.id,
    email: account.email,
  });
  if (!sent.ok) return codeErrorResponse(res, sent);
  return res.json({
    ...verificationState(role, account),
    code_sent: true,
    email_masked: maskEmail(account.email),
  });
});

// POST /api/auth/v2/send-phone-code { verification_token } —
// 503 sms_not_configured tant qu'aucun fournisseur SMS n'est
// configuré (aucun faux code).
authV2Router.post('/auth/v2/send-phone-code', rateLimit({ max: 20 }), async (req, res) => {
  const ctx = await verificationContext(req, res);
  if (!ctx) return;
  const { role, account } = ctx;
  if (account.phone_verified_at) {
    return res.json({ ...verificationState(role, account), code_sent: false });
  }
  const sent = await sendPhoneCode({
    purpose: 'register',
    role,
    accountId: account.id,
    phone: account.phone,
  });
  if (!sent.ok) return codeErrorResponse(res, sent);
  return res.json({
    ...verificationState(role, account),
    code_sent: true,
    phone_masked: maskPhone(account.phone),
  });
});

// POST /api/auth/v2/verify-phone { verification_token, code }
authV2Router.post('/auth/v2/verify-phone', rateLimit({ max: 30 }), async (req, res) => {
  const ctx = await verificationContext(req, res);
  if (!ctx) return;
  const { role, account } = ctx;
  if (account.phone_verified_at) {
    return res.json(verificationState(role, account));
  }
  const verified = await verifyAuthCode({
    channel: 'sms',
    purpose: 'register',
    role,
    accountId: account.id,
    destination: account.phone,
    code: req.body?.code,
  });
  if (!verified.ok) return codeErrorResponse(res, verified);
  const table = ROLE_TABLES[role];
  const result = await run(
    `UPDATE ${table} SET phone_verified_at = $1 WHERE id = $2 RETURNING *`,
    new Date().toISOString(),
    account.id,
  );
  await logSecurityEvent(role, account.id, 'phone_verified');
  const fresh = await loadAccount(role, account.id);
  await syncVerifiedContactToIdentity(role, fresh);
  const updated = await refreshActivation(role, result.rows[0]);
  return res.json(verificationState(role, updated));
});

// POST /api/auth/v2/change-phone { verification_token, phone } —
// corriger le numéro AVANT validation (après validation, passer
// par le profil : /auth/me/change-phone). N'envoie pas de code :
// l'appli enchaîne avec send-phone-code.
authV2Router.post('/auth/v2/change-phone', rateLimit({ max: 20 }), async (req, res) => {
  const ctx = await verificationContext(req, res);
  if (!ctx) return;
  const { role, account } = ctx;
  if (account.phone_verified_at) {
    return fail(res, 400, 'phone_already_verified', {
      message: 'Ce numéro est déjà vérifié.',
    });
  }
  const phone = normalizePhoneDigits(req.body?.phone);
  if (!isValidPhone(phone)) return fail(res, 400, 'phone_invalid');
  const duplicate = await duplicateError(role, { phone }, account.id);
  if (duplicate) return fail(res, 409, duplicate);
  const table = ROLE_TABLES[role];
  try {
    await run(`UPDATE ${table} SET phone = $1 WHERE id = $2`, phone, account.id);
  } catch (err) {
    if (err.code === '23505') return fail(res, 409, 'phone_already_registered');
    throw err;
  }
  // Les codes SMS émis pour l'ancien numéro ne valent plus rien.
  await run(
    `UPDATE auth_verification_codes SET used_at = $1
     WHERE role = $2 AND account_id = $3 AND channel = 'sms'
       AND used_at IS NULL`,
    new Date().toISOString(),
    role,
    account.id,
  );
  return res.json({
    ok: true,
    role,
    account_id: account.id,
    phone_masked: maskPhone(phone),
    needs: accountNeeds(account),
    sms_available: isSmsConfigured(),
  });
});

// --- Connexion v2 ---

function signRoleToken(role, account, rememberMe) {
  const expiresIn = rememberMe ? '30d' : '1d';
  if (role === 'client') return signToken(account, expiresIn);
  if (role === 'merchant') return signMerchantToken(account, expiresIn);
  return signCourierToken(account, expiresIn);
}

// POST /api/auth/v2/login { role, email, password, remember_me }
// Erreur générique si courriel/mot de passe faux ; compte en
// attente de vérification = 403 + verification_token + needs ;
// commerce/livreur non approuvé = 403 dédié ; suspendu = 403.
authV2Router.post('/auth/v2/login', rateLimit({ max: 30 }), async (req, res) => {
  const role = String(req.body?.role || '').trim();
  if (!AUTH_ROLES.includes(role)) return fail(res, 400, 'role_invalid');
  const email = normalizeEmail(req.body?.email);
  const password = String(req.body?.password || '');
  const blockKey = `${role}:${email}`;
  if (await isLoginBlocked(blockKey)) return fail(res, 429, 'too_many_attempts');

  const account = await findAccountByEmail(role, email);
  if (
    !account ||
    !account.password_hash ||
    !(await verifyPassword(password, account.password_hash))
  ) {
    await recordLoginFailure(blockKey);
    await logSecurityEvent(role, account?.id ?? null, 'login_failed');
    return fail(res, 401, 'invalid_credentials');
  }
  await resetLoginFailures(blockKey);

  if (isSuspended(role, account)) {
    await logSecurityEvent(role, account.id, 'login_failed', {
      reason: 'suspended',
    });
    return fail(res, 403, 'account_suspended');
  }

  const needs = accountNeeds(account);
  if (needs.length > 0) {
    return fail(res, 403, 'account_pending_verification', {
      role,
      account_id: account.id,
      verification_token: signVerificationToken(role, account.id),
      needs,
      email_masked: maskEmail(account.email || account.google_email || email),
      phone_masked: maskPhone(account.phone),
      sms_available: isSmsConfigured(),
      status: accountStatusOf(role, account),
    });
  }

  if (role === 'merchant' && account.status !== 'approuve') {
    return fail(
      res,
      403,
      account.status === 'refuse'
        ? 'merchant_refused'
        : 'merchant_pending_approval',
      { role, account_id: account.id, status: account.status },
    );
  }
  if (role === 'courier' && (account.status || 'approuve') !== 'approuve') {
    return fail(
      res,
      403,
      account.status === 'refuse'
        ? 'courier_refused'
        : 'courier_pending_approval',
      { role, account_id: account.id, status: account.status },
    );
  }

  // Auto-réparation : double vérification complète mais statut
  // client resté en attente (ne devrait pas arriver).
  const ready = await refreshActivation(role, account);
  await logSecurityEvent(role, ready.id, 'login_success');
  // Identité unique (v28) : rattachement à la volée pour les
  // comptes créés avant la migration (best effort).
  try {
    await linkAccountToIdentity(role, ready.id, 'login');
  } catch (err) {
    console.error('[identity] rattachement connexion :', err.message);
  }
  return res.json({
    ok: true,
    role,
    token: signRoleToken(role, ready, req.body?.remember_me === true),
    account: accountSummary(role, ready),
  });
});

// --- Admin : courriel + mot de passe + MFA courriel ---
// Configuration : ADMIN_EMAIL + ADMIN_PASSWORD_HASH (bcrypt) en
// variables d'environnement, ou réglage `admin_auth`
// { email, password_hash } en base. Aucun endpoint de création
// d'admin : personne ne peut s'attribuer le rôle.

async function adminAuthConfig() {
  const envEmail = normalizeEmail(process.env.ADMIN_EMAIL);
  const envHash = String(process.env.ADMIN_PASSWORD_HASH || '').trim();
  if (envEmail && envHash) return { email: envEmail, password_hash: envHash };
  const stored = await getSetting('admin_auth');
  const storedEmail = normalizeEmail(stored?.email);
  const storedHash = String(stored?.password_hash || '').trim();
  if (storedEmail && storedHash) {
    return { email: storedEmail, password_hash: storedHash };
  }
  return null;
}

export { adminEnvConfigured };

// POST /api/auth/v2/admin/login { email, password } — mot de passe
// bon = code MFA envoyé à ADMIN_EMAIL, pas encore de jeton.
authV2Router.post('/auth/v2/admin/login', rateLimit({ max: 20 }), async (req, res) => {
  const config = await adminAuthConfig();
  if (!config) return fail(res, 503, 'admin_not_configured');
  const email = normalizeEmail(req.body?.email);
  const password = String(req.body?.password || '');
  const blockKey = `admin:${email}`;
  if (await isLoginBlocked(blockKey)) return fail(res, 429, 'too_many_attempts');
  if (email !== config.email ||
      !(await verifyPassword(password, config.password_hash))) {
    await recordLoginFailure(blockKey);
    await logSecurityEvent('admin', null, 'admin_login_failed');
    return fail(res, 401, 'invalid_credentials');
  }
  await resetLoginFailures(blockKey);
  const sent = await sendEmailCode({
    purpose: 'admin_mfa',
    role: 'admin',
    accountId: null,
    email: config.email,
  });
  if (!sent.ok) return codeErrorResponse(res, sent);
  await logSecurityEvent('admin', null, 'admin_mfa_sent');
  return res.json({
    ok: true,
    role: 'admin',
    needs_mfa: true,
    verification_token: jwt.sign(
      { purpose: 'admin_mfa', email: config.email },
      JWT_SECRET,
      { expiresIn: '15m' },
    ),
    email_masked: maskEmail(config.email),
  });
});

// POST /api/auth/v2/admin/verify { verification_token, code } —
// code MFA bon = jeton JWT admin 12 h (accepté par requireAdmin
// en plus de l'ancien ADMIN_TOKEN).
authV2Router.post('/auth/v2/admin/verify', rateLimit({ max: 30 }), async (req, res) => {
  let payload;
  try {
    payload = jwt.verify(String(req.body?.verification_token || ''), JWT_SECRET, JWT_VERIFY_OPTIONS);
  } catch {
    return fail(res, 401, 'verification_token_invalid');
  }
  if (payload.purpose !== 'admin_mfa' || !payload.email) {
    return fail(res, 401, 'verification_token_invalid');
  }
  const verified = await verifyAuthCode({
    channel: 'email',
    purpose: 'admin_mfa',
    role: 'admin',
    accountId: null,
    destination: payload.email,
    code: req.body?.code,
  });
  if (!verified.ok) return codeErrorResponse(res, verified);
  await logSecurityEvent('admin', null, 'admin_login_success');
  const asv = await adminSessionVersion();
  return res.json({
    ok: true,
    role: 'admin',
    token: jwt.sign(
      { role: 'admin', email: payload.email, asv },
      JWT_SECRET,
      { expiresIn: '12h' },
    ),
    account: { email: payload.email, status: 'active' },
  });
});

// --- Mot de passe oublié ---

/// Résultat journalisable d'une demande de réinitialisation :
/// catégorie seulement, jamais le code ni l'adresse de destination.
/// La réponse HTTP reste générique (anti-énumération), mais un
/// échec Brevo/configuration/limite ne doit plus être silencieux
/// côté serveur — sinon l'utilisateur attend un code qui n'est
/// jamais parti et personne ne peut diagnostiquer.
export function passwordResetOutcomeMetadata(result) {
  if (result?.ok) return { outcome: 'sent' };
  return {
    outcome: 'failed',
    error: String(result?.error || 'internal_error'),
  };
}

// POST /api/auth/v2/forgot-password { role, email } — réponse
// générique toujours (on ne révèle jamais si le compte existe) ;
// code courriel `reset` seulement si le compte existe. Les anciens
// comptes livreurs créés par l'admin avec un nom d'utilisateur
// seulement ont `email = NULL` : aucun code ne peut partir tant
// qu'un courriel n'est pas attaché au compte (PATCH admin).
authV2Router.post('/auth/v2/forgot-password', rateLimit({ max: 20 }), async (req, res) => {
  const role = String(req.body?.role || '').trim();
  if (!AUTH_ROLES.includes(role)) return fail(res, 400, 'role_invalid');
  const email = normalizeEmail(req.body?.email);
  const account = isValidEmail(email)
    ? await findAccountByEmail(role, email)
    : null;
  if (account && !isSuspended(role, account)) {
    // Destination = courriel du compte (pas celui saisi, au cas où
    // l'identifiant Google diffère).
    const destination = account.email || account.google_email || email;
    let result;
    try {
      result = await sendEmailCode({
        purpose: 'reset',
        role,
        accountId: account.id,
        email: destination,
      });
    } catch {
      result = { ok: false, error: 'internal_error' };
    }
    const metadata = passwordResetOutcomeMetadata(result);
    if (metadata.outcome === 'failed') {
      console.error(
        '[auth-v2] code de réinitialisation non envoyé :',
        metadata.error,
      );
    }
    await logSecurityEvent(
      role,
      account.id,
      'password_reset_requested',
      metadata,
    );
  }
  return res.json({
    ok: true,
    message:
      'Si un compte existe avec ce courriel, un code de réinitialisation a été envoyé.',
  });
});

// POST /api/auth/v2/reset-password
// { role, email, code, password, password_confirmation } —
// nouveau mot de passe 12+, toutes les sessions invalidées
// (session_version++), notification de sécurité par courriel.
authV2Router.post('/auth/v2/reset-password', rateLimit({ max: 30 }), async (req, res) => {
  const role = String(req.body?.role || '').trim();
  if (!AUTH_ROLES.includes(role)) return fail(res, 400, 'role_invalid');
  const email = normalizeEmail(req.body?.email);
  const password = String(req.body?.password || '');
  const pwError = newPasswordError(password, PASSWORD_MIN_LENGTH);
  if (pwError) return fail(res, 400, pwError);
  if (String(req.body?.password_confirmation || '') !== password) {
    return fail(res, 400, 'password_confirmation_mismatch');
  }
  const account = await findAccountByEmail(role, email);
  if (!account) return fail(res, 400, 'invalid_code');
  const destination = account.email || account.google_email || email;
  const verified = await verifyAuthCode({
    channel: 'email',
    purpose: 'reset',
    role,
    accountId: account.id,
    destination,
    code: req.body?.code,
  });
  if (!verified.ok) return codeErrorResponse(res, verified);
  const newHash = await hashPassword(password);
  // S01/S02 : le code courriel prouve le courriel ; mot de passe
  // canonique unique, toutes sessions révoquées, rattachement
  // prouvé à l'identité de ce courriel.
  await run(
    `UPDATE ${ROLE_TABLES[role]}
     SET email_verified_at = COALESCE(email_verified_at, $1)
     WHERE id = $2`,
    new Date().toISOString(),
    account.id,
  );
  await setCanonicalPassword(role, account.id, newHash);
  try {
    await linkAccountToIdentity(role, account.id, 'password_reset');
  } catch (err) {
    console.error('[identity] rattachement après reset :', err.message);
  }
  await logSecurityEvent(role, account.id, 'password_reset');
  notifySecurityByEmail(destination, 'password_reset');
  return res.json({ ok: true });
});

// --- Profil client authentifié (JWT client) ---

// GET /api/auth/me/export — export des données personnelles du
// client connecté (I02) : profil, commandes, avis, tickets.
authV2Router.get('/auth/me/export', requireAuth, async (req, res) => {
  const data = await exportCustomerData(req.customer.id);
  if (!data) return fail(res, 404, 'account_not_found');
  res.setHeader('Cache-Control', 'no-store');
  return res.json({ ok: true, export: data });
});

// DELETE /api/auth/me — suppression du compte : anonymisation
// complète (I02, voir privacy-actions.js : identité, PII des
// commandes, avis/messages/tickets, jetons, OAuth), sessions
// invalidées. Refusée pendant des commandes actives (409).
authV2Router.delete('/auth/me', requireAuth, async (req, res) => {
  const id = req.customer.id;
  const active = await countActiveCustomerOrders(id);
  if (active > 0) {
    return fail(res, 409, 'active_orders_exist', {
      active_orders: active,
    });
  }
  await transaction((db) => anonymizeCustomerData(db, id));
  await logSecurityEvent('client', id, 'account_deleted');
  return res.json({ ok: true, deleted: true });
});

// POST /api/auth/logout-all — déconnecter partout : invalide tous
// les jetons émis jusqu'ici, y compris celui-ci.
authV2Router.post('/auth/logout-all', requireAuth, async (req, res) => {
  // S02 : identité + tous les rôles rattachés, pas seulement client.
  if (req.customer.user_id) {
    await revokeAllLinkedSessions(req.customer.user_id);
  } else {
    await run(
      'UPDATE customers SET session_version = session_version + 1 WHERE id = $1',
      req.customer.id,
    );
  }
  await logSecurityEvent('client', req.customer.id, 'logout_all');
  return res.json({ ok: true });
});

// POST /api/auth/me/change-email { email } — code envoyé à la
// NOUVELLE adresse ; l'ancienne reste active tant que le code
// n'est pas confirmé.
authV2Router.post('/auth/me/change-email', requireAuth, async (req, res) => {
  const email = normalizeEmail(req.body?.email);
  if (!isValidEmail(email)) return fail(res, 400, 'email_invalid');
  const duplicate = await duplicateError('client', { email }, req.customer.id);
  if (duplicate) return fail(res, 409, duplicate);
  const sent = await sendEmailCode({
    purpose: 'change_email',
    role: 'client',
    accountId: req.customer.id,
    email,
  });
  if (!sent.ok) return codeErrorResponse(res, sent);
  return res.json({ ok: true, code_sent: true, email_masked: maskEmail(email) });
});

// POST /api/auth/me/change-email/verify { code }
authV2Router.post('/auth/me/change-email/verify', requireAuth, async (req, res) => {
  const verified = await verifyAuthCode({
    channel: 'email',
    purpose: 'change_email',
    role: 'client',
    accountId: req.customer.id,
    code: req.body?.code,
  });
  if (!verified.ok) return codeErrorResponse(res, verified);
  const duplicate = await duplicateError(
    'client',
    { email: verified.destination },
    req.customer.id,
  );
  if (duplicate) return fail(res, 409, duplicate);
  const oldEmail = req.customer.email || req.customer.google_email;
  let result;
  try {
    const updated = await applyVerifiedContactChange(
      'client', req.customer, 'email', verified.destination,
    );
    result = { rows: [updated] };
  } catch (err) {
    if (err.code === '23505') return fail(res, 409, 'email_already_registered');
    throw err;
  }
  await logSecurityEvent('client', req.customer.id, 'email_changed');
  notifySecurityByEmail(oldEmail, 'email_changed');
  return res.json({ ok: true, customer: publicCustomer(result.rows[0]) });
});

// POST /api/auth/me/change-phone { phone } — code SMS au NOUVEAU
// numéro ; 503 sms_not_configured sans fournisseur SMS.
authV2Router.post('/auth/me/change-phone', requireAuth, async (req, res) => {
  const phone = normalizePhoneDigits(req.body?.phone);
  if (!isValidPhone(phone)) return fail(res, 400, 'phone_invalid');
  const duplicate = await duplicateError('client', { phone }, req.customer.id);
  if (duplicate) return fail(res, 409, duplicate);
  if (!isSmsConfigured()) {
    return fail(res, 503, 'sms_not_configured', {
      message: 'La vérification par SMS arrive bientôt.',
    });
  }
  const sent = await sendPhoneCode({
    purpose: 'change_phone',
    role: 'client',
    accountId: req.customer.id,
    phone,
  });
  if (!sent.ok) return codeErrorResponse(res, sent);
  return res.json({ ok: true, code_sent: true, phone_masked: maskPhone(phone) });
});

// POST /api/auth/me/change-phone/verify { code }
authV2Router.post('/auth/me/change-phone/verify', requireAuth, async (req, res) => {
  const verified = await verifyAuthCode({
    channel: 'sms',
    purpose: 'change_phone',
    role: 'client',
    accountId: req.customer.id,
    code: req.body?.code,
  });
  if (!verified.ok) return codeErrorResponse(res, verified);
  const duplicate = await duplicateError(
    'client',
    { phone: verified.destination },
    req.customer.id,
  );
  if (duplicate) return fail(res, 409, duplicate);
  let result;
  try {
    const updated = await applyVerifiedContactChange(
      'client', req.customer, 'phone', verified.destination,
    );
    result = { rows: [updated] };
  } catch (err) {
    if (err.code === '23505') return fail(res, 409, 'phone_already_registered');
    throw err;
  }
  await logSecurityEvent('client', req.customer.id, 'phone_changed');
  notifySecurityByEmail(
    req.customer.email || req.customer.google_email,
    'phone_changed',
  );
  return res.json({ ok: true, customer: publicCustomer(result.rows[0]) });
});

// --- Admin : comptes + événements de sécurité ---
// Monté sous /api/admin (requireAdmin : ADMIN_TOKEN historique ou
// JWT admin MFA).

export const adminAccountsRouter = Router();
adminAccountsRouter.use(requireAdmin);

function adminAccountSummary(role, row) {
  const base = {
    role,
    id: row.id,
    name: row.name || [row.first_name, row.last_name].filter(Boolean).join(' ') || null,
    email: row.email || row.google_email || null,
    phone: row.phone || null,
    status: accountStatusOf(role, row),
    email_verified: Boolean(row.email_verified_at),
    phone_verified: Boolean(row.phone_verified_at),
    created_at: row.created_at || null,
  };
  if (role === 'merchant') {
    const { profile_complete, missing_fields } = merchantProfileStatus(row);
    return {
      ...base,
      type: merchantTypesOf(row)[0],
      types: merchantTypesOf(row),
      city: row.city,
      halal_verified: row.halal_verified === true,
      commission_pct: Number(row.commission_pct),
      profile_complete,
      missing_fields,
      suspended: Boolean(row.suspended_at),
    };
  }
  if (role === 'courier') {
    return {
      ...base,
      username: row.username || null,
      vehicle_type: row.vehicle_type || null,
      vehicle_ownership: row.vehicle_ownership || 'personnel',
    };
  }
  return { ...base, username: row.username || null, language: row.language || null };
}

// GET /api/admin/accounts?role=client|merchant|courier — tous les
// comptes avec statuts de vérification (500 max par rôle).
adminAccountsRouter.get('/accounts', async (req, res) => {
  const roleFilter = String(req.query.role || '').trim();
  if (roleFilter && !AUTH_ROLES.includes(roleFilter)) {
    return fail(res, 400, 'role_invalid');
  }
  const roles = roleFilter ? [roleFilter] : AUTH_ROLES;
  const accounts = [];
  for (const role of roles) {
    const rows = await all(
      `SELECT * FROM ${ROLE_TABLES[role]} ORDER BY created_at DESC, id DESC LIMIT 500`,
    );
    for (const row of rows) accounts.push(adminAccountSummary(role, row));
  }
  return res.json({ ok: true, accounts });
});

// PATCH /api/admin/accounts/:role/:id { suspended } ou { status }
// — suspendre/réactiver (invalide les sessions) et approuver /
// refuser commerce et livreur.
adminAccountsRouter.patch('/accounts/:role/:id', async (req, res) => {
  const role = String(req.params.role || '').trim();
  const id = Number(req.params.id);
  if (!AUTH_ROLES.includes(role)) return fail(res, 400, 'role_invalid');
  if (!Number.isInteger(id) || id <= 0) {
    return fail(res, 404, 'account_not_found', { message: 'Compte introuvable.' });
  }
  const account = await loadAccount(role, id);
  if (!account) {
    return fail(res, 404, 'account_not_found', { message: 'Compte introuvable.' });
  }

  const hasSuspended = typeof req.body?.suspended === 'boolean';
  const status = req.body?.status === undefined
    ? null
    : String(req.body.status).trim();
  if (!hasSuspended && !status) return fail(res, 400, 'nothing_to_update');

  const now = new Date().toISOString();
  let updated = account;
  let event = null;

  if (role === 'client') {
    let nextStatus = null;
    if (status) {
      if (!['active', 'suspended'].includes(status)) {
        return fail(res, 400, 'status_invalid');
      }
      nextStatus = status;
    } else if (req.body.suspended) {
      nextStatus = 'suspended';
    } else {
      nextStatus = isDoubleVerified(account) ? 'active' : 'pending_verification';
    }
    const suspending = nextStatus === 'suspended';
    const result = await run(
      `UPDATE customers SET account_status = $1,
         session_version = session_version + $2
       WHERE id = $3 RETURNING *`,
      nextStatus,
      1,
      id,
    );
    updated = result.rows[0];
    event = suspending ? 'account_suspended' : 'account_reactivated';
  } else if (role === 'merchant') {
    if (status && !['en_attente', 'approuve', 'refuse'].includes(status)) {
      return fail(res, 400, 'status_invalid');
    }
    const suspending = hasSuspended ? req.body.suspended : null;
    event = suspending
      ? 'account_suspended'
      : suspending === false
        ? 'account_reactivated'
        : 'status_changed';
    // NOTIF-02 : décision + journal + outbox, même transaction.
    updated = await transaction(async (db) => {
      const result = await db.run(
        `UPDATE merchants SET
           status = COALESCE($1, status),
           suspended_at = CASE WHEN $2::boolean IS NULL THEN suspended_at
                               WHEN $2 THEN $3 ELSE NULL END,
           session_version = session_version + $4,
           updated_at = $3
         WHERE id = $5 RETURNING *`,
        status,
        suspending,
        now,
        1,
        id,
      );
      await logSecurityEvent(
        role, id, event, status ? { status } : {}, db);
      if (status && status !== account.status) {
        await queueAccountDecision(db, 'merchant', id, status);
      }
      return result.rows[0];
    });
    return res.json({
      ok: true,
      account: adminAccountSummary(role, updated),
      merchant: adminMerchant(updated),
    });
  } else {
    // Livreur : suspended = statut suspendu ; réactivation =
    // approuvé. status : en_attente | approuve | refuse | suspendu.
    let nextStatus = status;
    if (nextStatus &&
        !['en_attente', 'approuve', 'refuse', 'suspendu'].includes(nextStatus)) {
      return fail(res, 400, 'status_invalid');
    }
    if (!nextStatus) nextStatus = req.body.suspended ? 'suspendu' : 'approuve';
    const suspending = nextStatus === 'suspendu';
    event = suspending
      ? 'account_suspended'
      : nextStatus === 'approuve'
        ? 'account_reactivated'
        : 'status_changed';
    // NOTIF-02 : décision + journal + outbox, même transaction.
    updated = await transaction(async (db) => {
      const result = await db.run(
        `UPDATE couriers SET status = $1,
           session_version = session_version + $2
         WHERE id = $3 RETURNING *`,
        nextStatus,
        1,
        id,
      );
      await logSecurityEvent(role, id, event, { status: nextStatus }, db);
      if (nextStatus !== (account.status || 'approuve')) {
        await queueAccountDecision(db, 'courier', id, nextStatus);
      }
      return result.rows[0];
    });
    return res.json({
      ok: true,
      account: adminAccountSummary(role, updated),
      courier: publicCourier(updated),
    });
  }

  await logSecurityEvent(role, id, event);
  return res.json({ ok: true, account: adminAccountSummary(role, updated) });
});

// GET /api/admin/security-events?limit=100&role=&account_id= —
// derniers événements de sécurité (jamais de secret ni de code).
adminAccountsRouter.get('/security-events', async (req, res) => {
  const limitRaw = Number(req.query.limit || 100);
  const limit = Number.isInteger(limitRaw)
    ? Math.min(Math.max(limitRaw, 1), 500)
    : 100;
  const role = String(req.query.role || '').trim();
  const accountId = Number(req.query.account_id);
  const clauses = [];
  const params = [];
  if (role) {
    params.push(role);
    clauses.push(`role = $${params.length}`);
  }
  if (Number.isInteger(accountId) && accountId > 0) {
    params.push(accountId);
    clauses.push(`account_id = $${params.length}`);
  }
  params.push(limit);
  const rows = await all(
    `SELECT id, role, account_id, event, metadata, created_at
     FROM security_events
     ${clauses.length ? `WHERE ${clauses.join(' AND ')}` : ''}
     ORDER BY id DESC LIMIT $${params.length}`,
    ...params,
  );
  return res.json({ ok: true, events: rows });
});
