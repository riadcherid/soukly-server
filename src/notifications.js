// Notifications push — Firebase Cloud Messaging (FCM), API HTTP v1
// (v0.7.7).
//
// Le serveur envoie les notifications, l'appli les reçoit (avec son)
// quand elle est ouverte, en arrière-plan ou fermée. L'envoi ne doit
// JAMAIS faire échouer l'action principale (créer une commande,
// changer un statut...) : chaque fonction de notification attrape ses
// erreurs et journalise seulement.
//
// Configuration : la clé du compte de service Firebase est lue dans
// la variable d'environnement FIREBASE_SERVICE_ACCOUNT_JSON (le JSON
// complet, en une ligne — jamais en dur, jamais dans le dépôt).
// Sans elle, les notifications sont désactivées et les déclencheurs
// renvoient { sent: false, reason: 'fcm_not_configured' }.
// Voir server/NOTIFICATIONS_FIREBASE.md pour la créer.
//
// Échange du jeton d'accès : JWT RS256 signé avec la clé privée du
// compte de service, échangé contre un access_token OAuth2
// (valable 1 h, mis en cache jusqu'à 5 min avant expiration).
// Aucune dépendance npm ajoutée : fetch natif + node:crypto.
import { Router } from 'express';
import crypto from 'node:crypto';
import jwt from 'jsonwebtoken';
import { requireAdmin } from './admin.js';
import { JWT_SECRET, JWT_VERIFY_OPTIONS, redactForLog, safeEqual } from './security.js';
import { sessionVersionMatches } from './verification.js';
import { all, get, run } from './db.js';

const FCM_SCOPE = 'https://www.googleapis.com/auth/firebase.messaging';
const TOKEN_URL = 'https://oauth2.googleapis.com/token';
const ADMIN_TOKEN = process.env.ADMIN_TOKEN || '';

// Canal de notification Android (créé côté appli au démarrage) :
// importance haute + son par défaut.
const ANDROID_CHANNEL_ID = 'soukly_commandes';

// Son de notification (v0.7.10) : un canal Android ne peut pas
// changer de son une fois créé sur le téléphone — il faut donc un
// canal distinct par son, créé côté appli au démarrage. Le son est
// choisi dans l'appli (Réglages notifications), enregistré avec le
// jeton, et réutilisé ici à chaque envoi. Valeur inconnue ou absente
// → 'default'.
export const NOTIFICATION_SOUND_SETTINGS = {
  default: { channelId: ANDROID_CHANNEL_ID, fcmSound: 'default' },
  long: { channelId: 'soukly_commandes_long', fcmSound: 'soukly_long' },
  alarme: {
    channelId: 'soukly_commandes_alarme',
    fcmSound: 'soukly_alarme',
  },
};

/// Réglages FCM d'un son ('default' | 'long' | 'alarme') : canal
/// Android + nom du son à envoyer. Repli sur 'default' sinon.
export function notificationSoundSettings(sound) {
  return (
    NOTIFICATION_SOUND_SETTINGS[sound] || NOTIFICATION_SOUND_SETTINGS.default
  );
}

/// Vrai si le son est un des trois choix valides.
export function isValidNotificationSound(sound) {
  return Object.hasOwn(NOTIFICATION_SOUND_SETTINGS, sound);
}

// ---------------------------------------------------------------------------
// État (compte de service, jeton d'accès, fetch injectable pour les tests)
// ---------------------------------------------------------------------------

let serviceAccountCache; // undefined = pas encore lu
let serviceAccountWarned = false;
let cachedAccessToken = null; // { token, expiresAtMs }
let fetchImpl = fetch;
let tokenCleanupImpl = null; // tests uniquement

/// Remplace le nettoyage des jetons périmés (tests uniquement).
export function setTokenCleanupForTests(fn) {
  tokenCleanupImpl = fn;
}

async function cleanupStaleToken(token) {
  try {
    if (tokenCleanupImpl) return await tokenCleanupImpl(token);
    await run('DELETE FROM device_tokens WHERE token = $1', token);
  } catch (err) {
    console.error('[fcm] nettoyage jeton périmé :', redactForLog(err.message));
  }
}

/// Remplace fetch (tests uniquement).
export function setFetchForTests(fn) {
  fetchImpl = fn;
}

/// Réinitialise l'état FCM (tests uniquement) : compte de service,
/// jeton d'accès en cache et fetch.
export function resetFcmStateForTests() {
  serviceAccountCache = undefined;
  serviceAccountWarned = false;
  cachedAccessToken = null;
  fetchImpl = fetch;
  tokenCleanupImpl = null;
}

function loadServiceAccount() {
  if (serviceAccountCache !== undefined) return serviceAccountCache;
  const raw = process.env.FIREBASE_SERVICE_ACCOUNT_JSON || '';
  if (!raw) {
    if (!serviceAccountWarned) {
      console.warn(
        '[fcm] FIREBASE_SERVICE_ACCOUNT_JSON non défini — notifications push désactivées.',
      );
      serviceAccountWarned = true;
    }
    serviceAccountCache = null;
    return null;
  }
  try {
    const parsed = JSON.parse(raw);
    if (!parsed.project_id || !parsed.client_email || !parsed.private_key) {
      throw new Error('project_id, client_email ou private_key manquant');
    }
    serviceAccountCache = parsed;
    return parsed;
  } catch (err) {
    if (!serviceAccountWarned) {
      console.error(
        '[fcm] FIREBASE_SERVICE_ACCOUNT_JSON invalide :',
        err.message,
      );
      serviceAccountWarned = true;
    }
    serviceAccountCache = null;
    return null;
  }
}

/// État de la configuration FCM, sans aucun secret : permet à
/// l'admin (et aux journaux) de voir si les notifications peuvent
/// partir, au lieu d'échouer en silence (diagnostic 2026-12-27 :
/// message livreur et « livreur en route » jamais reçus).
export function fcmStatus() {
  const raw = process.env.FIREBASE_SERVICE_ACCOUNT_JSON || '';
  if (!raw) return { configured: false, reason: 'fcm_not_configured' };
  const sa = loadServiceAccount();
  if (!sa) return { configured: false, reason: 'fcm_config_invalid' };
  return { configured: true, project_id: sa.project_id };
}

function base64url(input) {
  return Buffer.from(input).toString('base64url');
}

/// JWT signé RS256 pour l'échange OAuth2 (compte de service).
export function buildServiceAccountJwt(serviceAccount) {
  const now = Math.floor(Date.now() / 1000);
  const header = { alg: 'RS256', typ: 'JWT' };
  const claims = {
    iss: serviceAccount.client_email,
    scope: FCM_SCOPE,
    aud: TOKEN_URL,
    iat: now,
    exp: now + 3600,
  };
  const unsigned = `${base64url(JSON.stringify(header))}.${base64url(
    JSON.stringify(claims),
  )}`;
  const signature = crypto.sign(
    'RSA-SHA256',
    Buffer.from(unsigned, 'utf8'),
    serviceAccount.private_key,
  );
  return `${unsigned}.${signature.toString('base64url')}`;
}

/// Jeton d'accès OAuth2 (mis en cache jusqu'à 5 min avant expiration).
/// null si FCM n'est pas configuré.
export async function fcmAccessToken() {
  const sa = loadServiceAccount();
  if (!sa) return null;
  const now = Date.now();
  if (
    cachedAccessToken &&
    cachedAccessToken.expiresAtMs > now + 5 * 60 * 1000
  ) {
    return cachedAccessToken.token;
  }
  const assertion = buildServiceAccountJwt(sa);
  const res = await fetchImpl(TOKEN_URL, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer',
      assertion,
    }),
  });
  if (!res.ok) {
    // Corps jamais journalisé ni propagé (NOTIF-01) : statut seul.
    await res.text().catch(() => '');
    const err = new Error(`fcm_token_exchange_failed:${res.status}`);
    err.status = res.status;
    throw err;
  }
  const json = await res.json();
  cachedAccessToken = {
    token: json.access_token,
    expiresAtMs: now + (json.expires_in || 3600) * 1000,
  };
  return cachedAccessToken.token;
}

// ---------------------------------------------------------------------------
// Envoi FCM
// ---------------------------------------------------------------------------

/// Classification d'un échec FCM (NOTIF-01, revue 0.9.3) :
/// - jeton invalide (404 / UNREGISTERED / SENDER_ID_MISMATCH) :
///   nettoyage du jeton, jamais compté comme un envoi ;
/// - transitoire (réseau, échange OAuth2, 408/429/5xx, 401/403
///   d'authentification fournisseur) : retry avec backoff outbox ;
/// - permanent (autre 4xx, ex. charge utile refusée) : pas de
///   retry utile, l'événement part en 'dead' visible.
/// Le corps de la réponse FCM n'est jamais journalisé (il peut
/// contenir des détails d'erreur) : statut + code seulement.
export function classifyFcmFailure(status, errorCode = null) {
  if (status === 404 || errorCode === 'UNREGISTERED' ||
      errorCode === 'SENDER_ID_MISMATCH') {
    return { reason: 'fcm_token_invalid', invalidToken: true, retryable: false };
  }
  if (status === 429) {
    return { reason: 'fcm_rate_limited', invalidToken: false, retryable: true };
  }
  if (status == null || status === 408 || status === 401 ||
      status === 403 || status >= 500) {
    return { reason: 'fcm_unavailable', invalidToken: false, retryable: true };
  }
  return { reason: 'fcm_send_failed', invalidToken: false, retryable: false };
}

function parseFcmErrorCode(text) {
  try {
    const parsed = JSON.parse(text);
    const details = parsed?.error?.details;
    if (Array.isArray(details)) {
      for (const detail of details) {
        if (detail?.errorCode) return String(detail.errorCode);
      }
    }
    return parsed?.error?.status ? String(parsed.error.status) : null;
  } catch {
    return null;
  }
}

/// Empreinte non réversible d'un destinataire pour le suivi de
/// livraison partielle outbox (NOTIF-01) : permet de ne pas
/// renvoyer aux appareils déjà servis lors d'un retry, sans
/// stocker le jeton FCM dans le payload.
export function tokenFingerprint(context, token) {
  return crypto.createHash('sha256')
    .update(`${context || ''}\0${token}`)
    .digest('hex');
}

/// Envoie UN message FCM (API HTTP v1). Ne lève jamais : renvoie
/// { sent: true } ou { sent: false, reason, status?, retryable,
/// invalidToken } — l'appelant outbox décide retry/dead, jamais
/// un faux succès (NOTIF-01).
/// `data` : charge utile lue par l'appli au tap (type, order_id, role).
/// `sound` : son choisi par le destinataire ('default' | 'long' |
/// 'alarme', v0.7.10) — canal + son FCM mappés, repli 'default'.
export async function sendFcmMessage({ token, title, body, data, sound }) {
  const sa = loadServiceAccount();
  if (!sa) {
    return { sent: false, reason: 'fcm_not_configured', retryable: true, invalidToken: false };
  }
  try {
    const accessToken = await fcmAccessToken();
    if (!accessToken) {
      return { sent: false, reason: 'fcm_not_configured', retryable: true, invalidToken: false };
    }
    const { channelId, fcmSound } = notificationSoundSettings(sound);
    const res = await fetchImpl(
      `https://fcm.googleapis.com/v1/projects/${sa.project_id}/messages:send`,
      {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${accessToken}`,
        },
        body: JSON.stringify({
          message: {
            token,
            notification: { title, body },
            // Son choisi par le destinataire + son canal dédié.
            android: {
              notification: {
                sound: fcmSound,
                channel_id: channelId,
              },
            },
            data: data || {},
          },
        }),
      },
    );
    if (!res.ok) {
      const text = await res.text().catch(() => '');
      const errorCode = parseFcmErrorCode(text);
      const classified = classifyFcmFailure(res.status, errorCode);
      console.error(
        '[fcm] envoi refusé', res.status,
        errorCode || classified.reason,
      );
      return {
        sent: false, status: res.status, errorCode, ...classified,
      };
    }
    return { sent: true };
  } catch (err) {
    // Panne réseau / échange OAuth2 : transitoire, retry outbox.
    // Message journalisé expurgé, jamais le jeton ni le contenu.
    console.error('[fcm] erreur d’envoi :', redactForLog(err.message));
    const classified = classifyFcmFailure(err.status ?? null);
    const exchangeFailed =
      err.message?.startsWith('fcm_token_exchange_failed');
    return {
      sent: false, status: err.status ?? null, ...classified,
      // Échange OAuth2 refusé (config/compte de service) : la
      // configuration peut être corrigée, retry puis dead visible.
      ...(exchangeFailed
        ? { reason: 'fcm_token_exchange_failed', retryable: true }
        : {}),
    };
  }
}

/// Résultat vide / fusion de résultats d'envoi détaillés.
export function emptyPushResult() {
  return {
    attempted: 0, sent: 0, already_sent: 0, invalid_cleaned: 0,
    failures: [], sent_fingerprints: [],
  };
}

export function mergePushResults(target, source) {
  if (!source) return target;
  target.attempted += source.attempted || 0;
  target.sent += source.sent || 0;
  target.already_sent += source.already_sent || 0;
  target.invalid_cleaned += source.invalid_cleaned || 0;
  target.failures.push(...(source.failures || []));
  target.sent_fingerprints.push(...(source.sent_fingerprints || []));
  if (source.skipped && !target.skipped) target.skipped = source.skipped;
  return target;
}

async function sendToTokens(tokenRows, { title, body, data }, {
  context = '', excludeFingerprints = null,
} = {}) {
  const result = emptyPushResult();
  if (!tokenRows || tokenRows.length === 0) return result;
  const excluded = new Set(excludeFingerprints || []);
  const pending = [];
  for (const row of tokenRows) {
    const rowContext = row.owner_type
      ? `${row.owner_type}:${row.owner_id ?? 'admin'}`
      : context;
    const fingerprint = tokenFingerprint(rowContext, row.token);
    if (excluded.has(fingerprint)) {
      result.already_sent += 1;
    } else {
      pending.push({ row, fingerprint });
    }
  }
  result.attempted = pending.length;
  if (pending.length === 0) return result;
  const results = await Promise.allSettled(
    pending.map(({ row }) =>
      sendFcmMessage({
        token: row.token,
        title,
        body,
        data,
        sound: row.sound,
      }),
    ),
  );
  const cleanups = [];
  results.forEach((r, i) => {
    const { row, fingerprint } = pending[i];
    if (r.status === 'fulfilled' && r.value.sent) {
      result.sent += 1;
      result.sent_fingerprints.push(fingerprint);
      return;
    }
    const failure = r.status === 'fulfilled'
      ? r.value
      : { reason: 'fcm_unavailable', retryable: true, invalidToken: false };
    result.failures.push({
      fingerprint,
      reason: failure.reason || 'fcm_send_failed',
      status: failure.status ?? null,
      retryable: failure.retryable === true,
      invalid_token: failure.invalidToken === true,
    });
    if (failure.invalidToken) {
      cleanups.push(
        cleanupStaleToken(row.token)
          .then(() => { result.invalid_cleaned += 1; }),
      );
    }
  });
  await Promise.allSettled(cleanups);
  if (result.failures.length > 0) {
    const reasons = result.failures.map((f) => f.reason);
    console.warn(
      `[fcm] envoi partiel/échoué : ${result.sent}/${result.attempted} envoyé(s), raisons : ${[...new Set(reasons)].join(', ')}`,
    );
  }
  return result;
}

// ---------------------------------------------------------------------------
// Registre des jetons d'appareil
// ---------------------------------------------------------------------------

/// Enregistre un jeton FCM pour un destinataire.
/// Un même jeton peut appartenir à plusieurs destinataires à la fois
/// (v0.7.5) : un téléphone utilisé comme client ET comme admin reçoit
/// les notifications des deux rôles (une ligne par destinataire).
/// `ownerType` : 'client' | 'courier' | 'admin' | 'merchant' ; l'admin n'a pas
/// d'identifiant (ownerId null).
/// `sound` (v0.7.10) : son choisi sur le téléphone ('default' |
/// 'long' | 'alarme') — une valeur inconnue retombe sur 'default'.
export const DEVICE_TOKEN_OWNER_TYPES = ['client', 'courier', 'admin', 'merchant'];

export async function registerDeviceToken(
  ownerType,
  ownerId,
  token,
  platform,
  sound = 'default',
) {
  if (!DEVICE_TOKEN_OWNER_TYPES.includes(ownerType)) {
    throw new Error('owner_type_invalid');
  }
  const now = new Date().toISOString();
  const safeSound = isValidNotificationSound(sound) ? sound : 'default';
  // I01 : changement de compte sur le même appareil — le jeton est
  // retiré aux AUTRES comptes du même rôle (l'ancien compte ne
  // reçoit plus les notifications du nouveau). Les autres rôles du
  // même téléphone (multirôle) gardent leur ligne.
  await run(
    `DELETE FROM device_tokens
      WHERE token = $1 AND owner_type = $2
        AND owner_id IS DISTINCT FROM $3`,
    token, ownerType, ownerId,
  );
  await run(
    `INSERT INTO device_tokens
       (owner_type, owner_id, token, platform, sound, created_at, updated_at)
     VALUES ($1, $2, $3, $4, $5, $6, $6)
     ON CONFLICT (token, owner_type, owner_id) DO UPDATE SET
       platform = EXCLUDED.platform,
       sound = EXCLUDED.sound,
       updated_at = EXCLUDED.updated_at`,
    ownerType,
    ownerId,
    token,
    platform,
    safeSound,
    now,
  );
}

/// Supprime le jeton d'UN destinataire (déconnexion). Les autres
/// rôles du même téléphone gardent leur jeton. Silencieux si absent.
export async function deleteDeviceToken(token, ownerType, ownerId) {
  await run(
    `DELETE FROM device_tokens
      WHERE token = $1 AND owner_type = $2
        AND owner_id IS NOT DISTINCT FROM $3`,
    token,
    ownerType,
    ownerId,
  );
}

async function tokensForOwner(ownerType, ownerId) {
  const rows = await all(
    'SELECT token, sound, owner_type, owner_id FROM device_tokens WHERE owner_type = $1 AND owner_id = $2',
    ownerType,
    ownerId,
  );
  return rows;
}

/// Jetons de tous les livreurs approuvés (demande de livreur
/// d'un commerce, v29) : la demande part aux livreurs disponibles.
async function tokensForApprovedCouriers() {
  return all(
    `SELECT dt.token, dt.sound, dt.owner_type, dt.owner_id FROM device_tokens dt
     JOIN couriers c ON c.id = dt.owner_id
     WHERE dt.owner_type = 'courier'
       AND (c.status IS NULL OR c.status = 'approuve')`,
  );
}

async function tokensForAdmins() {
  const rows = await all(
    "SELECT token, sound, owner_type, owner_id FROM device_tokens WHERE owner_type = 'admin'",
  );
  return rows;
}

/// Liste les jetons enregistrés (diagnostic admin, v0.7.7) : le
/// jeton complet n'est JAMAIS renvoyé, seulement ses 8 premiers
/// caractères (préfixe) pour reconnaître un appareil.
export async function listDeviceTokens() {
  const rows = await all(
    `SELECT owner_type, owner_id, platform, sound, created_at, updated_at,
            SUBSTRING(token, 1, 8) AS token_prefix
       FROM device_tokens
      ORDER BY updated_at DESC`,
  );
  return rows;
}

// ---------------------------------------------------------------------------
// Notifications par destinataire (ne lèvent jamais)
// ---------------------------------------------------------------------------

/// Préférences client (v31) respectées côté serveur (I01) : les
/// alertes de suivi de commande (order_updates) sont coupées si le
/// client les a désactivées ; les messages du livreur passent
/// toujours (conversation en cours). Promotions : aucun envoi
/// aujourd'hui, opt-in déjà stocké.
export async function customerWantsOrderUpdates(customerId) {
  try {
    const row = await get(
      'SELECT notification_preferences FROM customers WHERE id = $1',
      customerId,
    );
    let prefs = row?.notification_preferences;
    if (typeof prefs === 'string') {
      try { prefs = JSON.parse(prefs); } catch { prefs = null; }
    }
    return prefs?.order_updates !== false;
  } catch {
    return true;
  }
}

function pushFailureResult() {
  // Erreur base/lecture jetons : transitoire pour l'outbox
  // (NOTIF-01), jamais un succès silencieux.
  const result = emptyPushResult();
  result.attempted = 1;
  result.failures.push({
    fingerprint: null, reason: 'fcm_unavailable', status: null,
    retryable: true, invalid_token: false,
  });
  return result;
}

export async function notifyCustomer(
  customerId, { title, body, data, category = 'order_updates' }, options = {},
) {
  try {
    if (category === 'order_updates' &&
        !(await customerWantsOrderUpdates(customerId))) {
      return { ...emptyPushResult(), skipped: 'preference' };
    }
    const tokens = await tokensForOwner('client', customerId);
    if (tokens.length === 0) {
      console.log('[fcm] aucun jeton client pour', customerId);
    }
    return await sendToTokens(tokens, { title, body, data }, {
      context: `client:${customerId}`, ...options,
    });
  } catch (err) {
    console.error('[fcm] notifyCustomer :', redactForLog(err.message));
    return pushFailureResult();
  }
}

export async function notifyCourier(courierId, { title, body, data }, options = {}) {
  try {
    const tokens = await tokensForOwner('courier', courierId);
    if (tokens.length === 0) {
      console.log('[fcm] aucun jeton livreur pour', courierId);
    }
    return await sendToTokens(tokens, { title, body, data }, {
      context: `courier:${courierId}`, ...options,
    });
  } catch (err) {
    console.error('[fcm] notifyCourier :', redactForLog(err.message));
    return pushFailureResult();
  }
}

export async function notifyMerchant(merchantId, { title, body, data }, options = {}) {
  try {
    const tokens = await tokensForOwner('merchant', merchantId);
    if (tokens.length === 0) {
      console.log('[fcm] aucun jeton commerce pour', merchantId);
    }
    return await sendToTokens(tokens, { title, body, data }, {
      context: `merchant:${merchantId}`, ...options,
    });
  } catch (err) {
    console.error('[fcm] notifyMerchant :', redactForLog(err.message));
    return pushFailureResult();
  }
}

export async function notifyAdmins({ title, body, data }, options = {}) {
  try {
    const tokens = await tokensForAdmins();
    if (tokens.length === 0) {
      console.log('[fcm] aucun jeton admin enregistré');
    }
    return await sendToTokens(tokens, { title, body, data }, {
      context: 'admin', ...options,
    });
  } catch (err) {
    console.error('[fcm] notifyAdmins :', redactForLog(err.message));
    return pushFailureResult();
  }
}

// ---------------------------------------------------------------------------
// Déclencheurs (textes en français)
// ---------------------------------------------------------------------------

function formatMoney(cents) {
  return `${(cents / 100).toFixed(2).replace('.', ',')} $`;
}

/// Libellé du code de livraison à afficher dans un texte :
/// ` (code 123456)` — ou '' si le code est absent (ne doit pas
/// arriver : colonne NOT NULL depuis v0.6.1, remplie à la création).
/// Seul identifiant montré au client et au livreur (v0.7.13) : ni
/// l'id technique ni le numéro du jour ne sortent plus des textes
/// de notification.
export function deliveryCodeLabel(order) {
  const code = String(order?.delivery_code || '').trim();
  return code ? ` (code ${code})` : '';
}

/// Texte « Nouvelle commande » (admin) : le code suffit aussi à
/// l'admin (le numéro du jour est dans l'appli et le rapport).
export function newOrderBody(order) {
  const modeLabel = order.mode === 'livraison' ? 'livraison' : 'cueillette';
  return `Nouvelle commande${deliveryCodeLabel(order)} — ${modeLabel}, ${formatMoney(order.total_cents ?? 0)}.`;
}

/// Texte « Nouvelle livraison » (livreur).
export function courierAssignedBody(order) {
  const place = order.address || order.postal_code || '';
  return `Commande à livrer${deliveryCodeLabel(order)}${place ? ` — ${place}` : ''}.`;
}

/// Texte de changement de statut (client), ou null si le statut
/// n'a pas de message.
export function orderStatusBody(status, order) {
  const msg = STATUS_MESSAGES[status];
  if (!msg) return null;
  return msg.body(deliveryCodeLabel(order));
}

/// Texte commerce quand le livreur démarre / termine la livraison
/// (v29 : le commerce suit sa commande jusqu'au bout, en plus de
/// la nouvelle commande et de l'annulation).
export function merchantDeliveryBody(status, order) {
  if (status === 'en_livraison') {
    return `Le livreur a démarré la livraison de la commande${deliveryCodeLabel(order)}.`;
  }
  if (status === 'terminee') {
    return `La commande${deliveryCodeLabel(order)} a été livrée au client.`;
  }
  return null;
}

/// Texte « Commande déposée » (client).
export function dropoffClientBody(order) {
  return `Le livreur a déposé votre commande${deliveryCodeLabel(order)} devant votre porte (photo dans Mes commandes).`;
}

/// Texte « Dépôt avec photo » (admin).
export function dropoffAdminBody(order) {
  return `Commande${deliveryCodeLabel(order)} déposée devant la porte du client (photo).`;
}

/// Nouvelle commande → tous les jetons admin ET, pour une commande
/// de commerce, le commerce concerné (audit : avant, le commerce
/// n'avait ni jeton possible ni notification).
export async function notifyNewOrder(order, options = {}) {
  const adminResult = await notifyAdmins({
    title: 'Nouvelle commande',
    body: newOrderBody(order),
    data: {
      type: 'order',
      order_id: String(order.id),
      role: 'admin',
    },
  }, options);
  if (order.merchant_id == null) return adminResult;
  const merchantResult = await notifyMerchant(order.merchant_id, {
    title: 'Nouvelle commande',
    body: newOrderBody(order),
    data: {
      type: 'order',
      order_id: String(order.id),
      role: 'merchant',
    },
  }, options);
  return mergePushResults(adminResult, merchantResult);
}

/// Demande de livreur d'un commerce (v29) → tous les livreurs
/// approuvés + l'admin. Le premier qui accepte dans l'app est
/// assigné ; les autres voient la demande fermée.
export async function notifyCourierRequest(order, options = {}) {
  const merchant = order.merchant_name
    ? ` chez ${order.merchant_name}`
    : '';
  const body =
    `Un commerce demande un livreur${merchant} ` +
    `pour la commande${deliveryCodeLabel(order)}. ` +
    `Ouvrez Soukly pour accepter.`;
  const results = emptyPushResult();
  try {
    const tokens = await tokensForApprovedCouriers();
    mergePushResults(results, await sendToTokens(tokens, {
      title: 'Demande de livreur',
      body,
      data: { type: 'courier_request', order_id: String(order.id), role: 'courier' },
    }, options));
  } catch (err) {
    console.error(
      '[fcm] notifyCourierRequest livreurs :', redactForLog(err.message));
    mergePushResults(results, pushFailureResult());
  }
  mergePushResults(results, await notifyAdmins({
    title: 'Demande de livreur',
    body,
    data: { type: 'courier_request', order_id: String(order.id), role: 'admin' },
  }, options));
  return results;
}

/// Demande acceptée → le commerce (avec le nom du livreur) et
/// l'admin. Ne lève jamais.
export async function notifyCourierRequestAccepted(order, courierName, options = {}) {
  const who = courierName ? ` par ${courierName}` : '';
  const body =
    `Votre demande de livreur pour la commande` +
    `${deliveryCodeLabel(order)} a été acceptée${who}.`;
  const results = emptyPushResult();
  if (order.merchant_id != null) {
    mergePushResults(results, await notifyMerchant(order.merchant_id, {
      title: 'Livreur assigné',
      body,
      data: { type: 'order', order_id: String(order.id), role: 'merchant' },
    }, options));
  }
  mergePushResults(results, await notifyAdmins({
    title: 'Livreur assigné',
    body,
    data: { type: 'order', order_id: String(order.id), role: 'admin' },
  }, options));
  return results;
}

/// Commande assignée → le livreur.
export async function notifyCourierAssigned(order, options = {}) {
  if (order.courier_id == null) return emptyPushResult();
  return notifyCourier(order.courier_id, {
    title: 'Nouvelle livraison',
    body: courierAssignedBody(order),
    data: {
      type: 'order',
      order_id: String(order.id),
      role: 'courier',
    },
  }, options);
}

const STATUS_MESSAGES = {
  en_preparation: {
    title: 'Commande en préparation',
    body: (label) => `Votre commande${label} est en cours de préparation.`,
  },
  prete: {
    title: 'Commande prête',
    body: (label) => `Votre commande${label} est prête, elle part bientôt.`,
  },
  en_livraison: {
    title: 'Livreur en route',
    body: (label) => `Votre commande${label} est en route.`,
  },
  terminee: {
    title: 'Commande livrée',
    body: (label) => `Votre commande${label} est livrée. Merci !`,
  },
  annulee: {
    title: 'Commande annulée',
    body: (label) => `Votre commande${label} a été annulée.`,
  },
};

/// Changement de statut → le client (en préparation, prête, en
/// livraison, terminée, annulée).
export async function notifyOrderStatusChange(order, status, options = {}) {
  const msg = STATUS_MESSAGES[status];
  if (!msg) return emptyPushResult();
  const results = emptyPushResult();
  const add = (r) => mergePushResults(results, r);
  if (order.customer_id != null) {
    add(await notifyCustomer(order.customer_id, {
      title: msg.title,
      body: orderStatusBody(status, order),
      data: { type: 'order', order_id: String(order.id), role: 'client' },
    }, options));
  }
  // Départ et fin de livraison : prévenir aussi le commerce
  // (v29, demande Riad 2026-12-28 : le commerce doit savoir quand
  // le livreur démarre et quand la commande est livrée).
  if (
    (status === 'en_livraison' || status === 'terminee') &&
    order.merchant_id != null
  ) {
    add(await notifyMerchant(order.merchant_id, {
      title:
        status === 'en_livraison'
          ? 'Livraison commencée'
          : 'Commande livrée',
      body: merchantDeliveryBody(status, order),
      data: { type: 'order', order_id: String(order.id), role: 'merchant' },
    }, options));
  }
  // Annulation : prévenir aussi le commerce et le livreur assigné
  // (demande Riad 2026-12-27, notifications commerce/client/livreur).
  if (status === 'annulee') {
    const payload = (role) => ({
      title: 'Commande annulée',
      body: `La commande${deliveryCodeLabel(order)} a été annulée.`,
      data: { type: 'order', order_id: String(order.id), role },
    });
    if (order.merchant_id != null) add(await notifyMerchant(order.merchant_id, payload('merchant'), options));
    if (order.courier_id != null) add(await notifyCourier(order.courier_id, payload('courier'), options));
  }
  return results;
}

/// Décision admin sur un compte professionnel → commerce ou livreur
/// (approuvé / refusé). Ne lève jamais.
export async function notifyAccountDecision(role, accountId, status, options = {}) {
  if (accountId == null || !['approuve', 'refuse'].includes(status)) {
    return emptyPushResult();
  }
  const approved = status === 'approuve';
  const payload = {
    title: approved ? 'Compte approuvé' : 'Compte refusé',
    body: approved
      ? (role === 'merchant'
          ? 'Votre commerce est approuvé sur Soukly. Complétez vos informations pour apparaître aux clients.'
          : 'Votre compte livreur est approuvé sur Soukly. Vous pouvez recevoir des livraisons.')
      : 'Votre demande a été refusée. Contactez Soukly pour plus de détails.',
    data: { type: 'account', role },
  };
  return role === 'merchant'
    ? notifyMerchant(accountId, payload, options)
    : notifyCourier(accountId, payload, options);
}

/// Photo de dépôt → le client, l'admin ET le commerce (le livreur
/// a déposé la commande devant la porte, la photo est la preuve ;
/// pour le commerce c'est la fin de livraison, v29).
export async function notifyDropoff(order, options = {}) {
  const results = emptyPushResult();
  if (order.customer_id != null) {
    mergePushResults(results, await notifyCustomer(order.customer_id, {
      title: 'Commande déposée',
      body: dropoffClientBody(order),
      data: {
        type: 'order',
        order_id: String(order.id),
        role: 'client',
      },
    }, options));
  }
  mergePushResults(results, await notifyAdmins({
    title: 'Dépôt avec photo',
    body: dropoffAdminBody(order),
    data: {
      type: 'order',
      order_id: String(order.id),
      role: 'admin',
    },
  }, options));
  if (order.merchant_id != null) {
    mergePushResults(results, await notifyMerchant(order.merchant_id, {
      title: 'Commande livrée',
      body: merchantDeliveryBody('terminee', order),
      data: {
        type: 'order',
        order_id: String(order.id),
        role: 'merchant',
      },
    }, options));
  }
  return results;
}

/// Titre de la notification de message (v0.7.14) : le destinataire
/// voit qui lui écrit — le client voit « Message du livreur », le
/// livreur voit « Message du client ».
export function messageNotificationTitle(from) {
  return from === 'courier' ? 'Message du livreur' : 'Message du client';
}

/// Corps de la notification de message : l'extrait du message
/// (tronqué à 120 caractères, jamais le message entier si trop long).
export function messageNotificationBody(body) {
  const text = String(body || '').trim();
  return text.length > 120 ? `${text.slice(0, 119)}…` : text;
}

/// Message dans l'appli (v0.7.14) → notification push au
/// destinataire : le message du livreur va au client, celui du
/// client va au livreur assigné (s'il y en a un — sinon personne à
/// prévenir). `data.type` = 'message' : au tap, l'appli ouvre la
/// conversation de la commande. Ne lève jamais.
export async function notifyOrderMessage(order, from, body, options = {}) {
  const data = {
    type: 'message',
    order_id: String(order.id),
    role: from === 'courier' ? 'client' : 'courier',
  };
  const payload = {
    title: messageNotificationTitle(from),
    body: messageNotificationBody(body),
    data,
    category: 'message',
  };
  if (from === 'courier') {
    if (order.customer_id == null) return emptyPushResult();
    return notifyCustomer(order.customer_id, payload, options);
  }
  if (order.courier_id == null) return emptyPushResult();
  return notifyCourier(order.courier_id, payload, options);
}

// ---------------------------------------------------------------------------
// Authentification (client OU livreur OU admin) pour les routes jeton
// ---------------------------------------------------------------------------

/// Accepte le jeton client (JWT customer_id), le jeton livreur (JWT
/// courier_id) ou le jeton admin (ADMIN_TOKEN). Remplit
/// req.notifyOwner = { type: 'client'|'courier'|'admin', id }.
export async function requireAnyAuth(req, res, next) {
  const header = req.headers.authorization || '';
  const token = header.startsWith('Bearer ') ? header.slice(7) : '';
  if (!token) {
    return res.status(401).json({ ok: false, error: 'auth_required' });
  }
  // 1. Jeton admin historique (pas un JWT).
  if (ADMIN_TOKEN && safeEqual(token, ADMIN_TOKEN)) {
    req.notifyOwner = { type: 'admin', id: null };
    return next();
  }
  // 2. JWT par rôle. Audit : commerce et admin JWT acceptés (avant :
  // refusés), version de session et statut du compte vérifiés
  // (avant : un compte suspendu ou une session invalidée pouvait
  // encore enregistrer un jeton).
  try {
    const payload = jwt.verify(token, JWT_SECRET, JWT_VERIFY_OPTIONS);
    if (payload.role === 'admin') {
      req.notifyOwner = { type: 'admin', id: null };
      return next();
    }
    if (payload.customer_id != null && (!payload.role || payload.role === 'client')) {
      const customer = await get(
        'SELECT id, account_status, session_version FROM customers WHERE id = $1',
        payload.customer_id,
      );
      if (!customer || !sessionVersionMatches(payload, customer)) {
        return res.status(401).json({ ok: false, error: 'auth_invalid' });
      }
      if (
        customer.account_status === 'suspended' ||
        customer.account_status === 'deleted' ||
        customer.account_status === 'pending_verification'
      ) {
        return res.status(403).json({ ok: false, error: 'account_suspended' });
      }
      req.notifyOwner = { type: 'client', id: customer.id };
      return next();
    }
    if (payload.courier_id != null && (!payload.role || payload.role === 'courier')) {
      const courier = await get(
        'SELECT id, status, session_version FROM couriers WHERE id = $1',
        payload.courier_id,
      );
      if (!courier || !sessionVersionMatches(payload, courier)) {
        return res.status(401).json({ ok: false, error: 'auth_invalid' });
      }
      if (courier.status && courier.status !== 'approuve') {
        return res.status(403).json({ ok: false, error: 'account_suspended' });
      }
      req.notifyOwner = { type: 'courier', id: courier.id };
      return next();
    }
    if (payload.merchant_id != null && (!payload.role || payload.role === 'merchant')) {
      const merchant = await get(
        'SELECT id, status, suspended_at, session_version FROM merchants WHERE id = $1',
        payload.merchant_id,
      );
      if (!merchant || !sessionVersionMatches(payload, merchant)) {
        return res.status(401).json({ ok: false, error: 'auth_invalid' });
      }
      if (merchant.suspended_at || merchant.status !== 'approuve') {
        return res.status(403).json({ ok: false, error: 'account_suspended' });
      }
      req.notifyOwner = { type: 'merchant', id: merchant.id };
      return next();
    }
  } catch {
    // Pas un JWT valide : 401 ci-dessous.
  }
  return res.status(401).json({ ok: false, error: 'auth_invalid' });
}

export const notificationsRouter = Router();

// POST /api/notifications/token — enregistrer le jeton FCM de cet
// appareil (client, livreur ou admin selon le jeton d'authentification).
// Corps : { token, platform, sound } (platform : 'android' | 'ios',
// défaut 'android' ; sound : 'default' | 'long' | 'alarme', défaut
// 'default' — v0.7.10). Un même jeton peut être enregistré pour
// plusieurs destinataires (un téléphone = un jeton par rôle).
notificationsRouter.post(
  '/notifications/token',
  requireAnyAuth,
  async (req, res) => {
    const token = String(req.body?.token || '').trim();
    const platform = String(req.body?.platform || 'android')
      .trim()
      .toLowerCase();
    const sound = String(req.body?.sound || 'default').trim().toLowerCase();
    if (!token || token.length > 4096) {
      return res.status(400).json({ ok: false, error: 'token_invalid' });
    }
    if (platform !== 'android' && platform !== 'ios') {
      return res.status(400).json({ ok: false, error: 'platform_invalid' });
    }
    if (!isValidNotificationSound(sound)) {
      return res.status(400).json({ ok: false, error: 'sound_invalid' });
    }
    const { type, id } = req.notifyOwner;
    await registerDeviceToken(type, id, token, platform, sound);
    // Journalisé sans le jeton (v0.7.7 — diagnostic des pannes
    // « aucun jeton enregistré »).
    console.log(`[fcm] jeton enregistré (${type} ${id ?? 'admin'})`);
    return res.json({ ok: true });
  },
);

// DELETE /api/notifications/token — retirer le jeton FCM de CE
// destinataire (déconnexion). Les autres rôles du même téléphone
// gardent leur jeton. Corps : { token }. Silencieux si absent.
notificationsRouter.delete(
  '/notifications/token',
  requireAnyAuth,
  async (req, res) => {
    const token = String(req.body?.token || '').trim();
    if (!token) {
      return res.status(400).json({ ok: false, error: 'token_invalid' });
    }
    const { type, id } = req.notifyOwner;
    await deleteDeviceToken(token, type, id);
    console.log(`[fcm] jeton retiré (${type} ${id ?? 'admin'})`);
    return res.json({ ok: true });
  },
);

// GET /api/admin/device-tokens — liste des jetons enregistrés
// (diagnostic admin, v0.7.7) : destinataire, plateforme, dates et
// préfixe du jeton — jamais le jeton complet.
notificationsRouter.get(
  '/admin/device-tokens',
  requireAdmin,
  async (req, res) => {
    const tokens = await listDeviceTokens();
    // fcm : le serveur peut-il envoyer ? (configured + project_id,
    // jamais la clé) — à comparer au projet de google-services.json.
    return res.json({ ok: true, fcm: fcmStatus(), tokens });
  },
);


/// Point d'accroche SMS (v29) : quand un livreur prend en charge
/// une commande, le client pourra recevoir son lien de suivi par
/// SMS. AUCUN envoi pour l'instant — le SMS se branche en tout
/// dernier, avant le lancement (décision Riad). Ne jamais simuler
/// un envoi : retourner honnêtement sms_not_configured.
export async function notifyTrackingLinkSms(order) {
  void order;
  return { sent: false, reason: 'sms_not_configured' };
}
