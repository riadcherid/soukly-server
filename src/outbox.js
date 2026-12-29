// Outbox transactionnelle notifications/reçus (I01, audit
// ChatGPT 2026-12-28).
//
// Avant : notifications déclenchées en best effort après commit —
// un redémarrage entre le commit et l'envoi perdait l'événement,
// et le reçu était marqué « envoyé » avant l'envoi réel.
//
// Désormais chaque événement métier est d'abord ÉCRIT en base
// (notification_outbox, event_key unique = pas de double événement)
// — dans la MÊME transaction que l'événement métier (NOTIF-02 :
// tous les chemins d'enqueue passent le client de transaction ;
// les seuls envois directs restants sont documentés dans le
// compte-rendu NOTIF : codes courriel/SMS synchrones sans secret
// stockable, renvoi de reçu explicite admin) —
// puis livré par un worker : réclamation atomique (SKIP LOCKED),
// retry avec backoff, état 'dead' après épuisement (visible en
// base, jamais silencieux), reprise des réclamations périmées
// après crash. Le payload ne contient que des identifiants/statuts
// (le worker relit la commande fraîche) : pas de contenu personnel
// dupliqué dans l'outbox.
//
// Limite honnête : FCM/Brevo n'offrent pas d'idempotence côté
// fournisseur ; un crash après envoi mais avant marquage peut
// renvoyer une notification. C'est un doublon d'alerte, jamais un
// double événement métier ni un double débit.
import { get, run, setTransactionCommitHook } from './db.js';
import {
  notifyAccountDecision,
  notifyCourier,
  notifyCourierAssigned,
  notifyCourierRequest,
  notifyCourierRequestAccepted,
  notifyCustomer,
  notifyDropoff,
  notifyMerchant,
  notifyNewOrder,
  notifyOrderMessage,
  notifyOrderStatusChange,
} from './notifications.js';
import { sendOrderReceipt } from './email.js';
import { redactForLog } from './security.js';

export const OUTBOX_MAX_ATTEMPTS = 8;
// Backoff (secondes) par tentative échouée : 1 min → 6 h.
export const OUTBOX_BACKOFF_SECONDS = [60, 300, 900, 3600, 21600];

export function outboxBackoffSeconds(attempts) {
  const idx = Math.min(
    Math.max(attempts - 1, 0),
    OUTBOX_BACKOFF_SECONDS.length - 1,
  );
  return OUTBOX_BACKOFF_SECONDS[idx];
}

/// Écrit un événement (idempotent par event_key). `db` : client de
/// transaction ({ run }) ou null pour le pool. Ne lève jamais hors
/// transaction : une panne d'outbox ne doit pas faire échouer une
/// commande déjà commise ; dans une transaction, l'erreur remonte
/// (rollback = pas d'événement orphelin, pas de commande sans trace).
export async function enqueueOutbox(db, { eventKey, type, payload }) {
  const now = new Date().toISOString();
  const query = db?.run || run;
  const insert = () => query(
    `INSERT INTO notification_outbox
       (event_key, type, payload, status, attempts, next_attempt_at,
        created_at, updated_at)
     VALUES ($1, $2, $3::jsonb, 'pending', 0, now(), $4, $4)
     ON CONFLICT (event_key) DO NOTHING
     RETURNING id`,
    eventKey,
    type,
    JSON.stringify(payload || {}),
    now,
  );
  if (db) {
    const result = await insert();
    return { enqueued: result.rows.length > 0 };
  }
  try {
    const result = await insert();
    kickOutboxWorker();
    return { enqueued: result.rows.length > 0 };
  } catch (err) {
    console.error('[outbox] enqueue :', redactForLog(err.message));
    return { enqueued: false, error: err.message };
  }
}

async function loadOrder(orderId) {
  return get(
    `SELECT o.*, m.name AS merchant_name
       FROM orders o
       LEFT JOIN merchants m ON m.id = o.merchant_id
      WHERE o.id = $1`,
    orderId,
  );
}

/// Livraison d'un événement. Renvoie { done: true } ou lève pour
/// retry. Un destinataire sans jeton / préférence désactivée =
/// terminé sans envoi (pas un échec). FCM non configuré = retry
/// (la configuration peut arriver), puis 'dead' visible.
/// Erreur de livraison outbox : `permanent` = dead immédiat
/// (échec non transitoire, ex. jetons tous invalides nettoyés ou
/// charge utile refusée) ; `progress` = empreintes des appareils
/// déjà servis, persistées pour ne pas leur renvoyer au retry.
export class OutboxDeliveryError extends Error {
  constructor(message, { permanent = false, progress = null } = {}) {
    super(message);
    this.permanent = permanent;
    this.progress = progress;
  }
}

/// Livraison d'un événement. Renvoie { done: true } ou lève pour
/// retry/dead. Règles NOTIF-01 :
/// - aucun destinataire (pas de jeton, préférence coupée, déjà
///   servi au retry) = terminé sans envoi, pas un échec ;
/// - au moins un envoi confirmé et seuls des jetons invalides
///   (nettoyés) en échec = terminé ;
/// - échec transitoire FCM (réseau/429/5xx/non configuré) =
///   retry avec backoff, JAMAIS « envoyée » sans envoi confirmé ;
/// - aucun envoi confirmé et échecs permanents seulement
///   (jetons invalides nettoyés, charge utile refusée) = dead
///   visible, jamais un faux succès.
export async function deliverOutboxEvent(event, deps = {}) {
  const payload = typeof event.payload === 'string'
    ? JSON.parse(event.payload)
    : event.payload || {};
  const alreadySent = payload._delivery?.sent_fingerprints || [];
  const options = { excludeFingerprints: alreadySent };
  const notify = {
    newOrder: deps.notifyNewOrder || notifyNewOrder,
    courierRequest: deps.notifyCourierRequest || notifyCourierRequest,
    courierRequestAccepted:
      deps.notifyCourierRequestAccepted || notifyCourierRequestAccepted,
    courierAssigned: deps.notifyCourierAssigned || notifyCourierAssigned,
    orderStatus: deps.notifyOrderStatusChange || notifyOrderStatusChange,
    dropoff: deps.notifyDropoff || notifyDropoff,
    accountDecision: deps.notifyAccountDecision || notifyAccountDecision,
    orderMessage: deps.notifyOrderMessage || notifyOrderMessage,
    customer: deps.notifyCustomer || notifyCustomer,
    courier: deps.notifyCourier || notifyCourier,
    merchant: deps.notifyMerchant || notifyMerchant,
  };
  const push = async (resultPromise) => {
    const result = await resultPromise;
    const failures = result?.failures || [];
    const progress = [
      ...new Set([...alreadySent, ...(result?.sent_fingerprints || [])]),
    ];
    if (!result || result.attempted === 0) {
      return { done: true, result, skipped: result?.skipped || 'no_recipient' };
    }
    if (failures.length === 0) return { done: true, result };
    const retryable = failures.filter((f) => f.retryable);
    if (retryable.length > 0) {
      throw new OutboxDeliveryError(
        retryable[0].reason || 'fcm_unavailable',
        { progress },
      );
    }
    // Échecs permanents seulement.
    if ((result.sent || 0) + (result.already_sent || 0) > 0 &&
        failures.every((f) => f.invalid_token)) {
      return { done: true, result };
    }
    throw new OutboxDeliveryError(
      failures[0].reason || 'fcm_send_failed',
      { permanent: true, progress },
    );
  };
  switch (event.type) {
    case 'new_order': {
      const order = await loadOrder(payload.order_id);
      if (!order) return { done: true, skipped: 'order_not_found' };
      return push(notify.newOrder(order, options));
    }
    case 'courier_request': {
      const order = await loadOrder(payload.order_id);
      if (!order) return { done: true, skipped: 'order_not_found' };
      return push(notify.courierRequest(order, options));
    }
    case 'courier_request_accepted': {
      const order = await loadOrder(payload.order_id);
      if (!order) return { done: true, skipped: 'order_not_found' };
      return push(notify.courierRequestAccepted(
        order, payload.courier_name || null, options));
    }
    case 'courier_assigned': {
      const order = await loadOrder(payload.order_id);
      if (!order) return { done: true, skipped: 'order_not_found' };
      return push(notify.courierAssigned(order, options));
    }
    case 'order_status': {
      const order = await loadOrder(payload.order_id);
      if (!order) return { done: true, skipped: 'order_not_found' };
      return push(notify.orderStatus(order, payload.status, options));
    }
    case 'dropoff': {
      const order = await loadOrder(payload.order_id);
      if (!order) return { done: true, skipped: 'order_not_found' };
      return push(notify.dropoff(order, options));
    }
    case 'account_decision':
      return push(notify.accountDecision(
        payload.role, payload.account_id, payload.status, options));
    case 'order_message': {
      const order = await loadOrder(payload.order_id);
      const message = payload.message_id
        ? await get(
            'SELECT body FROM order_messages WHERE id = $1',
            payload.message_id)
        : null;
      if (!order || !message) {
        return { done: true, skipped: 'message_not_found' };
      }
      return push(notify.orderMessage(
        order, payload.from, message.body, options));
    }
    case 'push': {
      const fn = {
        client: notify.customer,
        courier: notify.courier,
        merchant: notify.merchant,
      }[payload.owner_type];
      if (!fn) return { done: true, skipped: 'owner_type_invalid' };
      return push(fn(payload.owner_id, {
        title: payload.title, body: payload.body, data: payload.data,
      }, options));
    }
    case 'receipt_email': {
      const send = deps.sendOrderReceipt || sendOrderReceipt;
      const result = await send(payload.order_id);
      if (result.sent || result.reason === 'already_sent') {
        return { done: true, result };
      }
      if (result.reason === 'already_claimed') {
        throw new Error('receipt_already_claimed');
      }
      if (result.reason === 'no_customer_email' ||
          result.reason === 'order_not_found') {
        return { done: true, skipped: result.reason };
      }
      // email_not_configured / échec d'envoi : retry avec backoff,
      // le reçu n'est jamais marqué envoyé à tort (email.js).
      throw new Error(result.reason || 'receipt_send_failed');
    }
    default:
      return { done: true, skipped: 'type_unknown' };
  }
}

/// Un passage du worker : réclame jusqu'à `limit` événements dus
/// (atomique, SKIP LOCKED — plusieurs workers possibles), livre,
/// marque sent / reprogramme avec backoff / dead. Renvoie les
/// compteurs (tests + journaux).
export async function processOutboxOnce({ limit = 20, deps = {} } = {}) {
  const now = new Date().toISOString();
  // Reprise des réclamations périmées (crash pendant livraison).
  await run(
    `UPDATE notification_outbox
        SET status = 'pending', next_attempt_at = now(), updated_at = $1
      WHERE status = 'processing'
        AND updated_at < (now() - interval '10 minutes')::text`,
    now,
  ).catch(() => {});
  const claimed = await run(
    `UPDATE notification_outbox
        SET status = 'processing', attempts = attempts + 1,
            updated_at = $2
      WHERE id IN (
        SELECT id FROM notification_outbox
         WHERE status = 'pending' AND next_attempt_at <= now()
         ORDER BY id LIMIT $1
         FOR UPDATE SKIP LOCKED)
      RETURNING *`,
    limit,
    now,
  );
  const counters = { claimed: claimed.rows.length, sent: 0, retried: 0, dead: 0 };
  for (const event of claimed.rows) {
    try {
      await deliverOutboxEvent(event, deps);
      await run(
        `UPDATE notification_outbox
            SET status = 'sent', sent_at = $1, updated_at = $1,
                last_error = NULL
          WHERE id = $2`,
        new Date().toISOString(),
        event.id,
      );
      counters.sent += 1;
    } catch (err) {
      const dead = err.permanent === true ||
        event.attempts >= OUTBOX_MAX_ATTEMPTS;
      // Progrès partiel (NOTIF-01) : empreintes déjà servies
      // persistées dans le payload, le retry ne renvoie pas aux
      // mêmes appareils. Aucun jeton en clair, que des hash.
      const payload = typeof event.payload === 'string'
        ? JSON.parse(event.payload)
        : event.payload || {};
      if (Array.isArray(err.progress) && err.progress.length > 0) {
        payload._delivery = { sent_fingerprints: err.progress };
      }
      await run(
        `UPDATE notification_outbox
            SET status = $1,
                next_attempt_at = now() + ($2 || ' seconds')::interval,
                last_error = $3, updated_at = $4, payload = $6::jsonb
          WHERE id = $5`,
        dead ? 'dead' : 'pending',
        String(outboxBackoffSeconds(event.attempts)),
        redactForLog(err.message),
        new Date().toISOString(),
        event.id,
        JSON.stringify(payload),
      );
      if (dead) counters.dead += 1;
      else counters.retried += 1;
    }
  }
  return counters;
}

let workerTimer = null;
let workerRunning = false;

/// Démarre le worker périodique (index.js). Idempotent ; le timer
/// ne retient pas le processus (unref).
export function startOutboxWorker(intervalMs = 30000) {
  if (workerTimer) return workerTimer;
  workerTimer = setInterval(() => kickOutboxWorker(), intervalMs);
  workerTimer.unref?.();
  kickOutboxWorker();
  return workerTimer;
}

/// Déclenche un passage immédiat (après enqueue), sans empiler.
// NOTIF-02 : tout commit transactionnel réveille le worker
// (l'événement enfilé dans la transaction devient visible).
setTransactionCommitHook(() => kickOutboxWorker());

export function kickOutboxWorker() {
  // Tests uniquement : livraison déterministe via processOutboxOnce.
  if (process.env.NODE_ENV === 'test' &&
      process.env.OUTBOX_DISABLED === '1') return;
  if (workerRunning) return;
  workerRunning = true;
  processOutboxOnce()
    .catch((err) =>
      console.error('[outbox] worker :', redactForLog(err.message)))
    .finally(() => { workerRunning = false; });
}

// --- Raccourcis d'enqueue par événement métier (clés uniques) ---

export function queueNewOrder(db, order) {
  return enqueueOutbox(db, {
    eventKey: `new_order:${order.id}`,
    type: 'new_order',
    payload: { order_id: order.id },
  });
}

export function queueCourierRequest(db, order) {
  return enqueueOutbox(db, {
    eventKey: `courier_request:${order.id}:${order.courier_requested_at || order.created_at || ''}`,
    type: 'courier_request',
    payload: { order_id: order.id },
  });
}

export function queueCourierRequestAccepted(db, order, courierName) {
  return enqueueOutbox(db, {
    eventKey: `courier_accepted:${order.id}:${order.courier_id || ''}`,
    type: 'courier_request_accepted',
    payload: { order_id: order.id, courier_name: courierName || null },
  });
}

export function queueCourierAssigned(db, order) {
  return enqueueOutbox(db, {
    eventKey: `courier_assigned:${order.id}:${order.courier_id || ''}:${order.updated_at || ''}`,
    type: 'courier_assigned',
    payload: { order_id: order.id },
  });
}

export function queueOrderStatus(db, order, status) {
  return enqueueOutbox(db, {
    eventKey: `order_status:${order.id}:${status}:${order.updated_at || ''}`,
    type: 'order_status',
    payload: { order_id: order.id, status },
  });
}

export function queueDropoff(db, order) {
  return enqueueOutbox(db, {
    eventKey: `dropoff:${order.id}`,
    type: 'dropoff',
    payload: { order_id: order.id },
  });
}

export function queueReceiptEmail(db, orderId) {
  return enqueueOutbox(db, {
    eventKey: `receipt_email:${orderId}`,
    type: 'receipt_email',
    payload: { order_id: orderId },
  });
}

export function queueAccountDecision(db, role, accountId, status) {
  return enqueueOutbox(db, {
    eventKey: `account_decision:${role}:${accountId}:${status}:${Math.floor(Date.now() / 1000)}`,
    type: 'account_decision',
    payload: { role, account_id: accountId, status },
  });
}

export function queueOrderMessage(db, order, from, messageId) {
  return enqueueOutbox(db, {
    eventKey: `order_message:${messageId}`,
    type: 'order_message',
    payload: { order_id: order.id, from, message_id: messageId },
  });
}

export function queuePush(db, ownerType, ownerId, { title, body, data }, eventKey) {
  return enqueueOutbox(db, {
    eventKey,
    type: 'push',
    payload: { owner_type: ownerType, owner_id: ownerId, title, body, data },
  });
}
