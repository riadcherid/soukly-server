// Outbox transactionnelle notifications/reçus (I01, audit
// ChatGPT 2026-12-28).
//
// Avant : notifications déclenchées en best effort après commit —
// un redémarrage entre le commit et l'envoi perdait l'événement,
// et le reçu était marqué « envoyé » avant l'envoi réel.
//
// Désormais chaque événement métier est d'abord ÉCRIT en base
// (notification_outbox, event_key unique = pas de double événement)
// — dans la transaction métier quand l'appelant en a une (création
// de commande/demande manuelle), sinon immédiatement après commit —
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
import { get, run } from './db.js';
import {
  fcmStatus,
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
export async function deliverOutboxEvent(event, deps = {}) {
  const payload = typeof event.payload === 'string'
    ? JSON.parse(event.payload)
    : event.payload || {};
  const push = async (resultPromise) => {
    const result = await resultPromise;
    if (result && result.attempted > 0 && result.sent === 0 &&
        !fcmStatus().configured) {
      throw new Error('fcm_not_configured');
    }
    return { done: true, result };
  };
  switch (event.type) {
    case 'new_order': {
      const order = await loadOrder(payload.order_id);
      if (!order) return { done: true, skipped: 'order_not_found' };
      return push(notifyNewOrder(order));
    }
    case 'courier_request': {
      const order = await loadOrder(payload.order_id);
      if (!order) return { done: true, skipped: 'order_not_found' };
      return push(notifyCourierRequest(order));
    }
    case 'courier_request_accepted': {
      const order = await loadOrder(payload.order_id);
      if (!order) return { done: true, skipped: 'order_not_found' };
      return push(notifyCourierRequestAccepted(
        order, payload.courier_name || null));
    }
    case 'courier_assigned': {
      const order = await loadOrder(payload.order_id);
      if (!order) return { done: true, skipped: 'order_not_found' };
      return push(notifyCourierAssigned(order));
    }
    case 'order_status': {
      const order = await loadOrder(payload.order_id);
      if (!order) return { done: true, skipped: 'order_not_found' };
      return push(notifyOrderStatusChange(order, payload.status));
    }
    case 'dropoff': {
      const order = await loadOrder(payload.order_id);
      if (!order) return { done: true, skipped: 'order_not_found' };
      return push(notifyDropoff(order));
    }
    case 'account_decision':
      return push(notifyAccountDecision(
        payload.role, payload.account_id, payload.status));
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
      return push(notifyOrderMessage(order, payload.from, message.body));
    }
    case 'push': {
      const notify = {
        client: notifyCustomer,
        courier: notifyCourier,
        merchant: notifyMerchant,
      }[payload.owner_type];
      if (!notify) return { done: true, skipped: 'owner_type_invalid' };
      return push(notify(payload.owner_id, {
        title: payload.title, body: payload.body, data: payload.data,
      }));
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
      const dead = event.attempts >= OUTBOX_MAX_ATTEMPTS;
      await run(
        `UPDATE notification_outbox
            SET status = $1,
                next_attempt_at = now() + ($2 || ' seconds')::interval,
                last_error = $3, updated_at = $4
          WHERE id = $5`,
        dead ? 'dead' : 'pending',
        String(outboxBackoffSeconds(event.attempts)),
        redactForLog(err.message),
        new Date().toISOString(),
        event.id,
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

export function queueCourierRequestAccepted(order, courierName) {
  return enqueueOutbox(null, {
    eventKey: `courier_accepted:${order.id}:${order.courier_id || ''}`,
    type: 'courier_request_accepted',
    payload: { order_id: order.id, courier_name: courierName || null },
  });
}

export function queueCourierAssigned(order) {
  return enqueueOutbox(null, {
    eventKey: `courier_assigned:${order.id}:${order.courier_id || ''}:${order.updated_at || ''}`,
    type: 'courier_assigned',
    payload: { order_id: order.id },
  });
}

export function queueOrderStatus(order, status) {
  return enqueueOutbox(null, {
    eventKey: `order_status:${order.id}:${status}:${order.updated_at || ''}`,
    type: 'order_status',
    payload: { order_id: order.id, status },
  });
}

export function queueDropoff(order) {
  return enqueueOutbox(null, {
    eventKey: `dropoff:${order.id}`,
    type: 'dropoff',
    payload: { order_id: order.id },
  });
}

export function queueReceiptEmail(orderId) {
  return enqueueOutbox(null, {
    eventKey: `receipt_email:${orderId}`,
    type: 'receipt_email',
    payload: { order_id: orderId },
  });
}

export function queueAccountDecision(role, accountId, status) {
  return enqueueOutbox(null, {
    eventKey: `account_decision:${role}:${accountId}:${status}:${Math.floor(Date.now() / 1000)}`,
    type: 'account_decision',
    payload: { role, account_id: accountId, status },
  });
}

export function queueOrderMessage(order, from, messageId) {
  return enqueueOutbox(null, {
    eventKey: `order_message:${messageId}`,
    type: 'order_message',
    payload: { order_id: order.id, from, message_id: messageId },
  });
}

export function queuePush(ownerType, ownerId, { title, body, data }, eventKey) {
  return enqueueOutbox(null, {
    eventKey,
    type: 'push',
    payload: { owner_type: ownerType, owner_id: ownerId, title, body, data },
  });
}
