// Messagerie dans l'appli, par commande (v0.7.14).
//
// Décision de Riad (2026-11-19) : « sms par l'application pas par
// téléphone » — le client et le livreur assigné échangent des
// messages DANS l'appli, liés à la commande (pas de chat global) ;
// l'admin peut les lire. Le bouton « Appeler » (tel:) reste tel quel.
//
// Routes (montées sous /api) :
// - POST /api/orders/:id/messages — client, sur ses propres commandes.
// - POST /api/courier/deliveries/:id/messages — livreur, sur ses
//   livraisons assignées uniquement.
// - GET /api/orders/:id/messages — client de la commande, livreur
//   assigné ou admin (requireAnyAuth : jeton client, livreur ou
//   admin). Un autre client ou un livreur non assigné → 404 (on ne
//   révèle pas l'existence de la commande).
//
// À chaque message, une notification push part au destinataire
// (« Message du livreur » / « Message du client », data
// {type:'message', order_id}) via le système FCM existant — jamais
// bloquante. Un message du client sans livreur assigné n'a pas de
// destinataire livreur : il est enregistré (l'admin peut le lire,
// le livreur le verra quand il sera assigné).
import { Router } from 'express';
import { all, get, transaction } from './db.js';
import { requireAuth, requireVerifiedCustomer } from './auth.js';
import { requireCourier, requireCourierBusiness } from './courier.js';
import { requireAnyAuth } from './notifications.js';
import { queueOrderMessage } from './outbox.js';
import { rateLimit } from './rate-limit.js';

const MESSAGE_MAX_LENGTH = 1000;

/// Message sérialisé (jamais de donnée sensible : le corps seul).
function publicMessage(row) {
  return {
    id: row.id,
    order_id: row.order_id,
    sender_type: row.sender_type,
    sender_id: row.sender_id,
    body: row.body,
    created_at: row.created_at,
  };
}

/// Valide le corps d'un message : { ok: true, body } ou
/// { ok: false, error: 'message_required' | 'message_too_long' }.
export function validateMessageBody(value) {
  const body = String(value ?? '').trim();
  if (!body) return { ok: false, error: 'message_required' };
  if (body.length > MESSAGE_MAX_LENGTH) {
    return { ok: false, error: 'message_too_long' };
  }
  return { ok: true, body };
}

/// NOTIF-02 : message + événement outbox dans la même
/// transaction (verrou commande, statut revérifié sous verrou) —
/// un crash ne peut plus perdre la notification d'un message
/// commité, ni notifier un message annulé.
async function insertMessageWithNotification(
  orderId, senderType, senderId, body,
) {
  return transaction(async (db) => {
    const order = await db.get(
      'SELECT * FROM orders WHERE id = $1 FOR UPDATE', orderId);
    if (!order ||
        order.status === 'terminee' || order.status === 'annulee') {
      const err = new Error('order_closed');
      err.code = 'order_closed';
      throw err;
    }
    const now = new Date().toISOString();
    const result = await db.run(
      `INSERT INTO order_messages (order_id, sender_type, sender_id, body, created_at)
       VALUES ($1, $2, $3, $4, $5) RETURNING *`,
      orderId, senderType, senderId, body, now,
    );
    const message = result.rows[0];
    await queueOrderMessage(db, order, senderType, message.id);
    return message;
  });
}

export const messagesRouter = Router();

// POST /api/orders/:id/messages — le client écrit au livreur de SA
// commande (en cours : ni terminée ni annulée).
messagesRouter.post('/orders/:id/messages', requireAuth, requireVerifiedCustomer, rateLimit({ max: 120 }), async (req, res) => {
  const id = Number(req.params.id);
  const order = await get('SELECT * FROM orders WHERE id = $1', id);
  if (!order || order.customer_id !== req.customer.id) {
    return res.status(404).json({ ok: false, error: 'order_not_found' });
  }
  if (order.status === 'terminee' || order.status === 'annulee') {
    return res.status(409).json({ ok: false, error: 'order_closed' });
  }
  const checked = validateMessageBody(req.body?.body);
  if (!checked.ok) {
    return res.status(400).json({ ok: false, error: checked.error });
  }
  let message;
  try {
    message = await insertMessageWithNotification(
      id, 'client', req.customer.id, checked.body);
  } catch (err) {
    if (err.code === 'order_closed') {
      return res.status(409).json({ ok: false, error: 'order_closed' });
    }
    throw err;
  }
  return res.status(201).json({ ok: true, message: publicMessage(message) });
});

// POST /api/courier/deliveries/:id/messages — le livreur écrit au
// client de SA livraison assignée (en cours).
messagesRouter.post(
  '/courier/deliveries/:id/messages',
  requireCourier,
  requireCourierBusiness,
  rateLimit({ max: 120 }),
  async (req, res) => {
    const id = Number(req.params.id);
    const order = await get('SELECT * FROM orders WHERE id = $1', id);
    if (!order || order.courier_id !== req.courier.id) {
      return res.status(404).json({ ok: false, error: 'order_not_found' });
    }
    if (order.status === 'terminee' || order.status === 'annulee') {
      return res.status(409).json({ ok: false, error: 'order_closed' });
    }
    const checked = validateMessageBody(req.body?.body);
    if (!checked.ok) {
      return res.status(400).json({ ok: false, error: checked.error });
    }
    let message;
    try {
      message = await insertMessageWithNotification(
        id, 'courier', req.courier.id, checked.body);
    } catch (err) {
      if (err.code === 'order_closed') {
        return res.status(409).json({ ok: false, error: 'order_closed' });
      }
      throw err;
    }
    return res.status(201).json({ ok: true, message: publicMessage(message) });
  },
);

// GET /api/orders/:id/messages — les messages d'une commande, pour
// le client de la commande, le livreur assigné ou l'admin. Les
// autres (autre client, livreur non assigné) → 404.
messagesRouter.get('/orders/:id/messages', requireAnyAuth, async (req, res) => {
  const id = Number(req.params.id);
  const order = await get('SELECT * FROM orders WHERE id = $1', id);
  if (!order) {
    return res.status(404).json({ ok: false, error: 'order_not_found' });
  }
  const party = req.notifyOwner;
  if (party.type === 'client' && order.customer_id !== party.id) {
    return res.status(404).json({ ok: false, error: 'order_not_found' });
  }
  if (party.type === 'courier' && order.courier_id !== party.id) {
    return res.status(404).json({ ok: false, error: 'order_not_found' });
  }
  // Le commerce n'est pas partie à la conversation client-livreur.
  if (party.type === 'merchant') {
    return res.status(404).json({ ok: false, error: 'order_not_found' });
  }
  const limit = Math.min(500, Math.max(1, Math.floor(Number(req.query.limit)) || 200));
  const offset = Math.min(100000, Math.max(0, Math.floor(Number(req.query.offset)) || 0));
  const rows = await all(
    'SELECT * FROM order_messages WHERE order_id = $1 ORDER BY id LIMIT $2 OFFSET $3',
    id,
    limit,
    offset,
  );
  return res.json({ ok: true, messages: rows.map(publicMessage) });
});
