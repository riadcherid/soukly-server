// SAV-01 fondation (2026-12-28) : tickets d'assistance client
// minimaux et sûrs. Le client connecté crée un ticket (lié à SA
// commande seulement), voit les siens ; l'admin liste et change
// le statut. Aucune action financière (remboursement, crédit),
// aucune notification, aucun SLA : ce sont les étapes P0-A/P0-B
// et les décisions de Riad documentées dans le compte rendu.
import { Router } from 'express';
import { all, get, run } from './db.js';
import { requireAuth, requireVerifiedCustomer } from './auth.js';
import { requireAdmin } from './admin.js';
import { rateLimit } from './rate-limit.js';

export const SUPPORT_CATEGORIES = [
  'commande', 'livraison', 'paiement', 'produit', 'compte', 'autre',
];
export const SUPPORT_STATUSES = ['open', 'in_progress', 'resolved', 'closed'];

/// Validation pure d'un ticket. Renvoie { error } ou { fields }.
export function validateSupportTicket(body) {
  const category = String(body?.category || '').trim();
  if (!SUPPORT_CATEGORIES.includes(category)) {
    return { error: 'category_invalid' };
  }
  const subject = String(body?.subject || '').trim();
  if (subject.length < 3 || subject.length > 160) {
    return { error: 'subject_invalid' };
  }
  const message = String(body?.message || '').trim();
  if (message.length < 10 || message.length > 2000) {
    return { error: 'message_invalid' };
  }
  let orderId = null;
  if (body?.order_id != null && body.order_id !== '') {
    orderId = Number(body.order_id);
    if (!Number.isInteger(orderId) || orderId <= 0) {
      return { error: 'order_invalid' };
    }
  }
  return { fields: { category, subject, message, order_id: orderId } };
}

function publicTicket(row) {
  return {
    id: row.id,
    order_id: row.order_id ?? null,
    category: row.category,
    subject: row.subject,
    message: row.message,
    status: row.status,
    created_at: row.created_at,
    updated_at: row.updated_at,
  };
}

export const supportRouter = Router();

// POST /api/support/tickets — créer un ticket (client vérifié).
supportRouter.post(
  '/support/tickets',
  requireAuth, requireVerifiedCustomer, rateLimit({ max: 30 }),
  async (req, res) => {
    const { error, fields } = validateSupportTicket(req.body);
    if (error) return res.status(400).json({ ok: false, error });
    if (fields.order_id != null) {
      const order = await get(
        'SELECT id FROM orders WHERE id = $1 AND customer_id = $2',
        fields.order_id, req.customer.id,
      );
      if (!order) {
        return res.status(404).json({ ok: false, error: 'order_not_found' });
      }
    }
    const now = new Date().toISOString();
    const result = await run(
      `INSERT INTO support_tickets
         (customer_id, order_id, category, subject, message,
          status, created_at, updated_at)
       VALUES ($1, $2, $3, $4, $5, 'open', $6, $6) RETURNING *`,
      req.customer.id, fields.order_id, fields.category,
      fields.subject, fields.message, now,
    );
    return res.status(201).json({ ok: true, ticket: publicTicket(result.rows[0]) });
  },
);

// GET /api/support/tickets/mine — mes tickets.
supportRouter.get(
  '/support/tickets/mine',
  requireAuth, requireVerifiedCustomer,
  async (req, res) => {
    const rows = await all(
      `SELECT * FROM support_tickets WHERE customer_id = $1
       ORDER BY id DESC LIMIT 100`,
      req.customer.id,
    );
    return res.json({ ok: true, tickets: rows.map(publicTicket) });
  },
);

export const adminSupportRouter = Router();

// GET /api/admin/support/tickets — file admin (filtre ?status=).
adminSupportRouter.get('/support/tickets', requireAdmin, async (req, res) => {
  const status = String(req.query.status || '').trim();
  if (status && !SUPPORT_STATUSES.includes(status)) {
    return res.status(400).json({ ok: false, error: 'status_invalid' });
  }
  const rows = status
    ? await all(
        `SELECT * FROM support_tickets WHERE status = $1
         ORDER BY id DESC LIMIT 200`, status)
    : await all(
        'SELECT * FROM support_tickets ORDER BY id DESC LIMIT 200');
  return res.json({
    ok: true,
    tickets: rows.map((row) => ({
      ...publicTicket(row), customer_id: row.customer_id,
    })),
  });
});

// PATCH /api/admin/support/tickets/:id/status — statut admin,
// transition conditionnelle au statut lu (409 si bougé).
adminSupportRouter.patch(
  '/support/tickets/:id/status', requireAdmin, async (req, res) => {
    const id = Number(req.params.id);
    const status = String(req.body?.status || '').trim();
    if (!SUPPORT_STATUSES.includes(status)) {
      return res.status(400).json({ ok: false, error: 'status_invalid' });
    }
    const ticket = await get(
      'SELECT * FROM support_tickets WHERE id = $1', id);
    if (!ticket) {
      return res.status(404).json({ ok: false, error: 'ticket_not_found' });
    }
    const result = await run(
      `UPDATE support_tickets SET status = $1, updated_at = $2
       WHERE id = $3 AND status = $4 RETURNING *`,
      status, new Date().toISOString(), id, ticket.status,
    );
    if (result.rows.length === 0) {
      return res.status(409).json({ ok: false, error: 'transition_invalid' });
    }
    return res.json({ ok: true, ticket: publicTicket(result.rows[0]) });
  },
);
