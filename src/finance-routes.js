// Routes finance v1.0 : admin Finances/Tarification, relevés
// commerce/livreur (propriétaires seulement), versements en
// modèle/états seulement — aucun prestataire branché, aucune
// dépense, en attendant la décision de Riad et la compagnie.
import { Router } from 'express';
import { all, get, run, transaction } from './db.js';
import { logAdminEvent, requireAdmin } from './admin.js';
import { requireMerchant, requireMerchantBusiness } from './merchants.js';
import { requireCourier, requireCourierBusiness } from './courier.js';
import {
  computePricing,
  courierPayBreakdown,
  createPricingVersion,
  getActivePricing,
  listPricingVersions,
  normalizePricingParams,
  simulatedPaymentFeeCents,
} from './finance-core.js';

export const financeRouter = Router();
export const adminFinanceRouter = Router();
adminFinanceRouter.use(requireAdmin);

function snapshotOf(row) {
  if (!row?.finance_snapshot) return null;
  return typeof row.finance_snapshot === 'string'
    ? JSON.parse(row.finance_snapshot) : row.finance_snapshot;
}

// --- Admin : tarification versionnée ---

// GET /api/admin/pricing — version active + historique.
adminFinanceRouter.get('/pricing', async (req, res) => {
  const active = await getActivePricing();
  const versions = await listPricingVersions();
  return res.json({ ok: true, active, versions });
});

// PATCH /api/admin/pricing — nouvelle version (jamais de
// modification rétroactive). Corps : { params, reason,
// effective_at?, expected_version? }. Raison obligatoire,
// journal immuable (version + événement admin).
adminFinanceRouter.patch('/pricing', async (req, res) => {
  const body = req.body || {};
  const reason = String(body.reason || '').trim();
  if (!reason) {
    return res.status(400).json({ ok: false, error: 'reason_required' });
  }
  const active = await getActivePricing();
  const { params, error, field } = normalizePricingParams(
    body.params || {}, active.params,
  );
  if (error) return res.status(400).json({ ok: false, error, field });
  let effectiveAt = new Date().toISOString();
  if (body.effective_at != null) {
    const t = new Date(body.effective_at).getTime();
    if (!Number.isFinite(t)) {
      return res.status(400).json({ ok: false, error: 'effective_at_invalid' });
    }
    effectiveAt = new Date(t).toISOString();
  }
  let created;
  try {
    created = await transaction(async (db) => {
      const last = await db.get(
        'SELECT COALESCE(MAX(version), 0)::int AS v FROM pricing_versions',
      );
      if (body.expected_version != null &&
          Number(body.expected_version) !== (last?.v || 0)) {
        throw Object.assign(
          new Error('pricing_version_conflict'),
          { code: 'pricing_version_conflict' },
        );
      }
      return createPricingVersion(db, {
        params,
        effectiveAt,
        createdBy: req.admin?.via === 'jwt'
          ? `admin:${req.admin.email || 'jwt'}` : 'admin:token',
        reason: reason.slice(0, 500),
      });
    });
  } catch (err) {
    if (err.code === 'pricing_version_conflict') {
      return res.status(409).json({ ok: false, error: err.code });
    }
    throw err;
  }
  await logAdminEvent(req, 'pricing_version_created', {
    version: created.version, effective_at: created.effective_at,
  });
  return res.status(201).json({ ok: true, pricing: created });
});

// POST /api/admin/finance/simulate — simulateur, mêmes
// formules, aucun effet production.
adminFinanceRouter.post('/finance/simulate', async (req, res) => {
  const body = req.body || {};
  const active = await getActivePricing();
  const { params, error, field } = normalizePricingParams(
    body.params || {}, active.params,
  );
  if (error) return res.status(400).json({ ok: false, error, field });
  try {
    const finance = computePricing({
      subtotalProductsCents: body.subtotal_products_cents,
      distanceMeters: body.distance_meters ?? null,
      tipCents: body.tip_cents ?? 0,
      mode: body.mode || 'livraison',
      params,
      commissionBpsOverride: body.commission_bps_override ?? null,
    });
    const simulatedFee = simulatedPaymentFeeCents(
      finance.customer_pre_tax_cents, params,
    );
    return res.json({
      ok: true,
      simulation: {
        ...finance,
        simulated_payment_fee_cents: simulatedFee,
        contribution_after_simulated_fee_cents:
          finance.platform_contribution_cents - simulatedFee,
      },
    });
  } catch (err) {
    return res.status(400).json({ ok: false, error: err.code || 'simulate_invalid' });
  }
});

// GET /api/admin/finance/summary — GMV, commissions, service,
// livraison/pourboires dus, compléments, marge contributive.
// Filtres : from, to (ISO), merchant_id, courier_id, zone.
adminFinanceRouter.get('/finance/summary', async (req, res) => {
  const clauses = ["o.finance_snapshot IS NOT NULL", "o.status <> 'annulee'"];
  const args = [];
  const add = (clause, value) => { args.push(value); clauses.push(clause.replace('?', `$${args.length}`)); };
  if (req.query.from) add('o.created_at >= ?', String(req.query.from));
  if (req.query.to) add('o.created_at <= ?', String(req.query.to));
  if (req.query.merchant_id) add('o.merchant_id = ?', Number(req.query.merchant_id));
  if (req.query.courier_id) add('o.courier_id = ?', Number(req.query.courier_id));
  if (req.query.zone) add('o.delivery_zone = ?', String(req.query.zone));
  const rows = await all(
    `SELECT o.* FROM orders o WHERE ${clauses.join(' AND ')} ORDER BY o.id`,
    ...args,
  );
  const sum = (fn) => rows.reduce((s, r) => s + (fn(r) || 0), 0);
  const snap = (r) => snapshotOf(r) || {};
  const summary = {
    orders: rows.length,
    gmv_products_cents: sum((r) => r.subtotal_products_cents),
    commissions_cents: sum((r) => r.commission_cents),
    service_fees_cents: sum((r) => r.service_fee_cents),
    // Règle 2026-12-30 : dû livreur selon le snapshot
    // d'assignation (voiture Soukly = pourboire seulement,
    // livraison retenue par Soukly à part).
    delivery_fees_due_cents: sum(
      (r) => courierPayBreakdown(r).delivery_fee_cents),
    platform_delivery_cents: sum(
      (r) => courierPayBreakdown(r).platform_delivery_cents),
    tips_due_cents: sum((r) => r.tip_cents),
    complements_cents: sum(
      (r) => courierPayBreakdown(r).complement_cents),
    courier_guaranteed_cents: sum(
      (r) => courierPayBreakdown(r).guaranteed_cents),
    merchant_net_cents: sum((r) => r.merchant_net_cents),
    platform_gross_cents: sum((r) => r.platform_gross_cents),
    platform_contribution_cents: sum(
      (r) => snap(r).platform_contribution_cents),
    taxes_cents: sum((r) => (r.tps_cents || 0) + (r.tvq_cents || 0)),
    customer_total_cents: sum((r) => r.total_cents),
    orders_without_tip: rows.filter((r) => !r.tip_cents).length,
    orders_grouped: 0,
  };
  const grouped = await get(
    `SELECT COUNT(DISTINCT order_id)::int AS n FROM batching_assignments`,
  ).catch(() => ({ n: 0 }));
  summary.orders_grouped = grouped?.n || 0;
  const ledger = await get(
    `SELECT COALESCE(SUM(amount_cents), 0)::int AS balance,
            COUNT(*)::int AS entries FROM finance_ledger`,
  );
  const payouts = await all(
    `SELECT status, COUNT(*)::int AS n,
            COALESCE(SUM(total_cents), 0)::int AS total
       FROM payout_batches GROUP BY status`,
  );
  return res.json({
    ok: true,
    summary,
    ledger: { balance_cents: ledger.balance, entries: ledger.entries },
    payouts_by_status: Object.fromEntries(
      payouts.map((r) => [r.status, { count: r.n, total_cents: r.total }]),
    ),
  });
});

// --- Versements : modèle/états seulement ---

// GET /api/admin/finance/payouts
adminFinanceRouter.get('/finance/payouts', async (req, res) => {
  const rows = await all(
    'SELECT * FROM payout_batches ORDER BY id DESC LIMIT 100',
  );
  return res.json({ ok: true, payouts: rows });
});

// POST /api/admin/finance/payouts — regroupe les écritures
// éligibles (commandes terminées, pas encore versées) d'un
// bénéficiaire dans un lot en attente d'approbation. Aucun
// paiement réel n'est émis.
adminFinanceRouter.post('/finance/payouts', async (req, res) => {
  const type = String(req.body?.beneficiary_type || '');
  const beneficiaryId = Number(req.body?.beneficiary_id);
  if (!['merchant', 'courier'].includes(type) ||
      !Number.isInteger(beneficiaryId) || beneficiaryId <= 0) {
    return res.status(400).json({ ok: false, error: 'beneficiary_invalid' });
  }
  const entryType = type === 'merchant'
    ? 'merchant_net_due' : 'courier_guarantee_assigned';
  const created = await transaction(async (db) => {
    // FIN-LIV-01-R1 : sérialiser les créations de lots d'un même
    // bénéficiaire. Deux POST simultanés : le second attend la
    // fin du premier, relit les allocations commises et répond
    // 409 nothing_to_pay_out, jamais un double lot ni un 500.
    await db.get(
      'SELECT pg_advisory_xact_lock(hashtext($1))',
      `payout:${type}:${beneficiaryId}`,
    );
    // FIN-LIV-01 : un livreur n'est éligible que pour le solde
    // NET de ses épisodes sur une commande terminée dont il est
    // le livreur ACTUEL. Un premier livreur retiré/réattribué
    // (solde net 0 après contre-écriture) n'entre jamais dans
    // un lot.
    // FIN-LIV-01-R1 : éligible = net MOINS déjà alloué dans des
    // lots en attente/approuvés/payés pour la même obligation
    // (commande + livreur). Les lots annulés/échoués libèrent
    // le solde. La dernière écriture d'assignation est choisie
    // indépendamment de payout_items : un vieil épisode annulé
    // ne peut plus rouvrir le même solde.
    const entries = type === 'courier'
      ? await db.all(
        `SELECT latest.id, net.order_id,
                (net.amount_cents
                  - COALESCE(alloc.amount_cents, 0))::int
                  AS amount_cents
           FROM (
             SELECT fl.order_id,
                    SUM(fl.amount_cents)::int AS amount_cents
               FROM finance_ledger fl
               JOIN orders o ON o.id = fl.order_id
              WHERE fl.beneficiary_type = 'courier'
                AND fl.beneficiary_id = $1
                AND fl.entry_type IN (
                  'courier_guarantee_assigned',
                  'courier_guarantee_unassigned_reversal')
                AND o.status = 'terminee'
                AND o.courier_id = $1
              GROUP BY fl.order_id
             HAVING SUM(fl.amount_cents) > 0
           ) net
           LEFT JOIN LATERAL (
             SELECT COALESCE(SUM(pi.amount_cents), 0)::int
                      AS amount_cents
               FROM payout_items pi
               JOIN payout_batches pb
                 ON pb.id = pi.payout_batch_id
               JOIN finance_ledger fl3
                 ON fl3.id = pi.ledger_entry_id
              WHERE pb.beneficiary_type = 'courier'
                AND pb.beneficiary_id = $1
                AND pb.status IN (
                  'pending_approval', 'approved', 'paid')
                AND COALESCE(pi.order_id, fl3.order_id)
                      = net.order_id
           ) alloc ON true
           JOIN LATERAL (
             SELECT fl2.id FROM finance_ledger fl2
              WHERE fl2.order_id = net.order_id
                AND fl2.beneficiary_type = 'courier'
                AND fl2.beneficiary_id = $1
                AND fl2.entry_type = 'courier_guarantee_assigned'
              ORDER BY fl2.id DESC LIMIT 1
           ) latest ON true
          WHERE net.amount_cents
                  - COALESCE(alloc.amount_cents, 0) > 0
          ORDER BY latest.id`,
        beneficiaryId,
      )
      : await db.all(
        `SELECT fl.* FROM finance_ledger fl
           JOIN orders o ON o.id = fl.order_id
          WHERE fl.entry_type = $1 AND fl.beneficiary_type = $2
            AND fl.beneficiary_id = $3 AND o.status = 'terminee'
            AND NOT EXISTS (
              SELECT 1 FROM payout_items pi
               JOIN payout_batches pb
                 ON pb.id = pi.payout_batch_id
               WHERE pi.ledger_entry_id = fl.id
                 AND pb.status IN (
                   'pending_approval', 'approved', 'paid'))
          ORDER BY fl.id FOR UPDATE OF fl`,
        entryType, type, beneficiaryId,
      );
    if (entries.length === 0) return null;
    const total = entries.reduce((s, e) => s + e.amount_cents, 0);
    const now = new Date().toISOString();
    const batch = await db.run(
      `INSERT INTO payout_batches
         (beneficiary_type, beneficiary_id, status, total_cents,
          created_by, created_at, updated_at)
       VALUES ($1, $2, 'pending_approval', $3, $4, $5, $5)
       RETURNING *`,
      type, beneficiaryId, total,
      req.admin?.via === 'jwt' ? 'admin:jwt' : 'admin:token', now,
    );
    for (const entry of entries) {
      await db.run(
        `INSERT INTO payout_items
           (payout_batch_id, ledger_entry_id, amount_cents,
            order_id, beneficiary_type, beneficiary_id, created_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7)`,
        batch.rows[0].id, entry.id, entry.amount_cents,
        entry.order_id ?? null, type, beneficiaryId, now,
      );
    }
    return { ...batch.rows[0], items: entries.length };
  });
  if (!created) {
    return res.status(409).json({ ok: false, error: 'nothing_to_pay_out' });
  }
  await logAdminEvent(req, 'payout_batch_created', {
    payout_id: created.id, beneficiary_type: type,
    beneficiary_id: beneficiaryId, total_cents: created.total_cents,
  });
  return res.status(201).json({ ok: true, payout: created });
});

// PATCH /api/admin/finance/payouts/:id — approuver/annuler un
// lot (états seulement ; 'paid' exige une référence externe
// saisie par l'admin après un versement réel hors système).
adminFinanceRouter.patch('/finance/payouts/:id', async (req, res) => {
  const id = Number(req.params.id);
  const status = String(req.body?.status || '');
  if (!['approved', 'cancelled', 'paid', 'failed'].includes(status)) {
    return res.status(400).json({ ok: false, error: 'status_invalid' });
  }
  const reference = String(req.body?.external_reference || '').trim() || null;
  if (status === 'paid' && !reference) {
    return res.status(400).json({ ok: false, error: 'external_reference_required' });
  }
  const result = await run(
    `UPDATE payout_batches
        SET status = $1, external_reference = COALESCE($2, external_reference),
            updated_at = $3
      WHERE id = $4 AND status IN ('pending_approval', 'approved')
      RETURNING *`,
    status, reference, new Date().toISOString(), id,
  );
  if (result.rows.length === 0) {
    return res.status(409).json({ ok: false, error: 'payout_closed' });
  }
  await logAdminEvent(req, 'payout_batch_updated', {
    payout_id: id, status,
  });
  return res.json({ ok: true, payout: result.rows[0] });
});

// --- Relevés propriétaires ---

function statementRow(row, audience = 'merchant') {
  const snap = snapshotOf(row);
  // Relevé livreur : gain selon le snapshot d'assignation
  // (voiture Soukly = pourboire seulement, livraison jamais
  // présentée comme gain). Relevé commerce inchangé.
  const pay = audience === 'courier' ? courierPayBreakdown(row) : null;
  return {
    order_id: row.id,
    status: row.status,
    created_at: row.created_at,
    subtotal_products_cents: row.subtotal_products_cents ?? null,
    commission_cents: row.commission_cents ?? null,
    service_fee_cents: row.service_fee_cents,
    delivery_fee_cents: pay
      ? pay.delivery_fee_cents : row.delivery_fee_cents,
    tip_cents: row.tip_cents,
    complement_cents: pay
      ? pay.complement_cents : (row.complement_cents ?? 0),
    courier_guaranteed_cents: pay
      ? pay.guaranteed_cents
      : (row.courier_guaranteed_cents ?? null),
    courier_vehicle_ownership: pay
      ? pay.vehicle_ownership
      : (row.courier_vehicle_ownership ?? null),
    merchant_net_cents: row.merchant_net_cents ?? null,
    total_cents: row.total_cents,
    pricing_version: snap?.pricing_version ?? null,
  };
}

function sendStatement(req, res, rows, totals) {
  if (String(req.query.format || '') === 'csv') {
    const header = Object.keys(rows[0] || statementRow({})).join(',');
    const lines = rows.map((r) => Object.values(r)
      .map((v) => (v == null ? '' : String(v))).join(','));
    res.setHeader('Content-Type', 'text/csv; charset=utf-8');
    return res.send([header, ...lines].join('\n'));
  }
  return res.json({ ok: true, statement: rows, totals });
}

// GET /api/merchants/me/finance/statement (?format=csv)
financeRouter.get(
  '/merchants/me/finance/statement',
  requireMerchant, requireMerchantBusiness,
  async (req, res) => {
    const rows = await all(
      `SELECT * FROM orders WHERE merchant_id = $1
         AND finance_snapshot IS NOT NULL ORDER BY id DESC LIMIT 500`,
      req.merchant.id,
    );
    const statement = rows.map((r) => statementRow(r, 'merchant'));
    return sendStatement(req, res, statement, {
      orders: statement.length,
      merchant_net_cents: statement.reduce(
        (s, r) => s + (r.merchant_net_cents || 0), 0),
      commissions_cents: statement.reduce(
        (s, r) => s + (r.commission_cents || 0), 0),
    });
  },
);

// GET /api/courier/finance/statement (?format=csv)
financeRouter.get(
  '/courier/finance/statement',
  requireCourier, requireCourierBusiness,
  async (req, res) => {
    const rows = await all(
      `SELECT * FROM orders WHERE courier_id = $1
         AND finance_snapshot IS NOT NULL ORDER BY id DESC LIMIT 500`,
      req.courier.id,
    );
    const statement = rows.map((r) => statementRow(r, 'courier'));
    return sendStatement(req, res, statement, {
      orders: statement.length,
      courier_guaranteed_cents: statement.reduce(
        (s, r) => s + (r.courier_guaranteed_cents || 0), 0),
      complements_cents: statement.reduce(
        (s, r) => s + (r.complement_cents || 0), 0),
    });
  },
);
