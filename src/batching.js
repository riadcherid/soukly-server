// Smart Batching — service + API (phase 1 serveur, demande Riad
// 2026-12-28). Moteur pur dans batching-engine.js ; ici : accès
// base, offres d'attribution (accepter/refuser), cycle
// d'attribution, ETA client, configuration et statistiques admin.
//
// Règles de sécurité : permissions par rôle sur chaque route,
// aucune donnée personnelle d'un autre client (DTO minimal avant
// acceptation, comme S04), anti-double-attribution par verrous
// transactionnels + index unique partiel (une offre proposée par
// commande), ancien accès admin par jeton inchangé (requireAdmin).
// Désactivé par défaut : comportement actuel inchangé tant que
// l'admin n'active pas (enabled) dans la configuration.
import { Router } from 'express';
import { all, get, run, transaction } from './db.js';
import { getSetting, logAdminEvent, requireAdmin } from './admin.js';
import { requireCourier, requireCourierBusiness } from './courier.js';
import {
  assertCourierCapacity,
  lockEligibleCourier,
} from './courier-assignment.js';
import { requireAuth, requireVerifiedCustomer } from './auth.js';
import { loadOrderWithItems, publicCourierRequestOrder } from './orders.js';
import {
  queueCourierRequestAccepted,
  queuePush,
} from './outbox.js';
import {
  courierPayBreakdown,
  normalizeVehicleOwnership,
  recordCourierAssignment,
} from './finance-core.js';
import {
  chooseBatchingMode,
  evaluateCandidate,
  normalizeBatchingConfig,
  planRoute,
  rankCouriers,
  waitingEtaAt,
} from './batching-engine.js';

const ACTIVE_STATUSES = ['en_preparation', 'prete', 'en_livraison'];
const PENDING_STATUSES = ['en_preparation', 'prete'];
const REFUSAL_EXCLUSION_MINUTES = 30;
const DELAY_NOTIFY_THRESHOLD_MINUTES = 5;

export async function getBatchingConfig(db = { get }) {
  const stored = await db.get(
    "SELECT value FROM settings WHERE key = 'smart_batching'",
  );
  let parsed = null;
  try { parsed = stored ? JSON.parse(stored.value) : null; } catch { parsed = null; }
  return normalizeBatchingConfig(parsed);
}

async function saveBatchingConfig(config) {
  await run(
    `INSERT INTO settings (key, value, updated_at)
     VALUES ('smart_batching', $1, $2)
     ON CONFLICT (key) DO UPDATE
     SET value = EXCLUDED.value, updated_at = EXCLUDED.updated_at`,
    JSON.stringify(config),
    new Date().toISOString(),
  );
}

/// Revenu livreur garanti (finance v1.0) : 100 % livraison +
/// 100 % pourboire + complément Soukly, figé au snapshot.
/// Voiture Soukly (règle 2026-12-30) : pourboire seulement.
export function courierEarningsCents(order, vehicleOwnership = null) {
  return courierPayBreakdown(
    order, undefined, vehicleOwnership,
  ).guaranteed_cents;
}
export { courierPayBreakdown };

function toMs(iso) {
  const t = iso ? new Date(iso).getTime() : NaN;
  return Number.isFinite(t) ? t : null;
}

/// Convertit une ligne commande (+ commerce joint) au format du
/// moteur. Coordonnées ramassage : celles de la demande, sinon
/// celles du commerce ; livraison : celles stockées sur la
/// commande. Absentes = null, le moteur refuse proprement.
export function toEngineOrder(row, config) {
  const pickupLat = row.pickup_latitude ?? row.merchant_latitude;
  const pickupLng = row.pickup_longitude ?? row.merchant_longitude;
  const prepMinutes = Number(row.merchant_prep_time_minutes);
  let readyAt = null;
  if (row.status === 'en_preparation' && Number.isFinite(prepMinutes) && prepMinutes > 0) {
    const base = toMs(row.accepted_at) ?? toMs(row.created_at);
    if (base != null) readyAt = base + prepMinutes * 60000;
  }
  const deadlineBase = toMs(row.delivery_deadline_at) ??
    ((toMs(row.courier_requested_at) ?? toMs(row.created_at)) +
      config.max_delivery_minutes * 60000);
  return {
    id: row.id,
    pickup: pickupLat != null && pickupLng != null
      ? { lat: Number(pickupLat), lng: Number(pickupLng) }
      : null,
    dropoff: row.delivery_latitude != null && row.delivery_longitude != null
      ? { lat: Number(row.delivery_latitude), lng: Number(row.delivery_longitude) }
      : null,
    // LIV-TRIP-03 : ramassé seulement si confirmé (picked_up_at),
    // pas dès le départ vers le commerce — ETA/conservation sur
    // le vrai ramassage.
    picked_up: Boolean(row.picked_up_at),
    picked_up_at: toMs(row.picked_up_at),
    ready_at: readyAt,
    deadline_at: Number.isFinite(deadlineBase) ? deadlineBase : null,
    size_units: Number(row.size_units) || 1,
    temperature_class: row.temperature_class || 'ambient',
  };
}

const ORDER_SELECT = `
  SELECT o.*, m.name AS merchant_name,
         m.latitude AS merchant_latitude,
         m.longitude AS merchant_longitude,
         m.prep_time_minutes AS merchant_prep_time_minutes
  FROM orders o LEFT JOIN merchants m ON m.id = o.merchant_id`;

async function loadActiveOrdersByCourier(db, config) {
  const rows = await db.all(
    `${ORDER_SELECT}
     WHERE o.courier_id IS NOT NULL AND o.mode = 'livraison'
       AND o.status = ANY($1) ORDER BY o.id`,
    ACTIVE_STATUSES,
  );
  const byCourier = new Map();
  for (const row of rows) {
    const list = byCourier.get(row.courier_id) || [];
    list.push(row);
    byCourier.set(row.courier_id, list);
  }
  return byCourier;
}

/// Livreurs éligibles : approuvés, double vérification, déclarés
/// disponibles OU déjà en livraison, position GPS fraîche connue
/// (sans position, aucune évaluation honnête possible).
async function loadEligibleCouriers(db, config, now) {
  const rows = await db.all(
    `SELECT c.*, p.lat AS pos_lat, p.lng AS pos_lng,
            p.updated_at AS pos_updated_at
     FROM couriers c
     LEFT JOIN courier_live_positions p ON p.courier_id = c.id
     WHERE (c.status = 'approuve' OR c.status IS NULL)
       AND c.email_verified_at IS NOT NULL
       AND c.phone_verified_at IS NOT NULL`,
  );
  const activeByCourier = await loadActiveOrdersByCourier(db, config);
  const maxAgeMs = config.position_max_age_minutes * 60000;
  const couriers = [];
  for (const row of rows) {
    const activeRows = activeByCourier.get(row.id) || [];
    if (!row.batching_available && activeRows.length === 0) continue;
    const posAt = toMs(row.pos_updated_at);
    const fresh = posAt != null && now - posAt <= maxAgeMs &&
      row.pos_lat != null && row.pos_lng != null;
    couriers.push({
      id: row.id,
      name: row.name || row.username,
      vehicle_type: row.vehicle_type,
      vehicle_ownership: row.vehicle_ownership || 'personnel',
      capacity_units: row.capacity_units,
      batching_available: Boolean(row.batching_available),
      position: fresh ? { lat: Number(row.pos_lat), lng: Number(row.pos_lng) } : null,
      position_updated_at: row.pos_updated_at ?? null,
      active_rows: activeRows,
      active_orders: activeRows.map((r) => toEngineOrder(r, config)),
    });
  }
  return couriers;
}

async function loadPendingOrders(db) {
  return db.all(
    `${ORDER_SELECT}
     WHERE o.courier_requested_at IS NOT NULL AND o.courier_id IS NULL
       AND o.mode = 'livraison' AND o.status = ANY($1)
     ORDER BY o.courier_requested_at, o.id`,
    PENDING_STATUSES,
  );
}

async function expireOffers(db, nowIso) {
  await db.run(
    `UPDATE batching_offers SET status = 'expired', decided_at = $1
     WHERE status = 'proposed' AND expires_at <= $1`,
    nowIso,
  );
}

/// Met à jour les ETA des commandes d'un plan et prévient le
/// client si son ETA recule d'au moins le seuil (notification de
/// retard, sans aucune donnée des autres clients).
/// NOTIF-02 : mise à jour ETA + alerte de retard atomiques —
/// dans la transaction de l'appelant si `db` est fourni
/// (acceptation/assignation), sinon une transaction par commande
/// (position vivante : l'ETA commité et son alerte ne peuvent
/// pas être séparés par un crash).
async function applyPlanEtas(plan, { notifyDelay = true, db = null } = {}) {
  if (!plan?.deliveries) return;
  for (const [orderId, etaMs] of Object.entries(plan.deliveries)) {
    const etaIso = new Date(etaMs).toISOString();
    const apply = async (tx) => {
      const before = await tx.get(
        'SELECT customer_id, estimated_delivery_at, status FROM orders WHERE id = $1 FOR UPDATE',
        Number(orderId),
      );
      await tx.run(
        'UPDATE orders SET estimated_delivery_at = $1 WHERE id = $2 AND status NOT IN (\'terminee\', \'annulee\')',
        etaIso, Number(orderId),
      );
      const beforeMs = toMs(before?.estimated_delivery_at);
      if (
        notifyDelay && before?.customer_id && beforeMs != null &&
        etaMs - beforeMs >= DELAY_NOTIFY_THRESHOLD_MINUTES * 60000 &&
        ACTIVE_STATUSES.includes(before.status)
      ) {
        await queuePush(tx, 'client', before.customer_id, {
          title: 'Livraison légèrement retardée',
          body: 'Votre heure estimée de livraison a été mise à jour dans le suivi.',
          data: { type: 'delivery_delay', order_id: String(orderId) },
        }, `delivery_delay:${orderId}:${etaIso}`);
      }
    };
    if (db) await apply(db);
    else await transaction(apply);
  }
}

/// Cycle d'attribution : pour chaque commande en attente (plus
/// ancienne d'abord), classe les livreurs éligibles et propose la
/// commande au meilleur ; aucune attribution acceptable =
/// commande en attente avec ETA d'attente actualisée. Les offres
/// déjà proposées comptent comme charge provisoire du livreur.
export async function runBatchingCycle({ now = Date.now() } = {}) {
  const config = await getBatchingConfig();
  if (!config.enabled) return { enabled: false, offers_created: 0, waiting: 0 };
  const nowIso = new Date(now).toISOString();
  await expireOffers({ run }, nowIso);

  const db = { all, get, run };
  const pending = await loadPendingOrders(db);
  const couriers = await loadEligibleCouriers(db, config, now);
  const mode = chooseBatchingMode({
    availableCouriers: couriers.filter((c) => c.position).length,
    pendingOrders: pending.length,
    config,
  });

  // Charge provisoire : offres proposées non expirées.
  const proposed = await all(
    `SELECT bo.courier_id, o.*, m.latitude AS merchant_latitude,
            m.longitude AS merchant_longitude,
            m.prep_time_minutes AS merchant_prep_time_minutes
     FROM batching_offers bo JOIN orders o ON o.id = bo.order_id
     LEFT JOIN merchants m ON m.id = o.merchant_id
     WHERE bo.status = 'proposed'`,
  );
  const proposedOrderIds = new Set(proposed.map((r) => r.id));
  for (const row of proposed) {
    const courier = couriers.find((c) => c.id === row.courier_id);
    if (courier) courier.active_orders.push(toEngineOrder(row, config));
  }

  let offersCreated = 0;
  let waiting = 0;
  let queuePosition = 0;
  for (const row of pending) {
    if (proposedOrderIds.has(row.id)) continue;
    const refused = await all(
      `SELECT courier_id FROM batching_offers
       WHERE order_id = $1 AND status = 'refused'
         AND decided_at > $2`,
      row.id,
      new Date(now - REFUSAL_EXCLUSION_MINUTES * 60000).toISOString(),
    );
    const excluded = new Set(refused.map((r) => r.courier_id));
    const candidate = toEngineOrder(row, config);
    const ranked = rankCouriers({
      couriers: couriers.filter((c) => !excluded.has(c.id)),
      candidate, config, mode, now,
    });
    if (ranked.length === 0) {
      waiting += 1;
      await run(
        'UPDATE orders SET estimated_delivery_at = $1 WHERE id = $2 AND status NOT IN (\'terminee\', \'annulee\')',
        waitingEtaAt({ now, queuePosition, config }), row.id,
      );
      queuePosition += 1;
      continue;
    }
    const { courier, evaluation } = ranked[0];
    const expiresAt = new Date(now + config.offer_ttl_seconds * 1000).toISOString();
    let offer = null;
    try {
      offer = await transaction(async (tx) => {
        // LIV-OFFER-02 : verrou livreur + éligibilité + plafond
        // (actives + offres proposées) avant de réserver une
        // capacité par une nouvelle offre. Refus = pas d'offre.
        try {
          await lockEligibleCourier(tx, courier.id);
          await assertCourierCapacity(tx, courier.id, {
            maxOrders: config.modes[mode].max_orders, nowIso,
          });
        } catch (err) {
          if (err.status) return null;
          throw err;
        }
        const locked = await tx.get(
          'SELECT id, courier_id FROM orders WHERE id = $1 FOR UPDATE',
          row.id,
        );
        if (!locked || locked.courier_id != null) return null;
        const existing = await tx.get(
          `SELECT id FROM batching_offers
           WHERE order_id = $1 AND status = 'proposed'`,
          row.id,
        );
        if (existing) return null;
        // Gain de l'offre selon le type du livreur visé
        // (voiture Soukly = pourboire seulement), figé dans
        // l'offre avec le snapshot de propriété.
        const offerPay = courierPayBreakdown(
          row, undefined, courier.vehicle_ownership);
        const inserted = await tx.run(
          `INSERT INTO batching_offers
             (order_id, courier_id, status, mode, added_delay_minutes,
              detour_km, earnings_cents, route, expires_at, created_at,
              delivery_fee_cents, tip_cents, complement_cents,
              guaranteed_cents, courier_vehicle_ownership)
           VALUES ($1, $2, 'proposed', $3, $4, $5, $6, $7::jsonb, $8, $9,
                   $10, $11, $12, $6, $13)
           RETURNING *`,
          row.id, courier.id, mode,
          evaluation.max_added_delay_minutes, evaluation.detour_km,
          courierEarningsCents(row, courier.vehicle_ownership),
          JSON.stringify(evaluation.plan.steps), expiresAt, nowIso,
          offerPay.delivery_fee_cents,
          offerPay.tip_cents,
          offerPay.complement_cents,
          offerPay.vehicle_ownership,
        );
        // NOTIF-02 : ETA + notification d'offre, même
        // transaction que la création de l'offre.
        await tx.run(
          'UPDATE orders SET estimated_delivery_at = $1 WHERE id = $2 AND status NOT IN (\'terminee\', \'annulee\')',
          evaluation.candidate_eta_at, row.id,
        );
        await queuePush(tx, 'courier', courier.id, {
          title: 'Commande supplémentaire proposée',
          body: 'Une commande sur votre trajet vous est proposée dans l’espace livreur.',
          data: {
            type: 'batching_offer',
            offer_id: String(inserted.rows[0].id),
            order_id: String(row.id),
          },
        }, `batching_offer:${inserted.rows[0].id}`);
        return inserted.rows[0];
      });
    } catch (err) {
      // Index unique partiel : un cycle concurrent a déjà proposé.
      if (err.code !== '23505') throw err;
    }
    if (!offer) continue;
    offersCreated += 1;
    courier.active_orders.push(candidate);
  }
  return { enabled: true, mode, offers_created: offersCreated, waiting, pending: pending.length };
}

/// Déclencheur des hooks existants (demande de livreur, position) :
/// silencieux si désactivé, jamais bloquant pour la requête.
export async function maybeRunBatching() {
  try {
    return await runBatchingCycle();
  } catch (err) {
    console.error('[batching] cycle :', err.message);
    return { enabled: false, error: err.message };
  }
}

/// Garde de l'acceptation historique (premier qui accepte) quand
/// Smart Batching est activé : nombre max du mode et capacité.
export async function courierCanAcceptMore(courierId) {
  const config = await getBatchingConfig();
  if (!config.enabled) {
    // Plafond absolu finance v1.0 : jamais une 5e commande
    // simultanée, même batching désactivé / flux historique.
    const active = await get(
      `SELECT COUNT(*)::int AS n FROM orders
        WHERE courier_id = $1 AND mode = 'livraison'
          AND status = ANY($2)`,
      courierId, ACTIVE_STATUSES,
    );
    return active.n >= 4
      ? { ok: false, error: 'batching_max_orders', mode: 'shortage', max_orders: 4 }
      : { ok: true, max_orders: 4 };
  }
  const now = Date.now();
  const pending = await loadPendingOrders({ all, get, run });
  const couriers = await loadEligibleCouriers({ all, get, run }, config, now);
  const mode = chooseBatchingMode({
    availableCouriers: couriers.filter((c) => c.position).length,
    pendingOrders: pending.length, config,
  });
  const active = await get(
    `SELECT COUNT(*)::int AS n, COALESCE(SUM(size_units), 0)::int AS load
     FROM orders WHERE courier_id = $1 AND mode = 'livraison'
       AND status = ANY($2)`,
    courierId, ACTIVE_STATUSES,
  );
  if (active.n >= config.modes[mode].max_orders) {
    return { ok: false, error: 'batching_max_orders', mode,
      max_orders: config.modes[mode].max_orders };
  }
  return { ok: true, mode, max_orders: config.modes[mode].max_orders };
}

/// Enregistre la position vivante et recalcule itinéraire + ETA
/// des commandes actives du livreur (retard client notifié).
export async function recordLivePosition(courierId, lat, lng) {
  const nowIso = new Date().toISOString();
  await run(
    `INSERT INTO courier_live_positions (courier_id, lat, lng, updated_at)
     VALUES ($1, $2, $3, $4)
     ON CONFLICT (courier_id) DO UPDATE
     SET lat = EXCLUDED.lat, lng = EXCLUDED.lng,
         updated_at = EXCLUDED.updated_at`,
    courierId, lat, lng, nowIso,
  );
  const config = await getBatchingConfig();
  if (!config.enabled) return null;
  const rows = await all(
    `${ORDER_SELECT} WHERE o.courier_id = $1 AND o.mode = 'livraison'
       AND o.status = ANY($2) ORDER BY o.id`,
    courierId, ACTIVE_STATUSES,
  );
  if (rows.length === 0) return null;
  const plan = planRoute({
    start: { lat, lng },
    now: Date.now(),
    orders: rows.map((r) => toEngineOrder(r, config)),
    config,
  });
  if (plan) await applyPlanEtas(plan);
  return plan;
}

async function assignOrderToCourier(tx, {
  order, courier, evaluation, mode, via, nowIso, excludeOfferId = null,
  countProposed = true, expectedOwnership = null,
}) {
  // LIV-OFFER-02 garde centrale : éligibilité dure + plafond 4
  // sous verrou livreur, sur tout chemin batching/admin, force
  // incluse. Lève 409 si refusé (transaction annulée).
  const lockedCourier = await lockEligibleCourier(tx, courier.id);
  await assertCourierCapacity(tx, courier.id, {
    excludeOfferId, countProposed, nowIso,
  });
  // Snapshot propriété du véhicule à l'assignation (règle
  // 2026-12-30), lu sous verrou : l'historique ne bouge plus.
  const ownership = lockedCourier.vehicle_ownership || 'personnel';
  // FIN-LIV-02 : acceptation d'une offre = le snapshot de
  // l'offre fait foi. Si le type du livreur a changé entre la
  // proposition et l'acceptation, on refuse proprement (409)
  // plutôt que de payer un autre montant que celui promis et
  // accepté ; le cycle reproposera au montant corrigé.
  if (expectedOwnership != null &&
      normalizeVehicleOwnership(expectedOwnership) !==
        normalizeVehicleOwnership(ownership)) {
    const err = new Error('offer_vehicle_ownership_changed');
    err.status = 409;
    err.code = 'offer_vehicle_ownership_changed';
    throw err;
  }
  const updated = await tx.run(
    `UPDATE orders SET courier_id = $1, updated_at = $2,
       courier_vehicle_ownership = $4
     WHERE id = $3 AND courier_id IS NULL AND mode = 'livraison'
       AND status IN ('en_preparation', 'prete')
     RETURNING id`,
    courier.id, nowIso, order.id, ownership,
  );
  if (updated.rows.length === 0) return false;
  await recordCourierAssignment(tx, order, courier.id, ownership);
  await tx.run(
    `INSERT INTO batching_assignments
       (order_id, courier_id, mode, assigned_via, added_delay_minutes,
        detour_km, active_orders_at_assignment, created_at)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
    order.id, courier.id, mode, via,
    evaluation?.max_added_delay_minutes ?? null,
    evaluation?.detour_km ?? null,
    courier.active_orders?.length ?? 0, nowIso,
  );
  return true;
}

export const batchingRouter = Router();

// GET /api/courier/batching — état Smart Batching du livreur :
// commandes actives + revenu par commande et total, étapes dans
// l'ordre optimal, offres proposées (DTO minimal sans PII).
batchingRouter.get(
  '/courier/batching',
  requireCourier, requireCourierBusiness,
  async (req, res) => {
    const config = await getBatchingConfig();
    const now = Date.now();
    await expireOffers({ run }, new Date(now).toISOString());
    const rows = await all(
      `${ORDER_SELECT} WHERE o.courier_id = $1 AND o.mode = 'livraison'
         AND o.status = ANY($2) ORDER BY o.id`,
      req.courier.id, ACTIVE_STATUSES,
    );
    const position = await get(
      'SELECT lat, lng, updated_at FROM courier_live_positions WHERE courier_id = $1',
      req.courier.id,
    );
    const plan = position && rows.length
      ? planRoute({
          start: { lat: Number(position.lat), lng: Number(position.lng) },
          now,
          orders: rows.map((r) => toEngineOrder(r, config)),
          config,
        })
      : null;
    const orders = [];
    for (const row of rows) {
      const full = await loadOrderWithItems(row.id, { includeCourierPay: true });
      orders.push({
        ...full,
        earnings_cents: courierEarningsCents(row),
        pay_breakdown: courierPayBreakdown(row),
        estimated_delivery_at: plan?.deliveries?.[row.id]
          ? new Date(plan.deliveries[row.id]).toISOString()
          : row.estimated_delivery_at ?? null,
      });
    }
    const offerRows = await all(
      `SELECT bo.*, o.*, m.name AS merchant_name,
              bo.id AS offer_id, bo.mode AS offer_mode,
              bo.earnings_cents AS offer_earnings_cents,
              bo.expires_at AS offer_expires_at,
              bo.delivery_fee_cents AS offer_delivery_fee_cents,
              bo.tip_cents AS offer_tip_cents,
              bo.complement_cents AS offer_complement_cents,
              bo.guaranteed_cents AS offer_guaranteed_cents,
              bo.courier_vehicle_ownership
                AS offer_vehicle_ownership
       FROM batching_offers bo JOIN orders o ON o.id = bo.order_id
       LEFT JOIN merchants m ON m.id = o.merchant_id
       WHERE bo.courier_id = $1 AND bo.status = 'proposed'
         AND bo.expires_at > $2 ORDER BY bo.id`,
      req.courier.id, new Date(now).toISOString(),
    );
    const offers = offerRows.map((row) => ({
      offer_id: row.offer_id,
      mode: row.offer_mode,
      added_delay_minutes: row.added_delay_minutes == null
        ? null : Number(row.added_delay_minutes),
      detour_km: row.detour_km == null ? null : Number(row.detour_km),
      earnings_cents: row.offer_earnings_cents,
      pay_breakdown: {
        vehicle_ownership: row.offer_vehicle_ownership
          || req.courier.vehicle_ownership || 'personnel',
        delivery_fee_cents: row.offer_delivery_fee_cents ?? null,
        tip_cents: row.offer_tip_cents ?? null,
        complement_cents: row.offer_complement_cents ?? null,
        guaranteed_cents: row.offer_guaranteed_cents
          ?? row.offer_earnings_cents,
      },
      lot_total_guaranteed_cents:
        orders.reduce((sum, o) => sum + o.earnings_cents, 0) +
        (row.offer_guaranteed_cents ?? row.offer_earnings_cents),
      expires_at: row.offer_expires_at,
      route: row.route ?? [],
      order: publicCourierRequestOrder(
        row, row.offer_vehicle_ownership
          || req.courier.vehicle_ownership),
    }));
    const pending = await loadPendingOrders({ all, get, run });
    const couriers = await loadEligibleCouriers({ all, get, run }, config, now);
    return res.json({
      ok: true,
      enabled: config.enabled,
      mode: chooseBatchingMode({
        availableCouriers: couriers.filter((c) => c.position).length,
        pendingOrders: pending.length, config,
      }),
      available: Boolean(req.courier.batching_available),
      position_known: Boolean(position),
      orders,
      steps: plan?.steps ?? [],
      total_earnings_cents: orders.reduce((s, o) => s + o.earnings_cents, 0),
      offers,
    });
  },
);

// POST /api/courier/batching/availability — le livreur se déclare
// disponible (ou non) pour des commandes supplémentaires, avec
// position GPS facultative. Devenir disponible relance un cycle.
batchingRouter.post(
  '/courier/batching/availability',
  requireCourier, requireCourierBusiness,
  async (req, res) => {
    const available = req.body?.available === true;
    await run(
      'UPDATE couriers SET batching_available = $1 WHERE id = $2',
      available, req.courier.id,
    );
    const lat = Number(req.body?.lat);
    const lng = Number(req.body?.lng);
    if (Number.isFinite(lat) && Number.isFinite(lng) &&
        Math.abs(lat) <= 90 && Math.abs(lng) <= 180) {
      await recordLivePosition(req.courier.id, lat, lng);
    }
    if (available) maybeRunBatching();
    return res.json({ ok: true, available });
  },
);

// POST /api/courier/position — position GPS vivante (disponible
// ou en livraison) : itinéraire et ETA actualisés en retour.
batchingRouter.post(
  '/courier/position',
  requireCourier, requireCourierBusiness,
  async (req, res) => {
    const lat = Number(req.body?.lat);
    const lng = Number(req.body?.lng);
    if (!Number.isFinite(lat) || Math.abs(lat) > 90 ||
        !Number.isFinite(lng) || Math.abs(lng) > 180) {
      return res.status(400).json({ ok: false, error: 'position_invalid' });
    }
    const plan = await recordLivePosition(req.courier.id, lat, lng);
    return res.json({
      ok: true,
      position: { lat, lng, updated_at: new Date().toISOString() },
      steps: plan?.steps ?? [],
      deliveries: plan
        ? Object.fromEntries(Object.entries(plan.deliveries).map(
            ([id, ms]) => [id, new Date(ms).toISOString()]))
        : {},
    });
  },
);

// POST /api/courier/batching/offers/:id/accept — accepter une
// commande supplémentaire. Re-vérification complète des
// contraintes au moment de l'acceptation, sous verrous : deux
// acceptations concurrentes = une seule attribution.
batchingRouter.post(
  '/courier/batching/offers/:id/accept',
  requireCourier, requireCourierBusiness,
  async (req, res) => {
    const offerId = Number(req.params.id);
    const config = await getBatchingConfig();
    if (!config.enabled) {
      return res.status(409).json({ ok: false, error: 'batching_disabled' });
    }
    const now = Date.now();
    const nowIso = new Date(now).toISOString();
    let outcome;
    try {
      outcome = await transaction(async (tx) => {
        // LIV-OFFER-02 : verrou livreur d'abord (ordre constant),
        // éligibilité dure revérifiée sous verrou.
        let lockedCourier;
        try {
          lockedCourier = await lockEligibleCourier(tx, req.courier.id);
        } catch (err) {
          if (err.status) return { status: err.status, error: err.code };
          throw err;
        }
        const offer = await tx.get(
          'SELECT * FROM batching_offers WHERE id = $1 FOR UPDATE',
          offerId,
        );
        if (!offer || offer.courier_id !== req.courier.id) {
          return { status: 404, error: 'offer_not_found' };
        }
        if (offer.status !== 'proposed' || offer.expires_at <= nowIso) {
          if (offer.status === 'proposed') {
            await tx.run(
              `UPDATE batching_offers SET status = 'expired', decided_at = $1
               WHERE id = $2`,
              nowIso, offerId,
            );
          }
          return { status: 409, error: 'offer_closed' };
        }
        // FIN-LIV-02 : type de véhicule changé depuis la
        // proposition = offre invalidée proprement, aucun
        // montant différent de celui promis n'est assigné. Le
        // cycle batching reproposera au montant corrigé, que le
        // livreur acceptera en connaissance de cause. Offre
        // ancienne sans snapshot : type actuel, rien de promis
        // d'autre au journal.
        if (offer.courier_vehicle_ownership != null &&
            normalizeVehicleOwnership(offer.courier_vehicle_ownership) !==
              normalizeVehicleOwnership(
                lockedCourier.vehicle_ownership)) {
          await tx.run(
            `UPDATE batching_offers SET status = 'cancelled',
               decided_at = $1 WHERE id = $2`,
            nowIso, offerId,
          );
          return {
            status: 409, error: 'offer_vehicle_ownership_changed',
          };
        }
        const order = await tx.get(
          `${ORDER_SELECT} WHERE o.id = $1 FOR UPDATE OF o`,
          offer.order_id,
        );
        if (!order || order.courier_id != null ||
            !PENDING_STATUSES.includes(order.status)) {
          await tx.run(
            `UPDATE batching_offers SET status = 'cancelled', decided_at = $1
             WHERE id = $2`,
            nowIso, offerId,
          );
          return { status: 409, error: 'request_closed' };
        }
        const couriers = await loadEligibleCouriers(tx, config, now);
        const courier = couriers.find((c) => c.id === req.courier.id);
        if (!courier) return { status: 409, error: 'courier_not_eligible' };
        const pending = await loadPendingOrders(tx);
        const mode = chooseBatchingMode({
          availableCouriers: couriers.filter((c) => c.position).length,
          pendingOrders: pending.length, config,
        });
        const evaluation = evaluateCandidate({
          courier,
          activeOrders: courier.active_orders,
          candidate: toEngineOrder(order, config),
          config, mode, now,
        });
        if (!evaluation.feasible) {
          await tx.run(
            `UPDATE batching_offers SET status = 'cancelled', decided_at = $1
             WHERE id = $2`,
            nowIso, offerId,
          );
          return { status: 409, error: 'batching_constraints', reasons: evaluation.reasons };
        }
        let assigned;
        try {
          assigned = await assignOrderToCourier(tx, {
            order, courier, evaluation, mode,
            via: 'offer_accepted', nowIso, excludeOfferId: offerId,
            countProposed: false,
            expectedOwnership: offer.courier_vehicle_ownership,
          });
        } catch (err) {
          if (err.status) return { status: err.status, error: err.code };
          throw err;
        }
        if (!assigned) return { status: 409, error: 'request_closed' };
        await tx.run(
          `UPDATE batching_offers SET status = 'accepted', decided_at = $1
           WHERE id = $2`,
          nowIso, offerId,
        );
        // NOTIF-02 : ETA/alertes + notification d'acceptation,
        // même transaction que l'attribution.
        await applyPlanEtas(evaluation.plan, { db: tx });
        await queueCourierRequestAccepted(
          tx, { ...order, courier_id: req.courier.id },
          req.courier.name || req.courier.username);
        return { status: 200, orderId: order.id, plan: evaluation.plan, mode };
      });
    } catch (err) {
      console.error('[batching] accept :', err.message);
      return res.status(500).json({ ok: false, error: 'internal_error' });
    }
    if (outcome.status !== 200) {
      maybeRunBatching();
      return res.status(outcome.status).json({
        ok: false, error: outcome.error, reasons: outcome.reasons,
      });
    }
    const full = await loadOrderWithItems(
      outcome.orderId, { includeCourierPay: true });
    return res.json({ ok: true, order: full, mode: outcome.mode, steps: outcome.plan.steps });
  },
);

// POST /api/courier/batching/offers/:id/refuse — refuser une
// commande supplémentaire ; le cycle propose au livreur suivant
// (celui qui a refusé est exclu temporairement pour cette commande).
batchingRouter.post(
  '/courier/batching/offers/:id/refuse',
  requireCourier, requireCourierBusiness,
  async (req, res) => {
    const offerId = Number(req.params.id);
    const nowIso = new Date().toISOString();
    const result = await run(
      `UPDATE batching_offers
       SET status = 'refused', decided_at = $1, refusal_reason = $2
       WHERE id = $3 AND courier_id = $4 AND status = 'proposed'
       RETURNING id`,
      nowIso,
      String(req.body?.reason || '').trim().slice(0, 300) || null,
      offerId, req.courier.id,
    );
    if (result.rows.length === 0) {
      return res.status(409).json({ ok: false, error: 'offer_closed' });
    }
    maybeRunBatching();
    return res.json({ ok: true });
  },
);

// GET /api/orders/:id/eta — ETA de SA commande (client
// propriétaire seulement ; aucune donnée des autres clients).
batchingRouter.get(
  '/orders/:id/eta',
  requireAuth, requireVerifiedCustomer,
  async (req, res) => {
    const order = await get('SELECT * FROM orders WHERE id = $1', Number(req.params.id));
    if (!order || order.customer_id !== req.customer.id) {
      return res.status(404).json({ ok: false, error: 'order_not_found' });
    }
    const config = await getBatchingConfig();
    const deadlineMs = toMs(order.delivery_deadline_at) ??
      ((toMs(order.courier_requested_at) ?? toMs(order.created_at)) +
        config.max_delivery_minutes * 60000);
    const etaMs = toMs(order.estimated_delivery_at);
    return res.json({
      ok: true,
      order_id: order.id,
      status: order.status,
      estimated_delivery_at: order.estimated_delivery_at ?? null,
      minutes_remaining: etaMs == null
        ? null
        : Math.max(0, Math.round((etaMs - Date.now()) / 60000)),
      delayed: etaMs != null && Number.isFinite(deadlineMs) && etaMs > deadlineMs,
    });
  },
);

// --- Admin (monté sous /api/admin, requireAdmin = jeton
// historique ou JWT courriel+MFA, inchangé) ---
export const adminBatchingRouter = Router();
adminBatchingRouter.use(requireAdmin);

async function batchingStats() {
  const offers = await all(
    `SELECT status, COUNT(*)::int AS n FROM batching_offers GROUP BY status`,
  );
  const assignments = await get(
    `SELECT COUNT(*)::int AS total,
            COALESCE(AVG(added_delay_minutes), 0)::float AS avg_added_delay,
            COALESCE(AVG(detour_km), 0)::float AS avg_detour_km,
            COUNT(*) FILTER (WHERE assigned_via = 'manual_forced')::int AS forced
     FROM batching_assignments`,
  );
  const byMode = await all(
    `SELECT mode, COUNT(*)::int AS n FROM batching_assignments GROUP BY mode`,
  );
  const delivered = await get(
    `SELECT COUNT(*)::int AS delivered,
            COUNT(*) FILTER (
              WHERE o.delivery_deadline_at IS NOT NULL
                AND o.updated_at > o.delivery_deadline_at
            )::int AS delivered_late
     FROM batching_assignments ba JOIN orders o ON o.id = ba.order_id
     WHERE o.status = 'terminee'`,
  );
  const active = await get(
    `SELECT COUNT(*)::int AS active_orders,
            COUNT(DISTINCT courier_id)::int AS couriers_with_orders
     FROM orders WHERE courier_id IS NOT NULL AND mode = 'livraison'
       AND status = ANY($1)`,
    ACTIVE_STATUSES,
  );
  return {
    offers_by_status: Object.fromEntries(offers.map((r) => [r.status, r.n])),
    assignments_total: assignments.total,
    assignments_by_mode: Object.fromEntries(byMode.map((r) => [r.mode, r.n])),
    avg_added_delay_minutes: Math.round(assignments.avg_added_delay * 10) / 10,
    avg_detour_km: Math.round(assignments.avg_detour_km * 100) / 100,
    forced_assignments: assignments.forced,
    delivered: delivered.delivered,
    delivered_late: delivered.delivered_late,
    active_orders: active.active_orders,
    couriers_with_orders: active.couriers_with_orders,
  };
}

async function batchingMap(config, now) {
  const couriers = await loadEligibleCouriers({ all, get, run }, config, now);
  const orders = await all(
    `${ORDER_SELECT}
     WHERE o.mode = 'livraison' AND o.status = ANY($1)
       AND (o.courier_id IS NOT NULL OR o.courier_requested_at IS NOT NULL)
     ORDER BY o.id`,
    ACTIVE_STATUSES,
  );
  return {
    couriers: couriers.map((c) => ({
      id: c.id,
      name: c.name,
      vehicle_type: c.vehicle_type,
      available: c.batching_available,
      position: c.position,
      position_updated_at: c.position_updated_at,
      active_order_ids: c.active_rows.map((r) => r.id),
    })),
    orders: orders.map((o) => ({
      id: o.id,
      status: o.status,
      merchant_name: o.merchant_name ?? null,
      courier_id: o.courier_id ?? null,
      pickup: (o.pickup_latitude ?? o.merchant_latitude) != null
        ? {
            lat: Number(o.pickup_latitude ?? o.merchant_latitude),
            lng: Number(o.pickup_longitude ?? o.merchant_longitude),
          }
        : null,
      dropoff: o.delivery_latitude != null
        ? { lat: Number(o.delivery_latitude), lng: Number(o.delivery_longitude) }
        : null,
      estimated_delivery_at: o.estimated_delivery_at ?? null,
    })),
  };
}

async function batchingOverview() {
  const config = await getBatchingConfig();
  const now = Date.now();
  const pending = await loadPendingOrders({ all, get, run });
  const couriers = await loadEligibleCouriers({ all, get, run }, config, now);
  return {
    config,
    mode: chooseBatchingMode({
      availableCouriers: couriers.filter((c) => c.position).length,
      pendingOrders: pending.length, config,
    }),
    pending_orders: pending.length,
    eligible_couriers: couriers.length,
    couriers_with_position: couriers.filter((c) => c.position).length,
  };
}

// GET /api/admin/batching — configuration, mode courant,
// statistiques et données de carte en un appel.
adminBatchingRouter.get('/batching', async (req, res) => {
  const overview = await batchingOverview();
  return res.json({
    ok: true,
    ...overview,
    stats: await batchingStats(),
    map: await batchingMap(overview.config, Date.now()),
  });
});

// PATCH /api/admin/batching/config — activation/désactivation,
// mode forcé ou automatique, seuils et paramètres des modes.
// Toute valeur est bornée par normalizeBatchingConfig.
adminBatchingRouter.patch('/batching/config', async (req, res) => {
  const current = await getBatchingConfig();
  const merged = normalizeBatchingConfig({ ...current, ...(req.body || {}) });
  await saveBatchingConfig(merged);
  await logAdminEvent(req, 'batching_config_updated', {
    enabled: merged.enabled, mode: merged.mode,
  });
  if (merged.enabled) maybeRunBatching();
  return res.json({ ok: true, config: merged });
});

// POST /api/admin/batching/run — lancer un cycle d'attribution.
adminBatchingRouter.post('/batching/run', async (req, res) => {
  const result = await runBatchingCycle();
  return res.json({ ok: true, ...result });
});

adminBatchingRouter.get('/batching/stats', async (req, res) => {
  return res.json({ ok: true, stats: await batchingStats() });
});

adminBatchingRouter.get('/batching/map', async (req, res) => {
  const config = await getBatchingConfig();
  return res.json({ ok: true, map: await batchingMap(config, Date.now()) });
});

// POST /api/admin/batching/assign — attribution manuelle avec
// contrôle des contraintes : refusée avec raisons si infaisable,
// sauf force:true explicite (journalisée, décision admin).
// LIV-OFFER-02 : force = contraintes de trajet seulement ;
// éligibilité dure et plafond 4 jamais contournables.
adminBatchingRouter.post('/batching/assign', async (req, res) => {
  const orderId = Number(req.body?.order_id);
  const courierId = Number(req.body?.courier_id);
  const force = req.body?.force === true;
  if (!Number.isInteger(orderId) || !Number.isInteger(courierId)) {
    return res.status(400).json({ ok: false, error: 'ids_invalid' });
  }
  const config = await getBatchingConfig();
  const now = Date.now();
  const nowIso = new Date(now).toISOString();
  let outcome;
  try {
    outcome = await transaction(async (tx) => {
      // LIV-OFFER-02 : verrou + éligibilité dure d'abord, jamais
      // contournable même en force (suspendu/non approuvé/non
      // vérifié/identité suspendue). Force = trajet seulement.
      let courierRow;
      try {
        courierRow = await lockEligibleCourier(tx, courierId);
      } catch (err) {
        if (err.status) return { status: err.status, error: err.code };
        throw err;
      }
      const order = await tx.get(
        `${ORDER_SELECT} WHERE o.id = $1 FOR UPDATE OF o`,
        orderId,
      );
      if (!order) return { status: 404, error: 'order_not_found' };
      if (order.courier_id != null) return { status: 409, error: 'request_closed' };
      if (!PENDING_STATUSES.includes(order.status) || order.mode !== 'livraison') {
        return { status: 409, error: 'order_not_assignable' };
      }
      const couriers = await loadEligibleCouriers(tx, config, now);
      let courier = couriers.find((c) => c.id === courierId);
      if (!courier) {
        // Hard-éligible mais hors liste batching (indisponible ou
        // position absente/périmée) : sans force = refus ; avec
        // force, évaluation sur ses VRAIES commandes actives et
        // sa dernière position connue, jamais une charge vide.
        if (!force) return { status: 409, error: 'courier_not_eligible' };
        const activeByCourier = await loadActiveOrdersByCourier(tx, config);
        const activeRows = activeByCourier.get(courierId) || [];
        const pos = await tx.get(
          'SELECT lat, lng FROM courier_live_positions WHERE courier_id = $1',
          courierId,
        );
        courier = {
          id: courierRow.id,
          vehicle_type: courierRow.vehicle_type,
          vehicle_ownership: courierRow.vehicle_ownership || 'personnel',
          capacity_units: courierRow.capacity_units,
          position: pos ? { lat: Number(pos.lat), lng: Number(pos.lng) } : null,
          active_rows: activeRows,
          active_orders: activeRows.map((r) => toEngineOrder(r, config)),
        };
      }
      const pending = await loadPendingOrders(tx);
      const mode = chooseBatchingMode({
        availableCouriers: couriers.filter((c) => c.position).length,
        pendingOrders: pending.length, config,
      });
      // Plafond absolu 4 sous verrou (actives + offres
      // proposées) : même forcée, jamais une 5e simultanée.
      try {
        await assertCourierCapacity(tx, courierId, { nowIso });
      } catch (err) {
        if (err.status) {
          return { status: err.status, error: err.code,
            reasons: ['max_orders_reached'] };
        }
        throw err;
      }
      const evaluation = evaluateCandidate({
        courier,
        activeOrders: courier.active_orders,
        candidate: toEngineOrder(order, config),
        config, mode, now,
      });
      if (!evaluation.feasible && !force) {
        return { status: 409, error: 'batching_constraints', reasons: evaluation.reasons, evaluation };
      }
      // Toute offre proposée sur cette commande est annulée.
      await tx.run(
        `UPDATE batching_offers SET status = 'cancelled', decided_at = $1
         WHERE order_id = $2 AND status = 'proposed'`,
        nowIso, orderId,
      );
      let assigned;
      try {
        assigned = await assignOrderToCourier(tx, {
          order, courier, evaluation, mode,
          via: evaluation.feasible ? 'manual' : 'manual_forced', nowIso,
        });
      } catch (err) {
        if (err.status) return { status: err.status, error: err.code };
        throw err;
      }
      if (!assigned) return { status: 409, error: 'request_closed' };
      // NOTIF-02 : ETA/alertes + notification d'assignation,
      // même transaction que l'attribution manuelle.
      if (evaluation.feasible) {
        await applyPlanEtas(evaluation.plan, { db: tx });
      }
      await queuePush(tx, 'courier', courierId, {
        title: 'Nouvelle livraison assignée',
        body: 'Une commande vous a été assignée par Soukly.',
        data: { type: 'batching_manual_assign', order_id: String(orderId) },
      }, `batching_manual_assign:${orderId}:${courierId}:${nowIso}`);
      return {
        status: 200, orderId, mode,
        plan: evaluation.feasible ? evaluation.plan : null,
        forced: !evaluation.feasible,
        reasons: evaluation.reasons,
      };
    });
  } catch (err) {
    console.error('[batching] manual assign :', err.message);
    return res.status(500).json({ ok: false, error: 'internal_error' });
  }
  if (outcome.status !== 200) {
    return res.status(outcome.status).json({
      ok: false, error: outcome.error, reasons: outcome.reasons,
    });
  }
  await logAdminEvent(req, 'batching_manual_assign', {
    order_id: orderId, courier_id: courierId, forced: outcome.forced,
  });
  const full = await loadOrderWithItems(orderId, {
    includeHandoverCode: true, includeCommission: true,
  });
  return res.json({
    ok: true, order: full, mode: outcome.mode,
    forced: outcome.forced, reasons: outcome.reasons,
  });
});
