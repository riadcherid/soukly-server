// Commandes — miroir des actions `createorder`, `listmyorders`,
// `listorders`, `setorderstatus`, `setorderitemstatus`,
// `setorderitemweight` de l'appli web.
// Prix en cents, poids en grammes. Le total estimé est calculé à la
// commande ; le total final est fixé par la pesée réelle à la collecte.
import { Router } from 'express';
import crypto from 'node:crypto';
import { all, get, run, transaction } from './db.js';
import { requireAuth, requireVerifiedCustomer } from './auth.js';
import { requireAdmin } from './admin.js';
import {
  haversineKm,
  isInDeliveryArea,
  quoteDistanceFee,
  quoteFees,
} from './fees.js';
import { computeOrderTaxes } from './taxes.js';
import { sendOrderReceipt } from './email.js';
import { privatePhotoUrl } from './photos.js';
import {
  queueCourierAssigned,
  queueCourierRequest,
  queueNewOrder,
  queueOrderStatus,
  queueReceiptEmail,
  kickOutboxWorker,
} from './outbox.js';
import {
  isMerchantProfileComplete,
  requireMerchant,
  requireMerchantBusiness,
} from './merchants.js';
import { normalizeCountry } from './address.js';
import {
  computePricing,
  createQuoteRecord,
  courierPayBreakdown,
  estimateDistanceMeters,
  getActivePricing,
  orderCreatedLedgerEntries,
  pricingPayloadHash,
  recordCourierAssignment,
  recordCourierUnassignment,
  writeLedgerGroup,
} from './finance-core.js';
import { rateLimit } from './rate-limit.js';
import {
  assertCourierCapacity,
  lockEligibleCourier,
} from './courier-assignment.js';

const ORDER_STATUSES = ['recue', 'en_preparation', 'prete', 'en_livraison', 'terminee', 'annulee'];
const ITEM_STATUSES = ['a_collecter', 'collecte', 'manquant'];

// --- Marketplace étape 2 : paiement, commission, transitions ---

// Paiement à la livraison (Riad, 2026-12-24) : comptant ou carte
// de débit encaissée par le livreur. Défaut cash (comportement
// historique) ; toute autre valeur est refusée, pas devinée.
export const PAYMENT_METHODS = ['cash', 'debit'];

export function validatePaymentMethod(body) {
  const raw = body?.payment_method;
  if (raw == null || raw === '') return { payment_method: 'cash' };
  const method = String(raw).trim();
  if (!PAYMENT_METHODS.includes(method)) {
    return { error: 'payment_method_invalid' };
  }
  return { payment_method: method };
}

/// LIV-TRIP-02 résiduel : consigne de dépôt du CLIENT, seule
/// autorisation valable. Enregistrée au checkout (client
/// authentifié) ou modifiée ensuite par le client authentifié
/// propriétaire. La déclaration du livreur ne crée jamais cette
/// autorisation. Renvoie { authorized, instruction } ou { error }.
export function parseDropoffInstruction(body, mode) {
  const raw = body?.dropoff_customer_authorized ??
    body?.leave_at_door ?? false;
  if (typeof raw !== 'boolean') {
    return { error: 'dropoff_instruction_invalid' };
  }
  const instruction = String(body?.dropoff_instruction || '')
    .trim().slice(0, 500) || null;
  if (mode !== 'livraison') {
    return { authorized: false, instruction: null };
  }
  return { authorized: raw, instruction: raw ? instruction : null };
}

// --- Idempotence création de commande (audit 2026-12-27) ---
// Le client peut envoyer `Idempotency-Key` (en-tête) ou
// `idempotency_key` (corps) : un double tap / une reprise réseau
// avec la même clé renvoie LA commande déjà créée (200) au lieu
// d'en créer une deuxième ; même clé + corps différent = 409.
// Sans clé, comportement historique inchangé. Contrainte unique
// partielle (customer_id, idempotency_key) en base (schema.sql).
export function normalizeIdempotencyKey(value) {
  const key = String(value || '').trim();
  if (!key) return null;
  if (!/^[A-Za-z0-9_-]{8,128}$/.test(key)) return undefined;
  return key;
}

/// JSON canonique (B05) : clés triées récursivement, pour que le
/// même corps logique donne toujours la même empreinte quel que
/// soit l'ordre des champs envoyé par le client.
export function canonicalJson(value) {
  if (Array.isArray(value)) {
    return `[${value.map(canonicalJson).join(',')}]`;
  }
  if (value && typeof value === 'object') {
    const keys = Object.keys(value).sort();
    return `{${keys
      .map((k) => `${JSON.stringify(k)}:${canonicalJson(value[k])}`)
      .join(',')}}`;
  }
  return JSON.stringify(value ?? null);
}

function canonicalText(value) {
  const text = String(value ?? '').trim();
  return text === '' ? null : text;
}

function canonicalNumber(value) {
  if (value == null || value === '') return null;
  const n = Number(value);
  return Number.isFinite(n) ? n : String(value);
}

/// Empreinte canonique du corps pertinent, pour détecter la même
/// clé réutilisée avec une autre commande. Articles triés par
/// produit (l'ordre du panier ne change pas la commande), textes
/// trimés, nombres normalisés (« 2 » == 2).
export function orderPayloadHash(body) {
  const relevant = {
    mode: canonicalText(body?.mode),
    payment_method: canonicalText(body?.payment_method) || 'cash',
    postal_code: canonicalText(body?.postal_code)?.toUpperCase() ?? null,
    address: canonicalText(body?.address),
    city: canonicalText(body?.city),
    country: canonicalText(body?.country),
    phone: canonicalText(body?.phone)?.replace(/\D/g, '') ?? null,
    note: canonicalText(body?.note),
    dropoff_customer_authorized:
      body?.dropoff_customer_authorized === true ||
      body?.leave_at_door === true,
    dropoff_instruction: canonicalText(body?.dropoff_instruction),
    tip_cents: canonicalNumber(body?.tip_cents ?? 0),
    latitude: canonicalNumber(body?.latitude),
    longitude: canonicalNumber(body?.longitude),
    merchant_id: canonicalNumber(body?.merchant_id),
    items: Array.isArray(body?.items)
      ? body.items
          .map((it) => ({
            product_id: canonicalNumber(it?.product_id),
            quantity: canonicalNumber(it?.quantity),
            weight_grams: canonicalNumber(it?.weight_grams),
          }))
          .sort((a, b) =>
            (a.product_id ?? 0) - (b.product_id ?? 0) ||
            (a.weight_grams ?? 0) - (b.weight_grams ?? 0))
      : null,
  };
  return crypto
    .createHash('sha256')
    .update(canonicalJson(relevant))
    .digest('hex');
}

/// B05 : la clé d'idempotence devient OBLIGATOIRE quand
/// REQUIRE_IDEMPOTENCY_KEYS=true (à activer quand l'app v37 envoie
/// une clé UUID par intention checkout, réutilisée aux reprises).
/// Par défaut compatibilité avec l'app actuelle : clé facultative
/// mais fortement recommandée (en-tête Idempotency-Key ou corps).
export function idempotencyKeyRequired(env = process.env) {
  return String(env.REQUIRE_IDEMPOTENCY_KEYS || '').trim() === 'true';
}

/// Jour civil America/Toronto (AAAA-MM-JJ) d'un instant.
export function torontoDay(date = new Date()) {
  return new Intl.DateTimeFormat('en-CA', {
    timeZone: 'America/Toronto',
    year: 'numeric', month: '2-digit', day: '2-digit',
  }).format(date);
}

/// Numéro de commande du jour, ATOMIQUE (B05) : compteur
/// PostgreSQL par jour, UPSERT RETURNING dans la transaction de
/// création — deux créations concurrentes ne peuvent plus recevoir
/// le même numéro (ancien MAX(daily_number)+1). Le compteur est
/// amorcé depuis l'existant à la migration (schema.sql).
export async function nextDailyNumber(db, day = torontoDay()) {
  const row = await db.get(
    `INSERT INTO order_daily_counters (day, last_number)
     VALUES ($1, 1)
     ON CONFLICT (day) DO UPDATE
       SET last_number = order_daily_counters.last_number + 1
     RETURNING last_number`,
    day,
  );
  return row.last_number;
}

/// Collision de code/numéro unique (course entre SELECT et INSERT)
/// : la transaction entière est rejouée avec de nouveaux codes,
/// bornée à 3 essais. Les autres erreurs remontent telles quelles
/// (idempotence/quote gérées par l'appelant).
export function isCodeCollision(err) {
  return err?.code === '23505' && [
    'idx_orders_delivery_code_active',
    'idx_orders_handover_code_active',
    'idx_orders_day_daily_number',
  ].includes(err.constraint || '');
}

export async function withCodeCollisionRetry(fn, attempts = 3) {
  let lastError;
  for (let i = 0; i < attempts; i += 1) {
    try {
      return await fn();
    } catch (err) {
      if (!isCodeCollision(err)) throw err;
      lastError = err;
    }
  }
  throw lastError;
}

/// Bornes d'entrée de création (audit) : quantités, pourboire,
/// textes. Renvoie le code d'erreur ou null.
export const ORDER_LIMITS = {
  maxItems: 100,
  maxQuantityPerLine: 999,
  maxTipCents: 100000,
  maxAddressLength: 300,
  maxNoteLength: 500,
};

export function validateOrderBounds(body) {
  if (!Array.isArray(body?.items) || body.items.length === 0) {
    return 'items_required';
  }
  if (body.items.length > ORDER_LIMITS.maxItems) return 'too_many_items';
  const tip = Number(body.tip_cents ?? 0);
  if (!Number.isFinite(tip) || tip < 0 || tip > ORDER_LIMITS.maxTipCents) {
    return 'tip_invalid';
  }
  if (String(body.address || '').trim().length > ORDER_LIMITS.maxAddressLength) {
    return 'address_too_long';
  }
  if (String(body.note || '').trim().length > ORDER_LIMITS.maxNoteLength) {
    return 'note_too_long';
  }
  if (String(body.dropoff_instruction || '').trim().length >
      ORDER_LIMITS.maxNoteLength) {
    return 'dropoff_instruction_too_long';
  }
  const phoneDigits = String(body.phone || '').replace(/\D/g, '');
  if (phoneDigits && (phoneDigits.length < 10 || phoneDigits.length > 15)) {
    return 'phone_invalid';
  }
  return null;
}

/// Regroupe les lignes par commande (listes sans N+1).
export function groupItemsByOrder(items) {
  const byOrder = new Map();
  for (const item of items || []) {
    const list = byOrder.get(item.order_id) || [];
    list.push(item);
    byOrder.set(item.order_id, list);
  }
  return byOrder;
}

/// Sérialise une liste de commandes avec leurs articles en UNE
/// requête articles (au lieu d'une par commande).
export async function serializeOrdersWithItems(orderRows, options = {}) {
  if (!orderRows || orderRows.length === 0) return [];
  const ids = orderRows.map((o) => o.id);
  const items = await all(
    'SELECT * FROM order_items WHERE order_id = ANY($1) ORDER BY order_id, id',
    ids,
  );
  const byOrder = groupItemsByOrder(items);
  return orderRows.map((row) =>
    publicOrder(row, byOrder.get(row.id) || [], options),
  );
}

/// Commission Soukly figée sur la commande : pct du commerce au
/// moment de l'achat, appliqué au sous-total des articles
/// (itemsTotal, avant frais/taxes/consigne/pourboire), arrondi au
/// cent. Calculée SERVEUR seulement : un total ou une commission
/// envoyés par le client sont ignorés.
export function computeCommissionCents(itemsTotalCents, commissionPct) {
  const total = Math.max(0, Math.floor(Number(itemsTotalCents) || 0));
  const pct = Number(commissionPct);
  if (!Number.isFinite(pct) || pct <= 0) return 0;
  return Math.round((total * pct) / 100);
}

// Transitions que le COMMERCE peut faire sur SES commandes :
// accepter (recue → en_preparation), refuser (recue → annulee,
// motif requis), prête (en_preparation → prete), annuler en
// cours de préparation (→ annulee, motif requis). Le reste
// (en_livraison, terminee) appartient au livreur / à l'admin.
export const MERCHANT_ORDER_TRANSITIONS = {
  recue: ['en_preparation', 'annulee'],
  en_preparation: ['prete', 'annulee'],
  // B02 : cueillette terminée par le commerce (remise au client
  // sur place), seulement depuis « prete » et seulement en mode
  // cueillette (contrôlé dans validateMerchantOrderTransition).
  prete: ['terminee'],
};

// --- B02 : machine à états commune des commandes ---
// recue → en_preparation → prete → en_livraison → terminee ;
// cueillette : prete → terminee (commerce ou admin) ; annulation
// depuis tout état non clos (admin ; commerce recue/en_preparation).
// « terminee » et « annulee » sont CLOSES : figées, toute mutation
// répond 409 order_closed (rectification = événement distinct,
// ex. encaissement journalisé, jamais une réouverture).
// Chaque transition est appliquée en SQL conditionnel sur le
// statut (et l'assignation/propriétaire) lu : deux actions
// concurrentes, une gagne, l'autre reçoit 409.
export const CLOSED_ORDER_STATUSES = ['terminee', 'annulee'];
export const ORDER_TRANSITIONS = {
  recue: ['en_preparation', 'annulee', 'terminee'],
  en_preparation: ['prete', 'en_livraison', 'annulee', 'terminee'],
  prete: ['en_livraison', 'terminee', 'annulee'],
  en_livraison: ['terminee', 'annulee'],
  terminee: [],
  annulee: [],
};
export function isClosedOrderStatus(status) {
  return CLOSED_ORDER_STATUSES.includes(status);
}
export function canTransitionOrder(fromStatus, toStatus) {
  return (ORDER_TRANSITIONS[fromStatus] || []).includes(toStatus);
}

/// Erreur métier codée (statut HTTP + code) levée dans une
/// transaction : le rollback est automatique, la route la traduit.
export function orderError(status, error) {
  return Object.assign(new Error(error), { status, code: error });
}

/// Journal d'événements append-only (B02). Acteur par rôle/id,
/// metadata sans donnée personnelle (montants, ids de ligne).
export async function recordOrderEvent(db, {
  orderId, eventType, fromStatus = null, toStatus = null,
  actorType = null, actorId = null, metadata = {},
}) {
  await db.run(
    `INSERT INTO order_events
       (order_id, event_type, from_status, to_status, actor_type,
        actor_id, metadata, created_at)
     VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb, $8)`,
    orderId, eventType, fromStatus, toStatus, actorType, actorId,
    JSON.stringify(metadata), new Date().toISOString(),
  );
}

/// Validation d'un encaissement déclaré à la remise (B02) :
/// absent = aucun encaissement prouvé (payment_status reste
/// 'pending', jamais « payé ») ; présent = entier >= 0 borné.
export function validateAmountCollected(body) {
  const raw = body?.amount_collected_cents;
  if (raw == null || raw === '') return { amount_collected_cents: null };
  if (typeof raw === 'boolean' || !Number.isInteger(Number(raw)) ||
      Number(raw) < 0 || Number(raw) > 10000000) {
    return { error: 'amount_collected_invalid' };
  }
  return { amount_collected_cents: Number(raw) };
}

/// Statut de paiement dérivé du cumul encaissé vs total dû.
export function paymentStatusFor(collectedCents, dueCents) {
  const collected = Math.max(0, Math.floor(Number(collectedCents) || 0));
  const due = Math.max(0, Math.floor(Number(dueCents) || 0));
  if (collected <= 0) return 'pending';
  if (collected < due) return 'partial';
  return 'collected';
}

/// Enregistre un encaissement dans la transaction courante :
/// cumul sur la commande + événement de caisse append-only.
/// `amountCents` est le montant de CET encaissement (incrément).
/// Renvoie le nouveau payment_status. Aucune donnée de carte.
export async function recordCollection(db, order, {
  amountCents, collectedBy, paymentMethod = null,
}) {
  const now = new Date().toISOString();
  const due = order.final_total_cents ?? order.total_cents ?? 0;
  const previousStatus = order.payment_status || 'pending';
  const cumulative = (order.amount_collected_cents || 0) + amountCents;
  const newStatus = paymentStatusFor(cumulative, due);
  await db.run(
    `UPDATE orders SET amount_collected_cents = $1,
       payment_status = $2, collected_at = $3, collected_by = $4,
       updated_at = $3
     WHERE id = $5`,
    cumulative, newStatus, now, collectedBy, order.id,
  );
  await db.run(
    `INSERT INTO order_payment_events
       (order_id, event_type, amount_cents, payment_method,
        collected_by, previous_payment_status, new_payment_status,
        settlement_status, metadata, created_at)
     VALUES ($1, 'collection', $2, $3, $4, $5, $6, $7, $8::jsonb, $9)`,
    order.id, amountCents,
    paymentMethod || order.payment_method || null, collectedBy,
    previousStatus, newStatus, order.settlement_status || 'pending',
    JSON.stringify({ cumulative_collected_cents: cumulative, due_cents: due }),
    now,
  );
  return newStatus;
}

/// Validation pure d'une transition commerce. Renvoie { ok: true,
/// refusal_reason } ou { error } : status_invalid (cible hors du
/// vocabulaire commerce), transition_invalid (saut non permis
/// depuis le statut actuel), refusal_reason_required.
export function validateMerchantOrderTransition(currentStatus, body, order = null) {
  const target = String(body?.status || '').trim();
  if (!['en_preparation', 'prete', 'annulee', 'terminee'].includes(target)) {
    return { error: 'status_invalid' };
  }
  // B02 : le commerce ne termine que SA cueillette prête, jamais
  // une livraison (le livreur confirme la remise).
  if (target === 'terminee' && order && order.mode !== 'cueillette') {
    return { error: 'transition_invalid' };
  }
  const allowed = MERCHANT_ORDER_TRANSITIONS[currentStatus] || [];
  if (!allowed.includes(target)) return { error: 'transition_invalid' };
  const refusalReason = String(body?.refusal_reason || '').trim();
  if (target === 'annulee') {
    if (!refusalReason) return { error: 'refusal_reason_required' };
    if (refusalReason.length > 500) return { error: 'refusal_reason_too_long' };
    return { ok: true, status: target, refusal_reason: refusalReason };
  }
  return { ok: true, status: target, refusal_reason: null };
}

const WEIGHT_MIN_G = 1;
const WEIGHT_MAX_G = 5000; // poids choisi par le client (1 g à 5000 g)
const COLLECTED_MAX_G = 10000; // poids réel pesé : borne de sécurité large

// Code de livraison aléatoire à 6 chiffres (100000–999999), unique
// entre les commandes en cours : le livreur le compare avec le code
// du bon à la remise du sac (style Uber Eats). Affichage seulement,
// aucune vérification serveur. `db` est le client de la transaction
// (ou le module db) : la vérification et l'insertion sont dans la
// même transaction. L'index unique partiel
// idx_orders_delivery_code_active protège aussi contre les courses
// concurrentes ; 20 essais suffisent largement (900 000 codes).
async function generateDeliveryCode(db) {
  for (let attempt = 0; attempt < 20; attempt++) {
    const code = String(crypto.randomInt(100000, 1000000));
    const clash = await db.get(
      `SELECT 1 FROM orders WHERE delivery_code = $1
       AND status NOT IN ('terminee', 'annulee')`,
      code,
    );
    if (!clash) return code;
  }
  throw new Error('delivery_code_exhausted');
}

// Code de remise à 4 chiffres (1000–9999, v0.7.14), unique entre les
// commandes en cours : c'est LUI qui confirme la remise au livreur
// (le code à 6 chiffres reste l'identifiant de commande). Même
// logique que le code à 6 chiffres ; l'index unique partiel
// idx_orders_handover_code_active protège contre les courses
// concurrentes. Le livreur ne reçoit JAMAIS ce code (voir
// publicOrder : il n'est inclus que pour le client et l'admin).
export function isValidHandoverCode(code) {
  return /^\d{4}$/.test(String(code || '').trim());
}

async function generateHandoverCode(db) {
  for (let attempt = 0; attempt < 20; attempt++) {
    const code = String(crypto.randomInt(1000, 10000));
    const clash = await db.get(
      `SELECT 1 FROM orders WHERE handover_code = $1
       AND status NOT IN ('terminee', 'annulee')`,
      code,
    );
    if (!clash) return code;
  }
  throw new Error('handover_code_exhausted');
}

function publicItem(row) {
  return {
    id: row.id,
    product_id: row.product_id,
    product_name: row.product_name,
    quantity: row.quantity,
    weight_grams: row.weight_grams,
    unit_price_cents: row.unit_price_cents,
    line_total_cents: row.line_total_cents,
    status: row.status,
    collected_weight_grams: row.collected_weight_grams,
    replacement_product_id: row.replacement_product_id,
    replacement_product_name: row.replacement_product_name ?? null,
  };
}

/// Sérialiseur public d'une commande. `handover_code` (code de remise
/// à 4 chiffres, v0.7.14) n'est inclus QUE quand `includeHandoverCode`
/// est vrai : le client (ses commandes) et l'admin le connaissent, le
/// livreur ne le reçoit JAMAIS (ni liste des livraisons, ni détail,
/// ni notification). Le code à 6 chiffres (`delivery_code`) reste
/// l'identifiant de commande, visible par tout le monde. Le prix
/// d'achat n'apparaît jamais ici : ni sur la commande, ni sur ses
/// lignes (la marge est calculée côté serveur, dans stats/reports).
/// Étape 2 : `commission_pct` / `commission_cents` ne sont inclus
/// que quand `includeCommission` est vrai (client propriétaire,
/// commerce, admin) — le livreur ne voit pas la commission, comme
/// il ne voit pas le code de remise.
function publicOrder(
  row,
  items,
  { includeHandoverCode = false, includeCommission = false, includeTracking = false, includeCourierPay = false } = {},
) {
  return {
    id: row.id,
    merchant_id: row.merchant_id ?? null,
    order_source: row.order_source ?? 'marketplace',
    merchant_name: row.merchant_name ?? null,
    commission_pct: includeCommission
      ? row.commission_pct == null
        ? null
        : Number(row.commission_pct)
      : undefined,
    commission_cents: includeCommission ? (row.commission_cents ?? null) : undefined,
    payment_method: row.payment_method ?? 'cash',
    // B02 : moyen choisi ≠ payé. payment_status ne devient
    // 'collected' que sur encaissement enregistré et journalisé.
    payment_status: row.payment_status ?? 'pending',
    amount_collected_cents: row.amount_collected_cents ?? 0,
    collected_at: row.collected_at ?? null,
    collected_by: includeCommission ? (row.collected_by ?? null) : undefined,
    settlement_status: row.settlement_status ?? 'pending',
    refusal_reason: row.refusal_reason ?? null,
    accepted_at: row.accepted_at ?? null,
    delivery_distance_km:
      row.delivery_distance_km == null ? null : Number(row.delivery_distance_km),
    customer_id: row.customer_id,
    customer_name: row.customer_name ?? row.client_name ?? null,
    customer_email: row.customer_email ?? null,
    mode: row.mode,
    status: row.status,
    address: row.address,
    city: row.city ?? null,
    postal_code: row.postal_code,
    country: row.country ?? 'Canada',
    phone: row.phone,
    note: row.note,
    dropoff_customer_authorized:
      row.dropoff_customer_authorized === true,
    dropoff_instruction: row.dropoff_instruction ?? null,
    dropoff_instruction_at: row.dropoff_instruction_at ?? null,
    dropoff_instruction_source:
      row.dropoff_instruction_source ?? null,
    delivery_fee_cents: row.delivery_fee_cents,
    service_fee_cents: row.service_fee_cents,
    tip_cents: row.tip_cents,
    subtotal_products_cents: row.subtotal_products_cents ?? null,
    pricing_version_id: row.pricing_version_id ?? null,
    distance_meters: row.distance_meters ?? null,
    distance_is_estimate: row.distance_is_estimate === true,
    merchant_net_cents: includeCommission
      ? (row.merchant_net_cents ?? null) : undefined,
    // Règle livreur 2026-12-30 : snapshot de propriété du
    // véhicule à l'assignation. Le gain livreur exposé suit le
    // snapshot : voiture Soukly = pourboire seulement, aucun
    // complément, la livraison n'est pas présentée comme gain.
    // delivery_fee_cents ci-dessus reste le frais facturé au
    // client (total à encaisser), pas un gain livreur.
    courier_vehicle_ownership: includeCourierPay || includeCommission
      ? (row.courier_vehicle_ownership ?? null) : undefined,
    complement_cents: includeCourierPay
      ? courierPayBreakdown(row).complement_cents : undefined,
    courier_guaranteed_cents: includeCourierPay || includeCommission
      ? (row.courier_guaranteed_cents == null
        && !row.finance_snapshot
        ? null
        : courierPayBreakdown(row).guaranteed_cents) : undefined,
    tps_cents: row.tps_cents ?? 0,
    tvq_cents: row.tvq_cents ?? 0,
    deposit_cents: row.deposit_cents ?? 0,
    estimated_total_cents: row.estimated_total_cents,
    total_cents: row.total_cents,
    final_total_cents: row.final_total_cents,
    receipt_email_sent_at: row.receipt_email_sent_at ?? null,
    delivery_code: row.delivery_code ?? null,
    handover_code: includeHandoverCode ? (row.handover_code ?? null) : undefined,
    // Lien de suivi client : seulement pour le commerce (qui le
    // partage) et l'admin — jamais livreur ni liste publique.
    tracking_path: includeTracking && row.tracking_token
      ? `/track/${row.tracking_token}`
      : undefined,
    daily_number: row.daily_number ?? null,
    delivery_zone: row.delivery_zone,
    courier_id: row.courier_id ?? null,
    courier_name: row.courier_name ?? null,
    courier_requested_at: row.courier_requested_at ?? null,
    picked_up_at: row.picked_up_at ?? null,
    courier_trip_stage: row.courier_trip_stage ?? null,
    estimated_delivery_at: row.estimated_delivery_at ?? null,
    delivery_deadline_at: row.delivery_deadline_at ?? null,
    pickup_address: row.pickup_address ?? null,
    pickup_city: row.pickup_city ?? null,
    pickup_postal_code: row.pickup_postal_code ?? null,
    pickup_latitude:
      row.pickup_latitude == null ? null : Number(row.pickup_latitude),
    pickup_longitude:
      row.pickup_longitude == null ? null : Number(row.pickup_longitude),
    delivery_latitude:
      row.delivery_latitude == null ? null : Number(row.delivery_latitude),
    delivery_longitude:
      row.delivery_longitude == null ? null : Number(row.delivery_longitude),
    package_details: row.package_details ?? null,
    client_name: row.client_name ?? null,
    // S04 : preuve de livraison privée, URL signée courte durée.
    dropoff_photo_url: privatePhotoUrl(row.dropoff_photo_key),
    created_at: row.created_at,
    updated_at: row.updated_at,
    items: (items || []).map(publicItem),
  };
}

/// DTO demande de livreur NON assignée (S04) : un livreur qui n'a
/// pas encore accepté ne voit aucune donnée personnelle du client
/// (ni nom, ni téléphone, ni adresse précise, ni coordonnées de
/// livraison, ni contenu du panier). Seulement commerce, ramassage,
/// ville/zone de livraison, distance, frais et montant à encaisser.
/// Après acceptation, la livraison assignée donne le détail complet.
export function publicCourierRequestOrder(row, vehicleOwnership = null) {
  const full = publicOrder(row, [], {});
  // Gain de l'offre selon le type du livreur qui regarde
  // (règle 2026-12-30) : voiture personnelle = montant complet,
  // voiture Soukly = pourboire seulement, livraison jamais
  // présentée comme gain (delivery_fee_cents de l'offre = dû
  // livreur, 0 en mode Soukly ; le total à encaisser reste).
  const pay = courierPayBreakdown(
    row, undefined, vehicleOwnership ?? row.courier_vehicle_ownership,
  );
  return {
    ...full,
    delivery_fee_cents: pay.delivery_fee_cents,
    courier_vehicle_ownership: pay.vehicle_ownership,
    complement_cents: pay.complement_cents,
    courier_guaranteed_cents: pay.guaranteed_cents,
    customer_id: null,
    customer_name: null,
    customer_email: null,
    client_name: null,
    address: null,
    postal_code: row.postal_code
      ? `${String(row.postal_code).replace(/\s+/g, '').slice(0, 3)} ***`
      : null,
    phone: null,
    note: null,
    dropoff_customer_authorized: false,
    dropoff_instruction: null,
    dropoff_instruction_at: null,
    dropoff_instruction_source: null,
    delivery_latitude: null,
    delivery_longitude: null,
    dropoff_photo_url: null,
    items: [],
  };
}

/// Validation adresse de livraison (B01) : adresse complète, ville,
/// code postal dans la zone pilote, pays Canada, téléphone
/// joignable. Cueillette : aucune adresse de livraison exigée.
/// Renvoie le code d'erreur ou null. `fallbackPhone` = téléphone
/// du compte client quand le corps n'en donne pas.
export function validateDeliveryDetails(body, mode, fallbackPhone = null) {
  if (mode !== 'livraison') return null;
  const address = String(body?.address || '').trim();
  if (address.length < 5) return 'address_required';
  if (!String(body?.city || '').trim()) return 'city_required';
  const fees = quoteFees({ postal_code: body?.postal_code, mode });
  if (!fees.postal_valid) return 'postal_invalid';
  if (!fees.deliverable) return 'delivery_out_of_zone';
  const country = normalizeCountry(body?.country) || 'Canada';
  if (country !== 'Canada') return 'country_invalid';
  const phoneDigits = String(body?.phone || fallbackPhone || '')
    .replace(/\D/g, '');
  if (phoneDigits.length < 10 || phoneDigits.length > 15) {
    return 'phone_required';
  }
  return null;
}

export async function loadOrderWithItems(orderId, options = {}) {
  const order = await get(
    `SELECT o.*, COALESCE(c.name, c.username) AS customer_name,
            COALESCE(c.email, c.google_email) AS customer_email,
            cr.username AS courier_name, m.name AS merchant_name
     FROM orders o
     LEFT JOIN customers c ON c.id = o.customer_id
     LEFT JOIN couriers cr ON cr.id = o.courier_id
     LEFT JOIN merchants m ON m.id = o.merchant_id WHERE o.id = $1`,
    orderId,
  );
  if (!order) return null;
  const items = await all(
    'SELECT * FROM order_items WHERE order_id = $1 ORDER BY id',
    orderId,
  );
  return publicOrder(order, items, options);
}

// Consigne d'une commande : somme (deposit_cents du produit × quantité).
// Comme les taxes, elle est estimée sur tous les articles à la création
// (ils sont censés être reçus), puis recalculée à chaque changement :
// - article collecté ou encore à collecter → consigne de son produit ;
// - article manquant avec remplacement offert → consigne du produit de
//   remplacement (le client reçoit la bouteille) ;
// - article manquant sans remplacement → 0 (rien reçu, rien à consigner).
// La consigne n'est JAMAIS taxée (ni TPS ni TVQ).
// `items` : lignes avec { deposit_cents, replacement_deposit_cents,
//   quantity, status, replacement_product_id }.
export function computeOrderDeposit(items) {
  let deposit = 0;
  for (const it of items || []) {
    const qty = Math.max(0, Math.floor(Number(it.quantity) || 0));
    if (qty === 0) continue;
    if (it.status === 'manquant') {
      if (it.replacement_product_id != null) {
        deposit += Math.max(0, Math.floor(Number(it.replacement_deposit_cents) || 0)) * qty;
      }
      continue;
    }
    deposit += Math.max(0, Math.floor(Number(it.deposit_cents) || 0)) * qty;
  }
  return deposit;
}

// Recalcule le total d'une commande à partir de ses lignes
// (poids réel pesé quand il est renseigné, sinon poids estimé).
// Si tous les articles sont en état final (collecté / manquant),
// le total devient le total final.
// Les taxes TPS/TVQ sont recalculées aussi : la pesée ne change que
// des lignes au poids (taxe 0), mais un article manquant ou remplacé
// (ligne à 0) fait tomber sa taxe. La consigne est recalculée de la
// même façon (articles reçus seulement, remplacements inclus).
async function recomputeTotals(db, order) {
  // B02 : une commande close est figée — aucun recalcul, même
  // appelé par erreur depuis une autre route.
  if (isClosedOrderStatus(order.status)) {
    throw orderError(409, 'order_closed');
  }
  // B02 : recalcul depuis les SNAPSHOTS de ligne (catégorie,
  // règles fiscales, consigne figées à la commande / au
  // remplacement), jamais le catalogue courant. Repli catalogue
  // seulement si un snapshot ancien est encore NULL. LEFT JOIN :
  // la ligne manuelle (product_id NULL) est incluse au total.
  const items = await db.all(
    `SELECT oi.*,
            COALESCE(oi.snapshot_category_key, p.category_key) AS category_key,
            COALESCE(oi.snapshot_sold_by_weight, p.sold_by_weight) AS sold_by_weight,
            COALESCE(oi.snapshot_prepared, p.prepared) AS prepared,
            COALESCE(oi.snapshot_tax_exempt, p.tax_exempt) AS tax_exempt,
            COALESCE(oi.snapshot_deposit_cents, p.deposit_cents) AS deposit_cents,
            COALESCE(oi.replacement_snapshot_deposit_cents, rp.deposit_cents)
              AS replacement_deposit_cents
     FROM order_items oi LEFT JOIN products p ON p.id = oi.product_id
     LEFT JOIN products rp ON rp.id = oi.replacement_product_id
     WHERE oi.order_id = $1`,
    order.id,
  );
  const itemsTotal = items.reduce((sum, it) => sum + it.line_total_cents, 0);
  // B03 : demande manuelle — le montant à encaisser entré par le
  // commerce est le total, stable. Pas de taxes ni de frais ajoutés
  // par un recalcul de collecte (la ligne sans produit du catalogue
  // ne doit ni disparaître ni gonfler le total).
  if (order.order_source === 'manual_delivery') {
    const allFinalManual = items.length > 0 &&
      items.every((it) => it.status !== 'a_collecter');
    await db.run(
      `UPDATE orders SET total_cents = $1, final_total_cents = $2,
         tps_cents = 0, tvq_cents = 0, deposit_cents = 0, updated_at = $3
       WHERE id = $4 AND status NOT IN ('terminee', 'annulee')`,
      itemsTotal, allFinalManual ? itemsTotal : null,
      new Date().toISOString(), order.id,
    );
    return {
      total: itemsTotal,
      final_total_cents: allFinalManual ? itemsTotal : null,
    };
  }
  // Finance v1.0 : si le sous-total change (pesée, article
  // manquant/remplacé), commission et service sont recalculés
  // avec les paramètres FIGÉS du snapshot et l'écart est
  // journalisé en écritures d'ajustement équilibrées. Le
  // snapshot initial n'est jamais réécrit : l'ajustement est
  // appendu dans snapshot.adjustments.
  let deliveryFee = order.delivery_fee_cents;
  let serviceFee = order.service_fee_cents;
  let commissionCents = order.commission_cents;
  let merchantNet = order.merchant_net_cents;
  let platformGross = order.platform_gross_cents;
  const snap = order.finance_snapshot
    ? (typeof order.finance_snapshot === 'string'
      ? JSON.parse(order.finance_snapshot) : order.finance_snapshot)
    : null;
  let adjusted = null;
  if (snap && itemsTotal === 0 && snap.params) {
    // Tout est manquant : commission et service tombent à 0
    // (computePricing refuse un sous-total nul, c'est un panier
    // vide à la création — ici c'est un résultat de collecte).
    // Livraison/pourboire/complément figés inchangés.
    adjusted = {
      service_fee_cents: 0,
      delivery_fee_cents: snap.delivery_fee_cents,
      commission_cents: 0,
      merchant_net_cents: 0,
      platform_gross_cents: 0,
      courier_guaranteed_cents: snap.courier_guaranteed_cents,
      customer_pre_tax_cents: snap.delivery_fee_cents + snap.tip_cents,
    };
    serviceFee = 0;
    deliveryFee = snap.delivery_fee_cents;
    commissionCents = snap.commission_bps == null ? null : 0;
    merchantNet = 0;
    platformGross = 0;
  } else if (snap && snap.params) {
    adjusted = computePricing({
      subtotalProductsCents: itemsTotal,
      distanceMeters: snap.distance_meters,
      tipCents: snap.tip_cents,
      mode: snap.mode,
      params: snap.params,
      commissionBpsOverride: snap.commission_bps ?? 0,
    });
    if (snap.distance_source === 'legacy_zone') {
      adjusted = {
        ...adjusted,
        delivery_fee_cents: snap.delivery_fee_cents,
        courier_guaranteed_cents: snap.delivery_fee_cents +
          snap.tip_cents + snap.complement_cents,
        customer_pre_tax_cents: itemsTotal + adjusted.service_fee_cents +
          snap.delivery_fee_cents + snap.tip_cents,
      };
    }
    serviceFee = adjusted.service_fee_cents;
    deliveryFee = adjusted.delivery_fee_cents;
    commissionCents = snap.commission_bps == null
      ? null : adjusted.commission_cents;
    merchantNet = snap.commission_bps == null
      ? itemsTotal : adjusted.merchant_net_cents;
    platformGross = adjusted.platform_gross_cents;
  }
  if (!snap && order.commission_pct != null) {
    // Ancienne commande sans snapshot financier : commission
    // recalculée sur le sous-total final au pourcentage figé.
    commissionCents = computeCommissionCents(itemsTotal, order.commission_pct);
    merchantNet = itemsTotal - commissionCents;
  }
  const taxes = computeOrderTaxes(
    items.map((it) => ({
      categoryKey: it.category_key,
      soldByWeight: it.sold_by_weight === true,
      prepared: it.prepared === true,
      taxExempt: it.tax_exempt === true,
      quantity: it.quantity,
      lineTotalCents: it.line_total_cents,
    })),
    deliveryFee,
    serviceFee,
  );
  const deposit = computeOrderDeposit(items);
  const total = itemsTotal + deliveryFee + serviceFee + order.tip_cents + taxes.tps_cents + taxes.tvq_cents + deposit;
  const allFinal = items.length > 0 && items.every((it) => it.status !== 'a_collecter');
  if (adjusted) {
    const prev = {
      total: order.total_cents,
      merchant_net: order.merchant_net_cents ?? snap.merchant_net_cents,
      platform: (order.platform_gross_cents ?? snap.platform_gross_cents) -
        snap.complement_cents,
      taxes: (order.tps_cents || 0) + (order.tvq_cents || 0),
      deposit: order.deposit_cents || 0,
      courier: snap.courier_guaranteed_cents,
    };
    const nextPlatform = platformGross - snap.complement_cents;
    const deltas = {
      customer: -(total - prev.total),
      merchant: merchantNet - prev.merchant_net,
      platform: nextPlatform - prev.platform,
      taxes: (taxes.tps_cents + taxes.tvq_cents) - prev.taxes,
      deposit: deposit - prev.deposit,
      courier: adjusted.courier_guaranteed_cents - prev.courier,
    };
    if (Object.values(deltas).some((d) => d !== 0)) {
      // Clé unique par événement : manquant → réintégration →
      // manquant repasse par les mêmes montants, chaque écart
      // doit être journalisé (pas absorbé par l'idempotence).
      const adjKey = `order:${order.id}:adjust:${crypto.randomUUID()}`;
      await writeLedgerGroup(db, {
        eventGroup: adjKey,
        orderId: order.id,
        entries: [
          { event_key: `${adjKey}:customer`, entry_type: 'adjustment',
            beneficiary_type: 'customer', beneficiary_id: order.customer_id,
            amount_cents: deltas.customer },
          { event_key: `${adjKey}:merchant`, entry_type: 'adjustment',
            beneficiary_type: 'merchant', beneficiary_id: order.merchant_id,
            amount_cents: deltas.merchant },
          { event_key: `${adjKey}:platform`, entry_type: 'adjustment',
            beneficiary_type: 'platform', beneficiary_id: null,
            amount_cents: deltas.platform },
          { event_key: `${adjKey}:taxes`, entry_type: 'adjustment',
            beneficiary_type: 'taxes', beneficiary_id: null,
            amount_cents: deltas.taxes },
          { event_key: `${adjKey}:deposit`, entry_type: 'adjustment',
            beneficiary_type: 'deposit', beneficiary_id: null,
            amount_cents: deltas.deposit },
          { event_key: `${adjKey}:courier`, entry_type: 'adjustment',
            beneficiary_type: 'courier', beneficiary_id: order.courier_id ?? null,
            amount_cents: deltas.courier },
        ],
        metadata: { reason: 'collection_recompute' },
      });
      snap.adjustments = [...(snap.adjustments || []), {
        at: new Date().toISOString(),
        subtotal_products_cents: itemsTotal,
        commission_cents: commissionCents,
        service_fee_cents: serviceFee,
        total_cents: total,
      }];
    }
  }
  await db.run(
    `UPDATE orders SET total_cents = $1, final_total_cents = $2,
       tps_cents = $3, tvq_cents = $4, deposit_cents = $5, updated_at = $6,
       service_fee_cents = $8, commission_cents = $9,
       subtotal_products_cents = $10, merchant_net_cents = $11,
       platform_gross_cents = $12,
       finance_snapshot = COALESCE($13::jsonb, finance_snapshot),
       delivery_fee_cents = $14, courier_guaranteed_cents = $15
     WHERE id = $7 AND status NOT IN ('terminee', 'annulee')`,
    total, allFinal ? total : null, taxes.tps_cents, taxes.tvq_cents, deposit,
    new Date().toISOString(), order.id, serviceFee, commissionCents,
    snap ? itemsTotal : order.subtotal_products_cents ?? null,
    merchantNet, platformGross,
    snap ? JSON.stringify(snap) : null,
    deliveryFee,
    adjusted ? adjusted.courier_guaranteed_cents
      : order.courier_guaranteed_cents ?? null,
  );
  return { total, final_total_cents: allFinal ? total : null };
}

// Avancement automatique du statut pendant la collecte (v0.7.2) :
// le statut change tout seul, l'admin ne le touche plus à la main.
// - « recue » -> « en_preparation » dès qu'un article est pesé ou
//   marqué (le ramassage a commencé) ;
// - « en_preparation » -> « prete » quand tous les articles sont
//   collectés ou manquants.
// Ne touche jamais aux autres statuts (en_livraison, terminee,
// annulee) et ne recule jamais. `db` est le client de la transaction.
async function advanceCollectionStatus(db, orderId, currentStatus) {
  if (currentStatus !== 'recue' && currentStatus !== 'en_preparation') {
    return currentStatus;
  }
  const items = await db.all(
    'SELECT status FROM order_items WHERE order_id = $1',
    orderId,
  );
  if (items.length === 0) return currentStatus;
  const allFinal = items.every((it) => it.status !== 'a_collecter');
  const next = allFinal ? 'prete' : 'en_preparation';
  if (next === currentStatus) return currentStatus;
  const now = new Date().toISOString();
  const advanced = await db.run(
    `UPDATE orders SET status = $1, updated_at = $2,
       accepted_at = COALESCE(accepted_at, $2)
     WHERE id = $3 AND status = $4 RETURNING id`,
    next, now, orderId, currentStatus,
  );
  if (advanced.rows.length === 0) throw orderError(409, 'transition_invalid');
  return next;
}

export const ordersRouter = Router();

/// Préparation commune devis + checkout (finance v1.0) :
/// valide panier/adresse/zone, calcule lignes, distance estimée,
/// snapshot financier, taxes et consigne — tout côté serveur.
/// Renvoie { error, status, ... } ou les données figées.
async function prepareCheckout(body, customer) {
  const boundsError = validateOrderBounds(body);
  if (boundsError) return { error: boundsError, status: 400 };
  const mode = body.mode;
  if (mode !== 'livraison' && mode !== 'cueillette') {
    return { error: 'mode_invalid', status: 400 };
  }
  const payment = validatePaymentMethod(body);
  if (payment.error) return { error: payment.error, status: 400 };
  const dropoff = parseDropoffInstruction(body, mode);
  if (dropoff.error) return { error: dropoff.error, status: 400 };
  // Décision Riad 2026-12-28 20 h 34 : comptant ET débit
  // Interac à la livraison réservés aux clients vérifiés par
  // pièce d'identité (passeport ou permis). Non vérifié : aucun
  // paiement à la livraison, seulement le paiement en ligne
  // quand il existera. Garde serveur commune au devis et au
  // checkout (prepareCheckout), jamais Flutter seul.
  if (mode === 'livraison' &&
      customer?.identity_verification_status !== 'verified') {
    return {
      error: 'payment_requires_identity_verification',
      status: 403,
      message: 'Le paiement comptant et le débit Interac à la ' +
        'livraison sont réservés aux clients dont l’identité ' +
        'est vérifiée (passeport ou permis de conduire). ' +
        'Vérifiez votre identité dans Mon compte.',
      payment_method: payment.payment_method,
      identity_verification_status:
        customer?.identity_verification_status || 'none',
    };
  }

  const postal_code = String(body.postal_code || '').trim();
  const zone = quoteFees({ postal_code, mode });
  const deliveryError = validateDeliveryDetails(body, mode, customer.phone);
  if (deliveryError) {
    return {
      error: deliveryError,
      status: deliveryError === 'delivery_out_of_zone' ? 422 : 400,
    };
  }

  const hasLat = body.latitude != null && body.latitude !== '';
  const hasLng = body.longitude != null && body.longitude !== '';
  let deliveryLat = null;
  let deliveryLng = null;
  if (mode === 'livraison' && (hasLat || hasLng)) {
    const lat = Number(body.latitude);
    const lng = Number(body.longitude);
    if (!hasLat || !hasLng || !Number.isFinite(lat) || !Number.isFinite(lng) ||
        lat < -90 || lat > 90 || lng < -180 || lng > 180) {
      return { error: 'position_invalid', status: 400 };
    }
    if (!isInDeliveryArea(lat, lng)) {
      return { error: 'delivery_out_of_zone', status: 422 };
    }
    deliveryLat = lat;
    deliveryLng = lng;
  }

  const tip = mode === 'livraison'
    ? Math.max(0, Math.floor(Number(body.tip_cents) || 0))
    : 0;
  const items = body.items;
  const productIds = [
    ...new Set(items.map((it) => Number(it?.product_id))
      .filter((n) => Number.isInteger(n) && n > 0)),
  ];
  const productRows = productIds.length
    ? await all('SELECT * FROM products WHERE id = ANY($1)', productIds)
    : [];
  const productsById = new Map(productRows.map((row) => [row.id, row]));
  const lines = [];
  for (const item of items) {
    const product_id = Number(item?.product_id);
    const product = productsById.get(product_id);
    if (!product) return { error: 'product_not_found', status: 400, product_id };
    if (!product.available || product.price_cents <= 0) {
      return { error: 'product_unavailable', status: 400, product_id };
    }
    let quantity = 1;
    let weight_grams = null;
    let line_total;
    if (product.sold_by_weight) {
      weight_grams = Number(item?.weight_grams);
      if (!Number.isInteger(weight_grams) ||
          weight_grams < WEIGHT_MIN_G || weight_grams > WEIGHT_MAX_G) {
        return {
          error: 'weight_invalid', status: 400, product_id,
          weight_min_g: WEIGHT_MIN_G, weight_max_g: WEIGHT_MAX_G,
        };
      }
      line_total = Math.round((weight_grams * product.price_cents) / 1000);
    } else {
      quantity = Math.floor(Number(item?.quantity) || 1);
      if (!Number.isInteger(quantity) || quantity < 1 ||
          quantity > ORDER_LIMITS.maxQuantityPerLine) {
        return { error: 'quantity_invalid', status: 400, product_id };
      }
      line_total = quantity * product.price_cents;
    }
    lines.push({
      product_id: product.id,
      product_name: product.name,
      categoryKey: product.category_key,
      soldByWeight: product.sold_by_weight === true,
      prepared: product.prepared === true,
      taxExempt: product.tax_exempt === true,
      depositCents: product.deposit_cents ?? 0,
      purchasePriceCents: product.purchase_price_cents ?? 0,
      merchantId: product.merchant_id ?? null,
      quantity,
      weight_grams,
      unit_price_cents: product.price_cents,
      line_total_cents: line_total,
    });
  }

  const merchantIds = new Set(lines.map((l) => l.merchantId));
  if (merchantIds.size > 1) return { error: 'mixed_merchants', status: 400 };
  const merchantId = lines[0]?.merchantId ?? null;
  const itemsTotal = lines.reduce((sum, l) => sum + l.line_total_cents, 0);
  if (itemsTotal <= 0) return { error: 'items_required', status: 400 };

  const pricing = await getActivePricing();
  if (!pricing.params.pricing_enabled) {
    return { error: 'pricing_disabled', status: 503 };
  }

  let merchant = null;
  let finance;
  let distanceMeters = null;
  let distanceSource = null;
  if (merchantId != null) {
    merchant = await get('SELECT * FROM merchants WHERE id = $1', merchantId);
    if (!merchant || merchant.status !== 'approuve' ||
        !isMerchantProfileComplete(merchant) ||
        !merchant.email_verified_at || !merchant.phone_verified_at ||
        merchant.suspended_at) {
      return { error: 'merchant_unavailable', status: 400 };
    }
    if (merchant.is_open === false) {
      return { error: 'merchant_closed', status: 409 };
    }
    if (mode === 'livraison') {
      // Prix par distance : coordonnées commerce ET client
      // exigées, estimation explicite (vol d'oiseau × facteur
      // routier). Sans coordonnées, aucun prix inventé.
      if (deliveryLat == null || merchant.latitude == null ||
          merchant.longitude == null) {
        return { error: 'distance_unavailable', status: 422 };
      }
      distanceMeters = estimateDistanceMeters(
        { lat: Number(merchant.latitude), lng: Number(merchant.longitude) },
        { lat: deliveryLat, lng: deliveryLng },
        pricing.params,
      );
      distanceSource = 'haversine_road_factor_estimate';
      if (merchant.delivery_radius_km != null &&
          distanceMeters / 1000 > Number(merchant.delivery_radius_km)) {
        return {
          error: 'delivery_unavailable', status: 422,
          distance_km: Math.round(distanceMeters / 10) / 100,
        };
      }
    }
    finance = computePricing({
      subtotalProductsCents: itemsTotal,
      distanceMeters,
      tipCents: tip,
      mode,
      params: pricing.params,
      commissionBpsOverride: merchant.commission_bps_override ?? null,
    });
  } else {
    // Catalogue historique sans commerce : hors marketplace,
    // grille de zone historique conservée et identifiée comme
    // telle, aucune commission. Service v1.0 quand même.
    const legacyDelivery = mode === 'cueillette' ? 0
      : { 'saint-laurent': 299, montreal: 499, laval: 799 }[zone.delivery_zone];
    if (mode === 'livraison' && legacyDelivery == null) {
      return { error: 'delivery_out_of_zone', status: 422 };
    }
    const base = computePricing({
      subtotalProductsCents: itemsTotal,
      tipCents: 0, mode: 'cueillette', params: pricing.params,
      commissionBpsOverride: 0,
    });
    const complement = mode === 'livraison'
      ? Math.max(0, pricing.params.courier_tip_floor_cents - tip) : 0;
    finance = {
      ...base,
      mode,
      commission_bps: null,
      commission_cents: null,
      delivery_fee_cents: legacyDelivery,
      tip_cents: tip,
      complement_cents: complement,
      courier_guaranteed_cents: legacyDelivery + tip + complement,
      merchant_net_cents: itemsTotal,
      platform_gross_cents: base.service_fee_cents,
      platform_contribution_cents: base.service_fee_cents - complement,
      customer_pre_tax_cents:
        itemsTotal + base.service_fee_cents + legacyDelivery + tip,
      distance_meters: null,
    };
    distanceSource = 'legacy_zone';
  }

  const taxes = computeOrderTaxes(
    lines.map((l) => ({
      categoryKey: l.categoryKey,
      soldByWeight: l.soldByWeight,
      prepared: l.prepared,
      taxExempt: l.taxExempt,
      quantity: l.quantity,
      lineTotalCents: l.line_total_cents,
    })),
    finance.delivery_fee_cents,
    finance.service_fee_cents,
  );
  const deposit = computeOrderDeposit(lines.map((l) => ({
    deposit_cents: l.depositCents,
    quantity: l.quantity,
    status: 'a_collecter',
    replacement_product_id: null,
  })));
  const total = finance.customer_pre_tax_cents +
    taxes.tps_cents + taxes.tvq_cents + deposit;

  // Prix injecté par le client : rejeté s'il ne correspond pas
  // au calcul serveur (FIN-08), jamais utilisé comme vérité.
  const injected = [
    ['total_cents', total],
    ['estimated_total_cents', total],
    ['delivery_fee_cents', finance.delivery_fee_cents],
    ['service_fee_cents', finance.service_fee_cents],
    ['commission_cents', finance.commission_cents],
  ];
  for (const [field, expected] of injected) {
    if (body[field] != null && Number(body[field]) !== expected) {
      return { error: 'price_mismatch', status: 400, field };
    }
  }

  const snapshot = {
    ...finance,
    pricing_version: pricing.version,
    pricing_version_id: pricing.id,
    merchant_id: merchantId,
    payment_method: payment.payment_method,
    distance_source: distanceSource,
    distance_is_estimate: distanceSource ===
      'haversine_road_factor_estimate',
    tps_cents: taxes.tps_cents,
    tvq_cents: taxes.tvq_cents,
    deposit_cents: deposit,
    total_cents: total,
  };
  return {
    mode, payment, dropoff, postal_code, zone, lines, merchant, merchantId,
    itemsTotal, finance, taxes, deposit, total, snapshot, pricing,
    deliveryLat, deliveryLng, distanceMeters, distanceSource, tip,
  };
}

/// Vue publique d'un devis/snapshot financier (client) : lignes
/// de prix complètes, complément livreur NON présenté comme un
/// frais client.
export function publicQuote(snapshot) {
  return {
    currency: 'CAD',
    subtotal_products_cents: snapshot.subtotal_products_cents,
    service_fee_cents: snapshot.service_fee_cents,
    delivery_fee_cents: snapshot.delivery_fee_cents,
    tip_cents: snapshot.tip_cents,
    tps_cents: snapshot.tps_cents,
    tvq_cents: snapshot.tvq_cents,
    deposit_cents: snapshot.deposit_cents,
    total_cents: snapshot.total_cents,
    distance_meters: snapshot.distance_meters,
    distance_is_estimate: snapshot.distance_is_estimate,
    pricing_version: snapshot.pricing_version,
  };
}


// POST /api/pricing/quote — devis serveur à durée limitée
// (finance v1.0) : mêmes calculs que le checkout, snapshot
// figé, consommé une seule fois par POST /api/orders.
ordersRouter.post(
  '/pricing/quote',
  requireAuth, requireVerifiedCustomer, rateLimit({ max: 120 }),
  async (req, res) => {
    const body = req.body || {};
    const prepared = await prepareCheckout(body, req.customer);
    if (prepared.error) {
      const { error, status, ...extra } = prepared;
      return res.status(status).json({ ok: false, error, ...extra });
    }
    const quote = await createQuoteRecord({ run }, {
      customerId: req.customer.id,
      merchantId: prepared.merchantId,
      payloadHash: pricingPayloadHash(orderPayloadHash(body)),
      pricingVersionId: prepared.pricing.id,
      snapshot: prepared.snapshot,
      ttlSeconds: prepared.pricing.params.quote_ttl_seconds,
    });
    return res.status(201).json({
      ok: true,
      quote_id: quote.id,
      expires_at: quote.expires_at,
      quote: publicQuote(prepared.snapshot),
    });
  },
);

// POST /api/orders — créer une commande (client connecté).
// Étape 2 : payment_method cash|debit (défaut cash) ; commande
// d'un commerce = commerce approuvé, profil complet ET ouvert,
// commission figée serveur, frais de livraison par distance si
// latitude/longitude du client fournies et commerce géolocalisé
// (sinon frais historiques par code postal). Tout total ou
// commission envoyé par le client est ignoré.
ordersRouter.post('/orders', requireAuth, requireVerifiedCustomer, rateLimit({ max: 60 }), async (req, res) => {
  const body = req.body || {};
  // Idempotence (B05) : clé en en-tête Idempotency-Key ou corps ;
  // obligatoire quand REQUIRE_IDEMPOTENCY_KEYS=true (app v37).
  const idempotencyKey = normalizeIdempotencyKey(
    req.headers['idempotency-key'] || body.idempotency_key,
  );
  if (idempotencyKey === undefined) {
    return res.status(400).json({ ok: false, error: 'idempotency_key_invalid' });
  }
  if (!idempotencyKey && idempotencyKeyRequired()) {
    return res.status(400).json({
      ok: false, error: 'idempotency_key_required',
    });
  }
  const payloadHash = idempotencyKey ? orderPayloadHash(body) : null;
  if (idempotencyKey) {
    const existing = await get(
      'SELECT id, idempotency_payload_hash FROM orders WHERE customer_id = $1 AND idempotency_key = $2',
      req.customer.id,
      idempotencyKey,
    );
    if (existing) {
      if (existing.idempotency_payload_hash !== payloadHash) {
        return res.status(409).json({ ok: false, error: 'idempotency_conflict' });
      }
      const full = await loadOrderWithItems(existing.id, {
        includeHandoverCode: true,
        includeCommission: true,
      });
      return res.status(200).json({ ok: true, order: full, idempotent_replay: true });
    }
  }
  const prepared = await prepareCheckout(body, req.customer);
  if (prepared.error) {
    const { error, status, ...extra } = prepared;
    return res.status(status).json({ ok: false, error, ...extra });
  }
  const {
    mode, payment, dropoff, postal_code, zone, lines, merchant, merchantId,
    finance, taxes, deposit, total, snapshot,
    deliveryLat, deliveryLng, distanceMeters, distanceSource, tip,
  } = prepared;
  const fees = {
    delivery_fee_cents: finance.delivery_fee_cents,
    service_fee_cents: finance.service_fee_cents,
    delivery_zone: mode === 'cueillette' ? 'cueillette'
      : merchantId != null ? 'distance' : zone.delivery_zone,
  };
  const deliveryDistanceKm = distanceMeters == null
    ? null : Math.round(distanceMeters / 10) / 100;
  const commissionPct = finance.commission_bps == null
    ? null : finance.commission_bps / 100;
  const commissionCents = finance.commission_cents;

  let quoteId = null;
  if (body.quote_id != null && body.quote_id !== '') {
    quoteId = String(body.quote_id);
    const quote = await get(
      'SELECT * FROM pricing_quotes WHERE id = $1', quoteId,
    );
    if (!quote || quote.customer_id !== req.customer.id) {
      return res.status(404).json({ ok: false, error: 'quote_not_found' });
    }
    if (quote.consumed_order_id) {
      return res.status(409).json({ ok: false, error: 'quote_consumed' });
    }
    if (new Date(quote.expires_at).getTime() < Date.now()) {
      return res.status(409).json({ ok: false, error: 'quote_expired' });
    }
    const expectedHash = pricingPayloadHash(orderPayloadHash(body));
    const quoted = typeof quote.snapshot === 'string'
      ? JSON.parse(quote.snapshot) : quote.snapshot;
    if (quote.payload_hash !== expectedHash ||
        quoted.total_cents !== total ||
        quoted.pricing_version_id !== snapshot.pricing_version_id) {
      return res.status(409).json({ ok: false, error: 'quote_stale' });
    }
  }
  const now = new Date().toISOString();

  let order;
  try {
    order = await withCodeCollisionRetry(() => transaction(async (db) => {
    const deliveryCode = await generateDeliveryCode(db);
    // Code de remise à 4 chiffres (v0.7.14) : unique entre les
    // commandes en cours, comme le code à 6 chiffres.
    const handoverCode = await generateHandoverCode(db);
    // Numéro du jour ATOMIQUE (B05, compteur par jour Toronto).
    const orderDay = torontoDay();
    const dailyNumber = await nextDailyNumber(db, orderDay);
    const result = await db.run(
      `INSERT INTO orders
         (customer_id, mode, status, address, city, postal_code,
          country, phone, note,
          delivery_fee_cents, service_fee_cents, tip_cents, tps_cents,
          tvq_cents, deposit_cents, estimated_total_cents, total_cents,
          delivery_zone, delivery_code, daily_number, handover_code,
          merchant_id, payment_method, commission_pct, commission_cents,
          delivery_distance_km, idempotency_key, idempotency_payload_hash,
          delivery_latitude, delivery_longitude,
          pickup_latitude, pickup_longitude,
          pricing_version_id, quote_id, subtotal_products_cents,
          complement_cents, courier_guaranteed_cents,
          merchant_net_cents, platform_gross_cents,
          distance_meters, distance_source, distance_is_estimate,
          finance_snapshot,
          dropoff_customer_authorized, dropoff_instruction,
          dropoff_instruction_at, dropoff_instruction_source,
          created_at, updated_at, order_day)
       VALUES ($1, $2, 'recue', $3, $4, $5, $6, $7, $8, $9, $10,
               $11, $12, $13, $14, $15, $15, $16, $17, $18, $19,
               $20, $21, $22, $23, $24, $26, $27, $28, $29, $30, $31,
               $32, $33, $34, $35, $36, $37, $38, $39, $40, $41,
               $42::jsonb, $44, $45, $46, $47, $25, $25, $43)
       RETURNING *`,
      req.customer.id, mode,
      String(body.address || '').trim() || null,
      mode === 'livraison'
        ? String(body.city || '').trim().slice(0, 120) || null
        : null,
      mode === 'livraison' ? postal_code : null,
      normalizeCountry(body.country) || 'Canada',
      String(body.phone || req.customer.phone || '').trim() || null,
      String(body.note || '').trim() || null,
      fees.delivery_fee_cents, fees.service_fee_cents, tip,
      taxes.tps_cents, taxes.tvq_cents, deposit,
      total, fees.delivery_zone, deliveryCode, dailyNumber, handoverCode,
      merchantId, payment.payment_method, commissionPct, commissionCents,
      deliveryDistanceKm, now, idempotencyKey, payloadHash,
      deliveryLat, deliveryLng,
      merchant?.latitude ?? null, merchant?.longitude ?? null,
      snapshot.pricing_version_id, quoteId,
      finance.subtotal_products_cents, finance.complement_cents,
      finance.courier_guaranteed_cents, finance.merchant_net_cents,
      finance.platform_gross_cents, distanceMeters, distanceSource,
      snapshot.distance_is_estimate, JSON.stringify(snapshot), orderDay,
      dropoff.authorized, dropoff.instruction,
      dropoff.authorized ? now : null,
      dropoff.authorized ? 'checkout' : null,
    );
    const created = result.rows[0];
    for (const l of lines) {
      await db.run(
        `INSERT INTO order_items
           (order_id, product_id, product_name, quantity, weight_grams,
            unit_price_cents, line_total_cents, status, purchase_price_cents,
            snapshot_category_key, snapshot_sold_by_weight,
            snapshot_prepared, snapshot_tax_exempt,
            snapshot_deposit_cents, original_line_total_cents)
         VALUES ($1, $2, $3, $4, $5, $6, $7, 'a_collecter', $8,
                 $9, $10, $11, $12, $13, $7)`,
        created.id, l.product_id, l.product_name, l.quantity, l.weight_grams,
        l.unit_price_cents, l.line_total_cents, l.purchasePriceCents,
        l.categoryKey, l.soldByWeight, l.prepared, l.taxExempt,
        l.depositCents,
      );
    }
      await writeLedgerGroup(db, {
        eventGroup: `order:${created.id}:created`,
        orderId: created.id,
        entries: orderCreatedLedgerEntries(created, finance),
        metadata: { pricing_version: snapshot.pricing_version },
      });
      if (quoteId) {
        const consumed = await db.run(
          `UPDATE pricing_quotes SET consumed_order_id = $1
            WHERE id = $2 AND consumed_order_id IS NULL RETURNING id`,
          created.id, quoteId,
        );
        if (consumed.rows.length === 0) {
          throw Object.assign(
            new Error('quote_consumed'), { code: 'quote_consumed' });
        }
      }
      // I01 : événement « nouvelle commande » DANS la transaction
      // (outbox) — jamais perdu entre commit et notification.
      await queueNewOrder(db, created);
      return created;
    }));
  } catch (err) {
    if (err.code === 'quote_consumed') {
      return res.status(409).json({ ok: false, error: 'quote_consumed' });
    }
    // Course idempotence : la contrainte unique a tranché, on
    // renvoie la commande gagnante (ou 409 si corps différent).
    if (err.code === '23505' && idempotencyKey) {
      const existing = await get(
        'SELECT id, idempotency_payload_hash FROM orders WHERE customer_id = $1 AND idempotency_key = $2',
        req.customer.id,
        idempotencyKey,
      );
      if (existing && existing.idempotency_payload_hash === payloadHash) {
        const full = await loadOrderWithItems(existing.id, {
          includeHandoverCode: true,
          includeCommission: true,
        });
        return res.status(200).json({ ok: true, order: full, idempotent_replay: true });
      }
      if (existing) {
        return res.status(409).json({ ok: false, error: 'idempotency_conflict' });
      }
    }
    throw err;
  }

  const full = await loadOrderWithItems(order.id, { includeHandoverCode: true, includeCommission: true });
  // Notification déjà en outbox (transaction) ; réveiller le worker.
  kickOutboxWorker();
  return res.status(201).json({ ok: true, order: full });
});

// PATCH /api/orders/:id/dropoff-instruction — consigne de
// dépôt modifiée par le client authentifié propriétaire
// (LIV-TRIP-02 résiduel). Commande close = 409. Ni le livreur,
// ni le commerce, ni l'admin ne peuvent créer cette autorisation.
ordersRouter.patch(
  '/orders/:id/dropoff-instruction',
  requireAuth, requireVerifiedCustomer, rateLimit({ max: 60 }),
  async (req, res) => {
    const id = Number(req.params.id);
    const parsed = parseDropoffInstruction(req.body || {}, 'livraison');
    if (parsed.error) {
      return res.status(400).json({ ok: false, error: parsed.error });
    }
    if (String(req.body?.dropoff_instruction || '').trim().length >
        ORDER_LIMITS.maxNoteLength) {
      return res.status(400).json({
        ok: false, error: 'dropoff_instruction_too_long',
      });
    }
    const now = new Date().toISOString();
    const updated = await run(
      `UPDATE orders SET
         dropoff_customer_authorized = $1,
         dropoff_instruction = $2,
         dropoff_instruction_at = $3,
         dropoff_instruction_source = $4,
         updated_at = $7
       WHERE id = $5 AND customer_id = $6 AND mode = 'livraison'
         AND status NOT IN ('terminee', 'annulee')
       RETURNING id`,
      parsed.authorized, parsed.instruction,
      parsed.authorized ? now : null,
      parsed.authorized ? 'customer_update' : null,
      id, req.customer.id, now,
    );
    if (updated.rows.length === 0) {
      const existing = await get(
        'SELECT status, mode FROM orders WHERE id = $1 AND customer_id = $2',
        id, req.customer.id,
      );
      if (!existing) {
        return res.status(404).json({ ok: false, error: 'order_not_found' });
      }
      return res.status(409).json({ ok: false, error: 'order_closed' });
    }
    const full = await loadOrderWithItems(id, {
      includeHandoverCode: true, includeCommission: true,
    });
    return res.json({ ok: true, order: full });
  },
);

// GET /api/orders/mine — commandes du client connecté.
ordersRouter.get('/orders/mine', requireAuth, requireVerifiedCustomer, async (req, res) => {
  // Pagination (audit) : ?limit= défaut 100, max 200 ; ?offset=.
  const limit = Math.min(200, Math.max(1, Math.floor(Number(req.query.limit)) || 100));
  const offset = Math.min(100000, Math.max(0, Math.floor(Number(req.query.offset)) || 0));
  const orders = await all(
    `SELECT o.*, COALESCE(c.name, c.username) AS customer_name,
            COALESCE(c.email, c.google_email) AS customer_email,
            cr.username AS courier_name, m.name AS merchant_name
     FROM orders o
     LEFT JOIN customers c ON c.id = o.customer_id
     LEFT JOIN couriers cr ON cr.id = o.courier_id
     LEFT JOIN merchants m ON m.id = o.merchant_id
     WHERE o.customer_id = $1 ORDER BY o.id DESC LIMIT $2 OFFSET $3`,
    req.customer.id,
    limit,
    offset,
  );
  const out = await serializeOrdersWithItems(orders, {
    includeHandoverCode: true,
    includeCommission: true,
  });
  return res.json({ ok: true, orders: out, limit, offset });
});

// --- Étape 2 : commandes du commerce connecté ---
// Bornées à merchant_id = lui : la commande d'un autre commerce
// (ou historique) répond 404. Le commerce ne reçoit JAMAIS le
// code de remise à 4 chiffres (client + admin seulement) ; il
// voit sa commission figée et le mode de paiement.

// GET /api/merchants/me/orders — ses commandes, articles inclus.
// Filtres : ?status=recue|en_preparation|prete|en_livraison|
// terminee|annulee, ?limit= (défaut 100, max 200).
ordersRouter.get('/merchants/me/orders', requireMerchant, requireMerchantBusiness, async (req, res) => {
  const status = String(req.query.status || '').trim();
  if (status && !ORDER_STATUSES.includes(status)) {
    return res.status(400).json({ ok: false, error: 'status_invalid' });
  }
  const limit = Math.min(200, Math.max(1, Math.floor(Number(req.query.limit)) || 100));
  const orders = status
    ? await all(
        `SELECT o.*, COALESCE(c.name, c.username) AS customer_name,
                COALESCE(c.email, c.google_email) AS customer_email,
                cr.username AS courier_name, m.name AS merchant_name
         FROM orders o
         LEFT JOIN customers c ON c.id = o.customer_id
         LEFT JOIN couriers cr ON cr.id = o.courier_id
         LEFT JOIN merchants m ON m.id = o.merchant_id
         WHERE o.merchant_id = $1 AND o.status = $2
         ORDER BY o.id DESC LIMIT $3`,
        req.merchant.id, status, limit,
      )
    : await all(
        `SELECT o.*, COALESCE(c.name, c.username) AS customer_name,
                COALESCE(c.email, c.google_email) AS customer_email,
                cr.username AS courier_name, m.name AS merchant_name
         FROM orders o
         LEFT JOIN customers c ON c.id = o.customer_id
         LEFT JOIN couriers cr ON cr.id = o.courier_id
         LEFT JOIN merchants m ON m.id = o.merchant_id
         WHERE o.merchant_id = $1
         ORDER BY o.id DESC LIMIT $2`,
        req.merchant.id, limit,
      );
  const out = await serializeOrdersWithItems(orders, {
    includeCommission: true,
    includeTracking: true,
  });
  return res.json({ ok: true, orders: out });
});

// PATCH /api/merchants/me/orders/:id/status — accepter / refuser /
// prête / annuler SA commande, et terminer SA cueillette prête
// (B02, remise sur place). Corps : { status, refusal_reason?,
// amount_collected_cents? } — l'encaissement déclaré à la remise
// cueillette est journalisé ; absent, la commande terminée reste
// payment_status 'pending' (jamais « payée » sans preuve).
// Transitions : recue → en_preparation, recue → annulee (motif),
// en_preparation → prete, en_preparation → annulee (motif),
// prete → terminee (cueillette seulement). Mise à jour
// conditionnelle au statut + propriétaire lus, dans une
// transaction avec l'événement et l'encaissement éventuel :
// deux actions concurrentes, une gagne, l'autre 409. Commande
// close = 409 order_closed. Le client est notifié.
ordersRouter.patch(
  '/merchants/me/orders/:id/status',
  requireMerchant,
  requireMerchantBusiness,
  async (req, res) => {
    const id = Number(req.params.id);
    if (!Number.isInteger(id) || id <= 0) {
      return res.status(404).json({ ok: false, error: 'order_not_found' });
    }
    const order = await get(
      'SELECT * FROM orders WHERE id = $1 AND merchant_id = $2',
      id,
      req.merchant.id,
    );
    if (!order) {
      return res.status(404).json({ ok: false, error: 'order_not_found' });
    }
    if (isClosedOrderStatus(order.status)) {
      return res.status(409).json({ ok: false, error: 'order_closed' });
    }
    const check = validateMerchantOrderTransition(order.status, req.body, order);
    if (check.error) {
      const statusCode = check.error === 'transition_invalid' ? 409 : 400;
      return res.status(statusCode).json({ ok: false, error: check.error });
    }
    const collected = validateAmountCollected(req.body);
    if (collected.error) {
      return res.status(400).json({ ok: false, error: collected.error });
    }
    if (collected.amount_collected_cents != null &&
        check.status !== 'terminee') {
      return res.status(400).json({ ok: false, error: 'amount_collected_invalid' });
    }
    const now = new Date().toISOString();
    try {
      await transaction(async (db) => {
        const result = await db.run(
          `UPDATE orders
           SET status = $1, refusal_reason = $2,
               accepted_at = CASE WHEN $1 = 'en_preparation'
                                  THEN COALESCE(accepted_at, $3)
                                  ELSE accepted_at END,
               final_total_cents = CASE WHEN $1 = 'terminee'
                                  THEN COALESCE(final_total_cents, total_cents)
                                  ELSE final_total_cents END,
               payment_status = CASE WHEN $1 = 'annulee'
                                       AND amount_collected_cents = 0
                                  THEN 'not_required' ELSE payment_status END,
               settlement_status = CASE WHEN $1 = 'annulee'
                                       AND amount_collected_cents = 0
                                  THEN 'not_required' ELSE settlement_status END,
               updated_at = $3
           WHERE id = $4 AND merchant_id = $5 AND status = $6
           RETURNING *`,
          check.status,
          check.refusal_reason,
          now,
          id,
          req.merchant.id,
          order.status,
        );
        if (result.rows.length === 0) {
          throw orderError(409, 'transition_invalid');
        }
        const updated = result.rows[0];
        // FIN-LIV-01 : commande annulée avant livraison = dû
        // livreur contre-écrit en entier, aucune indemnité
        // (décision Riad 2026-12-31), même transaction.
        if (check.status === 'annulee' && updated.courier_id != null) {
          await recordCourierUnassignment(
            db, id, updated.courier_id, 'order_cancelled_merchant');
        }
        if (collected.amount_collected_cents != null &&
            collected.amount_collected_cents > 0) {
          await recordCollection(db, updated, {
            amountCents: collected.amount_collected_cents,
            collectedBy: `merchant:${req.merchant.id}`,
          });
        }
        await recordOrderEvent(db, {
          orderId: id, eventType: 'status_transition',
          fromStatus: order.status, toStatus: check.status,
          actorType: 'merchant', actorId: req.merchant.id,
        });
        // NOTIF-02 : reçu + notification, même transaction.
        if (check.status === 'terminee' &&
            !updated.receipt_email_sent_at) {
          await queueReceiptEmail(db, id);
        }
        await queueOrderStatus(db, updated, check.status);
      });
    } catch (err) {
      if (err.code === 'transition_invalid') {
        return res.status(409).json({ ok: false, error: err.code });
      }
      throw err;
    }
    const full = await loadOrderWithItems(id, { includeCommission: true });
    return res.json({ ok: true, order: full });
  },
);

/// Validation pure d'une demande de livreur par le commerce
/// (v29) : commande de livraison acceptée (en préparation ou
/// prête), sans livreur assigné, pas déjà demandée. Renvoie
/// { ok: true } ou { error }.
export function validateCourierRequest(order) {
  if (!order) return { error: 'order_not_found' };
  if (order.mode !== 'livraison') return { error: 'not_a_delivery' };
  if (order.status === 'terminee' || order.status === 'annulee') {
    return { error: 'order_closed' };
  }
  if (order.status !== 'en_preparation' && order.status !== 'prete') {
    return { error: 'order_not_accepted' };
  }
  if (order.courier_id != null) return { error: 'courier_already_assigned' };
  if (order.courier_requested_at) {
    return { error: 'courier_already_requested' };
  }
  return { ok: true };
}

/// Validation pure des détails d'une demande de livreur (v29,
/// précision Riad : le commerce entre tout lui-même depuis son
/// téléphone — pickup, delivery, client, colis, montant à
/// encaisser, paiement, notes). Renvoie { error } ou { fields }.
export function validateCourierRequestDetails(body) {
  const text = (key, max) => String(body?.[key] || '').trim().slice(0, max);
  const fields = {
    pickup_address: text('pickup_address', 300),
    pickup_city: text('pickup_city', 120),
    pickup_postal_code: text('pickup_postal_code', 10).toUpperCase(),
    delivery_address: text('delivery_address', 300),
    delivery_city: text('delivery_city', 120),
    delivery_postal_code: text('delivery_postal_code', 10).toUpperCase(),
    client_name: text('client_name', 160),
    client_phone: text('client_phone', 40),
    package_details: text('package_details', 1000),
    notes: text('notes', 1000),
  };
  if (!fields.pickup_address || !fields.pickup_city) {
    return { error: 'pickup_address_required' };
  }
  if (!fields.delivery_address || !fields.delivery_city) {
    return { error: 'delivery_address_required' };
  }
  if (!fields.client_name) return { error: 'client_name_required' };
  // Numéro du client obligatoire (suivi par téléphone / lien).
  const phoneDigits = fields.client_phone.replace(/\D/g, '');
  if (!fields.client_phone) return { error: 'client_phone_required' };
  if (phoneDigits.length < 10 || phoneDigits.length > 15) {
    return { error: 'client_phone_invalid' };
  }
  if (!fields.package_details) return { error: 'package_details_required' };
  const postalRe = /^[A-Z]\d[A-Z][ ]?\d[A-Z]\d$/;
  if (
    fields.pickup_postal_code &&
    !postalRe.test(fields.pickup_postal_code)
  ) {
    return { error: 'pickup_postal_invalid' };
  }
  // B01 : code postal de livraison obligatoire et dans la zone
  // pilote, même règle que la commande client.
  if (!fields.delivery_postal_code ||
      !postalRe.test(fields.delivery_postal_code)) {
    return { error: 'delivery_postal_invalid' };
  }
  if (!quoteFees({
    postal_code: fields.delivery_postal_code, mode: 'livraison',
  }).deliverable) {
    return { error: 'delivery_out_of_zone' };
  }
  const amount = body?.amount_cents;
  if (
    typeof amount === 'boolean' ||
    amount == null ||
    !Number.isInteger(Number(amount)) ||
    Number(amount) < 0 ||
    Number(amount) > 10000000
  ) {
    return { error: 'amount_invalid' };
  }
  fields.amount_cents = Number(amount);
  const tipRaw = body?.tip_cents ?? 0;
  if (typeof tipRaw === 'boolean' || !Number.isInteger(Number(tipRaw)) ||
      Number(tipRaw) < 0 || Number(tipRaw) > 100000) {
    return { error: 'tip_invalid' };
  }
  fields.tip_cents = Number(tipRaw);
  const payment = validatePaymentMethod(body);
  if (payment.error) return { error: payment.error };
  fields.payment_method = payment.payment_method;
  const coord = (key, min, max) => {
    const raw = body?.[key];
    if (raw == null || raw === '') return null;
    const value = Number(raw);
    return Number.isFinite(value) && value >= min && value <= max
      ? value
      : undefined;
  };
  fields.pickup_latitude = coord('pickup_latitude', -90, 90);
  fields.pickup_longitude = coord('pickup_longitude', -180, 180);
  fields.delivery_latitude = coord('delivery_latitude', -90, 90);
  fields.delivery_longitude = coord('delivery_longitude', -180, 180);
  if (
    fields.pickup_latitude === undefined ||
    fields.pickup_longitude === undefined ||
    fields.delivery_latitude === undefined ||
    fields.delivery_longitude === undefined
  ) {
    return { error: 'position_invalid' };
  }
  // B01 : coordonnées de livraison hors Grand Montréal = refus,
  // même avec un code postal de la zone.
  if (fields.delivery_latitude != null &&
      fields.delivery_longitude != null &&
      !isInDeliveryArea(fields.delivery_latitude, fields.delivery_longitude)) {
    return { error: 'delivery_out_of_zone' };
  }
  return { fields };
}

/// Estimation d'une demande manuelle (finance v1.0) : distance
/// estimée pickup → delivery (coordonnées exigées, aucun prix
/// inventé sans elles), livraison 2,99 $/2 km + 1 $/km,
/// complément Soukly et garanti livreur. Pas de commission :
/// ce n'est pas une vente marketplace.
export function estimateCourierRequestFee(fields, params = null) {
  const pricingParams = params || {
    base_delivery_cents: 299, included_distance_meters: 2000,
    additional_km_cents: 100, courier_tip_floor_cents: 200,
    road_factor_milli: 1300,
  };
  if (fields.pickup_latitude == null || fields.pickup_longitude == null ||
      fields.delivery_latitude == null || fields.delivery_longitude == null) {
    return {
      deliverable: false, error: 'distance_unavailable',
      distance_km: null, distance_meters: null,
      delivery_fee_cents: null, complement_cents: null,
      courier_guaranteed_cents: null,
    };
  }
  const distanceMeters = estimateDistanceMeters(
    { lat: fields.pickup_latitude, lng: fields.pickup_longitude },
    { lat: fields.delivery_latitude, lng: fields.delivery_longitude },
    pricingParams,
  );
  const tip = Math.max(0, Math.floor(Number(fields.tip_cents) || 0));
  const finance = computePricing({
    subtotalProductsCents: Math.max(1, fields.amount_cents || 1),
    distanceMeters, tipCents: tip, mode: 'livraison',
    params: { ...pricingParams, merchant_commission_bps: 0,
      service_fee_bps: 0, service_fee_min_cents: 0,
      service_fee_max_cents: 0 },
    commissionBpsOverride: 0,
  });
  return {
    deliverable: true,
    distance_km: Math.round(distanceMeters / 10) / 100,
    distance_meters: distanceMeters,
    distance_is_estimate: true,
    delivery_fee_cents: finance.delivery_fee_cents,
    tip_cents: tip,
    complement_cents: finance.complement_cents,
    courier_guaranteed_cents: finance.courier_guaranteed_cents,
  };
}

// POST /api/merchants/me/courier-requests/quote — estimation des
// frais avant l'envoi de la demande (même grille provisoire).
ordersRouter.post(
  '/merchants/me/courier-requests/quote',
  requireMerchant,
  requireMerchantBusiness,
  async (req, res) => {
    const { error, fields } = validateCourierRequestDetails({
      // Le devis n'exige que les adresses : valeurs neutres pour
      // le reste de la validation commune.
      client_name: 'devis',
      client_phone: '5145550100',
      package_details: 'devis',
      amount_cents: 0,
      payment_method: 'cash',
      ...req.body,
    });
    if (error) return res.status(400).json({ ok: false, error });
    const pricing = await getActivePricing();
    return res.json({
      ok: true, ...estimateCourierRequestFee(fields, pricing.params),
    });
  },
);

// POST /api/merchants/me/courier-requests — demande MANUELLE de
// livreur pour une commande reçue par téléphone au commerce
// (v29) : le commerce entre pickup, delivery, client, colis,
// montant à encaisser, paiement et notes depuis son téléphone.
// Crée la commande (statut en_preparation, demande ouverte) et
// diffuse aux livreurs approuvés + admin, comme une commande
// Soukly. Pas de commission Soukly : ce n'est pas une vente de
// l'app, le montant à encaisser est celui du commerce.
ordersRouter.post(
  '/merchants/me/courier-requests',
  requireMerchant,
  requireMerchantBusiness,
  rateLimit({ max: 60 }),
  async (req, res) => {
    const { error, fields } = validateCourierRequestDetails(req.body);
    if (error) return res.status(400).json({ ok: false, error });
    // B03 : idempotence par commerce (double tap / reprise réseau
    // ne crée pas deux demandes). Clé facultative pour compatibilité.
    const merchantIdempotencyKey = normalizeIdempotencyKey(
      req.headers['idempotency-key'] || req.body?.idempotency_key,
    );
    if (merchantIdempotencyKey === undefined) {
      return res.status(400).json({ ok: false, error: 'idempotency_key_invalid' });
    }
    if (!merchantIdempotencyKey && idempotencyKeyRequired()) {
      return res.status(400).json({
        ok: false, error: 'idempotency_key_required',
      });
    }
    const merchantPayloadHash = merchantIdempotencyKey
      ? crypto.createHash('sha256')
          .update(canonicalJson(fields)).digest('hex')
      : null;
    if (merchantIdempotencyKey) {
      const existing = await get(
        `SELECT id, merchant_idempotency_hash FROM orders
          WHERE merchant_id = $1 AND merchant_idempotency_key = $2`,
        req.merchant.id, merchantIdempotencyKey,
      );
      if (existing) {
        if (existing.merchant_idempotency_hash !== merchantPayloadHash) {
          return res.status(409).json({ ok: false, error: 'idempotency_conflict' });
        }
        const full = await loadOrderWithItems(existing.id, {
          includeCommission: true, includeTracking: true,
        });
        return res.status(200).json({ ok: true, order: full, idempotent_replay: true });
      }
    }
    const pricing = await getActivePricing();
    const estimate = estimateCourierRequestFee(fields, pricing.params);
    if (!estimate.deliverable) {
      return res.status(422).json({
        ok: false,
        error: estimate.error || 'delivery_unavailable',
        distance_km: estimate.distance_km,
      });
    }
    const now = new Date().toISOString();
    // B03 : AUCUN rattachement automatique à un compte Soukly sur
    // le seul numéro saisi par le commerce (numéro erroné ou
    // réutilisé = commande d'un tiers). Le client suit par le lien
    // sécurisé partagé par le commerce ; l'association volontaire
    // depuis une session au téléphone vérifié viendra avec le SMS.
    const customerId = null;
    const trackingToken = generateTrackingToken();
    const trackingExpiresAt = trackingExpiryFrom(now);
    let created;
    try {
      created = await withCodeCollisionRetry(
        () => transaction(async (db) => {
      const deliveryCode = await generateDeliveryCode(db);
      const handoverCode = await generateHandoverCode(db);
      const orderDay = torontoDay();
      const dailyNumber = await nextDailyNumber(db, orderDay);
      const result = await db.run(
        `INSERT INTO orders
           (customer_id, merchant_id, mode, status, address, city,
            postal_code, country, phone, note, client_name,
            pickup_address, pickup_city, pickup_postal_code,
            pickup_latitude, pickup_longitude,
            delivery_latitude, delivery_longitude, package_details,
            delivery_fee_cents, service_fee_cents, tip_cents,
            tps_cents, tvq_cents, deposit_cents,
            estimated_total_cents, total_cents, delivery_zone,
            delivery_code, daily_number, handover_code,
            payment_method, commission_pct, commission_cents,
            delivery_distance_km, accepted_at, courier_requested_at,
            created_at, updated_at, tracking_token, order_source,
            tracking_expires_at, merchant_idempotency_key,
            merchant_idempotency_hash, pricing_version_id,
            subtotal_products_cents, complement_cents,
            courier_guaranteed_cents, merchant_net_cents,
            platform_gross_cents, distance_meters, distance_source,
            distance_is_estimate, finance_snapshot, order_day)
         VALUES ($24, $1, 'livraison', 'en_preparation', $2, $3, $4,
                 'Canada', $5, $6, $7, $8, $9, $10, $11, $12, $13,
                 $14, $15, $16, 0, $29, 0, 0, 0, $17, $17, 'distance',
                 $18, $19, $20, $21, NULL, NULL, $22, $23, $23,
                 $23, $23, $25, 'manual_delivery', $26, $27, $28,
                 $30, $17, $31, $32, $33, 0, $34,
                 'haversine_road_factor_estimate', TRUE, $35::jsonb, $36)
         RETURNING *`,
        req.merchant.id,
        fields.delivery_address,
        fields.delivery_city,
        fields.delivery_postal_code || null,
        fields.client_phone,
        fields.notes || null,
        fields.client_name,
        fields.pickup_address,
        fields.pickup_city,
        fields.pickup_postal_code || null,
        fields.pickup_latitude,
        fields.pickup_longitude,
        fields.delivery_latitude,
        fields.delivery_longitude,
        fields.package_details,
        estimate.delivery_fee_cents,
        fields.amount_cents,
        deliveryCode,
        dailyNumber,
        handoverCode,
        fields.payment_method,
        estimate.distance_km,
        now,
        customerId,
        trackingToken,
        trackingExpiresAt,
        merchantIdempotencyKey,
        merchantPayloadHash,
        estimate.tip_cents,
        pricing.id,
        estimate.complement_cents,
        estimate.courier_guaranteed_cents,
        fields.amount_cents - estimate.delivery_fee_cents,
        estimate.distance_meters,
        JSON.stringify({
          currency: 'CAD', mode: 'livraison', order_source: 'manual_delivery',
          subtotal_products_cents: fields.amount_cents,
          commission_bps: null, commission_cents: null,
          service_fee_cents: 0,
          delivery_fee_cents: estimate.delivery_fee_cents,
          tip_cents: estimate.tip_cents,
          complement_cents: estimate.complement_cents,
          courier_guaranteed_cents: estimate.courier_guaranteed_cents,
          merchant_net_cents:
            fields.amount_cents - estimate.delivery_fee_cents,
          platform_gross_cents: 0,
          platform_contribution_cents: -estimate.complement_cents,
          customer_pre_tax_cents: fields.amount_cents,
          distance_meters: estimate.distance_meters,
          distance_source: 'haversine_road_factor_estimate',
          distance_is_estimate: true,
          pricing_version: pricing.version,
          pricing_version_id: pricing.id,
          merchant_id: req.merchant.id,
          payment_method: fields.payment_method,
          tps_cents: 0, tvq_cents: 0, deposit_cents: 0,
          total_cents: fields.amount_cents,
          params: pricing.params,
        }),
        orderDay,
      );
      const order = result.rows[0];
      await db.run(
        `INSERT INTO order_items
           (order_id, product_id, product_name, quantity,
            unit_price_cents, line_total_cents, status,
            snapshot_deposit_cents, original_line_total_cents)
         VALUES ($1, NULL, $2, 1, $3, $3, 'a_collecter', 0, $3)`,
        order.id,
        fields.package_details.slice(0, 200),
        fields.amount_cents,
      );
      await writeLedgerGroup(db, {
        eventGroup: `order:${order.id}:created`,
        orderId: order.id,
        entries: [
          { event_key: `order:${order.id}:created:customer`,
            entry_type: 'customer_charge', beneficiary_type: 'customer',
            beneficiary_id: null, amount_cents: -fields.amount_cents },
          { event_key: `order:${order.id}:created:merchant`,
            entry_type: 'merchant_net_due', beneficiary_type: 'merchant',
            beneficiary_id: req.merchant.id,
            amount_cents: fields.amount_cents - estimate.delivery_fee_cents },
          { event_key: `order:${order.id}:created:courier`,
            entry_type: 'courier_guarantee_due', beneficiary_type: 'courier',
            beneficiary_id: null,
            amount_cents: estimate.courier_guaranteed_cents,
            metadata: { delivery_fee_cents: estimate.delivery_fee_cents,
              tip_cents: estimate.tip_cents,
              complement_cents: estimate.complement_cents } },
          { event_key: `order:${order.id}:created:platform`,
            entry_type: 'platform_contribution',
            beneficiary_type: 'platform', beneficiary_id: null,
            amount_cents: -estimate.complement_cents },
        ],
        metadata: { order_source: 'manual_delivery' },
      });
      // I01 : demande livreur en outbox, même transaction.
      await queueCourierRequest(db, order);
      return order;
        }));
    } catch (err) {
      // Course idempotence commerce : renvoyer la gagnante / 409.
      if (err.code === '23505' && merchantIdempotencyKey) {
        const existing = await get(
          `SELECT id, merchant_idempotency_hash FROM orders
            WHERE merchant_id = $1 AND merchant_idempotency_key = $2`,
          req.merchant.id, merchantIdempotencyKey,
        );
        if (existing &&
            existing.merchant_idempotency_hash === merchantPayloadHash) {
          const full = await loadOrderWithItems(existing.id, {
            includeCommission: true, includeTracking: true,
          });
          return res.status(200).json({
            ok: true, order: full, idempotent_replay: true,
          });
        }
        if (existing) {
          return res.status(409).json({
            ok: false, error: 'idempotency_conflict',
          });
        }
      }
      throw err;
    }
    const full = await loadOrderWithItems(created.id, {
      includeCommission: true,
      includeTracking: true,
    });
    kickOutboxWorker();
    // Smart Batching : cycle d'attribution si activé (jamais bloquant).
    import('./batching.js').then((m) => m.maybeRunBatching()).catch(() => {});
    return res.status(201).json({ ok: true, order: full });
  },
);

// --- Suivi client par téléphone / lien sécurisé (v29) ---
//
// Le commerce entre le numéro du client (obligatoire). B03 : la
// commande n'est JAMAIS rattachée automatiquement à un compte sur
// ce seul numéro ; le commerce partage le lien /track/<jeton> (page sans
// compte : statut + position du livreur quand en route, rien
// d'autre). L'envoi automatique du lien par SMS se branchera dans la
// phase SMS en dernier (voir notifyTrackingLinkSms).

/// 10 derniers chiffres d'un numéro (comparaison +1 / formats
/// variés : « +1 514 555 0100 » == « 5145550100 »).
export function phoneLast10(phone) {
  const digits = String(phone || '').replace(/\D/g, '');
  return digits.length >= 10 ? digits.slice(-10) : null;
}

export function generateTrackingToken() {
  return crypto.randomBytes(24).toString('base64url');
}

/// Expiration du lien de suivi (S04) : 7 jours après création ;
/// après clôture, le lien meurt 48 h après la fin (voir /track).
export function trackingExpiryFrom(iso) {
  return new Date(new Date(iso).getTime() + 7 * 24 * 60 * 60 * 1000)
    .toISOString();
}

export function isTrackingExpired(row, now = Date.now()) {
  if (row.tracking_expires_at &&
      new Date(row.tracking_expires_at).getTime() < now) {
    return true;
  }
  if ((row.status === 'terminee' || row.status === 'annulee') &&
      row.updated_at &&
      new Date(row.updated_at).getTime() + 48 * 60 * 60 * 1000 < now) {
    return true;
  }
  return false;
}

const TRACKING_STATUS_LABELS = {
  recue: 'Commande reçue',
  en_preparation: 'En préparation',
  prete: 'Prête, en attente du livreur',
  en_livraison: 'Le livreur est en route',
  terminee: 'Livrée',
  annulee: 'Annulée',
};

/// Payload public de suivi : minimal, aucun code, aucun téléphone,
/// aucune adresse complète. Position seulement quand le livreur est
/// en route (en_livraison), comme le suivi dans l'appli.
export function publicTracking(row) {
  const enRoute = row.status === 'en_livraison';
  return {
    status: row.status,
    status_label: TRACKING_STATUS_LABELS[row.status] || row.status,
    merchant_name: row.merchant_name ?? null,
    courier_first_name: row.courier_name
      ? String(row.courier_name).trim().split(/\s+/)[0]
      : null,
    courier_position:
      enRoute && row.pos_lat != null && row.pos_lng != null
        ? {
            lat: Number(row.pos_lat),
            lng: Number(row.pos_lng),
            updated_at: row.pos_updated_at ?? null,
          }
        : null,
    estimated_delivery_at: row.estimated_delivery_at ?? null,
    amount_cents: row.total_cents ?? null,
    payment_method: row.payment_method ?? null,
    payment_status: row.payment_status ?? 'pending',
    delivery_fee_cents: row.delivery_fee_cents ?? null,
  };
}

// GET /api/track/:token — suivi sans compte (lien partagé par le
// commerce). Jeton long aléatoire, réponse minimale, rate limit.
ordersRouter.get('/track/:token', rateLimit({ max: 120 }), async (req, res) => {
  const token = String(req.params.token || '');
  if (token.length < 20 || token.length > 100) {
    return res.status(404).json({ ok: false, error: 'tracking_not_found' });
  }
  const row = await get(
    `SELECT o.status, o.total_cents, o.payment_method, o.payment_status,
            o.tracking_expires_at, o.updated_at, o.estimated_delivery_at,
            o.delivery_fee_cents, m.name AS merchant_name,
            cr.name AS courier_name,
            cp.lat AS pos_lat, cp.lng AS pos_lng,
            cp.updated_at AS pos_updated_at
       FROM orders o
       LEFT JOIN merchants m ON m.id = o.merchant_id
       LEFT JOIN couriers cr ON cr.id = o.courier_id
       LEFT JOIN courier_positions cp ON cp.order_id = o.id
      WHERE o.tracking_token = $1`,
    token,
  );
  if (!row || isTrackingExpired(row)) {
    return res.status(404).json({ ok: false, error: 'tracking_not_found' });
  }
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('Referrer-Policy', 'no-referrer');
  return res.json({ ok: true, tracking: publicTracking(row) });
});

// POST /api/merchants/me/orders/:id/request-courier — le commerce
// demande un livreur depuis son téléphone (v29, demande Riad).
// Mise à jour atomique : une seule demande ouverte par commande,
// même en double tap / requêtes concurrentes. La demande part
// aux livreurs approuvés (push) et à l'admin ; le premier livreur
// qui accepte est assigné (voir courier.js).
ordersRouter.post(
  '/merchants/me/orders/:id/request-courier',
  requireMerchant,
  requireMerchantBusiness,
  async (req, res) => {
    const id = Number(req.params.id);
    if (!Number.isInteger(id) || id <= 0) {
      return res.status(404).json({ ok: false, error: 'order_not_found' });
    }
    const order = await get(
      'SELECT * FROM orders WHERE id = $1 AND merchant_id = $2',
      id,
      req.merchant.id,
    );
    if (!order) {
      return res.status(404).json({ ok: false, error: 'order_not_found' });
    }
    const check = validateCourierRequest(order);
    if (check.error) {
      const statusCode = check.error === 'not_a_delivery' ? 400 : 409;
      return res.status(statusCode).json({ ok: false, error: check.error });
    }
    // Détails entrés par le commerce (formulaire prérempli
    // pickup = commerce, delivery = client, modifiable). Corps
    // vide = ancien comportement, pickup = adresse du commerce.
    let details = null;
    let estimate = null;
    if (req.body && Object.keys(req.body).length > 0) {
      const validated = validateCourierRequestDetails(req.body);
      if (validated.error) {
        return res.status(400).json({ ok: false, error: validated.error });
      }
      details = validated.fields;
      const pricing = await getActivePricing();
      estimate = estimateCourierRequestFee(details, pricing.params);
      if (!estimate.deliverable) {
        return res.status(422).json({
          ok: false,
          error: estimate.error || 'delivery_unavailable',
          distance_km: estimate.distance_km,
        });
      }
    }
    const now = new Date().toISOString();
    // NOTIF-02 : demande + jeton de suivi + événement outbox,
    // même transaction — un crash ne perd plus la demande
    // commise sans notification aux livreurs.
    const requested = await transaction(async (db) => {
      // Commande marketplace avec snapshot financier : les détails
      // de ramassage/livraison peuvent être précisés, jamais les
      // montants figés (total, frais, snapshot immuables).
      const result = details && order.finance_snapshot
        ? await db.run(
            `UPDATE orders
             SET courier_requested_at = $1, updated_at = $1,
                 pickup_address = $4, pickup_city = $5,
                 pickup_postal_code = $6, pickup_latitude = $7,
                 pickup_longitude = $8, package_details = $9,
                 note = $10
             WHERE id = $2 AND merchant_id = $3
               AND courier_id IS NULL AND courier_requested_at IS NULL
               AND status IN ('en_preparation', 'prete')
             RETURNING *`,
            now, id, req.merchant.id,
            details.pickup_address, details.pickup_city,
            details.pickup_postal_code || null,
            details.pickup_latitude, details.pickup_longitude,
            details.package_details, details.notes || null,
          )
        : details
        ? await db.run(
            `UPDATE orders
             SET courier_requested_at = $1, updated_at = $1,
                 pickup_address = $4, pickup_city = $5,
                 pickup_postal_code = $6, pickup_latitude = $7,
                 pickup_longitude = $8, address = $9, city = $10,
                 postal_code = $11, delivery_latitude = $12,
                 delivery_longitude = $13, client_name = $14,
                 phone = $15, package_details = $16,
                 total_cents = $17, estimated_total_cents = $17,
                 payment_method = $18, note = $19,
                 delivery_fee_cents = $20, delivery_distance_km = $21
             WHERE id = $2 AND merchant_id = $3
               AND courier_id IS NULL AND courier_requested_at IS NULL
               AND status IN ('en_preparation', 'prete')
             RETURNING *`,
            now,
            id,
            req.merchant.id,
            details.pickup_address,
            details.pickup_city,
            details.pickup_postal_code || null,
            details.pickup_latitude,
            details.pickup_longitude,
            details.delivery_address,
            details.delivery_city,
            details.delivery_postal_code || null,
            details.delivery_latitude,
            details.delivery_longitude,
            details.client_name,
            details.client_phone,
            details.package_details,
            details.amount_cents,
            details.payment_method,
            details.notes || null,
            estimate.delivery_fee_cents,
            estimate.distance_km,
          )
        : await db.run(
            `UPDATE orders
             SET courier_requested_at = $1, updated_at = $1,
                 pickup_address = COALESCE(pickup_address, $4),
                 pickup_city = COALESCE(pickup_city, $5),
                 pickup_postal_code = COALESCE(pickup_postal_code, $6),
                 pickup_latitude = COALESCE(pickup_latitude, $7),
                 pickup_longitude = COALESCE(pickup_longitude, $8)
             WHERE id = $2 AND merchant_id = $3
               AND courier_id IS NULL AND courier_requested_at IS NULL
               AND status IN ('en_preparation', 'prete')
             RETURNING *`,
            now,
            id,
            req.merchant.id,
            req.merchant.address || null,
            req.merchant.city || null,
            req.merchant.postal_code || null,
            req.merchant.latitude ?? null,
            req.merchant.longitude ?? null,
          );
      if (result.rows.length === 0) return null;
      // Suivi client : jeton de lien si absent, avec expiration.
      // B03 : aucun rattachement automatique par numéro saisi.
      await db.run(
        `UPDATE orders
SET tracking_token=<redacted>
                tracking_expires_at = COALESCE(tracking_expires_at, $2)
          WHERE id = $3`,
        generateTrackingToken(),
        trackingExpiryFrom(now),
        id,
      );
      await queueCourierRequest(db, result.rows[0]);
      return result.rows[0];
    });
    if (!requested) {
      // Course perdue : relire pour dire la vraie raison.
      const fresh = await get('SELECT * FROM orders WHERE id = $1', id);
      const recheck = validateCourierRequest(fresh);
      return res
        .status(409)
        .json({ ok: false, error: recheck.error || 'courier_already_requested' });
    }
    const full = await loadOrderWithItems(id, {
      includeCommission: true,
      includeTracking: true,
    });
    // Smart Batching : cycle d'attribution si activé (jamais bloquant).
    import('./batching.js').then((m) => m.maybeRunBatching()).catch(() => {});
    return res.json({ ok: true, order: full });
  },
);

// GET /api/orders — toutes les commandes (admin).
ordersRouter.get('/orders', requireAdmin, async (req, res) => {
  const status = String(req.query.status || '').trim();
  const limit = Math.min(200, Math.max(1, Math.floor(Number(req.query.limit)) || 100));
  const orders = status && ORDER_STATUSES.includes(status)
    ? await all(
        `SELECT o.*, COALESCE(c.name, c.username) AS customer_name,
                COALESCE(c.email, c.google_email) AS customer_email,
                cr.username AS courier_name, m.name AS merchant_name
         FROM orders o
         LEFT JOIN customers c ON c.id = o.customer_id
         LEFT JOIN couriers cr ON cr.id = o.courier_id
         LEFT JOIN merchants m ON m.id = o.merchant_id
         WHERE o.status = $1 ORDER BY o.id DESC LIMIT $2`,
        status, limit,
      )
    : await all(
        `SELECT o.*, COALESCE(c.name, c.username) AS customer_name,
                COALESCE(c.email, c.google_email) AS customer_email,
                cr.username AS courier_name, m.name AS merchant_name
         FROM orders o
         LEFT JOIN customers c ON c.id = o.customer_id
         LEFT JOIN couriers cr ON cr.id = o.courier_id
         LEFT JOIN merchants m ON m.id = o.merchant_id
         ORDER BY o.id DESC LIMIT $1`,
        limit,
      );
  const out = await serializeOrdersWithItems(orders, {
    includeHandoverCode: true,
    includeCommission: true,
  });
  return res.json({ ok: true, orders: out });
});

// PATCH /api/orders/{id}/status — changement de statut manuel
// (admin). Limité à « terminee » et « annulee » : les statuts de
// collecte changent pendant la préparation, « en_livraison »
// vient du livreur. B02 : commande close = 409 order_closed
// (figée, jamais rouverte ni re-terminée) ; transition
// conditionnelle au statut lu dans une transaction avec
// l'événement — concurrente d'un départ livreur ou d'une
// collecte, une seule gagne, l'autre 409. Encaissement déclaré
// à la clôture journalisé (amount_collected_cents) ; absent,
// payment_status reste 'pending'.
const MANUAL_ORDER_STATUSES = ['terminee', 'annulee'];
ordersRouter.patch('/orders/:id/status', requireAdmin, async (req, res) => {
  const id = Number(req.params.id);
  const status = String(req.body?.status || '').trim();
  if (!MANUAL_ORDER_STATUSES.includes(status)) {
    return res.status(400).json({ ok: false, error: 'status_invalid', allowed: MANUAL_ORDER_STATUSES });
  }
  const collected = validateAmountCollected(req.body);
  if (collected.error || (collected.amount_collected_cents != null && status !== 'terminee')) {
    return res.status(400).json({ ok: false, error: 'amount_collected_invalid' });
  }
  const order = await get('SELECT * FROM orders WHERE id = $1', id);
  if (!order) return res.status(404).json({ ok: false, error: 'order_not_found' });
  if (isClosedOrderStatus(order.status)) {
    return res.status(409).json({ ok: false, error: 'order_closed' });
  }
  if (!canTransitionOrder(order.status, status)) {
    return res.status(409).json({ ok: false, error: 'transition_invalid' });
  }
  const now = new Date().toISOString();
  const finalTotal = status === 'terminee' && order.final_total_cents == null
    ? order.total_cents
    : order.final_total_cents;
  try {
    await transaction(async (db) => {
      const updated = await db.run(
        `UPDATE orders SET status = $1, final_total_cents = $2, updated_at = $3,
           payment_status = CASE WHEN $1 = 'annulee'
                                   AND amount_collected_cents = 0
                              THEN 'not_required' ELSE payment_status END,
           settlement_status = CASE WHEN $1 = 'annulee'
                                   AND amount_collected_cents = 0
                              THEN 'not_required' ELSE settlement_status END
         WHERE id = $4 AND status = $5 RETURNING *`,
        status, finalTotal, now, id, order.status,
      );
      if (updated.rows.length === 0) {
        throw orderError(409, 'transition_invalid');
      }
      // FIN-LIV-01 : annulation admin (y compris retour au
      // commerce / dépôt interdit soldés par l'admin) = dû
      // livreur contre-écrit en entier, aucune indemnité
      // (décision Riad 2026-12-31), même transaction.
      if (status === 'annulee' && updated.rows[0].courier_id != null) {
        await recordCourierUnassignment(
          db, id, updated.rows[0].courier_id, 'order_cancelled_admin');
      }
      if (collected.amount_collected_cents > 0) {
        await recordCollection(db, updated.rows[0], {
          amountCents: collected.amount_collected_cents,
          collectedBy: 'admin',
        });
      }
      await recordOrderEvent(db, {
        orderId: id, eventType: 'status_transition',
        fromStatus: order.status, toStatus: status, actorType: 'admin',
      });
      // NOTIF-02 : reçu + notification, même transaction.
      if (status === 'terminee' &&
          !updated.rows[0].receipt_email_sent_at) {
        await queueReceiptEmail(db, id);
      }
      await queueOrderStatus(db, updated.rows[0], status);
    });
  } catch (err) {
    if (err.code === 'transition_invalid') {
      return res.status(409).json({ ok: false, error: err.code });
    }
    throw err;
  }
  const full = await loadOrderWithItems(id, { includeHandoverCode: true, includeCommission: true });
  return res.json({ ok: true, order: full });
});

// POST /api/orders/{id}/payment — encaissement / règlement
// journalisé (admin, B02). Rectification distincte : autorisée
// après clôture SANS rouvrir la commande ni toucher aux totaux.
// Corps : { amount_collected_cents? (incrément encaissé),
// payment_method? cash|debit, settlement_status?
// pending|settled|not_required|disputed }. Au moins un champ.
// Le cumul détermine payment_status (pending/partial/collected).
ordersRouter.post('/orders/:id/payment', requireAdmin, async (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id) || id <= 0) {
    return res.status(404).json({ ok: false, error: 'order_not_found' });
  }
  const collected = validateAmountCollected(req.body);
  if (collected.error) {
    return res.status(400).json({ ok: false, error: collected.error });
  }
  const settlement = req.body?.settlement_status == null
    ? null : String(req.body.settlement_status).trim();
  if (settlement != null &&
      !['pending', 'settled', 'not_required', 'disputed'].includes(settlement)) {
    return res.status(400).json({ ok: false, error: 'settlement_status_invalid' });
  }
  let paymentMethod = null;
  if (req.body?.payment_method != null) {
    const check = validatePaymentMethod(req.body);
    if (check.error) {
      return res.status(400).json({ ok: false, error: check.error });
    }
    paymentMethod = check.payment_method;
  }
  if (collected.amount_collected_cents == null && settlement == null) {
    return res.status(400).json({ ok: false, error: 'payment_event_required' });
  }
  try {
    await transaction(async (db) => {
      const order = await db.get(
        'SELECT * FROM orders WHERE id = $1 FOR UPDATE', id,
      );
      if (!order) throw orderError(404, 'order_not_found');
      if (collected.amount_collected_cents > 0) {
        await recordCollection(db, order, {
          amountCents: collected.amount_collected_cents,
          collectedBy: 'admin', paymentMethod,
        });
      } else if (collected.amount_collected_cents === 0) {
        // Écart constaté : rien encaissé, journalisé tel quel.
        await db.run(
          `INSERT INTO order_payment_events
             (order_id, event_type, amount_cents, payment_method,
              collected_by, previous_payment_status,
              new_payment_status, settlement_status, metadata, created_at)
           VALUES ($1, 'adjustment', 0, $2, 'admin', $3, $3, $4,
                   $5::jsonb, $6)`,
          id, paymentMethod || order.payment_method,
          order.payment_status || 'pending',
          order.settlement_status || 'pending',
          JSON.stringify({ reason: 'nothing_collected' }),
          new Date().toISOString(),
        );
      }
      if (settlement != null) {
        const now = new Date().toISOString();
        await db.run(
          `UPDATE orders SET settlement_status = $1, updated_at = $2
           WHERE id = $3`,
          settlement, now, id,
        );
        await db.run(
          `INSERT INTO order_payment_events
             (order_id, event_type, amount_cents, collected_by,
              previous_payment_status, new_payment_status,
              settlement_status, metadata, created_at)
           VALUES ($1, 'settlement', 0, 'admin', $2, $2, $3, '{}'::jsonb, $4)`,
          id, order.payment_status || 'pending', settlement, now,
        );
      }
      await recordOrderEvent(db, {
        orderId: id, eventType: 'payment_event', actorType: 'admin',
        metadata: {
          amount_collected_cents: collected.amount_collected_cents,
          settlement_status: settlement,
        },
      });
    });
  } catch (err) {
    if (err.status) {
      return res.status(err.status).json({ ok: false, error: err.code });
    }
    throw err;
  }
  const full = await loadOrderWithItems(id, { includeHandoverCode: true, includeCommission: true });
  return res.json({ ok: true, order: full });
});

// PATCH /api/orders/{id}/assign — assigner un livreur (admin).
// Corps : { courier_id } (null pour retirer). B02 : refusé sur
// commande close (409 order_closed) ; mise à jour conditionnelle
// au statut ET au livreur lus — concurrente d'une annulation,
// d'une clôture ou d'une autre assignation, une seule gagne,
// l'autre 409 (même livreur déjà assigné = idempotent 200).
ordersRouter.patch('/orders/:id/assign', requireAdmin, async (req, res) => {
  const id = Number(req.params.id);
  const courierId = req.body?.courier_id == null
    ? null
    : Number(req.body.courier_id);
  if (courierId != null && (!Number.isInteger(courierId) || courierId <= 0)) {
    return res.status(400).json({ ok: false, error: 'courier_invalid' });
  }
  const order = await get('SELECT * FROM orders WHERE id = $1', id);
  if (!order) return res.status(404).json({ ok: false, error: 'order_not_found' });
  if (isClosedOrderStatus(order.status)) {
    return res.status(409).json({ ok: false, error: 'order_closed' });
  }
  if (order.courier_id === courierId) {
    const full = await loadOrderWithItems(id, { includeHandoverCode: true, includeCommission: true });
    return res.json({ ok: true, order: full, idempotent_replay: true });
  }
  try {
    await transaction(async (db) => {
      let courierRow = null;
      if (courierId != null) {
        // LIV-OFFER-02 : même garde que tous les chemins —
        // verrou livreur, éligibilité dure (approuvé + double
        // vérification + identité), plafond 4 actives + offres
        // proposées, sous verrou.
        courierRow = await lockEligibleCourier(db, courierId);
        await assertCourierCapacity(db, courierId);
      }
      // Snapshot propriété du véhicule à l'assignation (règle
      // 2026-12-30) ; retrait du livreur = snapshot effacé.
      const updated = await db.run(
        `UPDATE orders SET courier_id = $1, updated_at = $2,
           courier_vehicle_ownership = $6
         WHERE id = $3 AND status = $4
           AND courier_id IS NOT DISTINCT FROM $5
           AND status NOT IN ('terminee', 'annulee')
         RETURNING *`,
        courierId, new Date().toISOString(), id,
        order.status, order.courier_id ?? null,
        courierRow?.vehicle_ownership ?? null,
      );
      if (updated.rows.length === 0) {
        throw orderError(409, 'transition_invalid');
      }
      // FIN-LIV-01 : retrait/réattribution = ancien dû contre-
      // écrit en entier avant la nouvelle assignation, aucune
      // indemnité pour le premier livreur (décision Riad
      // 2026-12-31 : « Rien, pas d'indemnité si la mission est
      // retirée »). Même transaction que la mise à jour
      // conditionnelle ci-dessus.
      if (order.courier_id != null && order.courier_id !== courierId) {
        await recordCourierUnassignment(
          db, id, order.courier_id,
          courierId == null ? 'courier_removed' : 'courier_reassigned');
      }
      if (courierId != null) {
        await recordCourierAssignment(
          db, updated.rows[0], courierId,
          courierRow?.vehicle_ownership,
        );
      }
      await recordOrderEvent(db, {
        orderId: id, eventType: 'courier_assignment',
        fromStatus: order.status, toStatus: order.status,
        actorType: 'admin',
        metadata: { courier_id: courierId },
      });
      // NOTIF-02 : notification d'assignation, même transaction.
      if (courierId != null) {
        await queueCourierAssigned(db, updated.rows[0]);
      }
    });
  } catch (err) {
    if (err.status) {
      return res.status(err.status).json({ ok: false, error: err.code });
    }
    throw err;
  }
  const full = await loadOrderWithItems(id, { includeHandoverCode: true, includeCommission: true });
  return res.json({ ok: true, order: full });
});

// GET /api/orders/{id}/courier-position — position du livreur de SA
// commande (client connecté, propriétaire de la commande), seulement
// quand la commande est en livraison (statut en_livraison). Sinon 404
// (pas de position à montrer — on ne révèle pas l'existence d'une
// position en dehors de la livraison).
ordersRouter.get('/orders/:id/courier-position', requireAuth, requireVerifiedCustomer, async (req, res) => {
  const id = Number(req.params.id);
  const order = await get('SELECT * FROM orders WHERE id = $1', id);
  if (!order || order.customer_id !== req.customer.id) {
    return res.status(404).json({ ok: false, error: 'order_not_found' });
  }
  if (order.status !== 'en_livraison') {
    return res.status(404).json({ ok: false, error: 'position_not_available' });
  }
  const position = await get(
    'SELECT lat, lng, updated_at FROM courier_positions WHERE order_id = $1',
    id,
  );
  if (!position) {
    return res.status(404).json({ ok: false, error: 'position_not_available' });
  }
  return res.json({
    ok: true,
    position: {
      lat: position.lat,
      lng: position.lng,
      updated_at: position.updated_at,
    },
  });
});

// GET /api/admin/orders/{id}/courier-position — position du
// livreur pour la supervision admin (carte dans le détail de la
// commande), tant que la commande n'est pas terminée/annulée.
ordersRouter.get(
  '/admin/orders/:id/courier-position',
  requireAdmin,
  async (req, res) => {
    const id = Number(req.params.id);
    const order = await get('SELECT * FROM orders WHERE id = $1', id);
    if (!order) {
      return res.status(404).json({ ok: false, error: 'order_not_found' });
    }
    if (['terminee', 'annulee', 'refusee'].includes(order.status)) {
      return res
        .status(404)
        .json({ ok: false, error: 'position_not_available' });
    }
    const position = await get(
      'SELECT lat, lng, updated_at FROM courier_positions WHERE order_id = $1',
      id,
    );
    if (!position) {
      return res
        .status(404)
        .json({ ok: false, error: 'position_not_available' });
    }
    return res.json({
      ok: true,
      position: {
        lat: position.lat,
        lng: position.lng,
        updated_at: position.updated_at,
      },
    });
  },
);

// POST /api/admin/orders/{id}/resend-receipt — renvoyer le reçu par
// e-mail (si le client a un e-mail et que le reçu n'a pas été envoyé).
ordersRouter.post('/admin/orders/:id/resend-receipt', requireAdmin, async (req, res) => {
  const id = Number(req.params.id);
  const order = await get('SELECT * FROM orders WHERE id = $1', id);
  if (!order) return res.status(404).json({ ok: false, error: 'order_not_found' });
  if (order.receipt_email_sent_at) {
    return res.status(409).json({
      ok: false, error: 'receipt_already_sent',
      sent_at: order.receipt_email_sent_at,
    });
  }
  const result = await sendOrderReceipt(id);
  if (!result.sent) {
    if (result.reason === 'no_customer_email') {
      return res.status(400).json({ ok: false, error: 'no_customer_email' });
    }
    if (result.reason === 'email_not_configured') {
      return res.status(400).json({ ok: false, error: 'email_not_configured' });
    }
    return res.status(502).json({
      ok: false, error: 'email_send_failed',
      message: result.error || result.reason,
    });
  }
  return res.json({
    ok: true, order: await loadOrderWithItems(id, { includeHandoverCode: true, includeCommission: true }),
    sent_at: result.sent_at, to: result.to,
  });
});

// PATCH /api/orders/{id}/items/{itemId}/status — collecte (admin).
// B02 : UNE transaction (verrou commande FOR UPDATE) : ligne,
// total, taxes, consigne, commission (snapshot financier figé)
// et avancement de statut ensemble ou rien. Commande close =
// 409 order_closed. « manquant » met la ligne à 0 mais garde
// original_line_total_cents : retour en « collecte » (réintégration)
// restaure le montant exact d'origine. Remplacement : produit du
// MÊME commerce seulement, snapshot du remplacement figé
// (nom/prix/consigne), accord client enregistré s'il est fourni
// (replacement_client_agreed) ; comportement actuel conservé :
// le remplacement n'est pas facturé au-delà de sa consigne.
// Ligne manuelle (product_id NULL) : hors collecte catalogue,
// refusée ici pour ne jamais altérer le montant à encaisser.
ordersRouter.patch('/orders/:id/items/:itemId/status', requireAdmin, async (req, res) => {
  const orderId = Number(req.params.id);
  const itemId = Number(req.params.itemId);
  const status = String(req.body?.status || '').trim();
  if (!ITEM_STATUSES.includes(status) || status === 'a_collecter') {
    return res.status(400).json({ ok: false, error: 'status_invalid', allowed: ['collecte', 'manquant'] });
  }
  let newStatus = null;
  let previousStatus = null;
  try {
    await transaction(async (db) => {
      const order = await db.get(
        'SELECT * FROM orders WHERE id = $1 FOR UPDATE', orderId,
      );
      if (!order) throw orderError(404, 'order_not_found');
      if (isClosedOrderStatus(order.status)) {
        throw orderError(409, 'order_closed');
      }
      previousStatus = order.status;
      const item = await db.get(
        'SELECT * FROM order_items WHERE id = $1 AND order_id = $2 FOR UPDATE',
        itemId, orderId,
      );
      if (!item) throw orderError(404, 'item_not_found');
      if (item.product_id == null || order.order_source === 'manual_delivery') {
        throw orderError(409, 'manual_line_not_collectable');
      }
      let replacement = null;
      if (status === 'manquant' && req.body?.replacement_product_id != null) {
        const replacementId = Number(req.body.replacement_product_id);
        if (!Number.isInteger(replacementId) || replacementId <= 0) {
          throw orderError(400, 'replacement_not_found');
        }
        replacement = await db.get(
          'SELECT * FROM products WHERE id = $1', replacementId,
        );
        if (!replacement) throw orderError(400, 'replacement_not_found');
        if (!replacement.available || replacement.price_cents <= 0) {
          throw orderError(400, 'replacement_unavailable');
        }
        if ((replacement.merchant_id ?? null) !== (order.merchant_id ?? null)) {
          throw orderError(400, 'replacement_merchant_mismatch');
        }
      }
      const agreed = typeof req.body?.replacement_client_agreed === 'boolean'
        ? req.body.replacement_client_agreed : null;
      if (status === 'manquant') {
        await db.run(
          `UPDATE order_items SET status = 'manquant',
             replacement_product_id = $1,
             replacement_product_name = $2,
             replacement_unit_price_cents = $3,
             replacement_snapshot_deposit_cents = $4,
             replacement_client_agreed = $5,
             line_total_cents = 0
           WHERE id = $6 AND order_id = $7`,
          replacement?.id ?? null, replacement?.name ?? null,
          replacement?.price_cents ?? null,
          replacement?.deposit_cents ?? null, agreed, itemId, orderId,
        );
      } else {
        // Collecté / réintégré : montant exact restauré — poids
        // réel pesé s'il existe, sinon montant d'origine figé.
        const restored = item.collected_weight_grams != null
          ? Math.round((item.collected_weight_grams * item.unit_price_cents) / 1000)
          : (item.original_line_total_cents ?? item.line_total_cents);
        await db.run(
          `UPDATE order_items SET status = 'collecte',
             replacement_product_id = NULL,
             replacement_product_name = NULL,
             replacement_unit_price_cents = NULL,
             replacement_snapshot_deposit_cents = NULL,
             replacement_client_agreed = NULL,
             line_total_cents = $1
           WHERE id = $2 AND order_id = $3`,
          restored, itemId, orderId,
        );
      }
      await recomputeTotals(db, order);
      newStatus = await advanceCollectionStatus(db, orderId, order.status);
      await recordOrderEvent(db, {
        orderId, eventType: 'item_status',
        fromStatus: order.status, toStatus: newStatus,
        actorType: 'admin',
        metadata: {
          item_id: itemId, item_status: status,
          replacement_product_id: replacement?.id ?? null,
        },
      });
      // NOTIF-02 : notification de statut, même transaction.
      if (newStatus !== previousStatus) {
        const fresh = await db.get(
          'SELECT * FROM orders WHERE id = $1', orderId);
        await queueOrderStatus(db, fresh, newStatus);
      }
    });
  } catch (err) {
    if (err.status) {
      return res.status(err.status).json({ ok: false, error: err.code });
    }
    throw err;
  }
  const full = await loadOrderWithItems(orderId, { includeHandoverCode: true, includeCommission: true });
  return res.json({ ok: true, order: full });
});

// PATCH /api/orders/{id}/items/{itemId}/weight — poids réel pesé
// (admin). B02 : même transaction unique que le statut d'article
// (ligne + total + taxes + consigne + commission + statut),
// commande close refusée 409, produit au poids lu depuis le
// snapshot de ligne, ligne manuelle refusée.
ordersRouter.patch('/orders/:id/items/:itemId/weight', requireAdmin, async (req, res) => {
  const orderId = Number(req.params.id);
  const itemId = Number(req.params.itemId);
  const weight_grams = Number(req.body?.weight_grams);
  if (!Number.isInteger(weight_grams) || weight_grams < 1 || weight_grams > COLLECTED_MAX_G) {
    return res.status(400).json({
      ok: false, error: 'weight_invalid', weight_min_g: 1, weight_max_g: COLLECTED_MAX_G,
    });
  }
  let newStatus = null;
  let previousStatus = null;
  let totals = null;
  try {
    totals = await transaction(async (db) => {
      const order = await db.get(
        'SELECT * FROM orders WHERE id = $1 FOR UPDATE', orderId,
      );
      if (!order) throw orderError(404, 'order_not_found');
      if (isClosedOrderStatus(order.status)) {
        throw orderError(409, 'order_closed');
      }
      previousStatus = order.status;
      const item = await db.get(
        `SELECT oi.*,
                COALESCE(oi.snapshot_sold_by_weight, p.sold_by_weight)
                  AS sold_by_weight
         FROM order_items oi
         LEFT JOIN products p ON p.id = oi.product_id
         WHERE oi.id = $1 AND oi.order_id = $2
         FOR UPDATE OF oi`,
        itemId, orderId,
      );
      if (!item) throw orderError(404, 'item_not_found');
      if (item.product_id == null || order.order_source === 'manual_delivery') {
        throw orderError(409, 'manual_line_not_collectable');
      }
      if (!item.sold_by_weight) {
        throw orderError(400, 'not_sold_by_weight');
      }
      const line_total = Math.round((weight_grams * item.unit_price_cents) / 1000);
      await db.run(
        `UPDATE order_items
         SET collected_weight_grams = $1, line_total_cents = $2,
             status = 'collecte',
             replacement_product_id = NULL,
             replacement_product_name = NULL,
             replacement_unit_price_cents = NULL,
             replacement_snapshot_deposit_cents = NULL,
             replacement_client_agreed = NULL
         WHERE id = $3 AND order_id = $4`,
        weight_grams, line_total, itemId, orderId,
      );
      const result = await recomputeTotals(db, order);
      newStatus = await advanceCollectionStatus(db, orderId, order.status);
      await recordOrderEvent(db, {
        orderId, eventType: 'item_weight',
        fromStatus: order.status, toStatus: newStatus,
        actorType: 'admin',
        metadata: { item_id: itemId, weight_grams },
      });
      // NOTIF-02 : notification de statut, même transaction.
      if (newStatus !== previousStatus) {
        const fresh = await db.get(
          'SELECT * FROM orders WHERE id = $1', orderId);
        await queueOrderStatus(db, fresh, newStatus);
      }
      return result;
    });
  } catch (err) {
    if (err.status) {
      return res.status(err.status).json({ ok: false, error: err.code });
    }
    throw err;
  }
  const full = await loadOrderWithItems(orderId, { includeHandoverCode: true, includeCommission: true });
  return res.json({
    ok: true,
    order: full,
    total_cents: totals.total,
    final_total_cents: totals.final_total_cents,
  });
});
