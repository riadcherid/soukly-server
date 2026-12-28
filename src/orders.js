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
  notifyCourierAssigned,
  notifyCourierRequest,
  notifyNewOrder,
  notifyOrderStatusChange,
} from './notifications.js';
import {
  isMerchantProfileComplete,
  requireMerchant,
  requireMerchantBusiness,
} from './merchants.js';
import { normalizeCountry } from './address.js';
import { rateLimit } from './rate-limit.js';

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

/// Empreinte canonique du corps pertinent, pour détecter la même
/// clé réutilisée avec une autre commande.
export function orderPayloadHash(body) {
  const relevant = {
    mode: body?.mode ?? null,
    payment_method: body?.payment_method ?? null,
    postal_code: body?.postal_code ?? null,
    address: body?.address ?? null,
    city: body?.city ?? null,
    country: body?.country ?? null,
    phone: body?.phone ?? null,
    note: body?.note ?? null,
    tip_cents: body?.tip_cents ?? null,
    latitude: body?.latitude ?? null,
    longitude: body?.longitude ?? null,
    items: Array.isArray(body?.items)
      ? body.items.map((it) => ({
          product_id: it?.product_id ?? null,
          quantity: it?.quantity ?? null,
          weight_grams: it?.weight_grams ?? null,
        }))
      : null,
  };
  return crypto
    .createHash('sha256')
    .update(JSON.stringify(relevant))
    .digest('hex');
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
};

/// Validation pure d'une transition commerce. Renvoie { ok: true,
/// refusal_reason } ou { error } : status_invalid (cible hors du
/// vocabulaire commerce), transition_invalid (saut non permis
/// depuis le statut actuel), refusal_reason_required.
export function validateMerchantOrderTransition(currentStatus, body) {
  const target = String(body?.status || '').trim();
  if (!['en_preparation', 'prete', 'annulee'].includes(target)) {
    return { error: 'status_invalid' };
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
    const code = String(100000 + Math.floor(Math.random() * 900000));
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
    const code = String(1000 + Math.floor(Math.random() * 9000));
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
  { includeHandoverCode = false, includeCommission = false, includeTracking = false } = {},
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
    delivery_fee_cents: row.delivery_fee_cents,
    service_fee_cents: row.service_fee_cents,
    tip_cents: row.tip_cents,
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
export function publicCourierRequestOrder(row) {
  const full = publicOrder(row, [], {});
  return {
    ...full,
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
  const items = await db.all(
    `SELECT oi.*, p.category_key, p.sold_by_weight, p.prepared, p.tax_exempt, p.deposit_cents,
            rp.deposit_cents AS replacement_deposit_cents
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
       WHERE id = $4`,
      itemsTotal, allFinalManual ? itemsTotal : null,
      new Date().toISOString(), order.id,
    );
    return {
      total: itemsTotal,
      final_total_cents: allFinalManual ? itemsTotal : null,
    };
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
    order.delivery_fee_cents,
    order.service_fee_cents,
  );
  const deposit = computeOrderDeposit(items);
  const total = itemsTotal + order.delivery_fee_cents + order.service_fee_cents + order.tip_cents + taxes.tps_cents + taxes.tvq_cents + deposit;
  const allFinal = items.length > 0 && items.every((it) => it.status !== 'a_collecter');
  await db.run(
    `UPDATE orders SET total_cents = $1, final_total_cents = $2,
       tps_cents = $3, tvq_cents = $4, deposit_cents = $5, updated_at = $6
     WHERE id = $7`,
    total, allFinal ? total : null, taxes.tps_cents, taxes.tvq_cents, deposit,
    new Date().toISOString(), order.id,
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
  await db.run(
    `UPDATE orders SET status = $1, updated_at = $2,
       accepted_at = COALESCE(accepted_at, $2) WHERE id = $3`,
    next, now, orderId,
  );
  return next;
}

export const ordersRouter = Router();

// POST /api/orders — créer une commande (client connecté).
// Étape 2 : payment_method cash|debit (défaut cash) ; commande
// d'un commerce = commerce approuvé, profil complet ET ouvert,
// commission figée serveur, frais de livraison par distance si
// latitude/longitude du client fournies et commerce géolocalisé
// (sinon frais historiques par code postal). Tout total ou
// commission envoyé par le client est ignoré.
ordersRouter.post('/orders', requireAuth, requireVerifiedCustomer, async (req, res) => {
  const body = req.body || {};
  // Idempotence : clé facultative (en-tête ou corps).
  const idempotencyKey = normalizeIdempotencyKey(
    req.headers['idempotency-key'] || body.idempotency_key,
  );
  if (idempotencyKey === undefined) {
    return res.status(400).json({ ok: false, error: 'idempotency_key_invalid' });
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
  const boundsError = validateOrderBounds(body);
  if (boundsError) {
    return res.status(400).json({ ok: false, error: boundsError });
  }
  const mode = body.mode;
  if (mode !== 'livraison' && mode !== 'cueillette') {
    return res.status(400).json({ ok: false, error: 'mode_invalid' });
  }
  const payment = validatePaymentMethod(body);
  if (payment.error) {
    return res.status(400).json({ ok: false, error: payment.error });
  }

  const postal_code = String(body.postal_code || '').trim();
  let fees = quoteFees({ postal_code, mode });
  // B01 : adresse complète + zone pilote + téléphone, validés
  // côté serveur avant tout calcul (jamais de commande hors zone
  // ou sans adresse de livraison).
  const deliveryError = validateDeliveryDetails(body, mode, req.customer.phone);
  if (deliveryError) {
    const status = deliveryError === 'delivery_out_of_zone' ? 422 : 400;
    return res.status(status).json({ ok: false, error: deliveryError });
  }

  if (mode === 'livraison' &&
      (body.latitude != null && body.latitude !== '' ||
       body.longitude != null && body.longitude !== '')) {
    const lat = Number(body.latitude);
    const lng = Number(body.longitude);
    if (!Number.isFinite(lat) || !Number.isFinite(lng) ||
        lat < -90 || lat > 90 || lng < -180 || lng > 180) {
      return res.status(400).json({ ok: false, error: 'position_invalid' });
    }
    if (!isInDeliveryArea(lat, lng)) {
      return res.status(422).json({ ok: false, error: 'delivery_out_of_zone' });
    }
  }

  const tip_cents = Math.max(0, Math.floor(Number(body.tip_cents) || 0));
  // Pourboire en livraison seulement (comme dans l'appli web).
  const tip = mode === 'livraison' ? tip_cents : 0;

  const items = body.items;
  if (!Array.isArray(items) || items.length === 0) {
    return res.status(400).json({ ok: false, error: 'items_required' });
  }

  // Validation des articles et calcul des lignes. Produits chargés
  // en UNE requête (audit : avant, une requête par article).
  const productIds = [
    ...new Set(items.map((it) => Number(it?.product_id)).filter((n) => Number.isInteger(n) && n > 0)),
  ];
  const productRows = productIds.length
    ? await all('SELECT * FROM products WHERE id = ANY($1)', productIds)
    : [];
  const productsById = new Map(productRows.map((row) => [row.id, row]));
  const lines = [];
  for (const item of items) {
    const product_id = Number(item?.product_id);
    const product = productsById.get(product_id);
    if (!product) {
      return res.status(400).json({ ok: false, error: 'product_not_found', product_id });
    }
    if (!product.available || product.price_cents <= 0) {
      return res.status(400).json({ ok: false, error: 'product_unavailable', product_id });
    }

    let quantity = 1;
    let weight_grams = null;
    let line_total;
    if (product.sold_by_weight) {
      weight_grams = Number(item?.weight_grams);
      if (!Number.isInteger(weight_grams) || weight_grams < WEIGHT_MIN_G || weight_grams > WEIGHT_MAX_G) {
        return res.status(400).json({
          ok: false, error: 'weight_invalid', product_id,
          weight_min_g: WEIGHT_MIN_G, weight_max_g: WEIGHT_MAX_G,
        });
      }
      // Prix stocké au kg : total estimé sur le poids entier entré.
      line_total = Math.round((weight_grams * product.price_cents) / 1000);
    } else {
      quantity = Math.floor(Number(item?.quantity) || 1);
      if (
        !Number.isInteger(quantity) ||
        quantity < 1 ||
        quantity > ORDER_LIMITS.maxQuantityPerLine
      ) {
        return res.status(400).json({ ok: false, error: 'quantity_invalid', product_id });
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
      // Prix d'achat figé sur la ligne (v0.7.14) : la marge historique
      // reste exacte même si le prix d'achat du produit change ensuite.
      purchasePriceCents: product.purchase_price_cents ?? 0,
      merchantId: product.merchant_id ?? null,
      quantity,
      weight_grams,
      unit_price_cents: product.price_cents,
      line_total_cents: line_total,
    });
  }

  // Marketplace (étape 1) : une commande = un seul commerce. Les
  // produits historiques (merchant_id NULL) restent commandables
  // comme avant ; mélanger deux commerces (ou historique + commerce)
  // est refusé proprement.
  const merchantIds = new Set(lines.map((l) => l.merchantId));
  if (merchantIds.size > 1) {
    return res.status(400).json({ ok: false, error: 'mixed_merchants' });
  }
  const merchantId = lines[0]?.merchantId ?? null;

  // Un commerce ne reçoit des commandes que s'il est approuvé ET
  // son profil complet (légal + TPS/TVQ + banque, Riad 2026-12-24)
  // ET ouvert (étape 2 : is_open, réglé par le commerce lui-même).
  let merchant = null;
  let deliveryDistanceKm = null;
  // Smart Batching : coordonnées de livraison validées (zone
  // pilote) stockées sur la commande ; ramassage = commerce.
  let deliveryLat = null;
  let deliveryLng = null;
  if (merchantId != null) {
    merchant = await get('SELECT * FROM merchants WHERE id = $1', merchantId);
    if (
      !merchant ||
      merchant.status !== 'approuve' ||
      !isMerchantProfileComplete(merchant) ||
      // Auth v22 : double vérification courriel + téléphone et
      // non suspendu (les commerces d'avant la v22 sont marqués
      // vérifiés à la migration).
      !merchant.email_verified_at ||
      !merchant.phone_verified_at ||
      merchant.suspended_at
    ) {
      return res.status(400).json({ ok: false, error: 'merchant_unavailable' });
    }
    if (merchant.is_open === false) {
      return res.status(409).json({ ok: false, error: 'merchant_closed' });
    }
    // Frais par distance (paliers fees.js) quand le client envoie
    // sa position et que le commerce est géolocalisé. Position
    // partielle ou invalide = refus clair, pas de repli silencieux ;
    // commerce sans coordonnées = repli honnête sur les frais par
    // code postal déjà calculés. Cueillette : aucun frais, la
    // position est ignorée.
    const hasLat = body.latitude != null && body.latitude !== '';
    const hasLng = body.longitude != null && body.longitude !== '';
    if (mode === 'livraison' && (hasLat || hasLng)) {
      const lat = Number(body.latitude);
      const lng = Number(body.longitude);
      if (
        !hasLat || !hasLng ||
        !Number.isFinite(lat) || lat < -90 || lat > 90 ||
        !Number.isFinite(lng) || lng < -180 || lng > 180
      ) {
        return res.status(400).json({ ok: false, error: 'position_invalid' });
      }
      // B01 : coordonnées incohérentes avec la zone pilote refusées,
      // même avec un code postal valide.
      if (!isInDeliveryArea(lat, lng)) {
        return res.status(422).json({ ok: false, error: 'delivery_out_of_zone' });
      }
      deliveryLat = lat;
      deliveryLng = lng;
      if (merchant.latitude != null && merchant.longitude != null) {
        const distanceKm = haversineKm(
          Number(merchant.latitude), Number(merchant.longitude), lat, lng,
        );
        const quote = quoteDistanceFee(
          distanceKm,
          merchant.delivery_radius_km == null
            ? null
            : Number(merchant.delivery_radius_km),
        );
        if (!quote.deliverable) {
          return res.status(422).json({
            ok: false,
            error: 'delivery_unavailable',
            distance_km: quote.distance_km,
          });
        }
        deliveryDistanceKm = quote.distance_km;
        fees = {
          ...fees,
          delivery_fee_cents: quote.delivery_fee_cents,
          delivery_zone: 'distance',
        };
      }
    }
  }

  const itemsTotal = lines.reduce((sum, l) => sum + l.line_total_cents, 0);
  // Commission figée (étape 2) : pct actuel du commerce appliqué
  // au sous-total articles. Commande historique sans commerce :
  // NULL / NULL, comme avant.
  const commissionPct = merchant ? Number(merchant.commission_pct) : null;
  const commissionCents = merchant
    ? computeCommissionCents(itemsTotal, commissionPct)
    : null;
  // Taxes TPS/TVQ (source de vérité côté serveur) : par ligne selon
  // rayon / poids / quantité, plus livraison et service. Le total
  // estimé (et final) inclut les taxes. (Les lignes internes sont en
  // snake_case : on les adapte au format attendu par computeOrderTaxes.)
  const taxes = computeOrderTaxes(
    lines.map((l) => ({
      categoryKey: l.categoryKey,
      soldByWeight: l.soldByWeight,
      prepared: l.prepared,
      taxExempt: l.taxExempt,
      quantity: l.quantity,
      lineTotalCents: l.line_total_cents,
    })),
    fees.delivery_fee_cents,
    fees.service_fee_cents,
  );
  // Consigne estimée (tous les articles, comme les taxes) : 0,10 $ par
  // contenant de boisson (ex. jus 10 ¢, paquet de 12 → 120 ¢). Jamais
  // taxée : les taxes ci-dessus l'ignorent.
  const deposit = computeOrderDeposit(
    lines.map((l) => ({
      deposit_cents: l.depositCents,
      quantity: l.quantity,
      status: 'a_collecter',
      replacement_product_id: null,
    })),
  );
  const total = itemsTotal + fees.delivery_fee_cents + fees.service_fee_cents + tip + taxes.tps_cents + taxes.tvq_cents + deposit;
  const now = new Date().toISOString();

  let order;
  try {
    order = await transaction(async (db) => {
    const deliveryCode = await generateDeliveryCode(db);
    // Code de remise à 4 chiffres (v0.7.14) : unique entre les
    // commandes en cours, comme le code à 6 chiffres.
    const handoverCode = await generateHandoverCode(db);
    // Numéro de la commande dans le jour (fuseau de Montréal) : le
    // compteur repart à 1 chaque jour (rapport du jour, v0.7.6).
    const daily = await db.get(
      `SELECT COALESCE(MAX(daily_number), 0) + 1 AS next_number FROM orders
        WHERE (created_at::timestamptz AT TIME ZONE 'America/Toronto')::date
          = (NOW() AT TIME ZONE 'America/Toronto')::date`,
    );
    const dailyNumber = daily?.next_number ?? 1;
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
          created_at, updated_at)
       VALUES ($1, $2, 'recue', $3, $4, $5, $6, $7, $8, $9, $10,
               $11, $12, $13, $14, $15, $15, $16, $17, $18, $19,
               $20, $21, $22, $23, $24, $26, $27, $28, $29, $30, $31,
               $25, $25)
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
    );
    const created = result.rows[0];
    for (const l of lines) {
      await db.run(
        `INSERT INTO order_items
           (order_id, product_id, product_name, quantity, weight_grams,
            unit_price_cents, line_total_cents, status, purchase_price_cents)
         VALUES ($1, $2, $3, $4, $5, $6, $7, 'a_collecter', $8)`,
        created.id, l.product_id, l.product_name, l.quantity, l.weight_grams,
        l.unit_price_cents, l.line_total_cents, l.purchasePriceCents,
      );
    }
      return created;
    });
  } catch (err) {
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
  // Nouvelle commande : l'admin reçoit une notification push
  // « Nouvelle commande » (jamais bloquant).
  notifyNewOrder(full).catch((err) =>
    console.error('[fcm] notifyNewOrder :', err.message),
  );
  return res.status(201).json({ ok: true, order: full });
});

// GET /api/orders/mine — commandes du client connecté.
ordersRouter.get('/orders/mine', requireAuth, requireVerifiedCustomer, async (req, res) => {
  // Pagination (audit) : ?limit= défaut 100, max 200 ; ?offset=.
  const limit = Math.min(200, Math.max(1, Number(req.query.limit) || 100));
  const offset = Math.max(0, Math.floor(Number(req.query.offset) || 0));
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
  const limit = Math.min(200, Math.max(1, Number(req.query.limit) || 100));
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
// prête / annuler SA commande. Corps : { status, refusal_reason? }.
// Transitions permises : recue → en_preparation (acceptée,
// accepted_at posé), recue → annulee (refus, motif requis),
// en_preparation → prete, en_preparation → annulee (motif requis).
// Cible hors vocabulaire commerce = 400 status_invalid, saut non
// permis = 409 transition_invalid, motif manquant = 400
// refusal_reason_required. Le client est notifié (push existant).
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
    const check = validateMerchantOrderTransition(order.status, req.body);
    if (check.error) {
      const statusCode = check.error === 'transition_invalid' ? 409 : 400;
      return res.status(statusCode).json({ ok: false, error: check.error });
    }
    const now = new Date().toISOString();
    // Mise à jour conditionnelle au statut lu : si la commande a
    // bougé entre-temps (admin, livreur, double tap), 409 plutôt
    // qu'écraser un statut plus avancé.
    const result = await run(
      `UPDATE orders
       SET status = $1, refusal_reason = $2,
           accepted_at = CASE WHEN $1 = 'en_preparation'
                              THEN COALESCE(accepted_at, $3)
                              ELSE accepted_at END,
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
      return res.status(409).json({ ok: false, error: 'transition_invalid' });
    }
    const full = await loadOrderWithItems(id, { includeCommission: true });
    notifyOrderStatusChange(full, check.status).catch((err) =>
      console.error('[fcm] notifyOrderStatusChange :', err.message),
    );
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

/// Estimation des frais de livraison d'une demande (grille
/// provisoire par distance si les deux positions sont connues,
/// sinon grille par code postal de livraison). Renvoie
/// { deliverable, distance_km, delivery_fee_cents }.
export function estimateCourierRequestFee(fields) {
  if (
    fields.pickup_latitude != null &&
    fields.pickup_longitude != null &&
    fields.delivery_latitude != null &&
    fields.delivery_longitude != null
  ) {
    const distanceKm = haversineKm(
      fields.pickup_latitude,
      fields.pickup_longitude,
      fields.delivery_latitude,
      fields.delivery_longitude,
    );
    return quoteDistanceFee(distanceKm);
  }
  const fees = quoteFees({
    postal_code: fields.delivery_postal_code,
    mode: 'livraison',
  });
  return {
    deliverable: fees.delivery_fee_cents != null,
    distance_km: null,
    delivery_fee_cents: fees.delivery_fee_cents,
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
    return res.json({ ok: true, ...estimateCourierRequestFee(fields) });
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
    const merchantPayloadHash = merchantIdempotencyKey
      ? crypto.createHash('sha256')
          .update(JSON.stringify(fields)).digest('hex')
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
    const estimate = estimateCourierRequestFee(fields);
    if (!estimate.deliverable) {
      return res.status(422).json({
        ok: false,
        error: 'delivery_unavailable',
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
    const created = await transaction(async (db) => {
      const deliveryCode = await generateDeliveryCode(db);
      const handoverCode = await generateHandoverCode(db);
      const daily = await db.get(
        `SELECT COALESCE(MAX(daily_number), 0) + 1 AS next_number FROM orders
          WHERE (created_at::timestamptz AT TIME ZONE 'America/Toronto')::date
            = (NOW() AT TIME ZONE 'America/Toronto')::date`,
      );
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
            merchant_idempotency_hash)
         VALUES ($24, $1, 'livraison', 'en_preparation', $2, $3, $4,
                 'Canada', $5, $6, $7, $8, $9, $10, $11, $12, $13,
                 $14, $15, $16, 0, 0, 0, 0, 0, $17, $17, 'distance',
                 $18, $19, $20, $21, NULL, NULL, $22, $23, $23,
                 $23, $23, $25, 'manual_delivery', $26, $27, $28)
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
        daily?.next_number ?? 1,
        handoverCode,
        fields.payment_method,
        estimate.distance_km,
        now,
        customerId,
        trackingToken,
        trackingExpiresAt,
        merchantIdempotencyKey,
        merchantPayloadHash,
      );
      const order = result.rows[0];
      await db.run(
        `INSERT INTO order_items
           (order_id, product_id, product_name, quantity,
            unit_price_cents, line_total_cents, status)
         VALUES ($1, NULL, $2, 1, $3, $3, 'a_collecter')`,
        order.id,
        fields.package_details.slice(0, 200),
        fields.amount_cents,
      );
      return order;
    });
    const full = await loadOrderWithItems(created.id, {
      includeCommission: true,
      includeTracking: true,
    });
    notifyCourierRequest(full).catch((err) =>
      console.error('[fcm] notifyCourierRequest :', err.message),
    );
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
    `SELECT o.status, o.total_cents, o.payment_method,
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
      estimate = estimateCourierRequestFee(details);
      if (!estimate.deliverable) {
        return res.status(422).json({
          ok: false,
          error: 'delivery_unavailable',
          distance_km: estimate.distance_km,
        });
      }
    }
    const now = new Date().toISOString();
    const result = details
      ? await run(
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
      : await run(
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
    if (result.rows.length === 0) {
      // Course perdue : relire pour dire la vraie raison.
      const fresh = await get('SELECT * FROM orders WHERE id = $1', id);
      const recheck = validateCourierRequest(fresh);
      return res
        .status(409)
        .json({ ok: false, error: recheck.error || 'courier_already_requested' });
    }
    // Suivi client : jeton de lien si absent, avec expiration.
    // B03 : aucun rattachement automatique par numéro saisi.
    await run(
      `UPDATE orders
          SET tracking_token = COALESCE(tracking_token, $1),
              tracking_expires_at = COALESCE(tracking_expires_at, $2)
        WHERE id = $3`,
      generateTrackingToken(),
      trackingExpiryFrom(now),
      id,
    );
    const full = await loadOrderWithItems(id, {
      includeCommission: true,
      includeTracking: true,
    });
    notifyCourierRequest(full).catch((err) =>
      console.error('[fcm] notifyCourierRequest :', err.message),
    );
    // Smart Batching : cycle d'attribution si activé (jamais bloquant).
    import('./batching.js').then((m) => m.maybeRunBatching()).catch(() => {});
    return res.json({ ok: true, order: full });
  },
);

// GET /api/orders — toutes les commandes (admin).
ordersRouter.get('/orders', requireAdmin, async (req, res) => {
  const status = String(req.query.status || '').trim();
  const limit = Math.min(200, Math.max(1, Number(req.query.limit) || 100));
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
// collecte (« en_preparation », « prete ») changent tout seuls quand
// un article est pesé ou marqué (v0.7.2), « en_livraison » vient du
// livreur qui démarre sa livraison. « terminee » sert surtout aux
// cueillettes (remise du sac au client, sans livreur) ; « annulee »
// annule une commande non fermée.
const MANUAL_ORDER_STATUSES = ['terminee', 'annulee'];
ordersRouter.patch('/orders/:id/status', requireAdmin, async (req, res) => {
  const id = Number(req.params.id);
  const status = String(req.body?.status || '').trim();
  if (!MANUAL_ORDER_STATUSES.includes(status)) {
    return res.status(400).json({ ok: false, error: 'status_invalid', allowed: MANUAL_ORDER_STATUSES });
  }
  const order = await get('SELECT * FROM orders WHERE id = $1', id);
  if (!order) return res.status(404).json({ ok: false, error: 'order_not_found' });
  const wasTerminee = order.status === 'terminee';
  const now = new Date().toISOString();
  // En terminant la commande, le total courant devient le total final
  // s'il n'a pas déjà été fixé par la pesée.
  const finalTotal = status === 'terminee' && order.final_total_cents == null
    ? order.total_cents
    : order.final_total_cents;
  const updated = await run(
    `UPDATE orders SET status = $1, final_total_cents = $2, updated_at = $3
     WHERE id = $4 AND status = $5 RETURNING id`,
    status, finalTotal, now, id, order.status,
  );
  if (updated.rows.length === 0) {
    return res.status(409).json({ ok: false, error: 'transition_invalid' });
  }
  // Commande terminée : envoi du reçu par e-mail au client (une seule
  // fois). Asynchrone : un échec d'envoi ne bloque pas le changement
  // de statut, il est seulement journalisé (voir email.js).
  if (status === 'terminee' && !wasTerminee && !order.receipt_email_sent_at) {
    sendOrderReceipt(id).catch((err) => console.error('[receipt]', err.message));
  }
  const full = await loadOrderWithItems(id, { includeHandoverCode: true, includeCommission: true });
  // Le client est averti quand sa commande est terminée ou annulée.
  if (status === 'terminee' || status === 'annulee') {
    notifyOrderStatusChange(full, status).catch((err) =>
      console.error('[fcm] notifyOrderStatusChange :', err.message),
    );
  }
  return res.json({ ok: true, order: full });
});

// PATCH /api/orders/{id}/assign — assigner un livreur à une commande
// (admin). Corps : { courier_id } (null pour retirer l'assignation).
// Refusé sur une commande terminée ou annulée.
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
  if (order.status === 'terminee' || order.status === 'annulee') {
    return res.status(409).json({ ok: false, error: 'order_closed' });
  }
  if (courierId != null) {
    const courier = await get(
      'SELECT id, status FROM couriers WHERE id = $1',
      courierId,
    );
    if (!courier) return res.status(404).json({ ok: false, error: 'courier_not_found' });
    if (courier.status && courier.status !== 'approuve') {
      return res.status(409).json({ ok: false, error: 'courier_not_approved' });
    }
  }
  await run(
    'UPDATE orders SET courier_id = $1, updated_at = $2 WHERE id = $3',
    courierId, new Date().toISOString(), id,
  );
  const full = await loadOrderWithItems(id, { includeHandoverCode: true, includeCommission: true });
  // Commande assignée : le livreur reçoit une notification push.
  if (courierId != null) {
    notifyCourierAssigned(full).catch((err) =>
      console.error('[fcm] notifyCourierAssigned :', err.message),
    );
  }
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
ordersRouter.patch('/orders/:id/items/:itemId/status', requireAdmin, async (req, res) => {
  const orderId = Number(req.params.id);
  const itemId = Number(req.params.itemId);
  const status = String(req.body?.status || '').trim();
  if (!ITEM_STATUSES.includes(status) || status === 'a_collecter') {
    return res.status(400).json({ ok: false, error: 'status_invalid', allowed: ['collecte', 'manquant'] });
  }
  const order = await get('SELECT * FROM orders WHERE id = $1', orderId);
  if (!order) return res.status(404).json({ ok: false, error: 'order_not_found' });
  const item = await get(
    'SELECT * FROM order_items WHERE id = $1 AND order_id = $2',
    itemId, orderId,
  );
  if (!item) return res.status(404).json({ ok: false, error: 'item_not_found' });

  let replacement_product_id = null;
  if (status === 'manquant' && req.body?.replacement_product_id != null) {
    replacement_product_id = Number(req.body.replacement_product_id);
    const replacement = await get('SELECT * FROM products WHERE id = $1', replacement_product_id);
    if (!replacement) {
      return res.status(400).json({ ok: false, error: 'replacement_not_found' });
    }
    if (!replacement.available || replacement.price_cents <= 0) {
      return res.status(400).json({ ok: false, error: 'replacement_unavailable' });
    }
  }

  await run(
    'UPDATE order_items SET status = $1, replacement_product_id = $2 WHERE id = $3',
    status, replacement_product_id, itemId,
  );
  // Un article manquant ne coûte rien : sa ligne tombe à 0.
  if (status === 'manquant') {
    await run('UPDATE order_items SET line_total_cents = 0 WHERE id = $1', itemId);
  }
  const updatedOrder = await get('SELECT * FROM orders WHERE id = $1', orderId);
  let newStatus = updatedOrder.status;
  await transaction(async (db) => {
    await recomputeTotals(db, updatedOrder);
    // Le ramassage a commencé (ou est fini) : le statut de la
    // commande avance tout seul, sans que l'admin le change à la main.
    newStatus = await advanceCollectionStatus(db, orderId, updatedOrder.status);
  });
  const full = await loadOrderWithItems(orderId, { includeHandoverCode: true, includeCommission: true });
  // Statut avancé tout seul (en préparation / prête) : le client est
  // averti par notification push.
  if (newStatus !== updatedOrder.status) {
    notifyOrderStatusChange(full, newStatus).catch((err) =>
      console.error('[fcm] notifyOrderStatusChange :', err.message),
    );
  }
  return res.json({ ok: true, order: full });
});

// PATCH /api/orders/{id}/items/{itemId}/weight — poids réel pesé (admin).
ordersRouter.patch('/orders/:id/items/:itemId/weight', requireAdmin, async (req, res) => {
  const orderId = Number(req.params.id);
  const itemId = Number(req.params.itemId);
  const weight_grams = Number(req.body?.weight_grams);
  if (!Number.isInteger(weight_grams) || weight_grams < 1 || weight_grams > COLLECTED_MAX_G) {
    return res.status(400).json({
      ok: false, error: 'weight_invalid', weight_min_g: 1, weight_max_g: COLLECTED_MAX_G,
    });
  }
  const order = await get('SELECT * FROM orders WHERE id = $1', orderId);
  if (!order) return res.status(404).json({ ok: false, error: 'order_not_found' });
  const item = await get(
    `SELECT oi.*, p.sold_by_weight FROM order_items oi
     JOIN products p ON p.id = oi.product_id
     WHERE oi.id = $1 AND oi.order_id = $2`,
    itemId, orderId,
  );
  if (!item) return res.status(404).json({ ok: false, error: 'item_not_found' });
  if (!item.sold_by_weight) {
    return res.status(400).json({ ok: false, error: 'not_sold_by_weight' });
  }

  // Montant final = poids réel pesé × prix au kg.
  const line_total = Math.round((weight_grams * item.unit_price_cents) / 1000);
  await run(
    `UPDATE order_items
     SET collected_weight_grams = $1, line_total_cents = $2, status = 'collecte'
     WHERE id = $3`,
    weight_grams, line_total, itemId,
  );
  const updatedOrder = await get('SELECT * FROM orders WHERE id = $1', orderId);
  let newStatus = updatedOrder.status;
  const totals = await transaction(async (db) => {
    const result = await recomputeTotals(db, updatedOrder);
    // Pesée = début du ramassage : le statut de la commande avance
    // tout seul, sans que l'admin le change à la main.
    newStatus = await advanceCollectionStatus(db, orderId, updatedOrder.status);
    return result;
  });
  const full = await loadOrderWithItems(orderId, { includeHandoverCode: true, includeCommission: true });
  // Statut avancé tout seul (en préparation / prête) : le client est
  // averti par notification push.
  if (newStatus !== updatedOrder.status) {
    notifyOrderStatusChange(full, newStatus).catch((err) =>
      console.error('[fcm] notifyOrderStatusChange :', err.message),
    );
  }
  return res.json({
    ok: true,
    order: full,
    total_cents: totals.total,
    final_total_cents: totals.final_total_cents,
  });
});
