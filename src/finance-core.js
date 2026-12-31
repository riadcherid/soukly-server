// Moteur financier Soukly v1.0 — tarifs confirmés directement
// par Riad le 2026-12-28 (cahier financier ChatGPT v1.0).
//
// Règles : centimes CAD entiers partout, taux en points de base,
// distance en mètres entiers, arrondi demi-centime vers le haut
// une seule fois par ligne, arithmétique entière (BigInt pour
// les multiplications) — jamais de flottant pour l'argent.
// Le serveur est la seule source de vérité : Flutter affiche.
//
// Tarifs v1.0 : commission commerce 15 %, frais de service
// client 5 % (min 0,99 $, max 4,99 $), livraison 2,99 $
// jusqu'à 2 km inclus + 1,00 $/km au prorata au-delà, livreur
// 100 % livraison + 100 % pourboire + complément Soukly
// max(0, 2,00 $ − pourboire) par commande, max 4 commandes
// simultanées. Aucun frais de petite commande, abonnement ou
// supplément de pointe.
import crypto from 'node:crypto';
import { all, get, run } from './db.js';
import { haversineKm } from './fees.js';

export const DEFAULT_PRICING_PARAMS = Object.freeze({
  currency: 'CAD',
  merchant_commission_bps: 1500,
  service_fee_bps: 500,
  service_fee_min_cents: 99,
  service_fee_max_cents: 499,
  base_delivery_cents: 299,
  included_distance_meters: 2000,
  additional_km_cents: 100,
  courier_tip_floor_cents: 200,
  max_active_orders: 4,
  pricing_enabled: true,
  quote_ttl_seconds: 600,
  // Estimation de distance routière : vol d'oiseau × facteur
  // (même facteur que le moteur Smart Batching). Identifiée
  // comme estimation tant que Google Routes n'est pas activé
  // par décision de Riad (API payante, aucune activation ici).
  road_factor_milli: 1300,
  // Hypothèse de simulation seulement (cahier §6/§8), jamais un
  // tarif réel de prestataire.
  simulation_payment_bps: 290,
  simulation_payment_fixed_cents: 30,
});

const PARAM_BOUNDS = {
  merchant_commission_bps: [0, 10000],
  service_fee_bps: [0, 10000],
  service_fee_min_cents: [0, 100000],
  service_fee_max_cents: [0, 100000],
  base_delivery_cents: [0, 100000],
  included_distance_meters: [0, 200000],
  additional_km_cents: [0, 100000],
  courier_tip_floor_cents: [0, 100000],
  max_active_orders: [1, 4],
  quote_ttl_seconds: [30, 3600],
  road_factor_milli: [1000, 2500],
  simulation_payment_bps: [0, 10000],
  simulation_payment_fixed_cents: [0, 100000],
};

/// Valide/fusionne des paramètres de tarification. Toute valeur
/// hors bornes, non entière ou inconnue est rejetée (jamais
/// devinée). Renvoie { params } ou { error, field }.
export function normalizePricingParams(input, base = DEFAULT_PRICING_PARAMS) {
  const params = { ...base };
  if (input == null) return { params };
  if (typeof input !== 'object' || Array.isArray(input)) {
    return { error: 'pricing_params_invalid' };
  }
  for (const [key, value] of Object.entries(input)) {
    if (key === 'currency') {
      if (value !== 'CAD') return { error: 'currency_invalid', field: key };
      params.currency = 'CAD';
      continue;
    }
    if (key === 'pricing_enabled') {
      if (typeof value !== 'boolean') {
        return { error: 'pricing_param_invalid', field: key };
      }
      params.pricing_enabled = value;
      continue;
    }
    const bounds = PARAM_BOUNDS[key];
    if (!bounds) return { error: 'pricing_param_unknown', field: key };
    if (!Number.isInteger(value) || value < bounds[0] || value > bounds[1]) {
      return { error: 'pricing_param_invalid', field: key };
    }
    params[key] = value;
  }
  if (params.service_fee_min_cents > params.service_fee_max_cents) {
    return { error: 'service_fee_bounds_invalid' };
  }
  return { params };
}

/// Division entière arrondie au plus proche, demi vers le haut
/// (montants positifs). BigInt : aucun flottant.
export function roundHalfUpDiv(numerator, denominator) {
  const n = BigInt(numerator);
  const d = BigInt(denominator);
  if (d <= 0n) throw new Error('division_invalid');
  if (n >= 0n) return Number((2n * n + d) / (2n * d));
  return -Number((2n * -n + d) / (2n * d));
}

function assertCents(name, value, { min = 0, max = 100_000_000 } = {}) {
  if (!Number.isInteger(value) || value < min || value > max) {
    const err = new Error(`${name}_invalid`);
    err.code = `${name}_invalid`;
    throw err;
  }
  return value;
}

/// Calcul financier pur d'une commande marketplace (cahier §3.2).
/// mode 'livraison' | 'cueillette' (cueillette : livraison 0,
/// pourboire 0, complément 0). commissionBpsOverride = exception
/// commerce éventuelle (> tarif global). Lève une erreur codée
/// sur toute entrée invalide (panier vide, négatif, distance
/// absente en livraison).
export function computePricing({
  subtotalProductsCents,
  distanceMeters = null,
  tipCents = 0,
  mode = 'livraison',
  params = DEFAULT_PRICING_PARAMS,
  commissionBpsOverride = null,
} = {}) {
  const { params: p, error } = normalizePricingParams(params, params);
  if (error) {
    const err = new Error(error);
    err.code = error;
    throw err;
  }
  const P = assertCents('subtotal', subtotalProductsCents, { min: 1 });
  const T = mode === 'livraison'
    ? assertCents('tip', tipCents, { max: 100000 })
    : 0;
  const commissionBps = commissionBpsOverride == null
    ? p.merchant_commission_bps
    : assertCents('commission_bps', commissionBpsOverride, { max: 10000 });

  const C = roundHalfUpDiv(BigInt(P) * BigInt(commissionBps), 10000n);
  const serviceRaw = roundHalfUpDiv(
    BigInt(P) * BigInt(p.service_fee_bps), 10000n,
  );
  const S = Math.min(
    p.service_fee_max_cents,
    Math.max(p.service_fee_min_cents, serviceRaw),
  );

  let L = 0;
  let D = null;
  if (mode === 'livraison') {
    D = assertCents('distance', distanceMeters, { max: 200000 });
    const extraMeters = Math.max(0, D - p.included_distance_meters);
    L = p.base_delivery_cents + roundHalfUpDiv(
      BigInt(extraMeters) * BigInt(p.additional_km_cents), 1000n,
    );
  }
  const B = mode === 'livraison'
    ? Math.max(0, p.courier_tip_floor_cents - T)
    : 0;
  const G = L + T + B;

  return {
    currency: 'CAD',
    mode,
    subtotal_products_cents: P,
    commission_bps: commissionBps,
    commission_cents: C,
    service_fee_cents: S,
    delivery_fee_cents: L,
    tip_cents: T,
    complement_cents: B,
    courier_guaranteed_cents: G,
    merchant_net_cents: P - C,
    platform_gross_cents: C + S,
    platform_contribution_cents: C + S - B,
    customer_pre_tax_cents: P + S + L + T,
    distance_meters: D,
    params: p,
  };
}

/// Frais de livraison seul (formule v1.0) pour une distance.
export function deliveryFeeCents(distanceMeters, params = DEFAULT_PRICING_PARAMS) {
  const D = assertCents('distance', distanceMeters, { max: 200000 });
  const extra = Math.max(0, D - params.included_distance_meters);
  return params.base_delivery_cents + roundHalfUpDiv(
    BigInt(extra) * BigInt(params.additional_km_cents), 1000n,
  );
}

/// Frais de paiement simulé (cahier §8, hypothèse seulement) :
/// arrondi(2,9 % × encaissé) + 0,30 $.
export function simulatedPaymentFeeCents(
  collectedCents,
  params = DEFAULT_PRICING_PARAMS,
) {
  const amount = assertCents('collected', collectedCents);
  return roundHalfUpDiv(
    BigInt(amount) * BigInt(params.simulation_payment_bps), 10000n,
  ) + params.simulation_payment_fixed_cents;
}

/// Distance estimée commerce → client : vol d'oiseau × facteur
/// routier, en mètres entiers. Estimation explicite, jamais
/// présentée comme distance routière exacte (Routes non activé).
export function estimateDistanceMeters(from, to, params = DEFAULT_PRICING_PARAMS) {
  const lat1 = Number(from?.lat);
  const lng1 = Number(from?.lng);
  const lat2 = Number(to?.lat);
  const lng2 = Number(to?.lng);
  if (![lat1, lng1, lat2, lng2].every(Number.isFinite)) return null;
  const straightMeters = haversineKm(lat1, lng1, lat2, lng2) * 1000;
  return Math.round(straightMeters * (params.road_factor_milli / 1000));
}

/// Propriété du véhicule du livreur (règle Riad 2026-12-30) :
/// 'personnel' = sa voiture, commission, montant complet ;
/// 'soukly' = voiture à Soukly, payé à l'heure hors app, gain
/// dans l'app = pourboire seulement. Défaut 'personnel' : aucun
/// changement pour les livreurs actuels. Réglable admin seulement.
export const VEHICLE_OWNERSHIPS = ['personnel', 'soukly'];

export function normalizeVehicleOwnership(value) {
  return VEHICLE_OWNERSHIPS.includes(value) ? value : 'personnel';
}

/// Rémunération livreur figée d'une commande (snapshot financier
/// si présent, sinon reconstruction depuis les colonnes figées ;
/// anciennes commandes sans snapshot : livraison + pourboire,
/// sans complément rétroactif inventé).
///
/// Propriété du véhicule : snapshot d'assignation de la commande
/// (`courier_vehicle_ownership`), ou `ownershipOverride` pour une
/// offre pas encore assignée (type actuel du livreur visé).
/// Voiture Soukly : dû au livreur = pourboire seulement, aucun
/// complément 2 $ ; livraison + complément non versé restent à
/// Soukly (`platform_delivery_cents`). Les champs
/// delivery_fee_cents / complement_cents du breakdown sont les
/// montants DUS AU LIVREUR (0 en mode Soukly) : aucun montant de
/// livraison n'est présenté comme son gain.
export function courierPayBreakdown(
  order,
  params = DEFAULT_PRICING_PARAMS,
  ownershipOverride = null,
) {
  const ownership = normalizeVehicleOwnership(
    ownershipOverride ?? order?.courier_vehicle_ownership,
  );
  const snap = order?.finance_snapshot;
  let delivery;
  let tip;
  let complement;
  let source;
  if (snap && Number.isInteger(snap.courier_guaranteed_cents)) {
    delivery = snap.delivery_fee_cents ?? order.delivery_fee_cents ?? 0;
    tip = snap.tip_cents ?? order.tip_cents ?? 0;
    complement = snap.complement_cents ?? 0;
    source = 'finance_snapshot';
  } else {
    delivery = Number(order?.delivery_fee_cents) || 0;
    tip = Number(order?.tip_cents) || 0;
    complement = Number(order?.complement_cents) || 0;
    source = complement > 0 ? 'order_columns' : 'legacy_no_complement';
  }
  if (ownership === 'soukly') {
    return {
      vehicle_ownership: ownership,
      delivery_fee_cents: 0,
      tip_cents: tip,
      complement_cents: 0,
      guaranteed_cents: tip,
      platform_delivery_cents: delivery + complement,
      source,
    };
  }
  return {
    vehicle_ownership: ownership,
    delivery_fee_cents: delivery,
    tip_cents: tip,
    complement_cents: complement,
    guaranteed_cents: delivery + tip + complement,
    platform_delivery_cents: 0,
    source,
  };
}

// --- Versions de tarification (base) ---

function rowToVersion(row) {
  if (!row) return null;
  const { params } = normalizePricingParams(
    typeof row.params === 'string' ? JSON.parse(row.params) : row.params,
  );
  return {
    id: row.id,
    version: row.version,
    params,
    effective_at: row.effective_at,
    created_by: row.created_by,
    reason: row.reason ?? null,
    created_at: row.created_at,
  };
}

/// Version active : plus récente effective et activée. Sans
/// aucune version en base, les tarifs v1.0 par défaut font foi
/// (version 0, jamais inventée en base sans action admin).
export async function getActivePricing(db = { get }, now = new Date()) {
  const row = await db.get(
    `SELECT * FROM pricing_versions
      WHERE effective_at <= $1
      ORDER BY effective_at DESC, version DESC LIMIT 1`,
    now.toISOString(),
  ).catch(() => null);
  const version = rowToVersion(row);
  if (!version) {
    return {
      id: null, version: 0, params: { ...DEFAULT_PRICING_PARAMS },
      effective_at: null, created_by: 'default_v1', reason: null,
    };
  }
  return version;
}

export async function listPricingVersions() {
  const rows = await all(
    'SELECT * FROM pricing_versions ORDER BY version DESC LIMIT 50',
  );
  return rows.map(rowToVersion);
}

/// Crée une nouvelle version (jamais de modification d'une
/// version existante). Contrôle de concurrence : expectedVersion
/// doit égaler la dernière version connue, sinon 409 côté route.
export async function createPricingVersion(db, {
  params, effectiveAt, createdBy, reason,
}) {
  const last = await db.get(
    'SELECT COALESCE(MAX(version), 0)::int AS v FROM pricing_versions',
  );
  const version = (last?.v || 0) + 1;
  const inserted = await db.run(
    `INSERT INTO pricing_versions
       (version, params, effective_at, created_by, reason, created_at)
     VALUES ($1, $2::jsonb, $3, $4, $5, $6) RETURNING *`,
    version, JSON.stringify(params), effectiveAt, createdBy,
    reason || null, new Date().toISOString(),
  );
  return rowToVersion(inserted.rows[0]);
}

// --- Devis ---

export function pricingPayloadHash(relevant) {
  return crypto.createHash('sha256')
    .update(JSON.stringify(relevant)).digest('hex');
}

export async function createQuoteRecord(db, {
  customerId, merchantId, payloadHash, pricingVersionId, snapshot, ttlSeconds,
}) {
  const id = crypto.randomBytes(24).toString('base64url');
  const now = new Date();
  const expiresAt = new Date(now.getTime() + ttlSeconds * 1000).toISOString();
  await db.run(
    `INSERT INTO pricing_quotes
       (id, customer_id, merchant_id, payload_hash, pricing_version_id,
        snapshot, expires_at, created_at)
     VALUES ($1, $2, $3, $4, $5, $6::jsonb, $7, $8)`,
    id, customerId, merchantId ?? null, payloadHash,
    pricingVersionId ?? null, JSON.stringify(snapshot),
    expiresAt, now.toISOString(),
  );
  return { id, expires_at: expiresAt };
}

// --- Journal financier append-only ---

/// Écrit un groupe d'écritures équilibrées (somme signée = 0).
/// Idempotent par event_key : un rejeu ne crée rien. `db` =
/// client de transaction ou module db. Renvoie le nombre
/// d'écritures réellement insérées.
export async function writeLedgerGroup(db, {
  eventGroup, orderId = null, entries, metadata = {},
}) {
  const total = entries.reduce((s, e) => s + e.amount_cents, 0);
  if (total !== 0) {
    throw new Error(`ledger_unbalanced:${eventGroup}:${total}`);
  }
  const now = new Date().toISOString();
  let inserted = 0;
  for (const entry of entries) {
    if (!Number.isInteger(entry.amount_cents)) {
      throw new Error('ledger_amount_invalid');
    }
    if (entry.amount_cents === 0) continue;
    const result = await db.run(
      `INSERT INTO finance_ledger
         (event_key, event_group, order_id, entry_type,
          beneficiary_type, beneficiary_id, amount_cents,
          currency, metadata, created_at)
       VALUES ($1, $2, $3, $4, $5, $6, $7, 'CAD', $8::jsonb, $9)
       ON CONFLICT (event_key) DO NOTHING RETURNING id`,
      entry.event_key, eventGroup, orderId, entry.entry_type,
      entry.beneficiary_type, entry.beneficiary_id ?? null,
      entry.amount_cents,
      JSON.stringify({ ...metadata, ...(entry.metadata || {}) }),
      now,
    );
    inserted += result.rows.length;
  }
  return inserted;
}

/// Écritures de création d'une commande marketplace : le client
/// paie le total, le commerce reçoit P − C, le livreur
/// L + T + B, Soukly C + S − B, taxes et consigne à part.
/// Somme = 0 par construction.
export function orderCreatedLedgerEntries(order, finance) {
  const tax = (order.tps_cents || 0) + (order.tvq_cents || 0);
  const deposit = order.deposit_cents || 0;
  const total = order.total_cents;
  const base = `order:${order.id}:created`;
  return [
    {
      event_key: `${base}:customer`, entry_type: 'customer_charge',
      beneficiary_type: 'customer', beneficiary_id: order.customer_id,
      amount_cents: -total,
    },
    {
      event_key: `${base}:merchant`, entry_type: 'merchant_net_due',
      beneficiary_type: 'merchant', beneficiary_id: order.merchant_id,
      amount_cents: finance.merchant_net_cents,
    },
    {
      event_key: `${base}:courier`, entry_type: 'courier_guarantee_due',
      beneficiary_type: 'courier', beneficiary_id: order.courier_id ?? null,
      amount_cents: finance.courier_guaranteed_cents,
      metadata: {
        delivery_fee_cents: finance.delivery_fee_cents,
        tip_cents: finance.tip_cents,
        complement_cents: finance.complement_cents,
      },
    },
    {
      event_key: `${base}:platform`, entry_type: 'platform_contribution',
      beneficiary_type: 'platform', beneficiary_id: null,
      amount_cents: finance.platform_contribution_cents,
      metadata: {
        commission_cents: finance.commission_cents,
        service_fee_cents: finance.service_fee_cents,
        complement_cents: finance.complement_cents,
      },
    },
    {
      event_key: `${base}:taxes`, entry_type: 'taxes_due',
      beneficiary_type: 'taxes', beneficiary_id: null,
      amount_cents: tax,
    },
    {
      event_key: `${base}:deposit`, entry_type: 'deposit_due',
      beneficiary_type: 'deposit', beneficiary_id: null,
      amount_cents: deposit,
    },
  ];
}


/// FIN-LIV-01 (0.9.9) : chaque assignation est un ÉPISODE de
/// mission distinct au journal (clé ...:assigned:<livreur>:epN).
/// Avant, la clé commande+livreur rendait une réassignation au
/// même livreur (ex. après changement de type de véhicule)
/// partiellement ignorée par idempotence, et une réattribution
/// à un autre livreur créait un 2e dû sans annuler le 1er.
/// Les anciennes écritures (sans :epN, ≤ 0.9.8) comptent comme
/// l'épisode 1 dans le comptage. L'appelant garantit, sous
/// verrou/condition atomique, qu'un appel = une vraie nouvelle
/// assignation (jamais un rejeu de la même).
async function countLedgerEpisodes(db, base) {
  const row = await db.get(
    `SELECT COUNT(DISTINCT event_group)::int AS n
       FROM finance_ledger
      WHERE event_group = $1 OR event_group LIKE $1 || ':ep%'`,
    base,
  );
  return row?.n || 0;
}

/// Transfert de la garantie livreur à l'assignation (append-only,
/// un épisode par assignation) : le dû non assigné créé à la
/// commande (livraison + pourboire + complément) devient dû au
/// livreur assigné, sans double écriture.
///
/// Voiture Soukly (règle Riad 2026-12-30) : le livreur ne reçoit
/// que le pourboire ; la livraison et le complément non versé
/// sont comptabilisés pour Soukly (platform), jamais pour le
/// livreur. `ownership` = type du livreur au moment de
/// l'assignation (snapshot posé sur la commande par l'appelant,
/// dans la même transaction) ; absent = snapshot de la commande,
/// sinon 'personnel'.
export async function recordCourierAssignment(
  db, order, courierId, ownership = null,
) {
  if (!courierId) return 0;
  const pay = courierPayBreakdown(order, DEFAULT_PRICING_PARAMS, ownership);
  const unassignedDue = pay.guaranteed_cents + pay.platform_delivery_cents;
  if (unassignedDue <= 0) return 0;
  const episodeBase = `order:${order.id}:assigned:${courierId}`;
  const episode = (await countLedgerEpisodes(db, episodeBase)) + 1;
  const base = `${episodeBase}:ep${episode}`;
  const entries = [
    {
      event_key: `${base}:courier`,
      entry_type: 'courier_guarantee_assigned',
      beneficiary_type: 'courier', beneficiary_id: courierId,
      amount_cents: pay.guaranteed_cents,
      metadata: { ...pay, episode },
    },
    {
      event_key: `${base}:unassigned`,
      entry_type: 'courier_guarantee_unassigned_offset',
      beneficiary_type: 'courier', beneficiary_id: null,
      amount_cents: -unassignedDue,
      metadata: { episode },
    },
  ];
  if (pay.platform_delivery_cents > 0) {
    entries.push({
      event_key: `${base}:platform_delivery`,
      entry_type: 'platform_delivery_retained',
      beneficiary_type: 'platform', beneficiary_id: null,
      amount_cents: pay.platform_delivery_cents,
      metadata: { ...pay, episode },
    });
  }
  return writeLedgerGroup(db, {
    eventGroup: base,
    orderId: order.id,
    entries,
    metadata: { episode },
  });
}

/// FIN-LIV-01 (0.9.9, décision Riad 2026-12-31 : « Rien, pas
/// d'indemnité si la mission est retirée ») : contre-écriture
/// complète du dû net du livreur retiré/réattribué (ou de la
/// commande annulée avant livraison). Le montant annulé est lu
/// AU JOURNAL (solde net assigné − déjà contre-écrit, retenue
/// plateforme incluse pour la voiture Soukly), jamais recalculé
/// depuis le snapshot courant de la commande : l'annulation est
/// exacte même si le type de véhicule a changé entre-temps.
/// Aucune indemnité, pourboire inclus : rien n'est dû pour une
/// mission non livrée. Le dû redevient « non assigné » (il sera
/// repris par l'assignation suivante, ou restera non payable si
/// la commande est annulée — les versements exigent une
/// commande terminée ET le livreur actuel). Journal append-only :
/// rien n'est effacé. Idempotent : solde net 0 = aucune écriture.
/// À appeler dans la même transaction que le retrait/
/// réattribution/annulation, après la mise à jour conditionnelle
/// de la commande qui sérialise les concurrents.
export async function recordCourierUnassignment(
  db, orderId, courierId, reason = 'unassigned',
) {
  if (!courierId) return 0;
  const assignedBase = `order:${orderId}:assigned:${courierId}`;
  const unassignedBase = `order:${orderId}:unassigned:${courierId}`;
  const nets = await db.get(
    `SELECT
       COALESCE(SUM(amount_cents) FILTER (
         WHERE beneficiary_type = 'courier'
           AND beneficiary_id = $2
           AND entry_type IN ('courier_guarantee_assigned',
                              'courier_guarantee_unassigned_reversal')
       ), 0)::int AS courier_net,
       COALESCE(SUM(amount_cents) FILTER (
         WHERE entry_type IN ('platform_delivery_retained',
                              'platform_delivery_retained_reversal')
           AND (event_group = $3 OR event_group LIKE $3 || ':ep%'
                OR event_group = $4 OR event_group LIKE $4 || ':ep%')
       ), 0)::int AS platform_net
       FROM finance_ledger WHERE order_id = $1`,
    orderId, courierId, assignedBase, unassignedBase,
  );
  const courierNet = nets?.courier_net || 0;
  const platformNet = nets?.platform_net || 0;
  if (courierNet === 0 && platformNet === 0) return 0;
  if (courierNet < 0 || platformNet < 0) {
    throw new Error(
      `courier_unassignment_negative_net:${orderId}:${courierId}:` +
      `${courierNet}:${platformNet}`);
  }
  const episode = (await countLedgerEpisodes(db, unassignedBase)) + 1;
  const base = `${unassignedBase}:ep${episode}`;
  const entries = [
    {
      event_key: `${base}:courier`,
      entry_type: 'courier_guarantee_unassigned_reversal',
      beneficiary_type: 'courier', beneficiary_id: courierId,
      amount_cents: -courierNet,
      metadata: { episode, reason, indemnity_cents: 0 },
    },
    {
      event_key: `${base}:unassigned`,
      entry_type: 'courier_guarantee_unassigned_restored',
      beneficiary_type: 'courier', beneficiary_id: null,
      amount_cents: courierNet + platformNet,
      metadata: { episode, reason },
    },
  ];
  if (platformNet > 0) {
    entries.push({
      event_key: `${base}:platform_delivery`,
      entry_type: 'platform_delivery_retained_reversal',
      beneficiary_type: 'platform', beneficiary_id: null,
      amount_cents: -platformNet,
      metadata: { episode, reason },
    });
  }
  return writeLedgerGroup(db, {
    eventGroup: base,
    orderId,
    entries,
    metadata: { episode, reason },
  });
}
