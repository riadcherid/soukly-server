// LIV-OFFER-02 (revue ChatGPT 0.9.2, 2026-12-28) : garde
// unique d'attribution livreur, partagée par TOUS les chemins
// (acceptation historique, offres Smart Batching, cycle
// d'offres, attribution admin manuelle/forcée, PATCH admin).
// Plafond absolu finance v1.0 : jamais une 5e commande
// simultanée, offres proposées non expirées incluses (elles
// réservent la capacité). Éligibilité dure jamais contournable,
// même en force admin : suspendu / non approuvé / double
// vérification manquante / identité suspendue = refus. Le
// « force » admin ne contourne que les contraintes de trajet
// (retard, capacité véhicule, délais, conservation, position,
// disponibilité), journalisées par l'appelant.
export const ABSOLUTE_MAX_ACTIVE_ORDERS = 4;
export const COURIER_ACTIVE_STATUSES = [
  'en_preparation', 'prete', 'en_livraison',
];

export function assignmentError(status, code) {
  const err = new Error(code);
  err.status = status;
  err.code = code;
  return err;
}

/// Éligibilité dure pure (testable sans base). `status` absent =
/// ancien compte créé par l'admin, approuvé depuis la migration.
export function courierHardEligibility(courier, identityStatus = null) {
  if (!courier) return { ok: false, error: 'courier_not_found' };
  if (courier.status && courier.status !== 'approuve') {
    return { ok: false, error: 'courier_not_eligible', reason: 'status' };
  }
  if (!courier.email_verified_at || !courier.phone_verified_at) {
    return { ok: false, error: 'courier_not_eligible', reason: 'verification' };
  }
  if (identityStatus === 'suspended' || identityStatus === 'deleted') {
    return { ok: false, error: 'courier_not_eligible', reason: 'identity' };
  }
  return { ok: true };
}

/// Verrouille la ligne livreur (sérialise toutes ses
/// attributions concurrentes) et vérifie l'éligibilité dure.
/// À appeler dans une transaction, AVANT de verrouiller la
/// commande, pour un ordre de verrous constant partout.
/// Lève assignmentError (404/409) si refusé.
export async function lockEligibleCourier(db, courierId) {
  const courier = await db.get(
    'SELECT * FROM couriers WHERE id = $1 FOR UPDATE', courierId);
  if (!courier) throw assignmentError(404, 'courier_not_found');
  const identity = courier.user_id
    ? await db.get('SELECT status FROM users WHERE id = $1', courier.user_id)
    : null;
  const identityStatus = identity?.status ?? null;
  const eligibility = courierHardEligibility(courier, identityStatus);
  if (!eligibility.ok) {
    throw assignmentError(409, eligibility.error);
  }
  return courier;
}

/// Charge réservée du livreur : commandes actives assignées +
/// offres proposées non expirées (hors `excludeOfferId`, l'offre
/// en cours d'acceptation). À appeler sous le verrou livreur.
export async function courierReservedLoad(db, courierId, {
  excludeOfferId = null, nowIso = new Date().toISOString(),
} = {}) {
  const active = await db.get(
    `SELECT COUNT(*)::int AS n FROM orders
      WHERE courier_id = $1 AND mode = 'livraison'
        AND status = ANY($2)`,
    courierId, COURIER_ACTIVE_STATUSES,
  );
  const offers = await db.get(
    `SELECT COUNT(*)::int AS n FROM batching_offers
      WHERE courier_id = $1 AND status = 'proposed'
        AND expires_at > $2
        AND ($3::int IS NULL OR id <> $3)`,
    courierId, nowIso, excludeOfferId,
  );
  return {
    active_orders: active.n,
    proposed_offers: offers.n,
    total: active.n + offers.n,
  };
}

/// Plafond verrouillé : lève 409 batching_max_orders si la
/// charge réservée atteint déjà la limite (bornée à 4 absolu,
/// même si un mode/config demandait plus). Renvoie la charge.
export async function assertCourierCapacity(db, courierId, {
  maxOrders = ABSOLUTE_MAX_ACTIVE_ORDERS,
  excludeOfferId = null,
  countProposed = true,
  nowIso = new Date().toISOString(),
} = {}) {
  const limit = Math.min(ABSOLUTE_MAX_ACTIVE_ORDERS, maxOrders);
  const load = await courierReservedLoad(db, courierId, {
    excludeOfferId, nowIso,
  });
  // Nouvelle réservation/attribution : actives + offres
  // proposées. Acceptation d'une offre : elle convertit SA
  // réservation en commande active, donc actives seulement
  // (les autres offres échoueront ensuite au plafond).
  const reserved = countProposed ? load.total : load.active_orders;
  if (reserved >= limit) {
    throw assignmentError(409, 'batching_max_orders');
  }
  return load;
}
