// Frais de livraison et de service — règles fixées par Riad (2026-11-14).
// Livraison : 2,99 $ Saint-Laurent (H4L), 4,99 $ reste de Montréal
// (H hors H7), 7,99 $ Laval (H7). Longueuil (J4) RETIRÉ de la
// zone pilote par décision de Riad le 2026-12-28 : hors-zone.
// Service : 4,99 $ en livraison, 2,99 $ en cueillette.
// Prix en cents. Le code postal canadien est validé (format A1A 1A1).
// B01 (audit 2026-12-28) : zone pilote Grand Montréal seulement —
// tout autre code postal canadien est HORS ZONE (deliverable
// false), plus de repli « plus loin » pour tout le Canada. La
// zone exacte du pilote reste à confirmer par Riad.

const SERVICE_DELIVERY_CENTS = 499;
const SERVICE_PICKUP_CENTS = 299;

export function quoteFees({ postal_code, mode }) {
  if (mode === 'cueillette') {
    return {
      postal_valid: true,
      deliverable: true,
      delivery_zone: 'cueillette',
      delivery_fee_cents: 0,
      service_fee_cents: SERVICE_PICKUP_CENTS,
    };
  }

  const postal = String(postal_code || '').toUpperCase().replace(/\s+/g, '');
  if (!/^[A-Z]\d[A-Z]\d[A-Z]\d$/.test(postal)) {
    return {
      postal_valid: false,
      deliverable: false,
      delivery_zone: null,
      delivery_fee_cents: null,
      service_fee_cents: SERVICE_DELIVERY_CENTS,
    };
  }

  const fsa = postal.slice(0, 3);
  let delivery_zone;
  let delivery_fee_cents;
  if (fsa === 'H4L') {
    delivery_zone = 'saint-laurent';
    delivery_fee_cents = 299;
  } else if (fsa.startsWith('H') && !fsa.startsWith('H7')) {
    delivery_zone = 'montreal';
    delivery_fee_cents = 499;
  } else if (fsa.startsWith('H7')) {
    // Laval : palier historique « plus loin ». J4 (Longueuil)
    // tombe dans le hors-zone ci-dessous depuis le 2026-12-28.
    delivery_zone = 'plus-loin';
    delivery_fee_cents = 799;
  } else {
    return {
      postal_valid: true,
      deliverable: false,
      delivery_zone: 'hors-zone',
      delivery_fee_cents: null,
      service_fee_cents: SERVICE_DELIVERY_CENTS,
    };
  }

  return {
    postal_valid: true,
    deliverable: true,
    delivery_zone,
    delivery_fee_cents,
    service_fee_cents: SERVICE_DELIVERY_CENTS,
  };
}

// --- Marketplace : frais de livraison selon la distance ---
// Décision de Riad (2026-12-24) : les frais dépendent de la
// localisation / distance entre le commerce et le client.
// Paliers PROVISOIRES (à valider par Riad) : 2,99 $ jusqu'à 3 km,
// 4,99 $ jusqu'à 6 km, 6,99 $ jusqu'à 10 km, 8,99 $ jusqu'à 15 km ;
// au-delà, pas de livraison (sauf rayon du commerce plus grand,
// voir quoteDistanceFee). Le branchement au checkout (adresse
// client géocodée → distance → frais) est l'étape 2 ; ici on pose
// la règle et le calcul, testables dès maintenant.
export const DISTANCE_FEE_TIERS = [
  { max_km: 3, fee_cents: 299 },
  { max_km: 6, fee_cents: 499 },
  { max_km: 10, fee_cents: 699 },
  { max_km: 15, fee_cents: 899 },
];

/// Distance à vol d'oiseau (km) entre deux points GPS (haversine).
export function haversineKm(lat1, lng1, lat2, lng2) {
  const toRad = (deg) => (deg * Math.PI) / 180;
  const dLat = toRad(lat2 - lat1);
  const dLng = toRad(lng2 - lng1);
  const a =
    Math.sin(dLat / 2) ** 2 +
    Math.cos(toRad(lat1)) * Math.cos(toRad(lat2)) * Math.sin(dLng / 2) ** 2;
  return 6371 * 2 * Math.atan2(Math.sqrt(a), Math.sqrt(1 - a));
}

/// Devis de livraison par distance. `radiusKm` = rayon du commerce
/// (facultatif) : au-delà du rayon, ou au-delà du dernier palier,
/// la livraison est refusée (fee_cents null, deliverable false).
export function quoteDistanceFee(distanceKm, radiusKm = null) {
  const distance = Number(distanceKm);
  if (!Number.isFinite(distance) || distance < 0) {
    return { deliverable: false, distance_km: null, delivery_fee_cents: null };
  }
  const rounded = Math.round(distance * 100) / 100;
  if (radiusKm != null && distance > Number(radiusKm)) {
    return { deliverable: false, distance_km: rounded, delivery_fee_cents: null };
  }
  const tier = DISTANCE_FEE_TIERS.find((t) => distance <= t.max_km);
  if (!tier) {
    return { deliverable: false, distance_km: rounded, delivery_fee_cents: null };
  }
  return { deliverable: true, distance_km: rounded, delivery_fee_cents: tier.fee_cents };
}

/// Boîte englobante du Grand Montréal (B01) : des coordonnées de
/// livraison hors de cette zone sont incohérentes avec le pilote,
/// même si le code postal dit le contraire.
export function isInDeliveryArea(lat, lng) {
  const la = Number(lat);
  const ln = Number(lng);
  return Number.isFinite(la) && Number.isFinite(ln) &&
    la >= 45.15 && la <= 45.95 && ln >= -74.35 && ln <= -73.15;
}
