// Frais de livraison et de service — règles fixées par Riad (2026-11-14).
// Livraison : 2,99 $ Saint-Laurent (H4L), 4,99 $ reste de Montréal,
// 7,99 $ plus loin (Laval, Longueuil, environs).
// Service : 4,99 $ en livraison, 2,99 $ en cueillette.
// Prix en cents. Le code postal canadien est validé (format A1A 1A1).

const SERVICE_DELIVERY_CENTS = 499;
const SERVICE_PICKUP_CENTS = 299;

export function quoteFees({ postal_code, mode }) {
  if (mode === 'cueillette') {
    return {
      postal_valid: true,
      delivery_zone: 'cueillette',
      delivery_fee_cents: 0,
      service_fee_cents: SERVICE_PICKUP_CENTS,
    };
  }

  const postal = String(postal_code || '').toUpperCase().replace(/\s+/g, '');
  if (!/^[A-Z]\d[A-Z]\d[A-Z]\d$/.test(postal)) {
    return {
      postal_valid: false,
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
  } else {
    delivery_zone = 'plus-loin';
    delivery_fee_cents = 799;
  }

  return {
    postal_valid: true,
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
