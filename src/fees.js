// Éligibilité géographique et distance — zone pilote Laval /
// Montréal confirmée par Riad le 2026-12-28 (Longueuil J4
// exclu). Les PRIX ne vivent plus ici : moteur financier v1.0
// dans finance-core.js (commission 15 %, service 5 %,
// livraison 2,99 $ / 2 km + 1,00 $/km). quoteFees ne répond
// plus qu'à « livrable ou non » ; ses anciens champs de frais
// sont conservés à null pour ne jamais présenter un ancien
// tarif comme le prix (le devis financier fait foi).

export function quoteFees({ postal_code, mode }) {
  if (mode === 'cueillette') {
    return {
      postal_valid: true,
      deliverable: true,
      delivery_zone: 'cueillette',
      delivery_fee_cents: 0,
      service_fee_cents: null,
      pricing: 'finance_v1',
    };
  }

  const postal = String(postal_code || '').toUpperCase().replace(/\s+/g, '');
  if (!/^[A-Z]\d[A-Z]\d[A-Z]\d$/.test(postal)) {
    return {
      postal_valid: false,
      deliverable: false,
      delivery_zone: null,
      delivery_fee_cents: null,
      service_fee_cents: null,
      pricing: 'finance_v1',
    };
  }

  const fsa = postal.slice(0, 3);
  let delivery_zone;
  if (fsa === 'H4L') {
    delivery_zone = 'saint-laurent';
  } else if (fsa.startsWith('H') && !fsa.startsWith('H7')) {
    delivery_zone = 'montreal';
  } else if (fsa.startsWith('H7')) {
    delivery_zone = 'laval';
  } else {
    // J4 (Longueuil) et tout le reste : hors zone pilote.
    return {
      postal_valid: true,
      deliverable: false,
      delivery_zone: 'hors-zone',
      delivery_fee_cents: null,
      service_fee_cents: null,
      pricing: 'finance_v1',
    };
  }

  return {
    postal_valid: true,
    deliverable: true,
    delivery_zone,
    // Prix par distance (finance-core.js), pas par zone.
    delivery_fee_cents: null,
    service_fee_cents: null,
    pricing: 'finance_v1',
  };
}

// --- Livraison selon la distance (finance v1.0) ---
// 2,99 $ jusqu'à 2 km inclus + 1,00 $/km au prorata au-delà.
// La distance d'entrée est à vol d'oiseau ; le facteur routier
// 1,3 (estimation explicite, Routes non activé) est appliqué
// ici comme dans finance-core.js. Aucun plafond de palier :
// seul le rayon du commerce peut refuser.
export const ROAD_FACTOR = 1.3;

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

export function deliveryFeeForMeters(distanceMeters) {
  const extra = Math.max(0, Math.round(distanceMeters) - 2000);
  return 299 + Math.floor((extra * 100 + 500) / 1000);
}

/// Devis de livraison par distance à vol d'oiseau (km).
/// Renvoie aussi distance_meters (estimée routière) et
/// distance_is_estimate pour l'affichage honnête.
export function quoteDistanceFee(distanceKm, radiusKm = null) {
  const distance = Number(distanceKm);
  if (!Number.isFinite(distance) || distance < 0) {
    return { deliverable: false, distance_km: null, delivery_fee_cents: null };
  }
  const estimatedMeters = Math.round(distance * 1000 * ROAD_FACTOR);
  const rounded = Math.round((estimatedMeters / 1000) * 100) / 100;
  if (radiusKm != null && estimatedMeters / 1000 > Number(radiusKm)) {
    return {
      deliverable: false, distance_km: rounded,
      distance_meters: estimatedMeters, distance_is_estimate: true,
      delivery_fee_cents: null,
    };
  }
  return {
    deliverable: true,
    distance_km: rounded,
    distance_meters: estimatedMeters,
    distance_is_estimate: true,
    delivery_fee_cents: deliveryFeeForMeters(estimatedMeters),
  };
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
