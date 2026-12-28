// Smart Batching — moteur d'attribution multicommande (phase 1
// serveur, demande Riad 2026-12-28). Fonctions PURES, sans base ni
// réseau : testables unitairement, réutilisées par batching.js.
//
// Modèle de temps HONNÊTE : distance à vol d'oiseau (haversine) ×
// facteur routier configurable, vitesse moyenne configurable,
// temps de service ramassage/livraison configurables. Aucune
// circulation temps réel : la clé Google actuelle est restreinte
// à Places + Geocoding (voir rapport phase 1) ; brancher Routes
// API avec trafic = décision de Riad (API payante à activer).
import { haversineKm } from './fees.js';

export const BATCHING_MODES = ['normal', 'high', 'shortage'];

export const DEFAULT_BATCHING_CONFIG = {
  // Désactivé par défaut en production tant que Riad n'a pas
  // validé l'interface livreur (phase 2 Flutter).
  enabled: false,
  // 'auto' = mode choisi selon livreurs disponibles / commandes
  // en attente ; sinon mode forcé par l'admin.
  mode: 'auto',
  modes: {
    normal: { max_orders: 2, max_added_delay_minutes: 5 },
    high: { max_orders: 3, max_added_delay_minutes: 10 },
    shortage: { max_orders: 4, max_added_delay_minutes: 15 },
  },
  // Seuils du mode automatique : ratio commandes en attente /
  // livreurs éligibles. ratio > high_ratio = forte demande ;
  // ratio >= shortage_ratio (ou aucun livreur) = pénurie.
  thresholds: { high_ratio: 1, shortage_ratio: 2 },
  avg_speed_kmh: 25,
  road_factor: 1.3,
  pickup_service_minutes: 3,
  dropoff_service_minutes: 3,
  // Délai maximal de livraison depuis la demande de livreur
  // (ou la création) quand la commande n'a pas d'échéance propre.
  max_delivery_minutes: 60,
  // Conservation des aliments : durée maximale entre ramassage
  // et livraison selon la classe de température de la commande.
  food_max_minutes: { hot: 45, cold: 60, frozen: 45, ambient: 120 },
  // Capacité véhicule en « unités » (1 commande standard = 1).
  vehicle_capacities: {
    velo: 2, vélo: 2, scooter: 3, moto: 3, auto: 6, voiture: 6,
    camion: 12, default: 4,
  },
  offer_ttl_seconds: 60,
  position_max_age_minutes: 10,
  // Estimation d'attente quand aucune attribution n'est possible :
  // base + file d'attente, recalculée à chaque cycle.
  waiting_base_minutes: 20,
  waiting_per_order_minutes: 10,
};

function num(value, fallback, { min = -Infinity, max = Infinity } = {}) {
  const n = Number(value);
  if (!Number.isFinite(n)) return fallback;
  return Math.min(max, Math.max(min, n));
}

/// Fusionne une configuration stockée (partielle, admin) avec les
/// défauts, en bornant chaque valeur. Toute valeur invalide
/// retombe sur le défaut : jamais de configuration cassée.
export function normalizeBatchingConfig(raw) {
  const d = DEFAULT_BATCHING_CONFIG;
  const c = raw && typeof raw === 'object' ? raw : {};
  const modes = {};
  for (const mode of BATCHING_MODES) {
    modes[mode] = {
      max_orders: Math.round(num(c.modes?.[mode]?.max_orders,
        d.modes[mode].max_orders, { min: 1, max: 4 })),
      max_added_delay_minutes: num(
        c.modes?.[mode]?.max_added_delay_minutes,
        d.modes[mode].max_added_delay_minutes, { min: 0, max: 60 }),
    };
  }
  const food = {};
  for (const cls of Object.keys(d.food_max_minutes)) {
    food[cls] = num(c.food_max_minutes?.[cls], d.food_max_minutes[cls],
      { min: 5, max: 480 });
  }
  const capacities = { ...d.vehicle_capacities };
  if (c.vehicle_capacities && typeof c.vehicle_capacities === 'object') {
    for (const [key, value] of Object.entries(c.vehicle_capacities)) {
      const k = String(key).trim().toLowerCase().slice(0, 30);
      if (k) capacities[k] = Math.round(num(value, capacities[k] ?? 4, { min: 1, max: 50 }));
    }
  }
  return {
    enabled: c.enabled === true,
    mode: c.mode === 'auto' || BATCHING_MODES.includes(c.mode) ? c.mode : 'auto',
    modes,
    thresholds: {
      high_ratio: num(c.thresholds?.high_ratio, d.thresholds.high_ratio, { min: 0, max: 20 }),
      shortage_ratio: num(c.thresholds?.shortage_ratio, d.thresholds.shortage_ratio, { min: 0, max: 20 }),
    },
    avg_speed_kmh: num(c.avg_speed_kmh, d.avg_speed_kmh, { min: 5, max: 80 }),
    road_factor: num(c.road_factor, d.road_factor, { min: 1, max: 2.5 }),
    pickup_service_minutes: num(c.pickup_service_minutes, d.pickup_service_minutes, { min: 0, max: 30 }),
    dropoff_service_minutes: num(c.dropoff_service_minutes, d.dropoff_service_minutes, { min: 0, max: 30 }),
    max_delivery_minutes: num(c.max_delivery_minutes, d.max_delivery_minutes, { min: 10, max: 480 }),
    food_max_minutes: food,
    vehicle_capacities: capacities,
    offer_ttl_seconds: Math.round(num(c.offer_ttl_seconds, d.offer_ttl_seconds, { min: 15, max: 900 })),
    position_max_age_minutes: num(c.position_max_age_minutes, d.position_max_age_minutes, { min: 1, max: 120 }),
    waiting_base_minutes: num(c.waiting_base_minutes, d.waiting_base_minutes, { min: 0, max: 240 }),
    waiting_per_order_minutes: num(c.waiting_per_order_minutes, d.waiting_per_order_minutes, { min: 0, max: 120 }),
  };
}

/// Capacité (unités) d'un véhicule selon son type déclaré.
export function vehicleCapacity(vehicleType, config) {
  const key = String(vehicleType || '').trim().toLowerCase();
  const caps = config.vehicle_capacities;
  if (key && caps[key] != null) return caps[key];
  for (const [name, value] of Object.entries(caps)) {
    if (name !== 'default' && key.includes(name)) return value;
  }
  return caps.default;
}

/// Mode effectif : forcé par l'admin, ou automatique selon le
/// nombre de livreurs éligibles et de commandes en attente.
export function chooseBatchingMode({ availableCouriers, pendingOrders, config }) {
  if (config.mode !== 'auto') return config.mode;
  if (pendingOrders <= 0) return 'normal';
  if (availableCouriers <= 0) return 'shortage';
  const ratio = pendingOrders / availableCouriers;
  if (ratio >= config.thresholds.shortage_ratio) return 'shortage';
  if (ratio > config.thresholds.high_ratio) return 'high';
  return 'normal';
}

function validPoint(p) {
  return p && Number.isFinite(Number(p.lat)) && Number.isFinite(Number(p.lng)) &&
    Math.abs(Number(p.lat)) <= 90 && Math.abs(Number(p.lng)) <= 180;
}

/// Temps de trajet estimé (minutes) entre deux points GPS.
/// null si un point est absent : on n'invente pas de position.
export function travelMinutes(from, to, config) {
  if (!validPoint(from) || !validPoint(to)) return null;
  const km = haversineKm(Number(from.lat), Number(from.lng), Number(to.lat), Number(to.lng));
  return {
    km: km * config.road_factor,
    minutes: (km * config.road_factor / config.avg_speed_kmh) * 60,
  };
}

// Une commande « batchable » pour le moteur :
// { id, pickup:{lat,lng}|null, dropoff:{lat,lng}|null,
//   picked_up:boolean, picked_up_at:ms|null, ready_at:ms|null,
//   deadline_at:ms|null, size_units, temperature_class }
// ready_at = heure où le commerce aura fini la préparation ;
// deadline_at = échéance maximale de livraison.

function* permutations(items) {
  if (items.length <= 1) {
    yield items;
    return;
  }
  for (let i = 0; i < items.length; i++) {
    const rest = [...items.slice(0, i), ...items.slice(i + 1)];
    for (const tail of permutations(rest)) yield [items[i], ...tail];
  }
}

/// Planifie l'ordre optimal des étapes restantes d'un livreur :
/// ramassages (sauf commandes déjà récupérées) et livraisons,
/// ramassage toujours avant sa livraison. Recherche exhaustive
/// des permutations (max 4 commandes = 8 étapes, borné par la
/// configuration max_orders <= 4 (plafond absolu finance v1.0) ; au-delà de 5 commandes on
/// retombe sur un glouton plus proche voisin pour rester rapide).
/// Objectif : minimiser la somme des heures de livraison +
/// pénalité forte par minute de dépassement d'échéance.
/// Renvoie null si une coordonnée nécessaire manque.
export function planRoute({ start, now, orders, config }) {
  if (!validPoint(start)) return null;
  const stops = [];
  for (const order of orders) {
    if (!validPoint(order.dropoff)) return null;
    if (!order.picked_up) {
      if (!validPoint(order.pickup)) return null;
      stops.push({ type: 'pickup', order_id: order.id, point: order.pickup, order });
    }
    stops.push({ type: 'dropoff', order_id: order.id, point: order.dropoff, order });
  }
  if (stops.length === 0) {
    return { steps: [], deliveries: {}, total_km: 0, total_minutes: 0, finish_at: now };
  }

  const evaluate = (sequence) => {
    let time = now;
    let at = start;
    let totalKm = 0;
    const steps = [];
    const deliveries = {};
    const pickups = {};
    for (const stop of sequence) {
      const leg = travelMinutes(at, stop.point, config);
      if (!leg) return null;
      time += leg.minutes * 60000;
      totalKm += leg.km;
      // Attente de préparation au ramassage.
      if (stop.type === 'pickup' && stop.order.ready_at && time < stop.order.ready_at) {
        time = stop.order.ready_at;
      }
      const service = stop.type === 'pickup'
        ? config.pickup_service_minutes
        : config.dropoff_service_minutes;
      const eta = time;
      time += service * 60000;
      steps.push({
        type: stop.type,
        order_id: stop.order_id,
        lat: Number(stop.point.lat),
        lng: Number(stop.point.lng),
        eta_at: new Date(eta).toISOString(),
        leg_km: Math.round(leg.km * 100) / 100,
        leg_minutes: Math.round(leg.minutes * 10) / 10,
      });
      if (stop.type === 'pickup') pickups[stop.order_id] = eta;
      else deliveries[stop.order_id] = eta;
      at = stop.point;
    }
    let cost = 0;
    for (const order of orders) {
      const eta = deliveries[order.id];
      cost += (eta - now) / 60000;
      if (order.deadline_at && eta > order.deadline_at) {
        cost += 10 * ((eta - order.deadline_at) / 60000);
      }
    }
    return {
      steps,
      deliveries,
      pickups,
      total_km: Math.round(totalKm * 100) / 100,
      total_minutes: Math.round(((time - now) / 60000) * 10) / 10,
      finish_at: time,
      cost,
    };
  };

  const respectsPrecedence = (sequence) => {
    const seenPickup = new Set(
      orders.filter((o) => o.picked_up).map((o) => o.id),
    );
    for (const stop of sequence) {
      if (stop.type === 'pickup') seenPickup.add(stop.order_id);
      else if (!seenPickup.has(stop.order_id)) return false;
    }
    return true;
  };

  let best = null;
  if (orders.length <= 5) {
    for (const sequence of permutations(stops)) {
      if (!respectsPrecedence(sequence)) continue;
      const plan = evaluate(sequence);
      if (plan && (!best || plan.cost < best.cost)) best = plan;
    }
  } else {
    // Glouton plus proche voisin (respecte la précédence) :
    // seulement si l'admin monte max_orders au-delà de 5.
    const remaining = [...stops];
    const sequence = [];
    let at = start;
    const picked = new Set(orders.filter((o) => o.picked_up).map((o) => o.id));
    while (remaining.length) {
      let bestIdx = -1;
      let bestKm = Infinity;
      remaining.forEach((stop, idx) => {
        if (stop.type === 'dropoff' && !picked.has(stop.order_id)) return;
        const leg = travelMinutes(at, stop.point, config);
        if (leg && leg.km < bestKm) { bestKm = leg.km; bestIdx = idx; }
      });
      if (bestIdx < 0) return null;
      const [stop] = remaining.splice(bestIdx, 1);
      if (stop.type === 'pickup') picked.add(stop.order_id);
      sequence.push(stop);
      at = stop.point;
    }
    best = evaluate(sequence);
  }
  if (!best) return null;
  const { cost, ...plan } = best;
  return plan;
}

/// Évalue l'ajout d'une commande candidate à un livreur déjà
/// chargé (ou libre) : retard supplémentaire de CHAQUE commande
/// existante (nouvelle ETA − ETA sans la candidate), contraintes
/// du mode (nombre max, retard max), capacité véhicule, délais
/// maximaux et conservation des aliments. Renvoie toujours un
/// verdict explicite avec raisons — jamais d'attribution muette.
export function evaluateCandidate({
  courier, activeOrders, candidate, config, mode, now,
}) {
  const limits = config.modes[mode];
  const reasons = [];
  const all = [...activeOrders, candidate];

  if (all.length > limits.max_orders) reasons.push('max_orders_reached');
  const capacity = vehicleCapacity(courier.vehicle_type, config);
  const load = all.reduce((sum, o) => sum + (Number(o.size_units) || 1), 0);
  if (load > capacity) reasons.push('vehicle_capacity_exceeded');
  if (!validPoint(courier.position)) reasons.push('courier_position_unknown');
  if (!validPoint(candidate.pickup) || !validPoint(candidate.dropoff)) {
    reasons.push('order_coordinates_missing');
  }
  if (reasons.length) {
    return { feasible: false, reasons, mode, capacity, load };
  }

  const baseline = activeOrders.length
    ? planRoute({ start: courier.position, now, orders: activeOrders, config })
    : { deliveries: {}, total_km: 0, total_minutes: 0, steps: [] };
  const plan = planRoute({ start: courier.position, now, orders: all, config });
  if (!baseline || !plan) {
    return { feasible: false, reasons: ['route_unplannable'], mode, capacity, load };
  }

  const addedDelays = {};
  let maxAddedDelay = 0;
  for (const order of activeOrders) {
    const delay = (plan.deliveries[order.id] - baseline.deliveries[order.id]) / 60000;
    addedDelays[order.id] = Math.round(delay * 10) / 10;
    if (delay > maxAddedDelay) maxAddedDelay = delay;
  }
  if (maxAddedDelay > limits.max_added_delay_minutes) {
    reasons.push('added_delay_exceeded');
  }

  for (const order of all) {
    const eta = plan.deliveries[order.id];
    if (order.deadline_at && eta > order.deadline_at) {
      reasons.push(`delivery_deadline_exceeded:${order.id}`);
    }
    const foodLimit = config.food_max_minutes[order.temperature_class] ??
      config.food_max_minutes.ambient;
    const pickupAt = order.picked_up
      ? (order.picked_up_at ?? now)
      : plan.pickups[order.id];
    if (pickupAt != null && (eta - pickupAt) / 60000 > foodLimit) {
      reasons.push(`food_conservation_exceeded:${order.id}`);
    }
  }

  // Détour : km supplémentaires vs itinéraire sans la candidate.
  // Un détour faible = commande « sur le même trajet » (privilégiée
  // par le score).
  const detourKm = Math.round((plan.total_km - baseline.total_km) * 100) / 100;
  const directKm = travelMinutes(candidate.pickup, candidate.dropoff, config)?.km ?? 0;
  const sameRouteRatio = directKm > 0
    ? Math.round((detourKm / directKm) * 100) / 100
    : null;

  const totalAddedDelay = Object.values(addedDelays)
    .reduce((sum, d) => sum + Math.max(0, d), 0);
  // Score bas = meilleur : retard imposé d'abord, détour ensuite,
  // charge actuelle en départage.
  const score = Math.round(
    (totalAddedDelay * 2 + detourKm + activeOrders.length) * 100,
  ) / 100;

  return {
    feasible: reasons.length === 0,
    reasons,
    mode,
    capacity,
    load,
    plan,
    baseline_total_km: baseline.total_km,
    detour_km: detourKm,
    same_route_ratio: sameRouteRatio,
    added_delays_minutes: addedDelays,
    max_added_delay_minutes: Math.round(maxAddedDelay * 10) / 10,
    candidate_eta_at: new Date(plan.deliveries[candidate.id]).toISOString(),
    score,
  };
}

/// Classe les livreurs pour une commande : seuls les faisables,
/// meilleur score d'abord (même trajet et faible retard gagnent).
export function rankCouriers({ couriers, candidate, config, mode, now }) {
  return couriers
    .map((courier) => ({
      courier,
      evaluation: evaluateCandidate({
        courier,
        activeOrders: courier.active_orders || [],
        candidate,
        config,
        mode,
        now,
      }),
    }))
    .filter((entry) => entry.evaluation.feasible)
    .sort((a, b) => a.evaluation.score - b.evaluation.score);
}

/// ETA d'attente honnête quand aucune attribution n'est possible :
/// base + file, recalculée à chaque cycle (jamais figée).
export function waitingEtaAt({ now, queuePosition, config }) {
  const minutes = config.waiting_base_minutes +
    Math.max(0, queuePosition) * config.waiting_per_order_minutes;
  return new Date(now + minutes * 60000).toISOString();
}
