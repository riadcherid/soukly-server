// Tests Smart Batching phase 1 (demande Riad 2026-12-28) :
// moteur pur (retard, modes, capacité, ordre optimal, même
// trajet, conservation) + intégration HTTP si
// SOUKLY_TEST_DATABASE_URL pointe sur une base Postgres JETABLE.
import test from 'node:test';
import assert from 'node:assert/strict';

process.env.JWT_SECRET =
  process.env.JWT_SECRET || 'test-secret-batching-local-only-0123456789';
process.env.ADMIN_TOKEN = process.env.ADMIN_TOKEN || 'test-admin-token-batching';
if (process.env.SOUKLY_TEST_DATABASE_URL) {
  process.env.DATABASE_URL = process.env.SOUKLY_TEST_DATABASE_URL;
}

const {
  chooseBatchingMode,
  evaluateCandidate,
  normalizeBatchingConfig,
  planRoute,
  rankCouriers,
  vehicleCapacity,
} = await import('../src/batching-engine.js');

const NOW = Date.parse('2026-12-28T17:00:00Z');
const config = normalizeBatchingConfig({ enabled: true });
const courierAt = (lat, lng, vehicle_type = 'auto') => ({
  id: 1, vehicle_type, position: { lat, lng },
});
const order = (id, pickup, dropoff, extra = {}) => ({
  id, pickup, dropoff, picked_up: false, picked_up_at: null,
  ready_at: null, deadline_at: NOW + 60 * 60000,
  size_units: 1, temperature_class: 'ambient', ...extra,
});

// Trajet vers l'est à Montréal.
const START = { lat: 45.500, lng: -73.570 };
const SHOP_A = { lat: 45.505, lng: -73.565 };
const CLIENT_A = { lat: 45.510, lng: -73.560 };
const SHOP_B = { lat: 45.508, lng: -73.562 };
const CLIENT_B = { lat: 45.515, lng: -73.555 };
const SHOP_FAR = { lat: 45.470, lng: -73.640 };
const CLIENT_FAR = { lat: 45.460, lng: -73.660 };

test('batching config : défauts Riad et bornes', () => {
  const c = normalizeBatchingConfig(null);
  assert.equal(c.enabled, false);
  assert.deepEqual(c.modes.normal, { max_orders: 2, max_added_delay_minutes: 5 });
  assert.deepEqual(c.modes.high, { max_orders: 3, max_added_delay_minutes: 10 });
  assert.deepEqual(c.modes.shortage, { max_orders: 4, max_added_delay_minutes: 15 });
  const wild = normalizeBatchingConfig({
    enabled: true, mode: 'nimporte',
    modes: { normal: { max_orders: 99, max_added_delay_minutes: -3 } },
    avg_speed_kmh: 500,
  });
  assert.equal(wild.mode, 'auto');
  assert.equal(wild.modes.normal.max_orders, 4); // plafond absolu finance v1.0
  assert.equal(wild.modes.normal.max_added_delay_minutes, 0);
  assert.equal(wild.avg_speed_kmh, 80);
});

test('batching modes automatiques selon livreurs/commandes', () => {
  assert.equal(chooseBatchingMode({ availableCouriers: 5, pendingOrders: 0, config }), 'normal');
  assert.equal(chooseBatchingMode({ availableCouriers: 5, pendingOrders: 5, config }), 'normal');
  assert.equal(chooseBatchingMode({ availableCouriers: 2, pendingOrders: 3, config }), 'high');
  assert.equal(chooseBatchingMode({ availableCouriers: 2, pendingOrders: 4, config }), 'shortage');
  assert.equal(chooseBatchingMode({ availableCouriers: 0, pendingOrders: 1, config }), 'shortage');
  const forced = normalizeBatchingConfig({ enabled: true, mode: 'normal' });
  assert.equal(chooseBatchingMode({ availableCouriers: 0, pendingOrders: 9, config: forced }), 'normal');
});

test('batching ordre optimal : ramassage avant livraison, étapes ordonnées', () => {
  const plan = planRoute({
    start: START, now: NOW, config,
    orders: [order(1, SHOP_A, CLIENT_A), order(2, SHOP_B, CLIENT_B)],
  });
  assert.ok(plan);
  assert.equal(plan.steps.length, 4);
  const idx = (type, id) => plan.steps.findIndex((s) => s.type === type && s.order_id === id);
  assert.ok(idx('pickup', 1) < idx('dropoff', 1));
  assert.ok(idx('pickup', 2) < idx('dropoff', 2));
  // Même trajet vers l'est : les deux ramassages avant les livraisons lointaines.
  assert.ok(plan.deliveries[1] <= plan.deliveries[2]);
  assert.ok(plan.total_km > 0);
  // Commande déjà récupérée : pas d'étape ramassage.
  const picked = planRoute({
    start: START, now: NOW, config,
    orders: [order(1, SHOP_A, CLIENT_A, { picked_up: true, picked_up_at: NOW })],
  });
  assert.deepEqual(picked.steps.map((s) => s.type), ['dropoff']);
  // Coordonnées absentes : aucun plan inventé.
  assert.equal(planRoute({
    start: START, now: NOW, config,
    orders: [order(1, null, CLIENT_A)],
  }), null);
});

test('batching retard supplémentaire : même trajet accepté, détour refusé en Normal', () => {
  const active = [order(1, SHOP_A, CLIENT_A)];
  const sameRoute = evaluateCandidate({
    courier: courierAt(START.lat, START.lng),
    activeOrders: active,
    candidate: order(2, SHOP_B, CLIENT_B),
    config, mode: 'normal', now: NOW,
  });
  assert.equal(sameRoute.feasible, true, JSON.stringify(sameRoute.reasons));
  assert.ok(sameRoute.max_added_delay_minutes <= 5);
  assert.ok(sameRoute.added_delays_minutes[1] != null);

  const detour = evaluateCandidate({
    courier: courierAt(START.lat, START.lng),
    activeOrders: active,
    // Détour opposé avec échéance serrée : impossible sans
    // retarder la commande existante au-delà de 5 min ou rater
    // l'échéance de la candidate.
    candidate: order(3, SHOP_FAR, CLIENT_FAR, { deadline_at: NOW + 30 * 60000 }),
    config, mode: 'normal', now: NOW,
  });
  assert.equal(detour.feasible, false);
  assert.ok(
    detour.reasons.includes('added_delay_exceeded') ||
    detour.reasons.some((r) => r.startsWith('delivery_deadline_exceeded')),
    JSON.stringify(detour.reasons),
  );
});

test('batching limites du mode et capacité véhicule', () => {
  const two = [order(1, SHOP_A, CLIENT_A), order(2, SHOP_B, CLIENT_B)];
  const third = evaluateCandidate({
    courier: courierAt(START.lat, START.lng),
    activeOrders: two,
    candidate: order(3, SHOP_B, CLIENT_B),
    config, mode: 'normal', now: NOW,
  });
  assert.equal(third.feasible, false);
  assert.ok(third.reasons.includes('max_orders_reached'));
  // Forte demande autorise 3 commandes.
  const thirdHigh = evaluateCandidate({
    courier: courierAt(START.lat, START.lng),
    activeOrders: two,
    candidate: order(3, SHOP_B, CLIENT_B),
    config, mode: 'high', now: NOW,
  });
  assert.ok(!thirdHigh.reasons.includes('max_orders_reached'));
  // Vélo capacité 2 : une commande de 3 unités ne rentre pas.
  assert.equal(vehicleCapacity('velo', config), 2);
  const big = evaluateCandidate({
    courier: courierAt(START.lat, START.lng, 'velo'),
    activeOrders: [],
    candidate: order(4, SHOP_A, CLIENT_A, { size_units: 3 }),
    config, mode: 'shortage', now: NOW,
  });
  assert.equal(big.feasible, false);
  assert.ok(big.reasons.includes('vehicle_capacity_exceeded'));
});

test('batching conservation des aliments et échéance', () => {
  // Plat chaud récupéré il y a 40 min, livraison lointaine :
  // limite chaude 45 min dépassée même en pénurie.
  const hot = evaluateCandidate({
    courier: courierAt(START.lat, START.lng),
    activeOrders: [order(1, SHOP_A, CLIENT_FAR, {
      picked_up: true, picked_up_at: NOW - 40 * 60000,
      temperature_class: 'hot', deadline_at: NOW + 120 * 60000,
    })],
    candidate: order(2, SHOP_B, CLIENT_B, { deadline_at: NOW + 120 * 60000 }),
    config, mode: 'shortage', now: NOW,
  });
  assert.equal(hot.feasible, false);
  assert.ok(hot.reasons.some((r) => r.startsWith('food_conservation_exceeded')));
  // Échéance courte impossible.
  const late = evaluateCandidate({
    courier: courierAt(START.lat, START.lng),
    activeOrders: [],
    candidate: order(5, SHOP_FAR, CLIENT_FAR, { deadline_at: NOW + 5 * 60000 }),
    config, mode: 'shortage', now: NOW,
  });
  assert.equal(late.feasible, false);
  assert.ok(late.reasons.some((r) => r.startsWith('delivery_deadline_exceeded')));
});

test('batching classement : livreur sur le trajet devant livreur éloigné', () => {
  const candidate = order(9, SHOP_B, CLIENT_B);
  const ranked = rankCouriers({
    couriers: [
      { ...courierAt(45.470, -73.640), id: 2, active_orders: [] },
      { ...courierAt(START.lat, START.lng), id: 1, active_orders: [order(1, SHOP_A, CLIENT_A)] },
      { id: 3, vehicle_type: 'auto', position: null, active_orders: [] },
    ],
    candidate, config, mode: 'normal', now: NOW,
  });
  assert.equal(ranked[0].courier.id, 1);
  assert.ok(ranked.every((r) => r.courier.id !== 3));
});

// --- Intégration HTTP (base jetable seulement) ---
const integration = Boolean(process.env.SOUKLY_TEST_DATABASE_URL);

test('batching intégration : offre, acceptation, concurrence, permissions, admin', {
  skip: !integration && 'SOUKLY_TEST_DATABASE_URL non défini',
}, async () => {
  const express = (await import('express')).default;
  const { initSchema, all, get, run, close } = await import('../src/db.js');
  const { batchingRouter, adminBatchingRouter, runBatchingCycle } =
    await import('../src/batching.js');
  const { signCourierToken } = await import('../src/courier.js');
  const { signToken } = await import('../src/auth.js');

  await initSchema();
  await run(`TRUNCATE batching_assignments, batching_offers,
    courier_live_positions, courier_positions, order_items, orders,
    couriers, customers, merchants, settings RESTART IDENTITY CASCADE`);

  const nowIso = new Date().toISOString();
  const merchant = (await run(
    `INSERT INTO merchants (name, type, address, city, phone, email,
       password_hash, status, latitude, longitude, prep_time_minutes,
       created_at, updated_at)
     VALUES ('Marché Test', 'marche', '1 rue A', 'Montréal', '5145550100',
       'marche@test.ca', 'x', 'approuve', $1, $2, 10, $3, $3) RETURNING *`,
    SHOP_A.lat, SHOP_A.lng, nowIso,
  )).rows[0];
  const mkCustomer = async (name, phone, email) => (await run(
    `INSERT INTO customers (name, phone, email, password_hash, created_at,
       email_verified_at, phone_verified_at, account_status)
     VALUES ($1, $2, $3, 'x', $4, $4, $4, 'active') RETURNING *`,
    name, phone, email, nowIso,
  )).rows[0];
  const customer1 = await mkCustomer('Cliente Un', '5145550111', 'un@test.ca');
  const customer2 = await mkCustomer('Cliente Deux', '5145550122', 'deux@test.ca');
  const mkCourier = async (username) => (await run(
    `INSERT INTO couriers (username, name, password_hash, created_at, status,
       email_verified_at, phone_verified_at, vehicle_type, batching_available)
     VALUES ($1, $1, 'x', $2, 'approuve', $2, $2, 'auto', TRUE) RETURNING *`,
    username, nowIso,
  )).rows[0];
  const courier1 = await mkCourier('livreur-un');
  const courier2 = await mkCourier('livreur-deux');
  for (const c of [courier1, courier2]) {
    await run(
      `INSERT INTO courier_live_positions (courier_id, lat, lng, updated_at)
       VALUES ($1, $2, $3, $4)`,
      c.id, START.lat, START.lng, nowIso,
    );
  }
  let orderSeq = 100000;
  const mkOrder = async (customer, dropoff, status, courierId = null) => (await run(
    `INSERT INTO orders (customer_id, merchant_id, mode, status, address,
       city, postal_code, phone, delivery_fee_cents, tip_cents, total_cents,
       courier_id, courier_requested_at, pickup_latitude, pickup_longitude,
       delivery_latitude, delivery_longitude, accepted_at,
       delivery_code, handover_code, created_at, updated_at)
     VALUES ($1, $2, 'livraison', $3, '100 rue Cliente', 'Montréal',
       'H2X 1Y6', '5145550111', 499, 200, 3000, $4, $5, $6, $7, $8, $9,
       $5, $10, $11, $5, $5) RETURNING *`,
    customer.id, merchant.id, status, courierId, nowIso,
    SHOP_A.lat, SHOP_A.lng, dropoff.lat, dropoff.lng,
    String(orderSeq), String(1000 + (orderSeq++ % 9000)),
  )).rows[0];

  const app = express();
  app.use(express.json());
  app.use('/api', batchingRouter);
  app.use('/api/admin', adminBatchingRouter);
  const server = app.listen(0);
  const base = `http://127.0.0.1:${server.address().port}`;
  const call = async (method, path, token, body) => {
    const res = await fetch(`${base}${path}`, {
      method,
      headers: {
        'Content-Type': 'application/json',
        ...(token ? { Authorization: `Bearer ${token}` } : {}),
      },
      body: body ? JSON.stringify(body) : undefined,
    });
    return { status: res.status, json: await res.json().catch(() => ({})) };
  };
  const adminToken = process.env.ADMIN_TOKEN;
  const token1 = signCourierToken(courier1);
  const token2 = signCourierToken(courier2);

  try {
    // Désactivé par défaut : aucun cycle, comportement inchangé.
    const pending1 = await mkOrder(customer1, CLIENT_B, 'prete');
    let cycle = await runBatchingCycle();
    assert.equal(cycle.enabled, false);
    assert.equal((await all('SELECT * FROM batching_offers')).length, 0);

    // Permissions admin : sans jeton refusé, jeton historique OK.
    assert.equal((await call('GET', '/api/admin/batching')).status, 401);
    let res = await call('PATCH', '/api/admin/batching/config', adminToken, {
      enabled: true, pickup_service_minutes: 2, dropoff_service_minutes: 2,
    });
    assert.equal(res.status, 200);
    assert.equal(res.json.config.enabled, true);
    assert.equal(res.json.config.modes.normal.max_orders, 2);

    // Cycle : offre proposée à UN livreur, ETA posée (l'activation
    // admin relance déjà un cycle en arrière-plan).
    cycle = await runBatchingCycle();
    let offers = await all('SELECT * FROM batching_offers WHERE status = $1', 'proposed');
    for (let i = 0; i < 50 && offers.length === 0; i++) {
      await new Promise((r) => setTimeout(r, 100));
      offers = await all('SELECT * FROM batching_offers WHERE status = $1', 'proposed');
    }
    assert.equal(offers.length, 1);
    const offer = offers[0];
    const winnerToken = offer.courier_id === courier1.id ? token1 : token2;
    const loserToken = offer.courier_id === courier1.id ? token2 : token1;
    const etaRow = await get('SELECT estimated_delivery_at FROM orders WHERE id = $1', pending1.id);
    assert.ok(etaRow.estimated_delivery_at);

    // Vue livreur : offre sans PII client, revenu affiché.
    res = await call('GET', '/api/courier/batching', winnerToken);
    assert.equal(res.status, 200);
    assert.equal(res.json.offers.length, 1);
    assert.equal(res.json.offers[0].earnings_cents, 699);
    assert.equal(res.json.offers[0].order.address, null);
    assert.equal(res.json.offers[0].order.phone, null);
    assert.equal(res.json.offers[0].order.customer_name, null);

    // L'autre livreur ne peut pas accepter l'offre d'autrui.
    res = await call('POST', `/api/courier/batching/offers/${offer.id}/accept`, loserToken);
    assert.equal(res.status, 404);

    // Double acceptation concurrente du même livreur : une seule gagne.
    const [a, b] = await Promise.all([
      call('POST', `/api/courier/batching/offers/${offer.id}/accept`, winnerToken),
      call('POST', `/api/courier/batching/offers/${offer.id}/accept`, winnerToken),
    ]);
    assert.deepEqual([a.status, b.status].sort(), [200, 409]);
    const assigned = await get('SELECT courier_id FROM orders WHERE id = $1', pending1.id);
    assert.equal(assigned.courier_id, offer.courier_id);
    assert.equal((await all('SELECT * FROM batching_assignments')).length, 1);

    // ETA client : propriétaire seulement, aucune PII d'autrui.
    res = await call('GET', `/api/orders/${pending1.id}/eta`, signToken(customer1));
    assert.equal(res.status, 200);
    assert.ok(res.json.estimated_delivery_at);
    res = await call('GET', `/api/orders/${pending1.id}/eta`, signToken(customer2));
    assert.equal(res.status, 404);
    // Jeton client sur route livreur refusé, et inversement.
    assert.equal((await call('GET', '/api/courier/batching', signToken(customer1))).status, 401);

    // Refus puis réoffre à l'autre livreur.
    const pending2 = await mkOrder(customer2, CLIENT_A, 'prete');
    cycle = await runBatchingCycle();
    assert.ok(cycle.offers_created >= 0);
    const offer2 = (await all(
      'SELECT * FROM batching_offers WHERE status = $1 AND order_id = $2',
      'proposed', pending2.id,
    ))[0];
    const refuserToken = offer2.courier_id === courier1.id ? token1 : token2;
    res = await call('POST', `/api/courier/batching/offers/${offer2.id}/refuse`, refuserToken, { reason: 'test' });
    assert.equal(res.status, 200);
    // Le hook relance un cycle en arrière-plan : attendre la réoffre.
    let reoffer = null;
    for (let i = 0; i < 50 && !reoffer; i++) {
      await new Promise((r) => setTimeout(r, 100));
      reoffer = (await all(
        'SELECT * FROM batching_offers WHERE status = $1 AND order_id = $2',
        'proposed', pending2.id,
      ))[0] || null;
    }
    assert.ok(reoffer, 'réoffre après refus');
    assert.notEqual(reoffer.courier_id, offer2.courier_id);

    // Attribution manuelle admin avec contrôle des contraintes :
    // livreur déjà à 2 commandes en mode Normal forcé = refus,
    // force explicite = accepté et journalisé.
    await call('PATCH', '/api/admin/batching/config', adminToken, { mode: 'normal' });
    const busy = offer.courier_id;
    await mkOrder(customer1, CLIENT_A, 'prete', busy);
    const pending3 = await mkOrder(customer2, CLIENT_B, 'prete');
    res = await call('POST', '/api/admin/batching/assign', adminToken, {
      order_id: pending3.id, courier_id: busy,
    });
    assert.equal(res.status, 409);
    assert.ok(res.json.reasons.includes('max_orders_reached'));
    res = await call('POST', '/api/admin/batching/assign', adminToken, {
      order_id: pending3.id, courier_id: busy, force: true,
    });
    assert.equal(res.status, 200);
    assert.equal(res.json.forced, true);

    // Vue admin complète : config, mode, stats, carte sans PII client.
    res = await call('GET', '/api/admin/batching', adminToken);
    assert.equal(res.status, 200);
    assert.equal(res.json.config.enabled, true);
    assert.ok(res.json.stats.assignments_total >= 2);
    assert.ok(res.json.map.couriers.length >= 2);
    assert.ok(!JSON.stringify(res.json.map).includes('5145550111'));
    assert.ok(!JSON.stringify(res.json.map).includes('100 rue Cliente'));

    // Position vivante : itinéraire recalculé pour le livreur chargé.
    res = await call('POST', '/api/courier/position', winnerToken, {
      lat: 45.506, lng: -73.564,
    });
    assert.equal(res.status, 200);
    assert.ok(res.json.steps.length >= 2);
  } finally {
    server.close();
    await close();
  }
});
