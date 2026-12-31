// Tests d'attaque/régression B02 + B04 (audit ChatGPT
// 2026-12-28) : transitions concurrentes (une gagne, l'autre
// 409), commandes closes figées, poids/manquant/réintégration/
// remplacement aux totaux exacts depuis les snapshots (pas le
// catalogue courant), ligne manuelle incluse et protégée,
// cueillette terminée par le commerce, paiement jamais « payé »
// sans encaissement journalisé, readiness sans secrets.
// Intégration seulement si SOUKLY_TEST_DATABASE_URL pointe sur
// une base Postgres JETABLE (jamais la production).
import test from 'node:test';
import assert from 'node:assert/strict';

process.env.JWT_SECRET =
  process.env.JWT_SECRET || 'test-secret-b02-local-only-0123456789';
process.env.ADMIN_TOKEN =
  process.env.ADMIN_TOKEN || 'test-admin-token-b02';
if (process.env.SOUKLY_TEST_DATABASE_URL) {
  process.env.DATABASE_URL = process.env.SOUKLY_TEST_DATABASE_URL;
}

const {
  canTransitionOrder,
  isClosedOrderStatus,
  paymentStatusFor,
  validateAmountCollected,
  validateMerchantOrderTransition,
} = await import('../src/orders.js');
const { checkReadiness, mediaStorageConfig } = await import('../src/ops.js');
const { DEFAULT_PRICING_PARAMS } = await import('../src/finance-core.js');

test('B02 machine à états commune et commandes closes', () => {
  assert.equal(canTransitionOrder('recue', 'en_preparation'), true);
  assert.equal(canTransitionOrder('en_preparation', 'prete'), true);
  assert.equal(canTransitionOrder('prete', 'en_livraison'), true);
  assert.equal(canTransitionOrder('en_livraison', 'terminee'), true);
  assert.equal(canTransitionOrder('prete', 'terminee'), true); // cueillette
  assert.equal(canTransitionOrder('terminee', 'annulee'), false);
  assert.equal(canTransitionOrder('annulee', 'en_preparation'), false);
  assert.equal(isClosedOrderStatus('terminee'), true);
  assert.equal(isClosedOrderStatus('annulee'), true);
  assert.equal(isClosedOrderStatus('prete'), false);
});

test('B02 commerce : terminee réservée à la cueillette prête', () => {
  assert.equal(validateMerchantOrderTransition(
    'prete', { status: 'terminee' }, { mode: 'cueillette' }).ok, true);
  assert.equal(validateMerchantOrderTransition(
    'prete', { status: 'terminee' }, { mode: 'livraison' }).error,
  'transition_invalid');
  assert.equal(validateMerchantOrderTransition(
    'en_preparation', { status: 'terminee' }, { mode: 'cueillette' }).error,
  'transition_invalid');
});

test('B02 paiement : jamais payé sans encaissement', () => {
  assert.equal(paymentStatusFor(0, 3836), 'pending');
  assert.equal(paymentStatusFor(1000, 3836), 'partial');
  assert.equal(paymentStatusFor(3836, 3836), 'collected');
  assert.equal(validateAmountCollected({}).amount_collected_cents, null);
  assert.equal(validateAmountCollected(
    { amount_collected_cents: -5 }).error, 'amount_collected_invalid');
  assert.equal(validateAmountCollected(
    { amount_collected_cents: 12.5 }).error, 'amount_collected_invalid');
});

test('B04 readiness : SELECT 1, état minimal sans secrets', async () => {
  const ok = await checkReadiness({
    query: async () => ({ '?column?': 1 }),
    mediaDir: '/tmp', env: {},
  });
  assert.equal(ok.status, 200);
  assert.equal(ok.body.checks.database, 'ok');
  assert.equal(ok.body.checks.sms, 'not_configured');
  assert.equal(ok.body.checks.media_persistent, false);
  assert.equal(JSON.stringify(ok.body).includes('postgres://'), false);

  const down = await checkReadiness({
    query: async () => { throw new Error('connexion refusée'); },
    mediaDir: '/tmp', env: {},
  });
  assert.equal(down.status, 503);
  assert.equal(down.body.ok, false);
  assert.equal(down.body.checks.database, 'error');
});

test('B04 stockage médias configurable, persistance jamais devinée', () => {
  const def = mediaStorageConfig({});
  assert.equal(def.provider, 'local');
  assert.equal(def.persistent, false);
  assert.ok(def.dir.endsWith('data/uploads'));
  const mounted = mediaStorageConfig({
    MEDIA_STORAGE_DIR: '/mnt/disque-render',
    MEDIA_STORAGE_PERSISTENT: 'true',
  });
  assert.equal(mounted.dir, '/mnt/disque-render');
  assert.equal(mounted.persistent, true);
});

test('SAV-01 validation ticket', async () => {
  const { validateSupportTicket } = await import('../src/support.js');
  assert.equal(validateSupportTicket({
    category: 'livraison', subject: 'Retard',
    message: 'Ma commande est en retard de 30 minutes.',
  }).fields.category, 'livraison');
  assert.equal(validateSupportTicket({
    category: 'inconnue', subject: 'Retard',
    message: 'Ma commande est en retard de 30 minutes.',
  }).error, 'category_invalid');
  assert.equal(validateSupportTicket({
    category: 'livraison', subject: 'x', message: 'court',
  }).error, 'subject_invalid');
});

const integration = Boolean(process.env.SOUKLY_TEST_DATABASE_URL);
test('intégration B02/B04 HTTP + base jetable',
  { skip: !integration && 'SOUKLY_TEST_DATABASE_URL non défini' },
  async () => {
    const express = (await import('express')).default;
    const bcrypt = (await import('bcryptjs')).default;
    const jwt = (await import('jsonwebtoken')).default;
    const { initSchema, run, get, all } = await import('../src/db.js');
    const { ordersRouter } = await import('../src/orders.js');
    const { courierRouter } = await import('../src/courier.js');
    const { supportRouter, adminSupportRouter } =
      await import('../src/support.js');
    const { signToken } = await import('../src/auth.js');
    const { JWT_SECRET } = await import('../src/security.js');

    await initSchema();
    await initSchema(); // migrations idempotentes rejouées
    const suffix = Date.now();
    const now = new Date().toISOString();
    const hash = bcrypt.hashSync('mot-de-passe-test-12', 10);
    let codeSeq = 0;
    const nextCodes = () => {
      codeSeq += 1;
      return {
        delivery: String(700000 + ((suffix + codeSeq * 137) % 299999)),
        handover: String(1000 + ((suffix + codeSeq * 31) % 8999)),
      };
    };

    const merchant = (await run(
      `INSERT INTO merchants (name, type, types, address, city, postal_code,
         phone, email, password_hash, status, created_at, updated_at,
         email_verified_at, phone_verified_at, legal_name, neq,
         gst_number, qst_number, responsible_name, billing_email,
         bank_account_holder, bank_institution, bank_transit,
         bank_account_ciphertext, bank_account_last4, latitude, longitude)
       VALUES ('Commerce B02', 'marche', ARRAY['marche'], '1 rue Commerce',
         'Montréal', 'H2X 1Y6', '5145550101', $1, $2, 'approuve',
         $3, $3, $3, $3, 'Commerce inc', '1234567890', '123456789RT0001',
         '1234567890TQ0001', 'Contact', $1, 'Commerce', '001', '12345',
         'chiffre', '6789', 45.505, -73.565)
       RETURNING *`,
      `commerce-b02-${suffix}@test.ca`, hash, now,
    )).rows[0];
    const otherMerchant = (await run(
      `INSERT INTO merchants (name, type, types, address, city, postal_code,
         phone, email, password_hash, status, created_at, updated_at,
         email_verified_at, phone_verified_at)
       VALUES ('Autre B02', 'marche', ARRAY['marche'], '2 rue Autre',
         'Montréal', 'H2X 1Y6', '5145550102', $1, $2, 'approuve',
         $3, $3, $3, $3) RETURNING *`,
      `autre-b02-${suffix}@test.ca`, hash, now,
    )).rows[0];
    const customer = (await run(
      `INSERT INTO customers (name, phone, email, password_hash, created_at,
         email_verified_at, phone_verified_at, account_status)
       VALUES ('Cliente B02', $4, $1, $2, $3, $3, $3, 'active')
       RETURNING *`,
      `cliente-b02-${suffix}@test.ca`, hash, now,
      `514${String(suffix).slice(-7)}`,
    )).rows[0];
    const mkCourier = async (n) => (await run(
      `INSERT INTO couriers (username, name, email, phone, password_hash,
         status, created_at, email_verified_at, phone_verified_at)
       VALUES ($1, $2, $3, $5, $4, 'approuve', $6, $6, $6) RETURNING *`,
      `livreur-b02-${n}-${String(suffix).slice(-6)}`, `Livreur ${n}`,
      `livreur-b02-${n}-${suffix}@test.ca`, hash,
      `438${String(suffix + n).slice(-7)}`, now,
    )).rows[0];
    const courier1 = await mkCourier(1);
    const courier2 = await mkCourier(2);

    for (const [key, label] of [['boissons', 'Boissons'],
      ['viandes-halal', 'Viandes'], ['fruits', 'Fruits']]) {
      await run(
        `INSERT INTO categories (key, label, sort) VALUES ($1, $2, 1)
         ON CONFLICT (key) DO NOTHING`, key, label);
    }
    const basePid = 910000 + (suffix % 80000);
    const mkProduct = async (id, fields) => (await run(
      `INSERT INTO products (id, name, category_key, unit, price_cents,
         available, merchant_id, sold_by_weight, deposit_cents)
       VALUES ($1, $2, $3, 'piece', $4, TRUE, $5, $6, $7) RETURNING *`,
      id, fields.name, fields.category, fields.price,
      fields.merchantId, fields.byWeight || false, fields.deposit || 0,
    )).rows[0];
    // A taxable + consigne 10, B au poids, remplacement même
    // commerce (consigne 30), produit d'un autre commerce.
    const prodA = await mkProduct(basePid + 1, {
      name: 'Boisson A', category: 'boissons', price: 1000,
      merchantId: merchant.id, deposit: 10 });
    const prodB = await mkProduct(basePid + 2, {
      name: 'Viande B', category: 'viandes-halal', price: 2000,
      merchantId: merchant.id, byWeight: true });
    const prodR = await mkProduct(basePid + 3, {
      name: 'Remplacement R', category: 'boissons', price: 1200,
      merchantId: merchant.id, deposit: 30 });
    const prodOther = await mkProduct(basePid + 4, {
      name: 'Produit autre', category: 'boissons', price: 900,
      merchantId: otherMerchant.id });

    const snapshotFor = (subtotal, service, commission) => JSON.stringify({
      currency: 'CAD', mode: 'livraison',
      subtotal_products_cents: subtotal, commission_bps: 1500,
      commission_cents: commission, service_fee_cents: service,
      delivery_fee_cents: 299, tip_cents: 0, complement_cents: 200,
      courier_guaranteed_cents: 499,
      merchant_net_cents: subtotal - commission,
      platform_gross_cents: commission + service,
      customer_pre_tax_cents: subtotal + service + 299,
      distance_meters: 2000,
      distance_source: 'haversine_road_factor_estimate',
      distance_is_estimate: true, merchant_id: merchant.id,
      payment_method: 'cash', params: DEFAULT_PRICING_PARAMS,
    });

    const mkOrder = async ({
      status = 'en_preparation', mode = 'livraison', courierId = null,
      subtotal = 3000, service = 150, commission = 450, total = 3836,
      tps = 122, tvq = 245, deposit = 20, source = 'marketplace',
    } = {}) => {
      const codes = nextCodes();
      return (await run(
        `INSERT INTO orders (customer_id, merchant_id, mode, status,
           address, city, postal_code, country, phone,
           delivery_fee_cents, service_fee_cents, tip_cents,
           tps_cents, tvq_cents, deposit_cents, estimated_total_cents,
           total_cents, delivery_zone, delivery_code, handover_code,
           payment_method, commission_pct, commission_cents, courier_id,
           order_source, subtotal_products_cents, complement_cents,
           courier_guaranteed_cents, merchant_net_cents,
           platform_gross_cents, finance_snapshot, created_at, updated_at)
         VALUES ($1, $2, $3, $4, '123 rue Test', 'Montréal', 'H2X 1Y6',
           'Canada', '5145550100', 299, $5, 0, $6, $7, $8, $9, $9,
           'distance', $10, $11, 'cash', 15.00, $12, $13, $14, $15,
           200, 499, $16, $17, $18::jsonb, $19, $19) RETURNING *`,
        customer.id, merchant.id, mode, status, service, tps, tvq,
        deposit, total, codes.delivery, codes.handover, commission,
        courierId, source, subtotal, subtotal - commission,
        commission + service, snapshotFor(subtotal, service, commission),
        now,
      )).rows[0];
    };
    const addItemA = (orderId) => run(
      `INSERT INTO order_items (order_id, product_id, product_name,
         quantity, unit_price_cents, line_total_cents, status,
         snapshot_category_key, snapshot_sold_by_weight,
         snapshot_prepared, snapshot_tax_exempt, snapshot_deposit_cents,
         original_line_total_cents)
       VALUES ($1, $2, 'Boisson A', 2, 1000, 2000, 'a_collecter',
         'boissons', FALSE, FALSE, FALSE, 10, 2000) RETURNING *`,
      orderId, prodA.id).then((r) => r.rows[0]);
    const addItemB = (orderId) => run(
      `INSERT INTO order_items (order_id, product_id, product_name,
         quantity, weight_grams, unit_price_cents, line_total_cents,
         status, snapshot_category_key, snapshot_sold_by_weight,
         snapshot_prepared, snapshot_tax_exempt, snapshot_deposit_cents,
         original_line_total_cents)
       VALUES ($1, $2, 'Viande B', 1, 500, 2000, 1000, 'a_collecter',
         'viandes-halal', TRUE, FALSE, FALSE, 0, 1000) RETURNING *`,
      orderId, prodB.id).then((r) => r.rows[0]);

    const app = express();
    app.use(express.json());
    app.use('/api', ordersRouter);
    app.use('/api', courierRouter);
    app.use('/api', supportRouter);
    app.use('/api/admin', adminSupportRouter);
    const server = app.listen(0);
    const base = `http://127.0.0.1:${server.address().port}/api`;
    const call = async (method, path, body, token) => {
      const res = await fetch(base + path, {
        method,
        headers: {
          'Content-Type': 'application/json',
          ...(token ? { Authorization: `Bearer ${token}` } : {}),
        },
        body: body === undefined ? undefined : JSON.stringify(body),
      });
      return { status: res.status, data: await res.json() };
    };
    const adminToken = process.env.ADMIN_TOKEN;
    const merchantToken = jwt.sign(
      { merchant_id: merchant.id, role: 'merchant', sv: 0 },
      JWT_SECRET, { expiresIn: '1h' });
    const courierToken = (c) => jwt.sign(
      { courier_id: c.id, role: 'courier', sv: 0 },
      JWT_SECRET, { expiresIn: '1h' });

    try {
      // --- Totaux exacts : poids, manquant+remplacement,
      // réintégration, depuis les snapshots malgré un catalogue
      // modifié après la commande.
      const order = await mkOrder();
      const itemA = await addItemA(order.id);
      const itemB = await addItemB(order.id);
      await run(
        `UPDATE products SET category_key = 'fruits', price_cents = 9999,
           deposit_cents = 999 WHERE id = $1`, prodA.id);

      let res = await call('PATCH',
        `/orders/${order.id}/items/${itemB.id}/weight`,
        { weight_grams: 800 }, adminToken);
      assert.equal(res.status, 200, JSON.stringify(res.data));
      // Sous-total 3600, commission 540, service 180,
      // taxes 124/248, consigne snapshot 20.
      assert.equal(res.data.order.total_cents, 4471);
      assert.equal(res.data.order.commission_cents, 540);
      assert.equal(res.data.order.service_fee_cents, 180);
      assert.equal(res.data.order.tps_cents, 124);
      assert.equal(res.data.order.tvq_cents, 248);
      assert.equal(res.data.order.deposit_cents, 20);

      // Remplacement d'un autre commerce refusé.
      res = await call('PATCH',
        `/orders/${order.id}/items/${itemA.id}/status`,
        { status: 'manquant', replacement_product_id: prodOther.id },
        adminToken);
      assert.equal(res.status, 400);
      assert.equal(res.data.error, 'replacement_merchant_mismatch');

      res = await call('PATCH',
        `/orders/${order.id}/items/${itemA.id}/status`,
        { status: 'manquant', replacement_product_id: prodR.id,
          replacement_client_agreed: true }, adminToken);
      assert.equal(res.status, 200, JSON.stringify(res.data));
      // Sous-total 1600, commission 240, service 99 (minimum
      // v1.0, 5 % = 80), taxes 20/40 sur livraison+service,
      // consigne remplacement 30×2=60.
      assert.equal(res.data.order.total_cents, 2118);
      assert.equal(res.data.order.service_fee_cents, 99);
      assert.equal(res.data.order.commission_cents, 240);
      assert.equal(res.data.order.deposit_cents, 60);
      assert.equal(res.data.order.status, 'prete');

      // Réintégration : retour exact au total d'avant manquant.
      res = await call('PATCH',
        `/orders/${order.id}/items/${itemA.id}/status`,
        { status: 'collecte' }, adminToken);
      assert.equal(res.status, 200);
      assert.equal(res.data.order.total_cents, 4471);
      assert.equal(res.data.order.commission_cents, 540);
      assert.equal(res.data.order.deposit_cents, 20);
      const lineA = res.data.order.items.find((i) => i.id === itemA.id);
      assert.equal(lineA.line_total_cents, 2000);
      assert.equal(lineA.replacement_product_id, null);
      // Journal financier des ajustements équilibré.
      const ledger = await all(
        'SELECT * FROM finance_ledger WHERE order_id = $1', order.id);
      assert.equal(ledger.reduce((s, e) => s + e.amount_cents, 0), 0);
      assert.ok(ledger.length >= 6);

      // Tout manquant : commission/service à 0, livraison + taxes.
      const emptyOrder = await mkOrder({
        subtotal: 2000, service: 100, commission: 300,
        total: 2000 + 100 + 299 + 120 + 240 + 20, tps: 120, tvq: 240 });
      const emptyItem = await addItemA(emptyOrder.id);
      res = await call('PATCH',
        `/orders/${emptyOrder.id}/items/${emptyItem.id}/status`,
        { status: 'manquant' }, adminToken);
      assert.equal(res.status, 200, JSON.stringify(res.data));
      assert.equal(res.data.order.commission_cents, 0);
      assert.equal(res.data.order.service_fee_cents, 0);
      assert.equal(res.data.order.deposit_cents, 0);
      assert.equal(res.data.order.total_cents, 344); // 299 + 15 + 30

      // --- Concurrence : double acceptation (commerce). Une seule
      // gagne, l'autre 409. (Accepter PUIS annuler serait une
      // séquence valide : ce n'est pas une course perdue, le test
      // d'origine était instable selon l'entrelacement.)
      const raceOrder = await mkOrder({ status: 'recue' });
      await addItemA(raceOrder.id);
      const [acceptRes, cancelRes] = await Promise.all([
        call('PATCH', `/merchants/me/orders/${raceOrder.id}/status`,
          { status: 'en_preparation' }, merchantToken),
        call('PATCH', `/merchants/me/orders/${raceOrder.id}/status`,
          { status: 'en_preparation' }, merchantToken),
      ]);
      assert.deepEqual(
        [acceptRes.status, cancelRes.status].sort(), [200, 409]);

      // Concurrence : double annulation admin, une seule gagne.
      const startOrder = await mkOrder({
        status: 'prete', courierId: courier1.id });
      await addItemA(startOrder.id);
      const [startRes, adminCancelRes] = await Promise.all([
        call('PATCH', `/orders/${startOrder.id}/status`,
          { status: 'annulee' }, adminToken),
        call('PATCH', `/orders/${startOrder.id}/status`,
          { status: 'annulee' }, adminToken),
      ]);
      assert.deepEqual(
        [startRes.status, adminCancelRes.status].sort(), [200, 409]);

      // Concurrence : deux assignations admin.
      const assignOrder = await mkOrder({ status: 'en_preparation' });
      const [assign1, assign2] = await Promise.all([
        call('PATCH', `/orders/${assignOrder.id}/assign`,
          { courier_id: courier1.id }, adminToken),
        call('PATCH', `/orders/${assignOrder.id}/assign`,
          { courier_id: courier2.id }, adminToken),
      ]);
      // Réassignation séquentielle = opération valide : au moins
      // une gagne, jamais de 500, livreur final cohérent.
      assert.ok([assign1.status, assign2.status].includes(200));
      assert.ok([assign1.status, assign2.status]
        .every((st) => st === 200 || st === 409));
      const assignedFinal = await get(
        'SELECT courier_id FROM orders WHERE id = $1', assignOrder.id);
      assert.ok([courier1.id, courier2.id]
        .includes(assignedFinal.courier_id));

      // --- Commande close figée partout.
      const closedOrder = await mkOrder({ status: 'terminee' });
      const closedItem = await addItemA(closedOrder.id);
      for (const [method, path, body, token] of [
        ['PATCH', `/orders/${closedOrder.id}/status`,
          { status: 'annulee' }, adminToken],
        ['PATCH', `/orders/${closedOrder.id}/assign`,
          { courier_id: courier1.id }, adminToken],
        ['PATCH', `/orders/${closedOrder.id}/items/${closedItem.id}/status`,
          { status: 'manquant' }, adminToken],
        ['PATCH', `/merchants/me/orders/${closedOrder.id}/status`,
          { status: 'annulee', refusal_reason: 'x' }, merchantToken],
      ]) {
        res = await call(method, path, body, token);
        assert.equal(res.status, 409, `${method} ${path}`);
        assert.equal(res.data.error, 'order_closed', `${method} ${path}`);
      }
      const closedAfter = await get(
        'SELECT * FROM orders WHERE id = $1', closedOrder.id);
      assert.equal(closedAfter.status, 'terminee');
      assert.equal(closedAfter.total_cents, 3836);
      assert.equal(closedAfter.payment_status, 'pending');

      // --- Cueillette terminée par le commerce.
      const pickupOrder = await mkOrder({ status: 'prete', mode: 'cueillette' });
      await addItemA(pickupOrder.id);
      res = await call('PATCH',
        `/merchants/me/orders/${pickupOrder.id}/status`,
        { status: 'terminee' }, merchantToken);
      assert.equal(res.status, 200, JSON.stringify(res.data));
      assert.equal(res.data.order.status, 'terminee');
      // Sans encaissement déclaré : pas « payée ».
      assert.equal(res.data.order.payment_status, 'pending');
      assert.equal(res.data.order.amount_collected_cents, 0);

      const pickupPaid = await mkOrder({ status: 'prete', mode: 'cueillette' });
      await addItemA(pickupPaid.id);
      res = await call('PATCH',
        `/merchants/me/orders/${pickupPaid.id}/status`,
        { status: 'terminee', amount_collected_cents: 3836 }, merchantToken);
      assert.equal(res.status, 200);
      assert.equal(res.data.order.payment_status, 'collected');
      assert.equal(res.data.order.amount_collected_cents, 3836);
      assert.ok(res.data.order.collected_at);
      const pickupEvents = await all(
        'SELECT * FROM order_payment_events WHERE order_id = $1',
        pickupPaid.id);
      assert.equal(pickupEvents.length, 1);
      assert.equal(pickupEvents[0].event_type, 'collection');

      // Livraison : le commerce ne peut pas terminer.
      const deliveryOrder = await mkOrder({ status: 'prete' });
      res = await call('PATCH',
        `/merchants/me/orders/${deliveryOrder.id}/status`,
        { status: 'terminee' }, merchantToken);
      assert.equal(res.status, 409);

      // --- Livraison confirmée sans encaissement, puis
      // encaissement journalisé après clôture (partiel → complet).
      const deliverOrder = await mkOrder({
        status: 'en_livraison', courierId: courier1.id });
      await addItemA(deliverOrder.id);
      // LIV-TRIP-03 : ramassage réel confirmé avant la remise.
      await run(
        `UPDATE orders SET picked_up_at = $1,
           courier_trip_stage = 'en_livraison' WHERE id = $2`,
        now, deliverOrder.id);
      res = await call('POST',
        `/courier/deliveries/${deliverOrder.id}/confirm`,
        { handover_code: deliverOrder.handover_code },
        courierToken(courier1));
      assert.equal(res.status, 200, JSON.stringify(res.data));
      assert.equal(res.data.order.status, 'terminee');
      assert.equal(res.data.order.payment_status, 'pending');

      res = await call('POST', `/orders/${deliverOrder.id}/payment`,
        { amount_collected_cents: 1000 }, adminToken);
      assert.equal(res.status, 200);
      assert.equal(res.data.order.payment_status, 'partial');
      res = await call('POST', `/orders/${deliverOrder.id}/payment`,
        { amount_collected_cents: 2836, settlement_status: 'settled' },
        adminToken);
      assert.equal(res.status, 200);
      assert.equal(res.data.order.payment_status, 'collected');
      assert.equal(res.data.order.amount_collected_cents, 3836);
      assert.equal(res.data.order.settlement_status, 'settled');
      assert.equal(res.data.order.status, 'terminee'); // jamais rouverte
      const payEvents = await all(
        `SELECT * FROM order_payment_events WHERE order_id = $1 ORDER BY id`,
        deliverOrder.id);
      assert.deepEqual(payEvents.map((e) => e.event_type),
        ['collection', 'collection', 'settlement']);

      // Livraison avec encaissement déclaré à la remise.
      const deliverPaid = await mkOrder({
        status: 'en_livraison', courierId: courier1.id });
      await run(
        `UPDATE orders SET picked_up_at = $1,
           courier_trip_stage = 'en_livraison' WHERE id = $2`,
        now, deliverPaid.id);
      res = await call('POST',
        `/courier/deliveries/${deliverPaid.id}/confirm`,
        { handover_code: deliverPaid.handover_code,
          amount_collected_cents: 3836 }, courierToken(courier1));
      assert.equal(res.status, 200);
      assert.equal(res.data.order.payment_status, 'collected');
      assert.equal(res.data.order.collected_by, undefined); // livreur

      // --- Ligne manuelle : incluse au total, hors collecte.
      const manualOrder = await mkOrder({
        status: 'en_preparation', source: 'manual_delivery',
        subtotal: 3000, service: 0, commission: 0, total: 3000,
        tps: 0, tvq: 0, deposit: 0 });
      const manualItem = (await run(
        `INSERT INTO order_items (order_id, product_id, product_name,
           quantity, unit_price_cents, line_total_cents, status,
           snapshot_deposit_cents, original_line_total_cents)
         VALUES ($1, NULL, 'Sac manuel', 1, 3000, 3000, 'a_collecter',
           0, 3000) RETURNING *`, manualOrder.id)).rows[0];
      res = await call('PATCH',
        `/orders/${manualOrder.id}/items/${manualItem.id}/status`,
        { status: 'manquant' }, adminToken);
      assert.equal(res.status, 409);
      assert.equal(res.data.error, 'manual_line_not_collectable');
      const manualAfter = await get(
        'SELECT * FROM orders WHERE id = $1', manualOrder.id);
      assert.equal(manualAfter.total_cents, 3000);

      // --- LIV-01 : acceptation livreur atomique.
      const mkRequest = async () => {
        const o = await mkOrder({ status: 'en_preparation' });
        await run(
          'UPDATE orders SET courier_requested_at = $1 WHERE id = $2',
          now, o.id);
        return o;
      };
      // Deux livreurs, même demande : un gagne, journal unique.
      const sharedRequest = await mkRequest();
      const [acc1, acc2] = await Promise.all([
        call('POST', `/courier/requests/${sharedRequest.id}/accept`,
          { expected_vehicle_ownership: 'personnel',
            expected_guaranteed_cents: 499 }, courierToken(courier1)),
        call('POST', `/courier/requests/${sharedRequest.id}/accept`,
          { expected_vehicle_ownership: 'personnel',
            expected_guaranteed_cents: 499 }, courierToken(courier2)),
      ]);
      assert.deepEqual([acc1.status, acc2.status].sort(), [200, 409]);
      const loser = acc1.status === 409 ? acc1 : acc2;
      assert.equal(loser.data.error, 'request_closed');
      const assignLedger = await all(
        `SELECT * FROM finance_ledger WHERE order_id = $1
          AND entry_type = 'courier_guarantee_assigned'`,
        sharedRequest.id);
      assert.equal(assignLedger.length, 1);
      assert.equal(assignLedger[0].amount_cents, 499);

      // Même livreur à 3 actives, deux demandes concurrentes :
      // plafond 4 exact, une seule acceptation passe.
      const courier3 = await mkCourier(3);
      for (let i = 0; i < 3; i++) {
        await mkOrder({ status: 'prete', courierId: courier3.id });
      }
      const reqA = await mkRequest();
      const reqB = await mkRequest();
      const [capA, capB] = await Promise.all([
        call('POST', `/courier/requests/${reqA.id}/accept`,
          { expected_vehicle_ownership: 'personnel',
            expected_guaranteed_cents: 499 }, courierToken(courier3)),
        call('POST', `/courier/requests/${reqB.id}/accept`,
          { expected_vehicle_ownership: 'personnel',
            expected_guaranteed_cents: 499 }, courierToken(courier3)),
      ]);
      assert.deepEqual([capA.status, capB.status].sort(), [200, 409]);
      const capLoser = capA.status === 409 ? capA : capB;
      assert.equal(capLoser.data.error, 'batching_max_orders');
      const activeCount = await get(
        `SELECT COUNT(*)::int AS n FROM orders WHERE courier_id = $1
          AND status IN ('en_preparation', 'prete', 'en_livraison')`,
        courier3.id);
      assert.equal(activeCount.n, 4);

      // --- LIV-01 : picked_up_at = ramassage réel.
      const earlyStart = await mkOrder({
        status: 'en_preparation', courierId: courier1.id });
      res = await call('POST',
        `/courier/deliveries/${earlyStart.id}/start`,
        {}, courierToken(courier1));
      assert.equal(res.status, 200);
      assert.equal(res.data.order.picked_up_at, null);
      res = await call('POST',
        `/courier/deliveries/${earlyStart.id}/picked-up`,
        {}, courierToken(courier1));
      assert.equal(res.status, 200);
      assert.ok(res.data.order.picked_up_at);
      const pickedAt = res.data.order.picked_up_at;
      res = await call('POST',
        `/courier/deliveries/${earlyStart.id}/picked-up`,
        {}, courierToken(courier1));
      assert.equal(res.status, 200); // idempotent
      assert.equal(res.data.order.picked_up_at, pickedAt);

      const readyStart = await mkOrder({
        status: 'prete', courierId: courier1.id });
      res = await call('POST',
        `/courier/deliveries/${readyStart.id}/start`,
        {}, courierToken(courier1));
      assert.equal(res.status, 200);
      // LIV-TRIP-03 : départ depuis « prete » ne pose plus
      // picked_up_at (en route vers le commerce seulement).
      assert.equal(res.data.order.picked_up_at, null);
      assert.equal(res.data.order.courier_trip_stage, 'en_route_commerce');

      // --- LIV-01 : garde-fous dépôt (dropoff).
      const dropoffOrder = await mkOrder({
        status: 'en_livraison', courierId: courier1.id });
      await run(
        `UPDATE orders SET dropoff_photo_key = $1,
           picked_up_at = $3, courier_trip_stage = 'en_livraison',
           amount_collected_cents = total_cents,
           payment_status = 'collected'
         WHERE id = $2`,
        'preuve-test.jpg', dropoffOrder.id, new Date().toISOString());
      res = await call('POST',
        `/courier/deliveries/${dropoffOrder.id}/confirm-dropoff`,
        {}, courierToken(courier1));
      assert.equal(res.status, 409);
      assert.equal(res.data.error, 'dropoff_not_authorized');
      const dropoffStill = await get(
        'SELECT status FROM orders WHERE id = $1', dropoffOrder.id);
      assert.equal(dropoffStill.status, 'en_livraison');
      // Déclaration livreur seule insuffisante (LIV-TRIP-02 résiduel).
      res = await call('POST',
        `/courier/deliveries/${dropoffOrder.id}/confirm-dropoff`,
        { dropoff_authorized: true }, courierToken(courier1));
      assert.equal(res.status, 409);
      assert.equal(res.data.error, 'dropoff_not_authorized');
      await run(
        `UPDATE orders SET dropoff_customer_authorized = TRUE,
           dropoff_instruction = 'Devant la porte',
           dropoff_instruction_source = 'checkout' WHERE id = $1`,
        dropoffOrder.id);
      res = await call('POST',
        `/courier/deliveries/${dropoffOrder.id}/confirm-dropoff`,
        {}, courierToken(courier1));
      assert.equal(res.status, 200, JSON.stringify(res.data));
      assert.equal(res.data.order.status, 'terminee');
      // LIV-TRIP-02 : dépôt seulement paiement réglé (collected).
      assert.equal(res.data.order.payment_status, 'collected');

      // --- SAV-01 fondation : ticket client lié à SA commande.
      const customerToken = signToken(customer);
      res = await call('POST', '/support/tickets', {
        category: 'livraison', subject: 'Retard livraison',
        message: 'Ma commande est en retard, merci de vérifier.',
        order_id: dropoffOrder.id,
      }, customerToken);
      assert.equal(res.status, 201, JSON.stringify(res.data));
      assert.equal(res.data.ticket.status, 'open');
      const ticketId = res.data.ticket.id;
      // Commande d'un autre client : refusée sans fuite.
      const otherCustomerOrder = await mkOrder({ status: 'prete' });
      await run('UPDATE orders SET customer_id = NULL WHERE id = $1',
        otherCustomerOrder.id);
      res = await call('POST', '/support/tickets', {
        category: 'commande', subject: 'Question commande',
        message: 'Je veux des nouvelles de cette commande.',
        order_id: otherCustomerOrder.id,
      }, customerToken);
      assert.equal(res.status, 404);
      res = await call('GET', '/support/tickets/mine',
        undefined, customerToken);
      assert.equal(res.status, 200);
      assert.ok(res.data.tickets.some((t) => t.id === ticketId));
      res = await call('PATCH',
        `/admin/support/tickets/${ticketId}/status`,
        { status: 'in_progress' }, adminToken);
      assert.equal(res.status, 200);
      assert.equal(res.data.ticket.status, 'in_progress');
    } finally {
      server.close();
    }
  });
