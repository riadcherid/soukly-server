// FIN-LIV-01/02 (0.9.9, décision Riad 2026-12-31 : « Rien, pas
// d'indemnité si la mission est retirée ») :
// - retrait/réattribution/annulation = ancien dû livreur contre-
//   écrit en entier au journal (append-only, équilibré), aucune
//   indemnité, le premier livreur n'entre jamais en versement ;
// - réassignation au même livreur après changement de type =
//   nouvel épisode, payé une seule fois au solde net ;
// - FIN-LIV-02 : offre batching dont le type de véhicule a
//   changé depuis la proposition = invalidée à l'acceptation
//   (409) et dès le changement admin, jamais payée au montant
//   différent de celui promis.
// Intégration seulement si SOUKLY_TEST_DATABASE_URL pointe sur
// une base Postgres JETABLE (jamais la production).
import test from 'node:test';
import assert from 'node:assert/strict';

process.env.JWT_SECRET =
  process.env.JWT_SECRET || 'test-secret-finliv-local-only-0123456789';
process.env.ADMIN_TOKEN =
  process.env.ADMIN_TOKEN || 'test-admin-token-finliv';
if (process.env.SOUKLY_TEST_DATABASE_URL) {
  process.env.DATABASE_URL = process.env.SOUKLY_TEST_DATABASE_URL;
}

const integration = Boolean(process.env.SOUKLY_TEST_DATABASE_URL);

test('FIN-LIV-01/02 intégration HTTP + journal + versements',
  { skip: !integration && 'SOUKLY_TEST_DATABASE_URL non défini' },
  async () => {
    const express = (await import('express')).default;
    const { initSchema, run, get, all } = await import('../src/db.js');
    const { ordersRouter } = await import('../src/orders.js');
    const { courierRouter, signCourierToken } =
      await import('../src/courier.js');
    const { adminRouter } = await import('../src/admin.js');
    const { adminFinanceRouter } =
      await import('../src/finance-routes.js');
    const { batchingRouter } = await import('../src/batching.js');

    await initSchema();
    await initSchema();
    const suffix = Date.now();
    const now = new Date().toISOString();
    let seq = 0;
    const merchant = (await run(
      `INSERT INTO merchants (name, type, types, address, city,
         postal_code, phone, email, password_hash, status,
         created_at, updated_at, email_verified_at,
         phone_verified_at, latitude, longitude, prep_time_minutes)
       VALUES ('Commerce FIN-LIV', 'marche', ARRAY['marche'],
         '1 rue F', 'Montréal', 'H2X 1Y6', '5145550103', $1, 'x',
         'approuve', $2, $2, $2, $2, 45.505, -73.565, 5)
       RETURNING *`,
      `commerce-finliv-${suffix}@test.ca`, now,
    )).rows[0];
    const customer = (await run(
      `INSERT INTO customers (name, phone, email, password_hash,
         created_at, email_verified_at, phone_verified_at,
         account_status)
       VALUES ('Cliente FIN-LIV', $3, $1, 'x', $2, $2, $2,
         'active') RETURNING *`,
      `cliente-finliv-${suffix}@test.ca`, now,
      `514${String(suffix).slice(-7)}`,
    )).rows[0];
    const mkCourier = async (n, ownership = 'personnel') => (await run(
      `INSERT INTO couriers (username, name, email, phone,
         password_hash, status, created_at, email_verified_at,
         phone_verified_at, vehicle_type, vehicle_ownership,
         batching_available)
       VALUES ($1, $2, $3, $4, 'x', 'approuve', $5, $5, $5,
         'auto', $6, true) RETURNING *`,
      `livreur-finliv-${n}-${String(suffix).slice(-6)}`,
      `Livreur FIN ${n}`,
      `livreur-finliv-${n}-${suffix}@test.ca`,
      `438${String(suffix + n).slice(-7)}`, now, ownership,
    )).rows[0];
    const courierA = await mkCourier(1);
    const courierB = await mkCourier(2);
    const courierSoukly = await mkCourier(3, 'soukly');

    // Livraison 349 + pourboire 100 + complément 100 = 549.
    const snapshot = JSON.stringify({
      delivery_fee_cents: 349, tip_cents: 100,
      complement_cents: 100, courier_guaranteed_cents: 549,
      merchant_net_cents: 4250, platform_contribution_cents: 150,
      commission_cents: 750, service_fee_cents: 250,
    });
    const mkOrder = async () => {
      seq += 1;
      const order = (await run(
        `INSERT INTO orders (customer_id, merchant_id, mode, status,
           address, city, postal_code, country, phone,
           delivery_fee_cents, service_fee_cents, tip_cents,
           complement_cents, courier_guaranteed_cents,
           subtotal_products_cents, merchant_net_cents,
           platform_gross_cents, finance_snapshot, total_cents,
           courier_requested_at, accepted_at, delivery_code,
           handover_code, payment_method, created_at, updated_at)
         VALUES ($1, $2, 'livraison', 'prete', '100 rue Cliente',
           'Montréal', 'H2X 1Y6', 'Canada', '5145550100', 349, 250,
           100, 100, 549, 5000, 4250, 1000, $3::jsonb, 5799, $4, $4,
           $5, $6, 'cash', $4, $4) RETURNING *`,
        customer.id, merchant.id, snapshot, now,
        String(820000 + ((suffix + seq * 137) % 179999)),
        String(1000 + ((suffix + seq * 31) % 8999)),
      )).rows[0];
      // Dû non assigné créé à la commande (comme orderCreated).
      await run(
        `INSERT INTO finance_ledger
           (event_key, event_group, order_id, entry_type,
            beneficiary_type, beneficiary_id, amount_cents,
            currency, metadata, created_at)
         VALUES ($1, $2, $3, 'courier_guarantee_due', 'courier',
           NULL, 549, 'CAD', '{}'::jsonb, $4)`,
        `order:${order.id}:created:courier`,
        `order:${order.id}:created`, order.id, now,
      );
      return order;
    };
    const netFor = async (orderId, courierId) => {
      const row = await get(
        `SELECT COALESCE(SUM(amount_cents), 0)::int AS net
           FROM finance_ledger
          WHERE order_id = $1 AND beneficiary_type = 'courier'
            AND beneficiary_id = $2
            AND entry_type IN ('courier_guarantee_assigned',
              'courier_guarantee_unassigned_reversal')`,
        orderId, courierId,
      );
      return row.net;
    };
    const ledgerBalance = async (orderId) => {
      const row = await get(
        `SELECT COALESCE(SUM(amount_cents), 0)::int AS balance
           FROM finance_ledger
          WHERE order_id = $1
            AND event_group NOT LIKE '%:created'`,
        orderId,
      );
      return row.balance;
    };

    const app = express();
    app.use(express.json());
    app.use('/api', ordersRouter);
    app.use('/api', courierRouter);
    app.use('/api', batchingRouter);
    app.use('/api/admin', adminRouter);
    app.use('/api/admin', adminFinanceRouter);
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

    try {
      // --- FIN-LIV-01 : réattribution A -> B, A ne touche rien.
      const order1 = await mkOrder();
      let res = await call('PATCH', `/orders/${order1.id}/assign`,
        { courier_id: courierA.id }, adminToken);
      assert.equal(res.status, 200, JSON.stringify(res.data));
      assert.equal(await netFor(order1.id, courierA.id), 549);
      res = await call('PATCH', `/orders/${order1.id}/assign`,
        { courier_id: courierB.id }, adminToken);
      assert.equal(res.status, 200, JSON.stringify(res.data));
      assert.equal(await netFor(order1.id, courierA.id), 0,
        'premier livreur : dû annulé, aucune indemnité');
      assert.equal(await netFor(order1.id, courierB.id), 549);
      assert.equal(await ledgerBalance(order1.id), 0,
        'journal assignation/désattribution équilibré');
      // Rejeu retrait déjà fait : idempotent, rien de plus.
      res = await call('PATCH', `/orders/${order1.id}/assign`,
        { courier_id: null }, adminToken);
      assert.equal(res.status, 200);
      assert.equal(await netFor(order1.id, courierB.id), 0);
      assert.equal(await ledgerBalance(order1.id), 0);

      // Réassignation au même livreur après changement de type :
      // nouvel épisode, solde = pourboire seulement (soukly).
      res = await call('PATCH', `/orders/${order1.id}/assign`,
        { courier_id: courierA.id }, adminToken);
      assert.equal(res.status, 200);
      assert.equal(await netFor(order1.id, courierA.id), 549);
      res = await call('PATCH', `/orders/${order1.id}/assign`,
        { courier_id: null }, adminToken);
      assert.equal(res.status, 200);
      res = await call('PATCH', `/admin/couriers/${courierA.id}`,
        { vehicle_ownership: 'soukly' }, adminToken);
      assert.equal(res.status, 200, JSON.stringify(res.data));
      res = await call('PATCH', `/orders/${order1.id}/assign`,
        { courier_id: courierA.id }, adminToken);
      assert.equal(res.status, 200, JSON.stringify(res.data));
      assert.equal(await netFor(order1.id, courierA.id), 100,
        'épisode soukly : pourboire seulement, pas de doublon');
      assert.equal(await ledgerBalance(order1.id), 0);
      // Terminer puis versement : A payé 100 une seule fois,
      // B (retiré) rien à verser.
      res = await call('PATCH', `/orders/${order1.id}/status`,
        { status: 'terminee' }, adminToken);
      assert.equal(res.status, 200, JSON.stringify(res.data));
      res = await call('POST', '/admin/finance/payouts',
        { beneficiary_type: 'courier', beneficiary_id: courierB.id },
        adminToken);
      assert.equal(res.status, 409, JSON.stringify(res.data));
      assert.equal(res.data.error, 'nothing_to_pay_out');
      res = await call('POST', '/admin/finance/payouts',
        { beneficiary_type: 'courier', beneficiary_id: courierA.id },
        adminToken);
      assert.equal(res.status, 201, JSON.stringify(res.data));
      assert.equal(res.data.payout.total_cents, 100);
      assert.equal(res.data.payout.items, 1);

      // --- Annulation admin avec livreur assigné (voiture
      // Soukly : retenue plateforme aussi contre-écrite).
      const order2 = await mkOrder();
      res = await call('PATCH', `/orders/${order2.id}/assign`,
        { courier_id: courierSoukly.id }, adminToken);
      assert.equal(res.status, 200);
      assert.equal(await netFor(order2.id, courierSoukly.id), 100);
      res = await call('PATCH', `/orders/${order2.id}/status`,
        { status: 'annulee' }, adminToken);
      assert.equal(res.status, 200, JSON.stringify(res.data));
      assert.equal(await netFor(order2.id, courierSoukly.id), 0);
      assert.equal(await ledgerBalance(order2.id), 0);
      const platformNet = await get(
        `SELECT COALESCE(SUM(amount_cents), 0)::int AS net
           FROM finance_ledger WHERE order_id = $1
            AND entry_type IN ('platform_delivery_retained',
              'platform_delivery_retained_reversal')`,
        order2.id,
      );
      assert.equal(platformNet.net, 0,
        'retenue livraison annulée avec la mission');

      // --- FIN-LIV-02 : offre proposée en personnel, type
      // changé en soukly, acceptation refusée proprement.
      const order3 = await mkOrder();
      const offer = (await run(
        `INSERT INTO batching_offers
           (order_id, courier_id, status, mode, added_delay_minutes,
            detour_km, earnings_cents, route, expires_at, created_at,
            delivery_fee_cents, tip_cents, complement_cents,
            guaranteed_cents, courier_vehicle_ownership)
         VALUES ($1, $2, 'proposed', 'normal', 0, 0, 549,
           '[]'::jsonb, $3, $4, 349, 100, 100, 549, 'personnel')
         RETURNING *`,
        order3.id, courierB.id,
        new Date(Date.now() + 600000).toISOString(), now,
      )).rows[0];
      // Activation batching pour le test seulement (base
      // jetable ; la production reste désactivée).
      const { getBatchingConfig } = await import('../src/batching.js');
      const previousConfig = await getBatchingConfig();
      const saveConfig = async (config) => run(
        `INSERT INTO settings (key, value, updated_at)
         VALUES ('smart_batching', $1, $2)
         ON CONFLICT (key) DO UPDATE
         SET value = EXCLUDED.value, updated_at = EXCLUDED.updated_at`,
        JSON.stringify(config), new Date().toISOString());
      await saveConfig({ ...previousConfig, enabled: true });
      try {
        // Changement admin : offre proposée invalidée aussitôt.
        res = await call('PATCH', `/admin/couriers/${courierB.id}`,
          { vehicle_ownership: 'soukly' }, adminToken);
        assert.equal(res.status, 200, JSON.stringify(res.data));
        let row = await get(
          'SELECT status FROM batching_offers WHERE id = $1',
          offer.id);
        assert.equal(row.status, 'cancelled');
        // Nouvelle offre à l'ancien montant (course simulée) :
        // l'acceptation revérifie sous verrou et refuse 409.
        const offer2 = (await run(
          `INSERT INTO batching_offers
             (order_id, courier_id, status, mode, added_delay_minutes,
              detour_km, earnings_cents, route, expires_at, created_at,
              delivery_fee_cents, tip_cents, complement_cents,
              guaranteed_cents, courier_vehicle_ownership)
           VALUES ($1, $2, 'proposed', 'normal', 0, 0, 549,
             '[]'::jsonb, $3, $4, 349, 100, 100, 549, 'personnel')
           RETURNING *`,
          order3.id, courierB.id,
          new Date(Date.now() + 600000).toISOString(), now,
        )).rows[0];
        res = await call('POST',
          `/courier/batching/offers/${offer2.id}/accept`, {},
          signCourierToken(courierB));
        assert.equal(res.status, 409, JSON.stringify(res.data));
        assert.equal(
          res.data.error, 'offer_vehicle_ownership_changed');
        row = await get(
          'SELECT status FROM batching_offers WHERE id = $1',
          offer2.id);
        assert.equal(row.status, 'cancelled');
        row = await get(
          'SELECT courier_id FROM orders WHERE id = $1', order3.id);
        assert.equal(row.courier_id, null,
          'aucune assignation au montant différent du promis');
        assert.equal(await netFor(order3.id, courierB.id), 0);
      } finally {
        await saveConfig(previousConfig);
      }
    } finally {
      server.close();
    }
  });
