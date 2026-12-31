// FIN-LIV-01-R1 / FIN-LIV-02-R1 (0.9.10, autorisés par Riad
// le 2026-12-31) :
// - un deuxième (et troisième) lot de versement livreur ne paie
//   jamais deux fois le même solde net, même après retrait/
//   réassignation (vieil épisode annulé), même en concurrence ;
// - un lot annulé/échoué libère le solde (re-versable une fois) ;
// - acceptation d'une demande hors batching : le type de
//   véhicule et le montant affichés sont revérifiés sous verrou,
//   écart = 409 sans assignation ni dû.
// Intégration seulement si SOUKLY_TEST_DATABASE_URL pointe sur
// une base Postgres JETABLE (jamais la production).
import test from 'node:test';
import assert from 'node:assert/strict';

process.env.JWT_SECRET =
  process.env.JWT_SECRET || 'test-secret-finlivr1-local-only-0123456789';
process.env.ADMIN_TOKEN =
  process.env.ADMIN_TOKEN || 'test-admin-token-finlivr1';
if (process.env.SOUKLY_TEST_DATABASE_URL) {
  process.env.DATABASE_URL = process.env.SOUKLY_TEST_DATABASE_URL;
}

const integration = Boolean(process.env.SOUKLY_TEST_DATABASE_URL);

test('FIN-LIV-01-R1/02-R1 intégration HTTP + journal + versements',
  { skip: !integration && 'SOUKLY_TEST_DATABASE_URL non défini' },
  async () => {
    const express = (await import('express')).default;
    const { initSchema, run, get } = await import('../src/db.js');
    const { ordersRouter } = await import('../src/orders.js');
    const { courierRouter, signCourierToken } =
      await import('../src/courier.js');
    const { adminRouter } = await import('../src/admin.js');
    const { adminFinanceRouter } =
      await import('../src/finance-routes.js');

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
       VALUES ('Commerce FIN-LIV-R1', 'marche', ARRAY['marche'],
         '1 rue F', 'Montréal', 'H2X 1Y6', '5145550103', $1, 'x',
         'approuve', $2, $2, $2, $2, 45.505, -73.565, 5)
       RETURNING *`,
      `commerce-finlivr1-${suffix}@test.ca`, now,
    )).rows[0];
    const customer = (await run(
      `INSERT INTO customers (name, phone, email, password_hash,
         created_at, email_verified_at, phone_verified_at,
         account_status)
       VALUES ('Cliente FIN-LIV-R1', $3, $1, 'x', $2, $2, $2,
         'active') RETURNING *`,
      `cliente-finlivr1-${suffix}@test.ca`, now,
      `514${String(suffix).slice(-7)}`,
    )).rows[0];
    const mkCourier = async (n, ownership = 'personnel') => (await run(
      `INSERT INTO couriers (username, name, email, phone,
         password_hash, status, created_at, email_verified_at,
         phone_verified_at, vehicle_type, vehicle_ownership,
         batching_available)
       VALUES ($1, $2, $3, $4, 'x', 'approuve', $5, $5, $5,
         'auto', $6, true) RETURNING *`,
      `livreur-finlivr1-${n}-${String(suffix).slice(-6)}`,
      `Livreur FIN R1 ${n}`,
      `livreur-finlivr1-${n}-${suffix}@test.ca`,
      `438${String(suffix + n).slice(-7)}`, now, ownership,
    )).rows[0];
    const courierA = await mkCourier(1);
    const courierB = await mkCourier(2);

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
        String(830000 + ((suffix + seq * 137) % 169999)),
        String(1000 + ((suffix + seq * 31) % 8999)),
      )).rows[0];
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
    const allocatedFor = async (orderId, courierId) => {
      const row = await get(
        `SELECT COALESCE(SUM(pi.amount_cents), 0)::int AS total
           FROM payout_items pi
           JOIN payout_batches pb ON pb.id = pi.payout_batch_id
           JOIN finance_ledger fl ON fl.id = pi.ledger_entry_id
          WHERE fl.order_id = $1
            AND pb.beneficiary_type = 'courier'
            AND pb.beneficiary_id = $2
            AND pb.status IN ('pending_approval', 'approved', 'paid')`,
        orderId, courierId,
      );
      return row.total;
    };

    const app = express();
    app.use(express.json());
    app.use('/api', ordersRouter);
    app.use('/api', courierRouter);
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
    const payout = (courierId) => call('POST', '/admin/finance/payouts',
      { beneficiary_type: 'courier', beneficiary_id: courierId },
      adminToken);

    try {
      // --- FIN-LIV-01-R1 : épisodes multiples (assigné, retiré,
      // réassigné en voiture Soukly = net 100), puis rejeux.
      const order1 = await mkOrder();
      let res = await call('PATCH', `/orders/${order1.id}/assign`,
        { courier_id: courierA.id }, adminToken);
      assert.equal(res.status, 200, JSON.stringify(res.data));
      res = await call('PATCH', `/orders/${order1.id}/assign`,
        { courier_id: null }, adminToken);
      assert.equal(res.status, 200);
      res = await call('PATCH', `/admin/couriers/${courierA.id}`,
        { vehicle_ownership: 'soukly' }, adminToken);
      assert.equal(res.status, 200, JSON.stringify(res.data));
      res = await call('PATCH', `/orders/${order1.id}/assign`,
        { courier_id: courierA.id }, adminToken);
      assert.equal(res.status, 200, JSON.stringify(res.data));
      res = await call('PATCH', `/orders/${order1.id}/status`,
        { status: 'terminee' }, adminToken);
      assert.equal(res.status, 200, JSON.stringify(res.data));

      res = await payout(courierA.id);
      assert.equal(res.status, 201, JSON.stringify(res.data));
      assert.equal(res.data.payout.total_cents, 100);
      const firstBatchId = res.data.payout.id;
      // Rejeu : jamais un deuxième lot au même solde, même en
      // réutilisant le vieil épisode annulé.
      res = await payout(courierA.id);
      assert.equal(res.status, 409, JSON.stringify(res.data));
      assert.equal(res.data.error, 'nothing_to_pay_out');
      res = await payout(courierA.id);
      assert.equal(res.status, 409, JSON.stringify(res.data));
      assert.equal(await allocatedFor(order1.id, courierA.id), 100,
        'somme allouée = solde net, une seule fois');

      // Lot annulé : le solde est libéré, re-versable une fois.
      res = await call('PATCH',
        `/admin/finance/payouts/${firstBatchId}`,
        { status: 'cancelled' }, adminToken);
      assert.equal(res.status, 200, JSON.stringify(res.data));
      res = await payout(courierA.id);
      assert.equal(res.status, 201, JSON.stringify(res.data));
      assert.equal(res.data.payout.total_cents, 100);
      res = await payout(courierA.id);
      assert.equal(res.status, 409, JSON.stringify(res.data));
      assert.equal(await allocatedFor(order1.id, courierA.id), 100);

      // --- Concurrence : deux POST simultanés, un seul lot.
      const order2 = await mkOrder();
      res = await call('PATCH', `/orders/${order2.id}/assign`,
        { courier_id: courierB.id }, adminToken);
      assert.equal(res.status, 200, JSON.stringify(res.data));
      res = await call('PATCH', `/orders/${order2.id}/status`,
        { status: 'terminee' }, adminToken);
      assert.equal(res.status, 200, JSON.stringify(res.data));
      const [r1, r2] = await Promise.all([
        payout(courierB.id), payout(courierB.id),
      ]);
      assert.deepEqual([r1.status, r2.status].sort(), [201, 409],
        `un seul lot en concurrence : ${r1.status}/${r2.status}`);
      assert.equal(await allocatedFor(order2.id, courierB.id), 549);

      // --- FIN-LIV-02-R1 : GET affiche personnel/549, l'admin
      // change le type, l'acceptation à l'ancien montant refuse.
      const courierC = await mkCourier(3);
      const order3 = await mkOrder();
      const tokenC = signCourierToken(courierC);
      res = await call('GET', '/courier/requests', undefined, tokenC);
      assert.equal(res.status, 200, JSON.stringify(res.data));
      const shown = res.data.orders.find((o) => o.id === order3.id);
      assert.ok(shown, 'demande visible');
      assert.equal(shown.courier_vehicle_ownership, 'personnel');
      assert.equal(shown.courier_guaranteed_cents, 549);
      res = await call('PATCH', `/admin/couriers/${courierC.id}`,
        { vehicle_ownership: 'soukly' }, adminToken);
      assert.equal(res.status, 200, JSON.stringify(res.data));
      res = await call('POST', `/courier/requests/${order3.id}/accept`,
        {
          expected_vehicle_ownership: 'personnel',
          expected_guaranteed_cents: 549,
        }, tokenC);
      assert.equal(res.status, 409, JSON.stringify(res.data));
      assert.equal(res.data.error, 'request_vehicle_ownership_changed');
      let row = await get(
        'SELECT courier_id FROM orders WHERE id = $1', order3.id);
      assert.equal(row.courier_id, null,
        'aucune assignation au montant différent du promis');
      // Rafraîchissement : nouvel affichage soukly/100, accepté.
      res = await call('GET', '/courier/requests', undefined, tokenC);
      const shown2 = res.data.orders.find((o) => o.id === order3.id);
      assert.equal(shown2.courier_vehicle_ownership, 'soukly');
      assert.equal(shown2.courier_guaranteed_cents, 100);
      res = await call('POST', `/courier/requests/${order3.id}/accept`,
        {
          expected_vehicle_ownership: 'soukly',
          expected_guaranteed_cents: 100,
        }, tokenC);
      assert.equal(res.status, 200, JSON.stringify(res.data));
      row = await get(
        `SELECT courier_id, courier_vehicle_ownership
           FROM orders WHERE id = $1`, order3.id);
      assert.equal(row.courier_id, courierC.id);
      assert.equal(row.courier_vehicle_ownership, 'soukly');

      // Sans montant attendu : refus propre, pas d'assignation
      // aveugle (ancienne app = rafraîchir/mettre à jour).
      const courierD = await mkCourier(4);
      const order4 = await mkOrder();
      res = await call('POST', `/courier/requests/${order4.id}/accept`,
        {}, signCourierToken(courierD));
      assert.equal(res.status, 400, JSON.stringify(res.data));
      assert.equal(
        res.data.error, 'expected_vehicle_ownership_required');
      row = await get(
        'SELECT courier_id FROM orders WHERE id = $1', order4.id);
      assert.equal(row.courier_id, null);
    } finally {
      server.close();
    }
  });
