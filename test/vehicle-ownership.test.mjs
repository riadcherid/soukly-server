// Règle livreur Riad 2026-12-30 (0.9.8) : voiture personnelle
// = commission, montant complet ; voiture Soukly = à l'heure
// hors app, gain dans l'app = pourboire seulement, livraison
// pour Soukly, aucun complément. Défaut personnel, admin
// seulement, snapshot à l'assignation.
// Intégration seulement si SOUKLY_TEST_DATABASE_URL pointe sur
// une base Postgres JETABLE (jamais la production).
import test from 'node:test';
import assert from 'node:assert/strict';

process.env.JWT_SECRET =
  process.env.JWT_SECRET || 'test-secret-vehicle-local-only-0123456789';
process.env.ADMIN_TOKEN =
  process.env.ADMIN_TOKEN || 'test-admin-token-vehicle';
if (process.env.SOUKLY_TEST_DATABASE_URL) {
  process.env.DATABASE_URL = process.env.SOUKLY_TEST_DATABASE_URL;
}

const {
  courierPayBreakdown,
  normalizeVehicleOwnership,
} = await import('../src/finance-core.js');
const { publicCourierRequestOrder } = await import('../src/orders.js');

const ORDER = {
  delivery_fee_cents: 349,
  tip_cents: 100,
  complement_cents: 100,
  courier_guaranteed_cents: 549,
  finance_snapshot: {
    delivery_fee_cents: 349, tip_cents: 100,
    complement_cents: 100, courier_guaranteed_cents: 549,
  },
};

test('voiture personnelle : montant complet inchangé', () => {
  const pay = courierPayBreakdown(ORDER);
  assert.equal(pay.vehicle_ownership, 'personnel');
  assert.equal(pay.delivery_fee_cents, 349);
  assert.equal(pay.tip_cents, 100);
  assert.equal(pay.complement_cents, 100);
  assert.equal(pay.guaranteed_cents, 549);
  assert.equal(pay.platform_delivery_cents, 0);
});

test('voiture Soukly : pourboire seulement, aucun complément', () => {
  const pay = courierPayBreakdown(
    { ...ORDER, courier_vehicle_ownership: 'soukly' });
  assert.equal(pay.vehicle_ownership, 'soukly');
  assert.equal(pay.delivery_fee_cents, 0);
  assert.equal(pay.tip_cents, 100);
  assert.equal(pay.complement_cents, 0);
  assert.equal(pay.guaranteed_cents, 100);
  // Livraison + complément non versé restent à Soukly.
  assert.equal(pay.platform_delivery_cents, 449);
  // Pourboire 0 : gain 0, pas de complément 2 $ inventé.
  const zero = courierPayBreakdown({
    delivery_fee_cents: 299, tip_cents: 0, complement_cents: 200,
    courier_vehicle_ownership: 'soukly',
  });
  assert.equal(zero.guaranteed_cents, 0);
  assert.equal(zero.platform_delivery_cents, 499);
});

test('type inconnu ou absent = personnel (défaut actuel)', () => {
  assert.equal(normalizeVehicleOwnership(undefined), 'personnel');
  assert.equal(normalizeVehicleOwnership('autre'), 'personnel');
  assert.equal(normalizeVehicleOwnership('soukly'), 'soukly');
  assert.equal(
    courierPayBreakdown(ORDER, undefined, 'nimporte').guaranteed_cents,
    549);
});

test('offre non assignée : gain selon le type du livreur', () => {
  const row = {
    ...ORDER, id: 1, mode: 'livraison', status: 'prete',
    total_cents: 4000, estimated_total_cents: 4000, items: [],
  };
  const personnel = publicCourierRequestOrder(row, 'personnel');
  assert.equal(personnel.courier_guaranteed_cents, 549);
  assert.equal(personnel.delivery_fee_cents, 349);
  const soukly = publicCourierRequestOrder(row, 'soukly');
  assert.equal(soukly.courier_vehicle_ownership, 'soukly');
  assert.equal(soukly.courier_guaranteed_cents, 100);
  assert.equal(soukly.delivery_fee_cents, 0);
  assert.equal(soukly.complement_cents, 0);
  assert.equal(soukly.tip_cents, 100);
});

const integration = Boolean(process.env.SOUKLY_TEST_DATABASE_URL);
test('intégration véhicule Soukly/personnel HTTP + journal',
  { skip: !integration && 'SOUKLY_TEST_DATABASE_URL non défini' },
  async () => {
    const express = (await import('express')).default;
    const { initSchema, run, get, all } = await import('../src/db.js');
    const { ordersRouter } = await import('../src/orders.js');
    const { courierRouter, signCourierToken } =
      await import('../src/courier.js');
    const { adminRouter } = await import('../src/admin.js');
    const { financeRouter, adminFinanceRouter } =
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
       VALUES ('Commerce Véhicule', 'marche', ARRAY['marche'],
         '1 rue V', 'Montréal', 'H2X 1Y6', '5145550102', $1, 'x',
         'approuve', $2, $2, $2, $2, 45.505, -73.565, 5)
       RETURNING *`,
      `commerce-veh-${suffix}@test.ca`, now,
    )).rows[0];
    const customer = (await run(
      `INSERT INTO customers (name, phone, email, password_hash,
         created_at, email_verified_at, phone_verified_at,
         account_status)
       VALUES ('Cliente Véhicule', $3, $1, 'x', $2, $2, $2,
         'active') RETURNING *`,
      `cliente-veh-${suffix}@test.ca`, now,
      `514${String(suffix).slice(-7)}`,
    )).rows[0];
    const mkCourier = async (n) => (await run(
      `INSERT INTO couriers (username, name, email, phone,
         password_hash, status, created_at, email_verified_at,
         phone_verified_at, vehicle_type)
       VALUES ($1, $2, $3, $4, 'x', 'approuve', $5, $5, $5, 'auto')
       RETURNING *`,
      `livreur-veh-${n}-${String(suffix).slice(-6)}`, `Livreur ${n}`,
      `livreur-veh-${n}-${suffix}@test.ca`,
      `438${String(suffix + n).slice(-7)}`, now,
    )).rows[0];
    const souklyCourier = await mkCourier(1);
    const personnelCourier = await mkCourier(2);
    // Défaut personnel pour tout nouveau livreur.
    assert.equal(souklyCourier.vehicle_ownership, 'personnel');

    const snapshot = JSON.stringify({
      delivery_fee_cents: 349, tip_cents: 100,
      complement_cents: 100, courier_guaranteed_cents: 549,
      merchant_net_cents: 4250, platform_contribution_cents: 150,
      commission_cents: 750, service_fee_cents: 250,
    });
    const mkOrder = async () => {
      seq += 1;
      return (await run(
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
        String(810000 + ((suffix + seq * 137) % 189999)),
        String(1000 + ((suffix + seq * 31) % 8999)),
      )).rows[0];
    };

    const app = express();
    app.use(express.json());
    app.use('/api', ordersRouter);
    app.use('/api', courierRouter);
    app.use('/api', financeRouter);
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
    const souklyToken = signCourierToken(souklyCourier);
    const personnelToken = signCourierToken(personnelCourier);

    try {
      // Admin seulement : le livreur ne peut pas changer son type.
      let res = await call('PATCH',
        `/admin/couriers/${souklyCourier.id}`,
        { vehicle_ownership: 'soukly' }, souklyToken);
      assert.equal(res.status, 401, JSON.stringify(res.data));
      // Valeur invalide refusée, pas devinée.
      res = await call('PATCH', `/admin/couriers/${souklyCourier.id}`,
        { vehicle_ownership: 'location' }, adminToken);
      assert.equal(res.status, 400);
      assert.equal(res.data.error, 'vehicle_ownership_invalid');
      // Admin passe le livreur en voiture Soukly.
      res = await call('PATCH', `/admin/couriers/${souklyCourier.id}`,
        { vehicle_ownership: 'soukly' }, adminToken);
      assert.equal(res.status, 200, JSON.stringify(res.data));
      assert.equal(res.data.courier.vehicle_ownership, 'soukly');
      res = await call('GET', '/admin/couriers', undefined, adminToken);
      const listed = res.data.couriers.find(
        (c) => c.id === souklyCourier.id);
      assert.equal(listed.vehicle_ownership, 'soukly');
      const listedPersonnel = res.data.couriers.find(
        (c) => c.id === personnelCourier.id);
      assert.equal(listedPersonnel.vehicle_ownership, 'personnel');

      // Offres : Soukly voit le pourboire seulement, personnel
      // le montant complet.
      const orderA = await mkOrder();
      res = await call('GET', '/courier/requests', undefined,
        souklyToken);
      let offer = res.data.orders.find((o) => o.id === orderA.id);
      assert.equal(offer.courier_vehicle_ownership, 'soukly');
      assert.equal(offer.courier_guaranteed_cents, 100);
      assert.equal(offer.delivery_fee_cents, 0);
      assert.equal(offer.complement_cents, 0);
      res = await call('GET', '/courier/requests', undefined,
        personnelToken);
      offer = res.data.orders.find((o) => o.id === orderA.id);
      assert.equal(offer.courier_guaranteed_cents, 549);
      assert.equal(offer.delivery_fee_cents, 349);

      // Acceptation Soukly : snapshot + journal (livreur 100,
      // Soukly 449, offset -549, somme 0).
      res = await call('POST', `/courier/requests/${orderA.id}/accept`,
        { expected_vehicle_ownership: 'soukly',
          expected_guaranteed_cents: 100 }, souklyToken);
      assert.equal(res.status, 200, JSON.stringify(res.data));
      assert.equal(res.data.order.courier_vehicle_ownership, 'soukly');
      assert.equal(res.data.order.courier_guaranteed_cents, 100);
      assert.equal(res.data.order.complement_cents, 0);
      let row = await get(
        'SELECT courier_vehicle_ownership FROM orders WHERE id = $1',
        orderA.id);
      assert.equal(row.courier_vehicle_ownership, 'soukly');
      let ledger = await all(
        `SELECT * FROM finance_ledger WHERE order_id = $1
          AND event_group LIKE '%:assigned:%' ORDER BY id`,
        orderA.id);
      const byType = Object.fromEntries(
        ledger.map((e) => [e.entry_type, e.amount_cents]));
      assert.equal(byType.courier_guarantee_assigned, 100);
      assert.equal(byType.platform_delivery_retained, 449);
      assert.equal(byType.courier_guarantee_unassigned_offset, -549);
      assert.equal(
        ledger.reduce((s, e) => s + e.amount_cents, 0), 0);

      // Relevé livreur Soukly : pourboire seulement.
      res = await call('GET', '/courier/finance/statement',
        undefined, souklyToken);
      const stmt = res.data.statement.find(
        (r) => r.order_id === orderA.id);
      assert.equal(stmt.courier_vehicle_ownership, 'soukly');
      assert.equal(stmt.delivery_fee_cents, 0);
      assert.equal(stmt.complement_cents, 0);
      assert.equal(stmt.courier_guaranteed_cents, 100);

      // Snapshot historique : repasser le livreur en personnel
      // ne change pas la commande déjà assignée.
      res = await call('PATCH', `/admin/couriers/${souklyCourier.id}`,
        { vehicle_ownership: 'personnel' }, adminToken);
      assert.equal(res.status, 200);
      res = await call('GET', '/courier/deliveries', undefined,
        souklyToken);
      const delivery = res.data.orders.find((o) => o.id === orderA.id);
      assert.equal(delivery.courier_vehicle_ownership, 'soukly');
      assert.equal(delivery.courier_guaranteed_cents, 100);

      // Personnel inchangé : assignation admin, montant complet,
      // aucune écriture plateforme livraison.
      const orderB = await mkOrder();
      res = await call('PATCH', `/orders/${orderB.id}/assign`,
        { courier_id: personnelCourier.id }, adminToken);
      assert.equal(res.status, 200, JSON.stringify(res.data));
      assert.equal(
        res.data.order.courier_vehicle_ownership, 'personnel');
      assert.equal(res.data.order.courier_guaranteed_cents, 549);
      ledger = await all(
        `SELECT * FROM finance_ledger WHERE order_id = $1
          AND event_group LIKE '%:assigned:%' ORDER BY id`,
        orderB.id);
      assert.equal(ledger.length, 2);
      assert.equal(
        ledger.find(
          (e) => e.entry_type === 'courier_guarantee_assigned')
          .amount_cents,
        549);
    } finally {
      server.close();
    }
  });
