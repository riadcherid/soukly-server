// Tests moteur financier v1.0 (tarifs Riad 2026-12-28) :
// tableau §8 du cahier au centime, FIN-01 à FIN-10 côté
// serveur + intégration HTTP si SOUKLY_TEST_DATABASE_URL
// pointe sur une base Postgres JETABLE.
import test from 'node:test';
import assert from 'node:assert/strict';

process.env.JWT_SECRET =
  process.env.JWT_SECRET || 'test-secret-finance-local-only-0123456789';
process.env.ADMIN_TOKEN =
  process.env.ADMIN_TOKEN || 'test-admin-token-finance';
if (process.env.SOUKLY_TEST_DATABASE_URL) {
  process.env.DATABASE_URL = process.env.SOUKLY_TEST_DATABASE_URL;
}

const {
  computePricing,
  courierPayBreakdown,
  normalizePricingParams,
  simulatedPaymentFeeCents,
} = await import('../src/finance-core.js');
const { quoteFees } = await import('../src/fees.js');

// FIN-01 + §8 : [P, distance m, tip, C, S, L, B, G, total, F, marge]
const TABLE = [
  [1000, 2000, 0, 150, 99, 299, 200, 499, 1398, 71, -22],
  [1980, 2000, 0, 297, 99, 299, 200, 499, 2378, 99, 97],
  [2000, 2001, 50, 300, 100, 299, 150, 499, 2449, 101, 149],
  [3000, 2500, 100, 450, 150, 349, 100, 549, 3599, 134, 366],
  [5000, 2000, 0, 750, 250, 299, 200, 499, 5549, 191, 609],
  [5000, 2000, 100, 750, 250, 299, 100, 499, 5649, 194, 706],
  [5000, 2000, 200, 750, 250, 299, 0, 499, 5749, 197, 803],
  [5000, 2000, 300, 750, 250, 299, 0, 599, 5849, 200, 800],
  [5000, 5000, 0, 750, 250, 599, 200, 799, 5849, 200, 600],
  [10000, 10000, 0, 1500, 499, 1099, 200, 1299, 11598, 366, 1433],
  [20000, 2000, 0, 3000, 499, 299, 200, 499, 20798, 633, 2666],
];

test('FIN-01 tableau §8 au centime', () => {
  for (const [P, D, T, C, S, L, B, G, total, F, margin] of TABLE) {
    const f = computePricing({
      subtotalProductsCents: P, distanceMeters: D, tipCents: T,
    });
    assert.equal(f.commission_cents, C, `C P=${P}`);
    assert.equal(f.service_fee_cents, S, `S P=${P}`);
    assert.equal(f.delivery_fee_cents, L, `L P=${P} D=${D}`);
    assert.equal(f.complement_cents, B, `B T=${T}`);
    assert.equal(f.courier_guaranteed_cents, G, `G P=${P}`);
    assert.equal(f.customer_pre_tax_cents, total, `total P=${P}`);
    assert.equal(simulatedPaymentFeeCents(total), F, `F P=${P}`);
    assert.equal(f.platform_contribution_cents - F, margin, `marge P=${P}`);
    // Répartition équilibrée : commerce + livreur + Soukly = total.
    assert.equal(
      f.merchant_net_cents + f.courier_guaranteed_cents +
        f.platform_contribution_cents,
      total,
    );
  }
});

test('FIN-02 bornes frais de service et demi-centime', () => {
  const service = (P) => computePricing({
    subtotalProductsCents: P, distanceMeters: 0,
  }).service_fee_cents;
  assert.equal(service(1979), 99);
  assert.equal(service(1980), 99);
  assert.equal(service(2000), 100);
  assert.equal(service(9980), 499);
  assert.equal(service(10000), 499);
  // 5 % de 2010 = 100,5 → 101 (demi vers le haut).
  assert.equal(service(2010), 101);
  // Commission 15 % de 3333 = 499,95 → 500.
  assert.equal(computePricing({
    subtotalProductsCents: 3333, distanceMeters: 0,
  }).commission_cents, 500);
});

test('FIN-03 distances limites', () => {
  const fee = (D) => computePricing({
    subtotalProductsCents: 5000, distanceMeters: D,
  }).delivery_fee_cents;
  assert.equal(fee(0), 299);
  assert.equal(fee(2000), 299);
  assert.equal(fee(2004), 299);
  assert.equal(fee(2005), 300);
  assert.equal(fee(2500), 349);
  assert.equal(fee(3000), 399);
  assert.equal(fee(10000), 1099);
});

test('FIN-04 complément selon pourboire', () => {
  const comp = (T) => computePricing({
    subtotalProductsCents: 5000, distanceMeters: 2000, tipCents: T,
  }).complement_cents;
  assert.equal(comp(0), 200);
  assert.equal(comp(50), 150);
  assert.equal(comp(100), 100);
  assert.equal(comp(199), 1);
  assert.equal(comp(200), 0);
  assert.equal(comp(500), 0);
});

test('FIN-05 entrées invalides rejetées', () => {
  assert.throws(
    () => computePricing({ subtotalProductsCents: 0, distanceMeters: 0 }),
    /subtotal_invalid/);
  assert.throws(
    () => computePricing({
      subtotalProductsCents: 5000, distanceMeters: 2000, tipCents: -1 }),
    /tip_invalid/);
  assert.throws(
    () => computePricing({ subtotalProductsCents: 5000 }),
    /distance_invalid/);
  assert.equal(
    normalizePricingParams({ merchant_commission_bps: 10001 }).error,
    'pricing_param_invalid');
  assert.equal(
    normalizePricingParams({ currency: 'USD' }).error, 'currency_invalid');
  assert.equal(
    normalizePricingParams({ max_active_orders: 5 }).error,
    'pricing_param_invalid');
  assert.equal(
    normalizePricingParams({ inconnu: 1 }).error, 'pricing_param_unknown');
});

test('FIN-06 zone pilote : Longueuil refusé, Laval/Montréal OK', () => {
  assert.equal(
    quoteFees({ postal_code: 'J4K 1A1', mode: 'livraison' }).deliverable,
    false);
  assert.equal(
    quoteFees({ postal_code: 'H7N 1A1', mode: 'livraison' }).deliverable,
    true);
  assert.equal(
    quoteFees({ postal_code: 'H2X 1Y6', mode: 'livraison' }).deliverable,
    true);
});

test('cueillette : pas de livraison ni complément, service 5 %', () => {
  const f = computePricing({
    subtotalProductsCents: 5000, mode: 'cueillette', tipCents: 500,
  });
  assert.equal(f.delivery_fee_cents, 0);
  assert.equal(f.tip_cents, 0);
  assert.equal(f.complement_cents, 0);
  assert.equal(f.service_fee_cents, 250);
  assert.equal(f.commission_cents, 750);
});

test('exception commission commerce prime sur le global', () => {
  const f = computePricing({
    subtotalProductsCents: 5000, distanceMeters: 2000,
    commissionBpsOverride: 1000,
  });
  assert.equal(f.commission_cents, 500);
  assert.equal(f.merchant_net_cents, 4500);
});

test('garanti livreur : snapshot, colonnes, ancienne commande', () => {
  assert.equal(courierPayBreakdown({
    finance_snapshot: {
      delivery_fee_cents: 299, tip_cents: 0,
      complement_cents: 200, courier_guaranteed_cents: 499,
    },
  }).guaranteed_cents, 499);
  // Ancienne commande sans snapshot : aucun complément inventé.
  const legacy = courierPayBreakdown({
    delivery_fee_cents: 499, tip_cents: 200, complement_cents: 0,
  });
  assert.equal(legacy.guaranteed_cents, 699);
  assert.equal(legacy.source, 'legacy_no_complement');
});

const integration = Boolean(process.env.SOUKLY_TEST_DATABASE_URL);

test('finance intégration : devis, checkout, journal, admin, relevés', {
  skip: !integration && 'SOUKLY_TEST_DATABASE_URL non défini',
}, async () => {
  const express = (await import('express')).default;
  const { initSchema, all, get, run, close } = await import('../src/db.js');
  const { ordersRouter } = await import('../src/orders.js');
  const { financeRouter, adminFinanceRouter } =
    await import('../src/finance-routes.js');
  const { signToken } = await import('../src/auth.js');
  const { signMerchantToken } = await import('../src/merchants.js');

  await initSchema();
  await run(`TRUNCATE payout_items, payout_batches, finance_ledger,
    pricing_quotes, pricing_versions, batching_assignments,
    batching_offers, order_items, orders, products, categories,
    couriers, customers, merchants, settings
    RESTART IDENTITY CASCADE`);

  const nowIso = new Date().toISOString();
  const merchant = (await run(
    `INSERT INTO merchants (name, type, address, city, postal_code,
       country, phone, email, password_hash, status, latitude,
       longitude, legal_name, neq, gst_number, qst_number,
       responsible_name, billing_email, bank_account_holder,
       bank_institution, bank_transit, bank_account_last4,
       bank_account_ciphertext, email_verified_at, phone_verified_at,
       created_at, updated_at)
     VALUES ('Marché Finance', 'marche', '1 rue A', 'Montréal',
       'H2X 1Y6', 'Canada', '5145550100', 'finance@test.ca', 'x',
       'approuve', 45.505, -73.565, 'Finance inc.', '1234567890',
       '123456789RT0001', '1234567890TQ0001', 'Resp',
       'facture@test.ca', 'Finance inc.', '001', '12345', '6789',
       'cipher', $1, $1, $1, $1) RETURNING *`,
    nowIso,
  )).rows[0];
  assert.equal(Number(merchant.commission_pct), 15);
  await run(
    `INSERT INTO categories (key, label, sort) VALUES ('restauration', 'Restauration', 1)
     ON CONFLICT (key) DO NOTHING`,
  );
  const product = (await run(
    `INSERT INTO products (id, name, category_key, unit, price_cents,
       available, merchant_id, prepared)
     VALUES (9001, 'Plat test', 'restauration', 'piece', 5000, TRUE, $1,
       TRUE) RETURNING *`,
    merchant.id,
  )).rows[0];
  const customer = (await run(
    `INSERT INTO customers (name, phone, email, password_hash, created_at,
       email_verified_at, phone_verified_at, account_status,
       identity_verification_status)
     VALUES ('Cliente Finance', '5145550111', 'cliente@test.ca', 'x',
       $1, $1, $1, 'active', 'verified') RETURNING *`,
    nowIso,
  )).rows[0];

  const app = express();
  app.use(express.json());
  app.use('/api', ordersRouter);
  app.use('/api', financeRouter);
  app.use('/api/admin', adminFinanceRouter);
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
  const customerToken = signToken(customer);
  const merchantToken = signMerchantToken(merchant);
  const adminToken = process.env.ADMIN_TOKEN;
  const body = {
    mode: 'livraison',
    payment_method: 'cash',
    address: '100 rue Cliente',
    city: 'Montréal',
    postal_code: 'H2X 1Y6',
    country: 'Canada',
    phone: '5145550111',
    latitude: 45.510,
    longitude: -73.560,
    tip_cents: 0,
    items: [{ product_id: product.id, quantity: 1 }],
  };

  try {
    // FIN-06 : Longueuil refusé au devis.
    let res = await call('POST', '/api/pricing/quote', customerToken, {
      ...body, postal_code: 'J4K 1A1', city: 'Longueuil',
    });
    assert.equal(res.status, 422);
    assert.equal(res.json.error, 'delivery_out_of_zone');

    // Devis valide : 50 $ produits, commission 15 % côté snapshot.
    res = await call('POST', '/api/pricing/quote', customerToken, body);
    assert.equal(res.status, 201, JSON.stringify(res.json));
    assert.equal(res.json.quote.subtotal_products_cents, 5000);
    assert.equal(res.json.quote.service_fee_cents, 250);
    assert.ok(res.json.quote.delivery_fee_cents >= 299);
    assert.equal(res.json.quote.distance_is_estimate, true);
    const quoteId = res.json.quote_id;
    const quotedTotal = res.json.quote.total_cents;

    // FIN-08 : prix injecté rejeté.
    res = await call('POST', '/api/orders', customerToken, {
      ...body, total_cents: 1,
    });
    assert.equal(res.status, 400);
    assert.equal(res.json.error, 'price_mismatch');

    // Checkout consommant le devis.
    res = await call('POST', '/api/orders', customerToken, {
      ...body, quote_id: quoteId,
    });
    assert.equal(res.status, 201, JSON.stringify(res.json));
    const order = res.json.order;
    assert.equal(order.total_cents, quotedTotal);
    assert.equal(order.commission_cents, 750);
    assert.equal(order.commission_pct, 15);
    assert.equal(order.service_fee_cents, 250);
    assert.equal(order.merchant_net_cents, 4250);
    // Complément non exposé au client.
    assert.equal(order.complement_cents, undefined);

    // FIN-08 : devis consommé, pas de double usage.
    res = await call('POST', '/api/orders', customerToken, {
      ...body, quote_id: quoteId,
    });
    assert.equal(res.status, 409);
    assert.equal(res.json.error, 'quote_consumed');

    // Journal équilibré, garanti livreur = livraison + 2 $.
    const ledger = await all(
      'SELECT * FROM finance_ledger WHERE order_id = $1', order.id);
    assert.equal(ledger.reduce((s, e) => s + e.amount_cents, 0), 0);
    const courierEntry = ledger.find(
      (e) => e.entry_type === 'courier_guarantee_due');
    assert.equal(
      courierEntry.amount_cents, order.delivery_fee_cents + 200);

    // FIN-07 : nouvelle version admin, ancienne commande intacte.
    res = await call('PATCH', '/api/admin/pricing', adminToken, {
      params: { merchant_commission_bps: 2000 },
      reason: 'test FIN-07',
    });
    assert.equal(res.status, 201, JSON.stringify(res.json));
    assert.equal(res.json.pricing.version, 1);
    const after = await get('SELECT * FROM orders WHERE id = $1', order.id);
    assert.equal(after.commission_cents, 750);
    assert.equal(after.total_cents, quotedTotal);
    // Nouveau devis : nouvelle commission dans le snapshot serveur
    // (vérifié via une commande : 20 % de 50 $ = 10 $).
    res = await call('POST', '/api/orders', customerToken, body);
    assert.equal(res.status, 201, JSON.stringify(res.json));
    assert.equal(res.json.order.commission_cents, 1000);

    // Admin : résumé + simulateur + permissions.
    assert.equal((await call('GET', '/api/admin/finance/summary')).status, 401);
    res = await call('GET', '/api/admin/finance/summary', adminToken);
    assert.equal(res.status, 200);
    assert.equal(res.json.summary.orders, 2);
    assert.equal(res.json.ledger.balance_cents, 0);
    res = await call('POST', '/api/admin/finance/simulate', adminToken, {
      subtotal_products_cents: 5000, distance_meters: 2000, tip_cents: 0,
      params: { merchant_commission_bps: 1500 },
    });
    assert.equal(res.json.simulation.courier_guaranteed_cents, 499);
    assert.equal(
      res.json.simulation.contribution_after_simulated_fee_cents, 609);

    // Relevé commerce propriétaire seulement.
    res = await call(
      'GET', '/api/merchants/me/finance/statement', merchantToken);
    assert.equal(res.status, 200, JSON.stringify(res.json));
    assert.equal(res.json.totals.orders, 2);
    assert.equal(
      (await call('GET', '/api/merchants/me/finance/statement',
        customerToken)).status, 401);
  } finally {
    server.close();
    await close();
  }
});
