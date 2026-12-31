// LIV P0 revue ChatGPT 0.9.2 (2026-12-28) :
// LIV-OFFER-02 plafond 4 + éligibilité dure sur tous les
// chemins (force admin incluse), LIV-TRIP-03 étapes de trajet
// et picked_up_at réel, LIV-TRIP-02 dépôt interdit si paiement
// dû (décision Riad) + incident SAV.
// Intégration seulement si SOUKLY_TEST_DATABASE_URL pointe sur
// une base Postgres JETABLE (jamais la production).
import test from 'node:test';
import assert from 'node:assert/strict';

process.env.JWT_SECRET =
  process.env.JWT_SECRET || 'test-secret-liv-local-only-0123456789';
process.env.ADMIN_TOKEN =
  process.env.ADMIN_TOKEN || 'test-admin-token-liv';
if (process.env.SOUKLY_TEST_DATABASE_URL) {
  process.env.DATABASE_URL = process.env.SOUKLY_TEST_DATABASE_URL;
}

const { courierHardEligibility } =
  await import('../src/courier-assignment.js');
const { dropoffPaymentDueCents } = await import('../src/courier.js');

test('LIV-OFFER-02 éligibilité dure pure', () => {
  const base = {
    status: 'approuve',
    email_verified_at: 'x', phone_verified_at: 'x',
  };
  assert.equal(courierHardEligibility(base).ok, true);
  assert.equal(courierHardEligibility({ ...base, status: null }).ok, true);
  assert.equal(courierHardEligibility({ ...base, status: 'suspendu' }).ok, false);
  assert.equal(courierHardEligibility({ ...base, status: 'en_attente' }).ok, false);
  assert.equal(courierHardEligibility({ ...base, status: 'refuse' }).ok, false);
  assert.equal(courierHardEligibility({ ...base, phone_verified_at: null }).ok, false);
  assert.equal(courierHardEligibility(base, 'suspended').ok, false);
  assert.equal(courierHardEligibility(null).error, 'courier_not_found');
});

test('LIV-TRIP-02 reste dû dépôt', () => {
  const order = { total_cents: 3836, amount_collected_cents: 1000 };
  assert.equal(dropoffPaymentDueCents(order), 2836);
  assert.equal(dropoffPaymentDueCents(order, 2836), 0);
  assert.equal(dropoffPaymentDueCents(order, 9999), 0);
  assert.equal(dropoffPaymentDueCents(
    { final_total_cents: 2000, total_cents: 3836 }, 2000), 0);
});

const integration = Boolean(process.env.SOUKLY_TEST_DATABASE_URL);
test('intégration LIV P0 HTTP + base jetable',
  { skip: !integration && 'SOUKLY_TEST_DATABASE_URL non défini' },
  async () => {
    const express = (await import('express')).default;
    const jwt = (await import('jsonwebtoken')).default;
    const { initSchema, run, get } = await import('../src/db.js');
    const { ordersRouter } = await import('../src/orders.js');
    const { courierRouter, signCourierToken } =
      await import('../src/courier.js');
    const { batchingRouter, adminBatchingRouter } =
      await import('../src/batching.js');
    const {
      identityVerificationRouter, adminIdentityVerificationRouter,
    } = await import('../src/identity-verification.js');
    const { imagesRouter } = await import('../src/photos.js');
    const { signToken } = await import('../src/auth.js');
    const fs = await import('node:fs');
    const path = await import('node:path');
    const { UPLOAD_DIR } = await import('../src/photos.js');
    const { JWT_SECRET } = await import('../src/security.js');

    await initSchema();
    await initSchema();
    const suffix = Date.now();
    const now = new Date().toISOString();
    let seq = 0;
    const merchant = (await run(
      `INSERT INTO merchants (name, type, types, address, city, postal_code,
         phone, email, password_hash, status, created_at, updated_at,
         email_verified_at, phone_verified_at, latitude, longitude,
         prep_time_minutes)
       VALUES ('Commerce LIV', 'marche', ARRAY['marche'], '1 rue C',
         'Montréal', 'H2X 1Y6', '5145550101', $1, 'x', 'approuve',
         $2, $2, $2, $2, 45.505, -73.565, 5) RETURNING *`,
      `commerce-liv-${suffix}@test.ca`, now,
    )).rows[0];
    const customer = (await run(
      `INSERT INTO customers (name, phone, email, password_hash, created_at,
         email_verified_at, phone_verified_at, account_status)
       VALUES ('Cliente LIV', $3, $1, 'x', $2, $2, $2, 'active')
       RETURNING *`,
      `cliente-liv-${suffix}@test.ca`, now,
      `514${String(suffix).slice(-7)}`,
    )).rows[0];
    const mkCourier = async (n, extra = {}) => (await run(
      `INSERT INTO couriers (username, name, email, phone, password_hash,
         status, created_at, email_verified_at, phone_verified_at,
         vehicle_type, batching_available)
       VALUES ($1, $2, $3, $4, 'x', $5, $6, $7, $8, 'auto', TRUE)
       RETURNING *`,
      `livreur-liv-${n}-${String(suffix).slice(-6)}`, `Livreur ${n}`,
      `livreur-liv-${n}-${suffix}@test.ca`,
      `438${String(suffix + n).slice(-7)}`,
      extra.status ?? 'approuve', now,
      extra.emailVerified === false ? null : now,
      extra.phoneVerified === false ? null : now,
    )).rows[0];
    const courier = await mkCourier(1);
    const suspended = await mkCourier(2, { status: 'suspendu' });
    const unverified = await mkCourier(3, { phoneVerified: false });
    const pending = await mkCourier(4, { status: 'en_attente' });
    await run(
      `INSERT INTO courier_live_positions (courier_id, lat, lng, updated_at)
       VALUES ($1, 45.505, -73.565, $2)`, courier.id, now);

    const mkOrder = async ({
      status = 'prete', courierId = null, requested = true,
    } = {}) => {
      seq += 1;
      return (await run(
        `INSERT INTO orders (customer_id, merchant_id, mode, status,
           address, city, postal_code, country, phone,
           delivery_fee_cents, tip_cents, total_cents, courier_id,
           courier_requested_at, pickup_latitude, pickup_longitude,
           delivery_latitude, delivery_longitude, accepted_at,
           delivery_code, handover_code, payment_method,
           created_at, updated_at)
         VALUES ($1, $2, 'livraison', $3, '100 rue Cliente', 'Montréal',
           'H2X 1Y6', 'Canada', '5145550100', 299, 0, 3836, $4,
           $5, 45.505, -73.565, 45.51, -73.56, $6, $7, $8, 'cash',
           $6, $6) RETURNING *`,
        customer.id, merchant.id, status, courierId,
        requested ? now : null, now,
        String(800000 + ((suffix + seq * 137) % 199999)),
        String(1000 + ((suffix + seq * 31) % 8999)),
      )).rows[0];
    };

    const app = express();
    app.use(express.json());
    app.use('/api', ordersRouter);
    app.use('/api', courierRouter);
    app.use('/api', batchingRouter);
    app.use('/api', identityVerificationRouter);
    app.use('/api/admin', adminBatchingRouter);
    app.use('/api/admin', adminIdentityVerificationRouter);
    app.use('/api/images', imagesRouter);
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
    const token = signCourierToken(courier);
    // Batching activé pour ce test seulement, modes au plafond 4,
    // restauré désactivé à la fin (jamais activé en production).
    const prevConfig = await get(
      "SELECT value FROM settings WHERE key = 'smart_batching'");
    await run(
      `INSERT INTO settings (key, value, updated_at)
       VALUES ('smart_batching', $1, $2)
       ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value,
         updated_at = EXCLUDED.updated_at`,
      JSON.stringify({
        enabled: true,
        modes: {
          normal: { max_orders: 4, max_added_delay_minutes: 60 },
          high: { max_orders: 4, max_added_delay_minutes: 60 },
          shortage: { max_orders: 4, max_added_delay_minutes: 60 },
        },
      }), now);

    try {
      // --- LIV-OFFER-02 : force admin ne contourne pas
      // l'éligibilité dure (suspendu / non vérifié / en attente).
      for (const bad of [suspended, unverified, pending]) {
        const order = await mkOrder();
        const res = await call('POST', '/admin/batching/assign', {
          order_id: order.id, courier_id: bad.id, force: true,
        }, adminToken);
        assert.equal(res.status, 409, JSON.stringify(res.data));
        assert.equal(res.data.error, 'courier_not_eligible');
        const row = await get(
          'SELECT courier_id FROM orders WHERE id = $1', order.id);
        assert.equal(row.courier_id, null);
        // PATCH admin historique : même refus.
        const patch = await call('PATCH', `/orders/${order.id}/assign`,
          { courier_id: bad.id }, adminToken);
        assert.equal(patch.status, 409, JSON.stringify(patch.data));
        assert.equal(patch.data.error, 'courier_not_eligible');
      }

      // --- Plafond 4 concurrent, attribution admin forcée :
      // 3 actives + 2 attributions concurrentes = une seule gagne.
      for (let i = 0; i < 3; i++) {
        await mkOrder({ status: 'en_livraison', courierId: courier.id });
      }
      const raceA = await mkOrder();
      const raceB = await mkOrder();
      const [ra, rb] = await Promise.all([
        call('POST', '/admin/batching/assign', {
          order_id: raceA.id, courier_id: courier.id, force: true,
        }, adminToken),
        call('POST', '/admin/batching/assign', {
          order_id: raceB.id, courier_id: courier.id, force: true,
        }, adminToken),
      ]);
      assert.deepEqual([ra.status, rb.status].sort(), [200, 409],
        JSON.stringify([ra.data, rb.data]));
      const loser = ra.status === 409 ? ra : rb;
      assert.equal(loser.data.error, 'batching_max_orders');
      let active = await get(
        `SELECT COUNT(*)::int AS n FROM orders WHERE courier_id = $1
          AND status IN ('en_preparation', 'prete', 'en_livraison')`,
        courier.id);
      assert.equal(active.n, 4);

      // 5e refusée partout : historique, PATCH, admin force.
      const fifth = await mkOrder();
      let res = await call('POST',
        `/courier/requests/${fifth.id}/accept`,
        { expected_vehicle_ownership: 'personnel',
          expected_guaranteed_cents: 299 }, token);
      assert.equal(res.status, 409);
      assert.equal(res.data.error, 'batching_max_orders');
      res = await call('PATCH', `/orders/${fifth.id}/assign`,
        { courier_id: courier.id }, adminToken);
      assert.equal(res.status, 409);
      assert.equal(res.data.error, 'batching_max_orders');
      res = await call('POST', '/admin/batching/assign', {
        order_id: fifth.id, courier_id: courier.id, force: true,
      }, adminToken);
      assert.equal(res.status, 409);
      assert.equal(res.data.error, 'batching_max_orders');

      // Offres proposées = capacité réservée : libérer une
      // active (3), proposer 1 offre, nouvelle attribution
      // refusée (3 + 1 réservée = 4).
      await run(
        `UPDATE orders SET status = 'terminee' WHERE id = (
           SELECT id FROM orders WHERE courier_id = $1
             AND status = 'en_livraison' ORDER BY id LIMIT 1)`,
        courier.id);
      const offerOrder = await mkOrder();
      const offer = (await run(
        `INSERT INTO batching_offers (order_id, courier_id, status, mode,
           earnings_cents, expires_at, created_at)
         VALUES ($1, $2, 'proposed', 'normal', 499, $3, $4)
         RETURNING *`,
        offerOrder.id, courier.id,
        new Date(Date.now() + 60000).toISOString(), now,
      )).rows[0];
      res = await call('PATCH', `/orders/${fifth.id}/assign`,
        { courier_id: courier.id }, adminToken);
      assert.equal(res.status, 409);
      assert.equal(res.data.error, 'batching_max_orders');
      // Accepter l'offre convertit la réservation : OK, retour à 4.
      res = await call('POST',
        `/courier/batching/offers/${offer.id}/accept`, {}, token);
      assert.equal(res.status, 200, JSON.stringify(res.data));
      active = await get(
        `SELECT COUNT(*)::int AS n FROM orders WHERE courier_id = $1
          AND status IN ('en_preparation', 'prete', 'en_livraison')`,
        courier.id);
      assert.equal(active.n, 4);

      // --- LIV-TRIP-03 : étapes distinctes, picked_up_at réel.
      const trip = await mkOrder({
        status: 'prete', courierId: courier.id, requested: false });
      // (5 actives en base de test : le trajet ne dépend pas du
      // plafond, déjà prouvé ci-dessus.)
      res = await call('POST', `/courier/deliveries/${trip.id}/start`,
        {}, token);
      assert.equal(res.status, 200, JSON.stringify(res.data));
      assert.equal(res.data.order.picked_up_at, null);
      assert.equal(res.data.order.courier_trip_stage, 'en_route_commerce');
      // Remise et départ client refusés avant ramassage.
      res = await call('POST', `/courier/deliveries/${trip.id}/depart`,
        {}, token);
      assert.equal(res.status, 409);
      assert.equal(res.data.error, 'pickup_not_confirmed');
      res = await call('POST', `/courier/deliveries/${trip.id}/confirm`,
        { handover_code: trip.handover_code }, token);
      assert.equal(res.status, 409);
      assert.equal(res.data.error, 'pickup_not_confirmed');
      res = await call('POST', `/courier/deliveries/${trip.id}/picked-up`,
        {}, token);
      assert.equal(res.status, 200);
      assert.ok(res.data.order.picked_up_at);
      assert.equal(res.data.order.courier_trip_stage, 'ramassage_confirme');
      res = await call('POST', `/courier/deliveries/${trip.id}/depart`,
        {}, token);
      assert.equal(res.status, 200);
      assert.equal(res.data.order.courier_trip_stage, 'en_livraison');
      res = await call('POST', `/courier/deliveries/${trip.id}/depart`,
        {}, token);
      assert.equal(res.status, 200); // idempotent

      // --- LIV-TRIP-02 : dépôt interdit si paiement dû.
      // Consigne client enregistrée (sinon dropoff_not_authorized
      // avant le contrôle paiement).
      await run(
        `UPDATE orders SET dropoff_photo_key = 'preuve.jpg',
           dropoff_customer_authorized = TRUE,
           dropoff_instruction_source = 'checkout' WHERE id = $1`,
        trip.id);
      res = await call('POST',
        `/courier/deliveries/${trip.id}/confirm-dropoff`,
        { dropoff_authorized: true }, token);
      assert.equal(res.status, 409, JSON.stringify(res.data));
      assert.equal(res.data.error, 'dropoff_payment_due');
      assert.equal(res.data.amount_due_cents, 3836);
      assert.equal(res.data.incident_available, true);
      // Partiel déclaré : toujours bloqué, reste exact.
      res = await call('POST',
        `/courier/deliveries/${trip.id}/confirm-dropoff`,
        { dropoff_authorized: true, amount_collected_cents: 1000 }, token);
      assert.equal(res.status, 409);
      assert.equal(res.data.amount_due_cents, 2836);
      const still = await get(
        'SELECT status, payment_status FROM orders WHERE id = $1', trip.id);
      assert.equal(still.status, 'en_livraison');
      assert.notEqual(still.payment_status, 'collected');
      // Incident SAV créable, dédupliqué.
      res = await call('POST', `/courier/deliveries/${trip.id}/incident`,
        {}, token);
      assert.equal(res.status, 201, JSON.stringify(res.data));
      assert.equal(res.data.incident.status, 'open');
      const again = await call('POST',
        `/courier/deliveries/${trip.id}/incident`, {}, token);
      assert.equal(again.status, 200);
      assert.equal(again.data.incident.id, res.data.incident.id);
      // Paiement complet déclaré : dépôt permis, collected.
      res = await call('POST',
        `/courier/deliveries/${trip.id}/confirm-dropoff`,
        { dropoff_authorized: true, amount_collected_cents: 3836 }, token);
      assert.equal(res.status, 200, JSON.stringify(res.data));
      assert.equal(res.data.order.status, 'terminee');
      assert.equal(res.data.order.payment_status, 'collected');
      // --- Comptant ET débit réservés aux vérifiés par pièce
      // (Riad 20 h 34). Garde devis + checkout.
      await run(
        `INSERT INTO categories (key, label, sort)
         VALUES ('restauration', 'Restauration', 1)
         ON CONFLICT (key) DO NOTHING`);
      // Profil commerce complet (checkout marketplace).
      await run(
        `UPDATE merchants SET legal_name = 'Commerce LIV inc.',
           neq = '1234567890', gst_number = '123456789RT0001',
           qst_number = '1234567890TQ0001', responsible_name = 'Resp',
           billing_email = email, bank_account_holder = 'Commerce',
           bank_institution = '001', bank_transit = '12345',
           bank_account_ciphertext = 'cipher', bank_account_last4 = '6789'
         WHERE id = $1`, merchant.id);
      const productId = 920000 + (suffix % 70000);
      await run(
        `INSERT INTO products (id, name, category_key, unit, price_cents,
           available, merchant_id, prepared)
         VALUES ($1, 'Plat LIV', 'restauration', 'piece', 5000, TRUE,
           $2, TRUE) ON CONFLICT (id) DO NOTHING`,
        productId, merchant.id);
      const customerToken = signToken(customer);
      const checkoutBody = {
        mode: 'livraison', address: '100 rue Cliente',
        city: 'Montréal', postal_code: 'H2X 1Y6', country: 'Canada',
        phone: '5145550100', latitude: 45.51, longitude: -73.56,
        tip_cents: 0, items: [{ product_id: productId, quantity: 1 }],
      };
      res = await call('POST', '/pricing/quote',
        { ...checkoutBody, payment_method: 'cash' }, customerToken);
      assert.equal(res.status, 403, JSON.stringify(res.data));
      assert.equal(res.data.error,
        'payment_requires_identity_verification');
      res = await call('POST', '/orders',
        { ...checkoutBody, payment_method: 'cash' }, customerToken);
      assert.equal(res.status, 403);
      assert.equal(res.data.error,
        'payment_requires_identity_verification');
      // Débit : aussi refusé sans vérification, devis + checkout.
      res = await call('POST', '/pricing/quote',
        { ...checkoutBody, payment_method: 'debit' }, customerToken);
      assert.equal(res.status, 403, JSON.stringify(res.data));
      assert.equal(res.data.error,
        'payment_requires_identity_verification');
      res = await call('POST', '/orders',
        { ...checkoutBody, payment_method: 'debit' }, customerToken);
      assert.equal(res.status, 403);
      assert.equal(res.data.error,
        'payment_requires_identity_verification');

      // Upload pièce sans consentement refusé, avec = pending.
      const png = Buffer.from(
        'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8Xw8AAwMCAO+ip1sAAAAASUVORK5CYII=',
        'base64');
      const uploadIdentity = async (token2, consent) => {
        const form = new FormData();
        form.append('photo', new Blob([png], { type: 'image/png' }),
          'piece.png');
        form.append('document_type', 'driver_license');
        if (consent) form.append('consent', 'true');
        const r = await fetch(
          `${base}/auth/me/identity-verification`, {
            method: 'POST',
            headers: { Authorization: `Bearer ${token2}` },
            body: form,
          });
        return { status: r.status, data: await r.json() };
      };
      // ID-PRIV-01 : upload fermé par défaut (fail-closed).
      delete process.env.IDENTITY_DOCS_ENABLED;
      res = await uploadIdentity(customerToken, true);
      assert.equal(res.status, 503, JSON.stringify(res.data));
      assert.equal(res.data.error, 'identity_docs_disabled');
      assert.match(res.data.message, /comptant et le débit/);
      process.env.IDENTITY_DOCS_ENABLED = '1';
      res = await uploadIdentity(customerToken, false);
      assert.equal(res.status, 400);
      assert.equal(res.data.error, 'identity_consent_required');
      res = await uploadIdentity(customerToken, true);
      assert.equal(res.status, 201, JSON.stringify(res.data));
      assert.equal(res.data.identity_verification.status, 'pending');
      assert.equal(res.data.identity_verification.delivery_payment_allowed,
        false);
      const pendingRow = await get(
        'SELECT identity_image_key FROM customers WHERE id = $1',
        customer.id);
      assert.ok(pendingRow.identity_image_key);
      const imagePath = path.join(UPLOAD_DIR, pendingRow.identity_image_key);
      assert.equal(fs.existsSync(imagePath), true);
      // Image jamais publique : sans signature = 404.
      let imgRes = await fetch(
        `${base}/images/${pendingRow.identity_image_key}`);
      assert.equal(imgRes.status, 404);
      // Admin : liste + URL signée courte lisible.
      res = await call('GET', '/admin/identity-verifications',
        undefined, adminToken);
      assert.equal(res.status, 200, JSON.stringify(res.data));
      const request = res.data.requests.find(
        (r) => r.customer_id === customer.id);
      assert.ok(request?.image_url);
      imgRes = await fetch(base.replace(/\/api$/, '') + request.image_url);
      assert.equal(imgRes.status, 200);
      // Approbation : verified, image supprimée disque + méta.
      res = await call('POST',
        `/admin/identity-verifications/${customer.id}/decision`,
        { decision: 'approve' }, adminToken);
      assert.equal(res.status, 200, JSON.stringify(res.data));
      assert.equal(res.data.identity_verification.status, 'verified');
      assert.equal(res.data.identity_verification.delivery_payment_allowed,
        true);
      assert.equal(fs.existsSync(imagePath), false);
      const meta = await get(
        'SELECT * FROM uploaded_files WHERE image_key = $1',
        pendingRow.identity_image_key);
      assert.equal(meta, null);
      // Comptant et débit maintenant acceptés au devis.
      for (const method of ['cash', 'debit']) {
        res = await call('POST', '/pricing/quote',
          { ...checkoutBody, payment_method: method }, customerToken);
        assert.equal(res.status, 201, JSON.stringify(res.data));
      }

      // Refus avec motif + image supprimée (2e cliente).
      const customer2 = (await run(
        `INSERT INTO customers (name, phone, email, password_hash,
           created_at, email_verified_at, phone_verified_at,
           account_status)
         VALUES ('Cliente LIV 2', $3, $1, 'x', $2, $2, $2, 'active')
         RETURNING *`,
        `cliente-liv2-${suffix}@test.ca`, now,
        `514${String(suffix + 7).slice(-7)}`,
      )).rows[0];
      const token2 = signToken(customer2);
      res = await uploadIdentity(token2, true);
      assert.equal(res.status, 201);
      const row2 = await get(
        'SELECT identity_image_key FROM customers WHERE id = $1',
        customer2.id);
      res = await call('POST',
        `/admin/identity-verifications/${customer2.id}/decision`,
        { decision: 'refuse' }, adminToken);
      assert.equal(res.status, 400);
      assert.equal(res.data.error, 'identity_refusal_reason_required');
      res = await call('POST',
        `/admin/identity-verifications/${customer2.id}/decision`,
        { decision: 'refuse', reason: 'Photo illisible' }, adminToken);
      assert.equal(res.status, 200);
      assert.equal(res.data.identity_verification.status, 'refused');
      assert.equal(res.data.identity_verification.refusal_reason,
        'Photo illisible');
      assert.equal(
        fs.existsSync(path.join(UPLOAD_DIR, row2.identity_image_key)),
        false);
      // Retrait par la cliente, puis vérification manuelle admin
      // (compte de Riad : pas de verrouillage comptant).
      res = await call('DELETE', '/auth/me/identity-verification',
        undefined, token2);
      assert.equal(res.status, 200);
      assert.equal(res.data.identity_verification.status, 'none');
      res = await call('POST',
        `/admin/identity-verifications/${customer2.id}/manual-verify`,
        { document_type: 'passport' }, adminToken);
      assert.equal(res.status, 200, JSON.stringify(res.data));
      assert.equal(res.data.identity_verification.status, 'verified');
      void JWT_SECRET;
    } finally {
      if (prevConfig) {
        await run(
          `UPDATE settings SET value = $1, updated_at = $2
            WHERE key = 'smart_batching'`, prevConfig.value, now);
      } else {
        await run("DELETE FROM settings WHERE key = 'smart_batching'");
      }
      server.close();
    }
  });
