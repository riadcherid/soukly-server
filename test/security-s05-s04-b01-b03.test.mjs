// Tests d'attaque/régression S05, S04, B01, B03
// (audit ChatGPT 2026-12-28). Intégration seulement si
// SOUKLY_TEST_DATABASE_URL pointe sur une base Postgres JETABLE.
import test from 'node:test';
import assert from 'node:assert/strict';

process.env.JWT_SECRET =
  process.env.JWT_SECRET || 'test-secret-s05-local-only-0123456789';
process.env.ADMIN_TOKEN = process.env.ADMIN_TOKEN || 'test-admin-token-s05';
if (process.env.SOUKLY_TEST_DATABASE_URL) {
  process.env.DATABASE_URL = process.env.SOUKLY_TEST_DATABASE_URL;
}

const { verifyDangerPassword } = await import('../src/admin.js');
const {
  isValidPrivateSignature,
  privatePhotoUrl,
  stripImageExif,
} = await import('../src/photos.js');
const { isInDeliveryArea, quoteFees } = await import('../src/fees.js');
const {
  isTrackingExpired,
  publicCourierRequestOrder,
  publicTracking,
  validateCourierRequestDetails,
  validateDeliveryDetails,
} = await import('../src/orders.js');

test('S05 danger : fail closed sans mot de passe défini', async () => {
  assert.deepEqual(await verifyDangerPassword('peu-importe', null), {
    ok: false, error: 'danger_password_not_set',
  });
  assert.deepEqual(await verifyDangerPassword('', 'hash'), {
    ok: false, error: 'danger_password_required',
  });
});

test('S04 demande livreur non assignée : aucune donnée personnelle', () => {
  const dto = publicCourierRequestOrder({
    id: 7, merchant_id: 3, merchant_name: 'Commerce', mode: 'livraison',
    status: 'prete', customer_id: 42, customer_name: 'Cliente Test',
    customer_email: 'cliente@test.ca', client_name: 'Cliente Test',
    address: '123 rue Secrète', city: 'Montréal', postal_code: 'H2X 1Y6',
    phone: '5145550100', note: 'code porte 1234',
    delivery_fee_cents: 499, service_fee_cents: 0, tip_cents: 0,
    estimated_total_cents: 3000, total_cents: 3000,
    pickup_address: '1 rue Commerce', pickup_city: 'Montréal',
    delivery_latitude: 45.5, delivery_longitude: -73.5,
    package_details: 'Sac épicerie', dropoff_photo_key: 'preuve.jpg',
    delivery_distance_km: 2.5, created_at: '2026-12-28T00:00:00Z',
    updated_at: '2026-12-28T00:00:00Z',
  });
  assert.equal(dto.customer_id, null);
  assert.equal(dto.customer_name, null);
  assert.equal(dto.client_name, null);
  assert.equal(dto.address, null);
  assert.equal(dto.phone, null);
  assert.equal(dto.note, null);
  assert.equal(dto.delivery_latitude, null);
  assert.equal(dto.dropoff_photo_url, null);
  assert.deepEqual(dto.items, []);
  assert.equal(dto.postal_code, 'H2X ***');
  assert.equal(dto.city, 'Montréal');
  assert.equal(dto.pickup_address, '1 rue Commerce');
  assert.equal(dto.delivery_fee_cents, 499);
});

test('S04 preuve privée : signature courte durée obligatoire', () => {
  const url = privatePhotoUrl('preuve-test.jpg', 1000000);
  const parsed = new URL(url, 'http://localhost');
  assert.equal(isValidPrivateSignature(
    'preuve-test.jpg', parsed.searchParams.get('exp'),
    parsed.searchParams.get('sig'), 1000001,
  ), true);
  assert.equal(isValidPrivateSignature(
    'autre.jpg', parsed.searchParams.get('exp'),
    parsed.searchParams.get('sig'), 1000001,
  ), false);
  assert.equal(isValidPrivateSignature(
    'preuve-test.jpg', parsed.searchParams.get('exp'),
    parsed.searchParams.get('sig'), Number(parsed.searchParams.get('exp')) + 1,
  ), false);
  assert.equal(isValidPrivateSignature('preuve-test.jpg', null, null), false);
});

test('S04 EXIF retiré du JPEG et du PNG', () => {
  const exifPayload = Buffer.from('Exif\0\0GPSDATA', 'binary');
  const app1 = Buffer.alloc(4 + exifPayload.length);
  app1[0] = 0xff; app1[1] = 0xe1;
  app1.writeUInt16BE(exifPayload.length + 2, 2);
  exifPayload.copy(app1, 4);
  const jpeg = Buffer.concat([
    Buffer.from([0xff, 0xd8]), app1,
    Buffer.from([0xff, 0xda, 0x00, 0x08, 1, 2, 3]),
  ]);
  const cleanJpeg = stripImageExif(jpeg, 'image/jpeg');
  assert.equal(cleanJpeg.includes('GPSDATA'), false);
  assert.equal(cleanJpeg[0], 0xff);

  const chunk = (type, data) => {
    const out = Buffer.alloc(12 + data.length);
    out.writeUInt32BE(data.length, 0);
    out.write(type, 4, 'ascii');
    data.copy(out, 8);
    return out;
  };
  const png = Buffer.concat([
    Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
    chunk('IHDR', Buffer.alloc(13)),
    chunk('eXIf', Buffer.from('GPSDATA')),
    chunk('IEND', Buffer.alloc(0)),
  ]);
  const cleanPng = stripImageExif(png, 'image/png');
  assert.equal(cleanPng.includes('GPSDATA'), false);
  assert.equal(cleanPng.includes('IHDR'), true);
});

test('S04 suivi : expiration et payload minimal', () => {
  const now = Date.parse('2026-12-28T12:00:00Z');
  assert.equal(isTrackingExpired({
    status: 'prete', tracking_expires_at: '2026-12-27T12:00:00Z',
    updated_at: '2026-12-28T11:00:00Z',
  }, now), true);
  assert.equal(isTrackingExpired({
    status: 'terminee', tracking_expires_at: '2027-01-04T12:00:00Z',
    updated_at: '2026-12-25T12:00:00Z',
  }, now), true);
  assert.equal(isTrackingExpired({
    status: 'en_livraison', tracking_expires_at: '2027-01-04T12:00:00Z',
    updated_at: '2026-12-28T11:00:00Z',
  }, now), false);
  const payload = publicTracking({
    status: 'prete', city: 'Montréal', total_cents: 3000,
    payment_method: 'cash', delivery_fee_cents: 499,
    merchant_name: 'Commerce', courier_name: null,
  });
  assert.equal('delivery_city' in payload, false);
  assert.equal(payload.amount_cents, 3000);
});

test('B01 zone pilote : hors Grand Montréal refusé', () => {
  // Finance v1.0 : quoteFees = éligibilité seulement, prix par
  // distance dans le moteur financier (plus de grille par zone).
  for (const postal of ['H4L 1A1', 'H2X 1Y6', 'H7N 1A1']) {
    const q = quoteFees({ postal_code: postal, mode: 'livraison' });
    assert.equal(q.deliverable, true, postal);
    assert.equal(q.delivery_fee_cents, null, postal);
  }
  // Longueuil (J4) retiré de la zone par Riad le 2026-12-28.
  const longueuil = quoteFees({ postal_code: 'J4K 1A1', mode: 'livraison' });
  assert.equal(longueuil.deliverable, false);
  assert.equal(longueuil.delivery_fee_cents, null);
  assert.equal(longueuil.delivery_zone, 'hors-zone');
  assert.equal(validateDeliveryDetails(
    { address: '123 rue Test', city: 'Longueuil', postal_code: 'J4K 1A1',
      country: 'Canada', phone: '5145550100' }, 'livraison'),
  'delivery_out_of_zone');
  const toronto = quoteFees({ postal_code: 'M5V 1J1', mode: 'livraison' });
  assert.equal(toronto.deliverable, false);
  assert.equal(toronto.delivery_fee_cents, null);
  assert.equal(isInDeliveryArea(45.55, -73.65), true);
  assert.equal(isInDeliveryArea(43.65, -79.38), false);
});

test('B01 adresse de livraison complète exigée, cueillette libre', () => {
  const base = {
    address: '123 rue Test', city: 'Montréal',
    postal_code: 'H2X 1Y6', country: 'Canada', phone: '5145550100',
  };
  assert.equal(validateDeliveryDetails(base, 'livraison'), null);
  assert.equal(validateDeliveryDetails(
    { ...base, address: '' }, 'livraison'), 'address_required');
  assert.equal(validateDeliveryDetails(
    { ...base, city: '' }, 'livraison'), 'city_required');
  assert.equal(validateDeliveryDetails(
    { ...base, postal_code: 'M5V 1J1' }, 'livraison'),
  'delivery_out_of_zone');
  assert.equal(validateDeliveryDetails(
    { ...base, phone: '' }, 'livraison'), 'phone_required');
  assert.equal(validateDeliveryDetails({}, 'cueillette'), null);
});

test('B03/B01 demande manuelle : postal de zone et coordonnées cohérentes', () => {
  const base = {
    pickup_address: '1 rue Commerce', pickup_city: 'Montréal',
    delivery_address: '123 rue Test', delivery_city: 'Montréal',
    delivery_postal_code: 'H2X 1Y6', client_name: 'Cliente',
    client_phone: '5145550100', package_details: 'Sac',
    amount_cents: 3000, payment_method: 'cash',
  };
  assert.equal(validateCourierRequestDetails(base).error, undefined);
  assert.equal(validateCourierRequestDetails(
    { ...base, delivery_postal_code: '' }).error,
  'delivery_postal_invalid');
  assert.equal(validateCourierRequestDetails(
    { ...base, delivery_postal_code: 'M5V 1J1' }).error,
  'delivery_out_of_zone');
  assert.equal(validateCourierRequestDetails({
    ...base, delivery_latitude: 43.65, delivery_longitude: -79.38,
  }).error, 'delivery_out_of_zone');
});

const integration = Boolean(process.env.SOUKLY_TEST_DATABASE_URL);
test('intégration S05/S04/B03 HTTP + base jetable',
  { skip: !integration && 'SOUKLY_TEST_DATABASE_URL non défini' },
  async () => {
    const express = (await import('express')).default;
    const bcrypt = (await import('bcryptjs')).default;
    const jwt = (await import('jsonwebtoken')).default;
    const { initSchema, run, get } = await import('../src/db.js');
    const { adminRouter, adminSessionVersion } =
      await import('../src/admin.js');
    const { ordersRouter } = await import('../src/orders.js');
    const { courierRouter } = await import('../src/courier.js');
    const { imagesRouter, registerUploadedFile } =
      await import('../src/photos.js');
    const { JWT_SECRET } = await import('../src/security.js');

    await initSchema();
    const suffix = Date.now();
    const now = new Date().toISOString();
    const hash = bcrypt.hashSync('mot-de-passe-test-12', 10);
    const clientPhone = `514${String(suffix).slice(-7)}`;

    const customer = (await run(
      `INSERT INTO customers (name, phone, email, password_hash, created_at,
         email_verified_at, phone_verified_at, account_status)
       VALUES ('Cliente', $4, $1, $2, $3, $3, $3, 'active')
       RETURNING *`,
      `cliente-${suffix}@test.ca`, hash, now, clientPhone,
    )).rows[0];
    const merchant = (await run(
      `INSERT INTO merchants (name, type, types, address, city, postal_code,
         phone, email, password_hash, status, created_at, updated_at,
         email_verified_at, phone_verified_at, legal_name, neq,
         gst_number, qst_number, responsible_name, billing_email,
         bank_account_holder, bank_institution, bank_transit,
         bank_account_ciphertext, bank_account_last4)
       VALUES ('Commerce', 'marche', ARRAY['marche'], '1 rue Commerce',
         'Montréal', 'H2X 1Y6', '5145550101', $1, $2, 'approuve',
         $3, $3, $3, $3, 'Commerce inc', '1234567890', '123456789RT0001',
         '1234567890TQ0001', 'Contact', $1, 'Commerce', '001', '12345',
         'chiffre', '6789')
       RETURNING *`,
      `commerce-${suffix}@test.ca`, hash, now,
    )).rows[0];
    const courier = (await run(
      `INSERT INTO couriers (username, name, email, phone, password_hash,
         status, created_at, email_verified_at, phone_verified_at)
       VALUES ($1, 'Livreur', $2, $5, $3, 'approuve', $4, $4, $4)
       RETURNING *`,
      `livreur${String(suffix).slice(-8)}`,
      `livreur-${suffix}@test.ca`, hash, now, `438${String(suffix).slice(-7)}`,
    )).rows[0];

    const app = express();
    app.use(express.json());
    app.use('/api/admin', adminRouter);
    app.use('/api', ordersRouter);
    app.use('/api', courierRouter);
    app.use('/api/images', imagesRouter);
    const server = app.listen(0);
    const base = `http://127.0.0.1:${server.address().port}/api`;
    const call = async (method, path, body, token, headers = {}) => {
      const res = await fetch(base + path, {
        method,
        headers: {
          'Content-Type': 'application/json',
          ...(token ? { Authorization: `Bearer ${token}` } : {}),
          ...headers,
        },
        body: body === undefined ? undefined : JSON.stringify(body),
      });
      return { status: res.status, data: await res.json() };
    };
    try {
      const adminToken = process.env.ADMIN_TOKEN;

      // S05 : suppression sans mot de passe Zone dangereuse défini
      // (ou avec un mauvais) refusée ; globale refusée en production.
      const delNoDanger = await call(
        'POST', '/admin/customers/delete-selected',
        { ids: [customer.id] }, adminToken,
      );
      assert.equal(delNoDanger.status, 403);

      // S05 : JWT admin révoqué après revoke-all, jeton historique OK.
      const adminJwt = jwt.sign(
        { role: 'admin', email: 'admin@test.ca', asv: await adminSessionVersion() },
        JWT_SECRET, { expiresIn: '12h' },
      );
      const before = await call('GET', '/admin/customers', undefined, adminJwt);
      assert.equal(before.status, 200);
      const revoke = await call(
        'POST', '/admin/sessions/revoke-all', {}, adminToken,
      );
      assert.equal(revoke.status, 200);
      const after = await call('GET', '/admin/customers', undefined, adminJwt);
      assert.equal(after.status, 401);
      const legacy = await call('GET', '/admin/customers', undefined, adminToken);
      assert.equal(legacy.status, 200);

      // B03 : demande manuelle, aucun rattachement par téléphone,
      // idempotence par commerce, source explicite.
      const merchantToken = jwt.sign(
        { merchant_id: merchant.id, role: 'merchant', sv: 0 },
        JWT_SECRET, { expiresIn: '1h' },
      );
      const manualBody = {
        pickup_address: '1 rue Commerce', pickup_city: 'Montréal',
        pickup_postal_code: 'H2X 1Y6',
        delivery_address: '123 rue Test', delivery_city: 'Montréal',
        delivery_postal_code: 'H2X 1Y6', client_name: 'Cliente',
        client_phone: clientPhone, package_details: 'Sac',
        amount_cents: 3000, payment_method: 'cash',
        // Finance v1.0 : prix par distance estimée, coordonnées exigées.
        pickup_latitude: 45.505, pickup_longitude: -73.565,
        delivery_latitude: 45.510, delivery_longitude: -73.560,
      };
      const key = `manual-${suffix}`;
      const created = await call(
        'POST', '/merchants/me/courier-requests', manualBody,
        merchantToken, { 'Idempotency-Key': key },
      );
      assert.equal(created.status, 201, JSON.stringify(created.data));
      assert.equal(created.data.order.customer_id, null);
      assert.equal(created.data.order.order_source, 'manual_delivery');
      assert.equal(created.data.order.total_cents, 3000);
      const replay = await call(
        'POST', '/merchants/me/courier-requests', manualBody,
        merchantToken, { 'Idempotency-Key': key },
      );
      assert.equal(replay.status, 200);
      assert.equal(replay.data.order.id, created.data.order.id);

      // S04 : le livreur non assigné ne voit aucune PII.
      const courierToken = jwt.sign(
        { courier_id: courier.id, role: 'courier', sv: 0 },
        JWT_SECRET, { expiresIn: '1h' },
      );
      const requests = await call(
        'GET', '/courier/requests', undefined, courierToken,
      );
      assert.equal(requests.status, 200);
      const seen = requests.data.orders.find(
        (o) => o.id === created.data.order.id,
      );
      assert.ok(seen);
      assert.equal(seen.address, null);
      assert.equal(seen.phone, null);
      assert.equal(seen.client_name, null);
      assert.deepEqual(seen.items, []);

      // S04 : suivi expiré refusé.
      const trackingPath = created.data.order.tracking_path;
      assert.ok(trackingPath);
      const trackOk = await call(
        'GET', trackingPath.replace('/track/', '/track/'), undefined, null,
      );
      assert.equal(trackOk.status, 200);
      await run(
        'UPDATE orders SET tracking_expires_at = $1 WHERE id = $2',
        '2020-01-01T00:00:00.000Z', created.data.order.id,
      );
      const trackExpired = await call(
        'GET', trackingPath, undefined, null,
      );
      assert.equal(trackExpired.status, 404);

      // S04 : photo privée sans signature refusée même si le
      // fichier n'existe pas (pas de fuite d'existence).
      await registerUploadedFile({
        imageKey: `preuve-${suffix}.jpg`, ownerType: 'courier',
        ownerId: courier.id, purpose: 'dropoff_proof',
        orderId: created.data.order.id, visibility: 'private',
      });
      const img = await fetch(`${base}/images/preuve-${suffix}.jpg`);
      assert.equal(img.status, 404);
    } finally {
      server.close();
    }
  });
