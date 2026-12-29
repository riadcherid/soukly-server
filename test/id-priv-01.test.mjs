// ID-PRIV-01 (P0) + LIV-TRIP-02 résiduel — revue ChatGPT 0.9.4
// (2026-12-28) : upload de pièces fail-closed, orphelin jamais
// servi, suppression quarantaine/retry, dépôt seulement avec
// consigne client enregistrée.
// Intégration seulement si SOUKLY_TEST_DATABASE_URL pointe sur
// une base Postgres JETABLE (jamais la production).
import test from 'node:test';
import assert from 'node:assert/strict';

process.env.JWT_SECRET =
  process.env.JWT_SECRET || 'test-secret-idpriv-local-0123456789';
process.env.ADMIN_TOKEN =
  process.env.ADMIN_TOKEN || 'test-admin-token-idpriv';
if (process.env.SOUKLY_TEST_DATABASE_URL) {
  process.env.DATABASE_URL = process.env.SOUKLY_TEST_DATABASE_URL;
}
delete process.env.IDENTITY_DOCS_ENABLED;

const { identityDocsEnabled } =
  await import('../src/identity-verification.js');
const { parseDropoffInstruction } = await import('../src/orders.js');

test('ID-PRIV-01 upload fermé par défaut, =1 seulement', () => {
  delete process.env.IDENTITY_DOCS_ENABLED;
  assert.equal(identityDocsEnabled(), false);
  process.env.IDENTITY_DOCS_ENABLED = '0';
  assert.equal(identityDocsEnabled(), false);
  process.env.IDENTITY_DOCS_ENABLED = 'true';
  assert.equal(identityDocsEnabled(), false);
  process.env.IDENTITY_DOCS_ENABLED = '1';
  assert.equal(identityDocsEnabled(), true);
  delete process.env.IDENTITY_DOCS_ENABLED;
});

test('LIV-TRIP-02 consigne client parsing strict', () => {
  assert.deepEqual(parseDropoffInstruction({}, 'livraison'),
    { authorized: false, instruction: null });
  assert.deepEqual(
    parseDropoffInstruction(
      { dropoff_customer_authorized: true,
        dropoff_instruction: ' Devant la porte ' }, 'livraison'),
    { authorized: true, instruction: 'Devant la porte' });
  assert.equal(
    parseDropoffInstruction(
      { dropoff_customer_authorized: 'oui' }, 'livraison').error,
    'dropoff_instruction_invalid');
  assert.deepEqual(
    parseDropoffInstruction(
      { dropoff_customer_authorized: true }, 'cueillette'),
    { authorized: false, instruction: null });
});

const integration = Boolean(process.env.SOUKLY_TEST_DATABASE_URL);
test('intégration ID-PRIV-01 + consigne dépôt',
  { skip: !integration && 'SOUKLY_TEST_DATABASE_URL non défini' },
  async () => {
    const express = (await import('express')).default;
    const fs = await import('node:fs');
    const path = await import('node:path');
    const { initSchema, run, get } = await import('../src/db.js');
    const { ordersRouter } = await import('../src/orders.js');
    const { courierRouter, signCourierToken } =
      await import('../src/courier.js');
    const {
      identityVerificationRouter, adminIdentityVerificationRouter,
    } = await import('../src/identity-verification.js');
    const {
      imagesRouter, UPLOAD_DIR, deleteSensitiveUploadedFile,
      retryPendingSensitiveDeletions, registerUploadedFile,
    } = await import('../src/photos.js');
    const { signToken } = await import('../src/auth.js');

    await initSchema();
    await initSchema();
    const suffix = Date.now();
    const now = new Date().toISOString();
    const customer = (await run(
      `INSERT INTO customers (name, phone, email, password_hash,
         created_at, email_verified_at, phone_verified_at,
         account_status, identity_verification_status)
       VALUES ('Cliente IDPRIV', $3, $1, 'x', $2, $2, $2,
         'active', 'verified') RETURNING *`,
      `idpriv-${suffix}@test.ca`, now,
      `514${String(suffix).slice(-7)}`,
    )).rows[0];
    const courier = (await run(
      `INSERT INTO couriers (username, name, email, phone,
         password_hash, status, created_at, email_verified_at,
         phone_verified_at, vehicle_type)
       VALUES ($1, 'Livreur IDPRIV', $2, $3, 'x', 'approuve',
         $4, $4, $4, 'auto') RETURNING *`,
      `idpriv-${String(suffix).slice(-6)}`,
      `idpriv-c-${suffix}@test.ca`,
      `438${String(suffix).slice(-7)}`, now,
    )).rows[0];

    const app = express();
    app.use(express.json());
    app.use('/api', ordersRouter);
    app.use('/api', courierRouter);
    app.use('/api', identityVerificationRouter);
    app.use('/api/admin', adminIdentityVerificationRouter);
    app.use('/api/images', imagesRouter);
    const server = app.listen(0);
    const base = `http://127.0.0.1:${server.address().port}/api`;
    const call = async (method, url, body, token) => {
      const r = await fetch(base + url, {
        method,
        headers: {
          'Content-Type': 'application/json',
          ...(token ? { Authorization: `Bearer ${token}` } : {}),
        },
        body: body === undefined ? undefined : JSON.stringify(body),
      });
      return { status: r.status, data: await r.json().catch(() => ({})) };
    };
    const png = Buffer.from(
      'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8Xw8AAwMCAO+ip1sAAAAASUVORK5CYII=',
      'base64');
    try {
      // 1. Upload sans flag : refusé, aucun fichier créé pour elle.
      delete process.env.IDENTITY_DOCS_ENABLED;
      const form = new FormData();
      form.append('photo', new Blob([png], { type: 'image/png' }),
        'piece.png');
      form.append('document_type', 'passport');
      form.append('consent', 'true');
      let r = await fetch(`${base}/auth/me/identity-verification`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${signToken(customer)}` },
        body: form,
      });
      assert.equal(r.status, 503);
      const denied = await r.json();
      assert.equal(denied.error, 'identity_docs_disabled');
      assert.match(denied.message, /comptant et le débit/);
      assert.doesNotMatch(denied.message, /reste disponible/);

      // 2. Orphelin sans métadonnée ni référence : jamais servi,
      // même avec une signature fabriquée.
      const orphanKey = `orphelin-${suffix}.png`;
      fs.writeFileSync(path.join(UPLOAD_DIR, orphanKey), png);
      r = await fetch(`${base}/images/${orphanKey}`);
      assert.equal(r.status, 404);
      r = await fetch(
        `${base}/images/${orphanKey}?exp=${Date.now() + 60000}&sig=x`);
      assert.equal(r.status, 404);
      fs.unlinkSync(path.join(UPLOAD_DIR, orphanKey));

      // 3. Suppression partielle : métadonnée deletion_pending =
      // inaccessible ; retry termine et efface métadonnée.
      const key = `piece-${suffix}.png`;
      fs.writeFileSync(path.join(UPLOAD_DIR, key), png);
      await registerUploadedFile({
        imageKey: key, ownerType: 'customer', ownerId: customer.id,
        purpose: 'identity_document', visibility: 'private',
        strict: true,
      });
      await run(
        `UPDATE uploaded_files SET deletion_pending = TRUE
          WHERE image_key = $1`, key);
      r = await fetch(`${base}/images/${key}`);
      assert.equal(r.status, 404);
      const retried = await retryPendingSensitiveDeletions();
      assert.ok(retried.done >= 1);
      assert.equal(fs.existsSync(path.join(UPLOAD_DIR, key)), false);
      assert.equal(await get(
        'SELECT * FROM uploaded_files WHERE image_key = $1', key), null);
      // Suppression directe idempotente.
      assert.equal(await deleteSensitiveUploadedFile(key), true);

      // 4. Dépôt sans consigne client : déclaration livreur
      // insuffisante ; consigne client authentifiée débloque
      // (paiement réglé), retrait de consigne rebloque.
      const order = (await run(
        `INSERT INTO orders (customer_id, mode, status, address,
           city, postal_code, country, phone, total_cents,
           estimated_total_cents, courier_id, picked_up_at,
           courier_trip_stage, dropoff_photo_key,
           amount_collected_cents, payment_status, delivery_code,
           handover_code, created_at, updated_at)
         VALUES ($1, 'livraison', 'en_livraison', '100 rue C',
           'Montréal', 'H2X 1Y6', 'Canada', '5145550100', 1000,
           1000, $2, $3, 'en_livraison', 'preuve.jpg', 1000,
           'collected', $4, $5, $3, $3) RETURNING *`,
        customer.id, courier.id, now,
        String(100000 + (suffix % 899999)),
        String(1000 + (suffix % 8999)),
      )).rows[0];
      const courierToken = signCourierToken(courier);
      let res = await call('POST',
        `/courier/deliveries/${order.id}/confirm-dropoff`,
        { dropoff_authorized: true }, courierToken);
      assert.equal(res.status, 409, JSON.stringify(res.data));
      assert.equal(res.data.error, 'dropoff_not_authorized');
      // Un autre client ne peut pas poser la consigne.
      const other = (await run(
        `INSERT INTO customers (name, phone, email, password_hash,
           created_at, email_verified_at, phone_verified_at,
           account_status)
         VALUES ('Autre', $3, $1, 'x', $2, $2, $2, 'active')
         RETURNING *`,
        `idpriv-other-${suffix}@test.ca`, now,
        `514${String(suffix + 3).slice(-7)}`,
      )).rows[0];
      res = await call('PATCH',
        `/orders/${order.id}/dropoff-instruction`,
        { dropoff_customer_authorized: true }, signToken(other));
      assert.equal(res.status, 404);
      // Propriétaire : consigne posée puis retirée = rebloqué.
      res = await call('PATCH',
        `/orders/${order.id}/dropoff-instruction`,
        { dropoff_customer_authorized: true,
          dropoff_instruction: 'Devant la porte' },
        signToken(customer));
      assert.equal(res.status, 200, JSON.stringify(res.data));
      assert.equal(res.data.order.dropoff_customer_authorized, true);
      assert.equal(res.data.order.dropoff_instruction_source,
        'customer_update');
      res = await call('PATCH',
        `/orders/${order.id}/dropoff-instruction`,
        { dropoff_customer_authorized: false }, signToken(customer));
      assert.equal(res.status, 200);
      res = await call('POST',
        `/courier/deliveries/${order.id}/confirm-dropoff`,
        { dropoff_authorized: true }, courierToken);
      assert.equal(res.status, 409);
      assert.equal(res.data.error, 'dropoff_not_authorized');
      // Consigne reposée : dépôt permis sans déclaration livreur.
      res = await call('PATCH',
        `/orders/${order.id}/dropoff-instruction`,
        { dropoff_customer_authorized: true }, signToken(customer));
      assert.equal(res.status, 200);
      res = await call('POST',
        `/courier/deliveries/${order.id}/confirm-dropoff`,
        {}, courierToken);
      assert.equal(res.status, 200, JSON.stringify(res.data));
      assert.equal(res.data.order.status, 'terminee');
    } finally {
      delete process.env.IDENTITY_DOCS_ENABLED;
      server.close();
    }
  });
