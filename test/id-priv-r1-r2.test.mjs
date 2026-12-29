// ID-PRIV-01-R1 + LIV-TRIP-02-R2 (revue ChatGPT 0.9.6,
// 2026-12-29) : suppression de pièce durable (tombstone,
// .quarantined jamais oublié, alerte admin) et gardes du dépôt
// revalidées FOR UPDATE dans la transaction (révocation
// concurrente de consigne / solde dû concurrent).
// Intégration seulement si SOUKLY_TEST_DATABASE_URL pointe sur
// une base Postgres JETABLE (jamais la production).
import test from 'node:test';
import assert from 'node:assert/strict';

process.env.JWT_SECRET =
  process.env.JWT_SECRET || 'test-secret-r1r2-local-0123456789';
process.env.ADMIN_TOKEN =
  process.env.ADMIN_TOKEN || 'test-admin-token-r1r2';
if (process.env.SOUKLY_TEST_DATABASE_URL) {
  process.env.DATABASE_URL = process.env.SOUKLY_TEST_DATABASE_URL;
}
delete process.env.IDENTITY_DOCS_ENABLED;

const integration = Boolean(process.env.SOUKLY_TEST_DATABASE_URL);
test('intégration ID-PRIV-01-R1 + LIV-TRIP-02-R2',
  { skip: !integration && 'SOUKLY_TEST_DATABASE_URL non défini' },
  async () => {
    const express = (await import('express')).default;
    const fs = await import('node:fs');
    const path = await import('node:path');
    const { initSchema, run, get, transaction } =
      await import('../src/db.js');
    const { ordersRouter } = await import('../src/orders.js');
    const { courierRouter, signCourierToken } =
      await import('../src/courier.js');
    const { adminIdentityVerificationRouter } =
      await import('../src/identity-verification.js');
    const {
      imagesRouter, UPLOAD_DIR, deleteSensitiveUploadedFile,
      retryPendingSensitiveDeletions,
      pendingSensitiveDeletionAlerts,
    } = await import('../src/photos.js');
    const { signToken } = await import('../src/auth.js');

    await initSchema();
    await initSchema();
    const suffix = Date.now();
    const now = new Date().toISOString();
    const png = Buffer.from(
      'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8Xw8AAwMCAO+ip1sAAAAASUVORK5CYII=',
      'base64');
    const customer = (await run(
      `INSERT INTO customers (name, phone, email, password_hash,
         created_at, email_verified_at, phone_verified_at,
         account_status, identity_verification_status)
       VALUES ('Cliente R1R2', $3, $1, 'x', $2, $2, $2,
         'active', 'verified') RETURNING *`,
      `r1r2-${suffix}@test.ca`, now,
      `514${String(suffix).slice(-7)}`,
    )).rows[0];
    const courier = (await run(
      `INSERT INTO couriers (username, name, email, phone,
         password_hash, status, created_at, email_verified_at,
         phone_verified_at, vehicle_type)
       VALUES ($1, 'Livreur R1R2', $2, $3, 'x', 'approuve',
         $4, $4, $4, 'auto') RETURNING *`,
      `r1r2-${String(suffix).slice(-6)}`,
      `r1r2-c-${suffix}@test.ca`,
      `438${String(suffix).slice(-7)}`, now,
    )).rows[0];

    const app = express();
    app.use(express.json());
    app.use('/api', ordersRouter);
    app.use('/api', courierRouter);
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
    const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
    try {
      // R1-a : .quarantined seul, aucune métadonnée (ancien bug :
      // retry effaçait la métadonnée et oubliait le fichier).
      const qKey = `piece-q-${suffix}.png`;
      fs.writeFileSync(path.join(UPLOAD_DIR, `${qKey}.quarantined`), png);
      assert.equal(await deleteSensitiveUploadedFile(qKey), true);
      assert.equal(
        fs.existsSync(path.join(UPLOAD_DIR, `${qKey}.quarantined`)),
        false);
      assert.equal(await get(
        'SELECT * FROM uploaded_files WHERE image_key = $1', qKey),
        null);

      // R1-b : échec disque durable = tombstone + alerte admin,
      // jamais servi ; retry après réparation termine.
      const dirKey = `piece-dir-${suffix}.png`;
      fs.mkdirSync(path.join(UPLOAD_DIR, dirKey));
      assert.equal(await deleteSensitiveUploadedFile(dirKey), false);
      const tomb = await get(
        'SELECT * FROM uploaded_files WHERE image_key = $1', dirKey);
      assert.ok(tomb, 'tombstone créé même sans métadonnée initiale');
      assert.equal(tomb.deletion_pending, true);
      assert.ok(tomb.deletion_attempts >= 1);
      assert.ok(tomb.deletion_last_error);
      const alerts = await pendingSensitiveDeletionAlerts();
      assert.ok(alerts.some((a) => a.image_key === dirKey));
      const adminList = await call('GET',
        '/admin/identity-verifications?status=pending', undefined,
        process.env.ADMIN_TOKEN);
      assert.equal(adminList.status, 200);
      assert.ok((adminList.data.deletion_alerts || [])
        .some((a) => a.image_key === dirKey),
        'alerte visible dans la file admin');
      let r = await fetch(`${base}/images/${dirKey}`);
      assert.equal(r.status, 404);
      // Réparation : retirer le dossier (original ou quarantaine).
      for (const p of [dirKey, `${dirKey}.quarantined`]) {
        fs.rmSync(path.join(UPLOAD_DIR, p),
          { recursive: true, force: true });
      }
      const retried = await retryPendingSensitiveDeletions();
      assert.ok(retried.done >= 1);
      assert.equal(await get(
        'SELECT * FROM uploaded_files WHERE image_key = $1', dirKey),
        null);

      // R2 : révocation concurrente de la consigne pendant
      // confirm-dropoff — le verrou FOR UPDATE fait perdre la
      // course au dépôt, jamais l'inverse.
      let orderSeq = 0;
      const mkOrder = async (collected) => (await run(
        `INSERT INTO orders (customer_id, mode, status, address,
           city, postal_code, country, phone, total_cents,
           estimated_total_cents, courier_id, picked_up_at,
           courier_trip_stage, dropoff_photo_key,
           dropoff_customer_authorized, dropoff_instruction,
           amount_collected_cents, payment_status, delivery_code,
           handover_code, created_at, updated_at)
         VALUES ($1, 'livraison', 'en_livraison', '100 rue C',
           'Montréal', 'H2X 1Y6', 'Canada', '5145550100', 1000,
           1000, $2, $3, 'en_livraison', 'preuve.jpg', TRUE,
           'Devant la porte', $4, 'collected', $5, $6, $3, $3)
         RETURNING *`,
        customer.id, courier.id, now, collected,
        String(100000 + ((suffix + (++orderSeq) * 7919) % 899999)),
        String(1000 + ((suffix + orderSeq * 104729) % 8999)),
      )).rows[0];
      const courierToken = signCourierToken(courier);

      const order1 = await mkOrder(1000);
      let release;
      const held = new Promise((res) => { release = res; });
      const revokeTx = transaction(async (db) => {
        await db.get(
          'SELECT id FROM orders WHERE id = $1 FOR UPDATE', order1.id);
        await held;
        await db.run(
          `UPDATE orders SET dropoff_customer_authorized = FALSE,
             dropoff_instruction = NULL WHERE id = $1`, order1.id);
      });
      await sleep(150);
      const dropoffPromise = call('POST',
        `/courier/deliveries/${order1.id}/confirm-dropoff`, {},
        courierToken);
      await sleep(300);
      release();
      await revokeTx;
      let res = await dropoffPromise;
      assert.equal(res.status, 409, JSON.stringify(res.data));
      assert.equal(res.data.error, 'dropoff_not_authorized');
      assert.equal((await get(
        'SELECT status FROM orders WHERE id = $1', order1.id)).status,
        'en_livraison');

      // R2-b : solde devenu dû concurrent (total corrigé à la
      // hausse sous verrou) = dépôt bloqué avec montant frais.
      const order2 = await mkOrder(1000);
      let release2;
      const held2 = new Promise((res2) => { release2 = res2; });
      const dueTx = transaction(async (db) => {
        await db.get(
          'SELECT id FROM orders WHERE id = $1 FOR UPDATE', order2.id);
        await held2;
        await db.run(
          `UPDATE orders SET final_total_cents = 1500,
             total_cents = 1500 WHERE id = $1`, order2.id);
      });
      await sleep(150);
      const dropoff2 = call('POST',
        `/courier/deliveries/${order2.id}/confirm-dropoff`, {},
        courierToken);
      await sleep(300);
      release2();
      await dueTx;
      res = await dropoff2;
      assert.equal(res.status, 409, JSON.stringify(res.data));
      assert.equal(res.data.error, 'dropoff_payment_due');
      assert.equal(res.data.amount_due_cents, 500);

      // Chemin nominal toujours ouvert : consigne valide,
      // rien dû = dépôt confirmé.
      const order3 = await mkOrder(1000);
      res = await call('POST',
        `/courier/deliveries/${order3.id}/confirm-dropoff`, {},
        courierToken);
      assert.equal(res.status, 200, JSON.stringify(res.data));
      assert.equal(res.data.order.status, 'terminee');
      void signToken;
    } finally {
      server.close();
    }
  });
