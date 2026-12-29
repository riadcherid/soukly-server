// Tests d'attaque/régression lot P1 (audit ChatGPT 2026-12-28) :
// S06 rate-limit persistant + route normalisée + HMAC codes +
// bcrypt async/72 octets ; B05 idempotence/compteur journalier/
// codes crypto ; B06 avis produits livrés + DTO + mine masqué ;
// S07 secrets/banque v2/OAuth ; I01 outbox/préférences/jetons ;
// I02 migrations/purchase_price/export-anonymisation.
// Intégration seulement si SOUKLY_TEST_DATABASE_URL pointe sur une
// base Postgres JETABLE (jamais la production).
import test from 'node:test';
import assert from 'node:assert/strict';

// I01 déterministe : pas de worker outbox en arrière-plan pendant
// ce test (livraison manuelle via processOutboxOnce), sinon il
// réclame l'événement avant le traitement manuel (course).
process.env.NODE_ENV = 'test';
process.env.OUTBOX_DISABLED = '1';

process.env.JWT_SECRET =
  process.env.JWT_SECRET || 'test-secret-p1-local-only-0123456789';
process.env.ADMIN_TOKEN =
  process.env.ADMIN_TOKEN || 'test-admin-token-p1';
if (process.env.SOUKLY_TEST_DATABASE_URL) {
  process.env.DATABASE_URL = process.env.SOUKLY_TEST_DATABASE_URL;
}

const {
  normalizeRoutePath,
  createPersistentRateLimiter,
  rateLimit,
} = await import('../src/rate-limit.js');
const {
  hashCode,
  hashVerificationCode,
  matchesVerificationCode,
  isLoginBlocked,
  recordLoginFailure,
  resetLoginFailures,
} = await import('../src/verification.js');
const {
  newPasswordError,
  hashPassword,
  verifyPassword,
  secretStrength,
  productionSecretIssues,
  redactForLog,
} = await import('../src/security.js');
const {
  orderPayloadHash,
  canonicalJson,
  torontoDay,
  nextDailyNumber,
  isCodeCollision,
  idempotencyKeyRequired,
} = await import('../src/orders.js');
const { deliveredProducts, serializeReview } =
  await import('../src/reviews.js');
const {
  encryptBankAccountNumber,
  decryptBankAccountNumber,
  reencryptBankAccountNumber,
  bankEncryptionVersion,
} = await import('../src/merchants.js');
const { isAllowedRedirectUri } = await import('../src/google.js');
const {
  enqueueOutbox,
  processOutboxOnce,
  outboxBackoffSeconds,
} = await import('../src/outbox.js');

// --- S06 unitaire ---

test('S06 route normalisée : les ids partagent le quota', () => {
  assert.equal(normalizeRoutePath('/api/orders/123/messages'),
    '/api/orders/:id/messages');
  assert.equal(normalizeRoutePath('/api/orders/124/messages'),
    '/api/orders/:id/messages');
  assert.equal(
    normalizeRoutePath('/api/track/abcdefghijklmnopqrstuvwxyz0123456789'),
    '/api/track/:id');
  assert.equal(normalizeRoutePath('/api/auth/login'), '/api/auth/login');
});

test('S06 codes HMAC : nouveau format, ancien SHA-256 encore accepté', () => {
  const stored = hashVerificationCode('123456');
  assert.ok(stored.startsWith('hmac:v1:'));
  assert.notEqual(stored, hashCode('123456'));
  assert.equal(matchesVerificationCode('123456', stored), true);
  assert.equal(matchesVerificationCode('000000', stored), false);
  // Code émis avant le déploiement (SHA-256 simple, TTL 10 min).
  assert.equal(matchesVerificationCode('123456', hashCode('123456')), true);
  assert.equal(matchesVerificationCode('123457', hashCode('123456')), false);
});

test('S06 mot de passe : 72 octets max, pas de tronquage silencieux', async () => {
  assert.equal(newPasswordError('court'), 'password_too_short');
  assert.equal(newPasswordError('a'.repeat(72)), null);
  assert.equal(newPasswordError('a'.repeat(73)), 'password_too_long');
  // Multioctet : 37 × « é » = 74 octets UTF-8.
  assert.equal(newPasswordError('é'.repeat(37)), 'password_too_long');
  const hash = await hashPassword('mot-de-passe-test-12');
  assert.equal(await verifyPassword('mot-de-passe-test-12', hash), true);
  assert.equal(await verifyPassword('autre-mot-de-passe', hash), false);
  assert.equal(await verifyPassword('x', null), false);
  assert.equal(await verifyPassword('x', 'pas-un-hash'), false);
});

// --- B05 unitaire ---

test('B05 hash canonique : ordre des articles et types indifférents', () => {
  const a = orderPayloadHash({
    mode: 'livraison', merchant_id: 7, address: ' 1 rue ',
    items: [
      { product_id: 2, quantity: 1 },
      { product_id: 1, quantity: '3' },
    ],
  });
  const b = orderPayloadHash({
    mode: 'livraison', merchant_id: '7', address: '1 rue',
    items: [
      { product_id: 1, quantity: 3 },
      { product_id: 2, quantity: 1 },
    ],
  });
  assert.equal(a, b);
  const c = orderPayloadHash({
    mode: 'livraison', merchant_id: 8, address: '1 rue',
    items: [{ product_id: 1, quantity: 3 }],
  });
  assert.notEqual(a, c);
  assert.equal(canonicalJson({ b: 1, a: { d: 2, c: 3 } }),
    '{"a":{"c":3,"d":2},"b":1}');
  assert.match(torontoDay(new Date('2026-12-29T04:30:00Z')),
    /^2026-12-28$/);
  assert.equal(isCodeCollision(
    { code: '23505', constraint: 'idx_orders_handover_code_active' }),
  true);
  assert.equal(isCodeCollision(
    { code: '23505', constraint: 'idx_orders_customer_idempotency' }),
  false);
  assert.equal(idempotencyKeyRequired({}), false);
  assert.equal(
    idempotencyKeyRequired({ REQUIRE_IDEMPOTENCY_KEYS: 'true' }), true);
});

// --- B06 unitaire ---

test('B06 produits livrés : manquant, remplacement, ligne manuelle', () => {
  const delivered = deliveredProducts([
    { product_id: 1, status: 'collecte', product_name: 'A' },
    { product_id: 2, status: 'manquant', product_name: 'B' },
    {
      product_id: 3, status: 'manquant', product_name: 'C',
      replacement_product_id: 9, replacement_product_name: 'R',
    },
    { product_id: null, status: 'a_collecter', product_name: 'Colis' },
    { product_id: 4, status: 'a_collecter', product_name: 'D' },
  ]);
  assert.deepEqual(delivered.map((d) => d.id), [1, 9, 4]);
  assert.equal(delivered[1].name, 'R');
});

test('B06 DTO : public minimal, auteur avec motif de masquage', () => {
  const row = {
    id: 5, order_id: 42, reviewer_id: 7, reviewer_role: 'client',
    reviewer_first_name: 'Riad', reviewer_last_name: 'Cherid',
    target_id: 3, target_type: 'merchant', target_label: 'Marché',
    rating: 1, comment: 'x', tags: [], photos: ['a.jpg'],
    moderation_status: 'masque', moderation_reason: 'Insultes',
    reports_count: 2,
    created_at: '2026-12-28T10:00:00.000Z',
    updated_at: '2026-12-28T10:00:00.000Z',
  };
  const pub = serializeReview(row);
  assert.equal('order_id' in pub, false);
  assert.equal('reviewer_id' in pub, false);
  assert.equal('photo_keys' in pub, false);
  assert.equal('moderation_reason' in pub, false);
  const own = serializeReview(row, { audience: 'owner' });
  assert.equal(own.moderation_status, 'masque');
  assert.equal(own.moderation_reason, 'Insultes');
  assert.equal(own.order_id, 42);
});

// --- S07 unitaire ---

test('S07 secrets : robustesse sans verrouiller Riad', () => {
  assert.equal(secretStrength(''), 'invalid');
  assert.equal(secretStrength('dev-secret-change-me'), 'invalid');
  assert.equal(secretStrength('court'), 'invalid');
  assert.equal(secretStrength('x'.repeat(20)), 'weak');
  assert.equal(secretStrength('x'.repeat(40)), 'ok');
  const weak = productionSecretIssues({
    NODE_ENV: 'production',
    JWT_SECRET: 'x'.repeat(20),
    ADMIN_TOKEN: 'petit',
  });
  assert.deepEqual(weak.fatal, []);
  assert.ok(weak.warnings.length >= 2);
  const fatal = productionSecretIssues({
    NODE_ENV: 'production', JWT_SECRET: 'dev-secret-change-me',
  });
  assert.equal(fatal.fatal.length, 1);
  assert.equal(redactForLog('écrire à riad@exemple.ca Bearer abc.def'),
    'écrire à [courriel] Bearer [jeton]');
});

test('S07 banque v2 : clé dédiée, v1 lisible, migration non destructive', () => {
  const savedBank = process.env.MERCHANT_BANK_ENCRYPTION_KEY;
  const savedJwt = process.env.JWT_SECRET;
  try {
    delete process.env.MERCHANT_BANK_ENCRYPTION_KEY;
    process.env.JWT_SECRET = 'jwt-secret-test-0123456789abcdef';
    assert.equal(bankEncryptionVersion(), 'v1');
    const v1 = encryptBankAccountNumber('7654321');
    assert.ok(v1.startsWith('v1:'));
    assert.equal(decryptBankAccountNumber(v1), '7654321');
    assert.equal(reencryptBankAccountNumber(v1).status, 'skipped');

    process.env.MERCHANT_BANK_ENCRYPTION_KEY =
      'cle-banque-dediee-test-0123456789abcdef';
    assert.equal(bankEncryptionVersion(), 'v2');
    const v2 = encryptBankAccountNumber('7654321');
    assert.ok(v2.startsWith('v2:'));
    // L'ancien v1 reste lisible après définition de la clé dédiée.
    assert.equal(decryptBankAccountNumber(v1), '7654321');
    const migrated = reencryptBankAccountNumber(v1);
    assert.equal(migrated.status, 'migrated');
    assert.ok(migrated.ciphertext.startsWith('v2:'));
    assert.equal(decryptBankAccountNumber(migrated.ciphertext), '7654321');
    assert.equal(reencryptBankAccountNumber(v2).status, 'already_current');
    assert.equal(reencryptBankAccountNumber('v1:xx:yy:zz').status, 'failed');
  } finally {
    if (savedBank === undefined) {
      delete process.env.MERCHANT_BANK_ENCRYPTION_KEY;
    } else process.env.MERCHANT_BANK_ENCRYPTION_KEY = savedBank;
    process.env.JWT_SECRET = savedJwt;
  }
});

test('S07 OAuth redirect_uri allowlist', () => {
  assert.equal(isAllowedRedirectUri('postmessage', {}), true);
  assert.equal(isAllowedRedirectUri('https://evil.example/cb', {}), false);
  assert.equal(isAllowedRedirectUri('https://soukly.example/cb', {
    OAUTH_REDIRECT_URIS: 'https://soukly.example/cb',
  }), true);
});

test('I01 backoff outbox borné', () => {
  assert.equal(outboxBackoffSeconds(1), 60);
  assert.ok(outboxBackoffSeconds(3) > outboxBackoffSeconds(2));
  assert.equal(outboxBackoffSeconds(99), 21600);
});

// --- Intégration PostgreSQL jetable ---

const integration = Boolean(process.env.SOUKLY_TEST_DATABASE_URL);
test('intégration P1 HTTP + base jetable',
  { skip: !integration && 'SOUKLY_TEST_DATABASE_URL non défini' },
  async () => {
    const express = (await import('express')).default;
    const { initSchema, run, get, all } = await import('../src/db.js');
    const { ordersRouter } = await import('../src/orders.js');
    const { reviewsRouter, adminReviewsRouter } =
      await import('../src/reviews.js');
    const { authV2Router } = await import('../src/auth-v2.js');
    const { signToken } = await import('../src/auth.js');
    const {
      registerDeviceToken, notifyCustomer,
    } = await import('../src/notifications.js');

    await initSchema();
    await initSchema();
    const suffix = Date.now();
    const now = new Date().toISOString();
    const hash = await hashPassword('mot-de-passe-test-12');

    // I02 : purchase_price 0 jamais écrasé par un redémarrage.
    const ppId = 950000 + (suffix % 40000);
    await run(
      `INSERT INTO categories (key, label, sort)
       VALUES ('boissons', 'Boissons', 1) ON CONFLICT (key) DO NOTHING`);
    await run(
      `INSERT INTO products (id, name, category_key, unit, price_cents,
         purchase_price_cents, available)
       VALUES ($1, 'Produit P1', 'boissons', 'piece', 1000, 0, TRUE)
       ON CONFLICT (id) DO UPDATE SET purchase_price_cents = 0`,
      ppId,
    );
    await initSchema();
    const pp = await get(
      'SELECT purchase_price_cents FROM products WHERE id = $1', ppId);
    assert.equal(pp.purchase_price_cents, 0);

    // S06 : limiteur persistant — 429 après seuil, survit à une
    // nouvelle instance (redémarrage simulé).
    const key = `p1-test-${suffix}`;
    const limiter = createPersistentRateLimiter({
      windowMs: 60000, max: 3, name: 'p1-test',
    });
    assert.equal((await limiter.check(key)).allowed, true);
    assert.equal((await limiter.check(key)).allowed, true);
    assert.equal((await limiter.check(key)).allowed, true);
    const blocked = await limiter.check(key);
    assert.equal(blocked.allowed, false);
    assert.ok(blocked.retry_after_seconds >= 1);
    const afterRestart = createPersistentRateLimiter({
      windowMs: 60000, max: 3, name: 'p1-test',
    });
    assert.equal((await afterRestart.check(key)).allowed, false);
    await afterRestart.reset(key);
    assert.equal((await afterRestart.check(key)).allowed, true);

    // S06 : échecs de connexion persistants.
    const loginId = `p1-login-${suffix}@test.ca`;
    for (let i = 0; i < 10; i += 1) await recordLoginFailure(loginId);
    assert.equal(await isLoginBlocked(loginId), true);
    await resetLoginFailures(loginId);
    assert.equal(await isLoginBlocked(loginId), false);

    // B05 : compteur journalier atomique en parallèle.
    const day = '2099-01-01';
    await run('DELETE FROM order_daily_counters WHERE day = $1', day);
    const numbers = await Promise.all(
      Array.from({ length: 10 }, () => nextDailyNumber({ get }, day)));
    assert.deepEqual(
      [...numbers].sort((a, b) => a - b),
      [1, 2, 3, 4, 5, 6, 7, 8, 9, 10]);

    // Fixtures commerce/client/produits.
    const merchant = (await run(
      `INSERT INTO merchants (name, type, types, address, city,
         postal_code, phone, email, password_hash, status,
         created_at, updated_at, email_verified_at, phone_verified_at,
         legal_name, neq, gst_number, qst_number, responsible_name,
         billing_email, bank_account_holder, bank_institution,
         bank_transit, bank_account_ciphertext, bank_account_last4,
         latitude, longitude)
       VALUES ('Commerce P1', 'marche', ARRAY['marche'], '1 rue',
         'Montréal', 'H2X 1Y6', '5145550101', $1, $2, 'approuve',
         $3, $3, $3, $3, 'Commerce inc', '1234567890',
         '123456789RT0001', '1234567890TQ0001', 'Contact', $1,
         'Commerce', '001', '12345', 'chiffre', '6789',
         45.505, -73.565)
       RETURNING *`,
      `commerce-p1-${suffix}@test.ca`, hash, now,
    )).rows[0];
    const mkCustomer = async (n) => (await run(
      `INSERT INTO customers (name, phone, email, password_hash,
         created_at, email_verified_at, phone_verified_at,
         account_status, identity_verification_status)
       VALUES ($3, $4, $1, $2, $5, $5, $5, 'active', 'verified')
       RETURNING *`,
      `cliente-p1-${n}-${suffix}@test.ca`, hash, `Cliente ${n}`,
      `514${String(suffix + n).slice(-7)}`, now,
    )).rows[0];
    const customer = await mkCustomer(1);
    const customer2 = await mkCustomer(2);
    const mkProduct = async (offset, name) => (await run(
      `INSERT INTO products (id, name, category_key, unit, price_cents,
         available, merchant_id)
       VALUES ($1, $2, 'boissons', 'piece', 1000, TRUE, $3)
       RETURNING *`,
      ppId + offset, name, merchant.id,
    )).rows[0];
    const prodA = await mkProduct(1, 'Produit A P1');
    const prodB = await mkProduct(2, 'Produit B P1');
    const prodR = await mkProduct(3, 'Remplacement P1');

    const app = express();
    app.use(express.json());
    // Route de test du limiteur : ids différents, même quota.
    app.get(`/things-${suffix}/:id`, rateLimit({ max: 2, force: true }),
      (req, res) => res.json({ ok: true }));
    app.use('/api', ordersRouter);
    app.use('/api', reviewsRouter);
    app.use('/api', authV2Router);
    app.use('/api/admin', adminReviewsRouter);
    const server = app.listen(0);
    const base = `http://127.0.0.1:${server.address().port}`;
    const call = async (method, path, { token, body, headers } = {}) => {
      const res = await fetch(`${base}${path}`, {
        method,
        headers: {
          'Content-Type': 'application/json',
          ...(token ? { Authorization: `Bearer ${token}` } : {}),
          ...(headers || {}),
        },
        body: body === undefined ? undefined : JSON.stringify(body),
      });
      return { status: res.status, json: await res.json().catch(() => ({})) };
    };
    try {
      // S06 middleware : /things/1, /things/2, /things/3 → 429.
      // IP de test unique via en-tête non fiable : on utilise le
      // compteur tel quel (127.0.0.1) ; max 2 sur cette route neuve.
      assert.equal((await call('GET', `/things-${suffix}/1`)).status, 200);
      assert.equal((await call('GET', `/things-${suffix}/2`)).status, 200);
      assert.equal((await call('GET', `/things-${suffix}/3`)).status, 429);

      const token = signToken(customer);
      // B05 : même clé en parallèle = une seule commande.
      const checkoutBody = {
        mode: 'cueillette',
        merchant_id: merchant.id,
        payment_method: 'cash',
        items: [{ product_id: prodA.id, quantity: 1 }],
      };
      const idemKey = `p1-checkout-${suffix}`;
      const [r1, r2] = await Promise.all([
        call('POST', '/api/orders', {
          token, body: checkoutBody,
          headers: { 'Idempotency-Key': idemKey },
        }),
        call('POST', '/api/orders', {
          token, body: checkoutBody,
          headers: { 'Idempotency-Key': idemKey },
        }),
      ]);
      assert.deepEqual([r1.status, r2.status].sort(), [200, 201]);
      assert.equal(r1.json.order.id, r2.json.order.id);
      const orderId = r1.json.order.id;
      // Même clé, corps différent = 409.
      const conflict = await call('POST', '/api/orders', {
        token,
        body: { ...checkoutBody, items: [{ product_id: prodB.id, quantity: 1 }] },
        headers: { 'Idempotency-Key': idemKey },
      });
      assert.equal(conflict.status, 409);
      assert.equal(conflict.json.error, 'idempotency_conflict');
      // Numéro journalier + order_day posés, événement outbox écrit
      // dans la transaction de création.
      const created = await get(
        'SELECT daily_number, order_day FROM orders WHERE id = $1',
        orderId);
      assert.ok(created.daily_number >= 1);
      assert.ok(created.order_day);
      const outboxRow = await get(
        `SELECT status FROM notification_outbox
          WHERE event_key = $1`,
        `new_order:${orderId}`);
      assert.ok(outboxRow);

      // B05 : clé obligatoire quand le drapeau est activé.
      process.env.REQUIRE_IDEMPOTENCY_KEYS = 'true';
      try {
        const noKey = await call('POST', '/api/orders',
          { token, body: checkoutBody });
        assert.equal(noKey.status, 400);
        assert.equal(noKey.json.error, 'idempotency_key_required');
      } finally {
        delete process.env.REQUIRE_IDEMPOTENCY_KEYS;
      }

      // B06 : commande terminée avec manquant + remplacement.
      await run(
        `UPDATE orders SET status = 'terminee' WHERE id = $1`, orderId);
      await run(
        `INSERT INTO order_items (order_id, product_id, product_name,
           quantity, unit_price_cents, line_total_cents, status)
         VALUES ($1, $2, 'Produit B P1', 1, 1000, 0, 'manquant')`,
        orderId, prodB.id,
      );
      await run(
        `UPDATE order_items SET status = 'manquant',
           replacement_product_id = $2,
           replacement_product_name = 'Remplacement P1'
          WHERE order_id = $1 AND product_id = $3`,
        orderId, prodR.id, prodA.id,
      );
      const elig = await call(
        'GET', `/api/reviews/eligibility/${orderId}`, { token });
      assert.equal(elig.status, 200);
      assert.deepEqual(
        elig.json.targets.products.map((p) => p.id), [prodR.id]);
      // Avis sur l'original jamais reçu = refusé ; remplacement ok.
      const badReview = await call('POST', '/api/reviews', {
        token,
        body: {
          order_id: orderId,
          reviews: [{
            target_type: 'product', target_id: prodA.id, rating: 5,
          }],
        },
      });
      assert.equal(badReview.status, 400);
      const goodReview = await call('POST', '/api/reviews', {
        token,
        body: {
          order_id: orderId,
          reviews: [{
            target_type: 'product', target_id: prodR.id, rating: 5,
            comment: 'Bon remplacement',
          }],
        },
      });
      assert.equal(goodReview.status, 200);
      // DTO public sans identifiants internes.
      const pub = await call(
        'GET',
        `/api/reviews?target_type=product&target_id=${prodR.id}`);
      assert.equal(pub.json.reviews.length, 1);
      assert.equal('order_id' in pub.json.reviews[0], false);
      assert.equal('reviewer_id' in pub.json.reviews[0], false);
      assert.equal('photo_keys' in pub.json.reviews[0], false);
      // Masquage admin avec motif : l'auteur le voit dans /mine.
      const reviewId = goodReview.json.reviews[0].review_id;
      const moderate = await call(
        'PATCH', `/api/admin/reviews/${reviewId}/moderate`, {
          token: process.env.ADMIN_TOKEN,
          body: { action: 'hide', reason: 'Motif test P1' },
        });
      assert.equal(moderate.status, 200);
      const mine = await call('GET', '/api/reviews/mine', { token });
      const hidden = mine.json.reviews.find(
        (r) => r.review_id === reviewId);
      assert.ok(hidden);
      assert.equal(hidden.moderation_status, 'masque');
      assert.equal(hidden.moderation_reason, 'Motif test P1');
      const pubAfter = await call(
        'GET',
        `/api/reviews?target_type=product&target_id=${prodR.id}`);
      assert.equal(pubAfter.json.reviews.length, 0);

      // I01 : outbox idempotente, retry, dead.
      const evtKey = `p1-receipt-${suffix}`;
      await enqueueOutbox(null, {
        eventKey: evtKey, type: 'receipt_email',
        payload: { order_id: orderId },
      });
      const dup = await enqueueOutbox(null, {
        eventKey: evtKey, type: 'receipt_email',
        payload: { order_id: orderId },
      });
      assert.equal(dup.enqueued, false);
      const failing = {
        sendOrderReceipt: async () => ({
          sent: false, reason: 'email_not_configured',
        }),
      };
      await processOutboxOnce({ limit: 500, deps: failing });
      let evt = await get(
        'SELECT * FROM notification_outbox WHERE event_key = $1',
        evtKey);
      assert.equal(evt.status, 'pending');
      assert.equal(evt.attempts, 1);
      assert.equal(evt.last_error, 'email_not_configured');
      await run(
        `UPDATE notification_outbox
            SET attempts = 7, next_attempt_at = now() - interval '1 minute'
          WHERE event_key = $1`, evtKey);
      await processOutboxOnce({ limit: 500, deps: failing });
      evt = await get(
        'SELECT * FROM notification_outbox WHERE event_key = $1',
        evtKey);
      assert.equal(evt.status, 'dead');

      // I01 : jeton FCM retiré à l'ancien compte du même rôle.
      const fcmToken = `fcm-p1-${suffix}`;
      await registerDeviceToken('client', customer.id, fcmToken, 'android');
      await registerDeviceToken('client', customer2.id, fcmToken, 'android');
      const tokenRows = await all(
        'SELECT owner_id FROM device_tokens WHERE token = $1', fcmToken);
      assert.deepEqual(tokenRows.map((r) => r.owner_id), [customer2.id]);

      // I01 : préférence order_updates=false respectée.
      await run(
        `UPDATE customers
            SET notification_preferences = '{"order_updates":false}'::jsonb
          WHERE id = $1`, customer.id);
      const skipped = await notifyCustomer(customer.id, {
        title: 'x', body: 'y', data: {},
      });
      assert.equal(skipped.skipped, 'preference');

      // I02 : export puis suppression anonymisante.
      await run(
        `UPDATE orders SET address = '123 rue Privée',
           phone = '5145550199', note = 'code 1234'
          WHERE id = $1`, orderId);
      const exported = await call('GET', '/api/auth/me/export', { token });
      assert.equal(exported.status, 200);
      assert.equal(exported.json.export.profile.id, customer.id);
      assert.ok(exported.json.export.orders.length >= 1);
      assert.equal(
        JSON.stringify(exported.json).includes('password_hash'), false);
      const deleted = await call('DELETE', '/api/auth/me', { token });
      assert.equal(deleted.status, 200);
      const anonOrder = await get(
        'SELECT address, phone, note, total_cents FROM orders WHERE id = $1',
        orderId);
      assert.equal(anonOrder.address, null);
      assert.equal(anonOrder.phone, null);
      assert.equal(anonOrder.note, null);
      assert.ok(anonOrder.total_cents > 0);
      const anonReview = await get(
        'SELECT comment FROM reviews WHERE id = $1', reviewId);
      assert.equal(anonReview.comment, '');

      // I02 : suppression refusée avec commande active.
      const token2 = signToken(customer2);
      const active = await call('POST', '/api/orders', {
        token: token2, body: checkoutBody,
        headers: { 'Idempotency-Key': `p1-active-${suffix}` },
      });
      assert.equal(active.status, 201);
      const refused = await call('DELETE', '/api/auth/me',
        { token: token2 });
      assert.equal(refused.status, 409);
      assert.equal(refused.json.error, 'active_orders_exist');

      // S06 : entrées invalides sans 500.
      const badLimit = await call(
        'GET', '/api/orders/mine?limit=1.5&offset=99999999999',
        { token: token2 });
      assert.equal(badLimit.status, 200);
      const badId = await call(
        'GET', '/api/reviews/eligibility/abc', { token: token2 });
      assert.equal(badId.status, 200);
    } finally {
      server.close();
    }
  });
