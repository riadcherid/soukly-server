// NOTIF-01 (P0) + NOTIF-02 (P1), revue ChatGPT 0.9.3,
// 2026-12-28 : échec FCM jamais marqué « envoyé », retry avec
// backoff, jetons invalides nettoyés sans faux succès, succès
// partiel sans renvoi aux appareils déjà servis ; enqueue dans
// la transaction métier (rollback = ni événement ni orphelin).
// Intégration seulement si SOUKLY_TEST_DATABASE_URL pointe sur
// une base Postgres JETABLE (jamais la production).
import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';

process.env.NODE_ENV = 'test';
process.env.OUTBOX_DISABLED = '1';
process.env.JWT_SECRET =
  process.env.JWT_SECRET || 'test-secret-notif-local-only-0123456789';
process.env.ADMIN_TOKEN = process.env.ADMIN_TOKEN || 'test-admin-notif';
if (process.env.SOUKLY_TEST_DATABASE_URL) {
  process.env.DATABASE_URL = process.env.SOUKLY_TEST_DATABASE_URL;
}

const {
  classifyFcmFailure,
  resetFcmStateForTests,
  sendFcmMessage,
  setFetchForTests,
  tokenFingerprint,
} = await import('../src/notifications.js');
const { deliverOutboxEvent, OutboxDeliveryError } =
  await import('../src/outbox.js');

const { privateKey } = crypto.generateKeyPairSync('rsa', {
  modulusLength: 2048,
});
const fakeServiceAccount = {
  project_id: 'soukly-test',
  client_email: 'test@soukly-test.iam.gserviceaccount.com',
  private_key: privateKey.export({ type: 'pkcs8', format: 'pem' }),
};

function okJson(obj) {
  return {
    ok: true, status: 200,
    json: async () => obj, text: async () => JSON.stringify(obj),
  };
}
function failJson(status, obj) {
  return {
    ok: false, status,
    json: async () => obj, text: async () => JSON.stringify(obj),
  };
}
function mockFetch(onFcmSend) {
  const calls = [];
  const fn = async (url, options) => {
    calls.push({ url, options });
    if (String(url).includes('oauth2.googleapis.com')) {
      return okJson({ access_token: 'tok-test', expires_in: 3600 });
    }
    return onFcmSend(url, options);
  };
  fn.calls = calls;
  return fn;
}
function withFakeFcm(fetchImpl) {
  resetFcmStateForTests();
  process.env.FIREBASE_SERVICE_ACCOUNT_JSON =
    JSON.stringify(fakeServiceAccount);
  setFetchForTests(fetchImpl);
}
function clearFakeFcm() {
  resetFcmStateForTests();
  delete process.env.FIREBASE_SERVICE_ACCOUNT_JSON;
}

test('NOTIF-01 classification : 429/5xx/réseau retry, invalide nettoyé, 400 permanent', () => {
  assert.deepEqual(classifyFcmFailure(429),
    { reason: 'fcm_rate_limited', invalidToken: false, retryable: true });
  assert.equal(classifyFcmFailure(503).retryable, true);
  assert.equal(classifyFcmFailure(null).retryable, true);
  assert.deepEqual(classifyFcmFailure(404, 'UNREGISTERED'),
    { reason: 'fcm_token_invalid', invalidToken: true, retryable: false });
  assert.equal(classifyFcmFailure(400, 'INVALID_ARGUMENT').retryable, false);
  assert.equal(classifyFcmFailure(400, 'INVALID_ARGUMENT').invalidToken, false);
});

test('NOTIF-01 sendFcmMessage : panne réseau, 429, 5xx = retryable, jamais sent', async () => {
  for (const [label, onSend, reason] of [
    ['réseau', async () => { throw new Error('socket hang up'); },
      'fcm_unavailable'],
    ['429', async () => failJson(429, { error: { status: 'RESOURCE_EXHAUSTED' } }),
      'fcm_rate_limited'],
    ['503', async () => failJson(503, { error: { status: 'UNAVAILABLE' } }),
      'fcm_unavailable'],
  ]) {
    withFakeFcm(mockFetch(onSend));
    try {
      const result = await sendFcmMessage({
        token: 'jeton-test', title: 'T', body: 'B',
      });
      assert.equal(result.sent, false, label);
      assert.equal(result.retryable, true, label);
      assert.equal(result.reason, reason, label);
    } finally {
      clearFakeFcm();
    }
  }
});

test('NOTIF-01 sendFcmMessage : jeton invalide et refus permanent', async () => {
  withFakeFcm(mockFetch(async () => failJson(404, {
    error: {
      status: 'NOT_FOUND',
      details: [{ errorCode: 'UNREGISTERED' }],
    },
  })));
  try {
    const result = await sendFcmMessage({
      token: 'jeton-mort', title: 'T', body: 'B',
    });
    assert.equal(result.sent, false);
    assert.equal(result.reason, 'fcm_token_invalid');
    assert.equal(result.invalidToken, true);
    assert.equal(result.retryable, false);
  } finally {
    clearFakeFcm();
  }
  withFakeFcm(mockFetch(async () => failJson(400, {
    error: { status: 'INVALID_ARGUMENT' },
  })));
  try {
    const result = await sendFcmMessage({
      token: 'jeton-test', title: 'T', body: 'B',
    });
    assert.equal(result.sent, false);
    assert.equal(result.retryable, false);
    assert.equal(result.invalidToken, false);
  } finally {
    clearFakeFcm();
  }
});

function pushEvent(payload = {}) {
  return {
    type: 'push',
    payload: {
      owner_type: 'client', owner_id: 42,
      title: 'T', body: 'B', data: {}, ...payload,
    },
  };
}
function failure(reason, extra = {}) {
  return {
    fingerprint: 'fp-x', reason, status: null,
    retryable: false, invalid_token: false, ...extra,
  };
}

test('NOTIF-01 outbox : échec transitoire = retry, progrès partiel conservé', async () => {
  const deps = {
    notifyCustomer: async () => ({
      attempted: 2, sent: 1, already_sent: 0, invalid_cleaned: 0,
      failures: [failure('fcm_unavailable', { retryable: true })],
      sent_fingerprints: ['fp-servi'],
    }),
  };
  await assert.rejects(
    deliverOutboxEvent(pushEvent(), deps),
    (err) => {
      assert.ok(err instanceof OutboxDeliveryError);
      assert.equal(err.permanent, false);
      assert.equal(err.message, 'fcm_unavailable');
      assert.deepEqual(err.progress, ['fp-servi']);
      return true;
    },
  );
});

test('NOTIF-01 outbox : jetons invalides seuls = dead, jamais faux succès', async () => {
  const deps = {
    notifyCustomer: async () => ({
      attempted: 1, sent: 0, already_sent: 0, invalid_cleaned: 1,
      failures: [failure('fcm_token_invalid', { invalid_token: true })],
      sent_fingerprints: [],
    }),
  };
  await assert.rejects(
    deliverOutboxEvent(pushEvent(), deps),
    (err) => err.permanent === true &&
      err.message === 'fcm_token_invalid',
  );
});

test('NOTIF-01 outbox : succès partiel + invalide nettoyé = terminé', async () => {
  const deps = {
    notifyCustomer: async () => ({
      attempted: 2, sent: 1, already_sent: 0, invalid_cleaned: 1,
      failures: [failure('fcm_token_invalid', { invalid_token: true })],
      sent_fingerprints: ['fp-servi'],
    }),
  };
  const result = await deliverOutboxEvent(pushEvent(), deps);
  assert.equal(result.done, true);
});

test('NOTIF-01 outbox : aucun destinataire / déjà servi = terminé sans envoi', async () => {
  const none = {
    notifyCustomer: async () => ({
      attempted: 0, sent: 0, already_sent: 0, invalid_cleaned: 0,
      failures: [], sent_fingerprints: [],
    }),
  };
  assert.equal((await deliverOutboxEvent(pushEvent(), none)).done, true);
  const already = {
    notifyCustomer: async (id, payload, options) => {
      assert.deepEqual(options.excludeFingerprints, ['fp-servi']);
      return {
        attempted: 0, sent: 0, already_sent: 1, invalid_cleaned: 0,
        failures: [], sent_fingerprints: [],
      };
    },
  };
  const event = pushEvent({
    _delivery: { sent_fingerprints: ['fp-servi'] },
  });
  assert.equal((await deliverOutboxEvent(event, already)).done, true);
});

const integration = Boolean(process.env.SOUKLY_TEST_DATABASE_URL);
test('NOTIF-01/02 intégration base jetable : retry, partiel sans doublon, invalide dead, rollback',
  { skip: !integration && 'SOUKLY_TEST_DATABASE_URL non défini' },
  async () => {
    const { initSchema, run, get, transaction } =
      await import('../src/db.js');
    const {
      enqueueOutbox, processOutboxOnce, queueOrderMessage,
    } = await import('../src/outbox.js');
    const { registerDeviceToken } =
      await import('../src/notifications.js');

    await initSchema();
    const suffix = Date.now();
    const now = new Date().toISOString();
    const customer = (await run(
      `INSERT INTO customers (name, phone, email, created_at,
         email_verified_at, phone_verified_at, account_status)
       VALUES ('Cliente NOTIF', $2, $1, $3, $3, $3, 'active')
       RETURNING *`,
      `notif-${suffix}@test.ca`,
      `514${String(suffix).slice(-7)}`, now,
    )).rows[0];
    const tokenOk = `fcm-ok-${suffix}`;
    const tokenFlaky = `fcm-flaky-${suffix}`;
    await registerDeviceToken('client', customer.id, tokenOk, 'android');
    await registerDeviceToken('client', customer.id, tokenFlaky, 'android');

    const sentTo = [];
    let flakyFails = true;
    withFakeFcm(mockFetch(async (url, options) => {
      const token = JSON.parse(options.body).message.token;
      sentTo.push(token);
      if (token === tokenFlaky && flakyFails) {
        return failJson(503, { error: { status: 'UNAVAILABLE' } });
      }
      return okJson({ name: 'projects/soukly-test/messages/1' });
    }));
    try {
      // Succès partiel : 1 envoyé, 1 en panne 503 -> pending,
      // jamais 'sent', progrès persisté.
      const key = `notif-partial-${suffix}`;
      await enqueueOutbox(null, {
        eventKey: key, type: 'push',
        payload: {
          owner_type: 'client', owner_id: customer.id,
          title: 'T', body: 'B', data: {},
        },
      });
      await processOutboxOnce({ limit: 500 });
      let evt = await get(
        'SELECT * FROM notification_outbox WHERE event_key = $1', key);
      assert.equal(evt.status, 'pending');
      assert.equal(evt.attempts, 1);
      assert.equal(evt.last_error, 'fcm_unavailable');
      const payload = typeof evt.payload === 'string'
        ? JSON.parse(evt.payload) : evt.payload;
      assert.deepEqual(payload._delivery.sent_fingerprints,
        [tokenFingerprint(`client:${customer.id}`, tokenOk)]);

      // Retry après backoff : seul l'appareil en panne est
      // retenté, l'appareil servi ne reçoit pas de doublon.
      flakyFails = false;
      sentTo.length = 0;
      await run(
        `UPDATE notification_outbox
            SET next_attempt_at = now() - interval '1 minute'
          WHERE event_key = $1`, key);
      await processOutboxOnce({ limit: 500 });
      evt = await get(
        'SELECT * FROM notification_outbox WHERE event_key = $1', key);
      assert.equal(evt.status, 'sent');
      assert.deepEqual(sentTo, [tokenFlaky]);

      // 429 : retry, pas sent.
      const customer429 = (await run(
        `INSERT INTO customers (name, phone, email, created_at,
           email_verified_at, phone_verified_at, account_status)
         VALUES ('Cliente 429', $2, $1, $3, $3, $3, 'active')
         RETURNING *`,
        `notif429-${suffix}@test.ca`,
        `438${String(suffix).slice(-7)}`, now,
      )).rows[0];
      await registerDeviceToken(
        'client', customer429.id, `fcm-429-${suffix}`, 'android');
      withFakeFcm(mockFetch(async () =>
        failJson(429, { error: { status: 'RESOURCE_EXHAUSTED' } })));
      const key429 = `notif-429-${suffix}`;
      await enqueueOutbox(null, {
        eventKey: key429, type: 'push',
        payload: {
          owner_type: 'client', owner_id: customer429.id,
          title: 'T', body: 'B', data: {},
        },
      });
      await processOutboxOnce({ limit: 500 });
      evt = await get(
        'SELECT * FROM notification_outbox WHERE event_key = $1', key429);
      assert.equal(evt.status, 'pending');
      assert.equal(evt.last_error, 'fcm_rate_limited');

      // Jeton invalide seul : nettoyé, événement dead, pas sent.
      const customerDead = (await run(
        `INSERT INTO customers (name, phone, email, created_at,
           email_verified_at, phone_verified_at, account_status)
         VALUES ('Cliente Dead', $2, $1, $3, $3, $3, 'active')
         RETURNING *`,
        `notifdead-${suffix}@test.ca`,
        `450${String(suffix).slice(-7)}`, now,
      )).rows[0];
      const tokenDead = `fcm-dead-${suffix}`;
      await registerDeviceToken(
        'client', customerDead.id, tokenDead, 'android');
      withFakeFcm(mockFetch(async () => failJson(404, {
        error: {
          status: 'NOT_FOUND',
          details: [{ errorCode: 'UNREGISTERED' }],
        },
      })));
      const keyDead = `notif-dead-${suffix}`;
      await enqueueOutbox(null, {
        eventKey: keyDead, type: 'push',
        payload: {
          owner_type: 'client', owner_id: customerDead.id,
          title: 'T', body: 'B', data: {},
        },
      });
      await processOutboxOnce({ limit: 500 });
      evt = await get(
        'SELECT * FROM notification_outbox WHERE event_key = $1', keyDead);
      assert.equal(evt.status, 'dead');
      assert.equal(evt.last_error, 'fcm_token_invalid');
      const remaining = await get(
        'SELECT id FROM device_tokens WHERE token = $1', tokenDead);
      assert.equal(remaining, null);
    } finally {
      clearFakeFcm();
    }

    // NOTIF-02 : rollback de la transaction métier = aucun
    // événement outbox orphelin ; commit = événement présent.
    const order = (await run(
      `INSERT INTO orders (customer_id, mode, status, created_at, updated_at,
         delivery_code, handover_code)
       VALUES ($1, 'livraison', 'en_livraison', $2, $2, $3, '1234')
       RETURNING *`,
      customer.id, now, String(100000 + (suffix % 899999)),
    )).rows[0];
    const rollbackKey = `order_message:${suffix}999`;
    await assert.rejects(transaction(async (db) => {
      await queueOrderMessage(db, order, 'client', Number(`${suffix}999`));
      throw new Error('crash simulé avant commit');
    }));
    assert.equal(await get(
      'SELECT id FROM notification_outbox WHERE event_key = $1',
      rollbackKey), null);
    await transaction(async (db) => {
      await queueOrderMessage(db, order, 'client', Number(`${suffix}998`));
    });
    assert.ok(await get(
      'SELECT id FROM notification_outbox WHERE event_key = $1',
      `order_message:${suffix}998`));
  });
