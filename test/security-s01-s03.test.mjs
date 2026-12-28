// Tests d'attaque/régression S01-S03 (audit ChatGPT 2026-12-28).
// Intégration seulement si SOUKLY_TEST_DATABASE_URL pointe sur une
// base Postgres JETABLE.
import test from 'node:test';
import assert from 'node:assert/strict';

process.env.JWT_SECRET =
  process.env.JWT_SECRET || 'test-secret-s01-local-only-0123456789';
process.env.ADMIN_TOKEN = process.env.ADMIN_TOKEN || 'test-admin-token-s01';
if (process.env.SOUKLY_TEST_DATABASE_URL) {
  process.env.DATABASE_URL = process.env.SOUKLY_TEST_DATABASE_URL;
}

const { accountIsCredentialEligible, spaceCanOpenAccount } =
  await import('../src/identity.js');
const { requireVerifiedCustomer } = await import('../src/auth.js');
const { requireMerchantBusiness } = await import('../src/merchants.js');
const { requireCourierBusiness } = await import('../src/courier.js');

const verified = {
  email_verified_at: '2026-12-01T00:00:00.000Z',
  phone_verified_at: '2026-12-01T00:00:00.000Z',
};

test('S01 éligibilité identifiant : jamais pending/refusé/suspendu/non vérifié', () => {
  assert.equal(accountIsCredentialEligible('client',
    { account_status: 'active', ...verified }), true);
  assert.equal(accountIsCredentialEligible('client',
    { account_status: 'pending_verification', ...verified }), false);
  assert.equal(accountIsCredentialEligible('merchant',
    { status: 'en_attente', ...verified }), false);
  assert.equal(accountIsCredentialEligible('merchant',
    { status: 'approuve', suspended_at: verified.email_verified_at, ...verified }), false);
  assert.equal(accountIsCredentialEligible('merchant',
    { status: 'approuve' }), false);
  assert.equal(accountIsCredentialEligible('courier',
    { status: 'suspendu', ...verified }), false);
  assert.equal(accountIsCredentialEligible('courier',
    { status: 'approuve', ...verified }), true);
});

test('S03 ouverture commerce documents : courriel prouvé exigé', () => {
  assert.equal(spaceCanOpenAccount('merchant',
    { status: 'approuve', email_verified_at: verified.email_verified_at },
    'documents_required'), true);
  assert.equal(spaceCanOpenAccount('merchant',
    { status: 'approuve' }, 'documents_required'), false);
  assert.equal(spaceCanOpenAccount('merchant',
    { status: 'en_attente', email_verified_at: verified.email_verified_at },
    'pending'), false);
});

function guardResult(guard, req) {
  let status = null;
  let body = null;
  let nexted = false;
  const res = {
    status(code) { status = code; return this; },
    json(payload) { body = payload; return this; },
  };
  guard(req, res, () => { nexted = true; });
  return { status, body, nexted };
}

test('S03 gardes métier : double vérification exigée', () => {
  const client = guardResult(requireVerifiedCustomer,
    { customer: { account_status: 'active', email_verified_at: verified.email_verified_at } });
  assert.equal(client.status, 403);
  assert.deepEqual(client.body.needs, ['phone']);
  assert.equal(guardResult(requireVerifiedCustomer,
    { customer: { account_status: 'active', ...verified } }).nexted, true);
  assert.equal(guardResult(requireMerchantBusiness,
    { merchant: { email_verified_at: verified.email_verified_at } }).status, 403);
  assert.equal(guardResult(requireMerchantBusiness,
    { merchant: verified }).nexted, true);
  assert.equal(guardResult(requireCourierBusiness,
    { courier: {} }).status, 403);
  assert.equal(guardResult(requireCourierBusiness,
    { courier: verified }).nexted, true);
});

const integration = Boolean(process.env.SOUKLY_TEST_DATABASE_URL);
test('intégration S01/S02 HTTP + base jetable',
  { skip: !integration && 'SOUKLY_TEST_DATABASE_URL non défini' },
  async () => {
    const express = (await import('express')).default;
    const bcrypt = (await import('bcryptjs')).default;
    const { initSchema, run, get } = await import('../src/db.js');
    const { identityRouter, linkAccountToIdentity, migrateIdentities } =
      await import('../src/identity.js');
    const { authV2Router } = await import('../src/auth-v2.js');
    const { authRouter } = await import('../src/auth.js');

    await initSchema();
    const suffix = Date.now();
    const email = `victime-${suffix}@test.ca`;
    const now = new Date().toISOString();
    const hash = (p) => bcrypt.hashSync(p, 10);
    const client = (await run(
      `INSERT INTO customers (name, phone, email, password_hash, created_at,
         email_verified_at, phone_verified_at, account_status)
       VALUES ('Victime', $1, $2, $3, $4, $4, $4, 'active') RETURNING *`,
      `514${String(suffix).slice(-7)}`, email, hash('victime-password-1'), now,
    )).rows[0];
    const merchant = (await run(
      `INSERT INTO merchants (name, type, types, address, city, postal_code,
         phone, email, password_hash, status, created_at, updated_at)
       VALUES ('Attaque', 'marche', ARRAY['marche'], '1 rue Test',
         'Montréal', 'H2X 1Y6', '5145550199', $1, $2, 'en_attente', $3, $3)
       RETURNING *`,
      email, hash('attaquant-password-1'), now,
    )).rows[0];

    await migrateIdentities();
    const clientAfter = await get('SELECT * FROM customers WHERE id = $1', client.id);
    const merchantAfter = await get('SELECT * FROM merchants WHERE id = $1', merchant.id);
    assert.ok(clientAfter.user_id);
    assert.notEqual(merchantAfter.user_id, clientAfter.user_id,
      'demande non vérifiée isolée, pas rattachée à la victime');
    const isolated = await get('SELECT * FROM users WHERE id = $1', merchantAfter.user_id);
    assert.equal(isolated.email, null);
    assert.equal(isolated.password_hash, null);

    const app = express();
    app.use(express.json());
    app.use('/api', identityRouter);
    app.use('/api', authV2Router);
    app.use('/api', authRouter);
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
    try {
      const attack = await call('POST', '/auth/v3/login',
        { email, password: 'attaquant-password-1' });
      assert.equal(attack.status, 401, 'mot de passe pending refusé en v3');
      const victim = await call('POST', '/auth/v3/login',
        { email, password: 'victime-password-1', remember_me: true });
      assert.equal(victim.status, 200);
      const spaces = Object.fromEntries(
        victim.data.spaces.map((s) => [s.role, s.status]));
      assert.equal(spaces.merchant, 'not_activated');

      // Rattachement historique douteux simulé + canonique attaquant.
      await run('DELETE FROM user_roles WHERE merchant_id = $1', merchant.id);
      await run('UPDATE merchants SET user_id = $1 WHERE id = $2',
        clientAfter.user_id, merchant.id);
      await run('UPDATE users SET password_hash = $1 WHERE id = $2',
        merchant.password_hash, clientAfter.user_id);
      await migrateIdentities();
      const quarantined = await get(
        'SELECT * FROM merchants WHERE id = $1', merchant.id);
      assert.notEqual(quarantined.user_id, clientAfter.user_id,
        'quarantaine du rattachement non prouvé');
      const identity = await get(
        'SELECT * FROM users WHERE id = $1', clientAfter.user_id);
      assert.equal(identity.password_hash, null,
        'canonique non prouvé effacé');
      const attack2 = await call('POST', '/auth/v3/login',
        { email, password: 'attaquant-password-1' });
      assert.equal(attack2.status, 401);
      const victim2 = await call('POST', '/auth/v3/login',
        { email, password: 'victime-password-1', remember_me: true });
      assert.equal(victim2.status, 200,
        'la victime rentre par son profil éligible et converge');

      // Preuve courriel du commerce : rattachement, mais mot de
      // passe pending toujours pas un identifiant v3.
      await run('UPDATE merchants SET email_verified_at = $1 WHERE id = $2',
        now, merchant.id);
      await linkAccountToIdentity('merchant', merchant.id, 'test');
      const merged = await get('SELECT * FROM merchants WHERE id = $1', merchant.id);
      assert.equal(merged.user_id, clientAfter.user_id);
      const attack3 = await call('POST', '/auth/v3/login',
        { email, password: 'attaquant-password-1' });
      assert.equal(attack3.status, 401);

      // S02 logout-all : ancien jeton identité refusé ensuite.
      const before = await call('GET', '/auth/v3/session',
        undefined, victim2.data.token);
      assert.equal(before.status, 200);
      const out = await call('POST', '/auth/v3/logout-all',
        {}, victim2.data.token);
      assert.equal(out.status, 200);
      const after = await call('GET', '/auth/v3/session',
        undefined, victim2.data.token);
      assert.equal(after.status, 401);
    } finally {
      server.close();
    }
  });
