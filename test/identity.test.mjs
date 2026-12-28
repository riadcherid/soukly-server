// Tests identité unique multirôle (v28) : statuts d'espace,
// dernier espace validé, transitions, expiration, suspensions,
// commandes en cours, accès non autorisés (admin jamais
// auto-octroyé, jeton d'identité refusé sur /api/admin/*).
// Logique pure toujours ; intégration HTTP+base seulement si
// SOUKLY_TEST_DATABASE_URL pointe sur une base Postgres JETABLE
// (le test y crée ses comptes).
import test from 'node:test';
import assert from 'node:assert/strict';

process.env.JWT_SECRET =
  process.env.JWT_SECRET || 'test-secret-identity-local-only-0123456789';
process.env.ADMIN_TOKEN = process.env.ADMIN_TOKEN || 'test-admin-token';
process.env.ADMIN_EMAIL = 'admin-v28@test.ca';
if (process.env.SOUKLY_TEST_DATABASE_URL) {
  process.env.DATABASE_URL = process.env.SOUKLY_TEST_DATABASE_URL;
}

const {
  spaceStatusOf,
  spaceCanOpen,
  validatedLastSpace,
  ageFromDateOfBirth,
} = await import('../src/identity.js');

const verified = {
  email_verified_at: '2026-12-01T00:00:00.000Z',
  phone_verified_at: '2026-12-01T00:00:00.000Z',
};
const completeMerchant = {
  status: 'approuve',
  suspended_at: null,
  legal_name: 'Marché Test inc.',
  neq: '1234567890',
  gst_number: '123456789RT0001',
  qst_number: '1234567890TQ0001',
  responsible_name: 'Test',
  billing_email: 'facture@test.ca',
  bank_account_holder: 'Test',
  bank_institution: '001',
  bank_transit: '12345',
  bank_account_ciphertext: 'v1:x',
  bank_account_last4: '1234',
  ...verified,
};

test('statuts d’espace client', () => {
  assert.equal(spaceStatusOf('client', null), 'not_activated');
  assert.equal(
    spaceStatusOf('client', { account_status: 'active', ...verified }),
    'active',
  );
  assert.equal(
    spaceStatusOf('client', { account_status: 'pending_verification' }),
    'pending',
  );
  assert.equal(
    spaceStatusOf('client', { account_status: 'suspended', ...verified }),
    'suspended',
  );
  assert.equal(
    spaceStatusOf('client', { account_status: 'active' }),
    'documents_required',
  );
});

test('statuts d’espace commerce (documents à compléter)', () => {
  assert.equal(spaceStatusOf('merchant', completeMerchant), 'active');
  assert.equal(
    spaceStatusOf('merchant', { ...completeMerchant, neq: '' }),
    'documents_required',
  );
  assert.equal(
    spaceStatusOf('merchant', { ...completeMerchant, status: 'en_attente' }),
    'pending',
  );
  assert.equal(
    spaceStatusOf('merchant', { ...completeMerchant, status: 'refuse' }),
    'refused',
  );
  assert.equal(
    spaceStatusOf('merchant', {
      ...completeMerchant,
      suspended_at: '2026-12-01T00:00:00.000Z',
    }),
    'suspended',
  );
});

test('statuts d’espace livreur', () => {
  assert.equal(
    spaceStatusOf('courier', { status: 'approuve', ...verified }),
    'active',
  );
  assert.equal(
    spaceStatusOf('courier', { status: 'en_attente', ...verified }),
    'pending',
  );
  assert.equal(
    spaceStatusOf('courier', { status: 'suspendu', ...verified }),
    'suspended',
  );
  assert.equal(spaceStatusOf('courier', null), 'not_activated');
});

test('ouverture d’espace : documents commerce oui, en attente non', () => {
  assert.equal(spaceCanOpen('merchant', 'documents_required'), true);
  assert.equal(spaceCanOpen('client', 'documents_required'), false);
  assert.equal(spaceCanOpen('courier', 'pending'), false);
  assert.equal(spaceCanOpen('courier', 'suspended'), false);
  assert.equal(spaceCanOpen('client', 'active'), true);
});

test('dernier espace revérifié : suspendu -> repli client', () => {
  const spaces = [
    { role: 'client', status: 'active' },
    { role: 'courier', status: 'suspended' },
    { role: 'merchant', status: 'pending' },
  ];
  assert.equal(validatedLastSpace(spaces, 'courier'), 'client');
  assert.equal(validatedLastSpace(spaces, 'merchant'), 'client');
  assert.equal(validatedLastSpace(spaces, 'client'), 'client');
  assert.equal(
    validatedLastSpace([{ role: 'courier', status: 'pending' }], 'courier'),
    null,
  );
});

test('âge livreur', () => {
  const now = new Date('2026-12-28T00:00:00Z');
  assert.equal(ageFromDateOfBirth('2000-01-01', now), 26);
  assert.equal(ageFromDateOfBirth('2015-01-01', now), 11);
  assert.equal(ageFromDateOfBirth('pas-une-date', now), null);
});

// --- Intégration (base jetable seulement) ---

const integration = Boolean(process.env.SOUKLY_TEST_DATABASE_URL);
test(
  'intégration multirôle HTTP + base',
  { skip: !integration && 'SOUKLY_TEST_DATABASE_URL non défini' },
  async () => {
    const express = (await import('express')).default;
    const bcrypt = (await import('bcryptjs')).default;
    const jwt = (await import('jsonwebtoken')).default;
    const { initSchema, run, get, close } = await import('../src/db.js');
    const { identityRouter, migrateIdentities } =
      await import('../src/identity.js');
    const { authV2Router } = await import('../src/auth-v2.js');
    const { adminAccountsRouter } = await import('../src/auth-v2.js');

    await initSchema();
    const now = new Date().toISOString();
    const hash = (p) => bcrypt.hashSync(p, 10);
    const suffix = Date.now();
    const email = `multi-${suffix}@test.ca`;
    await run(
      `INSERT INTO customers (name, phone, email, password_hash, created_at,
         email_verified_at, phone_verified_at, account_status)
       VALUES ('Multi', $1, $2, $3, $4, $4, $4, 'active')`,
      `514${String(suffix).slice(-7)}`,
      email,
      hash('client-password-1'),
      now,
    );
    await run(
      `INSERT INTO couriers (name, email, phone, password_hash, status,
         created_at, email_verified_at, phone_verified_at)
       VALUES ('Multi', $1, $2, $3, 'approuve', $4, $4, $4)`,
      email,
      `514${String(suffix).slice(-7)}`,
      hash('courier-password-1'),
      now,
    );
    const migrated = await migrateIdentities();
    assert.ok(migrated.client >= 1 && migrated.courier >= 1);

    const app = express();
    app.use(express.json());
    app.use('/api', identityRouter);
    app.use('/api', authV2Router);
    app.use('/api/admin', adminAccountsRouter);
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
      // Connexion unique avec le mot de passe livreur (différent).
      const login = await call('POST', '/auth/v3/login', {
        email,
        password: 'courier-password-1',
        remember_me: true,
      });
      assert.equal(login.status, 200);
      const byRole = Object.fromEntries(
        login.data.spaces.map((s) => [s.role, s.status]),
      );
      assert.equal(byRole.client, 'active');
      assert.equal(byRole.courier, 'active');
      assert.equal(byRole.merchant, 'not_activated');
      assert.equal(byRole.admin, undefined, 'admin invisible si non autorisé');
      const token = login.data.token;

      // Transition client -> livreur : jeton de rôle remis.
      const sw = await call('POST', '/auth/v3/switch', { space: 'courier' }, token);
      assert.equal(sw.status, 200);
      assert.ok(sw.data.token);
      const session = await call('GET', '/auth/v3/session', undefined, sw.data.token);
      assert.equal(session.status, 200);
      assert.equal(session.data.last_space, 'courier');

      // Accès non autorisés : admin, auto-octroi, API admin.
      const swAdmin = await call('POST', '/auth/v3/switch', { space: 'admin' }, token);
      assert.equal(swAdmin.status, 403);
      const becomeAdmin = await call('POST', '/auth/v3/become', { role: 'admin' }, token);
      assert.equal(becomeAdmin.status, 400);
      const adminApi = await call('GET', '/admin/accounts', undefined, token);
      assert.equal(adminApi.status, 401);

      // Jeton expiré.
      const expired = jwt.sign(
        { user_id: login.data.identity.id, role: 'user', sv: 0 },
        process.env.JWT_SECRET,
        { expiresIn: '-1s' },
      );
      const expiredRes = await call('GET', '/auth/v3/session', undefined, expired);
      assert.equal(expiredRes.status, 401);

      // Devenir commerçant : en attente, transition refusée.
      const become = await call(
        'POST',
        '/auth/v3/become',
        {
          role: 'merchant',
          merchant: {
            name: 'Commerce Multi',
            types: ['marche'],
            address: '1 rue Test',
            city: 'Laval',
            postal_code: 'H7N 1A1',
          },
        },
        token,
      );
      assert.equal(become.status, 201);
      const swMerchant = await call(
        'POST',
        '/auth/v3/switch',
        { space: 'merchant' },
        token,
      );
      assert.equal(swMerchant.status, 403);
      assert.equal(swMerchant.data.status, 'pending');

      // Suspension livreur : statut et transition bloquée.
      await run(
        `UPDATE couriers SET status = 'suspendu',
           session_version = session_version + 1 WHERE email = $1`,
        email,
      );
      const afterSuspend = await call('GET', '/auth/v3/session', undefined, token);
      const courierSpace = afterSuspend.data.spaces.find((s) => s.role === 'courier');
      assert.equal(courierSpace.status, 'suspended');
      assert.equal(afterSuspend.data.last_space, 'client');
      const swSuspended = await call(
        'POST',
        '/auth/v3/switch',
        { space: 'courier' },
        token,
      );
      assert.equal(swSuspended.status, 403);

      // Commande en cours : suppression refusée, puis acceptée.
      const customer = await get('SELECT id FROM customers WHERE email = $1', email);
      await run(
        `INSERT INTO orders (customer_id, mode, status, total_cents,
           created_at, updated_at, delivery_code, handover_code)
         VALUES ($1, 'livraison', 'recue', 500, $2, $2, $3, '1234')`,
        customer.id,
        now,
        String(suffix).slice(-6),
      );
      const delBlocked = await call('DELETE', '/auth/v3/me', undefined, token);
      assert.equal(delBlocked.status, 409);
      await run(
        `UPDATE orders SET status = 'annulee' WHERE customer_id = $1`,
        customer.id,
      );
      const del = await call('DELETE', '/auth/v3/me', undefined, token);
      assert.equal(del.status, 200);
      const relogin = await call('POST', '/auth/v3/login', {
        email,
        password: 'client-password-1',
      });
      assert.equal(relogin.status, 401);
    } finally {
      server.close();
      await close();
    }
  },
);
