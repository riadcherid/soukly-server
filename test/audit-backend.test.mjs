// Tests de l'audit backend 2026-12-27 : secret JWT, rate limiting,
// idempotence commande, bornes, inventaire atomique (validation),
// état des codes de vérification, SMS sans fournisseur + adaptateur
// simulé, jetons FCM commerce, signature photo. Sans base (Postgres
// local arrêté pendant l'audit) : logique pure et mocks, comme la
// suite existante.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import jwt from 'jsonwebtoken';
import { JWT_SECRET, resolveJwtSecret, safeEqual } from '../src/security.js';
import { createRateLimiter } from '../src/rate-limit.js';
import { requireAdmin } from '../src/admin.js';
import {
  DEVICE_TOKEN_OWNER_TYPES,
  registerDeviceToken,
  requireAnyAuth,
} from '../src/notifications.js';
import {
  groupItemsByOrder,
  normalizeIdempotencyKey,
  orderPayloadHash,
  validateOrderBounds,
} from '../src/orders.js';
import { validateInventoryInput } from '../src/admin.js';
import { validateMerchantRegistration } from '../src/merchants.js';
import { verificationCodeStateError } from '../src/auth-v2.js';
import {
  CODE_MAX_ATTEMPTS,
  CODE_TTL_MS,
  MAX_CODES_PER_HOUR,
  RESEND_MIN_MS,
} from '../src/verification.js';
import { isSmsConfigured, sendSms } from '../src/sms.js';
import { PUBLIC_PRODUCT_SQL } from '../src/catalog.js';
import { hasValidImageMagic } from '../src/photos.js';

test('JWT_SECRET : env utilisé, ancien secret connu refusé en production', () => {
  assert.equal(resolveJwtSecret({ JWT_SECRET: 'un-secret-long-aleatoire-123456' }).source, 'env');
  assert.throws(
    () => resolveJwtSecret({ NODE_ENV: 'production' }),
    /JWT_SECRET manquant/,
  );
  assert.throws(
    () => resolveJwtSecret({ NODE_ENV: 'production', JWT_SECRET: 'dev-secret-change-me' }),
    /JWT_SECRET manquant/,
  );
  const ephemeral = resolveJwtSecret({});
  assert.equal(ephemeral.source, 'ephemeral');
  assert.notEqual(ephemeral.secret, 'dev-secret-change-me');
  assert.ok(ephemeral.secret.length >= 32);
});

test('jeton admin forgé avec l’ancien secret connu : refusé', () => {
  const forged = jwt.sign({ role: 'admin', email: 'x@exemple.ca' }, 'dev-secret-change-me');
  let status = null;
  const res = {
    status(code) { status = code; return this; },
    json() { return this; },
  };
  let nextCalled = false;
  requireAdmin(
    { headers: { authorization: `Bearer ${forged}` } },
    res,
    () => { nextCalled = true; },
  );
  assert.equal(nextCalled, false);
  assert.ok(status === 401 || status === 503);
});

test('requireAnyAuth : JWT admin accepté, forgé refusé', async () => {
  const run = async (token) => {
    let status = null;
    let nextCalled = false;
    const req = { headers: { authorization: `Bearer ${token}` } };
    const res = {
      status(code) { status = code; return this; },
      json() { return this; },
    };
    await requireAnyAuth(req, res, () => { nextCalled = true; });
    return { status, nextCalled, owner: req.notifyOwner };
  };
  const good = jwt.sign({ role: 'admin', email: 'admin@exemple.ca' }, JWT_SECRET, { expiresIn: '12h' });
  const okResult = await run(good);
  assert.equal(okResult.nextCalled, true);
  assert.equal(okResult.owner.type, 'admin');
  const forged = jwt.sign({ role: 'admin' }, 'dev-secret-change-me');
  const koResult = await run(forged);
  assert.equal(koResult.nextCalled, false);
  assert.equal(koResult.status, 401);
});

test('safeEqual : égalité à temps constant', () => {
  assert.equal(safeEqual('abc', 'abc'), true);
  assert.equal(safeEqual('abc', 'abd'), false);
  assert.equal(safeEqual('abc', 'abcd'), false);
});

test('rate limiter : plafond, fenêtre, reset', () => {
  let now = 1000000;
  const limiter = createRateLimiter({ windowMs: 60000, max: 3, now: () => now });
  assert.equal(limiter.check('ip1').allowed, true);
  assert.equal(limiter.check('ip1').allowed, true);
  assert.equal(limiter.check('ip1').allowed, true);
  const blocked = limiter.check('ip1');
  assert.equal(blocked.allowed, false);
  assert.ok(blocked.retry_after_seconds >= 1);
  assert.equal(limiter.check('ip2').allowed, true);
  now += 60001;
  assert.equal(limiter.check('ip1').allowed, true);
  limiter.reset('ip1');
  assert.equal(limiter.check('ip1').allowed, true);
});

test('idempotence commande : clé validée, empreinte stable et discriminante', () => {
  assert.equal(normalizeIdempotencyKey(''), null);
  assert.equal(normalizeIdempotencyKey(undefined), null);
  assert.equal(normalizeIdempotencyKey('court'), undefined);
  assert.equal(normalizeIdempotencyKey('clé avec espaces!!'), undefined);
  assert.equal(normalizeIdempotencyKey('commande-2026-abc123'), 'commande-2026-abc123');
  const body = { mode: 'livraison', items: [{ product_id: 1, quantity: 2 }] };
  assert.equal(orderPayloadHash(body), orderPayloadHash({ ...body }));
  assert.notEqual(
    orderPayloadHash(body),
    orderPayloadHash({ mode: 'livraison', items: [{ product_id: 1, quantity: 3 }] }),
  );
});

test('bornes commande : articles, pourboire, textes, téléphone', () => {
  assert.equal(validateOrderBounds({ items: [{ product_id: 1 }] }), null);
  assert.equal(validateOrderBounds({ items: [] }), 'items_required');
  assert.equal(
    validateOrderBounds({ items: Array.from({ length: 101 }, () => ({})) }),
    'too_many_items',
  );
  assert.equal(validateOrderBounds({ items: [{}], tip_cents: 100001 }), 'tip_invalid');
  assert.equal(validateOrderBounds({ items: [{}], tip_cents: -5 }), 'tip_invalid');
  assert.equal(
    validateOrderBounds({ items: [{}], note: 'x'.repeat(501) }),
    'note_too_long',
  );
  assert.equal(validateOrderBounds({ items: [{}], phone: '123' }), 'phone_invalid');
});

test('groupItemsByOrder : regroupement sans N+1', () => {
  const grouped = groupItemsByOrder([
    { id: 1, order_id: 10 },
    { id: 2, order_id: 10 },
    { id: 3, order_id: 11 },
  ]);
  assert.equal(grouped.get(10).length, 2);
  assert.equal(grouped.get(11).length, 1);
  assert.equal(grouped.get(99), undefined);
});

test('inventaire : validation complète avant écriture, doublons refusés', () => {
  const ok = validateInventoryInput({
    prices: [{ product_id: 1, price_cents: 500 }, { product_id: 2, price_cents: 0 }],
  });
  assert.equal(ok.error, undefined);
  assert.equal(ok.entries.length, 2);
  assert.equal(ok.entries[1].available, false);
  assert.equal(
    validateInventoryInput({ prices: [{ product_id: 1, price_cents: 1 }, { product_id: 1, price_cents: 2 }] }).error,
    'duplicate_product',
  );
  assert.equal(
    validateInventoryInput({ prices: [{ product_id: 1, price_cents: 99999999 }] }).error,
    'price_invalid',
  );
  assert.equal(validateInventoryInput({ prices: 'x' }).error, 'prices_required');
  assert.equal(
    validateInventoryInput({ prices: [], date: 'demain' }).error,
    'date_invalid',
  );
});

test('inscription commerce : longueurs et téléphone bornés', () => {
  const base = {
    name: 'Marché Test',
    type: 'marche',
    address: '1 rue Test',
    city: 'Laval',
    postal_code: 'H7N 1A1',
    phone: '5145550100',
    email: 'test@exemple.ca',
    password: 'mot-de-passe-long',
  };
  assert.equal(validateMerchantRegistration(base).error, undefined);
  assert.equal(
    validateMerchantRegistration({ ...base, name: 'x'.repeat(201) }).error,
    'name_too_long',
  );
  assert.equal(
    validateMerchantRegistration({ ...base, phone: '1'.repeat(16) }).error,
    'phone_invalid',
  );
});

test('codes de vérification : expiré, plafond d’essais, déjà utilisé', () => {
  const now = '2026-12-27T12:00:00.000Z';
  assert.equal(verificationCodeStateError(null, now), 'invalid_code');
  assert.equal(
    verificationCodeStateError({ expires_at: '2026-12-27T11:59:00.000Z', attempts: 0 }, now),
    'code_expired',
  );
  assert.equal(
    verificationCodeStateError(
      { expires_at: '2026-12-27T12:10:00.000Z', attempts: CODE_MAX_ATTEMPTS },
      now,
    ),
    'code_too_many_attempts',
  );
  assert.equal(
    verificationCodeStateError(
      { expires_at: '2026-12-27T12:10:00.000Z', attempts: 0, used_at: now },
      now,
    ),
    'invalid_code',
  );
  assert.equal(
    verificationCodeStateError({ expires_at: '2026-12-27T12:10:00.000Z', attempts: 2 }, now),
    null,
  );
  // Constantes contractuelles : 10 min, 5 essais, renvoi 60 s, 5/heure.
  assert.equal(CODE_TTL_MS, 10 * 60 * 1000);
  assert.equal(CODE_MAX_ATTEMPTS, 5);
  assert.equal(RESEND_MIN_MS, 60 * 1000);
  assert.equal(MAX_CODES_PER_HOUR, 5);
});

test('SMS : sans fournisseur, refus propre ; adaptateur simulé en test seulement', async () => {
  assert.equal(isSmsConfigured({}), false);
  let fetchCalled = false;
  const refused = await sendSms({ to: '5145550100', body: 'code' }, {}, async () => {
    fetchCalled = true;
    throw new Error('ne doit pas être appelé');
  });
  assert.deepEqual(refused, { ok: false, error: 'sms_not_configured' });
  assert.equal(fetchCalled, false);

  // Fournisseur SIMULÉ (mock fetch) : aucun vrai SMS, aucun faux code.
  const env = { SMS_PROVIDER: 'brevo', BREVO_API_KEY: 'cle-test', BREVO_SMS_SENDER: 'Soukly' };
  const sent = await sendSms({ to: '5145550100', body: 'Soukly : code 123456' }, env, async () => ({
    ok: true,
    status: 201,
    json: async () => ({ messageId: 7 }),
  }));
  assert.equal(sent.ok, true);
  assert.equal(sent.provider, 'brevo');
});

test('FCM : rôle commerce accepté, rôle inconnu refusé avant la base', async () => {
  assert.deepEqual(DEVICE_TOKEN_OWNER_TYPES, ['client', 'courier', 'admin', 'merchant']);
  await assert.rejects(
    () => registerDeviceToken('inconnu', 1, 'jeton', 'android'),
    /owner_type_invalid/,
  );
});

test('schéma : idempotence unique et owner_type merchant présents', () => {
  const schema = fs.readFileSync(new URL('../src/schema.sql', import.meta.url), 'utf8');
  assert.ok(schema.includes('idx_orders_customer_idempotency'));
  assert.ok(schema.includes("'merchant'"));
  assert.ok(schema.includes('idempotency_payload_hash'));
});

test('catalogue public : produits de commerce seulement si commerce visible', () => {
  assert.ok(PUBLIC_PRODUCT_SQL.includes("m.status = 'approuve'"));
  assert.ok(PUBLIC_PRODUCT_SQL.includes('m.suspended_at IS NULL'));
  assert.ok(PUBLIC_PRODUCT_SQL.includes('p.merchant_id IS NULL'));
});

test('photo : signature réelle exigée, MIME déclaré ne suffit pas', () => {
  const jpeg = Buffer.from([0xff, 0xd8, 0xff, 0xe0, 0, 0, 0, 0, 0, 0, 0, 0]);
  assert.equal(hasValidImageMagic(jpeg, 'image/jpeg'), true);
  assert.equal(hasValidImageMagic(Buffer.from('pas une image du tout'), 'image/jpeg'), false);
  const png = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0, 0, 0, 0]);
  assert.equal(hasValidImageMagic(png, 'image/png'), true);
  assert.equal(hasValidImageMagic(png, 'image/jpeg'), false);
  const webp = Buffer.concat([Buffer.from('RIFF'), Buffer.alloc(4), Buffer.from('WEBP')]);
  assert.equal(hasValidImageMagic(webp, 'image/webp'), true);
});
