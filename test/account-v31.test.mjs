// Tests refonte « Mon compte » côté serveur (v31) : préférences
// de notifications, cible favorite, suppression du fichier photo
// de profil, schéma et montage des routes. Validation pure et
// lecture des sources, sans base, comme les autres tests ; les
// routes elles-mêmes sont vérifiées en intégration sur Postgres
// local.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  DEFAULT_NOTIFICATION_PREFERENCES,
  normalizeNotificationPreferences,
  publicCustomer,
  validateNotificationPreferencesInput,
} from '../src/auth.js';
import { FAVORITE_TARGET_TYPES, parseFavoriteTarget } from '../src/favorites.js';
import { deleteUploadedPhoto } from '../src/photos.js';

test('préférences notifications : défauts suivi oui, promotions non', () => {
  assert.deepEqual(DEFAULT_NOTIFICATION_PREFERENCES, {
    order_updates: true,
    promotions: false,
  });
  for (const empty of [null, undefined, '', 'pas du json', 42, []]) {
    assert.deepEqual(normalizeNotificationPreferences(empty), {
      order_updates: true,
      promotions: false,
    });
  }
});

test('préférences notifications : normalisation champ par champ', () => {
  assert.deepEqual(
    normalizeNotificationPreferences({ order_updates: false, promotions: true }),
    { order_updates: false, promotions: true },
  );
  // Partiel : le champ absent retombe sur son défaut.
  assert.deepEqual(normalizeNotificationPreferences({ promotions: true }), {
    order_updates: true,
    promotions: true,
  });
  // Types invalides ignorés, chaîne JSON acceptée, clés en trop
  // retirées.
  assert.deepEqual(
    normalizeNotificationPreferences({ order_updates: 'non', autre: true }),
    { order_updates: true, promotions: false },
  );
  assert.deepEqual(
    normalizeNotificationPreferences(
      '{"order_updates":false,"promotions":false}',
    ),
    { order_updates: false, promotions: false },
  );
});

test('préférences notifications : validation du PUT', () => {
  assert.deepEqual(
    validateNotificationPreferencesInput({
      order_updates: false,
      promotions: true,
    }).fields,
    { order_updates: false, promotions: true },
  );
  // Partiel accepté : seul le champ envoyé change.
  assert.deepEqual(
    validateNotificationPreferencesInput({ promotions: true }).fields,
    { promotions: true },
  );
  assert.equal(
    validateNotificationPreferencesInput({ order_updates: 'oui' }).error,
    'order_updates_invalid',
  );
  assert.equal(
    validateNotificationPreferencesInput({ promotions: 1 }).error,
    'promotions_invalid',
  );
  assert.equal(
    validateNotificationPreferencesInput({}).error,
    'nothing_to_update',
  );
  assert.equal(
    validateNotificationPreferencesInput(null).error,
    'nothing_to_update',
  );
  assert.equal(
    validateNotificationPreferencesInput({ inconnu: true }).error,
    'nothing_to_update',
  );
});

test('publicCustomer expose notification_preferences normalisées', () => {
  const base = { id: 1, username: 'riad', phone: '5145550100' };
  assert.deepEqual(publicCustomer(base).notification_preferences, {
    order_updates: true,
    promotions: false,
  });
  assert.deepEqual(
    publicCustomer({
      ...base,
      notification_preferences: { order_updates: false, promotions: true },
    }).notification_preferences,
    { order_updates: false, promotions: true },
  );
});

test('favoris : cible valide normalisée', () => {
  assert.deepEqual(FAVORITE_TARGET_TYPES, ['merchant', 'product']);
  assert.deepEqual(
    parseFavoriteTarget({ target_type: 'merchant', target_id: 12 }),
    { target_type: 'merchant', target_id: 12 },
  );
  // Chaîne numérique acceptée (query de DELETE).
  assert.deepEqual(
    parseFavoriteTarget({ target_type: 'product', target_id: '7' }),
    { target_type: 'product', target_id: 7 },
  );
});

test('favoris : cibles invalides rejetées', () => {
  for (const input of [
    null,
    {},
    { target_type: 'courier', target_id: 1 },
    { target_type: 'merchant' },
    { target_type: 'merchant', target_id: 0 },
    { target_type: 'merchant', target_id: -3 },
    { target_type: 'product', target_id: 1.5 },
    { target_type: 'product', target_id: true },
    { target_type: 'product', target_id: '' },
    { target_type: 'product', target_id: 'abc' },
    { target_type: 'product', target_id: null },
  ]) {
    assert.equal(parseFavoriteTarget(input), null, JSON.stringify(input));
  }
});

test('photo de profil : suppression du fichier, idempotente et bornée', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'soukly-photo-'));
  try {
    const key = '1795000000000-abcdef0123456789.jpg';
    fs.writeFileSync(path.join(dir, key), 'fake-jpeg');
    assert.equal(deleteUploadedPhoto(key, dir), true);
    assert.equal(fs.existsSync(path.join(dir, key)), false);
    // Déjà absent : false, pas d'erreur.
    assert.equal(deleteUploadedPhoto(key, dir), false);
    // Traversée de chemin refusée, fichier hors dossier intact.
    const outside = path.join(path.dirname(dir), 'soukly-outside-test.jpg');
    fs.writeFileSync(outside, 'a garder');
    try {
      assert.equal(deleteUploadedPhoto('../soukly-outside-test.jpg', dir), false);
      assert.equal(deleteUploadedPhoto('sous/dossier.jpg', dir), false);
      assert.equal(fs.existsSync(outside), true);
    } finally {
      fs.unlinkSync(outside);
    }
    // Extension non image / clé vide refusées.
    assert.equal(deleteUploadedPhoto('script.js', dir), false);
    assert.equal(deleteUploadedPhoto('', dir), false);
    assert.equal(deleteUploadedPhoto(null, dir), false);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('schéma et montage v31 : colonne, table favoris, routes, version', () => {
  const schema = fs.readFileSync(
    new URL('../src/schema.sql', import.meta.url),
    'utf8',
  );
  assert.ok(
    schema.includes(
      'ALTER TABLE customers ADD COLUMN IF NOT EXISTS notification_preferences',
    ),
  );
  assert.ok(
    schema.includes(
      `DEFAULT '{"order_updates":true,"promotions":false}'::jsonb`,
    ),
  );
  assert.ok(schema.includes('CREATE TABLE IF NOT EXISTS customer_favorites'));
  assert.ok(schema.includes("CHECK (target_type IN ('merchant', 'product'))"));
  assert.ok(
    schema.includes('PRIMARY KEY (customer_id, target_type, target_id)'),
  );
  assert.ok(schema.includes('REFERENCES customers(id) ON DELETE CASCADE'));

  const index = fs.readFileSync(
    new URL('../src/index.js', import.meta.url),
    'utf8',
  );
  assert.ok(index.includes("app.use('/api', favoritesRouter)"));
  assert.ok(index.includes('version: SERVER_VERSION'));

  const pkg = JSON.parse(
    fs.readFileSync(new URL('../package.json', import.meta.url), 'utf8'),
  );
  assert.equal(pkg.version, '0.9.10');

  const reviews = fs.readFileSync(
    new URL('../src/reviews.js', import.meta.url),
    'utf8',
  );
  assert.ok(reviews.includes("reviewsRouter.get('/reviews/mine', requireAuth"));

  const auth = fs.readFileSync(
    new URL('../src/auth.js', import.meta.url),
    'utf8',
  );
  assert.ok(auth.includes("'/auth/me/photo'"));
  assert.ok(auth.includes('authRouter.delete('));
  assert.ok(auth.includes("'/auth/me/notification-preferences'"));

  const favorites = fs.readFileSync(
    new URL('../src/favorites.js', import.meta.url),
    'utf8',
  );
  assert.ok(favorites.includes("favoritesRouter.get('/auth/me/favorites'"));
  assert.ok(favorites.includes("'/auth/me/favorites',\n  requireAuth,\n  requireVerifiedCustomer,\n  rateLimit"));
});
