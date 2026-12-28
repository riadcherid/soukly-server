// Tests marketplace (étape 1) : validation d'inscription commerce,
// mise à jour admin, sérialiseurs public/admin (purs, sans base).
import test from 'node:test';
import assert from 'node:assert/strict';
import {
  adminMerchant,
  publicMerchant,
  validateMerchantAdminUpdate,
  validateMerchantRegistration,
} from '../src/merchants.js';

const validBody = {
  name: 'Marché Test Halal',
  type: 'marche',
  description: 'Produits maghrébins',
  address: '123 rue Test',
  city: 'Laval',
  postal_code: 'h7n1a1',
  phone: '514-555-0100',
  email: 'Test@Exemple.ca',
  password: 'motdepasse123',
  opening_hours: 'Lun–Dim 8 h à 22 h',
  delivery_radius_km: 8,
};

test('inscription valide : champs normalisés', () => {
  const { error, fields } = validateMerchantRegistration(validBody);
  assert.equal(error, undefined);
  assert.equal(fields.email, 'test@exemple.ca');
  assert.equal(fields.phone, '5145550100');
  assert.equal(fields.type, 'marche');
  assert.equal(fields.delivery_radius_km, 8);
});

test('inscription invalide : type, courriel, mot de passe, ville', () => {
  assert.equal(
    validateMerchantRegistration({ ...validBody, type: 'autre' }).error,
    'type_invalid',
  );
  assert.equal(
    validateMerchantRegistration({ ...validBody, email: 'pas-un-courriel' }).error,
    'email_invalid',
  );
  assert.equal(
    validateMerchantRegistration({ ...validBody, password: 'court' }).error,
    'password_too_short',
  );
  assert.equal(
    validateMerchantRegistration({ ...validBody, city: ' ' }).error,
    'city_required',
  );
  assert.equal(
    validateMerchantRegistration({ ...validBody, delivery_radius_km: -1 }).error,
    'delivery_radius_invalid',
  );
});

test('mise à jour admin : statut, halal, commission bornée', () => {
  const ok = validateMerchantAdminUpdate({
    status: 'approuve',
    halal_verified: true,
    commission_pct: 12.5, commission_bps_override: 1250,
  });
  assert.deepEqual(ok.updates, {
    status: 'approuve',
    halal_verified: true,
    commission_pct: 12.5, commission_bps_override: 1250,
  });
  assert.equal(validateMerchantAdminUpdate({ status: 'x' }).error, 'status_invalid');
  assert.equal(
    validateMerchantAdminUpdate({ commission_pct: 99 }).error,
    'commission_invalid',
  );
  assert.equal(validateMerchantAdminUpdate({}).error, 'nothing_to_update');
});

test('vue publique : ni courriel, ni commission, ni hash', () => {
  const row = {
    id: 1,
    name: 'Marché Test',
    type: 'boucherie',
    description: '',
    address: '1 rue A',
    city: 'Montréal',
    phone: '5145550100',
    email: 'secret@exemple.ca',
    password_hash: '$2a$10$hash',
    halal_verified: true,
    status: 'approuve',
    commission_pct: '12.00',
    opening_hours: null,
    delivery_radius_km: '8.00',
    created_at: '2026-12-24T00:00:00.000Z',
    updated_at: '2026-12-24T00:00:00.000Z',
  };
  const pub = publicMerchant(row);
  assert.equal(pub.halal_verified, true);
  assert.equal(pub.delivery_radius_km, 8);
  assert.equal('email' in pub, false);
  assert.equal('commission_pct' in pub, false);
  assert.equal('password_hash' in pub, false);
  const adm = adminMerchant(row);
  assert.equal(adm.email, 'secret@exemple.ca');
  assert.equal(adm.commission_pct, 12);
  assert.equal(adm.status, 'approuve');
  assert.equal('password_hash' in adm, false);
});

import { haversineKm, quoteDistanceFee } from '../src/fees.js';

test('frais de livraison par distance : finance v1.0 et rayon', () => {
  // Distance à vol d'oiseau × facteur routier 1,3, puis
  // 2,99 $ / 2 km + 1,00 $/km au prorata.
  assert.equal(quoteDistanceFee(1).delivery_fee_cents, 299); // 1,3 km est.
  assert.equal(quoteDistanceFee(2).delivery_fee_cents, 359); // 2,6 km est.
  assert.equal(quoteDistanceFee(5).delivery_fee_cents, 749); // 6,5 km est.
  assert.equal(quoteDistanceFee(20).deliverable, true); // plus de palier max
  assert.equal(quoteDistanceFee(5, 4).deliverable, false);
  assert.equal(quoteDistanceFee(5, 8).delivery_fee_cents, 749);
  assert.equal(quoteDistanceFee('x').deliverable, false);
});

test('haversine : Montréal → Laval ≈ 15 km', () => {
  const km = haversineKm(45.5019, -73.5674, 45.6066, -73.7124);
  assert.ok(km > 13 && km < 17, `distance=${km}`);
});

// --- Profil complet après approbation (légal + TPS/TVQ + banque) ---
import {
  decryptBankAccountNumber,
  encryptBankAccountNumber,
  isMerchantProfileComplete,
  merchantProfileStatus,
  validateMerchantProfileUpdate,
} from '../src/merchants.js';

const TEST_SECRET = 'secret-de-test-pour-chiffrement';
const completeProfileBody = {
  legal_name: 'Marché Test Halal inc.',
  neq: '1234567890',
  gst_number: '123456789RT0001',
  qst_number: '1234567890TQ0001',
  billing_address: '456 rue Facturation, Laval',
  responsible_name: 'Responsable Test',
  billing_email: 'Facturation@Exemple.ca',
  bank_account_holder: 'Marché Test Halal inc.',
  bank_institution: '003',
  bank_transit: '12345',
  bank_account_number: '7654321',
};

test('profil complet : validation, normalisation, compte chiffré', () => {
  const { error, updates } = validateMerchantProfileUpdate(
    completeProfileBody,
    TEST_SECRET,
  );
  assert.equal(error, undefined);
  assert.equal(updates.billing_email, 'facturation@exemple.ca');
  assert.equal(updates.bank_account_last4, '4321');
  // Le numéro complet ne doit apparaître nulle part dans updates.
  assert.equal(JSON.stringify(updates).includes('7654321'), false);
  assert.ok(updates.bank_account_ciphertext.startsWith('v1:'));
  assert.equal(
    decryptBankAccountNumber(updates.bank_account_ciphertext, TEST_SECRET),
    '7654321',
  );
  assert.equal(
    decryptBankAccountNumber(updates.bank_account_ciphertext, 'autre-secret'),
    null,
  );
  const row = { status: 'approuve', ...updates };
  assert.equal(isMerchantProfileComplete(row), true);
  assert.deepEqual(merchantProfileStatus(row).missing_fields, []);
});

test('profil incomplet : champs manquants, formats invalides refusés', () => {
  const status = merchantProfileStatus({ status: 'approuve' });
  assert.equal(status.profile_complete, false);
  assert.ok(status.missing_fields.includes('gst_number'));
  assert.ok(status.missing_fields.includes('bank_account_number'));
  assert.equal(
    validateMerchantProfileUpdate({ neq: '123' }, TEST_SECRET).error,
    'neq_invalid',
  );
  assert.equal(
    validateMerchantProfileUpdate({ gst_number: 'ABC' }, TEST_SECRET).error,
    'gst_number_invalid',
  );
  assert.equal(
    validateMerchantProfileUpdate({ qst_number: '123456789' }, TEST_SECRET).error,
    'qst_number_invalid',
  );
  assert.equal(
    validateMerchantProfileUpdate({ bank_institution: '12' }, TEST_SECRET).error,
    'bank_institution_invalid',
  );
  assert.equal(
    validateMerchantProfileUpdate({ bank_transit: '123' }, TEST_SECRET).error,
    'bank_transit_invalid',
  );
  assert.equal(
    validateMerchantProfileUpdate({ bank_account_number: '123' }, TEST_SECRET)
      .error,
    'bank_account_number_invalid',
  );
  // TPS/TVQ sans suffixe RT/TQ acceptés (pas de blocage à tort).
  assert.equal(
    validateMerchantProfileUpdate(
      { gst_number: '123 456 789', qst_number: '1234567890' },
      TEST_SECRET,
    ).error,
    undefined,
  );
});

test('vue admin/commerce : banque masquée, jamais le compte complet', () => {
  const { updates } = validateMerchantProfileUpdate(
    completeProfileBody,
    TEST_SECRET,
  );
  const row = {
    id: 2, name: 'Marché Test', type: 'marche', description: '',
    address: '1 rue A', city: 'Laval', phone: '5145550100',
    email: 'test@exemple.ca', password_hash: '$2a$10$hash',
    halal_verified: true, status: 'approuve', commission_pct: '12.00',
    opening_hours: null, delivery_radius_km: null,
    created_at: '2026-12-24T00:00:00.000Z',
    updated_at: '2026-12-24T00:00:00.000Z',
    ...updates,
  };
  const adm = adminMerchant(row);
  assert.equal(adm.profile_complete, true);
  assert.equal(adm.gst_number, '123456789RT0001');
  assert.equal(adm.qst_number, '1234567890TQ0001');
  assert.equal(adm.bank_account_masked, '••••4321');
  assert.equal('bank_account_ciphertext' in adm, false);
  assert.equal(JSON.stringify(adm).includes('7654321'), false);
  const pub = publicMerchant(row);
  assert.equal(JSON.stringify(pub).includes('123456789'), false);
  assert.equal('gst_number' in pub, false);
});

test('chiffrement : sans secret, refus plutôt que clair', () => {
  const savedBank = process.env.MERCHANT_BANK_ENCRYPTION_KEY;
  const savedJwt = process.env.JWT_SECRET;
  delete process.env.MERCHANT_BANK_ENCRYPTION_KEY;
  delete process.env.JWT_SECRET;
  try {
    assert.equal(encryptBankAccountNumber('7654321'), null);
    assert.equal(
      validateMerchantProfileUpdate({ bank_account_number: '7654321' }).error,
      'bank_encryption_not_configured',
    );
  } finally {
    if (savedBank !== undefined) process.env.MERCHANT_BANK_ENCRYPTION_KEY = savedBank;
    if (savedJwt !== undefined) process.env.JWT_SECRET = savedJwt;
  }
});

// --- Types multiples + café (Riad, 2026-12-28) ---
import {
  MERCHANT_TYPES,
  merchantTypesOf,
  normalizeMerchantTypes,
} from '../src/merchants.js';

test('types multiples : café connu, union, doublons retirés', () => {
  assert.ok(MERCHANT_TYPES.includes('cafe'));
  assert.deepEqual(
    normalizeMerchantTypes({
      types: ['cafe', 'marche', 'patisserie', 'marche', 'boucherie'],
    }).types,
    ['marche', 'boucherie', 'patisserie', 'cafe'],
  );
  // Ancien format choix unique + nouveau format : union.
  assert.deepEqual(
    normalizeMerchantTypes({ type: 'fast_food', types: ['cafe'] }).types,
    ['fast_food', 'cafe'],
  );
  assert.deepEqual(normalizeMerchantTypes({ type: 'cafe' }).types, ['cafe']);
  assert.equal(normalizeMerchantTypes({}).error, 'types_required');
  assert.equal(normalizeMerchantTypes({ types: [] }).error, 'types_required');
  assert.equal(
    normalizeMerchantTypes({ types: ['marche', 'autre'] }).error,
    'type_invalid',
  );
  assert.equal(
    normalizeMerchantTypes({ types: 'marche' }).error,
    'type_invalid',
  );
});

test('inscription multi-types : type principal = premier coché', () => {
  const { error, fields } = validateMerchantRegistration({
    ...validBody,
    type: undefined,
    types: ['marche', 'fast_food', 'boucherie', 'patisserie', 'cafe'],
  });
  assert.equal(error, undefined);
  assert.equal(fields.type, 'marche');
  assert.deepEqual(fields.types, [
    'marche',
    'fast_food',
    'boucherie',
    'patisserie',
    'cafe',
  ]);
  assert.equal(
    validateMerchantRegistration({ ...validBody, type: undefined, types: [] })
      .error,
    'types_required',
  );
});

test('vues public/admin : types exposés, repli ancien type unique', () => {
  const row = {
    id: 2,
    name: 'Marché Complet',
    type: 'marche',
    types: ['marche', 'boucherie', 'cafe'],
    description: '',
    address: '1 rue A',
    city: 'Laval',
    postal_code: 'H7N 1A1',
    phone: '5145550100',
    email: 'a@exemple.ca',
    halal_verified: true,
    status: 'approuve',
    commission_pct: '12.00',
    created_at: '2026-12-28T00:00:00.000Z',
    updated_at: '2026-12-28T00:00:00.000Z',
  };
  assert.deepEqual(publicMerchant(row).types, ['marche', 'boucherie', 'cafe']);
  assert.equal(publicMerchant(row).type, 'marche');
  assert.deepEqual(adminMerchant(row).types, ['marche', 'boucherie', 'cafe']);
  // Ancien commerce sans colonne types remplie.
  assert.deepEqual(merchantTypesOf({ type: 'patisserie' }), ['patisserie']);
  assert.deepEqual(publicMerchant({ ...row, types: null }).types, ['marche']);
});

test('admin et réglages commerce : modifier les types cochés', async () => {
  const { validateMerchantSettingsUpdate } = await import(
    '../src/merchants.js'
  );
  assert.deepEqual(
    validateMerchantAdminUpdate({ types: ['cafe', 'patisserie'] }).updates,
    { types: ['patisserie', 'cafe'], type: 'patisserie' },
  );
  assert.equal(
    validateMerchantAdminUpdate({ types: [] }).error,
    'types_required',
  );
  assert.deepEqual(
    validateMerchantSettingsUpdate({ types: ['marche', 'cafe'] }).updates,
    { types: ['marche', 'cafe'], type: 'marche' },
  );
  assert.equal(
    validateMerchantSettingsUpdate({ types: ['autre'] }).error,
    'type_invalid',
  );
});
