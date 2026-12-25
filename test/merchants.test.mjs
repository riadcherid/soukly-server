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
  phone: '514-555-0100',
  email: 'Test@Exemple.ca',
  password: 'motdepasse1',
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
    commission_pct: 12.5,
  });
  assert.deepEqual(ok.updates, {
    status: 'approuve',
    halal_verified: true,
    commission_pct: 12.5,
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

test('frais de livraison par distance : paliers et rayon', () => {
  assert.equal(quoteDistanceFee(2).delivery_fee_cents, 299);
  assert.equal(quoteDistanceFee(5).delivery_fee_cents, 499);
  assert.equal(quoteDistanceFee(9).delivery_fee_cents, 699);
  assert.equal(quoteDistanceFee(14).delivery_fee_cents, 899);
  assert.equal(quoteDistanceFee(20).deliverable, false);
  // Rayon du commerce plus petit que la distance : refusé.
  assert.equal(quoteDistanceFee(5, 4).deliverable, false);
  assert.equal(quoteDistanceFee(5, 8).delivery_fee_cents, 499);
  assert.equal(quoteDistanceFee('x').deliverable, false);
});

test('haversine : Montréal → Laval ≈ 15 km', () => {
  const km = haversineKm(45.5019, -73.5674, 45.6066, -73.7124);
  assert.ok(km > 13 && km < 17, `distance=${km}`);
});
