// Tests marketplace étape 2 (espace commerce) : validation pure
// produits/réglages, commission, paiement, transitions de statut.
// Sans base, comme merchants.test.mjs ; l'isolation entre
// commerces (404 croisés) est portée par les requêtes bornées à
// merchant_id et vérifiée en intégration manuelle sur Postgres.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {
  merchantProduct,
  publicMerchant,
  validateMerchantProductInput,
  validateMerchantSettingsUpdate,
} from '../src/merchants.js';
import {
  computeCommissionCents,
  validateCourierRequest,
  validateMerchantOrderTransition,
  validatePaymentMethod,
} from '../src/orders.js';

test('produit valide : défauts, unité déduite, merchant_id ignoré', () => {
  const { error, fields } = validateMerchantProductInput({
    name: '  Pizza halal  ',
    category_key: 'restauration',
    price_cents: 1499,
    prepared: true,
    // Tentatives d'injection : doivent être ignorées.
    merchant_id: 999,
    purchase_price_cents: 1,
    tax_exempt: true,
    deposit_cents: 500,
  });
  assert.equal(error, undefined);
  assert.equal(fields.name, 'Pizza halal');
  assert.equal(fields.price_unit, 'piece');
  assert.equal(fields.sold_by_weight, false);
  assert.equal(fields.unit, 'la pièce');
  assert.equal(fields.available, true);
  assert.equal(fields.prepared, true);
  assert.equal('merchant_id' in fields, false);
  assert.equal('purchase_price_cents' in fields, false);
  assert.equal('tax_exempt' in fields, false);
  assert.equal('deposit_cents' in fields, false);
});

test('produit au poids : lb/kg, alias category, unité par défaut', () => {
  const { fields } = validateMerchantProductInput({
    name: 'Poulet entier',
    category: 'volailles',
    price_cents: 1100,
    price_unit: 'kg',
  });
  assert.equal(fields.category_key, 'volailles');
  assert.equal(fields.sold_by_weight, true);
  assert.equal(fields.unit, 'le kg');
  const legacy = validateMerchantProductInput({
    name: 'Bœuf haché',
    category_key: 'viandes-halal',
    price_cents: 1500,
    sold_by_weight: true,
  });
  assert.equal(legacy.fields.price_unit, 'lb');
  assert.equal(legacy.fields.sold_by_weight, true);
});

test('produit invalide : nom, prix, rayon, unité de prix, image', () => {
  const base = { name: 'X', category_key: 'restauration', price_cents: 100 };
  assert.equal(validateMerchantProductInput({ ...base, name: ' ' }).error, 'name_required');
  assert.equal(validateMerchantProductInput({ ...base, category_key: '' }).error, 'category_required');
  for (const price_cents of [0, -5, 10.5, 'abc', null, true, 1000001]) {
    assert.equal(
      validateMerchantProductInput({ ...base, price_cents }).error,
      'price_invalid',
      `price_cents=${price_cents}`,
    );
  }
  assert.equal(
    validateMerchantProductInput({ ...base, price_unit: 'douzaine' }).error,
    'price_unit_invalid',
  );
  assert.equal(
    validateMerchantProductInput({ ...base, available: 'oui' }).error,
    'available_invalid',
  );
  assert.equal(
    validateMerchantProductInput({ ...base, image_key: '../secret.png' }).error,
    'image_key_invalid',
  );
  assert.equal(
    validateMerchantProductInput({ ...base, image_key: 'pizza-1.jpg' }).error,
    undefined,
  );
});

test('produit PATCH partiel : un champ suffit, vide refusé', () => {
  assert.deepEqual(
    validateMerchantProductInput({ available: false }, { partial: true }).fields,
    { available: false },
  );
  assert.equal(
    validateMerchantProductInput({}, { partial: true }).error,
    'nothing_to_update',
  );
  assert.equal(
    validateMerchantProductInput({ merchant_id: 2 }, { partial: true }).error,
    'nothing_to_update',
  );
  assert.equal(
    validateMerchantProductInput({ price_cents: 0 }, { partial: true }).error,
    'price_invalid',
  );
});

test('sérialiseur produit commerce : category + category_key, photo', () => {
  const product = merchantProduct({
    id: 7, merchant_id: 3, name: 'Tacos', description: '',
    category_key: 'restauration', unit: 'la pièce', price_cents: 1299,
    price_unit: 'piece', sold_by_weight: false, prepared: true,
    available: true, image_key: 'tacos.jpg', purchase_price_cents: 600,
  });
  assert.equal(product.category, 'restauration');
  assert.equal(product.category_key, 'restauration');
  assert.equal(product.photo_url, '/api/images/tacos.jpg');
  assert.equal('purchase_price_cents' in product, false);
});

test('réglages commerce : ouvert, préparation bornée, effacement', () => {
  assert.deepEqual(
    validateMerchantSettingsUpdate({
      is_open: false,
      prep_time_minutes: 25,
      opening_hours: 'Lun–Dim 11 h à 23 h',
      description: 'Fast-food halal',
    }).updates,
    {
      is_open: false,
      prep_time_minutes: 25,
      opening_hours: 'Lun–Dim 11 h à 23 h',
      description: 'Fast-food halal',
    },
  );
  assert.deepEqual(
    validateMerchantSettingsUpdate({ prep_time_minutes: null }).updates,
    { prep_time_minutes: null },
  );
  assert.equal(validateMerchantSettingsUpdate({ is_open: 'oui' }).error, 'is_open_invalid');
  for (const prep_time_minutes of [4, 181, 12.5, 'abc']) {
    assert.equal(
      validateMerchantSettingsUpdate({ prep_time_minutes }).error,
      'prep_time_invalid',
      `prep=${prep_time_minutes}`,
    );
  }
  assert.equal(validateMerchantSettingsUpdate({}).error, 'nothing_to_update');
  // La commission n'est pas un réglage du commerce.
  assert.equal(
    validateMerchantSettingsUpdate({ commission_pct: 0 }).error,
    'nothing_to_update',
  );
});

test('vue publique : is_open défaut ouvert, prep_time exposé', () => {
  const row = {
    id: 1, name: 'Marché', type: 'marche', description: '',
    address: '1 rue A', city: 'Laval', phone: '5145550100',
    halal_verified: false, opening_hours: null,
    delivery_radius_km: null, latitude: null, longitude: null,
    created_at: '2026-12-26T00:00:00.000Z',
  };
  assert.equal(publicMerchant(row).is_open, true);
  assert.equal(publicMerchant(row).prep_time_minutes, null);
  const closed = publicMerchant({ ...row, is_open: false, prep_time_minutes: 30 });
  assert.equal(closed.is_open, false);
  assert.equal(closed.prep_time_minutes, 30);
});

test('commission : 12 % du sous-total articles, arrondi au cent', () => {
  assert.equal(computeCommissionCents(10000, 12), 1200);
  assert.equal(computeCommissionCents(999, 12), 120); // 119,88 → 120
  assert.equal(computeCommissionCents(10000, '12.00'), 1200); // NUMERIC pg
  assert.equal(computeCommissionCents(10000, 0), 0);
  assert.equal(computeCommissionCents(0, 12), 0);
  assert.equal(computeCommissionCents(10000, 'abc'), 0);
});

test('paiement : défaut cash, debit accepté, autre refusé', () => {
  assert.deepEqual(validatePaymentMethod({}), { payment_method: 'cash' });
  assert.deepEqual(validatePaymentMethod({ payment_method: 'debit' }), {
    payment_method: 'debit',
  });
  assert.equal(
    validatePaymentMethod({ payment_method: 'carte' }).error,
    'payment_method_invalid',
  );
  assert.equal(
    validatePaymentMethod({ payment_method: 'online' }).error,
    'payment_method_invalid',
  );
});

test('transitions commerce permises', () => {
  assert.equal(
    validateMerchantOrderTransition('recue', { status: 'en_preparation' }).ok,
    true,
  );
  assert.equal(
    validateMerchantOrderTransition('en_preparation', { status: 'prete' }).ok,
    true,
  );
  const refused = validateMerchantOrderTransition('recue', {
    status: 'annulee',
    refusal_reason: '  Rupture de stock  ',
  });
  assert.equal(refused.ok, true);
  assert.equal(refused.refusal_reason, 'Rupture de stock');
  assert.equal(
    validateMerchantOrderTransition('en_preparation', {
      status: 'annulee',
      refusal_reason: 'Four en panne',
    }).ok,
    true,
  );
});

test('transitions commerce refusées : sauts, fermées, motif requis', () => {
  // Saut direct recue → prete : il faut accepter d'abord.
  assert.equal(
    validateMerchantOrderTransition('recue', { status: 'prete' }).error,
    'transition_invalid',
  );
  for (const current of ['prete', 'en_livraison', 'terminee', 'annulee']) {
    assert.equal(
      validateMerchantOrderTransition(current, {
        status: 'annulee',
        refusal_reason: 'x',
      }).error,
      'transition_invalid',
      current,
    );
  }
  // B02 : le commerce termine seulement sa cueillette prête ;
  // depuis « recue », terminee est un saut invalide. Il ne livre
  // jamais lui-même.
  assert.equal(
    validateMerchantOrderTransition('recue', { status: 'terminee' },
      { mode: 'cueillette' }).error,
    'transition_invalid',
  );
  for (const status of ['en_livraison', 'recue', '']) {
    assert.equal(
      validateMerchantOrderTransition('recue', { status }).error,
      'status_invalid',
      status,
    );
  }
  assert.equal(
    validateMerchantOrderTransition('recue', { status: 'annulee' }).error,
    'refusal_reason_required',
  );
  assert.equal(
    validateMerchantOrderTransition('en_preparation', {
      status: 'annulee',
      refusal_reason: '   ',
    }).error,
    'refusal_reason_required',
  );
});

test('schéma étape 2 : migrations idempotentes présentes', () => {
  const schema = fs.readFileSync(
    new URL('../src/schema.sql', import.meta.url),
    'utf8',
  );
  for (const fragment of [
    'merchants ADD COLUMN IF NOT EXISTS is_open BOOLEAN NOT NULL DEFAULT TRUE',
    'merchants ADD COLUMN IF NOT EXISTS prep_time_minutes INTEGER',
    'orders ADD COLUMN IF NOT EXISTS commission_pct NUMERIC(5,2)',
    'orders ADD COLUMN IF NOT EXISTS commission_cents INTEGER',
    "orders ADD COLUMN IF NOT EXISTS payment_method TEXT NOT NULL DEFAULT 'cash'",
    'orders ADD COLUMN IF NOT EXISTS refusal_reason TEXT',
    'orders ADD COLUMN IF NOT EXISTS accepted_at TEXT',
  ]) {
    assert.ok(schema.includes(fragment), fragment);
  }
});

// v29 : demande de livreur par le commerce depuis son téléphone.
test('demande de livreur : cas valides et refus', () => {
  const base = {
    mode: 'livraison',
    status: 'en_preparation',
    courier_id: null,
    courier_requested_at: null,
  };
  assert.equal(validateCourierRequest(base).ok, true);
  assert.equal(
    validateCourierRequest({ ...base, status: 'prete' }).ok,
    true,
  );
  // Pas encore acceptée par le commerce.
  assert.equal(
    validateCourierRequest({ ...base, status: 'recue' }).error,
    'order_not_accepted',
  );
  // Cueillette : pas de livreur.
  assert.equal(
    validateCourierRequest({ ...base, mode: 'cueillette' }).error,
    'not_a_delivery',
  );
  // Déjà assignée (admin ou premier livreur) : demande fermée.
  assert.equal(
    validateCourierRequest({ ...base, courier_id: 7 }).error,
    'courier_already_assigned',
  );
  // Double demande interdite.
  assert.equal(
    validateCourierRequest({
      ...base,
      courier_requested_at: '2026-12-28T15:00:00Z',
    }).error,
    'courier_already_requested',
  );
  // Commande fermée.
  assert.equal(
    validateCourierRequest({ ...base, status: 'annulee' }).error,
    'order_closed',
  );
  assert.equal(
    validateCourierRequest({ ...base, status: 'en_livraison' }).error,
    'order_not_accepted',
  );
});

// v29 : détails de la demande de livreur (pickup/delivery/client/
// colis/montant/paiement) + estimation des frais.
test('détails demande de livreur : validation et estimation', async () => {
  const { validateCourierRequestDetails, estimateCourierRequestFee } =
    await import('../src/orders.js');
  const body = {
    pickup_address: '567 boul. des Laurentides',
    pickup_city: 'Laval',
    pickup_postal_code: 'H7G 2V5',
    pickup_latitude: 45.58,
    pickup_longitude: -73.68,
    delivery_address: '100 rue Test',
    delivery_city: 'Montréal',
    delivery_postal_code: 'H4L 1A1',
    delivery_latitude: 45.52,
    delivery_longitude: -73.7,
    client_name: 'Client Test',
    client_phone: '5145550100',
    package_details: '2 pizzas, 1 boisson',
    amount_cents: 2500,
    payment_method: 'debit',
    notes: 'Sonner deux fois',
  };
  const { error, fields } = validateCourierRequestDetails(body);
  assert.equal(error, undefined);
  assert.equal(fields.amount_cents, 2500);
  assert.equal(fields.payment_method, 'debit');
  const estimate = estimateCourierRequestFee(fields);
  assert.equal(estimate.deliverable, true);
  assert.ok(estimate.delivery_fee_cents >= 299);
  assert.ok(estimate.distance_km > 0);

  assert.equal(
    validateCourierRequestDetails({ ...body, pickup_address: '' }).error,
    'pickup_address_required',
  );
  assert.equal(
    validateCourierRequestDetails({ ...body, delivery_address: '' }).error,
    'delivery_address_required',
  );
  assert.equal(
    validateCourierRequestDetails({ ...body, client_phone: '' }).error,
    'client_phone_required',
  );
  assert.equal(
    validateCourierRequestDetails({ ...body, amount_cents: -1 }).error,
    'amount_invalid',
  );
  assert.equal(
    validateCourierRequestDetails({ ...body, payment_method: 'carte' })
      .error,
    'payment_method_invalid',
  );
  // Sans coordonnées : aucun prix inventé (finance v1.0).
  const noCoords = validateCourierRequestDetails({
    ...body,
    pickup_latitude: null,
    pickup_longitude: null,
    delivery_latitude: null,
    delivery_longitude: null,
  }).fields;
  const noCoordsEstimate = estimateCourierRequestFee(noCoords);
  assert.equal(noCoordsEstimate.deliverable, false);
  assert.equal(noCoordsEstimate.error, 'distance_unavailable');
  assert.equal(noCoordsEstimate.delivery_fee_cents, null);
  // Complément Soukly : garanti livreur >= livraison + 2 $ sans tip.
  assert.equal(
    estimate.courier_guaranteed_cents,
    estimate.delivery_fee_cents + 200,
  );
});

// --- Suivi client par téléphone / lien sécurisé (v29) ---

test('phoneLast10 : formats variés du même numéro se rejoignent', async () => {
  const { phoneLast10 } = await import('../src/orders.js');
  assert.equal(phoneLast10('+1 514 555 0100'), '5145550100');
  assert.equal(phoneLast10('514-555-0100'), '5145550100');
  assert.equal(phoneLast10('(514) 555.0100'), '5145550100');
  assert.equal(phoneLast10('15145550100'), '5145550100');
  assert.equal(phoneLast10('555-0100'), null);
  assert.equal(phoneLast10(''), null);
  assert.equal(phoneLast10(null), null);
});

test('publicTracking : minimal, position seulement en route, aucun secret', async () => {
  const { publicTracking, generateTrackingToken } = await import(
    '../src/orders.js'
  );
  const base = {
    status: 'en_preparation',
    city: 'Laval',
    total_cents: 4200,
    payment_method: 'cash',
    delivery_fee_cents: 499,
    merchant_name: 'Marché Test',
    courier_name: 'Karim B.',
    pos_lat: 45.6,
    pos_lng: -73.7,
    pos_updated_at: '2026-12-28T15:00:00Z',
    // Ne doivent jamais sortir :
    handover_code: '1234',
    delivery_code: '654321',
    phone: '5145550100',
    address: '123 rue Secrète',
    tracking_token: 'secret',
  };
  const prep = publicTracking(base);
  assert.equal(prep.courier_position, null);
  assert.equal(prep.courier_first_name, 'Karim');
  const json = JSON.stringify(prep);
  for (const secret of ['1234', '654321', '5145550100', 'Secrète', 'secret']) {
    assert.ok(!json.includes(secret), `fuite: ${secret}`);
  }
  const route = publicTracking({ ...base, status: 'en_livraison' });
  assert.deepEqual(route.courier_position, {
    lat: 45.6,
    lng: -73.7,
    updated_at: '2026-12-28T15:00:00Z',
  });
  assert.equal(route.status_label, 'Le livreur est en route');
  assert.ok(generateTrackingToken().length >= 30);
  assert.notEqual(generateTrackingToken(), generateTrackingToken());
});
