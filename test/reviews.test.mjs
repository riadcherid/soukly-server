// Tests notation / évaluation (v30) : validation pure des avis
// (motifs, polarité, commentaire, photos), moyenne et répartition,
// fenêtre de modification de 48 h, détection d'avis suspects et
// sérialisation. Sans base, comme les autres tests ; les routes
// et l'isolation par commande/auteur sont vérifiées en intégration
// sur Postgres local.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {
  REVIEW_TAGS,
  editableUntil,
  fullReviewerName,
  isReviewEditable,
  isSafePhotoKey,
  publicReviewerName,
  reviewTagLabel,
  reviewTagPolarity,
  roundRatingAverage,
  serializeReview,
  summarizeRatings,
  summaryFromAggregate,
  suspiciousFlags,
  validateReviewInput,
} from '../src/reviews.js';
import { publicMerchant, merchantProduct } from '../src/merchants.js';
import { toProduct } from '../src/catalog.js';

test('motifs prédéfinis : codes et libellés du contrat', () => {
  assert.equal(REVIEW_TAGS.merchant.positive.produits_frais, 'Produits frais');
  assert.equal(REVIEW_TAGS.merchant.negative.prix_eleves, 'Prix élevés');
  assert.equal(REVIEW_TAGS.product.positive.bon_gout, 'Bon goût');
  assert.equal(
    REVIEW_TAGS.product.negative.quantite_insuffisante,
    'Quantité insuffisante',
  );
  assert.equal(REVIEW_TAGS.courier.positive.a_lheure, "À l'heure");
  assert.equal(
    REVIEW_TAGS.courier.negative.adresse_introuvable,
    'Adresse introuvable',
  );
  assert.equal(reviewTagLabel('merchant', 'bon_service'), 'Bon service');
  assert.equal(reviewTagLabel('merchant', 'rapide'), null);
  assert.equal(reviewTagPolarity('courier', 'poli'), 'positive');
  assert.equal(reviewTagPolarity('courier', 'impoli'), 'negative');
  assert.equal(reviewTagPolarity('courier', 'inconnu'), null);
});

test('avis valide : normalisation commentaire, motifs dédupliqués', () => {
  const { error, fields } = validateReviewInput(
    {
      rating: 5,
      comment: '  Très bien  ',
      tags: ['produits_frais', 'bon_service', 'produits_frais'],
      photos: ['123-abcdef.jpg'],
    },
    'merchant',
  );
  assert.equal(error, undefined);
  assert.equal(fields.rating, 5);
  assert.equal(fields.comment, 'Très bien');
  assert.deepEqual(fields.tags, ['produits_frais', 'bon_service']);
  assert.deepEqual(fields.photos, ['123-abcdef.jpg']);
  // Commentaire/motifs/photos facultatifs.
  const minimal = validateReviewInput({ rating: 4 }, 'courier');
  assert.equal(minimal.fields.comment, null);
  assert.deepEqual(minimal.fields.tags, []);
  assert.deepEqual(minimal.fields.photos, []);
});

test('polarité des motifs selon la note', () => {
  // Note >= 4 : négatifs refusés.
  assert.equal(
    validateReviewInput({ rating: 5, tags: ['prix_eleves'] }, 'merchant')
      .error,
    'tag_polarity_invalid',
  );
  assert.equal(
    validateReviewInput({ rating: 4, tags: ['en_retard'] }, 'courier').error,
    'tag_polarity_invalid',
  );
  // Note <= 2 : positifs refusés.
  assert.equal(
    validateReviewInput({ rating: 1, tags: ['frais'] }, 'product').error,
    'tag_polarity_invalid',
  );
  assert.equal(
    validateReviewInput({ rating: 2, tags: ['rapide'] }, 'courier').error,
    'tag_polarity_invalid',
  );
  // Note = 3 : les deux polarités acceptées.
  const mixed = validateReviewInput(
    { rating: 3, tags: ['bonne_qualite', 'trop_cher'] },
    'product',
  );
  assert.equal(mixed.error, undefined);
  assert.deepEqual(mixed.fields.tags, ['bonne_qualite', 'trop_cher']);
  // Motif d'une autre cible ou inconnu.
  assert.equal(
    validateReviewInput({ rating: 5, tags: ['rapide'] }, 'merchant').error,
    'tag_invalid',
  );
  assert.equal(
    validateReviewInput({ rating: 5, tags: ['super'] }, 'merchant').error,
    'tag_invalid',
  );
  assert.equal(
    validateReviewInput({ rating: 5, tags: 'bon_service' }, 'merchant')
      .error,
    'tags_invalid',
  );
});

test('note, commentaire et photos invalides', () => {
  for (const rating of [0, 6, 3.5, '5', null, undefined, true]) {
    assert.equal(
      validateReviewInput({ rating }, 'merchant').error,
      'rating_invalid',
      `rating=${rating}`,
    );
  }
  assert.equal(
    validateReviewInput({ rating: 5, comment: 'x'.repeat(1001) }, 'merchant')
      .error,
    'comment_too_long',
  );
  assert.equal(
    validateReviewInput({ rating: 5, comment: 42 }, 'merchant').error,
    'comment_invalid',
  );
  assert.equal(
    validateReviewInput(
      { rating: 5, photos: ['a.jpg', 'b.jpg', 'c.jpg', 'd.jpg'] },
      'merchant',
    ).error,
    'photos_too_many',
  );
  for (const key of ['../secret.jpg', 'a/b.jpg', 'photo.exe', '', 12]) {
    assert.equal(
      validateReviewInput({ rating: 5, photos: [key] }, 'merchant').error,
      'photo_invalid',
      `key=${key}`,
    );
  }
  assert.equal(isSafePhotoKey('1795-abc123.webp'), true);
  assert.equal(isSafePhotoKey('..jpg'), false);
  assert.equal(
    validateReviewInput({ rating: 5 }, 'vendeur').error,
    'target_type_invalid',
  );
});

test('moyenne une décimale, répartition, nouveau', () => {
  const summary = summarizeRatings('merchant', 7, [5, 4, 4, 1]);
  assert.equal(summary.target_type, 'merchant');
  assert.equal(summary.target_id, 7);
  assert.equal(summary.average, 3.5);
  assert.equal(summary.count, 4);
  assert.deepEqual(summary.distribution, {
    1: 1,
    2: 0,
    3: 0,
    4: 2,
    5: 1,
  });
  assert.equal(summary.is_new, false);
  // Arrondi à une décimale : 14/3 = 4,666… -> 4,7.
  assert.equal(summarizeRatings('product', 3, [5, 5, 4]).average, 4.7);
  assert.equal(roundRatingAverage('4.25'), 4.3);
  assert.equal(roundRatingAverage(null), null);
  // Aucun avis : nouveau, moyenne null.
  const empty = summarizeRatings('courier', 2, []);
  assert.equal(empty.average, null);
  assert.equal(empty.count, 0);
  assert.equal(empty.is_new, true);
  assert.deepEqual(empty.distribution, { 1: 0, 2: 0, 3: 0, 4: 0, 5: 0 });
  // Agrégat SQL (chaînes numériques acceptées).
  const agg = summaryFromAggregate('merchant', 7, {
    count: '2',
    sum: '9',
    d4: 1,
    d5: 1,
  });
  assert.equal(agg.average, 4.5);
  assert.equal(summaryFromAggregate('merchant', 7, null).is_new, true);
});

test('fenêtre de modification de 48 h', () => {
  const created = '2026-12-28T10:00:00.000Z';
  assert.equal(editableUntil(created), '2026-12-30T10:00:00.000Z');
  assert.equal(
    isReviewEditable(created, new Date('2026-12-30T09:59:59.000Z')),
    true,
  );
  assert.equal(
    isReviewEditable(created, new Date('2026-12-30T10:00:00.000Z')),
    false,
  );
  assert.equal(
    isReviewEditable(created, new Date('2027-01-05T10:00:00.000Z')),
    false,
  );
  assert.equal(isReviewEditable('pas-une-date'), false);
  assert.equal(editableUntil('pas-une-date'), null);
});

test('nom public de l auteur : prénom + initiale, replis', () => {
  assert.equal(
    publicReviewerName({
      reviewer_first_name: 'Riad',
      reviewer_last_name: 'Cherid',
    }),
    'Riad C.',
  );
  assert.equal(
    publicReviewerName({ reviewer_full_name: 'Thinhinane Chaalane' }),
    'Thinhinane C.',
  );
  assert.equal(
    publicReviewerName({ reviewer_first_name: 'Riad' }),
    'Riad',
  );
  assert.equal(publicReviewerName({ reviewer_username: 'riad123' }), 'Client Soukly');
  assert.equal(publicReviewerName({}), 'Client Soukly');
  assert.equal(
    fullReviewerName({
      reviewer_first_name: 'Riad',
      reviewer_last_name: 'Cherid',
    }),
    'Riad Cherid',
  );
});

const baseRow = {
  id: 11,
  order_id: 42,
  reviewer_id: 5,
  reviewer_role: 'client',
  reviewer_first_name: 'Riad',
  reviewer_last_name: 'Cherid',
  reviewer_full_name: null,
  reviewer_username: 'riad',
  target_id: 3,
  target_type: 'merchant',
  target_label: 'Marché Test',
  rating: 5,
  comment: 'Parfait',
  tags: ['produits_frais', 'bon_service'],
  photos: ['123-abc.jpg'],
  merchant_reply: null,
  merchant_reply_at: null,
  moderation_status: 'visible',
  reports_count: 0,
  created_at: '2026-12-28T10:00:00.000Z',
  updated_at: '2026-12-28T10:00:00.000Z',
};

test('sérialisation : forme du contrat', () => {
  // B06 : DTO public minimal — ni order_id, ni reviewer_id,
  // ni photo_keys ; l'auteur (audience owner) les conserve.
  const review = serializeReview(baseRow);
  assert.equal(review.review_id, 11);
  assert.equal('order_id' in review, false);
  assert.equal('reviewer_id' in review, false);
  assert.equal('photo_keys' in review, false);
  const own = serializeReview(baseRow, { audience: 'owner' });
  assert.equal(own.order_id, 42);
  assert.equal(own.reviewer_id, 5);
  assert.deepEqual(own.photo_keys, ['123-abc.jpg']);
  assert.equal(review.reviewer_name, 'Riad C.');
  assert.equal(review.target_label, 'Marché Test');
  assert.deepEqual(review.tags, ['produits_frais', 'bon_service']);
  assert.deepEqual(review.tag_labels, ['Produits frais', 'Bon service']);
  assert.deepEqual(review.photos, ['/api/images/123-abc.jpg']);
  assert.equal(review.verified_purchase, true);
  assert.equal(review.editable_until, '2026-12-30T10:00:00.000Z');
  // Anonymisé (livreur) : ni nom ni id.
  const anon = serializeReview(baseRow, { anonymize: true });
  assert.equal(anon.reviewer_name, null);
  assert.equal('reviewer_id' in anon, false);
  // Admin : nom complet.
  assert.equal(
    serializeReview(baseRow, { fullName: true }).reviewer_name,
    'Riad Cherid',
  );
  // tags/photos en chaîne JSON (défensif) et commentaire vide.
  const legacy = serializeReview({
    ...baseRow,
    comment: null,
    tags: '["bon_service"]',
    photos: '[]',
  });
  assert.equal(legacy.comment, '');
  assert.deepEqual(legacy.tags, ['bon_service']);
  assert.deepEqual(legacy.photos, []);
});

test('détection suspecte : les quatre règles', () => {
  const clean = {
    rating: 4,
    comment: 'Commande reçue rapidement, merci !',
    created_at: '2026-12-28T10:00:00.000Z',
  };
  assert.deepEqual(
    suspiciousFlags(clean, {
      author_count_24h: 1,
      duplicate_comment_count: 1,
      reviewer_created_at: '2026-01-01T00:00:00.000Z',
    }),
    [],
  );
  assert.deepEqual(
    suspiciousFlags(clean, { author_count_24h: 3 }),
    ['rafale'],
  );
  assert.deepEqual(
    suspiciousFlags(
      { ...clean, comment: 'Visitez www.exemple.com' },
      {},
    ),
    ['lien_ou_telephone'],
  );
  assert.deepEqual(
    suspiciousFlags(
      { ...clean, comment: 'Appelez le 514 555 0100' },
      {},
    ),
    ['lien_ou_telephone'],
  );
  assert.deepEqual(
    suspiciousFlags(clean, { duplicate_comment_count: 2 }),
    ['commentaire_duplique'],
  );
  // Commentaire vide dupliqué : pas un drapeau.
  assert.deepEqual(
    suspiciousFlags(
      { ...clean, comment: '' },
      { duplicate_comment_count: 5 },
    ),
    [],
  );
  assert.deepEqual(
    suspiciousFlags(
      { ...clean, rating: 5 },
      { reviewer_created_at: '2026-12-28T02:00:00.000Z' },
    ),
    ['compte_recent_note_extreme'],
  );
  // Compte récent mais note non extrême : pas un drapeau.
  assert.deepEqual(
    suspiciousFlags(
      { ...clean, rating: 3 },
      { reviewer_created_at: '2026-12-28T02:00:00.000Z' },
    ),
    [],
  );
  // Compte ancien, note extrême : pas un drapeau.
  assert.deepEqual(
    suspiciousFlags(
      { ...clean, rating: 1 },
      { reviewer_created_at: '2026-12-20T02:00:00.000Z' },
    ),
    [],
  );
});

test('rating_average / rating_count dans les sérialiseurs existants', () => {
  const merchant = publicMerchant({
    id: 1,
    name: 'Marché Test',
    type: 'marche',
    types: ['marche'],
    rating_average: '4.6666',
    rating_count: 3,
  });
  assert.equal(merchant.rating_average, 4.7);
  assert.equal(merchant.rating_count, 3);
  const noReviews = publicMerchant({ id: 1, name: 'X', type: 'marche' });
  assert.equal(noReviews.rating_average, null);
  assert.equal(noReviews.rating_count, 0);
  const product = merchantProduct({
    id: 9,
    name: 'Dattes',
    category_key: 'epicerie',
    rating_average: 5,
    rating_count: 1,
  });
  assert.equal(product.rating_average, 5);
  assert.equal(product.rating_count, 1);
  const catalogProduct = toProduct({
    id: 9,
    name: 'Dattes',
    category_key: 'epicerie',
    rating_average: null,
    rating_count: 0,
  });
  assert.equal(catalogProduct.rating_average, null);
  assert.equal(catalogProduct.rating_count, 0);
});

test('schéma et montage : tables avis, routeurs, version serveur', () => {
  const schema = fs.readFileSync(
    new URL('../src/schema.sql', import.meta.url),
    'utf8',
  );
  assert.ok(schema.includes('CREATE TABLE IF NOT EXISTS reviews'));
  assert.ok(schema.includes('CREATE TABLE IF NOT EXISTS review_reports'));
  assert.ok(
    schema.includes('CREATE TABLE IF NOT EXISTS review_moderation_history'),
  );
  assert.ok(
    schema.includes(
      'UNIQUE (order_id, reviewer_id, reviewer_role, target_type, target_id)',
    ),
  );
  const index = fs.readFileSync(
    new URL('../src/index.js', import.meta.url),
    'utf8',
  );
  assert.ok(index.includes("app.use('/api', reviewsRouter)"));
  assert.ok(index.includes("app.use('/api/admin', adminReviewsRouter)"));
  assert.ok(index.includes('version: SERVER_VERSION'));
});
