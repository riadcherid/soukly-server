// GET /api/catalog — rayons, produits, prix et dispos du jour, inventaire.
// Miroir de l'action `listcatalog` de l'appli web. Même forme de réponse.
import { Router } from 'express';
import { all, get } from './db.js';
import { photoUrl } from './photos.js';

export const catalogRouter = Router();

function toProduct(row) {
  // Unité de prix : source de vérité pour « vendu au poids »
  // ('lb' | 'kg' = au poids, 'piece' = à l'unité). Le repli sur la
  // colonne historique ne sert que si price_unit est absent.
  const priceUnit = row.price_unit || (row.sold_by_weight ? 'lb' : 'piece');
  return {
    id: row.id,
    merchant_id: row.merchant_id ?? null,
    name: row.name,
    description: row.description,
    category: row.category_key,
    unit: row.unit,
    price_cents: row.price_cents,
    price_unit: priceUnit,
    sold_by_weight: priceUnit === 'lb' || priceUnit === 'kg',
    on_special: row.on_special === true,
    prepared: row.prepared === true,
    tax_exempt: row.tax_exempt === true,
    deposit_cents: row.deposit_cents ?? 0,
    available: row.available === true,
    image_key: row.image_key,
    photo_url: photoUrl(row.image_key),
    // Notation clients du produit (v30) : moyenne une décimale
    // ou null si aucun avis, nombre d'avis (masqués exclus,
    // agrégat joint dans PUBLIC_PRODUCT_SQL).
    rating_average:
      row.rating_average == null ||
      !Number.isFinite(Number(row.rating_average))
        ? null
        : Math.round(Number(row.rating_average) * 10) / 10,
    rating_count: Number(row.rating_count || 0),
  };
}

export { toProduct };

// Audit : un produit de commerce n'est public que si le commerce
// l'est (approuvé, profil complet, double vérification, non
// suspendu — mêmes règles que GET /merchants). Avant, le catalogue
// public exposait aussi les produits de commerces en attente,
// refusés ou suspendus. Les produits historiques (merchant_id
// NULL) restent publics comme avant.
export const PUBLIC_PRODUCT_SQL = `
  SELECT p.*, ra.rating_average, ra.rating_count FROM products p
  LEFT JOIN merchants m ON m.id = p.merchant_id
  LEFT JOIN (
    SELECT target_id,
      AVG(rating) AS rating_average,
      COUNT(*)::int AS rating_count
    FROM reviews
    WHERE target_type = 'product' AND moderation_status <> 'masque'
    GROUP BY target_id
  ) ra ON ra.target_id = p.id
  WHERE p.merchant_id IS NULL
     OR (
       m.status = 'approuve'
       AND m.email_verified_at IS NOT NULL
       AND m.phone_verified_at IS NOT NULL
       AND m.suspended_at IS NULL
       AND COALESCE(m.legal_name, '') <> ''
       AND COALESCE(m.neq, '') <> ''
       AND COALESCE(m.gst_number, '') <> ''
       AND COALESCE(m.qst_number, '') <> ''
       AND COALESCE(m.responsible_name, '') <> ''
       AND COALESCE(m.billing_email, '') <> ''
       AND COALESCE(m.bank_account_holder, '') <> ''
       AND COALESCE(m.bank_institution, '') <> ''
       AND COALESCE(m.bank_transit, '') <> ''
       AND COALESCE(m.bank_account_ciphertext, '') <> ''
       AND COALESCE(m.bank_account_last4, '') <> ''
     )`;

catalogRouter.get('/catalog', async (req, res) => {
  const categories = await all('SELECT key, label, sort FROM categories ORDER BY sort');
  const merchantId = Number(req.query.merchant_id);
  const products = (
    Number.isInteger(merchantId) && merchantId > 0
      ? await all(`${PUBLIC_PRODUCT_SQL} AND p.merchant_id = $1 ORDER BY p.id`, merchantId)
      : await all(`${PUBLIC_PRODUCT_SQL} ORDER BY p.id`)
  ).map(toProduct);
  const inv = await get('SELECT date, note, updated_at FROM inventory WHERE id = 1');
  res.json({
    ok: true,
    categories,
    products,
    inventory: inv || { date: null, note: null, updated_at: null },
    today: new Date().toISOString().slice(0, 10),
  });
});
