// Favoris client (v31, refonte « Mon compte ») : commerces et
// produits mis en favori par le client connecté, table
// customer_favorites (voir schema.sql).
//
// Règles :
// - un favori ne vise qu'un commerce PUBLIC (approuvé, profil
//   complet, double vérification, non suspendu — mêmes règles que
//   GET /api/merchants) ou un produit du catalogue public
//   (produit historique sans commerce, ou produit d'un commerce
//   public — PUBLIC_PRODUCT_SQL) : on ne révèle jamais un
//   commerce en attente/refusé/incomplet via les favoris ;
// - la liste applique les mêmes filtres de visibilité : un
//   commerce devenu non public disparaît de la liste (la ligne
//   favori reste en base, elle réapparaît s'il redevient public) ;
// - ajout et retrait idempotents (ré-ajouter / retirer un favori
//   absent renvoie quand même { ok: true }) ;
// - sérialiseurs existants réutilisés : publicMerchant (avec
//   rating_average / rating_count) et toProduct du catalogue
//   (avec notation produit), agrégats joints en une requête.
import { Router } from 'express';
import { all, get, run } from './db.js';
import { requireAuth, requireVerifiedCustomer } from './auth.js';
import { rateLimit } from './rate-limit.js';
import {
  MERCHANT_PROFILE_COMPLETE_SQL,
  MERCHANT_VERIFIED_SQL,
  publicMerchant,
} from './merchants.js';
import { PUBLIC_PRODUCT_SQL, toProduct } from './catalog.js';

export const FAVORITE_TARGET_TYPES = ['merchant', 'product'];

/// Validation pure d'une cible favorite { target_type, target_id }.
/// Renvoie { target_type, target_id } normalisés ou null.
/// target_id accepte un nombre ou une chaîne numérique (corps JSON
/// ou query de DELETE), jamais un booléen ni un flottant.
export function parseFavoriteTarget(input) {
  const targetType = input?.target_type;
  if (!FAVORITE_TARGET_TYPES.includes(targetType)) return null;
  const rawId = input?.target_id;
  if (typeof rawId === 'boolean' || rawId == null || rawId === '') {
    return null;
  }
  const targetId = Number(rawId);
  if (!Number.isInteger(targetId) || targetId <= 0) return null;
  return { target_type: targetType, target_id: targetId };
}

/// La cible existe-t-elle dans l'espace public ? Commerce public
/// (voir en-tête) ou produit du catalogue public.
async function favoriteTargetExists({ target_type, target_id }) {
  if (target_type === 'merchant') {
    const merchant = await get(
      `SELECT id FROM merchants
       WHERE id = $1 AND status = 'approuve'
         AND ${MERCHANT_PROFILE_COMPLETE_SQL}
         AND ${MERCHANT_VERIFIED_SQL}`,
      target_id,
    );
    return Boolean(merchant);
  }
  const product = await get(
    `SELECT pub.id FROM (${PUBLIC_PRODUCT_SQL}) pub WHERE pub.id = $1`,
    target_id,
  );
  return Boolean(product);
}

export const favoritesRouter = Router();

// GET /api/auth/me/favorites — favoris du client connecté,
// commerces et produits séparés, plus récent d'abord dans chaque
// liste, notation incluse (avis masqués exclus des moyennes).
favoritesRouter.get('/auth/me/favorites', requireAuth, requireVerifiedCustomer, async (req, res) => {
  const merchantRows = await all(
    `SELECT merchants.*, ra.rating_average, ra.rating_count
     FROM customer_favorites f
     JOIN merchants ON merchants.id = f.target_id
     LEFT JOIN (
       SELECT target_id,
         AVG(rating) AS rating_average,
         COUNT(*)::int AS rating_count
       FROM reviews
       WHERE target_type = 'merchant' AND moderation_status <> 'masque'
       GROUP BY target_id
     ) ra ON ra.target_id = merchants.id
     WHERE f.customer_id = $1 AND f.target_type = 'merchant'
       AND merchants.status = 'approuve'
       AND ${MERCHANT_PROFILE_COMPLETE_SQL}
       AND ${MERCHANT_VERIFIED_SQL}
     ORDER BY f.created_at DESC, merchants.id DESC`,
    req.customer.id,
  );
  const productRows = await all(
    `SELECT pub.*
     FROM customer_favorites f
     JOIN (${PUBLIC_PRODUCT_SQL}) pub ON pub.id = f.target_id
     WHERE f.customer_id = $1 AND f.target_type = 'product'
     ORDER BY f.created_at DESC, pub.id DESC`,
    req.customer.id,
  );
  return res.json({
    ok: true,
    merchants: merchantRows.map(publicMerchant),
    products: productRows.map(toProduct),
  });
});

// POST /api/auth/me/favorites — ajouter un favori
// { target_type: 'merchant'|'product', target_id }. Cible
// inexistante ou non publique : 404 merchant_not_found /
// product_not_found. Idempotent.
favoritesRouter.post(
  '/auth/me/favorites',
  requireAuth,
  requireVerifiedCustomer,
  rateLimit({ max: 120 }),
  async (req, res) => {
    const target = parseFavoriteTarget(req.body);
    if (!target) {
      return res.status(400).json({ ok: false, error: 'target_invalid' });
    }
    if (!(await favoriteTargetExists(target))) {
      return res.status(404).json({
        ok: false,
        error:
          target.target_type === 'merchant'
            ? 'merchant_not_found'
            : 'product_not_found',
      });
    }
    await run(
      `INSERT INTO customer_favorites
         (customer_id, target_type, target_id, created_at)
       VALUES ($1, $2, $3, $4)
       ON CONFLICT (customer_id, target_type, target_id) DO NOTHING`,
      req.customer.id,
      target.target_type,
      target.target_id,
      new Date().toISOString(),
    );
    return res.json({ ok: true });
  },
);

// DELETE /api/auth/me/favorites — retirer un favori. Cible dans
// le corps JSON { target_type, target_id } ou en query
// (?target_type=merchant&target_id=12). Idempotent : retirer un
// favori absent (ou une cible disparue) renvoie { ok: true }.
favoritesRouter.delete(
  '/auth/me/favorites',
  requireAuth,
  requireVerifiedCustomer,
  rateLimit({ max: 120 }),
  async (req, res) => {
    const target = parseFavoriteTarget({
      target_type: req.body?.target_type ?? req.query.target_type,
      target_id: req.body?.target_id ?? req.query.target_id,
    });
    if (!target) {
      return res.status(400).json({ ok: false, error: 'target_invalid' });
    }
    await run(
      `DELETE FROM customer_favorites
       WHERE customer_id = $1 AND target_type = $2 AND target_id = $3`,
      req.customer.id,
      target.target_type,
      target.target_id,
    );
    return res.json({ ok: true });
  },
);
