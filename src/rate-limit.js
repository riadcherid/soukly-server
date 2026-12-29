// Limitation de débit PERSISTANTE (S06, audit ChatGPT 2026-12-28).
//
// Avant : compteurs en mémoire du processus, clé = chemin brut
// (chaque id dans l'URL avait son propre quota — contournement
// trivial sur /orders/123, /orders/124…), purge opportuniste non
// bornée, et tout redémarrage remettait les compteurs à zéro.
//
// Désormais :
// - compteurs en PostgreSQL (rate_limit_buckets), UPSERT atomique :
//   le 429 survit au redémarrage et vaut pour toutes les instances ;
// - clé = méthode + ROUTE NORMALISÉE (segments id/uuid/jeton → :id)
//   + identité authentifiée si connue, sinon IP ; la clé stockée
//   est un hash SHA-256 (aucune IP/identifiant en clair en base) ;
// - fenêtre fixe avec TTL (expires_at) et purge bornée des lignes
//   expirées (au plus une fois par minute et par processus) ;
// - si la base est injoignable, repli mémoire du processus (la
//   limite tient toujours localement, jamais de 500 à cause du
//   limiteur) — journalisé sans donnée personnelle.
// Derrière le proxy Render, `req.ip` exige `trust proxy` (index.js).
import crypto from 'node:crypto';
import { run } from './db.js';

/// Normalise un chemin pour le quota : les segments variables
/// (numériques, UUID, longs jetons base64/hex) deviennent « :id »,
/// donc /api/orders/123 et /api/orders/124 partagent le même quota.
export function normalizeRoutePath(path) {
  return String(path || '/')
    .split('/')
    .map((segment) => {
      if (!segment) return segment;
      if (/^\d+$/.test(segment)) return ':id';
      if (/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i
        .test(segment)) return ':id';
      if (segment.length >= 24 && /^[A-Za-z0-9_-]+$/.test(segment)) {
        return ':id';
      }
      return segment;
    })
    .join('/');
}

/// Identité de quota d'une requête : compte authentifié si un
/// middleware d'auth a déjà tourné, sinon IP. Jamais de courriel
/// ni de nom.
export function rateLimitIdentity(req) {
  if (req?.customer?.id != null) return `client:${req.customer.id}`;
  if (req?.merchant?.id != null) return `merchant:${req.merchant.id}`;
  if (req?.courier?.id != null) return `courier:${req.courier.id}`;
  if (req?.admin) return 'admin';
  if (req?.notifyOwner) {
    return `${req.notifyOwner.type}:${req.notifyOwner.id ?? 'admin'}`;
  }
  return `ip:${req?.ip || 'unknown'}`;
}

export function rateLimitBucketKey({ method, path, identity }) {
  const raw = `${method || 'GET'} ${normalizeRoutePath(path)} ${identity}`;
  return crypto.createHash('sha256').update(raw).digest('hex');
}

/// Compteur mémoire (repli si base injoignable + tests unitaires).
/// `check(key)` compte la tentative quand elle est permise.
export function createRateLimiter({ windowMs, max, now = Date.now }) {
  const buckets = new Map();
  return {
    check(key) {
      const k = String(key || 'unknown');
      const t = now();
      let bucket = buckets.get(k);
      if (!bucket || t - bucket.firstAtMs >= windowMs) {
        bucket = { count: 0, firstAtMs: t };
        buckets.set(k, bucket);
        if (buckets.size > 10000) {
          for (const [key2, b] of buckets) {
            if (t - b.firstAtMs >= windowMs) buckets.delete(key2);
          }
          while (buckets.size > 10000) {
            buckets.delete(buckets.keys().next().value);
          }
        }
      }
      if (bucket.count >= max) {
        return {
          allowed: false,
          retry_after_seconds: Math.max(
            1,
            Math.ceil((windowMs - (t - bucket.firstAtMs)) / 1000),
          ),
        };
      }
      bucket.count += 1;
      return { allowed: true, retry_after_seconds: 0 };
    },
    async reset(key) {
      buckets.delete(String(key || 'unknown'));
    },
  };
}

let lastPurgeMs = 0;

/// Compteur persistant PostgreSQL. `check(key)` est asynchrone et
/// atomique (une seule requête UPSERT) ; `reset(key)` efface le
/// compteur (connexion réussie, code de remise correct…).
/// `query` injectable pour les tests.
export function createPersistentRateLimiter({
  windowMs,
  max,
  name = 'route',
  query = run,
  now = Date.now,
}) {
  const fallback = createRateLimiter({ windowMs, max, now });
  const bucketKeyFor = (key) => crypto
    .createHash('sha256')
    .update(`${name}:${windowMs}:${max}:${String(key || 'unknown')}`)
    .digest('hex');
  return {
    async check(key) {
      const bucketKey = bucketKeyFor(key);
      try {
        const result = await query(
          `INSERT INTO rate_limit_buckets
             (bucket_key, count, window_start, expires_at)
           VALUES ($1, 1, now(), now() + ($2 || ' milliseconds')::interval)
           ON CONFLICT (bucket_key) DO UPDATE SET
             count = CASE
               WHEN rate_limit_buckets.expires_at <= now() THEN 1
               ELSE LEAST(rate_limit_buckets.count + 1, $3)
             END,
             window_start = CASE
               WHEN rate_limit_buckets.expires_at <= now() THEN now()
               ELSE rate_limit_buckets.window_start
             END,
             expires_at = CASE
               WHEN rate_limit_buckets.expires_at <= now()
                 THEN now() + ($2 || ' milliseconds')::interval
               ELSE rate_limit_buckets.expires_at
             END
           RETURNING count,
             GREATEST(1, CEIL(EXTRACT(EPOCH FROM
               (expires_at - now()))))::int AS retry_after_seconds`,
          bucketKey,
          String(windowMs),
          max + 1,
        );
        const row = result.rows[0];
        const t = now();
        if (t - lastPurgeMs > 60 * 1000) {
          lastPurgeMs = t;
          query(
            `DELETE FROM rate_limit_buckets
              WHERE bucket_key IN (
                SELECT bucket_key FROM rate_limit_buckets
                 WHERE expires_at <= now() LIMIT 500)`,
          ).catch(() => {});
        }
        if (row.count > max) {
          return {
            allowed: false,
            retry_after_seconds: row.retry_after_seconds,
          };
        }
        return { allowed: true, retry_after_seconds: 0 };
      } catch (err) {
        console.error('[rate-limit] repli mémoire :', err.message);
        return fallback.check(bucketKey);
      }
    },
    /// Lecture sans compter (blocage connexion) : count courant
    /// dans la fenêtre, 0 si absent/expiré/base injoignable.
    async peek(key) {
      try {
        const result = await query(
          `SELECT count FROM rate_limit_buckets
            WHERE bucket_key = $1 AND expires_at > now()`,
          bucketKeyFor(key),
        );
        return result.rows[0]?.count || 0;
      } catch {
        return 0;
      }
    },
    async reset(key) {
      const bucketKey = bucketKeyFor(key);
      await fallback.reset(bucketKey);
      try {
        await query(
          'DELETE FROM rate_limit_buckets WHERE bucket_key = $1',
          bucketKey,
        );
      } catch {
        // Repli déjà effacé ; la ligne expirera par TTL.
      }
    },
  };
}

/// Middleware Express : limite par identité/IP + route normalisée.
/// Réponse 429 { ok:false, error:'rate_limited', retry_after_seconds }.
export function rateLimit({ windowMs = 15 * 60 * 1000, max = 60, force = false } = {}) {
  const limiter = createPersistentRateLimiter({ windowMs, max });
  return async (req, res, next) => {
    // Tests uniquement (jamais en production) : la suite partage
    // une base jetable et une seule IP, les compteurs persistants
    // y fausseraient les autres tests. Le limiteur lui-même est
    // testé directement (createPersistentRateLimiter / force).
    if (!force && process.env.NODE_ENV === 'test' &&
        process.env.RATE_LIMIT_DISABLED === '1') {
      return next();
    }
    const path = `${req.baseUrl || ''}${req.path || ''}`;
    const key = `${req.method} ${normalizeRoutePath(path)} ` +
      rateLimitIdentity(req);
    const result = await limiter.check(key);
    if (!result.allowed) {
      res.setHeader('Retry-After', String(result.retry_after_seconds));
      return res.status(429).json({
        ok: false,
        error: 'rate_limited',
        retry_after_seconds: result.retry_after_seconds,
      });
    }
    return next();
  };
}
