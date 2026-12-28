// Limitation de débit en mémoire (audit backend 2026-12-27).
//
// Avant l'audit, seuls les échecs de mot de passe (par identifiant)
// et les envois de codes (par destination) étaient limités : aucune
// limite par IP sur les endpoints publics sensibles (connexions,
// inscriptions, mot de passe oublié, suggestions d'adresse…), et
// aucune sur le code de remise à 4 chiffres du livreur.
//
// Limite assumée : mémoire du processus — correct pour une seule
// instance (Render gratuit actuel) ; à passer en base/Redis si le
// serveur est un jour répliqué. Derrière le proxy Render, `req.ip`
// exige `trust proxy` (posé dans index.js) sinon toutes les
// requêtes partagent l'IP du proxy.

/// Crée un compteur à fenêtre fixe. `check(key)` renvoie
/// { allowed, retry_after_seconds } et compte la tentative quand
/// elle est permise. `now` injectable pour les tests.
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
        // Ménage opportuniste pour borner la mémoire.
        if (buckets.size > 10000) {
          for (const [key2, b] of buckets) {
            if (t - b.firstAtMs >= windowMs) buckets.delete(key2);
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
    reset(key) {
      buckets.delete(String(key || 'unknown'));
    },
  };
}

/// Middleware Express : limite par IP + route. Réponse 429
/// { ok:false, error:'rate_limited', retry_after_seconds }.
export function rateLimit({ windowMs = 15 * 60 * 1000, max = 60 } = {}) {
  const limiter = createRateLimiter({ windowMs, max });
  return (req, res, next) => {
    const key = `${req.method} ${req.baseUrl || ''}${req.path} ${req.ip || 'unknown'}`;
    const result = limiter.check(key);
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
