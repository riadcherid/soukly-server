// Sécurité partagée (audit backend 2026-12-27) : secret JWT unique
// pour tous les rôles et comparaison à temps constant.
//
// Avant l'audit, chaque module retombait sur un secret de
// développement CONNU (codé en dur) quand JWT_SECRET manquait :
// n'importe qui pouvait alors forger un jeton client, commerce,
// livreur ou ADMIN. Désormais :
// - JWT_SECRET défini (et différent de l'ancien secret connu) :
//   utilisé tel quel ;
// - absent ou égal à l'ancien secret connu, en production
//   (NODE_ENV=production) : le serveur REFUSE de démarrer ;
// - absent en développement/test : secret aléatoire par processus
//   (les jetons ne survivent pas à un redémarrage, mais ils ne sont
//   pas forgeables).
// En production, JWT_SECRET doit donc être défini dans
// l'environnement (Render) — 32 caractères aléatoires minimum
// recommandés.
import crypto from 'node:crypto';
import bcrypt from 'bcryptjs';

const KNOWN_DEV_SECRET = 'dev-secret-change-me';

const PLACEHOLDER_SECRETS = new Set([
  KNOWN_DEV_SECRET, 'change-me', 'changeme', 'secret', 'password',
  'soukly', 'test', 'dev', 'development',
]);

/// Robustesse d'un secret (S07) : 'ok' (>= 32), 'weak' (16-31,
/// accepté avec avertissement pour ne pas verrouiller Riad hors de
/// sa propre production), 'invalid' (absent, placeholder connu ou
/// < 16 : refusé en production).
export function secretStrength(value) {
  const v = String(value || '');
  if (!v || PLACEHOLDER_SECRETS.has(v.toLowerCase()) || v.length < 16) {
    return 'invalid';
  }
  return v.length >= 32 ? 'ok' : 'weak';
}

/// État des secrets de production, sans jamais exposer de valeur.
/// `fatal` : le serveur doit refuser de démarrer. `warnings` :
/// acceptés mais à renforcer (rotation = décision Riad).
export function productionSecretIssues(env = process.env) {
  const fatal = [];
  const warnings = [];
  if (env.NODE_ENV !== 'production') return { fatal, warnings };
  const jwt = secretStrength(env.JWT_SECRET);
  if (jwt === 'invalid') fatal.push('JWT_SECRET absent, placeholder ou < 16 caractères');
  else if (jwt === 'weak') warnings.push('JWT_SECRET < 32 caractères : le renforcer (rotation invalide les sessions)');
  // ADMIN_TOKEN conservé tel quel (ancien accès admin de Riad) :
  // jamais bloquant, seulement signalé s'il est faible.
  if (env.ADMIN_TOKEN && secretStrength(env.ADMIN_TOKEN) !== 'ok') {
    warnings.push('ADMIN_TOKEN faible (< 32 caractères) : le renforcer quand la connexion admin courriel sera activée');
  }
  for (const name of ['VERIFICATION_CODE_HMAC_KEY',
                      'MERCHANT_BANK_ENCRYPTION_KEY']) {
    if (env[name] && secretStrength(env[name]) === 'invalid') {
      warnings.push(`${name} défini mais trop faible : ignoré, repli dérivé de JWT_SECRET`);
    } else if (!env[name]) {
      warnings.push(`${name} non défini : clé dérivée de JWT_SECRET (définir une clé dédiée avant le pilote)`);
    }
  }
  return { fatal, warnings };
}

export function resolveJwtSecret(env = process.env) {
  const configured = String(env.JWT_SECRET || '');
  if (configured && configured !== KNOWN_DEV_SECRET) {
    if (env.NODE_ENV === 'production' &&
        secretStrength(configured) === 'invalid') {
      throw new Error(
        'JWT_SECRET trop faible (placeholder ou < 16 caractères) : ' +
          'refus de démarrer en production.',
      );
    }
    return { secret: configured, source: 'env' };
  }
  if (env.NODE_ENV === 'production') {
    throw new Error(
      'JWT_SECRET manquant ou égal au secret de développement connu : ' +
        'refus de démarrer en production.',
    );
  }
  return { secret: crypto.randomBytes(32).toString('hex'), source: 'ephemeral' };
}

const resolved = resolveJwtSecret();
if (resolved.source === 'ephemeral') {
  console.warn(
    '[auth] JWT_SECRET non défini — secret éphémère aléatoire pour ce ' +
      'processus (développement seulement ; définir JWT_SECRET en production).',
  );
}

export const JWT_SECRET = resolved.secret;

/// Options de vérification JWT : algorithme épinglé (HS256, celui
/// de la signature) pour refuser tout jeton d'un autre algorithme.
export const JWT_VERIFY_OPTIONS = { algorithms: ['HS256'] };

/// Comparaison de chaînes à temps constant (jetons, codes).
export function safeEqual(a, b) {
  const ab = Buffer.from(String(a ?? ''));
  const bb = Buffer.from(String(b ?? ''));
  return ab.length === bb.length && crypto.timingSafeEqual(ab, bb);
}

// --- Mots de passe (S06) : bcrypt ASYNCHRONE (le synchrone bloquait
// la boucle Node sous charge) + borne 72 OCTETS explicite : bcrypt
// tronque silencieusement au-delà, donc un NOUVEAU mot de passe de
// plus de 72 octets UTF-8 est REFUSÉ (password_too_long) plutôt que
// tronqué. La vérification d'un ancien mot de passe > 72 octets
// reste possible (compatibilité, pas de verrouillage) ; il sera
// remplacé par un mot de passe conforme à la prochaine réinitialisation.
export const PASSWORD_MAX_BYTES = 72;

export function passwordByteLength(password) {
  return Buffer.byteLength(String(password ?? ''), 'utf8');
}

/// Erreur de politique pour un nouveau mot de passe, ou null.
/// `minLength` en caractères (politique historique 12).
export function newPasswordError(password, minLength = 12) {
  const value = String(password ?? '');
  if (value.length < minLength) return 'password_too_short';
  if (passwordByteLength(value) > PASSWORD_MAX_BYTES) {
    return 'password_too_long';
  }
  return null;
}

export async function hashPassword(password) {
  return bcrypt.hash(String(password), 10);
}

/// Comparaison asynchrone ; hash absent/illisible = false, jamais
/// d'exception ni de 500 sur entrée invalide.
export async function verifyPassword(password, hash) {
  if (!hash || typeof hash !== 'string') return false;
  try {
    return await bcrypt.compare(String(password ?? ''), hash);
  } catch {
    return false;
  }
}

/// Masque courriels/téléphones/jetons dans un texte de journal
/// (I02 : logs structurés sans PII ni secret).
export function redactForLog(value) {
  return String(value ?? '')
    .replace(/[\w.+-]+@[\w-]+\.[\w.]+/g, '[courriel]')
    .replace(/Bearer\s+[\w.-]+/gi, 'Bearer [jeton]')
    .replace(/\b\d{3}[-. ]?\d{3}[-. ]?\d{4}\b/g, '[téléphone]')
    .slice(0, 500);
}
