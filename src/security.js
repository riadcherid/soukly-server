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

const KNOWN_DEV_SECRET = 'dev-secret-change-me';

export function resolveJwtSecret(env = process.env) {
  const configured = String(env.JWT_SECRET || '');
  if (configured && configured !== KNOWN_DEV_SECRET) {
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
