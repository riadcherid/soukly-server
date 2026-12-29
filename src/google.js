// Connexion Google / Apple côté serveur (S07, audit ChatGPT
// 2026-12-28) : identité stable (issuer, sub) dans
// oauth_identities, AUCUNE liaison automatique sur le seul
// courriel, aucun doublon silencieux.
//
// Flux :
// - identité (issuer, sub) connue → ce compte ;
// - compte historique déjà lié (google_email / apple_sub posés par
//   l'ancien flux) → rattaché à oauth_identities, connexion
//   préservée ;
// - courriel vérifié correspondant à un compte existant NON lié →
//   409 oauth_link_required : l'utilisateur se connecte d'abord
//   avec son mot de passe puis lie explicitement via
//   POST /api/auth/oauth/link (session authentifiée = preuve) ;
// - sinon nouveau compte en attente de vérification téléphone.
// redirect_uri : allowlist (OAUTH_REDIRECT_URIS, virgules) +
// 'postmessage' historique. PKCE : code_verifier transmis s'il est
// fourni. Erreurs fournisseur expurgées (aucun détail renvoyé).
// L'identifiant et le secret viennent des réglages admin (table
// `settings`) ou des variables d'environnement. Aucun secret créé ici.
import { Router } from 'express';
import crypto from 'node:crypto';
import jwt from 'jsonwebtoken';
import { get, run } from './db.js';
import { rateLimit } from './rate-limit.js';
import { fetchJson } from './http.js';
import { publicCustomer, requireAuth, signToken } from './auth.js';
import { getSetting, googleSettingsFromStore } from './admin.js';

export const GOOGLE_ISSUERS = [
  'accounts.google.com',
  'https://accounts.google.com',
];
export const APPLE_ISSUER = 'https://appleid.apple.com';

/// redirect_uri accepté ? 'postmessage' (flux web historique) ou
/// liste OAUTH_REDIRECT_URIS. Tout le reste est refusé.
export function isAllowedRedirectUri(uri, env = process.env) {
  const value = String(uri || 'postmessage');
  if (value === 'postmessage') return true;
  const allowed = String(env.OAUTH_REDIRECT_URIS || '')
    .split(',').map((v) => v.trim()).filter(Boolean);
  return allowed.includes(value);
}

async function customerByOauthIdentity(issuer, sub) {
  return get(
    `SELECT c.* FROM oauth_identities oi
       JOIN customers c ON c.id = oi.customer_id
      WHERE oi.issuer = $1 AND oi.sub = $2`,
    issuer, sub,
  );
}

async function linkOauthIdentity(issuer, sub, customerId, email) {
  await run(
    `INSERT INTO oauth_identities
       (issuer, sub, customer_id, email, created_at)
     VALUES ($1, $2, $3, $4, $5)
     ON CONFLICT (issuer, sub) DO NOTHING`,
    issuer, sub, customerId, email || null, new Date().toISOString(),
  );
}

/// Résolution commune Google/Apple. Renvoie { customer } ou
/// { error: 'oauth_link_required' } (compte existant non lié).
async function resolveOauthCustomer({
  issuer, sub, email, name, provider,
}) {
  const known = await customerByOauthIdentity(issuer, sub);
  if (known) return { customer: known };

  // Compte historique déjà lié par l'ancien flux : préserver.
  let legacy = null;
  if (provider === 'apple') {
    legacy = await get(
      'SELECT * FROM customers WHERE apple_sub = $1', sub);
  } else if (email) {
    legacy = await get(
      `SELECT * FROM customers
        WHERE google_email = $1 AND auth_provider = 'google'`,
      email,
    );
  }
  if (legacy) {
    await linkOauthIdentity(issuer, sub, legacy.id, email);
    return { customer: legacy };
  }

  // Courriel vérifié = compte existant non lié : pas de liaison
  // automatique, pas de doublon (email/google_email uniques).
  if (email) {
    const existing = await get(
      `SELECT id FROM customers
        WHERE email = $1 OR google_email = $1
        LIMIT 1`,
      email,
    );
    if (existing) return { error: 'oauth_link_required' };
  }

  const created_at = new Date().toISOString();
  const result = await run(
    `INSERT INTO customers
       (name, phone, password_hash, google_email, apple_sub,
        auth_provider, created_at, email_verified_at, account_status)
     VALUES ($1, NULL, NULL, $2, $3, $4, $5, $5,
             'pending_verification')
     RETURNING *`,
    name || (email ? email.split('@')[0] : 'Client Soukly'),
    email || null,
    provider === 'apple' ? sub : null,
    provider,
    created_at,
  );
  const customer = result.rows[0];
  await linkOauthIdentity(issuer, sub, customer.id, email);
  return { customer };
}

function suspended(customer) {
  return customer.account_status === 'suspended' ||
    customer.account_status === 'deleted';
}

/// Échange code Google → identité vérifiée { issuer, sub, email,
/// name } ou { error, status }. Aucun détail fournisseur renvoyé.
async function verifyGoogleCode({ code, redirect_uri, code_verifier }) {
  const stored = await getSetting('google');
  const s = googleSettingsFromStore(stored);
  if (!s.client_id || !s.client_secret) {
    return { error: 'google_not_configured', status: 400 };
  }
  if (!s.enabled) return { error: 'google_disabled', status: 400 };
  if (!isAllowedRedirectUri(redirect_uri)) {
    return { error: 'redirect_uri_not_allowed', status: 400 };
  }
  const params = new URLSearchParams({
    grant_type: 'authorization_code',
    code,
    client_id: s.client_id,
    client_secret: s.client_secret,
    redirect_uri: String(redirect_uri || 'postmessage'),
  });
  if (code_verifier) params.set('code_verifier', String(code_verifier));
  const { ok: tokenOk, data: tokenData } = await fetchJson(
    'https://oauth2.googleapis.com/token',
    {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: params,
    },
  );
  if (!tokenOk || !tokenData?.id_token) {
    return { error: 'google_auth_failed', status: 502 };
  }
  const { ok: infoOk, data: info } = await fetchJson(
    `https://oauth2.googleapis.com/tokeninfo?id_token=${encodeURIComponent(tokenData.id_token)}`,
  );
  if (!infoOk || !info?.email || !info?.sub) {
    return { error: 'google_token_invalid', status: 502 };
  }
  if (info.aud !== s.client_id) {
    return { error: 'google_audience_mismatch', status: 502 };
  }
  if (!GOOGLE_ISSUERS.includes(info.iss)) {
    return { error: 'google_issuer_mismatch', status: 502 };
  }
  if (info.email_verified !== 'true' && info.email_verified !== true) {
    return { error: 'email_not_verified', status: 403 };
  }
  return {
    issuer: 'https://accounts.google.com',
    sub: String(info.sub),
    email: String(info.email).trim().toLowerCase(),
    name: String(
      info.name || [info.given_name, info.family_name]
        .filter(Boolean).join(' '),
    ).trim().slice(0, 120) || null,
  };
}

/// Vérification jeton Apple → { issuer, sub, email, name } ou erreur.
async function verifyAppleToken({ identity_token, name }) {
  const clientId = process.env.APPLE_CLIENT_ID || '';
  if (!clientId) return { error: 'apple_not_configured', status: 400 };
  const decoded = jwt.decode(identity_token, { complete: true });
  if (!decoded?.header?.kid) {
    return { error: 'token_invalid', status: 401 };
  }
  const { data: jwks } = await fetchJson(
    'https://appleid.apple.com/auth/keys');
  const jwk = jwks?.keys?.find((k) => k.kid === decoded.header.kid);
  if (!jwk) return { error: 'token_invalid', status: 401 };
  const publicKey = crypto.createPublicKey({ key: jwk, format: 'jwk' });
  let payload;
  try {
    payload = jwt.verify(identity_token, publicKey, {
      algorithms: ['RS256'],
      issuer: APPLE_ISSUER,
      audience: clientId,
    });
  } catch {
    return { error: 'token_invalid', status: 401 };
  }
  const emailVerified =
    payload.email_verified === true || payload.email_verified === 'true';
  return {
    issuer: APPLE_ISSUER,
    sub: String(payload.sub),
    email: emailVerified && payload.email
      ? String(payload.email).trim().toLowerCase()
      : null,
    name: String(name || '').trim().slice(0, 120) || null,
  };
}

export const googleRouter = Router();

// GET /api/config/google — identifiant client public + connexion activée.
googleRouter.get('/config/google', async (req, res) => {
  const stored = await getSetting('google');
  const s = googleSettingsFromStore(stored);
  return res.json({
    ok: true,
    enabled: s.enabled && Boolean(s.client_id),
    client_id: s.client_id || null,
  });
});

// POST /api/auth/google — échange du code côté serveur.
// Corps : { code, redirect_uri?, code_verifier? }.
googleRouter.post('/auth/google', rateLimit({ max: 30 }), async (req, res) => {
  const code = String(req.body?.code || '').trim();
  if (!code) return res.status(400).json({ ok: false, error: 'code_required' });
  try {
    const identity = await verifyGoogleCode({
      code,
      redirect_uri: req.body?.redirect_uri,
      code_verifier: req.body?.code_verifier,
    });
    if (identity.error) {
      return res.status(identity.status)
        .json({ ok: false, error: identity.error });
    }
    const resolved = await resolveOauthCustomer({
      ...identity, provider: 'google',
    });
    if (resolved.error) {
      return res.status(409).json({ ok: false, error: resolved.error });
    }
    if (suspended(resolved.customer)) {
      return res.status(403).json({ ok: false, error: 'account_suspended' });
    }
    return res.json({
      ok: true,
      token: signToken(resolved.customer),
      customer: publicCustomer(resolved.customer),
      provider: 'google',
    });
  } catch (err) {
    console.error('[auth/google]', err.message);
    return res.status(502).json({ ok: false, error: 'google_unreachable' });
  }
});

// POST /api/auth/apple — vérification du jeton d'identité Apple.
// Corps : { identity_token, name? }.
googleRouter.post('/auth/apple', rateLimit({ max: 30 }), async (req, res) => {
  const identity_token = String(req.body?.identity_token || '').trim();
  if (!identity_token) {
    return res.status(400).json({ ok: false, error: 'token_required' });
  }
  try {
    const identity = await verifyAppleToken({
      identity_token, name: req.body?.name,
    });
    if (identity.error) {
      return res.status(identity.status)
        .json({ ok: false, error: identity.error });
    }
    const resolved = await resolveOauthCustomer({
      ...identity, provider: 'apple',
    });
    if (resolved.error) {
      return res.status(409).json({ ok: false, error: resolved.error });
    }
    if (suspended(resolved.customer)) {
      return res.status(403).json({ ok: false, error: 'account_suspended' });
    }
    return res.json({
      ok: true,
      token: signToken(resolved.customer),
      customer: publicCustomer(resolved.customer),
      provider: 'apple',
    });
  } catch (err) {
    console.error('[auth/apple]', err.message);
    return res.status(502).json({ ok: false, error: 'apple_unreachable' });
  }
});

// POST /api/auth/oauth/link — liaison EXPLICITE d'une identité
// Google/Apple au compte de la session authentifiée (S07). Corps :
// { provider: 'google', code, redirect_uri?, code_verifier? } ou
// { provider: 'apple', identity_token, name? }. Identité déjà liée
// à un autre compte = 409, jamais de vol de liaison.
googleRouter.post(
  '/auth/oauth/link',
  requireAuth,
  rateLimit({ max: 20 }),
  async (req, res) => {
    const provider = String(req.body?.provider || '').trim();
    if (!['google', 'apple'].includes(provider)) {
      return res.status(400).json({ ok: false, error: 'provider_invalid' });
    }
    try {
      const identity = provider === 'google'
        ? await verifyGoogleCode({
            code: String(req.body?.code || '').trim(),
            redirect_uri: req.body?.redirect_uri,
            code_verifier: req.body?.code_verifier,
          })
        : await verifyAppleToken({
            identity_token: String(req.body?.identity_token || '').trim(),
            name: req.body?.name,
          });
      if (identity.error) {
        return res.status(identity.status)
          .json({ ok: false, error: identity.error });
      }
      const existing = await get(
        `SELECT customer_id FROM oauth_identities
          WHERE issuer = $1 AND sub = $2`,
        identity.issuer, identity.sub,
      );
      if (existing && existing.customer_id !== req.customer.id) {
        return res.status(409)
          .json({ ok: false, error: 'oauth_already_linked' });
      }
      if (!existing) {
        const sameIssuer = await get(
          `SELECT id FROM oauth_identities
            WHERE customer_id = $1 AND issuer = $2`,
          req.customer.id, identity.issuer,
        );
        if (sameIssuer) {
          return res.status(409)
            .json({ ok: false, error: 'oauth_already_linked' });
        }
        await linkOauthIdentity(
          identity.issuer, identity.sub, req.customer.id, identity.email);
      }
      // Colonnes historiques de compatibilité, si libres.
      if (provider === 'apple') {
        await run(
          `UPDATE customers SET apple_sub = $1
            WHERE id = $2 AND apple_sub IS NULL`,
          identity.sub, req.customer.id,
        );
      } else if (identity.email) {
        await run(
          `UPDATE customers SET google_email = $1
            WHERE id = $2 AND google_email IS NULL`,
          identity.email, req.customer.id,
        );
      }
      return res.json({ ok: true, provider, linked: true });
    } catch (err) {
      console.error('[auth/oauth/link]', err.message);
      return res.status(502).json({ ok: false, error: 'oauth_unreachable' });
    }
  },
);
