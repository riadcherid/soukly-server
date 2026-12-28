// Identité unique multirôle (v28, demande de Riad 2026-12-28) :
// un compte, plusieurs espaces simultanés (Client, Commerce,
// Livreur, Administrateur).
//
// Modèle : `users` (identité) + `user_roles` (espaces rattachés).
// Les tables historiques customers / merchants / couriers restent
// la source de vérité métier et portent un `user_id` nullable.
// Migration idempotente au démarrage (migrateIdentities) :
// rattachement par courriel normalisé quand l'espace est libre ;
// sinon coexistence documentée — identité distincte sans courriel,
// l'ancien compte garde sa connexion par rôle et rien n'est perdu.
//
// Sécurité :
// - aucun rôle professionnel ou admin ne s'attribue depuis le
//   client : « Devenir commerçant/livreur » crée une demande
//   en_attente (approbation admin, comme avant) ; le rôle admin
//   n'est accordé que côté serveur (courriel ADMIN_EMAIL) ;
// - entrer dans l'espace admin exige toujours l'authentification
//   renforcée existante (mot de passe admin + code MFA courriel,
//   ou jeton ADMIN_TOKEN de secours) : le jeton d'identité ne
//   donne jamais accès direct à /api/admin/* ;
// - l'espace admin n'apparaît dans la liste des espaces que pour
//   les identités autorisées (rôle admin accordé ou jeton admin
//   présenté) ;
// - les jetons de rôle émis au changement d'espace sont exactement
//   les jetons historiques (même format, même session_version) :
//   toutes les routes existantes continuent sans modification.
//
// Contrat API v3 (le Flutter v28 est construit dessus) :
// - POST /api/auth/v3/login { email, password, remember_me }
//     → { token (identité), identity, spaces, last_space }
// - GET  /api/auth/v3/session (Bearer identité OU jeton de rôle
//     historique OU jeton admin) → { identity, spaces, last_space }
// - POST /api/auth/v3/switch { space } → { token (rôle), space,
//     spaces, active_orders } ; admin → 403 mfa_required ;
//     espace non actif → 403 space_not_active + statut.
// - POST /api/auth/v3/become { role, merchant?|courier? }
//     → demande créée (en_attente) ou espace client activé.
// - POST /api/auth/v3/last-space { space }
// - POST /api/auth/v3/logout-all — invalide identité + rôles.
// - DELETE /api/auth/v3/me — suppression (409 si commandes en
//     cours, 403 si rôle admin actif).
// Statuts d'espace : active | pending | documents_required |
// suspended | refused | not_activated.
import { Router } from 'express';
import bcrypt from 'bcryptjs';
import crypto from 'node:crypto';
import jwt from 'jsonwebtoken';
import { all, get, run, transaction } from './db.js';
import { rateLimit } from './rate-limit.js';
import { JWT_SECRET, JWT_VERIFY_OPTIONS, safeEqual } from './security.js';
import { isValidEmail, normalizeEmail } from './email.js';
import { validateFullAddress } from './address.js';
import {
  isLoginBlocked,
  recordLoginFailure,
  resetLoginFailures,
  sessionVersionMatches,
} from './verification.js';
import { signToken } from './auth.js';
import {
  merchantProfileStatus,
  normalizeMerchantTypes,
  signMerchantToken,
} from './merchants.js';
import { signCourierToken } from './courier.js';
import { ADMIN_TOKEN } from './admin.js';

export const SPACES = ['client', 'merchant', 'courier', 'admin'];
export const SPACE_STATUSES = [
  'active',
  'pending',
  'documents_required',
  'suspended',
  'refused',
  'not_activated',
];

const ROLE_TABLES = {
  client: 'customers',
  merchant: 'merchants',
  courier: 'couriers',
};
const ROLE_ID_COLUMNS = {
  client: 'customer_id',
  merchant: 'merchant_id',
  courier: 'courier_id',
};

const ERROR_MESSAGES = {
  invalid_credentials: 'Courriel ou mot de passe incorrect.',
  too_many_attempts: 'Trop de tentatives. Réessayez dans quelques minutes.',
  account_suspended: 'Ce compte est suspendu. Contactez Soukly.',
  auth_required: 'Connectez-vous pour continuer.',
  auth_invalid: 'Votre session a expiré. Reconnectez-vous.',
  space_invalid: 'Espace invalide.',
  space_not_active: "Cet espace n'est pas actif pour votre compte.",
  mfa_required:
    "L'espace administrateur exige une vérification renforcée " +
    '(mot de passe administrateur + code par courriel).',
  role_already_exists: 'Vous avez déjà cet espace sur votre compte.',
  email_required:
    'Ajoutez un courriel vérifié à votre compte avant de continuer.',
  phone_required:
    'Ajoutez un numéro de téléphone à votre compte avant de continuer.',
  active_orders_exist:
    'Vous avez des commandes en cours. Terminez-les avant de ' +
    'supprimer votre compte.',
  admin_cannot_delete:
    'Un compte administrateur ne peut pas être supprimé depuis ' +
    "l'application. Contactez Soukly.",
  name_required: 'Nom obligatoire.',
  vehicle_type_required: 'Choisissez votre type de véhicule.',
  date_of_birth_invalid: 'Date de naissance invalide.',
  courier_too_young: 'Vous devez avoir au moins 18 ans.',
  phone_already_registered:
    'Un compte existe déjà avec ce numéro de téléphone.',
  email_already_registered: 'Un compte existe déjà avec ce courriel.',
};

function fail(res, status, error, extra = {}) {
  return res.status(status).json({
    ok: false,
    error,
    ...(ERROR_MESSAGES[error] ? { message: ERROR_MESSAGES[error] } : {}),
    ...extra,
  });
}

function nowIso() {
  return new Date().toISOString();
}

function cleanText(value, max) {
  const text = String(value || '').trim();
  return text.length > max ? null : text;
}

// --- Statut d'espace (pur, testable sans base) ---

/// Statut d'espace d'un compte historique. `row` null = espace
/// jamais demandé (not_activated). L'admin n'a pas de ligne
/// historique : son statut vient de user_roles (voir buildSpaces).
export function spaceStatusOf(role, row) {
  if (!row) return 'not_activated';
  if (role === 'client') {
    if (row.account_status === 'suspended' ||
        row.account_status === 'deleted') {
      return 'suspended';
    }
    if (row.account_status === 'pending_verification') return 'pending';
    if (!row.email_verified_at || !row.phone_verified_at) {
      return 'documents_required';
    }
    return 'active';
  }
  if (role === 'merchant') {
    if (row.suspended_at) return 'suspended';
    if (row.status === 'refuse') return 'refused';
    if (row.status !== 'approuve') return 'pending';
    if (!row.email_verified_at || !row.phone_verified_at) {
      return 'documents_required';
    }
    return merchantProfileStatus(row).profile_complete
      ? 'active'
      : 'documents_required';
  }
  if (role === 'courier') {
    const status = row.status || 'approuve';
    if (status === 'suspendu') return 'suspended';
    if (status === 'refuse') return 'refused';
    if (status !== 'approuve') return 'pending';
    if (!row.email_verified_at || !row.phone_verified_at) {
      return 'documents_required';
    }
    return 'active';
  }
  return 'not_activated';
}

/// Un espace peut-il être ouvert maintenant ? Actif, ou documents
/// à compléter (le commerce approuvé doit pouvoir entrer pour
/// compléter son profil ; le client/livreur non vérifié, non —
/// sa vérification se termine par le parcours existant).
export function spaceCanOpen(role, status) {
  if (status === 'active') return true;
  if (role === 'merchant' && status === 'documents_required') return true;
  return false;
}

/// Dernier espace mémorisé, revérifié : s'il n'est plus ouvrable,
/// repli sur le client actif, sinon le premier espace ouvrable,
/// sinon null. Pur (testable).
export function validatedLastSpace(spaces, lastSpace) {
  const openable = (space) =>
    spaces.find((s) => s.role === space && spaceCanOpen(s.role, s.status));
  if (lastSpace && openable(lastSpace)) return lastSpace;
  if (openable('client')) return 'client';
  const first = spaces.find((s) => spaceCanOpen(s.role, s.status));
  return first ? first.role : null;
}

/// Âge à partir d'une date AAAA-MM-JJ (même règle que l'inscription
/// livreur v2 ; dupliqué ici pour éviter un import circulaire
/// identity <-> auth-v2).
export function ageFromDateOfBirth(dateOfBirth, now = new Date()) {
  const match = /^(\d{4})-(\d{2})-(\d{2})$/.exec(
    String(dateOfBirth || '').trim(),
  );
  if (!match) return null;
  const [, y, m, d] = match.map(Number);
  const birth = new Date(Date.UTC(y, m - 1, d));
  if (
    birth.getUTCFullYear() !== y ||
    birth.getUTCMonth() !== m - 1 ||
    birth.getUTCDate() !== d ||
    birth > now
  ) {
    return null;
  }
  let age = now.getUTCFullYear() - y;
  const beforeBirthday =
    now.getUTCMonth() < m - 1 ||
    (now.getUTCMonth() === m - 1 && now.getUTCDate() < d);
  if (beforeBirthday) age -= 1;
  return age;
}

// --- Rattachement identité <-> comptes historiques ---

function accountEmail(role, row) {
  const raw = role === 'client' ? row.email || row.google_email : row.email;
  const email = normalizeEmail(raw);
  return email && isValidEmail(email) ? email : null;
}

function identityFieldsFromAccount(role, row) {
  return {
    email: accountEmail(role, row),
    phone: row.phone || null,
    first_name: row.first_name || null,
    last_name: row.last_name || null,
    name:
      row.name ||
      [row.first_name, row.last_name].filter(Boolean).join(' ') ||
      row.username ||
      null,
    password_hash: row.password_hash || null,
    email_verified_at: row.email_verified_at || null,
    phone_verified_at: row.phone_verified_at || null,
    language: row.language || null,
    terms_accepted_at: row.terms_accepted_at || null,
  };
}

async function insertUser(db, fields) {
  const now = nowIso();
  const result = await db.run(
    `INSERT INTO users
       (email, phone, first_name, last_name, name, password_hash,
        email_verified_at, phone_verified_at, language,
        terms_accepted_at, created_at, updated_at)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $11)
     RETURNING *`,
    fields.email,
    fields.phone,
    fields.first_name,
    fields.last_name,
    fields.name,
    fields.password_hash,
    fields.email_verified_at,
    fields.phone_verified_at,
    fields.language,
    fields.terms_accepted_at,
    now,
  );
  return result.rows[0];
}

async function upsertUserRole(db, userId, role, accountId, grantedBy) {
  const now = nowIso();
  const idColumn = ROLE_ID_COLUMNS[role] || null;
  if (role === 'admin') {
    await db.run(
      `INSERT INTO user_roles
         (user_id, role, status, granted_by, created_at, updated_at)
       VALUES ($1, 'admin', 'active', $2, $3, $3)
       ON CONFLICT (user_id, role) DO UPDATE
         SET status = 'active', updated_at = EXCLUDED.updated_at`,
      userId,
      grantedBy,
      now,
    );
    return;
  }
  await db.run(
    `INSERT INTO user_roles
       (user_id, role, status, ${idColumn}, granted_by, created_at, updated_at)
     VALUES ($1, $2, 'pending', $3, $4, $5, $5)
     ON CONFLICT (user_id, role) DO UPDATE
       SET ${idColumn} = EXCLUDED.${idColumn},
           updated_at = EXCLUDED.updated_at`,
    userId,
    role,
    accountId,
    grantedBy,
    now,
  );
}

/// Rattache un compte historique (client/commerce/livreur) à une
/// identité unique, en la créant au besoin. Idempotent. Renvoie
/// l'utilisateur, ou null si le compte n'existe plus.
/// Règles : courriel normalisé identique + espace libre = même
/// identité ; espace déjà pris par un autre compte = coexistence
/// (identité distincte sans courriel, rien n'est écrasé).
export async function linkAccountToIdentity(role, accountId, grantedBy = 'migration') {
  const table = ROLE_TABLES[role];
  if (!table) return null;
  return transaction(async (db) => {
    const account = await db.get(
      `SELECT * FROM ${table} WHERE id = $1 FOR UPDATE`,
      accountId,
    );
    if (!account) return null;
    if (account.user_id) {
      const user = await db.get(
        'SELECT * FROM users WHERE id = $1',
        account.user_id,
      );
      if (user) {
        await upsertUserRole(db, user.id, role, account.id, grantedBy);
        return user;
      }
    }
    const fields = identityFieldsFromAccount(role, account);
    let user = null;
    if (fields.email) {
      // Verrou par courriel : deux rattachements concurrents du
      // même courriel ne créent pas deux identités.
      await db.run('SELECT pg_advisory_xact_lock(hashtext($1))', `identity:${fields.email}`);
      const candidate = await db.get(
        'SELECT * FROM users WHERE email = $1 FOR UPDATE',
        fields.email,
      );
      if (candidate) {
        const slot = await db.get(
          'SELECT * FROM user_roles WHERE user_id = $1 AND role = $2',
          candidate.id,
          role,
        );
        const slotAccountId = slot ? slot[ROLE_ID_COLUMNS[role]] : null;
        if (!slot || slotAccountId == null || slotAccountId === account.id) {
          user = candidate;
        }
        // Sinon : coexistence — on crée une identité distincte
        // sans courriel (l'espace de l'autre compte n'est pas volé).
      }
    }
    if (!user) {
      const taken = fields.email
        ? await db.get('SELECT id FROM users WHERE email = $1', fields.email)
        : null;
      user = await insertUser(db, {
        ...fields,
        email: taken ? null : fields.email,
      });
    } else {
      // Compléter l'identité sans jamais écraser l'existant.
      const result = await db.run(
        `UPDATE users SET
           phone = COALESCE(phone, $1),
           first_name = COALESCE(first_name, $2),
           last_name = COALESCE(last_name, $3),
           name = COALESCE(name, $4),
           password_hash = COALESCE(password_hash, $5),
           email_verified_at = COALESCE(email_verified_at, $6),
           phone_verified_at = COALESCE(phone_verified_at, $7),
           language = COALESCE(language, $8),
           terms_accepted_at = COALESCE(terms_accepted_at, $9),
           updated_at = $10
         WHERE id = $11 RETURNING *`,
        fields.phone,
        fields.first_name,
        fields.last_name,
        fields.name,
        fields.password_hash,
        fields.email_verified_at,
        fields.phone_verified_at,
        fields.language,
        fields.terms_accepted_at,
        nowIso(),
        user.id,
      );
      user = result.rows[0];
    }
    await db.run(
      `UPDATE ${table} SET user_id = $1 WHERE id = $2`,
      user.id,
      account.id,
    );
    await upsertUserRole(db, user.id, role, account.id, grantedBy);
    return user;
  });
}

/// Rôle admin accordé côté serveur uniquement : si ADMIN_EMAIL est
/// configuré, l'identité portant ce courriel reçoit l'espace
/// administrateur (créée au besoin, sans mot de passe propre : la
/// connexion admin renforcée reste mot de passe admin + MFA).
/// Aucun endpoint client ne peut déclencher cet octroi pour un
/// autre courriel.
export async function ensureAdminIdentity() {
  const adminEmail = normalizeEmail(process.env.ADMIN_EMAIL);
  if (!adminEmail || !isValidEmail(adminEmail)) return null;
  return transaction(async (db) => {
    await db.run('SELECT pg_advisory_xact_lock(hashtext($1))', `identity:${adminEmail}`);
    let user = await db.get(
      'SELECT * FROM users WHERE email = $1 FOR UPDATE',
      adminEmail,
    );
    if (!user) {
      user = await insertUser(db, {
        email: adminEmail,
        phone: null,
        first_name: null,
        last_name: null,
        name: 'Administrateur Soukly',
        password_hash: null,
        email_verified_at: nowIso(),
        phone_verified_at: null,
        language: 'fr',
        terms_accepted_at: null,
      });
    }
    await upsertUserRole(db, user.id, 'admin', null, 'server_admin_email');
    return user;
  });
}

/// Migration de démarrage : rattache tous les comptes historiques
/// non encore rattachés, puis l'identité admin si configurée.
/// Idempotente (rejouée à chaque démarrage sans effet de bord).
export async function migrateIdentities() {
  const counts = {};
  for (const role of ['client', 'merchant', 'courier']) {
    const rows = await all(
      `SELECT id FROM ${ROLE_TABLES[role]} WHERE user_id IS NULL ORDER BY id`,
    );
    counts[role] = 0;
    for (const row of rows) {
      const user = await linkAccountToIdentity(role, row.id);
      if (user) counts[role] += 1;
    }
  }
  const admin = await ensureAdminIdentity();
  return { ...counts, admin: Boolean(admin) };
}

// --- Espaces d'une identité ---

async function loadLinkedAccounts(userId) {
  const [customer, merchant, courier] = await Promise.all([
    get('SELECT * FROM customers WHERE user_id = $1 ORDER BY id LIMIT 1', userId),
    get('SELECT * FROM merchants WHERE user_id = $1 ORDER BY id LIMIT 1', userId),
    get('SELECT * FROM couriers WHERE user_id = $1 ORDER BY id LIMIT 1', userId),
  ]);
  return { client: customer, merchant, courier };
}

async function activeOrdersCount(role, accountId) {
  if (!accountId) return 0;
  const column = { client: 'customer_id', merchant: 'merchant_id', courier: 'courier_id' }[role];
  if (!column) return 0;
  const row = await get(
    `SELECT COUNT(*)::int AS n FROM orders
      WHERE ${column} = $1
        AND status NOT IN ('terminee', 'annulee', 'refusee')`,
    accountId,
  );
  return row?.n ?? 0;
}

/// Liste des espaces d'une identité, statuts recalculés depuis les
/// comptes historiques (source de vérité) et mis en cache dans
/// user_roles. L'admin n'apparaît que s'il est accordé.
export async function buildSpaces(user) {
  if (!user) {
    // Jeton admin de secours sans identité : seul l'espace admin.
    return [
      {
        role: 'admin',
        status: 'active',
        account_id: null,
        label: 'Administrateur',
        active_orders: 0,
        mfa_required: false,
      },
    ];
  }
  const accounts = await loadLinkedAccounts(user.id);
  const roles = await all(
    'SELECT * FROM user_roles WHERE user_id = $1',
    user.id,
  );
  const adminRole = roles.find((r) => r.role === 'admin');
  const spaces = [];
  for (const role of ['client', 'merchant', 'courier']) {
    const account = accounts[role];
    const status =
      user.status === 'suspended' && account
        ? 'suspended'
        : spaceStatusOf(role, account);
    spaces.push({
      role,
      status,
      account_id: account?.id ?? null,
      label:
        role === 'merchant' && account?.name
          ? account.name
          : { client: 'Client', merchant: 'Commerce', courier: 'Livreur' }[role],
      active_orders: await activeOrdersCount(role, account?.id),
      ...(role === 'merchant' && account
        ? { missing_fields: merchantProfileStatus(account).missing_fields }
        : {}),
    });
    if (account) {
      await run(
        `UPDATE user_roles SET status = $1, updated_at = $2
          WHERE user_id = $3 AND role = $4`,
        status === 'not_activated' ? 'pending' : status,
        nowIso(),
        user.id,
        role,
      );
    }
  }
  if (adminRole && adminRole.status !== 'suspended') {
    spaces.push({
      role: 'admin',
      status: 'active',
      account_id: null,
      label: 'Administrateur',
      active_orders: 0,
      // Entrer exige mot de passe admin + code MFA (ou un jeton
      // admin encore valide sur l'appareil).
      mfa_required: true,
    });
  }
  return spaces;
}

export function publicIdentity(user) {
  if (!user) return null;
  return {
    id: user.id,
    email: user.email || null,
    phone: user.phone || null,
    first_name: user.first_name || null,
    last_name: user.last_name || null,
    name:
      user.name ||
      [user.first_name, user.last_name].filter(Boolean).join(' ') ||
      null,
    email_verified: Boolean(user.email_verified_at),
    phone_verified: Boolean(user.phone_verified_at),
    status: user.status,
    language: user.language || null,
  };
}

async function sessionPayload(user) {
  const spaces = await buildSpaces(user);
  return {
    ok: true,
    identity: publicIdentity(user),
    spaces,
    last_space: validatedLastSpace(spaces, user?.last_space ?? null),
  };
}

// --- Jetons et résolution de session ---

export function signUserToken(user, expiresIn = '30d') {
  return jwt.sign(
    { user_id: user.id, role: 'user', sv: Number(user.session_version ?? 0) },
    JWT_SECRET,
    { expiresIn },
  );
}

/// Résout le Bearer présenté en identité :
/// - jeton d'identité v3 (role 'user') ;
/// - jeton de rôle historique (client/commerce/livreur) : le compte
///   est rattaché à la volée si la migration ne l'a pas encore fait
///   (les sessions ouvertes avant la v28 continuent) ;
/// - jeton admin JWT ou ADMIN_TOKEN de secours : identité admin
///   (rattachée par courriel si possible, sinon admin seul).
/// Un compte suspendu résout quand même (la liste des espaces doit
/// pouvoir afficher « Suspendu ») ; un compte supprimé ou un jeton
/// expiré/invalidé par session_version ne résout pas.
/// Renvoie { user|null, via } ou null.
export async function resolveIdentity(req) {
  const header = req.headers.authorization || '';
  const token = header.startsWith('Bearer ') ? header.slice(7) : '';
  if (!token) return null;
  if (ADMIN_TOKEN && safeEqual(token, ADMIN_TOKEN)) {
    const adminUser = await ensureAdminIdentity();
    return { user: adminUser, via: 'admin_token', admin: true };
  }
  let payload;
  try {
    payload = jwt.verify(token, JWT_SECRET, JWT_VERIFY_OPTIONS);
  } catch {
    return null; // expiré ou illisible
  }
  if (payload.role === 'user' && payload.user_id != null) {
    const user = await get('SELECT * FROM users WHERE id = $1', payload.user_id);
    if (!user || user.status === 'deleted') return null;
    if (!sessionVersionMatches(payload, user)) return null;
    return { user, via: 'user', admin: false };
  }
  if (payload.role === 'admin') {
    const expected = normalizeEmail(process.env.ADMIN_EMAIL);
    if (expected && normalizeEmail(payload.email) !== expected) return null;
    let user = payload.email
      ? await get('SELECT * FROM users WHERE email = $1', normalizeEmail(payload.email))
      : null;
    if (!user) user = await ensureAdminIdentity();
    return { user, via: 'admin_jwt', admin: true };
  }
  const roleByIdField = [
    ['client', payload.customer_id],
    ['merchant', payload.merchant_id],
    ['courier', payload.courier_id],
  ].find(([, id]) => id != null);
  if (!roleByIdField) return null;
  const [role, accountId] = roleByIdField;
  if (payload.role && payload.role !== role) return null;
  const account = await get(
    `SELECT * FROM ${ROLE_TABLES[role]} WHERE id = $1`,
    accountId,
  );
  if (!account || !sessionVersionMatches(payload, account)) return null;
  if (role === 'client' && account.account_status === 'deleted') return null;
  const user = account.user_id
    ? await get('SELECT * FROM users WHERE id = $1', account.user_id)
    : await linkAccountToIdentity(role, account.id, 'session');
  if (!user || user.status === 'deleted') return null;
  return { user, via: role, admin: false };
}

async function requireIdentity(req, res) {
  const resolved = await resolveIdentity(req);
  if (!resolved) {
    fail(res, 401, req.headers.authorization ? 'auth_invalid' : 'auth_required');
    return null;
  }
  return resolved;
}

// --- Routes v3 ---

export const identityRouter = Router();

// POST /api/auth/v3/login — connexion unique par courriel. Le mot
// de passe d'identité est essayé d'abord, puis celui de chaque
// compte rattaché (comptes historiques créés avec des mots de
// passe différents : tous ouvrent l'identité, puis convergent).
identityRouter.post('/auth/v3/login', rateLimit({ max: 30 }), async (req, res) => {
  const email = normalizeEmail(req.body?.email);
  const password = String(req.body?.password || '');
  const blockKey = `user:${email}`;
  if (isLoginBlocked(blockKey)) return fail(res, 429, 'too_many_attempts');
  const user = isValidEmail(email)
    ? await get('SELECT * FROM users WHERE email = $1', email)
    : null;
  let matchedHash = null;
  if (user && user.status !== 'deleted' && password) {
    const hashes = [user.password_hash];
    const accounts = await loadLinkedAccounts(user.id);
    for (const account of Object.values(accounts)) {
      if (account?.password_hash) hashes.push(account.password_hash);
    }
    for (const hash of hashes) {
      if (hash && bcrypt.compareSync(password, hash)) {
        matchedHash = hash;
        break;
      }
    }
  }
  if (!user || !matchedHash) {
    recordLoginFailure(blockKey);
    return fail(res, 401, 'invalid_credentials');
  }
  resetLoginFailures(blockKey);
  if (user.status === 'suspended') return fail(res, 403, 'account_suspended');
  let ready = user;
  if (user.password_hash !== matchedHash) {
    const result = await run(
      'UPDATE users SET password_hash = $1, updated_at = $2 WHERE id = $3 RETURNING *',
      matchedHash,
      nowIso(),
      user.id,
    );
    ready = result.rows[0];
  }
  // Auto-réparation : identité du courriel admin configuré.
  if (normalizeEmail(process.env.ADMIN_EMAIL) === email) {
    await ensureAdminIdentity();
  }
  const rememberMe = req.body?.remember_me === true;
  return res.json({
    ...(await sessionPayload(ready)),
    token: signUserToken(ready, rememberMe ? '30d' : '1d'),
  });
});

// GET /api/auth/v3/session — état vérifié serveur : identité,
// espaces et statuts, dernier espace validé. C'est l'appel de
// restauration au démarrage et d'ouverture du panneau des espaces.
identityRouter.get('/auth/v3/session', async (req, res) => {
  const resolved = await requireIdentity(req, res);
  if (!resolved) return;
  const payload = await sessionPayload(resolved.user);
  if (resolved.admin && !resolved.user) {
    payload.last_space = 'admin';
  }
  return res.json(payload);
});

// POST /api/auth/v3/switch { space } — ouvre un espace : vérifie
// le statut côté serveur et remet le jeton de rôle historique.
// Admin : jamais depuis le jeton d'identité seul (403 mfa_required,
// l'application enchaîne sur la connexion admin renforcée).
identityRouter.post('/auth/v3/switch', rateLimit({ max: 60 }), async (req, res) => {
  const resolved = await requireIdentity(req, res);
  if (!resolved) return;
  const space = String(req.body?.space || '').trim();
  if (!SPACES.includes(space)) return fail(res, 400, 'space_invalid');
  const { user } = resolved;
  if (space === 'admin') {
    if (resolved.admin) {
      return res.json({
        ok: true,
        space,
        status: 'active',
        spaces: await buildSpaces(user),
      });
    }
    const spaces = await buildSpaces(user);
    const adminSpace = spaces.find((s) => s.role === 'admin');
    if (!adminSpace) {
      // Non autorisé : même réponse que « espace inexistant »,
      // on ne révèle pas l'existence de l'espace admin.
      return fail(res, 403, 'space_not_active', { space, status: 'not_activated' });
    }
    return fail(res, 403, 'mfa_required', {
      space,
      status: 'active',
      email_masked: user?.email
        ? user.email.replace(/^(.{1,2})[^@]*(@.*)$/, '$1***$2')
        : null,
    });
  }
  if (!user) return fail(res, 403, 'space_not_active', { space, status: 'not_activated' });
  if (user.status === 'suspended') return fail(res, 403, 'account_suspended');
  const accounts = await loadLinkedAccounts(user.id);
  const account = accounts[space];
  const status = spaceStatusOf(space, account);
  if (!account || !spaceCanOpen(space, status)) {
    return fail(res, 403, 'space_not_active', { space, status });
  }
  const token =
    space === 'client'
      ? signToken(account)
      : space === 'merchant'
        ? signMerchantToken(account)
        : signCourierToken(account);
  await run(
    'UPDATE users SET last_space = $1, updated_at = $2 WHERE id = $3',
    space,
    nowIso(),
    user.id,
  );
  return res.json({
    ok: true,
    space,
    status,
    token,
    account_id: account.id,
    active_orders: await activeOrdersCount(space, account.id),
    spaces: await buildSpaces(user),
    last_space: space,
  });
});

// POST /api/auth/v3/last-space { space } — mémorise le dernier
// espace (validé à la relecture par GET session).
identityRouter.post('/auth/v3/last-space', async (req, res) => {
  const resolved = await requireIdentity(req, res);
  if (!resolved) return;
  const space = String(req.body?.space || '').trim();
  if (!SPACES.includes(space)) return fail(res, 400, 'space_invalid');
  if (resolved.user) {
    const spaces = await buildSpaces(resolved.user);
    if (!spaces.some((s) => s.role === space)) {
      return fail(res, 403, 'space_not_active', { space, status: 'not_activated' });
    }
    await run(
      'UPDATE users SET last_space = $1, updated_at = $2 WHERE id = $3',
      space,
      nowIso(),
      resolved.user.id,
    );
  }
  return res.json({ ok: true, last_space: space });
});

// POST /api/auth/v3/become { role, merchant?|courier? } —
// « Devenir commerçant / livreur » depuis le compte unique : crée
// la demande rattachée à l'identité (en_attente, approbation admin
// comme avant ; courriel/téléphone/mot de passe repris de
// l'identité, vérifications déjà faites reprises). « Devenir
// client » active l'espace client immédiatement si l'identité est
// double-vérifiée. Aucun octroi admin possible ici.
identityRouter.post('/auth/v3/become', rateLimit({ max: 20 }), async (req, res) => {
  const resolved = await requireIdentity(req, res);
  if (!resolved) return;
  const { user } = resolved;
  if (!user) return fail(res, 403, 'space_not_active', { status: 'not_activated' });
  if (user.status === 'suspended') return fail(res, 403, 'account_suspended');
  const role = String(req.body?.role || '').trim();
  if (!['client', 'merchant', 'courier'].includes(role)) {
    return fail(res, 400, 'space_invalid');
  }
  const accounts = await loadLinkedAccounts(user.id);
  if (accounts[role]) return fail(res, 409, 'role_already_exists', { space: role });
  if (!user.email || !user.email_verified_at) {
    return fail(res, 403, 'email_required');
  }
  const now = nowIso();
  // Mot de passe du compte historique : celui de l'identité, ou un
  // hash inutilisable (identité Google/Apple sans mot de passe —
  // l'accès passe alors par le changement d'espace, et la
  // réinitialisation par courriel reste possible).
  const passwordHash =
    user.password_hash ||
    bcrypt.hashSync(crypto.randomBytes(32).toString('hex'), 10);
  try {
    if (role === 'client') {
      if (!user.phone) return fail(res, 403, 'phone_required');
      const doubleVerified = Boolean(user.email_verified_at && user.phone_verified_at);
      const result = await run(
        `INSERT INTO customers
           (name, first_name, last_name, phone, email, password_hash,
            auth_provider, created_at, language, terms_accepted_at,
            email_verified_at, phone_verified_at, account_status, user_id)
         VALUES ($1, $2, $3, $4, $5, $6, 'password', $7, $8, $9,
                 $10, $11, $12, $13)
         RETURNING *`,
        user.name || [user.first_name, user.last_name].filter(Boolean).join(' ') || user.email,
        user.first_name,
        user.last_name,
        user.phone,
        user.email,
        passwordHash,
        now,
        user.language,
        user.terms_accepted_at || now,
        user.email_verified_at,
        user.phone_verified_at,
        doubleVerified ? 'active' : 'pending_verification',
        user.id,
      );
      await upsertUserRole({ run }, user.id, 'client', result.rows[0].id, 'become');
    } else if (role === 'merchant') {
      if (!user.phone) return fail(res, 403, 'phone_required');
      const m = req.body?.merchant || {};
      const { types, error: typesError } = normalizeMerchantTypes(m);
      if (typesError) return fail(res, 400, typesError);
      const { address: fullAddress, error: addressError } = validateFullAddress(m);
      if (addressError) return fail(res, 400, addressError);
      const name = cleanText(m.name, 200);
      if (!name) return fail(res, 400, 'name_required');
      const description = cleanText(m.description, 500);
      if (description == null) return fail(res, 400, 'description_too_long');
      const result = await run(
        `INSERT INTO merchants
           (name, type, types, description, address, city, postal_code,
            country, latitude, longitude, phone, email, password_hash,
            responsible_name, language, terms_accepted_at,
            email_verified_at, phone_verified_at, user_id,
            created_at, updated_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12,
                 $13, $14, $15, $16, $17, $18, $19, $20, $20)
         RETURNING *`,
        name,
        types[0],
        types,
        description,
        fullAddress.address,
        fullAddress.city,
        fullAddress.postal_code,
        fullAddress.country,
        fullAddress.latitude,
        fullAddress.longitude,
        user.phone,
        user.email,
        passwordHash,
        user.name || [user.first_name, user.last_name].filter(Boolean).join(' ') || null,
        user.language,
        user.terms_accepted_at || now,
        user.email_verified_at,
        user.phone_verified_at,
        user.id,
        now,
      );
      await upsertUserRole({ run }, user.id, 'merchant', result.rows[0].id, 'become');
    } else {
      const c = req.body?.courier || {};
      const dateOfBirth = String(c.date_of_birth || '').trim();
      const age = ageFromDateOfBirth(dateOfBirth);
      if (age == null) return fail(res, 400, 'date_of_birth_invalid');
      if (age < 18) return fail(res, 400, 'courier_too_young');
      const { address: fullAddress, error: addressError } = validateFullAddress(c);
      if (addressError) return fail(res, 400, addressError);
      const vehicleType = cleanText(c.vehicle_type, 60);
      if (!vehicleType) return fail(res, 400, 'vehicle_type_required');
      const result = await run(
        `INSERT INTO couriers
           (name, first_name, last_name, email, phone, password_hash,
            date_of_birth, address, city, postal_code, country,
            latitude, longitude, vehicle_type, license_number,
            insurance_number, status, language, terms_accepted_at,
            email_verified_at, phone_verified_at, user_id, created_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12,
                 $13, $14, $15, $16, 'en_attente', $17, $18, $19, $20,
                 $21, $22)
         RETURNING *`,
        user.name || [user.first_name, user.last_name].filter(Boolean).join(' ') || user.email,
        user.first_name,
        user.last_name,
        user.email,
        user.phone,
        passwordHash,
        dateOfBirth,
        fullAddress.address,
        fullAddress.city,
        fullAddress.postal_code,
        fullAddress.country,
        fullAddress.latitude,
        fullAddress.longitude,
        vehicleType,
        cleanText(c.license_number, 60) || null,
        cleanText(c.insurance_number, 60) || null,
        user.language,
        user.terms_accepted_at || now,
        user.email_verified_at,
        user.phone_verified_at,
        user.id,
        now,
      );
      await upsertUserRole({ run }, user.id, 'courier', result.rows[0].id, 'become');
    }
  } catch (err) {
    if (err.code === '23505') {
      const detail = String(err.detail || err.constraint || '');
      return fail(
        res,
        409,
        detail.includes('phone')
          ? 'phone_already_registered'
          : 'email_already_registered',
      );
    }
    throw err;
  }
  return res.status(201).json({
    ...(await sessionPayload(user)),
    space: role,
  });
});

// POST /api/auth/v3/logout-all — déconnecter tous les appareils :
// invalide le jeton d'identité ET tous les jetons de rôle rattachés.
identityRouter.post('/auth/v3/logout-all', async (req, res) => {
  const resolved = await requireIdentity(req, res);
  if (!resolved) return;
  const { user } = resolved;
  if (user) {
    await run(
      'UPDATE users SET session_version = session_version + 1, updated_at = $1 WHERE id = $2',
      nowIso(),
      user.id,
    );
    for (const table of Object.values(ROLE_TABLES)) {
      await run(
        `UPDATE ${table} SET session_version = session_version + 1 WHERE user_id = $1`,
        user.id,
      );
    }
  }
  return res.json({ ok: true });
});

// DELETE /api/auth/v3/me — suppression du compte unique :
// anonymisation de l'identité et du compte client (historique des
// commandes conservé sans identité, Loi 25), commerce/livreur
// suspendus et détachés des identifiants, sessions invalidées.
// Refusée si des commandes sont en cours ou si le compte est admin.
identityRouter.delete('/auth/v3/me', async (req, res) => {
  const resolved = await requireIdentity(req, res);
  if (!resolved) return;
  const { user } = resolved;
  if (!user) return fail(res, 403, 'admin_cannot_delete');
  const spaces = await buildSpaces(user);
  if (spaces.some((s) => s.role === 'admin')) {
    return fail(res, 403, 'admin_cannot_delete');
  }
  const activeTotal = spaces.reduce((sum, s) => sum + (s.active_orders || 0), 0);
  if (activeTotal > 0) {
    return fail(res, 409, 'active_orders_exist', { active_orders: activeTotal });
  }
  const accounts = await loadLinkedAccounts(user.id);
  await transaction(async (db) => {
    if (accounts.client) {
      await db.run(
        `UPDATE customers SET
           name = 'Compte supprimé', first_name = NULL, last_name = NULL,
           username = NULL, email = NULL, google_email = NULL,
           apple_sub = NULL, phone = NULL, password_hash = NULL,
           bio = NULL, address = NULL, postal_code = NULL,
           photo_key = NULL, account_status = 'deleted',
           session_version = session_version + 1
         WHERE id = $1`,
        accounts.client.id,
      );
      await db.run(
        `DELETE FROM device_tokens WHERE owner_type = 'client' AND owner_id = $1`,
        accounts.client.id,
      );
    }
    if (accounts.merchant) {
      await db.run(
        `UPDATE merchants SET suspended_at = $1, email = $2, phone = '',
           password_hash = '', session_version = session_version + 1,
           updated_at = $1
         WHERE id = $3`,
        nowIso(),
        `supprime-${accounts.merchant.id}@soukly.invalid`,
        accounts.merchant.id,
      );
    }
    if (accounts.courier) {
      await db.run(
        `UPDATE couriers SET status = 'suspendu', email = NULL,
           phone = NULL, password_hash = '',
           session_version = session_version + 1
         WHERE id = $1`,
        accounts.courier.id,
      );
    }
    await db.run(
      `UPDATE users SET email = NULL, phone = NULL, first_name = NULL,
         last_name = NULL, name = 'Compte supprimé',
         password_hash = NULL, status = 'deleted', last_space = NULL,
         session_version = session_version + 1, updated_at = $1
       WHERE id = $2`,
      nowIso(),
      user.id,
    );
  });
  return res.json({ ok: true, deleted: true });
});
