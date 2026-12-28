// Synchronisation identité unique <-> comptes de rôle (S02,
// audit ChatGPT 2026-12-28). Module sans dépendance métier pour
// être importable par auth/auth-v2/merchants/courier sans cycle :
// `users` est la source unique des identifiants et contacts
// vérifiés, les tables de rôle sont des profils métier.
import { get, transaction } from './db.js';

export const ROLE_TABLES_SYNC = {
  client: 'customers',
  merchant: 'merchants',
  courier: 'couriers',
};

function nowIso() {
  return new Date().toISOString();
}

/// Statut de l'identité rattachée (null si aucune / compte isolé
/// sans identité). Les middlewares de rôle refusent une identité
/// suspendue ou supprimée même si le rôle lui-même est actif.
export async function identityStatusForAccount(account) {
  if (!account?.user_id) return null;
  const user = await get('SELECT status FROM users WHERE id = $1', account.user_id);
  return user?.status ?? null;
}

/// Révoque, dans une transaction, le jeton d'identité et tous les
/// jetons de rôle rattachés (reset, changement de mot de passe,
/// logout-all, suspension globale).
export async function revokeAllLinkedSessions(userId) {
  if (!userId) return;
  await transaction(async (db) => {
    await db.run(
      'UPDATE users SET session_version = session_version + 1, updated_at = $1 WHERE id = $2',
      nowIso(),
      userId,
    );
    for (const table of Object.values(ROLE_TABLES_SYNC)) {
      await db.run(
        `UPDATE ${table} SET session_version = session_version + 1 WHERE user_id = $1`,
        userId,
      );
    }
  });
}

/// Mot de passe canonique unique : le nouveau hash est écrit sur
/// l'identité ET sur tous les profils rattachés, toutes les
/// sessions sont révoquées, dans une transaction. Renvoie la ligne
/// du compte ciblé à jour (pour émettre un jeton frais), ou null.
/// Sans identité rattachée : seul le compte ciblé est mis à jour.
export async function setCanonicalPassword(role, accountId, passwordHash) {
  const table = ROLE_TABLES_SYNC[role];
  if (!table) return null;
  return transaction(async (db) => {
    const account = await db.get(
      `SELECT * FROM ${table} WHERE id = $1 FOR UPDATE`,
      accountId,
    );
    if (!account) return null;
    if (account.user_id) {
      await db.run(
        `UPDATE users SET password_hash = $1,
           session_version = session_version + 1, updated_at = $2
         WHERE id = $3`,
        passwordHash,
        nowIso(),
        account.user_id,
      );
      for (const t of Object.values(ROLE_TABLES_SYNC)) {
        await db.run(
          `UPDATE ${t} SET password_hash = $1,
             session_version = session_version + 1
           WHERE user_id = $2`,
          passwordHash,
          account.user_id,
        );
      }
    } else {
      await db.run(
        `UPDATE ${table} SET password_hash = $1,
           session_version = session_version + 1
         WHERE id = $2`,
        passwordHash,
        accountId,
      );
    }
    // Les codes de vérification/réinitialisation en cours des
    // comptes concernés ne valent plus rien après un reset.
    await db.run(
      `UPDATE auth_verification_codes SET used_at = $1
       WHERE used_at IS NULL AND (
         (role = $2 AND account_id = $3)
         OR ($4::int IS NOT NULL AND (role, account_id) IN (
           SELECT 'client', id FROM customers WHERE user_id = $4
           UNION ALL SELECT 'merchant', id FROM merchants WHERE user_id = $4
           UNION ALL SELECT 'courier', id FROM couriers WHERE user_id = $4
         ))
       )`,
      nowIso(),
      role,
      accountId,
      account.user_id ?? null,
    );
    return db.get(`SELECT * FROM ${table} WHERE id = $1`, accountId);
  });
}

/// Synchronise un contact vérifié du profil vers l'identité, mais
/// seulement si le contact correspond à celui de l'identité (ou si
/// l'identité n'en a pas encore) : une vérification ne doit jamais
/// écraser le contact d'une autre personne.
export async function syncVerifiedContactToIdentity(role, account) {
  if (!account?.user_id) return;
  const email = account.email || account.google_email || null;
  await transaction(async (db) => {
    const user = await db.get(
      'SELECT * FROM users WHERE id = $1 FOR UPDATE',
      account.user_id,
    );
    if (!user) return;
    const sets = [];
    const params = [];
    const add = (sql, value) => {
      params.push(value);
      sets.push(`${sql} $${params.length}`);
    };
    if (account.email_verified_at && email &&
        (!user.email || user.email === email)) {
      add('email =', email);
      add('email_verified_at = COALESCE(email_verified_at,', account.email_verified_at);
      sets[sets.length - 1] += ')';
    }
    if (account.phone_verified_at && account.phone &&
        (!user.phone || user.phone === account.phone)) {
      add('phone =', account.phone);
      add('phone_verified_at = COALESCE(phone_verified_at,', account.phone_verified_at);
      sets[sets.length - 1] += ')';
    }
    if (sets.length === 0) return;
    params.push(nowIso(), user.id);
    await db.run(
      `UPDATE users SET ${sets.join(', ')}, updated_at = $${params.length - 1}
       WHERE id = $${params.length}`,
      ...params,
    );
  });
}

/// Changement de courriel/téléphone vérifié : écrit dans le profil
/// ET l'identité (et les autres profils rattachés qui portaient
/// l'ancien contact d'authentification), transaction unique.
/// `field` = 'email' | 'phone'. Renvoie le compte à jour.
export async function applyVerifiedContactChange(role, account, field, value) {
  const table = ROLE_TABLES_SYNC[role];
  const verifiedColumn = field === 'email' ? 'email_verified_at' : 'phone_verified_at';
  const now = nowIso();
  return transaction(async (db) => {
    const result = await db.run(
      `UPDATE ${table} SET ${field} = $1, ${verifiedColumn} = $2
       WHERE id = $3 RETURNING *`,
      value,
      now,
      account.id,
    );
    const updated = result.rows[0];
    if (updated.user_id) {
      await db.run(
        `UPDATE users SET ${field} = $1, ${verifiedColumn} = $2,
           updated_at = $2 WHERE id = $3`,
        value,
        now,
        updated.user_id,
      );
      for (const t of Object.values(ROLE_TABLES_SYNC)) {
        // Les autres profils qui utilisaient l'ancien contact comme
        // identifiant suivent ; un contact opérationnel différent
        // (ex. courriel du commerce) n'est pas écrasé.
        await db.run(
          `UPDATE ${t} SET ${field} = $1, ${verifiedColumn} = $2
           WHERE user_id = $3 AND ${field} = $4`,
          value,
          now,
          updated.user_id,
          account[field] ?? null,
        );
      }
    }
    return updated;
  });
}
