// Accès base de données — Postgres local (Pool `pg`).
// Toute la SQL passe par ce module : all / get / run / transaction / initSchema.
// Connexion via DATABASE_URL (défaut : base locale `soukly`).
// Le schéma est dans schema.sql.
import pg from 'pg';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));

export const DATABASE_URL =
  process.env.DATABASE_URL ||
  'postgres://soukly:soukly-dev-only@localhost:5432/soukly';

const pool = new pg.Pool({
  connectionString: DATABASE_URL,
  max: 10,
  connectionTimeoutMillis: 10000,
  idleTimeoutMillis: 30000,
});

pool.on('error', (err) => {
  console.error('[db] erreur inattendue du pool Postgres :', err.message);
});

/// Migrations (I02) : schéma idempotent rejoué sous advisory lock
/// PostgreSQL — deux instances qui démarrent ensemble se
/// sérialisent au lieu de se marcher dessus. Les versions
/// appliquées sont tracées dans schema_migrations (schema.sql).
/// Un échec de migration fait échouer le démarrage (jamais masqué).
export async function initSchema() {
  const schema = fs.readFileSync(path.join(__dirname, 'schema.sql'), 'utf8');
  const client = await pool.connect();
  try {
    await client.query(
      "SELECT pg_advisory_lock(hashtext('soukly-schema-migrations'))",
    );
    try {
      await client.query(schema);
    } finally {
      await client.query(
        "SELECT pg_advisory_unlock(hashtext('soukly-schema-migrations'))",
      );
    }
  } finally {
    client.release();
  }
}

export async function all(sql, ...params) {
  const { rows } = await pool.query(sql, params);
  return rows;
}

export async function get(sql, ...params) {
  const { rows } = await pool.query(sql, params);
  return rows[0] || null;
}

export async function run(sql, ...params) {
  return pool.query(sql, params);
}

let transactionCommitHook = null;

/// Enregistre un rappel après chaque COMMIT réussi (outbox
/// NOTIF-02 : réveiller le worker seulement une fois l'événement
/// réellement commité, jamais avant). Un seul rappel.
export function setTransactionCommitHook(fn) {
  transactionCommitHook = fn;
}

export async function transaction(fn) {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const api = {
      all: async (sql, ...p) => (await client.query(sql, p)).rows,
      get: async (sql, ...p) => (await client.query(sql, p)).rows[0] || null,
      run: async (sql, ...p) => client.query(sql, p),
    };
    const result = await fn(api);
    await client.query('COMMIT');
    try { transactionCommitHook?.(); } catch { /* jamais bloquant */ }
    return result;
  } catch (err) {
    await client.query('ROLLBACK');
    throw err;
  } finally {
    client.release();
  }
}

export async function close() {
  await pool.end();
}
