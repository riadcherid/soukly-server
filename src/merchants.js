// Marketplace halal maghrébine — commerces (décision de Riad,
// 2026-12-24) : les marchés / fast-foods / boucheries / pâtisseries
// s'inscrivent eux-mêmes dans l'application, Riad approuve chaque
// commerce, marque « halal vérifié » et fixe la commission ; lui
// prend en charge les livraisons.
//
// Étape 1 (fondation) : inscription (statut en_attente), connexion
// (approuvés seulement), liste publique des approuvés, détail, et
// gestion admin (approuver / refuser / halal / commission).
// Le catalogue et les commandes par commerce viendront à l'étape 2
// (products.merchant_id et orders.merchant_id existent déjà,
// nullable pour ne rien casser de l'existant).
//
// Mot de passe haché bcrypt comme les clients/livreurs, jeton JWT
// portant `merchant_id` (un jeton client ou livreur ne passe pas
// `requireMerchant`, et inversement).
import { Router } from 'express';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';
import { all, get, run } from './db.js';
import { requireAdmin } from './admin.js';
import { isValidEmail, normalizeEmail } from './email.js';
import { haversineKm, quoteDistanceFee } from './fees.js';
import {
  isLoginBlocked,
  recordLoginFailure,
  resetLoginFailures,
} from './verification.js';

const JWT_SECRET = process.env.JWT_SECRET || 'dev-secret-change-me';
const JWT_EXPIRES_IN = '30d';
const PASSWORD_MIN_LENGTH = 8;

export const MERCHANT_TYPES = ['marche', 'fast_food', 'boucherie', 'patisserie'];
export const MERCHANT_STATUSES = ['en_attente', 'approuve', 'refuse'];

/// Vue publique d'un commerce (liste + détail client) : jamais le
/// courriel de connexion, le mot de passe ni la commission.
export function publicMerchant(row) {
  return {
    id: row.id,
    name: row.name,
    type: row.type,
    description: row.description || '',
    address: row.address,
    city: row.city,
    phone: row.phone,
    halal_verified: row.halal_verified === true,
    opening_hours: row.opening_hours || null,
    delivery_radius_km:
      row.delivery_radius_km == null ? null : Number(row.delivery_radius_km),
    latitude: row.latitude == null ? null : Number(row.latitude),
    longitude: row.longitude == null ? null : Number(row.longitude),
    created_at: row.created_at,
  };
}

/// Vue admin / commerce connecté : ajoute courriel, statut et
/// commission (jamais le hash du mot de passe).
export function adminMerchant(row) {
  return {
    ...publicMerchant(row),
    email: row.email,
    status: row.status,
    commission_pct: Number(row.commission_pct),
    updated_at: row.updated_at,
  };
}

function normalizePhone(phone) {
  return String(phone || '').replace(/\D/g, '');
}

/// Validation pure des champs d'inscription d'un commerce.
/// Renvoie { error } ou { fields } (champs normalisés).
export function validateMerchantRegistration(body) {
  const fields = {
    name: String(body?.name || '').trim(),
    type: String(body?.type || '').trim(),
    description: String(body?.description || '').trim(),
    address: String(body?.address || '').trim(),
    city: String(body?.city || '').trim(),
    phone: normalizePhone(body?.phone),
    email: normalizeEmail(body?.email),
    password: String(body?.password || ''),
    opening_hours: String(body?.opening_hours || '').trim() || null,
    delivery_radius_km:
      body?.delivery_radius_km == null || body?.delivery_radius_km === ''
        ? null
        : Number(body.delivery_radius_km),
    latitude:
      body?.latitude == null || body?.latitude === '' ? null : Number(body.latitude),
    longitude:
      body?.longitude == null || body?.longitude === ''
        ? null
        : Number(body.longitude),
  };
  if (!fields.name) return { error: 'name_required' };
  if (!MERCHANT_TYPES.includes(fields.type)) return { error: 'type_invalid' };
  if (!fields.address) return { error: 'address_required' };
  if (!fields.city) return { error: 'city_required' };
  if (fields.phone.length < 10) return { error: 'phone_invalid' };
  if (!isValidEmail(fields.email)) return { error: 'email_invalid' };
  if (fields.password.length < PASSWORD_MIN_LENGTH) {
    return { error: 'password_too_short' };
  }
  if (fields.description.length > 500) return { error: 'description_too_long' };
  if (
    (fields.latitude == null) !== (fields.longitude == null) ||
    (fields.latitude != null &&
      (!Number.isFinite(fields.latitude) ||
        fields.latitude < -90 ||
        fields.latitude > 90 ||
        !Number.isFinite(fields.longitude) ||
        fields.longitude < -180 ||
        fields.longitude > 180))
  ) {
    return { error: 'position_invalid' };
  }
  if (
    fields.delivery_radius_km != null &&
    (!Number.isFinite(fields.delivery_radius_km) ||
      fields.delivery_radius_km <= 0 ||
      fields.delivery_radius_km > 100)
  ) {
    return { error: 'delivery_radius_invalid' };
  }
  return { fields };
}

/// Validation pure d'une mise à jour admin (statut / halal /
/// commission). Renvoie { error } ou { updates } (colonnes SQL).
export function validateMerchantAdminUpdate(body) {
  const updates = {};
  if (body?.status !== undefined) {
    if (!MERCHANT_STATUSES.includes(body.status)) {
      return { error: 'status_invalid' };
    }
    updates.status = body.status;
  }
  if (body?.halal_verified !== undefined) {
    if (typeof body.halal_verified !== 'boolean') {
      return { error: 'halal_verified_invalid' };
    }
    updates.halal_verified = body.halal_verified;
  }
  if (body?.commission_pct !== undefined) {
    const pct = Number(body.commission_pct);
    if (!Number.isFinite(pct) || pct < 0 || pct > 50) {
      return { error: 'commission_invalid' };
    }
    updates.commission_pct = Math.round(pct * 100) / 100;
  }
  if (Object.keys(updates).length === 0) return { error: 'nothing_to_update' };
  return { updates };
}

function signMerchantToken(merchant) {
  return jwt.sign({ merchant_id: merchant.id }, JWT_SECRET, {
    expiresIn: JWT_EXPIRES_IN,
  });
}

export async function requireMerchant(req, res, next) {
  const header = req.headers.authorization || '';
  const token = header.startsWith('Bearer ') ? header.slice(7) : null;
  if (!token) {
    return res.status(401).json({ ok: false, error: 'auth_required' });
  }
  try {
    const payload = jwt.verify(token, JWT_SECRET);
    if (payload.merchant_id == null) {
      return res.status(401).json({ ok: false, error: 'auth_invalid' });
    }
    const merchant = await get(
      'SELECT * FROM merchants WHERE id = $1',
      payload.merchant_id,
    );
    if (!merchant || merchant.status !== 'approuve') {
      return res.status(401).json({ ok: false, error: 'auth_invalid' });
    }
    req.merchant = merchant;
    return next();
  } catch {
    return res.status(401).json({ ok: false, error: 'auth_invalid' });
  }
}

export const merchantsRouter = Router();

// POST /api/merchants/register — inscription d'un commerce.
// Le compte est créé en_attente : il n'apparaît pas dans la liste
// publique et ne peut pas se connecter tant que Riad ne l'approuve
// pas dans l'admin.
merchantsRouter.post('/merchants/register', async (req, res) => {
  const { error, fields } = validateMerchantRegistration(req.body);
  if (error) return res.status(400).json({ ok: false, error });
  const existing = await get(
    'SELECT id FROM merchants WHERE email = $1',
    fields.email,
  );
  if (existing) {
    return res.status(409).json({ ok: false, error: 'email_already_registered' });
  }
  const now = new Date().toISOString();
  const result = await run(
    `INSERT INTO merchants
       (name, type, description, address, city, phone, email,
        password_hash, opening_hours, delivery_radius_km,
        latitude, longitude, created_at, updated_at)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $13)
     RETURNING *`,
    fields.name,
    fields.type,
    fields.description,
    fields.address,
    fields.city,
    fields.phone,
    fields.email,
    bcrypt.hashSync(fields.password, 10),
    fields.opening_hours,
    fields.delivery_radius_km,
    fields.latitude,
    fields.longitude,
    now,
  );
  return res.status(201).json({
    ok: true,
    status: 'en_attente',
    merchant: adminMerchant(result.rows[0]),
  });
});

// POST /api/merchants/login — connexion commerce (courriel + mot de
// passe). Approuvés seulement : en attente ou refusé = message clair
// (403), mot de passe faux = erreur générique (401).
merchantsRouter.post('/merchants/login', async (req, res) => {
  const email = normalizeEmail(req.body?.email);
  const password = String(req.body?.password || '');
  const blockKey = `merchant:${email}`;
  if (isLoginBlocked(blockKey)) {
    return res.status(429).json({ ok: false, error: 'too_many_attempts' });
  }
  const merchant = await get('SELECT * FROM merchants WHERE email = $1', email);
  if (!merchant || !bcrypt.compareSync(password, merchant.password_hash)) {
    recordLoginFailure(blockKey);
    return res.status(401).json({ ok: false, error: 'invalid_credentials' });
  }
  resetLoginFailures(blockKey);
  if (merchant.status === 'en_attente') {
    return res.status(403).json({ ok: false, error: 'merchant_pending' });
  }
  if (merchant.status === 'refuse') {
    return res.status(403).json({ ok: false, error: 'merchant_refused' });
  }
  return res.json({
    ok: true,
    token: signMerchantToken(merchant),
    merchant: adminMerchant(merchant),
  });
});

// GET /api/merchants/me — profil du commerce connecté.
merchantsRouter.get('/merchants/me', requireMerchant, (req, res) => {
  return res.json({ ok: true, merchant: adminMerchant(req.merchant) });
});

// GET /api/merchants — liste publique des commerces APPROUVÉS.
// Filtres facultatifs : ?city=Laval (insensible à la casse),
// ?type=marche|fast_food|boucherie|patisserie.
merchantsRouter.get('/merchants', async (req, res) => {
  const city = String(req.query.city || '').trim();
  const type = String(req.query.type || '').trim();
  if (type && !MERCHANT_TYPES.includes(type)) {
    return res.status(400).json({ ok: false, error: 'type_invalid' });
  }
  const clauses = [`status = 'approuve'`];
  const params = [];
  if (city) {
    params.push(city);
    clauses.push(`LOWER(city) = LOWER($${params.length})`);
  }
  if (type) {
    params.push(type);
    clauses.push(`type = $${params.length}`);
  }
  const rows = await all(
    `SELECT * FROM merchants WHERE ${clauses.join(' AND ')}
     ORDER BY halal_verified DESC, name`,
    ...params,
  );
  return res.json({ ok: true, merchants: rows.map(publicMerchant) });
});

// GET /api/merchants/:id — détail public (approuvés seulement ;
// un commerce en attente ou refusé répond 404, comme s'il
// n'existait pas).
merchantsRouter.get('/merchants/:id', async (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id) || id <= 0) {
    return res.status(404).json({ ok: false, error: 'merchant_not_found' });
  }
  const merchant = await get(
    `SELECT * FROM merchants WHERE id = $1 AND status = 'approuve'`,
    id,
  );
  if (!merchant) {
    return res.status(404).json({ ok: false, error: 'merchant_not_found' });
  }
  return res.json({ ok: true, merchant: publicMerchant(merchant) });
});

// POST /api/merchants/:id/delivery-quote — devis de frais de
// livraison selon la distance commerce → client (Riad,
// 2026-12-24). Corps : { latitude, longitude } du client.
// Réponse : { deliverable, distance_km, delivery_fee_cents }.
// Le checkout par commerce (étape 2) réutilisera ce calcul.
merchantsRouter.post('/merchants/:id/delivery-quote', async (req, res) => {
  const id = Number(req.params.id);
  const lat = Number(req.body?.latitude);
  const lng = Number(req.body?.longitude);
  if (
    !Number.isFinite(lat) || lat < -90 || lat > 90 ||
    !Number.isFinite(lng) || lng < -180 || lng > 180
  ) {
    return res.status(400).json({ ok: false, error: 'position_invalid' });
  }
  const merchant = Number.isInteger(id) && id > 0
    ? await get(
        `SELECT * FROM merchants WHERE id = $1 AND status = 'approuve'`,
        id,
      )
    : null;
  if (!merchant) {
    return res.status(404).json({ ok: false, error: 'merchant_not_found' });
  }
  if (merchant.latitude == null || merchant.longitude == null) {
    return res.status(422).json({ ok: false, error: 'merchant_position_missing' });
  }
  const distanceKm = haversineKm(
    Number(merchant.latitude), Number(merchant.longitude), lat, lng,
  );
  const quote = quoteDistanceFee(
    distanceKm,
    merchant.delivery_radius_km == null
      ? null
      : Number(merchant.delivery_radius_km),
  );
  return res.json({ ok: true, merchant_id: merchant.id, ...quote });
});

// --- Admin (jeton ADMIN_TOKEN, monté sous /api/admin) ---

export const adminMerchantsRouter = Router();
adminMerchantsRouter.use(requireAdmin);

// GET /api/admin/merchants — tous les commerces, ou filtrés par
// statut (?status=en_attente pour la file d'approbation).
adminMerchantsRouter.get('/merchants', async (req, res) => {
  const status = String(req.query.status || '').trim();
  if (status && !MERCHANT_STATUSES.includes(status)) {
    return res.status(400).json({ ok: false, error: 'status_invalid' });
  }
  const rows = status
    ? await all(
        'SELECT * FROM merchants WHERE status = $1 ORDER BY created_at, id',
        status,
      )
    : await all('SELECT * FROM merchants ORDER BY created_at, id');
  return res.json({ ok: true, merchants: rows.map(adminMerchant) });
});

// PATCH /api/admin/merchants/:id — approuver / refuser, marquer
// halal vérifié, fixer la commission (%). Au moins un champ.
adminMerchantsRouter.patch('/merchants/:id', async (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id) || id <= 0) {
    return res.status(404).json({ ok: false, error: 'merchant_not_found' });
  }
  const { error, updates } = validateMerchantAdminUpdate(req.body);
  if (error) return res.status(400).json({ ok: false, error });
  const setClauses = [];
  const params = [];
  for (const [column, value] of Object.entries(updates)) {
    params.push(value);
    setClauses.push(`${column} = $${params.length}`);
  }
  params.push(new Date().toISOString());
  setClauses.push(`updated_at = $${params.length}`);
  params.push(id);
  const result = await run(
    `UPDATE merchants SET ${setClauses.join(', ')}
     WHERE id = $${params.length} RETURNING *`,
    ...params,
  );
  if (result.rows.length === 0) {
    return res.status(404).json({ ok: false, error: 'merchant_not_found' });
  }
  return res.json({ ok: true, merchant: adminMerchant(result.rows[0]) });
});
