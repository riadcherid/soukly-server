// Authentification client — comptes par nom d'utilisateur + e-mail +
// téléphone + mot de passe (le nom complet est facultatif : l'affichage
// retombe sur le nom d'utilisateur). Connexion par téléphone, e-mail ou
// nom d'utilisateur + mot de passe.
// Miroir des actions `registercustomer`, `logincustomer`, `getme` de
// l'appli web. Jeton de session JWT (Bearer), mot de passe haché bcrypt.
import { Router } from 'express';
import jwt from 'jsonwebtoken';
import { get, run } from './db.js';
import { rateLimit } from './rate-limit.js';
import { JWT_SECRET, JWT_VERIFY_OPTIONS, hashPassword, verifyPassword, newPasswordError } from './security.js';
import { isValidEmail, normalizeEmail, receiptEmailForCustomer } from './email.js';
import {
  normalizeCanadianPostalCode,
  normalizeCoordinates,
  normalizeCountry,
} from './address.js';
import {
  deleteUploadedPhoto,
  photoUrl,
  photoUpload,
  photoUploadError,
  registerUploadedFile,
  validateUploadedPhoto,
} from './photos.js';
import {
  identityStatusForAccount,
  setCanonicalPassword,
} from './identity-sync.js';
import {
  isLoginBlocked,
  maskEmail,
  recordLoginFailure,
  requestVerificationCode,
  resetLoginFailures,
  sessionVersionMatches,
  verifyCode,
} from './verification.js';

const JWT_EXPIRES_IN = '30d';

// Mot de passe des nouveaux comptes et des changements : 12
// caractères minimum (auth v22, 2026-12-26 ; les mots de passe
// existants plus courts restent valables à la connexion).
export const PASSWORD_MIN_LENGTH = 12;

function normalizePhone(phone) {
  return String(phone || '').replace(/\D/g, '');
}

/// Nom d'utilisateur : minuscules + espaces retirés, 3 à 30 caractères,
/// lettres / chiffres / . _ - . Insensible à la casse (stocké en
/// minuscules, cherché en minuscules).
function normalizeUsername(username) {
  return String(username || '').trim().toLowerCase();
}

const USERNAME_REGEX = /^[a-z0-9._-]{3,30}$/;

function isValidUsername(username) {
  return USERNAME_REGEX.test(normalizeUsername(username));
}

// Préférences de notifications client (v31, refonte Mon compte) :
// suivi de commande activé par défaut, promotions désactivées
// (opt-in explicite). Stockées en JSONB sur customers.
export const DEFAULT_NOTIFICATION_PREFERENCES = {
  order_updates: true,
  promotions: false,
};

/// Normalise une valeur stockée (objet JSONB, chaîne JSON, null,
/// champs manquants ou invalides) vers la forme du contrat :
/// toujours les deux booléens, défauts appliqués champ par champ.
export function normalizeNotificationPreferences(value) {
  let parsed = value;
  if (typeof value === 'string') {
    try {
      parsed = JSON.parse(value);
    } catch {
      parsed = null;
    }
  }
  const source =
    parsed && typeof parsed === 'object' && !Array.isArray(parsed)
      ? parsed
      : {};
  return {
    order_updates:
      typeof source.order_updates === 'boolean'
        ? source.order_updates
        : DEFAULT_NOTIFICATION_PREFERENCES.order_updates,
    promotions:
      typeof source.promotions === 'boolean'
        ? source.promotions
        : DEFAULT_NOTIFICATION_PREFERENCES.promotions,
  };
}

/// Validation pure d'un PUT préférences : au moins un des deux
/// champs, chacun booléen strict quand il est présent (un PUT
/// partiel ne change que le champ envoyé). Renvoie { error } ou
/// { fields } (champs validés seulement).
export function validateNotificationPreferencesInput(body) {
  const fields = {};
  for (const key of ['order_updates', 'promotions']) {
    if (body?.[key] !== undefined) {
      if (typeof body[key] !== 'boolean') {
        return { error: `${key}_invalid` };
      }
      fields[key] = body[key];
    }
  }
  if (Object.keys(fields).length === 0) {
    return { error: 'nothing_to_update' };
  }
  return { fields };
}

function publicCustomer(row) {
  return {
    id: row.id,
    // Nom affiché : le nom complet s'il existe, sinon le nom
    // d'utilisateur (l'inscription ne demande plus le nom).
    name: row.name || row.username || '',
    username: row.username || null,
    phone: row.phone,
    // E-mail pour le reçu de commande : `email` si défini, sinon
    // `google_email` (compte Google / Apple).
    email: row.email || row.google_email || null,
    created_at: row.created_at || null,
    // Auth v22 : identité décomposée, langue, double vérification,
    // statut du compte (pending_verification | active | suspended).
    first_name: row.first_name || null,
    last_name: row.last_name || null,
    language: row.language || null,
    email_verified: Boolean(row.email_verified_at),
    phone_verified: Boolean(row.phone_verified_at),
    account_status: row.account_status || 'active',
    // Vérification pièce d'identité (comptant, décision Riad) :
    // statut seulement, jamais l'image ni un numéro de pièce.
    identity_verification_status:
      row.identity_verification_status || 'none',
    identity_document_type: row.identity_document_type || null,
    identity_refusal_reason: row.identity_refusal_reason || null,
    photo_url: photoUrl(row.photo_key),
    bio: row.bio || null,
    address: row.address || null,
    city: row.city || null,
    postal_code: row.postal_code || null,
    country: row.country || 'Canada',
    latitude: row.latitude == null ? null : Number(row.latitude),
    longitude: row.longitude == null ? null : Number(row.longitude),
    // Préférences de notifications (v31) : toujours les deux
    // booléens, défauts si la colonne est vide/ancienne ligne.
    notification_preferences: normalizeNotificationPreferences(
      row.notification_preferences,
    ),
  };
}

export { publicCustomer };

/// Jeton client : `role` + `sv` (version de session, auth v22 —
/// voir sessionVersionMatches). Durée par défaut 30 jours ;
/// la connexion v2 passe 1 jour sans « se souvenir de moi ».
function signToken(customer, expiresIn = JWT_EXPIRES_IN) {
  return jwt.sign(
    {
      customer_id: customer.id,
      phone: customer.phone,
      role: 'client',
      sv: Number(customer.session_version ?? 0),
    },
    JWT_SECRET,
    { expiresIn },
  );
}

export { signToken };

export async function requireAuth(req, res, next) {
  const header = req.headers.authorization || '';
  const token = header.startsWith('Bearer ') ? header.slice(7) : null;
  if (!token) {
    return res.status(401).json({ ok: false, error: 'auth_required' });
  }
  try {
    const payload = jwt.verify(token, JWT_SECRET, JWT_VERIFY_OPTIONS);
    if (payload.customer_id == null || (payload.role && payload.role !== 'client')) {
      return res.status(401).json({ ok: false, error: 'auth_invalid' });
    }
    const customer = await get('SELECT * FROM customers WHERE id = $1', payload.customer_id);
    if (!customer || !sessionVersionMatches(payload, customer)) {
      return res.status(401).json({ ok: false, error: 'auth_invalid' });
    }
    if (customer.account_status === 'suspended' ||
        customer.account_status === 'deleted') {
      return res.status(403).json({ ok: false, error: 'account_suspended' });
    }
    const identityStatus = await identityStatusForAccount(customer);
    if (identityStatus === 'suspended' || identityStatus === 'deleted') {
      return res.status(403).json({ ok: false, error: 'account_suspended' });
    }
    // S03 : en attente de double vérification = profil et
    // vérification seulement ; métier = requireVerifiedCustomer.
    req.customer = customer;
    return next();
  } catch {
    return res.status(401).json({ ok: false, error: 'auth_invalid' });
  }
}

/// Garde métier client (S03) : double vérification complète.
export function requireVerifiedCustomer(req, res, next) {
  const c = req.customer;
  if (!c || c.account_status !== 'active' ||
      !c.email_verified_at || !c.phone_verified_at) {
    return res.status(403).json({
      ok: false,
      error: 'account_pending_verification',
      needs: [
        ...(!c?.email_verified_at ? ['email'] : []),
        ...(!c?.phone_verified_at ? ['phone'] : []),
      ],
    });
  }
  return next();
}

export const authRouter = Router();

/// Champs d'inscription normalisés depuis le corps de la requête.
function registrationFields(body) {
  return {
    // Le nom complet est facultatif : le nom d'utilisateur suffit.
    name: String(body?.name || '').trim() || null,
    username: normalizeUsername(body?.username),
    phone: normalizePhone(body?.phone),
    password: String(body?.password || ''),
    // E-mail obligatoire à l'inscription (reçu de commande, comme Uber).
    email: normalizeEmail(body?.email),
  };
}

/// Validation des champs d'inscription : renvoie le code d'erreur ou
/// null quand tout est valide (mêmes règles qu'avant, sauf le mot de
/// passe : 12 caractères minimum depuis l'auth v22).
function registrationFieldError({ username, phone, email, password }) {
  if (!isValidUsername(username)) return 'username_invalid';
  if (phone.length < 10) return 'phone_invalid';
  if (!isValidEmail(email)) return 'email_invalid';
  const pwError = newPasswordError(password, PASSWORD_MIN_LENGTH);
  if (pwError) return pwError;
  return null;
}

/// Unicités d'inscription : renvoie le code d'erreur ou null.
async function registrationUniquenessError({ username, phone, email }) {
  const existingUsername = await get(
    'SELECT id FROM customers WHERE username = $1',
    username,
  );
  if (existingUsername) return 'username_taken';
  const existing = await get(
    'SELECT id FROM customers WHERE phone = $1',
    phone,
  );
  if (existing) return 'phone_already_registered';
  const existingEmail = await get(
    'SELECT id FROM customers WHERE email = $1',
    email,
  );
  if (existingEmail) return 'email_already_registered';
  return null;
}

/// Statut HTTP d'une erreur de vérification de code : 400, sauf trop
/// d'essais (429).
function codeErrorStatus(error) {
  return error === 'code_too_many_attempts' ? 429 : 400;
}

/// Retrouve un compte par son identifiant : e-mail, téléphone ou nom
/// d'utilisateur. Le téléphone ne sert que de repli pour les comptes
/// anciens sans e-mail ni nom d'utilisateur (ex. le compte de Riad :
/// téléphone + nom seulement) — un compte qui a un e-mail ou un nom
/// d'utilisateur ne se connecte plus par téléphone. Renvoie la ligne
/// `customers` ou null.
async function findCustomerByIdentifier(identifier) {
  const id = String(identifier ?? '').trim();
  if (id.includes('@')) {
    // E-mail (normalisé : minuscules + trim).
    return get(
      'SELECT * FROM customers WHERE email = $1',
      normalizeEmail(id),
    );
  }
  if (normalizePhone(id).length >= 10) {
    const customer = await get(
      'SELECT * FROM customers WHERE phone = $1',
      normalizePhone(id),
    );
    if (customer && (customer.email || customer.username)) return null;
    return customer;
  }
  // Nom d'utilisateur (insensible à la casse).
  return get(
    'SELECT * FROM customers WHERE username = $1',
    normalizeUsername(id),
  );
}

// POST /api/auth/register — ÉTAPE 1 de l'inscription : valide les
// champs (comme avant) puis envoie le code de vérification par e-mail.
// Ne crée PAS le compte : la création attend
// POST /api/auth/register/verify. Renvoyer la même demande renvoie un
// nouveau code (60 s minimum entre deux envois, 5 codes/heure max).
authRouter.post('/auth/register', rateLimit({ max: 20 }), async (req, res) => {
  const fields = registrationFields(req.body);
  const fieldError = registrationFieldError(fields);
  if (fieldError) {
    return res.status(400).json({ ok: false, error: fieldError });
  }
  const uniquenessError = await registrationUniquenessError(fields);
  if (uniquenessError) {
    return res.status(409).json({ ok: false, error: uniquenessError });
  }
  const requested = await requestVerificationCode(fields.email, 'register');
  if (!requested.ok) {
    if (requested.error === 'code_resend_too_soon') {
      return res.status(429).json({
        ok: false,
        error: requested.error,
        retry_after_seconds: requested.retry_after_seconds,
      });
    }
    if (requested.error === 'code_rate_limited') {
      return res.status(429).json({ ok: false, error: requested.error });
    }
    // email_not_configured / email_send_failed : l'e-mail n'a pas pu
    // partir (configuration serveur).
    return res.status(502).json({ ok: false, error: requested.error });
  }
  return res.json({ ok: true, code_sent: true });
});

// POST /api/auth/register/verify — ÉTAPE 2 : re-valide les champs +
// unicités, vérifie le code, puis crée le compte (même INSERT
// qu'avant) et renvoie { token, customer } comme l'ancien register.
authRouter.post('/auth/register/verify', rateLimit({ max: 30 }), async (req, res) => {
  const fields = registrationFields(req.body);
  const code = String(req.body?.code || '').trim();
  const fieldError = registrationFieldError(fields);
  if (fieldError) {
    return res.status(400).json({ ok: false, error: fieldError });
  }
  const uniquenessError = await registrationUniquenessError(fields);
  if (uniquenessError) {
    return res.status(409).json({ ok: false, error: uniquenessError });
  }
  const verified = await verifyCode(fields.email, 'register', code);
  if (!verified.ok) {
    return res
      .status(codeErrorStatus(verified.error))
      .json({ ok: false, error: verified.error });
  }
  const password_hash = await hashPassword(fields.password);
  const created_at = new Date().toISOString();
  let result;
  try {
    result = await run(
    `INSERT INTO customers (name, username, phone, email, password_hash, auth_provider, created_at, email_verified_at, account_status)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $7, 'pending_verification') RETURNING *`,
    fields.name,
    fields.username,
    fields.phone,
    fields.email,
    password_hash,
      'password',
      created_at,
    );
  } catch (err) {
    if (err.code === '23505') {
      return res.status(409).json({ ok: false, error: 'account_already_registered' });
    }
    throw err;
  }
  const customer = result.rows[0];
  return res.status(201).json({
    ok: true,
    token: signToken(customer),
    customer: publicCustomer(customer),
    needs: ['phone'],
  });
});

authRouter.post('/auth/login', rateLimit({ max: 30 }), async (req, res) => {
  // Identifiant unique : nom d'utilisateur OU e-mail. Le téléphone
  // reste accepté côté serveur comme repli pour les comptes anciens
  // sans e-mail ni nom d'utilisateur (voir findCustomerByIdentifier) ;
  // `phone` reste aussi accepté en entrée pour l'ancien client.
  const identifier = String(req.body?.identifier ?? req.body?.phone ?? '').trim();
  const password = String(req.body?.password || '');
  // Blocage après 10 mots de passe faux en 15 min (même identifiant).
  if (await isLoginBlocked(identifier)) {
    return res.status(429).json({ ok: false, error: 'too_many_attempts' });
  }
  const customer = await findCustomerByIdentifier(identifier);
  // Même erreur générique dans tous les cas : on ne révèle jamais si
  // c'est l'identifiant ou le mot de passe qui est faux.
  if (!customer || !customer.password_hash) {
    await recordLoginFailure(identifier);
    return res.status(401).json({ ok: false, error: 'invalid_credentials' });
  }
  if (!(await verifyPassword(password, customer.password_hash))) {
    await recordLoginFailure(identifier);
    return res.status(401).json({ ok: false, error: 'invalid_credentials' });
  }
  await resetLoginFailures(identifier);
  if (customer.account_status === 'suspended' || customer.account_status === 'deleted') {
    return res.status(403).json({ ok: false, error: 'account_suspended' });
  }
  if (customer.account_status === 'pending_verification') {
    return res.status(403).json({ ok: false, error: 'account_pending_verification' });
  }
  const email = receiptEmailForCustomer(customer);
  if (!email) {
    // Compte ancien sans e-mail (repli) : pas de code, jeton direct
    // comme avant.
    return res.json({
      ok: true,
      token: signToken(customer),
      customer: publicCustomer(customer),
    });
  }
  // Le mot de passe est bon : on envoie le code de connexion. Le jeton
  // n'est remis qu'après POST /api/auth/login/verify. Renvoyer la même
  // demande renvoie un nouveau code (60 s minimum, 5 codes/heure max).
  const requested = await requestVerificationCode(email, 'login');
  if (!requested.ok) {
    if (requested.error === 'code_resend_too_soon') {
      return res.status(429).json({
        ok: false,
        error: requested.error,
        retry_after_seconds: requested.retry_after_seconds,
      });
    }
    if (requested.error === 'code_rate_limited') {
      return res.status(429).json({ ok: false, error: requested.error });
    }
    return res.status(502).json({ ok: false, error: requested.error });
  }
  return res.json({
    ok: true,
    needs_code: true,
    email_masked: maskEmail(email),
  });
});

// POST /api/auth/login/verify — vérifie le code de connexion puis
// remet le jeton (mot de passe déjà vérifié à l'étape précédente).
authRouter.post('/auth/login/verify', rateLimit({ max: 30 }), async (req, res) => {
  const identifier = String(req.body?.identifier ?? '').trim();
  const code = String(req.body?.code || '').trim();
  const customer = await findCustomerByIdentifier(identifier);
  if (!customer || !customer.password_hash) {
    return res.status(401).json({ ok: false, error: 'invalid_credentials' });
  }
  if (customer.account_status === 'suspended' || customer.account_status === 'deleted') {
    return res.status(403).json({ ok: false, error: 'account_suspended' });
  }
  if (customer.account_status === 'pending_verification') {
    return res.status(403).json({ ok: false, error: 'account_pending_verification' });
  }
  const email = receiptEmailForCustomer(customer);
  if (!email) {
    return res.status(401).json({ ok: false, error: 'invalid_credentials' });
  }
  const verified = await verifyCode(email, 'login', code);
  if (!verified.ok) {
    return res
      .status(codeErrorStatus(verified.error))
      .json({ ok: false, error: verified.error });
  }
  return res.json({
    ok: true,
    token: signToken(customer),
    customer: publicCustomer(customer),
  });
});

authRouter.get('/auth/me', requireAuth, (req, res) => {
  return res.json({ ok: true, customer: publicCustomer(req.customer) });
});

// PATCH /api/auth/me — modifier son profil : e-mail et/ou nom
// d'utilisateur (comptes existants sans e-mail ni nom d'utilisateur,
// ex. le compte de Riad), description, adresse de livraison par défaut
// et code postal. Champs validés ; e-mail et nom d'utilisateur uniques.
// Au moins un champ doit être fourni. Une chaîne vide efface le champ
// (bio, adresse, code postal) — sauf e-mail et nom d'utilisateur,
// qui doivent rester valides quand ils sont fournis.
authRouter.patch('/auth/me', requireAuth, async (req, res) => {
  const updates = {};
  const setClauses = [];
  const params = [];
  const addSet = (column, value) => {
    params.push(value);
    setClauses.push(`${column} = $${params.length}`);
  };

  if (req.body?.email !== undefined &&
      normalizeEmail(req.body.email) !== (req.customer.email || null)) {
    // S02 : pas de changement direct non vérifié du courriel
    // d'authentification (POST /auth/me/change-email + code).
    return res.status(400).json({
      ok: false,
      error: 'email_change_requires_verification',
    });
  }
  if (req.body?.username !== undefined) {
    const username = normalizeUsername(req.body.username);
    if (!isValidUsername(username)) {
      return res.status(400).json({ ok: false, error: 'username_invalid' });
    }
    const taken = await get(
      'SELECT id FROM customers WHERE username = $1 AND id <> $2',
      username, req.customer.id,
    );
    if (taken) {
      return res.status(409).json({ ok: false, error: 'username_taken' });
    }
    updates.username = username;
    addSet('username', username);
  }
  // Description (bio) : texte libre, 200 caractères max. Une chaîne
  // vide l'efface.
  if (req.body?.bio !== undefined) {
    const bio = String(req.body.bio || '').trim();
    if (bio.length > 200) {
      return res.status(400).json({ ok: false, error: 'bio_too_long' });
    }
    updates.bio = bio || null;
    addSet('bio', bio || null);
  }
  // Adresse de livraison par défaut : texte libre, 200 caractères max.
  // Une chaîne vide l'efface (le code postal est effacé aussi).
  if (req.body?.address !== undefined) {
    const address = String(req.body.address || '').trim();
    if (address.length > 200) {
      return res.status(400).json({ ok: false, error: 'address_too_long' });
    }
    updates.address = address || null;
    addSet('address', address || null);
    if (!address) {
      updates.postal_code = null;
      addSet('postal_code', null);
    }
  }
  // Code postal par défaut (format canadien A1A 1A1, comme aux frais).
  // Une chaîne vide l'efface.
  if (req.body?.postal_code !== undefined) {
    const rawPostal = String(req.body.postal_code || '').trim();
    const postal = rawPostal ? normalizeCanadianPostalCode(rawPostal) : null;
    if (rawPostal && !postal) {
      return res.status(400).json({ ok: false, error: 'postal_invalid' });
    }
    updates.postal_code = postal;
    addSet('postal_code', postal);
  }
  // Ville, pays (Canada par défaut) et position GPS de l'adresse
  // de livraison principale.
  if (req.body?.city !== undefined) {
    const city = String(req.body.city || '').trim();
    if (city.length > 120) {
      return res.status(400).json({ ok: false, error: 'city_too_long' });
    }
    updates.city = city || null;
    addSet('city', city || null);
  }
  if (req.body?.country !== undefined) {
    const country = normalizeCountry(req.body.country);
    if (!country) {
      return res.status(400).json({ ok: false, error: 'country_invalid' });
    }
    updates.country = country;
    addSet('country', country);
  }
  if (req.body?.latitude !== undefined || req.body?.longitude !== undefined) {
    const coords = normalizeCoordinates(req.body);
    if (coords.error) {
      return res.status(400).json({ ok: false, error: coords.error });
    }
    updates.latitude = coords.latitude;
    addSet('latitude', coords.latitude);
    updates.longitude = coords.longitude;
    addSet('longitude', coords.longitude);
  }

  // Prénom / nom / langue (auth v22). Quand prénom ou nom change,
  // le nom affiché (`name`) est recomposé des deux.
  let firstName = req.customer.first_name || null;
  let lastName = req.customer.last_name || null;
  let nameTouched = false;
  if (req.body?.first_name !== undefined) {
    firstName = String(req.body.first_name || '').trim() || null;
    if (firstName && firstName.length > 80) {
      return res.status(400).json({ ok: false, error: 'name_too_long' });
    }
    updates.first_name = firstName;
    addSet('first_name', firstName);
    nameTouched = true;
  }
  if (req.body?.last_name !== undefined) {
    lastName = String(req.body.last_name || '').trim() || null;
    if (lastName && lastName.length > 80) {
      return res.status(400).json({ ok: false, error: 'name_too_long' });
    }
    updates.last_name = lastName;
    addSet('last_name', lastName);
    nameTouched = true;
  }
  if (nameTouched && (firstName || lastName)) {
    const fullName = [firstName, lastName].filter(Boolean).join(' ');
    updates.name = fullName;
    addSet('name', fullName);
  }
  if (req.body?.language !== undefined) {
    const language = String(req.body.language || '').trim().toLowerCase();
    if (!['fr', 'en', 'ar'].includes(language)) {
      return res.status(400).json({ ok: false, error: 'language_invalid' });
    }
    updates.language = language;
    addSet('language', language);
  }

  if (setClauses.length === 0) {
    return res.status(400).json({ ok: false, error: 'nothing_to_update' });
  }
  params.push(req.customer.id);
  const result = await run(
    `UPDATE customers SET ${setClauses.join(', ')} WHERE id = $${params.length} RETURNING *`,
    ...params,
  );
  return res.json({ ok: true, customer: publicCustomer(result.rows[0]) });
});

// POST /api/auth/me/photo — photo de profil du client (multipart,
// champ `photo`, JPEG/PNG/WebP, 5 Mo max — mêmes règles que les photos
// produits). Authentifié par le JWT client, PAS par le jeton admin.
// Réponse : { ok: true, photo_url, customer }.
authRouter.post('/auth/me/photo', requireAuth, rateLimit({ max: 30 }), (req, res) => {
  photoUpload.single('photo')(req, res, async (err) => {
    if (err) {
      const { status, body } = photoUploadError(err);
      return res.status(status).json(body);
    }
    if (!req.file) {
      return res.status(400).json({ ok: false, error: 'photo_required' });
    }
    if (!validateUploadedPhoto(req.file)) {
      return res.status(400).json({ ok: false, error: 'invalid_file_type' });
    }
    const result = await run(
      'UPDATE customers SET photo_key = $1 WHERE id = $2 RETURNING *',
      req.file.filename, req.customer.id,
    );
    await registerUploadedFile({
      imageKey: req.file.filename, ownerType: 'client',
      ownerId: req.customer.id, purpose: 'profile',
      visibility: 'public',
    });
    const customer = result.rows[0];
    return res.status(201).json({
      ok: true,
      photo_url: photoUrl(customer.photo_key),
      customer: publicCustomer(customer),
    });
  });
});

// DELETE /api/auth/me/photo — supprimer sa photo de profil
// (v31, refonte Mon compte) : photo_key remis à NULL et fichier
// supprimé du disque s'il est présent. Idempotent : sans photo,
// renvoie quand même le client à jour.
authRouter.delete(
  '/auth/me/photo',
  requireAuth,
  rateLimit({ max: 30 }),
  async (req, res) => {
    const previousKey = req.customer.photo_key || null;
    const result = await run(
      'UPDATE customers SET photo_key = NULL WHERE id = $1 RETURNING *',
      req.customer.id,
    );
    if (previousKey) deleteUploadedPhoto(previousKey);
    return res.json({
      ok: true,
      customer: publicCustomer(result.rows[0]),
    });
  },
);

// GET /api/auth/me/notification-preferences — préférences de
// notifications du client connecté (défauts si jamais réglées).
authRouter.get('/auth/me/notification-preferences', requireAuth, (req, res) => {
  return res.json({
    ok: true,
    preferences: normalizeNotificationPreferences(
      req.customer.notification_preferences,
    ),
  });
});

// PUT /api/auth/me/notification-preferences — régler ses
// préférences : { order_updates, promotions } booléens (partiel
// accepté, seul le champ envoyé change). Réponse : préférences
// complètes après mise à jour + client sérialisé.
authRouter.put(
  '/auth/me/notification-preferences',
  requireAuth,
  rateLimit({ max: 60 }),
  async (req, res) => {
    const { error, fields } = validateNotificationPreferencesInput(req.body);
    if (error) return res.status(400).json({ ok: false, error });
    const preferences = {
      ...normalizeNotificationPreferences(
        req.customer.notification_preferences,
      ),
      ...fields,
    };
    const result = await run(
      `UPDATE customers
       SET notification_preferences = $1::jsonb
       WHERE id = $2 RETURNING *`,
      JSON.stringify(preferences),
      req.customer.id,
    );
    return res.json({
      ok: true,
      preferences,
      customer: publicCustomer(result.rows[0]),
    });
  },
);

// POST /api/auth/change-password — changer son mot de passe (JWT
// client). Le mot de passe actuel doit être correct, sinon erreur
// générique ; le nouveau respecte la même longueur minimale qu'à
// l'inscription (12 caractères depuis l'auth v22).
authRouter.post('/auth/change-password', requireAuth, async (req, res) => {
  const currentPassword = String(req.body?.current_password || '');
  const newPassword = String(req.body?.new_password || '');
  const pwError = newPasswordError(newPassword, PASSWORD_MIN_LENGTH);
  if (pwError) {
    return res.status(400).json({ ok: false, error: pwError });
  }
  if (!req.customer.password_hash ||
      !(await verifyPassword(currentPassword, req.customer.password_hash))) {
    return res.status(400).json({ ok: false, error: 'current_password_invalid' });
  }
  const password_hash = await hashPassword(newPassword);
  // S02 : mot de passe canonique unique, sessions révoquées.
  const updated = await setCanonicalPassword(
    'client', req.customer.id, password_hash,
  );
  return res.json({ ok: true, token: signToken(updated) });
});

// POST /api/auth/logout — jeton JWT sans état : le client jette son jeton.
authRouter.post('/auth/logout', (req, res) => {
  return res.json({ ok: true });
});
