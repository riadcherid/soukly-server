// Espace Livreur — troisième espace de l'appli (Admin, Client, Livreur).
// Comptes livreurs créés par l'admin (nom d'utilisateur + mot de passe,
// haché bcrypt — pas de vérification par e-mail, l'admin les crée).
// Le livreur voit ses livraisons, démarre la livraison (envoi de sa
// position GPS), et confirme la remise avec le code de remise à 4
// chiffres du client (v0.7.14 — le code à 6 chiffres est
// l'identifiant de commande, il ne confirme plus) — ou, si le client
// n'est pas là, en déposant la commande devant la porte et en prenant
// une photo comme preuve (v0.7.3). Le livreur ne reçoit JAMAIS le
// code à 4 chiffres dans ses charges utiles : le client le lui donne
// à la remise.
// Le jeton JWT porte `courier_id` (les jetons clients portent
// `customer_id`) : un jeton client ne passe pas `requireCourier`.
import { Router } from 'express';
import fs from 'node:fs';
import jwt from 'jsonwebtoken';
import { all, get, run, transaction } from './db.js';
import { identityStatusForAccount } from './identity-sync.js';
import { JWT_SECRET, JWT_VERIFY_OPTIONS, hashPassword, verifyPassword, newPasswordError } from './security.js';
import {
  isClosedOrderStatus,
  isValidHandoverCode,
  loadOrderWithItems,
  orderError,
  publicCourierRequestOrder,
  recordCollection,
  recordOrderEvent,
  serializeOrdersWithItems,
  validateAmountCollected,
} from './orders.js';
import {
  photoUpload,
  photoUploadError,
  registerUploadedFile,
  validateUploadedPhoto,
} from './photos.js';
import { notifyTrackingLinkSms } from './notifications.js';
import {
  queueCourierRequestAccepted,
  queueDropoff,
  queueOrderStatus,
  queueReceiptEmail,
} from './outbox.js';
import {
  isLoginBlocked,
  recordLoginFailure,
  resetLoginFailures,
  sessionVersionMatches,
} from './verification.js';
import { createPersistentRateLimiter, rateLimit } from './rate-limit.js';
import {
  assertCourierCapacity,
  lockEligibleCourier,
} from './courier-assignment.js';

const JWT_EXPIRES_IN = '30d';
// 12 caractères minimum (auth v22) pour les nouvelles inscriptions.
export const PASSWORD_MIN_LENGTH = 12;

function normalizeUsername(username) {
  return String(username || '').trim().toLowerCase();
}

const USERNAME_REGEX = /^[a-z0-9._-]{3,30}$/;

export function publicCourier(row) {
  return {
    id: row.id,
    username: row.username || null,
    name: row.name || row.username,
    // Auth v22 : identité, statut d'approbation, double
    // vérification. Les anciens livreurs (créés par l'admin) sont
    // approuvés et vérifiés depuis la migration.
    first_name: row.first_name || null,
    last_name: row.last_name || null,
    email: row.email || null,
    phone: row.phone || null,
    vehicle_type: row.vehicle_type || null,
    // Propriété du véhicule (règle 2026-12-30), réglée par
    // l'admin seulement : 'personnel' (commission) ou
    // 'soukly' (à l'heure, pourboire seulement dans l'app).
    vehicle_ownership: row.vehicle_ownership || 'personnel',
    address: row.address || null,
    city: row.city || null,
    postal_code: row.postal_code || null,
    country: row.country || 'Canada',
    latitude: row.latitude == null ? null : Number(row.latitude),
    longitude: row.longitude == null ? null : Number(row.longitude),
    status: row.status || 'approuve',
    email_verified: Boolean(row.email_verified_at),
    phone_verified: Boolean(row.phone_verified_at),
    language: row.language || null,
    created_at: row.created_at,
  };
}

/// Jeton livreur : `role` + `sv` (version de session, auth v22).
/// Durée par défaut 30 jours ; la connexion v2 passe 1 jour sans
/// « se souvenir de moi ».
export function signCourierToken(courier, expiresIn = JWT_EXPIRES_IN) {
  return jwt.sign(
    {
      courier_id: courier.id,
      role: 'courier',
      sv: Number(courier.session_version ?? 0),
    },
    JWT_SECRET,
    { expiresIn },
  );
}

export async function requireCourier(req, res, next) {
  const header = req.headers.authorization || '';
  const token = header.startsWith('Bearer ') ? header.slice(7) : null;
  if (!token) {
    return res.status(401).json({ ok: false, error: 'auth_required' });
  }
  try {
    const payload = jwt.verify(token, JWT_SECRET, JWT_VERIFY_OPTIONS);
    if (payload.courier_id == null || (payload.role && payload.role !== 'courier')) {
      return res.status(401).json({ ok: false, error: 'auth_invalid' });
    }
    const courier = await get('SELECT * FROM couriers WHERE id = $1', payload.courier_id);
    if (!courier || !sessionVersionMatches(payload, courier)) {
      return res.status(401).json({ ok: false, error: 'auth_invalid' });
    }
    // Auth v22 : livraisons seulement si approuvé (les anciens
    // livreurs sont approuvés depuis la migration ; status absent
    // = ancien compte, traité comme approuvé).
    if (courier.status === 'suspendu') {
      return res.status(403).json({ ok: false, error: 'account_suspended' });
    }
    if (courier.status === 'en_attente') {
      return res.status(403).json({ ok: false, error: 'courier_pending_approval' });
    }
    if (courier.status === 'refuse') {
      return res.status(403).json({ ok: false, error: 'courier_refused' });
    }
    const identityStatus = await identityStatusForAccount(courier);
    if (identityStatus === 'suspended' || identityStatus === 'deleted') {
      return res.status(403).json({ ok: false, error: 'account_suspended' });
    }
    req.courier = courier;
    return next();
  } catch {
    return res.status(401).json({ ok: false, error: 'auth_invalid' });
  }
}

/// Charge une commande assignée à ce livreur (null si inexistante ou
/// assignée à un autre livreur — même erreur dans les deux cas, on ne
/// révèle pas les livraisons des autres).
async function loadAssignedOrder(orderId, courierId) {
  const order = await get('SELECT * FROM orders WHERE id = $1', orderId);
  if (!order || order.courier_id !== courierId) return null;
  return order;
}

/// Garde métier livreur (S03) : double vérification pour les
/// livraisons/demandes/actions. Les anciens livreurs créés par
/// l'admin sont vérifiés d'office (migration/admin).
export function requireCourierBusiness(req, res, next) {
  const c = req.courier;
  if (!c?.email_verified_at || !c?.phone_verified_at) {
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

export const courierRouter = Router();

// Audit : le code de remise n'a que 4 chiffres — borner les essais
// faux (10 / 15 min par livreur + commande) pour empêcher le
// balayage des 9 000 combinaisons.
const handoverAttempts = createPersistentRateLimiter({
  windowMs: 15 * 60 * 1000, max: 10, name: 'handover-code',
});

// POST /api/courier/login — connexion livreur (nom d'utilisateur +
// mot de passe). Pas de code e-mail : les comptes sont créés par
// l'admin. Erreur générique dans tous les cas (on ne révèle jamais si
// c'est l'identifiant ou le mot de passe qui est faux).
courierRouter.post('/courier/login', rateLimit({ max: 30 }), async (req, res) => {
  const username = normalizeUsername(req.body?.username);
  const password = String(req.body?.password || '');
  const blockKey = `courier:${username}`;
  if (await isLoginBlocked(blockKey)) {
    return res.status(429).json({ ok: false, error: 'too_many_attempts' });
  }
  const courier = await get(
    'SELECT * FROM couriers WHERE username = $1',
    username,
  );
  if (!courier || !(await verifyPassword(password, courier.password_hash))) {
    await recordLoginFailure(blockKey);
    return res.status(401).json({ ok: false, error: 'invalid_credentials' });
  }
  await resetLoginFailures(blockKey);
  if (courier.status === 'suspendu') {
    return res.status(403).json({ ok: false, error: 'account_suspended' });
  }
  if (courier.status === 'en_attente') {
    return res.status(403).json({ ok: false, error: 'courier_pending_approval' });
  }
  if (courier.status === 'refuse') {
    return res.status(403).json({ ok: false, error: 'courier_refused' });
  }
  return res.json({
    ok: true,
    token: signCourierToken(courier),
    courier: publicCourier(courier),
  });
});

courierRouter.get('/courier/me', requireCourier, (req, res) => {
  return res.json({ ok: true, courier: publicCourier(req.courier) });
});

// GET /api/courier/deliveries — livraisons assignées à ce livreur,
// en cours (pas terminées ni annulées). La cueillette sur place n'y
// figure pas : seules les livraisons ont un livreur.
courierRouter.get('/courier/deliveries', requireCourier, requireCourierBusiness, async (req, res) => {
  const rows = await all(
    `SELECT o.*, COALESCE(c.name, c.username) AS customer_name,
            COALESCE(c.email, c.google_email) AS customer_email,
            cr.username AS courier_name, m.name AS merchant_name
     FROM orders o
     LEFT JOIN customers c ON c.id = o.customer_id
     LEFT JOIN couriers cr ON cr.id = o.courier_id
     LEFT JOIN merchants m ON m.id = o.merchant_id
     WHERE o.courier_id = $1
       AND o.status NOT IN ('terminee', 'annulee') ORDER BY o.id`,
    req.courier.id,
  );
  // Sans code de remise ni commission (défauts du sérialiseur).
  const orders = await serializeOrdersWithItems(rows, { includeCourierPay: true });
  return res.json({ ok: true, orders });
});

// GET /api/courier/requests — demandes de livreur ouvertes des
// commerces (v29) : commandes de livraison acceptées/en
// préparation/prêtes, demande posée, aucun livreur assigné. Sans
// code de remise ni commission (défauts du sérialiseur). Une
// demande acceptée par un autre livreur disparaît de la liste.
courierRouter.get('/courier/requests', requireCourier, requireCourierBusiness, async (req, res) => {
  const rows = await all(
    `SELECT o.*, COALESCE(c.name, c.username) AS customer_name,
            cr.username AS courier_name, m.name AS merchant_name
     FROM orders o
     LEFT JOIN customers c ON c.id = o.customer_id
     LEFT JOIN couriers cr ON cr.id = o.courier_id
     LEFT JOIN merchants m ON m.id = o.merchant_id
     WHERE o.courier_requested_at IS NOT NULL
       AND o.courier_id IS NULL
       AND o.mode = 'livraison'
       AND o.status IN ('en_preparation', 'prete')
     ORDER BY o.courier_requested_at, o.id`,
  );
  // S04 : DTO minimal sans données personnelles avant acceptation.
  const orders = rows.map((row) =>
    publicCourierRequestOrder(row, req.courier.vehicle_ownership));
  return res.json({ ok: true, orders });
});

// POST /api/courier/requests/{id}/accept — accepter une demande
// de livreur : le PREMIER livreur qui accepte est assigné.
// LIV-01/B02 : transaction unique — verrou livreur, plafond
// (4 absolu finance v1.0, ou max du mode Smart Batching si
// activé) recompté sous verrou, assignation conditionnelle,
// journal financier de la garantie et événement, ensemble ou
// rien. Aucune erreur avalée : si le journal échoue,
// l'assignation est annulée (rollback) et l'erreur remonte.
// Deux acceptations concurrentes (même livreur sur deux
// demandes, ou deux livreurs sur la même) : une gagne, l'autre
// 409 (request_closed ou batching_max_orders).
courierRouter.post(
  '/courier/requests/:id/accept',
  requireCourier,
  requireCourierBusiness,
  async (req, res) => {
    const id = Number(req.params.id);
    if (!Number.isInteger(id) || id <= 0) {
      return res.status(404).json({ ok: false, error: 'order_not_found' });
    }
    // FIN-LIV-02-R1 : l'app renvoie le type de véhicule et le
    // montant affichés au livreur (GET /courier/requests). Sans
    // ces champs, aucune assignation aveugle : l'app doit
    // rafraîchir la liste et confirmer le montant vu.
    const expectedOwnership =
      String(req.body?.expected_vehicle_ownership || '');
    const expectedGuaranteed = req.body?.expected_guaranteed_cents;
    if (!['personnel', 'soukly'].includes(expectedOwnership) ||
        !Number.isInteger(expectedGuaranteed) ||
        expectedGuaranteed < 0) {
      return res.status(400).json({
        ok: false, error: 'expected_vehicle_ownership_required',
      });
    }
    const batching = await import('./batching.js');
    const can = await batching.courierCanAcceptMore(req.courier.id);
    if (!can.ok) {
      return res.status(409).json({ ok: false, error: can.error, mode: can.mode });
    }
    const maxOrders = Math.min(4, can.max_orders ?? 4);
    const finance = await import('./finance-core.js');
    const now = new Date().toISOString();
    try {
      await transaction(async (db) => {
        // LIV-OFFER-02 : verrou + éligibilité dure + plafond
        // (actives + offres proposées) sous verrou, comme tous
        // les chemins d'attribution.
        const lockedCourier = await lockEligibleCourier(db, req.courier.id);
        // FIN-LIV-02-R1 : revérification sous verrou, cohérente
        // avec FIN-LIV-02 (batching) — si le type de véhicule
        // (ou le montant qui en découle) a changé depuis
        // l'affichage, refus propre 409, aucune assignation ni
        // dû ; l'app rafraîchit et le livreur reconfirme le
        // nouveau montant.
        const currentOwnership =
          lockedCourier.vehicle_ownership || 'personnel';
        if (currentOwnership !== expectedOwnership) {
          throw orderError(409, 'request_vehicle_ownership_changed');
        }
        const shownOrder = await db.get(
          'SELECT * FROM orders WHERE id = $1 FOR UPDATE', id);
        if (shownOrder && shownOrder.courier_id == null &&
            shownOrder.courier_requested_at) {
          const pay = finance.courierPayBreakdown(
            shownOrder, undefined, currentOwnership);
          if (pay.guaranteed_cents !== expectedGuaranteed) {
            throw orderError(
              409, 'request_vehicle_ownership_changed');
          }
        }
        await assertCourierCapacity(db, req.courier.id, {
          maxOrders, nowIso: now,
        });
        const result = await db.run(
          `UPDATE orders SET courier_id = $1, updated_at = $2,
             courier_vehicle_ownership = $4
           WHERE id = $3
             AND courier_id IS NULL
             AND courier_requested_at IS NOT NULL
             AND mode = 'livraison'
             AND status IN ('en_preparation', 'prete')
           RETURNING *`,
          req.courier.id, now, id,
          lockedCourier.vehicle_ownership || 'personnel',
        );
        if (result.rows.length === 0) {
          const order = await db.get(
            'SELECT courier_requested_at FROM orders WHERE id = $1', id);
          if (!order || !order.courier_requested_at) {
            throw orderError(404, 'request_not_found');
          }
          throw orderError(409, 'request_closed');
        }
        // Garantie livreur au journal financier, même transaction.
        await finance.recordCourierAssignment(
          db, result.rows[0], req.courier.id,
          lockedCourier.vehicle_ownership);
        await recordOrderEvent(db, {
          orderId: id, eventType: 'courier_assignment',
          fromStatus: result.rows[0].status,
          toStatus: result.rows[0].status,
          actorType: 'courier', actorId: req.courier.id,
          metadata: { via: 'request_accept' },
        });
        // NOTIF-02 : notification dans la même transaction.
        await queueCourierRequestAccepted(
          db, result.rows[0],
          req.courier.name || req.courier.username);
      });
    } catch (err) {
      if (err.status) {
        return res.status(err.status).json({ ok: false, error: err.code });
      }
      throw err;
    }
    const full = await loadOrderWithItems(id, { includeCourierPay: true });
    // Lien de suivi partagé manuellement par le commerce ; envoi
    // SMS = phase SMS en dernier, hook sans envoi pour l'instant.
    notifyTrackingLinkSms(full).catch(() => {});
    return res.json({ ok: true, order: full });
  },
);

// POST /api/courier/deliveries/{id}/start — démarrer le trajet :
// la commande passe en « en_livraison », étape
// « en_route_commerce » (LIV-TRIP-03), et l'envoi de la position
// GPS peut commencer. Départ autorisé depuis « en_preparation »
// ou « prete ». Ne pose JAMAIS picked_up_at.
courierRouter.post('/courier/deliveries/:id/start', requireCourier, requireCourierBusiness, async (req, res) => {
  const id = Number(req.params.id);
  const order = await loadAssignedOrder(id, req.courier.id);
  if (!order) return res.status(404).json({ ok: false, error: 'order_not_found' });
  if (order.mode !== 'livraison') {
    return res.status(409).json({ ok: false, error: 'not_a_delivery' });
  }
  if (order.status === 'en_livraison') {
    return res.json({ ok: true, order: await loadOrderWithItems(id, { includeCourierPay: true }) });
  }
  if (order.status !== 'en_preparation' && order.status !== 'prete') {
    return res.status(409).json({ ok: false, error: 'order_not_ready' });
  }
  // B02 : transition conditionnelle atomique (statut +
  // assignation + mode) — concurrente d'une annulation, d'une
  // clôture ou d'un changement de livreur, une seule gagne.
  const started = await transaction(async (db) => {
    const result = await db.run(
      // LIV-TRIP-03 : démarrer = en route vers le commerce,
      // même depuis « prete » (le livreur peut être seulement en
      // chemin). picked_up_at n'est posé qu'au ramassage réel
      // confirmé (POST /picked-up) ; étape distincte suivie par
      // courier_trip_stage.
      `UPDATE orders SET status = 'en_livraison', updated_at = $1,
         courier_trip_stage = 'en_route_commerce'
       WHERE id = $2 AND courier_id = $3 AND mode = 'livraison'
         AND status IN ('en_preparation', 'prete')
       RETURNING *`,
      new Date().toISOString(), id, req.courier.id,
    );
    if (result.rows.length === 0) return null;
    await recordOrderEvent(db, {
      orderId: id, eventType: 'status_transition',
      fromStatus: order.status, toStatus: 'en_livraison',
      actorType: 'courier', actorId: req.courier.id,
    });
    // NOTIF-02 : « livreur en route » dans la même transaction.
    await queueOrderStatus(db, result.rows[0], 'en_livraison');
    return result.rows[0];
  });
  if (!started) {
    const fresh = await loadAssignedOrder(id, req.courier.id);
    if (!fresh) return res.status(404).json({ ok: false, error: 'order_not_found' });
    if (fresh.status === 'en_livraison') {
      return res.json({ ok: true, order: await loadOrderWithItems(id, { includeCourierPay: true }) });
    }
    return res.status(409).json({
      ok: false,
      error: isClosedOrderStatus(fresh.status) ? 'order_closed' : 'order_not_ready',
    });
  }
  const full = await loadOrderWithItems(id, { includeCourierPay: true });
  return res.json({ ok: true, order: full });
});

// POST /api/courier/deliveries/{id}/picked-up — ramassage réel
// confirmé par le livreur (LIV-01) : pose picked_up_at une
// seule fois, seulement en livraison et assigné à lui.
// Idempotent si déjà posé. Étape -> « ramassage_confirme » ;
// POST /depart passe ensuite à « en_livraison » (vers le client).
courierRouter.post('/courier/deliveries/:id/picked-up', requireCourier, requireCourierBusiness, async (req, res) => {
  const id = Number(req.params.id);
  const now = new Date().toISOString();
  const updated = await transaction(async (db) => {
    const result = await db.run(
      `UPDATE orders SET picked_up_at = $1, updated_at = $1,
         courier_trip_stage = 'ramassage_confirme'
       WHERE id = $2 AND courier_id = $3 AND status = 'en_livraison'
         AND picked_up_at IS NULL
       RETURNING *`,
      now, id, req.courier.id,
    );
    if (result.rows.length === 0) return null;
    await recordOrderEvent(db, {
      orderId: id, eventType: 'picked_up',
      fromStatus: 'en_livraison', toStatus: 'en_livraison',
      actorType: 'courier', actorId: req.courier.id,
    });
    return result.rows[0];
  });
  if (!updated) {
    const order = await loadAssignedOrder(id, req.courier.id);
    if (!order) return res.status(404).json({ ok: false, error: 'order_not_found' });
    if (order.status === 'en_livraison' && order.picked_up_at) {
      return res.json({ ok: true, order: await loadOrderWithItems(id, { includeCourierPay: true }) });
    }
    return res.status(409).json({
      ok: false,
      error: isClosedOrderStatus(order.status)
        ? 'order_closed' : 'order_not_in_delivery',
    });
  }
  return res.json({ ok: true, order: await loadOrderWithItems(id, { includeCourierPay: true }) });
});

// POST /api/courier/deliveries/{id}/depart — quitter le commerce
// vers le client (LIV-TRIP-03) : exige le ramassage confirmé,
// étape « ramassage_confirme » -> « en_livraison ». Idempotent.
courierRouter.post('/courier/deliveries/:id/depart', requireCourier, requireCourierBusiness, async (req, res) => {
  const id = Number(req.params.id);
  const now = new Date().toISOString();
  const updated = await transaction(async (db) => {
    const result = await db.run(
      `UPDATE orders SET courier_trip_stage = 'en_livraison',
         updated_at = $1
       WHERE id = $2 AND courier_id = $3 AND status = 'en_livraison'
         AND picked_up_at IS NOT NULL
         AND courier_trip_stage = 'ramassage_confirme'
       RETURNING *`,
      now, id, req.courier.id,
    );
    if (result.rows.length === 0) return null;
    await recordOrderEvent(db, {
      orderId: id, eventType: 'departed_to_customer',
      fromStatus: 'en_livraison', toStatus: 'en_livraison',
      actorType: 'courier', actorId: req.courier.id,
    });
    return result.rows[0];
  });
  if (!updated) {
    const order = await loadAssignedOrder(id, req.courier.id);
    if (!order) return res.status(404).json({ ok: false, error: 'order_not_found' });
    if (order.status === 'en_livraison' && order.picked_up_at &&
        order.courier_trip_stage === 'en_livraison') {
      return res.json({ ok: true, order: await loadOrderWithItems(id, { includeCourierPay: true }) });
    }
    return res.status(409).json({
      ok: false,
      error: isClosedOrderStatus(order.status)
        ? 'order_closed'
        : (!order.picked_up_at ? 'pickup_not_confirmed'
          : 'order_not_in_delivery'),
    });
  }
  return res.json({ ok: true, order: await loadOrderWithItems(id, { includeCourierPay: true }) });
});

// POST /api/courier/deliveries/{id}/position — envoyer sa position
// GPS (lat/lng) pendant une livraison en cours seulement. Une seule
// ligne par commande, mise à jour à chaque envoi : le client ne voit
// que la dernière position connue.
courierRouter.post('/courier/deliveries/:id/position', requireCourier, requireCourierBusiness, async (req, res) => {
  const id = Number(req.params.id);
  const lat = Number(req.body?.lat);
  const lng = Number(req.body?.lng);
  if (!Number.isFinite(lat) || lat < -90 || lat > 90 ||
      !Number.isFinite(lng) || lng < -180 || lng > 180) {
    return res.status(400).json({ ok: false, error: 'position_invalid' });
  }
  const order = await loadAssignedOrder(id, req.courier.id);
  if (!order) return res.status(404).json({ ok: false, error: 'order_not_found' });
  if (order.status !== 'en_livraison') {
    return res.status(409).json({ ok: false, error: 'order_not_in_delivery' });
  }
  const now = new Date().toISOString();
  // B02 : insertion conditionnée à l'état réel (en_livraison,
  // assigné à ce livreur) — pas de position sur commande close
  // ou réassignée entre la lecture et l'écriture.
  const positioned = await run(
    `INSERT INTO courier_positions (order_id, courier_id, lat, lng, updated_at)
     SELECT $1, $2, $3, $4, $5 FROM orders
      WHERE id = $1 AND courier_id = $2 AND status = 'en_livraison'
     ON CONFLICT (order_id) DO UPDATE
     SET courier_id = EXCLUDED.courier_id, lat = EXCLUDED.lat,
         lng = EXCLUDED.lng, updated_at = EXCLUDED.updated_at
     RETURNING order_id`,
    id, req.courier.id, lat, lng, now,
  );
  if (positioned.rows.length === 0) {
    return res.status(409).json({ ok: false, error: 'order_not_in_delivery' });
  }
  // Smart Batching : position vivante du livreur + itinéraire/ETA
  // de ses commandes actives recalculés (jamais bloquant).
  import('./batching.js')
    .then((m) => m.recordLivePosition(req.courier.id, lat, lng))
    .catch(() => {});
  return res.json({ ok: true, position: { lat, lng, updated_at: now } });
});

/// LIV-TRIP-02 (décision Riad 2026-12-28 : « Dépôt interdit si
/// paiement dû ») : reste dû à la livraison après encaissements
/// déjà journalisés + montant déclaré maintenant. 0 = rien dû
/// (payé/enregistré), >0 = dépôt interdit, sans exception.
export function dropoffPaymentDueCents(order, declaredCents = null) {
  const due = order.final_total_cents ?? order.total_cents ?? 0;
  const collected = (order.amount_collected_cents || 0) +
    Math.max(0, declaredCents || 0);
  return Math.max(0, due - collected);
}

// Terminer une livraison : la commande passe en « terminee » (le
// total final est fixé), le partage de position s'arrête et le reçu
// part par e-mail (une seule fois). Commun à la confirmation par code
// et à la confirmation par photo de dépôt (v0.7.3).
// Notifications push : remise par code → le client (« Commande
// livrée ») ; dépôt avec photo → le client ET l'admin (v0.7.4).
async function finalizeDelivery(order, {
  viaDropoff = false, courierId = null, amountCollectedCents = null,
  dropoffAuthorized = false,
} = {}) {
  const now = new Date().toISOString();
  const finalTotal = order.final_total_cents ?? order.total_cents;
  // B02 : clôture conditionnelle (statut + assignation) dans une
  // transaction avec l'encaissement déclaré et l'événement.
  // Sans montant déclaré, payment_status reste 'pending' :
  // livrée ≠ payée. Déjà terminée par une requête concurrente =
  // idempotent ; annulée entre-temps = 409.
  const outcome = await transaction(async (db) => {
    // LIV-TRIP-02-R2 : relecture FOR UPDATE et revalidation
    // complète DANS la transaction — une révocation de consigne
    // ou un encaissement concurrent ne peut plus être perdu
    // entre les gardes de la route et la clôture.
    const fresh = await db.get(
      'SELECT * FROM orders WHERE id = $1 FOR UPDATE', order.id);
    if (!fresh) throw orderError(404, 'order_not_found');
    if (viaDropoff) {
      const guard = (status, code, extra = {}) => {
        throw Object.assign(orderError(status, code), extra);
      };
      if (fresh.status !== 'en_livraison' ||
          (courierId != null && fresh.courier_id !== courierId)) {
        guard(409, 'order_not_in_delivery');
      }
      if (!fresh.dropoff_photo_key) {
        guard(400, 'dropoff_photo_required');
      }
      if (!fresh.picked_up_at) guard(409, 'pickup_not_confirmed');
      if (fresh.dropoff_customer_authorized !== true) {
        guard(409, 'dropoff_not_authorized', {
          message: 'Dépôt refusé : le client n’a pas enregistré ' +
            'de consigne autorisant le dépôt devant la porte. ' +
            'Remettez la commande en main propre avec le code, ' +
            'ou créez un incident SAV.',
          incident_available: true,
        });
      }
      const dueCents = dropoffPaymentDueCents(
        fresh, amountCollectedCents);
      if (dueCents > 0) {
        guard(409, 'dropoff_payment_due', {
          amount_due_cents: dueCents,
          message: 'Dépôt interdit : un paiement est encore dû ' +
            'à la livraison. Remettez la commande en main propre ' +
            'contre paiement, ou rapportez-la et créez un ' +
            'incident SAV.',
          incident_available: true,
        });
      }
    }
    const updated = await db.run(
      `UPDATE orders SET status = 'terminee', final_total_cents = $1,
         updated_at = $2
       WHERE id = $3 AND status = 'en_livraison'
         AND courier_id IS NOT DISTINCT FROM $4
       RETURNING *`,
      fresh.final_total_cents ?? fresh.total_cents, now, order.id,
      courierId ?? fresh.courier_id ?? null,
    );
    if (updated.rows.length === 0) return { transitioned: false };
    if (amountCollectedCents > 0) {
      await recordCollection(db, updated.rows[0], {
        amountCents: amountCollectedCents,
        collectedBy: `courier:${courierId ?? order.courier_id}`,
      });
    }
    await db.run('DELETE FROM courier_positions WHERE order_id = $1', order.id);
    await recordOrderEvent(db, {
      orderId: order.id, eventType: 'status_transition',
      fromStatus: 'en_livraison', toStatus: 'terminee',
      actorType: 'courier', actorId: courierId ?? order.courier_id,
      metadata: { via_dropoff: viaDropoff, dropoff_authorized: dropoffAuthorized },
    });
    // NOTIF-02 : reçu + notification de fin, même transaction
    // que la clôture — un crash après commit ne perd ni l'un ni
    // l'autre.
    if (!updated.rows[0].receipt_email_sent_at) {
      await queueReceiptEmail(db, order.id);
    }
    if (viaDropoff) {
      await queueDropoff(db, updated.rows[0]);
    } else {
      await queueOrderStatus(db, updated.rows[0], 'terminee');
    }
    return { transitioned: true };
  });
  if (!outcome.transitioned) {
    const fresh = await get('SELECT * FROM orders WHERE id = $1', order.id);
    if (fresh?.status === 'terminee' &&
        (courierId == null || fresh.courier_id === courierId)) {
      return loadOrderWithItems(order.id, { includeCourierPay: true });
    }
    throw orderError(409, isClosedOrderStatus(fresh?.status)
      ? 'order_closed' : 'transition_invalid');
  }
  return loadOrderWithItems(order.id, { includeCourierPay: true });
}

// POST /api/courier/deliveries/{id}/confirm — confirmer la remise
// avec le code de remise à 4 chiffres du client (v0.7.14) : la
// commande passe en « terminee » (le reçu part par e-mail comme
// quand l'admin termine une commande) et le partage de position
// s'arrête (ligne supprimée). Le code à 6 chiffres est l'identifiant
// de commande : il ne confirme PLUS la remise (un code à 6 chiffres
// est refusé ici). Le livreur ne reçoit jamais le code à 4 chiffres
// dans ses charges utiles : c'est le client qui le lui donne à la
// remise, de vive voix.
courierRouter.post('/courier/deliveries/:id/confirm', requireCourier, requireCourierBusiness, async (req, res) => {
  const id = Number(req.params.id);
  const code = String(req.body?.handover_code || '').trim();
  if (!isValidHandoverCode(code)) {
    return res.status(400).json({ ok: false, error: 'handover_code_invalid' });
  }
  const order = await loadAssignedOrder(id, req.courier.id);
  if (!order) return res.status(404).json({ ok: false, error: 'order_not_found' });
  if (order.status !== 'en_livraison') {
    return res.status(409).json({ ok: false, error: 'order_not_in_delivery' });
  }
  // LIV-TRIP-03 : pas de remise avant ramassage réel confirmé.
  if (!order.picked_up_at) {
    return res.status(409).json({ ok: false, error: 'pickup_not_confirmed' });
  }
  if (code !== order.handover_code) {
    const attempt = await handoverAttempts.check(`${req.courier.id}:${id}`);
    if (!attempt.allowed) {
      return res.status(429).json({
        ok: false,
        error: 'too_many_attempts',
        retry_after_seconds: attempt.retry_after_seconds,
      });
    }
    return res.status(403).json({ ok: false, error: 'handover_code_invalid' });
  }
  const collected = validateAmountCollected(req.body);
  if (collected.error) {
    return res.status(400).json({ ok: false, error: collected.error });
  }
  await handoverAttempts.reset(`${req.courier.id}:${id}`);
  try {
    const finished = await finalizeDelivery(order, {
      courierId: req.courier.id,
      amountCollectedCents: collected.amount_collected_cents,
    });
    return res.json({ ok: true, order: finished });
  } catch (err) {
    if (err.status) {
      return res.status(err.status).json({ ok: false, error: err.code });
    }
    throw err;
  }
});

// POST /api/courier/deliveries/{id}/dropoff-photo — envoyer la photo
// de dépôt (multipart, champ `photo`, JPEG/PNG/WebP, 5 Mo max, même
// mécanisme que les photos produits). Livraison en cours seulement.
// La photo est enregistrée sur la commande (dropoff_photo_key) :
// elle sert de preuve si le client ne donne pas son code, et elle
// est visible par l'admin et par le client. L'envoi seul ne termine
// pas la livraison : il faut ensuite appeler /confirm-dropoff.
courierRouter.post('/courier/deliveries/:id/dropoff-photo', requireCourier, requireCourierBusiness, rateLimit({ max: 60 }), (req, res) => {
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
    const id = Number(req.params.id);
    const order = await loadAssignedOrder(id, req.courier.id);
    if (!order || order.status !== 'en_livraison') {
      // Photo déjà enregistrée sur le disque mais commande invalide :
      // on la supprime pour ne pas laisser de fichier orphelin.
      fs.unlink(req.file.path, () => {});
      if (!order) return res.status(404).json({ ok: false, error: 'order_not_found' });
      return res.status(409).json({ ok: false, error: 'order_not_in_delivery' });
    }
    const photoSaved = await run(
      `UPDATE orders SET dropoff_photo_key = $1, updated_at = $2
       WHERE id = $3 AND courier_id = $4 AND status = 'en_livraison'
       RETURNING id`,
      req.file.filename, new Date().toISOString(), id, req.courier.id,
    );
    if (photoSaved.rows.length === 0) {
      fs.unlink(req.file.path, () => {});
      return res.status(409).json({ ok: false, error: 'order_not_in_delivery' });
    }
    await registerUploadedFile({
      imageKey: req.file.filename, ownerType: 'courier',
      ownerId: req.courier.id, purpose: 'dropoff_proof',
      orderId: id, visibility: 'private',
    });
    return res.status(201).json({ ok: true, order: await loadOrderWithItems(id, { includeCourierPay: true }) });
  });
});

// POST /api/courier/deliveries/{id}/confirm-dropoff — confirmer la
// remise avec la photo de dépôt, sans le code du client. Quand le
// livreur arrive et que le client n'est pas là (ou ne donne pas son
// code), il dépose la commande devant la porte, prend une photo comme
// preuve et part tout de suite — aucune attente. Il faut une photo
// envoyée. La commande passe en « terminee » comme pour la
// confirmation par code (total final fixé, position arrêtée, reçu
// e-mail envoyé).
courierRouter.post('/courier/deliveries/:id/confirm-dropoff', requireCourier, requireCourierBusiness, async (req, res) => {
  const id = Number(req.params.id);
  const order = await loadAssignedOrder(id, req.courier.id);
  if (!order) return res.status(404).json({ ok: false, error: 'order_not_found' });
  if (order.status !== 'en_livraison') {
    return res.status(409).json({ ok: false, error: 'order_not_in_delivery' });
  }
  if (!order.dropoff_photo_key) {
    return res.status(400).json({ ok: false, error: 'dropoff_photo_required' });
  }
  const collected = validateAmountCollected(req.body);
  if (collected.error) {
    return res.status(400).json({ ok: false, error: collected.error });
  }
  // LIV-TRIP-03 : pas de dépôt avant ramassage réel confirmé.
  if (!order.picked_up_at) {
    return res.status(409).json({ ok: false, error: 'pickup_not_confirmed' });
  }
  // LIV-TRIP-02 résiduel : seule la consigne CLIENT enregistrée
  // (checkout ou modification authentifiée) autorise le dépôt.
  // La déclaration dropoff_authorized du livreur est ignorée :
  // elle ne crée jamais l'autorisation.
  if (order.dropoff_customer_authorized !== true) {
    return res.status(409).json({
      ok: false,
      error: 'dropoff_not_authorized',
      message: 'Dépôt refusé : le client n’a pas enregistré de ' +
        'consigne autorisant le dépôt devant la porte. Remettez ' +
        'la commande en main propre avec le code, ou créez un ' +
        'incident SAV.',
      incident_available: true,
    });
  }
  // LIV-TRIP-02 — décision de Riad (2026-12-28) : « Dépôt
  // interdit si paiement dû ». Aucune exception support : tant
  // qu'il reste un montant à encaisser à la livraison, le dépôt
  // est bloqué ; retour de la commande / incident SAV. Jamais
  // de « payé » fictif.
  const dueCents = dropoffPaymentDueCents(
    order, collected.amount_collected_cents);
  if (dueCents > 0) {
    return res.status(409).json({
      ok: false,
      error: 'dropoff_payment_due',
      amount_due_cents: dueCents,
      message: 'Dépôt interdit : un paiement est encore dû à la ' +
        'livraison. Remettez la commande en main propre contre ' +
        'paiement, ou rapportez-la et créez un incident SAV.',
      incident_available: true,
    });
  }
  try {
    const finished = await finalizeDelivery(order, {
      viaDropoff: true, courierId: req.courier.id,
      amountCollectedCents: collected.amount_collected_cents,
      dropoffAuthorized: order.dropoff_customer_authorized === true,
    });
    return res.json({ ok: true, order: finished });
  } catch (err) {
    if (err.status) {
      return res.status(err.status).json({
        ok: false, error: err.code,
        ...(err.message && err.message !== err.code
          ? { message: err.message } : {}),
        ...(err.amount_due_cents != null
          ? { amount_due_cents: err.amount_due_cents } : {}),
        ...(err.incident_available
          ? { incident_available: true } : {}),
      });
    }
    throw err;
  }
});

// POST /api/courier/deliveries/{id}/incident — incident SAV
// livreur (LIV-TRIP-02 : dépôt bloqué paiement dû, client
// absent, retour de commande…). Ticket support lié à SA
// commande assignée, dédupliqué tant qu'un ticket ouvert du
// même livreur existe pour cette commande. Aucune action
// financière : le SAV décide, jamais d'exception de dépôt.
courierRouter.post('/courier/deliveries/:id/incident', requireCourier, requireCourierBusiness, rateLimit({ max: 30 }), async (req, res) => {
  const id = Number(req.params.id);
  const order = await loadAssignedOrder(id, req.courier.id);
  if (!order) return res.status(404).json({ ok: false, error: 'order_not_found' });
  if (isClosedOrderStatus(order.status)) {
    return res.status(409).json({ ok: false, error: 'order_closed' });
  }
  const message = String(req.body?.message || '').trim().slice(0, 2000);
  const dueCents = dropoffPaymentDueCents(order);
  const subject = 'Incident livraison — commande ' + id;
  const body = message.length >= 10 ? message
    : 'Incident signalé par le livreur pendant la livraison' +
      (dueCents > 0
        ? ' : paiement encore dû à la livraison, dépôt interdit ' +
          '(décision Soukly), retour/incident SAV demandé.'
        : '.');
  const now = new Date().toISOString();
  const ticket = await transaction(async (db) => {
    await db.get('SELECT id FROM orders WHERE id = $1 FOR UPDATE', id);
    const existing = await db.get(
      `SELECT * FROM support_tickets
        WHERE order_id = $1 AND courier_id = $2
          AND status IN ('open', 'in_progress')
        ORDER BY id LIMIT 1`,
      id, req.courier.id,
    );
    if (existing) return { row: existing, created: false };
    const inserted = await db.run(
      `INSERT INTO support_tickets
         (customer_id, courier_id, order_id, category, subject,
          message, status, created_at, updated_at)
       VALUES ($1, $2, $3, 'livraison', $4, $5, 'open', $6, $6)
       RETURNING *`,
      order.customer_id ?? null, req.courier.id, id, subject, body, now,
    );
    await recordOrderEvent(db, {
      orderId: id, eventType: 'courier_incident',
      fromStatus: order.status, toStatus: order.status,
      actorType: 'courier', actorId: req.courier.id,
      metadata: { ticket_id: inserted.rows[0].id },
    });
    return { row: inserted.rows[0], created: true };
  });
  return res.status(ticket.created ? 201 : 200).json({
    ok: true,
    incident: {
      id: ticket.row.id,
      order_id: ticket.row.order_id,
      category: ticket.row.category,
      subject: ticket.row.subject,
      status: ticket.row.status,
      created_at: ticket.row.created_at,
    },
  });
});
