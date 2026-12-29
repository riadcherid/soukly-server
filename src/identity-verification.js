// Vérification d'identité par pièce (décision Riad 2026-12-28) :
// le paiement comptant et le débit à la livraison sont réservés aux clients
// vérifiés (passeport ou permis de conduire) ; le débit Interac
// sont aussi réservés aux vérifiés. Garde serveur dans
// orders.js/prepareCheckout (devis + checkout).
//
// Minimisation stricte (Loi 25) :
// - consentement explicite obligatoire, finalité = accès au
//   paiement à la livraison (comptant et débit) ;
// - aucun numéro de pièce extrait ni stocké, en clair ou non ;
// - image privée (uploaded_files visibility=private, URL signée
//   10 minutes pour l'admin), jamais publique, jamais dans les
//   logs (aucun log de ce module ne contient l'image ni son nom
//   au-delà de la clé technique dans la table de métadonnées) ;
// - image SUPPRIMÉE du disque et des métadonnées dès la décision
//   (approbation ou refus) ou le retrait par le client ;
// - ne subsistent que statut, type de pièce, dates, admin ayant
//   décidé et motif de refus ;
// - journal d'audit admin sans PII (id client, décision, type).
//
// ID-PRIV-01 fail-closed : upload de pièces DÉSACTIVÉ par
// défaut (stockage médias Render éphémère, B04). Activé
// seulement par IDENTITY_DOCS_ENABLED=1 explicite, une fois le
// stockage persistant sécurisé en place. La vérification
// manuelle admin reste possible (ex. compte de Riad).
import { Router } from 'express';
import fs from 'node:fs';
import path from 'node:path';
import { get, all, run, transaction } from './db.js';
import { requireAuth } from './auth.js';
import { logAdminEvent, requireAdmin } from './admin.js';
import {
  UPLOAD_DIR,
  photoUpload,
  photoUploadError,
  deleteSensitiveUploadedFile,
  privatePhotoUrl,
  registerUploadedFile,
  retryPendingSensitiveDeletions,
  markSensitiveDeletionPending,
  pendingSensitiveDeletionAlerts,
  validateUploadedPhoto,
} from './photos.js';
import { rateLimit } from './rate-limit.js';

export const IDENTITY_DOCUMENT_TYPES = ['passport', 'driver_license'];
const ADMIN_IMAGE_TTL_MS = 10 * 60 * 1000;

export function identityDocsEnabled() {
  return process.env.IDENTITY_DOCS_ENABLED === '1';
}

export function publicIdentityVerification(row) {
  return {
    status: row?.identity_verification_status || 'none',
    document_type: row?.identity_document_type || null,
    submitted_at: row?.identity_submitted_at || null,
    decided_at: row?.identity_decided_at || null,
    refusal_reason: row?.identity_refusal_reason || null,
    delivery_payment_allowed:
      row?.identity_verification_status === 'verified',
    upload_enabled: identityDocsEnabled(),
  };
}

/// Supprime l'image de pièce (ID-PRIV-01) : métadonnée privée
/// + deletion_pending d'abord, suppression disque ensuite,
/// quarantaine inaccessible + retry si échec. Jamais d'orphelin
/// public, jamais d'erreur avalée en succès : renvoie false si
/// la suppression reste en attente (retry au démarrage et avant
/// la file admin).
async function deleteIdentityImage(imageKey) {
  if (!imageKey) return true;
  return deleteSensitiveUploadedFile(imageKey);
}

export const identityVerificationRouter = Router();

// GET /api/auth/me/identity-verification — état du client.
identityVerificationRouter.get(
  '/auth/me/identity-verification',
  requireAuth,
  async (req, res) => {
    return res.json({
      ok: true,
      identity_verification: publicIdentityVerification(req.customer),
    });
  },
);

// POST /api/auth/me/identity-verification — téléverser la pièce
// (multipart : photo, document_type, consent=true). Remplace une
// demande en attente/refusée (ancienne image supprimée).
identityVerificationRouter.post(
  '/auth/me/identity-verification',
  requireAuth,
  rateLimit({ max: 10 }),
  (req, res) => {
    if (!identityDocsEnabled()) {
      return res.status(503).json({
        ok: false,
        error: 'identity_docs_disabled',
        message: 'La vérification par pièce est temporairement ' +
          'indisponible. Le paiement comptant et le débit Interac ' +
          'à la livraison restent réservés aux clients dont ' +
          'l’identité est déjà vérifiée.',
      });
    }
    photoUpload.single('photo')(req, res, async (err) => {
      const cleanup = () => {
        if (req.file) fs.unlink(req.file.path, () => {});
      };
      if (err) {
        const { status, body } = photoUploadError(err);
        return res.status(status).json(body);
      }
      if (!req.file) {
        return res.status(400).json({ ok: false, error: 'photo_required' });
      }
      if (!validateUploadedPhoto(req.file)) {
        cleanup();
        return res.status(400).json({ ok: false, error: 'invalid_file_type' });
      }
      const documentType = String(req.body?.document_type || '').trim();
      if (!IDENTITY_DOCUMENT_TYPES.includes(documentType)) {
        cleanup();
        return res.status(400).json({
          ok: false, error: 'identity_document_type_invalid',
        });
      }
      // Consentement Loi 25 explicite, finalité annoncée côté app.
      if (String(req.body?.consent) !== 'true') {
        cleanup();
        return res.status(400).json({
          ok: false, error: 'identity_consent_required',
        });
      }
      if (req.customer.identity_verification_status === 'verified') {
        cleanup();
        return res.status(409).json({
          ok: false, error: 'identity_already_verified',
        });
      }
      const now = new Date().toISOString();
      let updated;
      let previousKey = null;
      try {
        updated = await transaction(async (db) => {
        // R1 : clé précédente lue sous verrou DANS la transaction
        // (jamais req.customer périmé), tombstone posé dans la
        // même transaction avant commit.
        const current = await db.get(
          'SELECT * FROM customers WHERE id = $1 FOR UPDATE',
          req.customer.id);
        if (!current ||
            current.identity_verification_status === 'verified') {
          return null;
        }
        previousKey = current.identity_image_key;
        const result = await db.run(
          `UPDATE customers SET
             identity_verification_status = 'pending',
             identity_document_type = $1,
             identity_image_key = $2,
             identity_consent_at = $3,
             identity_submitted_at = $3,
             identity_decided_at = NULL,
             identity_decided_by = NULL,
             identity_refusal_reason = NULL
           WHERE id = $4
             AND identity_verification_status <> 'verified'
           RETURNING *`,
          documentType, req.file.filename, now, req.customer.id,
        );
        const row = result.rows[0] || null;
        if (row) {
          // Métadonnée privée DANS la même transaction, mode
          // strict : aucun fichier sans métadonnée, aucune
          // erreur DB avalée (ID-PRIV-01).
          await registerUploadedFile({
            imageKey: req.file.filename,
            ownerType: 'customer',
            ownerId: req.customer.id,
            purpose: 'identity_document',
            visibility: 'private',
            db, strict: true,
          });
          if (previousKey && previousKey !== req.file.filename) {
            await markSensitiveDeletionPending(previousKey, {
              db, purpose: 'identity_document',
            });
          }
        }
        return row;
        });
      } catch (err) {
        cleanup();
        throw err;
      }
      if (!updated) {
        cleanup();
        return res.status(409).json({
          ok: false, error: 'identity_already_verified',
        });
      }
      if (previousKey && previousKey !== req.file.filename) {
        await deleteIdentityImage(previousKey);
      }
      return res.status(201).json({
        ok: true,
        identity_verification: publicIdentityVerification(updated),
      });
    });
  },
);

// DELETE /api/auth/me/identity-verification — retirer sa
// demande (ou sa vérification) : image supprimée, statut none.
identityVerificationRouter.delete(
  '/auth/me/identity-verification',
  requireAuth,
  async (req, res) => {
    let imageKey = null;
    const updated = await transaction(async (db) => {
      const current = await db.get(
        'SELECT * FROM customers WHERE id = $1 FOR UPDATE',
        req.customer.id);
      imageKey = current?.identity_image_key || null;
      const result = await db.run(
        `UPDATE customers SET
           identity_verification_status = 'none',
           identity_document_type = NULL,
           identity_image_key = NULL,
           identity_consent_at = NULL,
           identity_submitted_at = NULL,
           identity_decided_at = NULL,
           identity_decided_by = NULL,
           identity_refusal_reason = NULL
         WHERE id = $1 RETURNING *`,
        req.customer.id,
      );
      if (imageKey) {
        await markSensitiveDeletionPending(imageKey, {
          db, purpose: 'identity_document',
        });
      }
      return result.rows[0];
    });
    await deleteIdentityImage(imageKey);
    return res.json({
      ok: true,
      identity_verification: publicIdentityVerification(updated),
    });
  },
);

export const adminIdentityVerificationRouter = Router();

// GET /api/admin/identity-verifications?status=pending — file
// de vérification. Image via URL signée 10 minutes seulement.
adminIdentityVerificationRouter.get(
  '/identity-verifications',
  requireAdmin,
  async (req, res) => {
    await retryPendingSensitiveDeletions().catch(() => null);
    const status = String(req.query.status || 'pending');
    if (!['pending', 'verified', 'refused', 'none'].includes(status)) {
      return res.status(400).json({ ok: false, error: 'status_invalid' });
    }
    const rows = await all(
      `SELECT id, name, username, email, google_email,
              identity_verification_status, identity_document_type,
              identity_image_key, identity_submitted_at,
              identity_decided_at, identity_refusal_reason
         FROM customers
        WHERE identity_verification_status = $1
        ORDER BY identity_submitted_at NULLS LAST, id
        LIMIT 200`,
      status,
    );
    const deletionAlerts =
      await pendingSensitiveDeletionAlerts().catch(() => []);
    return res.json({
      ok: true,
      upload_enabled: identityDocsEnabled(),
      deletion_alerts: deletionAlerts,
      storage_warning: identityDocsEnabled()
        ? 'Stockage médias éphémère sans disque persistant ' +
          '(B04) : ne pas collecter de vraies pièces avant ' +
          'stockage persistant sécurisé ' +
          '(retirer IDENTITY_DOCS_ENABLED=1 pour couper l’upload).'
        : null,
      requests: rows.map((row) => ({
        customer_id: row.id,
        customer_name: row.name || row.username || null,
        customer_email: row.email || row.google_email || null,
        status: row.identity_verification_status,
        document_type: row.identity_document_type || null,
        submitted_at: row.identity_submitted_at || null,
        decided_at: row.identity_decided_at || null,
        refusal_reason: row.identity_refusal_reason || null,
        image_url: row.identity_image_key
          ? privatePhotoUrl(
              row.identity_image_key, Date.now(), ADMIN_IMAGE_TTL_MS)
          : null,
      })),
    });
  },
);

// POST /api/admin/identity-verifications/:customerId/decision —
// approuver/refuser (motif obligatoire au refus). Image
// supprimée dans les deux cas, audit sans PII.
adminIdentityVerificationRouter.post(
  '/identity-verifications/:customerId/decision',
  requireAdmin,
  async (req, res) => {
    const customerId = Number(req.params.customerId);
    const decision = String(req.body?.decision || '').trim();
    if (!['approve', 'refuse'].includes(decision)) {
      return res.status(400).json({ ok: false, error: 'decision_invalid' });
    }
    const reason = String(req.body?.reason || '').trim().slice(0, 300);
    if (decision === 'refuse' && reason.length < 3) {
      return res.status(400).json({
        ok: false, error: 'identity_refusal_reason_required',
      });
    }
    const now = new Date().toISOString();
    const decidedBy = req.admin?.via === 'jwt'
      ? `admin:${req.admin.id ?? 'jwt'}` : 'admin:token';
    const outcome = await transaction(async (db) => {
      const customer = await db.get(
        'SELECT * FROM customers WHERE id = $1 FOR UPDATE', customerId);
      if (!customer) return { status: 404, error: 'customer_not_found' };
      if (customer.identity_verification_status !== 'pending') {
        return { status: 409, error: 'identity_not_pending' };
      }
      const result = await db.run(
        `UPDATE customers SET
           identity_verification_status = $1,
           identity_image_key = NULL,
           identity_decided_at = $2,
           identity_decided_by = $3,
           identity_refusal_reason = $4
         WHERE id = $5 RETURNING *`,
        decision === 'approve' ? 'verified' : 'refused',
        now, decidedBy, decision === 'refuse' ? reason : null,
        customerId,
      );
      if (customer.identity_image_key) {
        await markSensitiveDeletionPending(
          customer.identity_image_key,
          { db, purpose: 'identity_document' });
      }
      return {
        status: 200,
        customer: result.rows[0],
        imageKey: customer.identity_image_key,
        documentType: customer.identity_document_type,
      };
    });
    if (outcome.status !== 200) {
      return res.status(outcome.status).json({
        ok: false, error: outcome.error,
      });
    }
    await deleteIdentityImage(outcome.imageKey);
    await logAdminEvent(req, 'identity_verification_decision', {
      customer_id: customerId,
      decision,
      document_type: outcome.documentType || null,
    });
    return res.json({
      ok: true,
      identity_verification: publicIdentityVerification(outcome.customer),
    });
  },
);

// POST /api/admin/identity-verifications/:customerId/manual-verify
// — vérification manuelle sans image (ex. compte de Riad, pour
// ne pas le verrouiller hors du comptant). Audit sans PII.
adminIdentityVerificationRouter.post(
  '/identity-verifications/:customerId/manual-verify',
  requireAdmin,
  async (req, res) => {
    const customerId = Number(req.params.customerId);
    const documentType = String(req.body?.document_type || '').trim();
    if (documentType && !IDENTITY_DOCUMENT_TYPES.includes(documentType)) {
      return res.status(400).json({
        ok: false, error: 'identity_document_type_invalid',
      });
    }
    const now = new Date().toISOString();
    const decidedBy = req.admin?.via === 'jwt'
      ? `admin:${req.admin.id ?? 'jwt'}` : 'admin:token';
    const outcome = await transaction(async (db) => {
      const customer = await db.get(
        'SELECT * FROM customers WHERE id = $1 FOR UPDATE', customerId);
      if (!customer) return { status: 404, error: 'customer_not_found' };
      const result = await db.run(
        `UPDATE customers SET
           identity_verification_status = 'verified',
           identity_document_type = COALESCE($1, identity_document_type),
           identity_image_key = NULL,
           identity_decided_at = $2,
           identity_decided_by = $3,
           identity_refusal_reason = NULL
         WHERE id = $4 RETURNING *`,
        documentType || null, now, decidedBy, customerId,
      );
      if (customer.identity_image_key) {
        await markSensitiveDeletionPending(
          customer.identity_image_key,
          { db, purpose: 'identity_document' });
      }
      return {
        status: 200,
        customer: result.rows[0],
        imageKey: customer.identity_image_key,
      };
    });
    if (outcome.status !== 200) {
      return res.status(outcome.status).json({
        ok: false, error: outcome.error,
      });
    }
    await deleteIdentityImage(outcome.imageKey);
    await logAdminEvent(req, 'identity_verification_manual', {
      customer_id: customerId,
      document_type: documentType || null,
    });
    return res.json({
      ok: true,
      identity_verification: publicIdentityVerification(outcome.customer),
    });
  },
);
