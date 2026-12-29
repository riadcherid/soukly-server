// Protection des données (I02, audit ChatGPT 2026-12-28) :
// export et anonymisation à la suppression de compte.
//
// Inventaire résumé (détail dans EXPLOITATION.md) :
// - identité (customers/users) : anonymisée, identifiants libérés ;
// - commandes : montants/articles/statuts conservés (pièces
//   comptables et historique commerce), mais adresse, téléphone,
//   note, nom client, coordonnées GPS et jeton de suivi effacés ;
// - avis : note conservée (moyenne commerce), commentaire et
//   photos effacés ; messages et tickets : corps effacés ;
// - jetons d'appareil, identités OAuth, favoris, codes de
//   vérification : supprimés ;
// - journal financier : conservé tel quel (aucune PII, ids et
//   montants seulement) pour les obligations comptables/fiscales.
// Suppression refusée pendant des commandes actives (409) : on ne
// casse ni une livraison en cours ni un encaissement dû.
import { all, get } from './db.js';

export const ACTIVE_ORDER_STATUSES = [
  'recue', 'en_preparation', 'prete', 'en_livraison',
];

export async function countActiveCustomerOrders(customerId, db = { get }) {
  const row = await db.get(
    `SELECT COUNT(*)::int AS n FROM orders
      WHERE customer_id = $1 AND status = ANY($2::text[])`,
    customerId,
    ACTIVE_ORDER_STATUSES,
  );
  return row?.n || 0;
}

/// Anonymise toutes les copies personnelles d'un compte client.
/// `db` : client de transaction ({ run, get }) — tout ou rien.
export async function anonymizeCustomerData(db, customerId) {
  const customer = await db.get(
    'SELECT email, google_email FROM customers WHERE id = $1',
    customerId,
  );
  await db.run(
    `UPDATE customers SET
       name = 'Compte supprimé', first_name = NULL, last_name = NULL,
       username = NULL, email = NULL, google_email = NULL,
       apple_sub = NULL, phone = NULL, password_hash = NULL,
       bio = NULL, address = NULL, city = NULL, postal_code = NULL,
       latitude = NULL, longitude = NULL,
       photo_key = NULL, account_status = 'deleted',
       session_version = session_version + 1
     WHERE id = $1`,
    customerId,
  );
  await db.run(
    `DELETE FROM device_tokens
      WHERE owner_type = 'client' AND owner_id = $1`,
    customerId,
  );
  await db.run(
    'DELETE FROM oauth_identities WHERE customer_id = $1',
    customerId,
  );
  // Commandes : historique comptable conservé, PII effacée.
  await db.run(
    `UPDATE orders SET
       address = NULL, city = NULL, postal_code = NULL,
       phone = NULL, note = NULL, client_name = NULL,
       delivery_latitude = NULL, delivery_longitude = NULL,
       tracking_token = NULL
     WHERE customer_id = $1`,
    customerId,
  );
  await db.run(
    `UPDATE reviews SET comment = '', photos = '[]'::jsonb
      WHERE reviewer_id = $1 AND reviewer_role = 'client'`,
    customerId,
  );
  await db.run(
    `UPDATE order_messages SET body = '[supprimé]'
      WHERE sender_type = 'client' AND sender_id = $1`,
    customerId,
  );
  await db.run(
    `UPDATE support_tickets
        SET subject = '[supprimé]', message = '[supprimé]'
      WHERE customer_id = $1`,
    customerId,
  );
  await db.run(
    'DELETE FROM customer_favorites WHERE customer_id = $1',
    customerId,
  ).catch(() => {});
  for (const email of [customer?.email, customer?.google_email]) {
    if (!email) continue;
    await db.run(
      'DELETE FROM email_verification_codes WHERE email = $1', email);
    await db.run(
      'DELETE FROM auth_verification_codes WHERE destination = $1',
      email,
    );
  }
}

/// Export des données personnelles du client connecté (I02) :
/// profil, commandes (résumé), avis, tickets. Jamais de mot de
/// passe, de code de remise, de donnée bancaire ni de jeton.
export async function exportCustomerData(customerId) {
  const customer = await get(
    `SELECT id, name, first_name, last_name, username, email,
            google_email, phone, language, address, city,
            postal_code, country, account_status, created_at,
            email_verified_at, phone_verified_at,
            notification_preferences
       FROM customers WHERE id = $1`,
    customerId,
  );
  if (!customer) return null;
  const orders = await all(
    `SELECT id, mode, status, order_source, address, city,
            postal_code, phone, total_cents, payment_method,
            payment_status, created_at
       FROM orders WHERE customer_id = $1 ORDER BY id`,
    customerId,
  );
  const reviews = await all(
    `SELECT id, order_id, target_type, target_id, rating, comment,
            tags, moderation_status, created_at
       FROM reviews
      WHERE reviewer_id = $1 AND reviewer_role = 'client'
      ORDER BY id`,
    customerId,
  );
  const supportTickets = await all(
    `SELECT id, order_id, category, subject, message, status,
            created_at
       FROM support_tickets WHERE customer_id = $1 ORDER BY id`,
    customerId,
  );
  return {
    exported_at: new Date().toISOString(),
    profile: customer,
    orders,
    reviews,
    support_tickets: supportTickets,
  };
}
