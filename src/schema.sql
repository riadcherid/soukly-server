-- Schéma Soukly — serveur API mobile (Postgres 16).
-- Les prix sont en cents, les poids en grammes.

CREATE TABLE IF NOT EXISTS categories (
  key TEXT PRIMARY KEY,
  label TEXT NOT NULL,
  sort INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS products (
  id INTEGER PRIMARY KEY,
  name TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  category_key TEXT NOT NULL REFERENCES categories(key),
  unit TEXT NOT NULL,
  price_cents INTEGER NOT NULL DEFAULT 0,
  sold_by_weight BOOLEAN NOT NULL DEFAULT FALSE,
  available BOOLEAN NOT NULL DEFAULT FALSE,
  image_key TEXT
);

CREATE TABLE IF NOT EXISTS customers (
  id SERIAL PRIMARY KEY,
  name TEXT NOT NULL,
  phone TEXT NOT NULL UNIQUE,
  password_hash TEXT,
  google_email TEXT UNIQUE,
  auth_provider TEXT NOT NULL DEFAULT 'password',
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS orders (
  id SERIAL PRIMARY KEY,
  customer_id INTEGER REFERENCES customers(id),
  mode TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'recue',
  address TEXT,
  postal_code TEXT,
  phone TEXT,
  note TEXT,
  delivery_fee_cents INTEGER NOT NULL DEFAULT 0,
  service_fee_cents INTEGER NOT NULL DEFAULT 0,
  tip_cents INTEGER NOT NULL DEFAULT 0,
  total_cents INTEGER NOT NULL DEFAULT 0,
  delivery_zone TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS order_items (
  id SERIAL PRIMARY KEY,
  order_id INTEGER NOT NULL REFERENCES orders(id),
  product_id INTEGER NOT NULL REFERENCES products(id),
  product_name TEXT NOT NULL,
  quantity INTEGER NOT NULL DEFAULT 1,
  weight_grams INTEGER,
  unit_price_cents INTEGER NOT NULL,
  line_total_cents INTEGER NOT NULL,
  status TEXT NOT NULL DEFAULT 'a_collecter',
  collected_weight_grams INTEGER
);

CREATE TABLE IF NOT EXISTS inventory (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  date TEXT,
  note TEXT,
  updated_at TEXT
);

CREATE TABLE IF NOT EXISTS settings (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_products_category ON products(category_key);
CREATE INDEX IF NOT EXISTS idx_orders_customer ON orders(customer_id);
CREATE INDEX IF NOT EXISTS idx_order_items_order ON order_items(order_id);

-- Évolutions v0.3.0 (idempotentes, rejouées à chaque démarrage) :
-- comptes Google/Apple sans téléphone ; totaux estimé/final des commandes ;
-- produit de remplacement pour un article manquant.
ALTER TABLE customers ALTER COLUMN phone DROP NOT NULL;
ALTER TABLE customers ADD COLUMN IF NOT EXISTS apple_sub TEXT UNIQUE;
ALTER TABLE orders ADD COLUMN IF NOT EXISTS estimated_total_cents INTEGER NOT NULL DEFAULT 0;
ALTER TABLE orders ADD COLUMN IF NOT EXISTS final_total_cents INTEGER;
ALTER TABLE order_items ADD COLUMN IF NOT EXISTS replacement_product_id INTEGER REFERENCES products(id);

-- Évolutions v0.5.2 (idempotentes, rejouées à chaque démarrage) :
-- taxes TPS/TVQ stockées sur la commande ; indicateur « préparé »
-- (fast-food) sur le produit, taxable TPS + TVQ.
ALTER TABLE orders ADD COLUMN IF NOT EXISTS tps_cents INTEGER NOT NULL DEFAULT 0;
ALTER TABLE orders ADD COLUMN IF NOT EXISTS tvq_cents INTEGER NOT NULL DEFAULT 0;
ALTER TABLE products ADD COLUMN IF NOT EXISTS prepared BOOLEAN NOT NULL DEFAULT FALSE;

-- Évolutions v0.5.3 (idempotentes, rejouées à chaque démarrage) :
-- e-mail du client (obligatoire à l'inscription, nullable pour les
-- comptes existants) et horodatage d'envoi du reçu par e-mail.
ALTER TABLE customers ADD COLUMN IF NOT EXISTS email TEXT UNIQUE;
ALTER TABLE orders ADD COLUMN IF NOT EXISTS receipt_email_sent_at TEXT;

-- Évolutions v0.5.4 (idempotentes, rejouées à chaque démarrage) :
-- unité de prix flexible par produit ('piece' | 'lb' | 'kg') et prix
-- spécial (rayon Promotions). Les produits existants gardent leur unité
-- actuelle (au poids → 'lb', à l'unité → 'piece'), aucun prix ne change.
ALTER TABLE products ADD COLUMN IF NOT EXISTS price_unit TEXT;
UPDATE products SET price_unit = CASE WHEN sold_by_weight THEN 'lb' ELSE 'piece' END WHERE price_unit IS NULL;
ALTER TABLE products ALTER COLUMN price_unit SET DEFAULT 'piece';
ALTER TABLE products ALTER COLUMN price_unit SET NOT NULL;
ALTER TABLE products ADD COLUMN IF NOT EXISTS on_special BOOLEAN NOT NULL DEFAULT FALSE;

-- Évolutions v0.5.5 (idempotentes, rejouées à chaque démarrage) :
-- nom d'utilisateur du client (obligatoire à l'inscription, unique,
-- insensible à la casse : stocké en minuscules). Les comptes existants
-- n'en ont pas : ils peuvent en ajouter un via PATCH /api/auth/me.
-- Le nom complet devient facultatif à l'inscription : l'affichage
-- retombe sur le nom d'utilisateur quand il est absent.
ALTER TABLE customers ADD COLUMN IF NOT EXISTS username TEXT UNIQUE;
ALTER TABLE customers ALTER COLUMN name DROP NOT NULL;

-- Évolutions v0.5.6 (idempotentes, rejouées à chaque démarrage) :
-- code de livraison aléatoire à 6 chiffres (100000–999999) sur chaque
-- commande, unique entre les commandes en cours : le livreur le compare
-- avec le code du bon à la remise du sac (style Uber Eats). Affichage
-- seulement, aucune vérification serveur. Les commandes existantes
-- (ex. la commande n° 4 de Riad en ligne) en reçoivent un à la migration.
ALTER TABLE orders ADD COLUMN IF NOT EXISTS delivery_code TEXT;
DO $$
DECLARE
  r RECORD;
  c TEXT;
  done BOOLEAN;
BEGIN
  FOR r IN SELECT id FROM orders WHERE delivery_code IS NULL ORDER BY id LOOP
    done := FALSE;
    WHILE NOT done LOOP
      c := (100000 + floor(random() * 900000))::TEXT;
      UPDATE orders SET delivery_code = c
      WHERE id = r.id
        AND NOT EXISTS (
          SELECT 1 FROM orders o2
          WHERE o2.delivery_code = c AND o2.id <> r.id
            AND o2.status NOT IN ('terminee', 'annulee')
        );
      IF FOUND THEN done := TRUE; END IF;
    END LOOP;
  END LOOP;
END $$;
ALTER TABLE orders ALTER COLUMN delivery_code SET NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS idx_orders_delivery_code_active
  ON orders (delivery_code) WHERE status NOT IN ('terminee', 'annulee');

-- Évolutions v0.5.7 (idempotentes, rejouées à chaque démarrage) :
-- profil client enrichi pour l'écran « Mon compte » : photo de profil,
-- description (bio), adresse de livraison par défaut + code postal.
ALTER TABLE customers ADD COLUMN IF NOT EXISTS photo_key TEXT;
ALTER TABLE customers ADD COLUMN IF NOT EXISTS bio TEXT;
ALTER TABLE customers ADD COLUMN IF NOT EXISTS address TEXT;
ALTER TABLE customers ADD COLUMN IF NOT EXISTS postal_code TEXT;

-- Évolutions v0.6.1 (idempotentes, rejouées à chaque démarrage) :
-- consigne sur les boissons en bouteille plastique ou en canette :
-- 0,10 $ par contenant (confirmé par Riad, reçu Épilys 16 nov. 2026
-- 18h32 : Hamoud Selecto 1 L, 2 × 0,10 $ = 0,20 $). La consigne est
-- stockée par produit (deposit_cents : 10 pour une bouteille/canette,
-- 120 pour un paquet de 12) et par commande (somme sur les articles
-- reçus) ; elle n'est JAMAIS taxée (ni TPS ni TVQ).
-- Le remplissage initial ne touche que les valeurs jamais définies
-- (deposit_cents IS NULL) : une consigne modifiée par l'admin survit
-- aux redémarrages, comme price_unit / on_special survivent au seed.
ALTER TABLE products ADD COLUMN IF NOT EXISTS deposit_cents INTEGER;
UPDATE products SET deposit_cents = 10 WHERE id = 18 AND deposit_cents IS NULL;
UPDATE products SET deposit_cents = 120 WHERE id = 20 AND deposit_cents IS NULL;
UPDATE products SET deposit_cents = 10 WHERE id = 48 AND deposit_cents IS NULL;
UPDATE products SET deposit_cents = 0 WHERE deposit_cents IS NULL;
ALTER TABLE products ALTER COLUMN deposit_cents SET DEFAULT 0;
ALTER TABLE products ALTER COLUMN deposit_cents SET NOT NULL;
ALTER TABLE orders ADD COLUMN IF NOT EXISTS deposit_cents INTEGER NOT NULL DEFAULT 0;

-- Évolutions v0.6.0 (idempotentes, rejouées à chaque démarrage) :
-- vérification par e-mail (code à 6 chiffres) à l'inscription et à
-- chaque connexion : seul le hash SHA-256 du code est stocké, jamais
-- le code en clair ; code valable 10 minutes, usage unique, 5 essais
-- max, puis invalidé. Un nouveau code invalide les anciens non utilisés
-- (même e-mail + même but).
CREATE TABLE IF NOT EXISTS email_verification_codes (
  id SERIAL PRIMARY KEY,
  email TEXT NOT NULL,
  purpose TEXT NOT NULL CHECK (purpose IN ('register', 'login')),
  code_hash TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  attempts INTEGER NOT NULL DEFAULT 0,
  used_at TEXT,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_evc_email_purpose_created
  ON email_verification_codes (email, purpose, created_at);

-- Évolutions v0.7.0 (idempotentes, rejouées à chaque démarrage) :
-- espace Livreur (troisième espace de l'appli, avec Admin et Client) :
-- comptes livreurs créés par l'admin (nom d'utilisateur + mot de
-- passe, haché bcrypt — pas de vérification par e-mail, l'admin les
-- crée) ; statut « en_livraison » (livreur en route) sur les commandes ;
-- assignation d'un livreur à une commande ; dernière position connue
-- du livreur par commande (une seule ligne par commande, mise à jour
-- à chaque envoi — la position n'est partagée que pendant la livraison).
CREATE TABLE IF NOT EXISTS couriers (
  id SERIAL PRIMARY KEY,
  username TEXT NOT NULL UNIQUE,
  name TEXT,
  password_hash TEXT NOT NULL,
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS courier_positions (
  order_id INTEGER PRIMARY KEY REFERENCES orders(id),
  courier_id INTEGER NOT NULL REFERENCES couriers(id) ON DELETE CASCADE,
  lat DOUBLE PRECISION NOT NULL,
  lng DOUBLE PRECISION NOT NULL,
  updated_at TEXT NOT NULL
);
ALTER TABLE orders ADD COLUMN IF NOT EXISTS courier_id INTEGER REFERENCES couriers(id) ON DELETE SET NULL;
CREATE INDEX IF NOT EXISTS idx_orders_courier ON orders(courier_id);

-- Évolutions v0.7.3 (idempotentes, rejouées à chaque démarrage) :
-- photo de dépôt du livreur (preuve quand le client ne donne pas le
-- code : le livreur dépose la commande devant la porte, prend une
-- photo et part — sans attendre) : clé de la photo de dépôt sur la
-- commande.
ALTER TABLE orders ADD COLUMN IF NOT EXISTS dropoff_photo_key TEXT;

-- Évolutions v0.7.6 (idempotentes, rejouées à chaque démarrage) :
-- rapport du jour : numéro de commande par jour (le compteur repart
-- à 1 chaque jour, fuseau de Montréal) + clôture du rapport en fin
-- de journée.
ALTER TABLE orders ADD COLUMN IF NOT EXISTS daily_number INTEGER;
CREATE TABLE IF NOT EXISTS daily_reports (
  report_date TEXT PRIMARY KEY,
  closed_at TEXT,
  orders_count INTEGER NOT NULL DEFAULT 0,
  total_cents INTEGER NOT NULL DEFAULT 0
);
-- Remplissage du numéro du jour pour les commandes existantes
-- (numérotation par jour de Montréal, dans l'ordre de création).
DO $$
BEGIN
  UPDATE orders o
     SET daily_number = sub.rn
    FROM (
      SELECT id,
             ROW_NUMBER() OVER (
               PARTITION BY (created_at::timestamptz AT TIME ZONE 'America/Toronto')::date
               ORDER BY created_at, id
             ) AS rn
        FROM orders
    ) sub
   WHERE o.id = sub.id AND o.daily_number IS NULL;
END $$;

-- Notifications push FCM (v0.7.4) : jetons d'appareil par
-- destinataire (client / livreur / admin). Un même jeton peut
-- appartenir à plusieurs destinataires à la fois (v0.7.5).
CREATE TABLE IF NOT EXISTS device_tokens (
  id SERIAL PRIMARY KEY,
  owner_type TEXT NOT NULL CHECK (owner_type IN ('client', 'courier', 'admin')),
  owner_id INTEGER,
  token TEXT NOT NULL,
  platform TEXT NOT NULL DEFAULT 'android' CHECK (platform IN ('android', 'ios')),
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
-- Migration v0.7.5 : remplacer l'unicité sur `token` seul par
-- l'unicité sur (token, owner_type, owner_id). NULLS NOT DISTINCT
-- pour que deux lignes admin (owner_id NULL) du même jeton
-- comptent comme doublon (Postgres 15+).
DO $$
BEGIN
  IF EXISTS (
    SELECT 1 FROM pg_constraint WHERE conname = 'device_tokens_token_key'
  ) THEN
    ALTER TABLE device_tokens DROP CONSTRAINT device_tokens_token_key;
  END IF;
  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint
    WHERE conname = 'device_tokens_token_owner_key'
  ) THEN
    ALTER TABLE device_tokens
      ADD CONSTRAINT device_tokens_token_owner_key
      UNIQUE NULLS NOT DISTINCT (token, owner_type, owner_id);
  END IF;
END $$;
CREATE INDEX IF NOT EXISTS idx_device_tokens_owner
  ON device_tokens (owner_type, owner_id);

-- Migration v0.7.10 : son de notification choisi par jeton
-- ('default' | 'long' | 'alarme') — idempotente : la colonne et la
-- contrainte sont ajoutées seulement si elles manquent.
ALTER TABLE device_tokens
  ADD COLUMN IF NOT EXISTS sound TEXT NOT NULL DEFAULT 'default';
DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint WHERE conname = 'device_tokens_sound_check'
  ) THEN
    ALTER TABLE device_tokens
      ADD CONSTRAINT device_tokens_sound_check
      CHECK (sound IN ('default', 'long', 'alarme'));
  END IF;
END $$;

-- Évolution v0.7.12 (idempotente) : détaxation par produit
-- (`tax_exempt`) — le café (grains et moulu) est détaxé par décision
-- de Riad (2026-11-19), même si son rayon Boissons est taxable ;
-- le jus Ifruit reste taxé. La taxe reste décidée par rayon par
-- défaut ; le flag ne fait que l'annuler produit par produit.
ALTER TABLE products ADD COLUMN IF NOT EXISTS tax_exempt BOOLEAN NOT NULL DEFAULT FALSE;

-- Évolutions v0.7.14 (idempotentes, rejouées à chaque démarrage) :
-- 1) Deux prix par produit (décision de Riad, 2026-11-19) :
--    `purchase_price_cents` = ce que Riad paie chez Épilys (prix
--    d'achat, ADMIN SEULEMENT — il ne sort jamais dans le catalogue
--    public ni dans les commandes vues par le client/livreur) ;
--    `price_cents` reste le prix de vente (ce que paie le client).
--    Les prix actuels du catalogue viennent des reçus Épilys, ce
--    sont donc des prix d'achat : à la migration, le prix d'achat
--    prend le prix de vente actuel, et le prix de vente ne bouge
--    pas. Le remplissage ne touche que les valeurs à 0 : un prix
--    d'achat fixé par l'admin survit aux redémarrages.
--    Le prix d'achat est aussi figé sur chaque ligne de commande
--    (`order_items.purchase_price_cents`, NULL pour les anciennes
--    lignes) : la marge historique reste exacte même si le prix
--    d'achat du produit change ensuite.
ALTER TABLE products ADD COLUMN IF NOT EXISTS purchase_price_cents INTEGER NOT NULL DEFAULT 0;
-- I02 (2026-12-28) : NE PLUS recopier price_cents dans
-- purchase_price_cents à chaque démarrage quand il vaut 0 — 0 est
-- une valeur métier légitime (« prix d'achat inconnu / gratuit »)
-- fixée par l'admin, pas un trou à remplir. Le remplissage
-- historique de la v0.7.14 a déjà eu lieu en production ; les
-- nouveaux produits reçoivent leur prix d'achat au seed/admin.
ALTER TABLE order_items ADD COLUMN IF NOT EXISTS purchase_price_cents INTEGER;

-- 2) Code de remise à 4 chiffres (décision de Riad, 2026-11-19) :
--    `handover_code` (1000–9999), unique entre les commandes en
--    cours — c'est LUI qui confirme la remise au livreur (le code
--    à 6 chiffres reste l'identifiant de commande, affiché partout,
--    mais ne confirme plus). Le client et l'admin le connaissent ;
--    le livreur ne le reçoit JAMAIS (ni liste, ni détail, ni
--    notification). Les commandes existantes en cours en reçoivent
--    un à la migration (même logique que le code à 6 chiffres).
ALTER TABLE orders ADD COLUMN IF NOT EXISTS handover_code TEXT;
DO $$
DECLARE
  r RECORD;
  c TEXT;
  done BOOLEAN;
BEGIN
  FOR r IN SELECT id FROM orders WHERE handover_code IS NULL ORDER BY id LOOP
    done := FALSE;
    WHILE NOT done LOOP
      c := (1000 + floor(random() * 9000))::TEXT;
      UPDATE orders SET handover_code = c
      WHERE id = r.id
        AND NOT EXISTS (
          SELECT 1 FROM orders o2
          WHERE o2.handover_code = c AND o2.id <> r.id
            AND o2.status NOT IN ('terminee', 'annulee')
        );
      IF FOUND THEN done := TRUE; END IF;
    END LOOP;
  END LOOP;
END $$;
ALTER TABLE orders ALTER COLUMN handover_code SET NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS idx_orders_handover_code_active
  ON orders (handover_code) WHERE status NOT IN ('terminee', 'annulee');

-- 3) Messagerie dans l'appli, par commande (décision de Riad,
--    2026-11-19 : « sms par l'application pas par téléphone ») :
--    le client et le livreur assigné échangent des messages liés à
--    la commande (pas de chat global) ; l'admin peut les lire.
--    `sender_id` est l'id du client ou du livreur selon
--    `sender_type` (pas de clé étrangère unique possible).
CREATE TABLE IF NOT EXISTS order_messages (
  id SERIAL PRIMARY KEY,
  order_id INTEGER NOT NULL REFERENCES orders(id),
  sender_type TEXT NOT NULL CHECK (sender_type IN ('client', 'courier')),
  sender_id INTEGER NOT NULL,
  body TEXT NOT NULL,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_order_messages_order
  ON order_messages (order_id);

-- Marketplace halal maghrébine (décision de Riad, 2026-12-24) :
-- les marchés / fast-foods / boucheries / pâtisseries s'inscrivent
-- eux-mêmes dans l'application (statut en_attente), Riad approuve,
-- marque « halal vérifié » et fixe la commission ; lui prend en
-- charge les livraisons. Étape 1 : fondation seulement.
CREATE TABLE IF NOT EXISTS merchants (
  id SERIAL PRIMARY KEY,
  name TEXT NOT NULL,
  type TEXT NOT NULL CHECK (type IN ('marche', 'fast_food', 'boucherie', 'patisserie', 'cafe')),
  description TEXT NOT NULL DEFAULT '',
  address TEXT NOT NULL,
  city TEXT NOT NULL,
  phone TEXT NOT NULL,
  email TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  halal_verified BOOLEAN NOT NULL DEFAULT FALSE,
  status TEXT NOT NULL DEFAULT 'en_attente'
    CHECK (status IN ('en_attente', 'approuve', 'refuse')),
  commission_pct NUMERIC(5,2) NOT NULL DEFAULT 12.00,
  opening_hours TEXT,
  delivery_radius_km NUMERIC(6,2),
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_merchants_status ON merchants(status);
CREATE INDEX IF NOT EXISTS idx_merchants_city ON merchants(city);

-- Rattachement rétrocompatible : produits et commandes existants
-- gardent merchant_id NULL (catalogue historique Soukly) ; les
-- nouveaux produits/commandes d'un commerce le porteront.
ALTER TABLE products ADD COLUMN IF NOT EXISTS merchant_id INTEGER
  REFERENCES merchants(id) ON DELETE SET NULL;
ALTER TABLE orders ADD COLUMN IF NOT EXISTS merchant_id INTEGER
  REFERENCES merchants(id) ON DELETE SET NULL;
CREATE INDEX IF NOT EXISTS idx_products_merchant ON products(merchant_id);
CREATE INDEX IF NOT EXISTS idx_orders_merchant ON orders(merchant_id);

-- Commission 12 % pour chaque commerce (Riad, 2026-12-26 ;
-- remplace les 10 % du 2026-12-24, sans effet rétroactif),
-- modifiable par l'admin commerce par commerce.
ALTER TABLE merchants ALTER COLUMN commission_pct SET DEFAULT 12.00;

-- Frais de livraison selon la distance commerce → client (Riad,
-- 2026-12-24) : position du commerce + distance figée sur la
-- commande. Les paliers de prix vivent dans src/fees.js
-- (quoteDistanceFee) ; le branchement au checkout = étape 2.
ALTER TABLE merchants ADD COLUMN IF NOT EXISTS latitude DOUBLE PRECISION;
ALTER TABLE merchants ADD COLUMN IF NOT EXISTS longitude DOUBLE PRECISION;
ALTER TABLE orders ADD COLUMN IF NOT EXISTS delivery_distance_km NUMERIC(8,2);

-- Informations complètes du commerce après approbation (Riad,
-- 2026-12-24) : un commerce approuvé doit fournir ses informations
-- légales, TPS/TVQ et coordonnées bancaires avant d'être visible
-- publiquement et de recevoir des commandes. Le numéro de compte
-- bancaire n'est JAMAIS stocké ni renvoyé en clair : seul le texte
-- chiffré (AES-256-GCM, voir merchants.js) et les 4 derniers
-- chiffres (affichage masqué) vivent en base.
ALTER TABLE merchants ADD COLUMN IF NOT EXISTS legal_name TEXT;
ALTER TABLE merchants ADD COLUMN IF NOT EXISTS neq TEXT;
ALTER TABLE merchants ADD COLUMN IF NOT EXISTS gst_number TEXT;
ALTER TABLE merchants ADD COLUMN IF NOT EXISTS qst_number TEXT;
ALTER TABLE merchants ADD COLUMN IF NOT EXISTS billing_address TEXT;
ALTER TABLE merchants ADD COLUMN IF NOT EXISTS responsible_name TEXT;
ALTER TABLE merchants ADD COLUMN IF NOT EXISTS billing_email TEXT;
ALTER TABLE merchants ADD COLUMN IF NOT EXISTS bank_account_holder TEXT;
ALTER TABLE merchants ADD COLUMN IF NOT EXISTS bank_institution TEXT;
ALTER TABLE merchants ADD COLUMN IF NOT EXISTS bank_transit TEXT;
ALTER TABLE merchants ADD COLUMN IF NOT EXISTS bank_account_last4 TEXT;
ALTER TABLE merchants ADD COLUMN IF NOT EXISTS bank_account_ciphertext TEXT;
ALTER TABLE merchants ADD COLUMN IF NOT EXISTS profile_completed_at TEXT;

-- Marketplace étape 2 (idempotentes, rejouées à chaque démarrage) :
-- espace commerce (produits, réglages, commandes par commerce).
-- Ouverture / temps de préparation du commerce ; sur la commande :
-- commission figée au moment de l'achat (pct + cents, NULL pour les
-- commandes historiques sans commerce), mode de paiement à la
-- livraison (cash | debit, défaut cash — les anciennes commandes
-- étaient payées comptant à la réception), motif de refus du
-- commerce et horodatage d'acceptation. Le statut reste
-- orders.status (recue / en_preparation / prete / en_livraison /
-- terminee / annulee), inchangé pour l'admin et le livreur.
ALTER TABLE merchants ADD COLUMN IF NOT EXISTS is_open BOOLEAN NOT NULL DEFAULT TRUE;
ALTER TABLE merchants ADD COLUMN IF NOT EXISTS prep_time_minutes INTEGER;
ALTER TABLE orders ADD COLUMN IF NOT EXISTS commission_pct NUMERIC(5,2);
ALTER TABLE orders ADD COLUMN IF NOT EXISTS commission_cents INTEGER;
ALTER TABLE orders ADD COLUMN IF NOT EXISTS payment_method TEXT NOT NULL DEFAULT 'cash';
ALTER TABLE orders ADD COLUMN IF NOT EXISTS refusal_reason TEXT;
ALTER TABLE orders ADD COLUMN IF NOT EXISTS accepted_at TEXT;
DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint WHERE conname = 'orders_payment_method_check'
  ) THEN
    ALTER TABLE orders
      ADD CONSTRAINT orders_payment_method_check
      CHECK (payment_method IN ('cash', 'debit'));
  END IF;
END $$;

-- Auth v22 (demande de Riad, 2026-12-26) : double vérification
-- courriel + téléphone pour les trois rôles (client, commerce,
-- livreur), mot de passe 12 caractères min, sessions invalidables
-- (session_version), admin courriel + mot de passe + MFA courriel,
-- événements de sécurité. Idempotent, rejoué à chaque démarrage.
--
-- « Grandfather » : les comptes existants au premier démarrage de
-- cette migration sont marqués vérifiés (courriel + téléphone) et
-- les livreurs existants approuvés, pour ne casser aucun compte en
-- service. Le marqueur schema_migrations garantit que ce
-- remplissage ne se rejoue JAMAIS : un compte créé ensuite en
-- attente de vérification ne sera pas « vérifié » par un
-- redémarrage.
CREATE TABLE IF NOT EXISTS schema_migrations (
  key TEXT PRIMARY KEY,
  applied_at TEXT NOT NULL
);

-- Clients : identité décomposée, langue, conditions acceptées,
-- double vérification, statut du compte, version de session.
-- account_status : pending_verification | active | suspended |
-- deleted. Défaut 'active' pour que les anciens chemins de
-- création (inscription v1 déjà vérifiée par courriel,
-- Google/Apple) restent fonctionnels ; l'inscription v2 pose
-- explicitement 'pending_verification'.
ALTER TABLE customers ADD COLUMN IF NOT EXISTS first_name TEXT;
ALTER TABLE customers ADD COLUMN IF NOT EXISTS last_name TEXT;
ALTER TABLE customers ADD COLUMN IF NOT EXISTS language TEXT;
ALTER TABLE customers ADD COLUMN IF NOT EXISTS terms_accepted_at TEXT;
ALTER TABLE customers ADD COLUMN IF NOT EXISTS email_verified_at TEXT;
ALTER TABLE customers ADD COLUMN IF NOT EXISTS phone_verified_at TEXT;
ALTER TABLE customers ADD COLUMN IF NOT EXISTS account_status TEXT NOT NULL DEFAULT 'active';
ALTER TABLE customers ADD COLUMN IF NOT EXISTS session_version INTEGER NOT NULL DEFAULT 0;
DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint WHERE conname = 'customers_account_status_check'
  ) THEN
    ALTER TABLE customers
      ADD CONSTRAINT customers_account_status_check
      CHECK (account_status IN ('pending_verification', 'active', 'suspended', 'deleted'));
  END IF;
END $$;

-- Commerces : double vérification, suspension, version de session,
-- langue et conditions acceptées (inscription v2).
ALTER TABLE merchants ADD COLUMN IF NOT EXISTS email_verified_at TEXT;
ALTER TABLE merchants ADD COLUMN IF NOT EXISTS phone_verified_at TEXT;
ALTER TABLE merchants ADD COLUMN IF NOT EXISTS session_version INTEGER NOT NULL DEFAULT 0;
ALTER TABLE merchants ADD COLUMN IF NOT EXISTS suspended_at TEXT;
ALTER TABLE merchants ADD COLUMN IF NOT EXISTS language TEXT;
ALTER TABLE merchants ADD COLUMN IF NOT EXISTS terms_accepted_at TEXT;

-- Livreurs : inscription v2 complète (identité, naissance, adresse,
-- véhicule, permis, assurance, photo) + double vérification +
-- statut d'approbation (en_attente | approuve | refuse |
-- suspendu). Le nom d'utilisateur devient facultatif : les
-- livreurs v2 se connectent par courriel, les anciens (créés par
-- l'admin) gardent leur nom d'utilisateur.
ALTER TABLE couriers ALTER COLUMN username DROP NOT NULL;
ALTER TABLE couriers ADD COLUMN IF NOT EXISTS email TEXT;
ALTER TABLE couriers ADD COLUMN IF NOT EXISTS phone TEXT;
ALTER TABLE couriers ADD COLUMN IF NOT EXISTS first_name TEXT;
ALTER TABLE couriers ADD COLUMN IF NOT EXISTS last_name TEXT;
ALTER TABLE couriers ADD COLUMN IF NOT EXISTS date_of_birth TEXT;
ALTER TABLE couriers ADD COLUMN IF NOT EXISTS address TEXT;
ALTER TABLE couriers ADD COLUMN IF NOT EXISTS vehicle_type TEXT;
ALTER TABLE couriers ADD COLUMN IF NOT EXISTS license_number TEXT;
ALTER TABLE couriers ADD COLUMN IF NOT EXISTS insurance_number TEXT;
ALTER TABLE couriers ADD COLUMN IF NOT EXISTS photo_key TEXT;
ALTER TABLE couriers ADD COLUMN IF NOT EXISTS status TEXT NOT NULL DEFAULT 'en_attente';
ALTER TABLE couriers ADD COLUMN IF NOT EXISTS email_verified_at TEXT;
ALTER TABLE couriers ADD COLUMN IF NOT EXISTS phone_verified_at TEXT;
ALTER TABLE couriers ADD COLUMN IF NOT EXISTS session_version INTEGER NOT NULL DEFAULT 0;
ALTER TABLE couriers ADD COLUMN IF NOT EXISTS terms_accepted_at TEXT;
ALTER TABLE couriers ADD COLUMN IF NOT EXISTS language TEXT;
DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint WHERE conname = 'couriers_status_check'
  ) THEN
    ALTER TABLE couriers
      ADD CONSTRAINT couriers_status_check
      CHECK (status IN ('en_attente', 'approuve', 'refuse', 'suspendu'));
  END IF;
END $$;
-- Courriel / téléphone livreur uniques quand ils sont présents
-- (les anciens livreurs n'en ont pas : NULL n'entre pas en conflit).
CREATE UNIQUE INDEX IF NOT EXISTS idx_couriers_email_unique
  ON couriers (email) WHERE email IS NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS idx_couriers_phone_unique
  ON couriers (phone) WHERE phone IS NOT NULL;

-- Codes de vérification génériques (auth v22) : courriel et SMS,
-- inscription / réinitialisation / MFA admin / changement de
-- courriel ou de téléphone. Seul le hash SHA-256 du code est
-- stocké, jamais le code en clair, jamais dans les journaux.
-- Code valable 10 minutes, usage unique, 5 essais max ; renvoi
-- 60 s min, 5 codes/heure max par destination + but (appliqué
-- dans src/auth-v2.js). L'ancienne table email_verification_codes
-- reste pour les anciens endpoints.
CREATE TABLE IF NOT EXISTS auth_verification_codes (
  id SERIAL PRIMARY KEY,
  channel TEXT NOT NULL CHECK (channel IN ('email', 'sms')),
  purpose TEXT NOT NULL,
  role TEXT,
  account_id INTEGER,
  destination TEXT NOT NULL,
  destination_hash TEXT,
  code_hash TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  attempts INTEGER NOT NULL DEFAULT 0,
  used_at TEXT,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_avc_destination_purpose_created
  ON auth_verification_codes (destination, purpose, created_at);
CREATE INDEX IF NOT EXISTS idx_avc_role_account_purpose
  ON auth_verification_codes (role, account_id, purpose, channel);

-- Événements de sécurité (auth v22) : inscription, vérifications,
-- connexions réussies/échouées, réinitialisations, suspensions,
-- suppressions. metadata ne contient jamais de secret ni de code.
CREATE TABLE IF NOT EXISTS security_events (
  id SERIAL PRIMARY KEY,
  role TEXT,
  account_id INTEGER,
  event TEXT NOT NULL,
  metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_security_events_created
  ON security_events (created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_security_events_role_account
  ON security_events (role, account_id, created_at DESC);

-- Grandfather (une seule fois, voir en-tête) : comptes existants
-- marqués vérifiés à leur date de création, livreurs existants
-- approuvés. Les clients gardent account_status 'active' (défaut).
DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM schema_migrations WHERE key = 'auth_v22_grandfather'
  ) THEN
    UPDATE customers
       SET email_verified_at = COALESCE(email_verified_at, created_at),
           phone_verified_at = COALESCE(phone_verified_at, created_at);
    UPDATE merchants
       SET email_verified_at = COALESCE(email_verified_at, created_at),
           phone_verified_at = COALESCE(phone_verified_at, created_at);
    UPDATE couriers
       SET status = 'approuve',
           email_verified_at = COALESCE(email_verified_at, created_at),
           phone_verified_at = COALESCE(phone_verified_at, created_at);
    INSERT INTO schema_migrations (key, applied_at)
    VALUES ('auth_v22_grandfather', to_char(now() AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'));
  END IF;
END $$;

-- Audit backend 2026-12-27 (idempotentes, rejouées à chaque démarrage) :
-- 1) Idempotence de création de commande : clé fournie par le client
--    (en-tête Idempotency-Key ou corps), unique par client quand elle
--    est présente ; empreinte du corps pour détecter une réutilisation
--    avec une autre commande (409).
ALTER TABLE orders ADD COLUMN IF NOT EXISTS idempotency_key TEXT;
ALTER TABLE orders ADD COLUMN IF NOT EXISTS idempotency_payload_hash TEXT;
CREATE UNIQUE INDEX IF NOT EXISTS idx_orders_customer_idempotency
  ON orders (customer_id, idempotency_key)
  WHERE idempotency_key IS NOT NULL;

-- 2) Jetons FCM du commerce : owner_type accepte aussi 'merchant'
--    (avant : client/courier/admin seulement, le commerce ne pouvait
--    recevoir aucune notification push).
DO $$
BEGIN
  IF EXISTS (
    SELECT 1 FROM pg_constraint
    WHERE conname = 'device_tokens_owner_type_check'
  ) THEN
    ALTER TABLE device_tokens DROP CONSTRAINT device_tokens_owner_type_check;
  END IF;
  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint
    WHERE conname = 'device_tokens_owner_type_check_v2'
  ) THEN
    ALTER TABLE device_tokens
      ADD CONSTRAINT device_tokens_owner_type_check_v2
      CHECK (owner_type IN ('client', 'courier', 'admin', 'merchant'));
  END IF;
END $$;

-- Types multiples du commerce (Riad, 2026-12-28) : un marché peut
-- aussi contenir pâtisserie, boucherie, fast-food et café — cases
-- à cocher à l'inscription, au moins un type. `types` = liste
-- complète ; `type` reste le type principal (premier de la liste)
-- pour les anciens clients API. Idempotent, rejoué à chaque
-- démarrage, compatible production 0.8.2 : colonne ajoutée,
-- anciennes lignes remplies depuis leur type unique, contrainte
-- du type principal élargie au café.
ALTER TABLE merchants ADD COLUMN IF NOT EXISTS types TEXT[];
UPDATE merchants
   SET types = ARRAY[type]
 WHERE types IS NULL OR cardinality(types) = 0;
ALTER TABLE merchants ALTER COLUMN types SET DEFAULT ARRAY['marche'];
ALTER TABLE merchants ALTER COLUMN types SET NOT NULL;
DO $$
BEGIN
  IF EXISTS (
    SELECT 1 FROM pg_constraint WHERE conname = 'merchants_type_check'
  ) THEN
    ALTER TABLE merchants DROP CONSTRAINT merchants_type_check;
  END IF;
  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint WHERE conname = 'merchants_type_check_v2'
  ) THEN
    ALTER TABLE merchants
      ADD CONSTRAINT merchants_type_check_v2
      CHECK (type IN ('marche', 'fast_food', 'boucherie',
                      'patisserie', 'cafe'));
  END IF;
  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint WHERE conname = 'merchants_types_check'
  ) THEN
    ALTER TABLE merchants
      ADD CONSTRAINT merchants_types_check
      CHECK (cardinality(types) >= 1
             AND types <@ ARRAY['marche', 'fast_food', 'boucherie',
                                'patisserie', 'cafe']::TEXT[]);
  END IF;
END $$;

-- Adresse complète partout (Riad, 2026-12-28) : code postal et
-- pays (Canada par défaut) en plus de la rue et de la ville, avec
-- coordonnées GPS choisies sur la carte quand elles sont connues.
-- Idempotent, compatible production 0.8.2 ; les anciennes lignes
-- gardent postal_code NULL (à compléter dans le profil) et le pays
-- Canada par défaut.
ALTER TABLE merchants ADD COLUMN IF NOT EXISTS postal_code TEXT;
ALTER TABLE merchants ADD COLUMN IF NOT EXISTS country TEXT
  NOT NULL DEFAULT 'Canada';
ALTER TABLE couriers ADD COLUMN IF NOT EXISTS city TEXT;
ALTER TABLE couriers ADD COLUMN IF NOT EXISTS postal_code TEXT;
ALTER TABLE couriers ADD COLUMN IF NOT EXISTS country TEXT
  NOT NULL DEFAULT 'Canada';
ALTER TABLE couriers ADD COLUMN IF NOT EXISTS latitude DOUBLE PRECISION;
ALTER TABLE couriers ADD COLUMN IF NOT EXISTS longitude DOUBLE PRECISION;
ALTER TABLE customers ADD COLUMN IF NOT EXISTS city TEXT;
ALTER TABLE customers ADD COLUMN IF NOT EXISTS country TEXT
  NOT NULL DEFAULT 'Canada';
ALTER TABLE customers ADD COLUMN IF NOT EXISTS latitude DOUBLE PRECISION;
ALTER TABLE customers ADD COLUMN IF NOT EXISTS longitude DOUBLE PRECISION;
ALTER TABLE orders ADD COLUMN IF NOT EXISTS city TEXT;
ALTER TABLE orders ADD COLUMN IF NOT EXISTS country TEXT
  NOT NULL DEFAULT 'Canada';

-- Identité unique multirôle (v28, 2026-12-28) : un compte, plusieurs
-- espaces (client / commerce / livreur / administrateur).
-- `users` = identité unique ; `user_roles` = espaces rattachés.
-- Les tables historiques (customers / merchants / couriers) restent
-- la source de vérité métier (commandes, produits, livraisons) et
-- reçoivent seulement un `user_id` nullable : aucun compte existant
-- n'est supprimé ni déplacé, la migration (src/identity.js,
-- idempotente, au démarrage) rattache par courriel quand c'est
-- possible, sinon les comptes coexistent sous des identités
-- distinctes et les anciennes connexions par rôle continuent.
-- Le rôle admin n'est JAMAIS créé depuis le client : il est accordé
-- côté serveur uniquement (courriel ADMIN_EMAIL configuré).
CREATE TABLE IF NOT EXISTS users (
  id SERIAL PRIMARY KEY,
  email TEXT,
  phone TEXT,
  first_name TEXT,
  last_name TEXT,
  name TEXT,
  password_hash TEXT,
  email_verified_at TEXT,
  phone_verified_at TEXT,
  language TEXT,
  terms_accepted_at TEXT,
  status TEXT NOT NULL DEFAULT 'active'
    CHECK (status IN ('active', 'suspended', 'deleted')),
  session_version INTEGER NOT NULL DEFAULT 0,
  last_space TEXT
    CHECK (last_space IS NULL OR last_space IN
           ('client', 'merchant', 'courier', 'admin')),
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
-- Courriel d'identité unique quand il est présent (les identités de
-- coexistence sans courriel — doublon de rôle déjà pris — restent
-- possibles avec email NULL).
CREATE UNIQUE INDEX IF NOT EXISTS idx_users_email_unique
  ON users (email) WHERE email IS NOT NULL;

CREATE TABLE IF NOT EXISTS user_roles (
  id SERIAL PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  role TEXT NOT NULL
    CHECK (role IN ('client', 'merchant', 'courier', 'admin')),
  -- Statut d'espace mis en cache (recalculé à chaque session) :
  -- active | pending | documents_required | suspended | refused.
  status TEXT NOT NULL DEFAULT 'pending',
  customer_id INTEGER REFERENCES customers(id) ON DELETE SET NULL,
  merchant_id INTEGER REFERENCES merchants(id) ON DELETE SET NULL,
  courier_id INTEGER REFERENCES couriers(id) ON DELETE SET NULL,
  granted_by TEXT NOT NULL DEFAULT 'migration',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE (user_id, role)
);
CREATE INDEX IF NOT EXISTS idx_user_roles_user ON user_roles (user_id);

ALTER TABLE customers ADD COLUMN IF NOT EXISTS user_id INTEGER
  REFERENCES users(id) ON DELETE SET NULL;
ALTER TABLE merchants ADD COLUMN IF NOT EXISTS user_id INTEGER
  REFERENCES users(id) ON DELETE SET NULL;
ALTER TABLE couriers ADD COLUMN IF NOT EXISTS user_id INTEGER
  REFERENCES users(id) ON DELETE SET NULL;
CREATE INDEX IF NOT EXISTS idx_customers_user ON customers (user_id);
CREATE INDEX IF NOT EXISTS idx_merchants_user ON merchants (user_id);
CREATE INDEX IF NOT EXISTS idx_couriers_user ON couriers (user_id);

-- Demande de livreur par le commerce (v29, demande Riad
-- 2026-12-28) : le commerce demande un livreur depuis son
-- téléphone pour une commande acceptée/en préparation/prête ;
-- la demande est ouverte tant que courier_requested_at est posé
-- et courier_id est NULL. Le premier livreur qui accepte est
-- assigné (mise à jour atomique), les autres voient la demande
-- fermée. L'assignation manuelle admin reste possible.
ALTER TABLE orders ADD COLUMN IF NOT EXISTS courier_requested_at TEXT;
CREATE INDEX IF NOT EXISTS idx_orders_courier_request
  ON orders(courier_requested_at) WHERE courier_requested_at IS NOT NULL;

-- Détails de la demande de livreur (v29, précision Riad
-- 2026-12-28) : le commerce entre lui-même adresse de ramassage
-- (pickup, préremplie avec son adresse, modifiable), adresse de
-- livraison, nom/téléphone du client, détails du colis, montant
-- à encaisser et notes — pour une commande Soukly ou une
-- commande reçue par téléphone au commerce (demande manuelle,
-- customer_id NULL, client_name rempli).
ALTER TABLE orders ADD COLUMN IF NOT EXISTS pickup_address TEXT;
ALTER TABLE orders ADD COLUMN IF NOT EXISTS pickup_city TEXT;
ALTER TABLE orders ADD COLUMN IF NOT EXISTS pickup_postal_code TEXT;
ALTER TABLE orders ADD COLUMN IF NOT EXISTS pickup_latitude DOUBLE PRECISION;
ALTER TABLE orders ADD COLUMN IF NOT EXISTS pickup_longitude DOUBLE PRECISION;
ALTER TABLE orders ADD COLUMN IF NOT EXISTS delivery_latitude DOUBLE PRECISION;
ALTER TABLE orders ADD COLUMN IF NOT EXISTS delivery_longitude DOUBLE PRECISION;
ALTER TABLE orders ADD COLUMN IF NOT EXISTS package_details TEXT;
ALTER TABLE orders ADD COLUMN IF NOT EXISTS client_name TEXT;
-- Ligne d'une demande manuelle : pas de produit du catalogue.
ALTER TABLE order_items ALTER COLUMN product_id DROP NOT NULL;

-- Suivi client sans compte (v29, 2026-12-28) : lien sécurisé que le
-- commerce partage au client (commande par téléphone). Jeton
-- aléatoire long, jamais le code de remise ni le téléphone exposés
-- sur la page de suivi.
ALTER TABLE orders ADD COLUMN IF NOT EXISTS tracking_token TEXT;
CREATE UNIQUE INDEX IF NOT EXISTS idx_orders_tracking_token
  ON orders(tracking_token) WHERE tracking_token IS NOT NULL;

-- Notation / évaluation (v30, demande Riad 2026-12-28) : un avis
-- par commande, par auteur et par entité évaluée (commerce,
-- produit ou livreur), seulement sur commande terminée (règle
-- portée par src/reviews.js, pas par le schéma). reviewer_id est
-- un entier libre (pas de FK) : reviewer_role dit de quel compte
-- il s'agit — aujourd'hui 'client' seulement, la colonne laisse la
-- porte ouverte aux autres rôles. target_id libre aussi : il
-- pointe vers merchants, products ou couriers selon target_type.
-- tags / photos : tableaux JSON (codes de motifs prédéfinis et
-- image_key des photos uploadées, validés côté serveur).
-- moderation_status : 'visible' (normal), 'signale' (au moins un
-- signalement, toujours affiché), 'masque' (retiré par l'admin,
-- exclu des listes publiques et des moyennes).
CREATE TABLE IF NOT EXISTS reviews (
  id SERIAL PRIMARY KEY,
  order_id INTEGER NOT NULL REFERENCES orders(id),
  reviewer_id INTEGER NOT NULL,
  reviewer_role TEXT NOT NULL CHECK (reviewer_role IN ('client')),
  target_id INTEGER NOT NULL,
  target_type TEXT NOT NULL
    CHECK (target_type IN ('merchant', 'product', 'courier')),
  rating INTEGER NOT NULL CHECK (rating BETWEEN 1 AND 5),
  comment TEXT,
  tags JSONB NOT NULL DEFAULT '[]'::jsonb,
  photos JSONB NOT NULL DEFAULT '[]'::jsonb,
  merchant_reply TEXT,
  merchant_reply_at TEXT,
  moderation_status TEXT NOT NULL DEFAULT 'visible'
    CHECK (moderation_status IN ('visible', 'signale', 'masque')),
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE (order_id, reviewer_id, reviewer_role, target_type, target_id)
);
CREATE INDEX IF NOT EXISTS idx_reviews_target
  ON reviews (target_type, target_id);
CREATE INDEX IF NOT EXISTS idx_reviews_order ON reviews (order_id);
CREATE INDEX IF NOT EXISTS idx_reviews_moderation
  ON reviews (moderation_status);
CREATE INDEX IF NOT EXISTS idx_reviews_reviewer
  ON reviews (reviewer_role, reviewer_id, created_at);

-- Signalements d'avis abusifs : un seul par personne et par avis.
CREATE TABLE IF NOT EXISTS review_reports (
  id SERIAL PRIMARY KEY,
  review_id INTEGER NOT NULL REFERENCES reviews(id) ON DELETE CASCADE,
  reporter_id INTEGER NOT NULL,
  reporter_role TEXT NOT NULL,
  reason TEXT,
  created_at TEXT NOT NULL,
  UNIQUE (review_id, reporter_id, reporter_role)
);
CREATE INDEX IF NOT EXISTS idx_review_reports_review
  ON review_reports (review_id);

-- Historique de modération : signalements et actions admin
-- (masquer / restaurer), avec acteur et raison.
CREATE TABLE IF NOT EXISTS review_moderation_history (
  id SERIAL PRIMARY KEY,
  review_id INTEGER NOT NULL REFERENCES reviews(id) ON DELETE CASCADE,
  action TEXT NOT NULL,
  actor TEXT NOT NULL,
  reason TEXT,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_review_moderation_history_review
  ON review_moderation_history (review_id);

-- Refonte « Mon compte » (v31, demande Riad 2026-12-28) :
-- préférences de notifications du client (suivi de commande
-- activé par défaut, promotions en opt-in) et favoris réels
-- (commerces / produits). target_id est un entier libre : il
-- pointe vers merchants ou products selon target_type (validé
-- côté serveur, src/favorites.js). La suppression du compte
-- client emporte ses favoris (CASCADE).
ALTER TABLE customers ADD COLUMN IF NOT EXISTS notification_preferences
  JSONB NOT NULL
  DEFAULT '{"order_updates":true,"promotions":false}'::jsonb;
UPDATE customers
  SET notification_preferences =
    '{"order_updates":true,"promotions":false}'::jsonb
  WHERE notification_preferences IS NULL;

CREATE TABLE IF NOT EXISTS customer_favorites (
  customer_id INTEGER NOT NULL
    REFERENCES customers(id) ON DELETE CASCADE,
  target_type TEXT NOT NULL
    CHECK (target_type IN ('merchant', 'product')),
  target_id INTEGER NOT NULL,
  created_at TEXT NOT NULL,
  PRIMARY KEY (customer_id, target_type, target_id)
);

-- S01 (audit ChatGPT 2026-12-28) : un compte de rôle ne peut
-- appartenir qu'à une identité. Index uniques partiels créés
-- seulement s'il n'y a aucun doublon existant (sinon le démarrage
-- ne doit pas casser ; la quarantaine identity.js nettoie).
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM user_roles WHERE customer_id IS NOT NULL
                 GROUP BY customer_id HAVING COUNT(*) > 1) THEN
    CREATE UNIQUE INDEX IF NOT EXISTS idx_user_roles_customer_unique
      ON user_roles (customer_id) WHERE customer_id IS NOT NULL;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM user_roles WHERE merchant_id IS NOT NULL
                 GROUP BY merchant_id HAVING COUNT(*) > 1) THEN
    CREATE UNIQUE INDEX IF NOT EXISTS idx_user_roles_merchant_unique
      ON user_roles (merchant_id) WHERE merchant_id IS NOT NULL;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM user_roles WHERE courier_id IS NOT NULL
                 GROUP BY courier_id HAVING COUNT(*) > 1) THEN
    CREATE UNIQUE INDEX IF NOT EXISTS idx_user_roles_courier_unique
      ON user_roles (courier_id) WHERE courier_id IS NOT NULL;
  END IF;
END $$;

-- S04/S05/B03 (audit ChatGPT 2026-12-28, serveur 0.8.10) :
-- source explicite des commandes, expiration du lien de suivi,
-- idempotence des demandes manuelles par commerce, métadonnées
-- des fichiers uploadés (propriétaire/usage/visibilité).
ALTER TABLE orders ADD COLUMN IF NOT EXISTS order_source TEXT
  NOT NULL DEFAULT 'marketplace';
ALTER TABLE orders ADD COLUMN IF NOT EXISTS tracking_expires_at TEXT;
ALTER TABLE orders ADD COLUMN IF NOT EXISTS merchant_idempotency_key TEXT;
ALTER TABLE orders ADD COLUMN IF NOT EXISTS merchant_idempotency_hash TEXT;
CREATE UNIQUE INDEX IF NOT EXISTS idx_orders_merchant_idempotency
  ON orders (merchant_id, merchant_idempotency_key)
  WHERE merchant_idempotency_key IS NOT NULL;
CREATE TABLE IF NOT EXISTS uploaded_files (
  image_key TEXT PRIMARY KEY,
  owner_type TEXT NOT NULL,
  owner_id INTEGER,
  purpose TEXT NOT NULL,
  order_id INTEGER,
  visibility TEXT NOT NULL DEFAULT 'public'
    CHECK (visibility IN ('public', 'private')),
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_uploaded_files_owner
  ON uploaded_files (owner_type, owner_id, purpose);

-- Smart Batching phase 1 (demande Riad 2026-12-28, serveur
-- 0.8.11) : livraison multicommande. Désactivé par défaut
-- (réglage settings 'smart_batching', enabled false) tant que
-- l'interface livreur phase 2 n'est pas validée. Idempotent.
-- Disponibilité déclarée du livreur + capacité véhicule en
-- unités (NULL = capacité par type de véhicule, config admin).
ALTER TABLE couriers ADD COLUMN IF NOT EXISTS batching_available
  BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE couriers ADD COLUMN IF NOT EXISTS capacity_units INTEGER;
-- Position GPS vivante du livreur (une ligne par livreur,
-- indépendante des commandes) : courier_positions historique
-- reste par commande pour le suivi client existant.
CREATE TABLE IF NOT EXISTS courier_live_positions (
  courier_id INTEGER PRIMARY KEY REFERENCES couriers(id) ON DELETE CASCADE,
  lat DOUBLE PRECISION NOT NULL,
  lng DOUBLE PRECISION NOT NULL,
  updated_at TEXT NOT NULL
);
-- Commande : ETA estimée actualisée, échéance maximale,
-- ramassage réel, taille (unités de capacité), classe de
-- température (conservation des aliments).
ALTER TABLE orders ADD COLUMN IF NOT EXISTS estimated_delivery_at TEXT;
ALTER TABLE orders ADD COLUMN IF NOT EXISTS delivery_deadline_at TEXT;
ALTER TABLE orders ADD COLUMN IF NOT EXISTS picked_up_at TEXT;
ALTER TABLE orders ADD COLUMN IF NOT EXISTS size_units INTEGER
  NOT NULL DEFAULT 1;
ALTER TABLE orders ADD COLUMN IF NOT EXISTS temperature_class TEXT
  NOT NULL DEFAULT 'ambient';
-- Offres d'attribution : une commande supplémentaire proposée à
-- UN livreur, qui accepte ou refuse. Index unique partiel : une
-- seule offre 'proposed' par commande à la fois (anti-double-
-- attribution concurrente, en plus des verrous transactionnels).
CREATE TABLE IF NOT EXISTS batching_offers (
  id SERIAL PRIMARY KEY,
  order_id INTEGER NOT NULL REFERENCES orders(id) ON DELETE CASCADE,
  courier_id INTEGER NOT NULL REFERENCES couriers(id) ON DELETE CASCADE,
  status TEXT NOT NULL DEFAULT 'proposed'
    CHECK (status IN ('proposed', 'accepted', 'refused', 'expired', 'cancelled')),
  mode TEXT NOT NULL,
  added_delay_minutes NUMERIC(8,2),
  detour_km NUMERIC(8,2),
  earnings_cents INTEGER NOT NULL DEFAULT 0,
  route JSONB,
  expires_at TEXT NOT NULL,
  refusal_reason TEXT,
  created_at TEXT NOT NULL,
  decided_at TEXT
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_batching_offers_one_proposed
  ON batching_offers (order_id) WHERE status = 'proposed';
CREATE INDEX IF NOT EXISTS idx_batching_offers_courier
  ON batching_offers (courier_id, status);
-- Journal des attributions (statistiques retards/performances).
CREATE TABLE IF NOT EXISTS batching_assignments (
  id SERIAL PRIMARY KEY,
  order_id INTEGER NOT NULL REFERENCES orders(id) ON DELETE CASCADE,
  courier_id INTEGER NOT NULL REFERENCES couriers(id) ON DELETE CASCADE,
  mode TEXT NOT NULL,
  assigned_via TEXT NOT NULL
    CHECK (assigned_via IN ('offer_accepted', 'manual', 'manual_forced')),
  added_delay_minutes NUMERIC(8,2),
  detour_km NUMERIC(8,2),
  active_orders_at_assignment INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_batching_assignments_courier
  ON batching_assignments (courier_id, created_at);

-- Moteur financier v1.0 (tarifs confirmés par Riad le
-- 2026-12-28, cahier financier ChatGPT) : commission 15 %,
-- service client 5 % (0,99 $–4,99 $), livraison 2,99 $ jusqu'à
-- 2 km + 1,00 $/km au prorata, livreur 100 % livraison +
-- 100 % pourboire + complément Soukly max(0, 2 $ − pourboire),
-- max 4 commandes simultanées. Additif et idempotent : les
-- anciennes commandes gardent leurs montants figés, aucun
-- recalcul rétroactif.
-- Exception commission par commerce : NULL = tarif global de la
-- version de tarification active ; non NULL = exception admin.
-- Les commerces existants à un taux différent de l'ancien
-- défaut 12 % sont migrés en exception une seule fois ; ceux à
-- 12 % (ancien défaut, pas une exception négociée) passent au
-- nouveau tarif global.
ALTER TABLE merchants ADD COLUMN IF NOT EXISTS commission_bps_override INTEGER;
DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM schema_migrations WHERE key = 'finance_v1_commission'
  ) THEN
    UPDATE merchants
       SET commission_bps_override = ROUND(commission_pct * 100)::int
     WHERE commission_pct IS NOT NULL AND commission_pct <> 12.00;
    INSERT INTO schema_migrations (key, applied_at)
    VALUES ('finance_v1_commission',
            to_char(now() AT TIME ZONE 'UTC',
                    'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'));
  END IF;
END $$;
ALTER TABLE merchants ALTER COLUMN commission_pct SET DEFAULT 15.00;

-- Versions de tarification : historique non destructif, une
-- version active = la plus récente dont effective_at est passé
-- et pricing_enabled vrai. Aucune ligne n'est modifiée après
-- création (journal immuable auteur/raison/date d'effet).
CREATE TABLE IF NOT EXISTS pricing_versions (
  id SERIAL PRIMARY KEY,
  version INTEGER NOT NULL UNIQUE,
  params JSONB NOT NULL,
  effective_at TEXT NOT NULL,
  created_by TEXT NOT NULL,
  reason TEXT,
  created_at TEXT NOT NULL
);

-- Devis serveur à durée limitée, lié au client et à l'empreinte
-- du panier/adresse ; consommé une seule fois par le checkout.
CREATE TABLE IF NOT EXISTS pricing_quotes (
  id TEXT PRIMARY KEY,
  customer_id INTEGER NOT NULL REFERENCES customers(id) ON DELETE CASCADE,
  merchant_id INTEGER REFERENCES merchants(id) ON DELETE SET NULL,
  payload_hash TEXT NOT NULL,
  pricing_version_id INTEGER REFERENCES pricing_versions(id),
  snapshot JSONB NOT NULL,
  expires_at TEXT NOT NULL,
  consumed_order_id INTEGER REFERENCES orders(id) ON DELETE SET NULL,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_pricing_quotes_customer
  ON pricing_quotes (customer_id, created_at DESC);

-- Snapshot financier figé sur la commande (colonnes requêtables
-- + JSON complet). NULL sur les anciennes commandes.
ALTER TABLE orders ADD COLUMN IF NOT EXISTS pricing_version_id INTEGER
  REFERENCES pricing_versions(id) ON DELETE SET NULL;
ALTER TABLE orders ADD COLUMN IF NOT EXISTS quote_id TEXT;
ALTER TABLE orders ADD COLUMN IF NOT EXISTS subtotal_products_cents INTEGER;
ALTER TABLE orders ADD COLUMN IF NOT EXISTS complement_cents INTEGER
  NOT NULL DEFAULT 0;
ALTER TABLE orders ADD COLUMN IF NOT EXISTS courier_guaranteed_cents INTEGER;
ALTER TABLE orders ADD COLUMN IF NOT EXISTS merchant_net_cents INTEGER;
ALTER TABLE orders ADD COLUMN IF NOT EXISTS platform_gross_cents INTEGER;
ALTER TABLE orders ADD COLUMN IF NOT EXISTS distance_meters INTEGER;
ALTER TABLE orders ADD COLUMN IF NOT EXISTS distance_source TEXT;
ALTER TABLE orders ADD COLUMN IF NOT EXISTS distance_is_estimate BOOLEAN
  NOT NULL DEFAULT FALSE;
ALTER TABLE orders ADD COLUMN IF NOT EXISTS finance_snapshot JSONB;

-- Journal financier append-only : écritures équilibrées par
-- groupe d'événement (somme signée = 0), idempotence par
-- event_key unique. Jamais de mise à jour ni de suppression.
CREATE TABLE IF NOT EXISTS finance_ledger (
  id SERIAL PRIMARY KEY,
  event_key TEXT NOT NULL UNIQUE,
  event_group TEXT NOT NULL,
  order_id INTEGER REFERENCES orders(id) ON DELETE SET NULL,
  entry_type TEXT NOT NULL,
  beneficiary_type TEXT NOT NULL
    CHECK (beneficiary_type IN
      ('customer', 'merchant', 'courier', 'platform', 'taxes', 'deposit')),
  beneficiary_id INTEGER,
  amount_cents INTEGER NOT NULL,
  currency TEXT NOT NULL DEFAULT 'CAD',
  metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_finance_ledger_order
  ON finance_ledger (order_id, id);
CREATE INDEX IF NOT EXISTS idx_finance_ledger_beneficiary
  ON finance_ledger (beneficiary_type, beneficiary_id, id);
CREATE INDEX IF NOT EXISTS idx_finance_ledger_group
  ON finance_ledger (event_group);

-- Versements : modèle et états seulement (aucun prestataire
-- branché, aucune dépense) en attendant la décision de Riad et
-- l'ouverture de la compagnie. Anti-double-paie : voir
-- FIN-LIV-01-R1 ci-dessous (obligation commande/bénéficiaire).
CREATE TABLE IF NOT EXISTS payout_batches (
  id SERIAL PRIMARY KEY,
  beneficiary_type TEXT NOT NULL
    CHECK (beneficiary_type IN ('merchant', 'courier')),
  beneficiary_id INTEGER NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending_approval'
    CHECK (status IN
      ('pending_approval', 'approved', 'paid', 'failed', 'cancelled')),
  total_cents INTEGER NOT NULL DEFAULT 0,
  currency TEXT NOT NULL DEFAULT 'CAD',
  external_reference TEXT,
  created_by TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS payout_items (
  id SERIAL PRIMARY KEY,
  payout_batch_id INTEGER NOT NULL
    REFERENCES payout_batches(id) ON DELETE CASCADE,
  ledger_entry_id INTEGER NOT NULL
    REFERENCES finance_ledger(id) ON DELETE CASCADE,
  amount_cents INTEGER NOT NULL,
  created_at TEXT NOT NULL
);

-- FIN-LIV-01-R1 (0.9.10) : l'obligation versée est
-- commande + bénéficiaire, pas une écriture isolée. Un même
-- solde net peut être rattaché à la dernière écriture
-- d'assignation après annulation d'un lot, et un solde partiel
-- restant peut faire l'objet d'un lot ultérieur : l'unicité
-- par écriture est retirée, l'anti-double-paie est le calcul
-- « net - déjà alloué (lots en attente/approuvés/payés) »
-- sous verrou consultatif par bénéficiaire (finance-routes).
-- Colonnes dénormalisées pour le rapprochement direct.
ALTER TABLE payout_items ADD COLUMN IF NOT EXISTS order_id INTEGER;
ALTER TABLE payout_items
  ADD COLUMN IF NOT EXISTS beneficiary_type TEXT;
ALTER TABLE payout_items
  ADD COLUMN IF NOT EXISTS beneficiary_id INTEGER;
UPDATE payout_items pi
   SET order_id = COALESCE(pi.order_id, fl.order_id),
       beneficiary_type = COALESCE(
         pi.beneficiary_type, pb.beneficiary_type),
       beneficiary_id = COALESCE(
         pi.beneficiary_id, pb.beneficiary_id)
  FROM payout_batches pb, finance_ledger fl
 WHERE pb.id = pi.payout_batch_id
   AND fl.id = pi.ledger_entry_id
   AND (pi.order_id IS NULL OR pi.beneficiary_type IS NULL
        OR pi.beneficiary_id IS NULL);
DO $$
DECLARE c RECORD;
BEGIN
  FOR c IN
    SELECT conname FROM pg_constraint
     WHERE conrelid = 'payout_items'::regclass
       AND contype = 'u'
  LOOP
    EXECUTE format(
      'ALTER TABLE payout_items DROP CONSTRAINT %I', c.conname);
  END LOOP;
END $$;
CREATE INDEX IF NOT EXISTS idx_payout_items_obligation
  ON payout_items (beneficiary_type, beneficiary_id, order_id);

-- Offres batching : détail de rémunération figé à la proposition
-- (livraison / pourboire / complément / garanti), earnings_cents
-- historique = total garanti.
ALTER TABLE batching_offers ADD COLUMN IF NOT EXISTS delivery_fee_cents INTEGER;
ALTER TABLE batching_offers ADD COLUMN IF NOT EXISTS tip_cents INTEGER;
ALTER TABLE batching_offers ADD COLUMN IF NOT EXISTS complement_cents INTEGER;
ALTER TABLE batching_offers ADD COLUMN IF NOT EXISTS guaranteed_cents INTEGER;

-- B02 (audit ChatGPT 2026-12-28) : intégrité transactionnelle des
-- commandes. Additif et idempotent, rejoué à chaque démarrage.
-- 1) Snapshots de ligne : catégorie/règles fiscales/consigne/poids
--    figés à la commande (et pour le remplacement, au moment du
--    remplacement) — un recalcul de collecte ne lit plus le
--    catalogue courant. original_line_total_cents permet la
--    réintégration exacte d'un article marqué manquant puis
--    retrouvé. Remplissage des anciennes lignes depuis le
--    catalogue actuel : meilleure approximation possible, une
--    seule fois (colonnes NULL seulement), jamais réécrit ensuite.
ALTER TABLE order_items ADD COLUMN IF NOT EXISTS snapshot_category_key TEXT;
ALTER TABLE order_items ADD COLUMN IF NOT EXISTS snapshot_sold_by_weight BOOLEAN;
ALTER TABLE order_items ADD COLUMN IF NOT EXISTS snapshot_prepared BOOLEAN;
ALTER TABLE order_items ADD COLUMN IF NOT EXISTS snapshot_tax_exempt BOOLEAN;
ALTER TABLE order_items ADD COLUMN IF NOT EXISTS snapshot_deposit_cents INTEGER;
ALTER TABLE order_items ADD COLUMN IF NOT EXISTS original_line_total_cents INTEGER;
ALTER TABLE order_items ADD COLUMN IF NOT EXISTS replacement_product_name TEXT;
ALTER TABLE order_items ADD COLUMN IF NOT EXISTS replacement_unit_price_cents INTEGER;
ALTER TABLE order_items ADD COLUMN IF NOT EXISTS replacement_snapshot_deposit_cents INTEGER;
ALTER TABLE order_items ADD COLUMN IF NOT EXISTS replacement_client_agreed BOOLEAN;
UPDATE order_items oi SET
  snapshot_category_key = COALESCE(oi.snapshot_category_key, p.category_key),
  snapshot_sold_by_weight = COALESCE(oi.snapshot_sold_by_weight, p.sold_by_weight),
  snapshot_prepared = COALESCE(oi.snapshot_prepared, p.prepared),
  snapshot_tax_exempt = COALESCE(oi.snapshot_tax_exempt, p.tax_exempt),
  snapshot_deposit_cents = COALESCE(oi.snapshot_deposit_cents, p.deposit_cents)
FROM products p
WHERE p.id = oi.product_id
  AND (oi.snapshot_category_key IS NULL OR oi.snapshot_deposit_cents IS NULL);
UPDATE order_items oi SET
  replacement_product_name = COALESCE(oi.replacement_product_name, rp.name),
  replacement_unit_price_cents = COALESCE(oi.replacement_unit_price_cents, rp.price_cents),
  replacement_snapshot_deposit_cents =
    COALESCE(oi.replacement_snapshot_deposit_cents, rp.deposit_cents)
FROM products rp
WHERE rp.id = oi.replacement_product_id
  AND oi.replacement_snapshot_deposit_cents IS NULL;
-- Montant d'origine : total actuel si non nul, sinon reconstruit
-- depuis le prix unitaire figé (poids choisi ou quantité).
UPDATE order_items SET original_line_total_cents = CASE
    WHEN line_total_cents > 0 THEN line_total_cents
    WHEN weight_grams IS NOT NULL
      THEN ROUND(weight_grams * unit_price_cents / 1000.0)::int
    ELSE quantity * unit_price_cents
  END
WHERE original_line_total_cents IS NULL;

-- 2) Paiement réellement encaissé (cash/débit à la remise) :
--    payment_method dit le moyen CHOISI, jamais « payé ». Sans
--    encaissement enregistré, payment_status reste 'pending',
--    y compris sur les anciennes commandes terminées (aucune
--    preuve rétroactive inventée). Aucune donnée de carte.
ALTER TABLE orders ADD COLUMN IF NOT EXISTS payment_status TEXT
  NOT NULL DEFAULT 'pending';
ALTER TABLE orders ADD COLUMN IF NOT EXISTS amount_collected_cents INTEGER
  NOT NULL DEFAULT 0;
ALTER TABLE orders ADD COLUMN IF NOT EXISTS collected_at TEXT;
ALTER TABLE orders ADD COLUMN IF NOT EXISTS collected_by TEXT;
ALTER TABLE orders ADD COLUMN IF NOT EXISTS settlement_status TEXT
  NOT NULL DEFAULT 'pending';
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint
                 WHERE conname = 'orders_payment_status_check') THEN
    ALTER TABLE orders ADD CONSTRAINT orders_payment_status_check
      CHECK (payment_status IN ('pending', 'partial', 'collected',
        'failed', 'refund_due', 'refunded', 'not_required'));
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_constraint
                 WHERE conname = 'orders_settlement_status_check') THEN
    ALTER TABLE orders ADD CONSTRAINT orders_settlement_status_check
      CHECK (settlement_status IN
        ('pending', 'settled', 'not_required', 'disputed'));
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_constraint
                 WHERE conname = 'orders_amount_collected_check') THEN
    ALTER TABLE orders ADD CONSTRAINT orders_amount_collected_check
      CHECK (amount_collected_cents >= 0);
  END IF;
END $$;

-- Journal de caisse/règlement append-only : chaque encaissement,
-- écart ou règlement est un événement distinct (aussi après
-- clôture, sans rouvrir la commande). Jamais de numéro de carte.
CREATE TABLE IF NOT EXISTS order_payment_events (
  id SERIAL PRIMARY KEY,
  order_id INTEGER NOT NULL REFERENCES orders(id) ON DELETE CASCADE,
  event_type TEXT NOT NULL
    CHECK (event_type IN ('collection', 'settlement', 'adjustment')),
  amount_cents INTEGER NOT NULL DEFAULT 0,
  payment_method TEXT,
  collected_by TEXT,
  previous_payment_status TEXT,
  new_payment_status TEXT,
  settlement_status TEXT,
  metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_order_payment_events_order
  ON order_payment_events (order_id, id);

-- Journal d'événements de commande append-only (transitions,
-- assignations, modifications de collecte) : acteur par rôle/id
-- seulement, aucune donnée personnelle dans metadata.
CREATE TABLE IF NOT EXISTS order_events (
  id SERIAL PRIMARY KEY,
  order_id INTEGER NOT NULL REFERENCES orders(id) ON DELETE CASCADE,
  event_type TEXT NOT NULL,
  from_status TEXT,
  to_status TEXT,
  actor_type TEXT,
  actor_id INTEGER,
  metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_order_events_order
  ON order_events (order_id, id);

-- SAV-01 fondation (2026-12-28) : tickets d'assistance client
-- minimaux. Pas de remboursement automatique, pas de SLA, pas
-- de messagerie temps réel : plan P0-A/P0-B et décisions Riad
-- dans le compte rendu du lot B02/B04/LIV-01/SAV-01.
CREATE TABLE IF NOT EXISTS support_tickets (
  id SERIAL PRIMARY KEY,
  customer_id INTEGER NOT NULL REFERENCES customers(id) ON DELETE CASCADE,
  order_id INTEGER REFERENCES orders(id) ON DELETE SET NULL,
  category TEXT NOT NULL
    CHECK (category IN ('commande', 'livraison', 'paiement',
      'produit', 'compte', 'autre')),
  subject TEXT NOT NULL,
  message TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'open'
    CHECK (status IN ('open', 'in_progress', 'resolved', 'closed')),
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_support_tickets_customer
  ON support_tickets (customer_id, id DESC);
CREATE INDEX IF NOT EXISTS idx_support_tickets_status
  ON support_tickets (status, id DESC);

-- =====================================================================
-- Lot P1 audit ChatGPT 2026-12-28 (S06, B05, B06, S07, I01, I02)
-- serveur 0.9.3. Additif et idempotent, rejoué à chaque démarrage
-- sous advisory lock (voir db.js initSchema). Aucune donnée
-- existante n'est détruite ; les comptes de Riad sont préservés.
-- =====================================================================

-- I02 : registre des migrations numérotées appliquées. Le schéma
-- reste rejoué (idempotent) mais chaque version livrée y laisse une
-- trace unique ; un échec de schéma fait échouer le démarrage.
-- (Table schema_migrations existante : key/applied_at, voir plus
-- haut — on y ajoute simplement les clés numérotées de ce lot.)
INSERT INTO schema_migrations (key, applied_at)
VALUES ('0001-schema-idempotent', now()::text)
ON CONFLICT (key) DO NOTHING;
INSERT INTO schema_migrations (key, applied_at)
VALUES ('0002-p1-s06-b05-b06-s07-i01-i02', now()::text)
ON CONFLICT (key) DO NOTHING;

-- S06 : compteurs de limitation de débit PERSISTANTS (survivent au
-- redémarrage, partagés si plusieurs instances). bucket_key est un
-- hash SHA-256 de « méthode + route normalisée + identité/IP » :
-- aucune IP ni aucun identifiant en clair en base. TTL via
-- expires_at, purge opportuniste bornée dans rate-limit.js.
CREATE TABLE IF NOT EXISTS rate_limit_buckets (
  bucket_key TEXT PRIMARY KEY,
  count INTEGER NOT NULL DEFAULT 0,
  window_start TIMESTAMPTZ NOT NULL,
  expires_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_rate_limit_buckets_expires
  ON rate_limit_buckets (expires_at);

-- B05 : compteur journalier atomique des numéros de commande
-- (UPSERT RETURNING, fini le MAX(daily_number)+1 non atomique) +
-- jour de commande explicite (America/Toronto) pour la contrainte
-- unique (jour, numéro). Compteur amorcé depuis l'existant pour ne
-- jamais réémettre un numéro déjà utilisé aujourd'hui.
ALTER TABLE orders ADD COLUMN IF NOT EXISTS order_day DATE;
-- Backfill gardé : si des doublons historiques (jour, numéro)
-- existent et que l'index unique est déjà là, on ne casse pas le
-- démarrage — les lignes en double restent sans order_day
-- (nettoyage manuel), les nouvelles commandes le posent toujours.
DO $$
BEGIN
  BEGIN
    UPDATE orders
       SET order_day = (created_at::timestamptz
                        AT TIME ZONE 'America/Toronto')::date
     WHERE order_day IS NULL AND created_at IS NOT NULL;
  EXCEPTION WHEN unique_violation THEN
    RAISE NOTICE 'backfill order_day partiel : doublons (jour, daily_number) historiques';
  END;
END $$;
CREATE TABLE IF NOT EXISTS order_daily_counters (
  day DATE PRIMARY KEY,
  last_number INTEGER NOT NULL DEFAULT 0
);
INSERT INTO order_daily_counters (day, last_number)
SELECT order_day, MAX(daily_number)
  FROM orders
 WHERE order_day IS NOT NULL AND daily_number IS NOT NULL
 GROUP BY order_day
ON CONFLICT (day) DO UPDATE
  SET last_number = GREATEST(order_daily_counters.last_number,
                             EXCLUDED.last_number);
-- Index unique gardé : si des doublons historiques existent, on ne
-- casse pas le démarrage (le compteur atomique garantit l'unicité
-- des NOUVEAUX numéros) ; l'absence d'index est alors visible ici.
DO $$
BEGIN
  BEGIN
    CREATE UNIQUE INDEX IF NOT EXISTS idx_orders_day_daily_number
      ON orders (order_day, daily_number)
      WHERE daily_number IS NOT NULL AND order_day IS NOT NULL;
  EXCEPTION WHEN unique_violation THEN
    RAISE NOTICE 'idx_orders_day_daily_number non créé : doublons historiques (jour, daily_number) à nettoyer manuellement';
  END;
END $$;

-- B06 : motif de masquage visible par l'auteur de l'avis
-- (/reviews/mine inclut les avis masqués avec leur motif).
ALTER TABLE reviews ADD COLUMN IF NOT EXISTS moderation_reason TEXT;

-- S07 : identités OAuth stables (issuer, sub) — plus de liaison
-- automatique sur le seul courriel. Liaison explicite authentifiée
-- via POST /api/auth/oauth/link. Les colonnes historiques
-- google_email / apple_sub restent remplies pour compatibilité.
CREATE TABLE IF NOT EXISTS oauth_identities (
  id SERIAL PRIMARY KEY,
  issuer TEXT NOT NULL,
  sub TEXT NOT NULL,
  customer_id INTEGER NOT NULL REFERENCES customers(id) ON DELETE CASCADE,
  email TEXT,
  created_at TEXT NOT NULL,
  UNIQUE (issuer, sub),
  UNIQUE (customer_id, issuer)
);
CREATE INDEX IF NOT EXISTS idx_oauth_identities_customer
  ON oauth_identities (customer_id);
-- Rattachement des comptes Apple historiques (apple_sub déjà lié
-- par l'ancien flux) : préserve les connexions existantes.
INSERT INTO oauth_identities (issuer, sub, customer_id, email, created_at)
SELECT 'https://appleid.apple.com', apple_sub, id, google_email,
       now()::text
  FROM customers
 WHERE apple_sub IS NOT NULL AND apple_sub <> ''
ON CONFLICT (issuer, sub) DO NOTHING;

-- I01 : outbox transactionnelle notifications/reçus. L'événement
-- est écrit en base (dans la transaction métier quand c'est
-- possible, sinon juste après commit avec clé unique) puis livré
-- par un worker avec retry/backoff. event_key unique = pas de
-- double événement métier. Payload minimal (ids/statuts, pas de
-- contenu personnel : le worker relit la commande).
CREATE TABLE IF NOT EXISTS notification_outbox (
  id SERIAL PRIMARY KEY,
  event_key TEXT NOT NULL UNIQUE,
  type TEXT NOT NULL,
  payload JSONB NOT NULL DEFAULT '{}'::jsonb,
  status TEXT NOT NULL DEFAULT 'pending'
    CHECK (status IN ('pending', 'processing', 'sent', 'dead')),
  attempts INTEGER NOT NULL DEFAULT 0,
  next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  last_error TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  sent_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_notification_outbox_due
  ON notification_outbox (status, next_attempt_at);

-- I01 : réservation d'envoi du reçu distincte de l'envoi réussi.
-- receipt_email_sent_at ne signifie plus que « réellement envoyé » ;
-- un crash entre réservation et envoi laisse une réservation
-- périmée reprenable par le worker, pas un reçu faussement envoyé.
ALTER TABLE orders ADD COLUMN IF NOT EXISTS receipt_email_claimed_at TEXT;

-- =====================================================================
-- LIV P0 revue ChatGPT 0.9.2 (2026-12-28) : LIV-OFFER-02,
-- LIV-TRIP-03, LIV-TRIP-02. Additif et idempotent.
-- =====================================================================
INSERT INTO schema_migrations (key, applied_at)
VALUES ('0003-liv-offer02-trip03-trip02', now()::text)
ON CONFLICT (key) DO NOTHING;

-- LIV-TRIP-03 : étape de trajet distincte du statut commande.
-- en_route_commerce (démarré, pas encore ramassé),
-- ramassage_confirme (picked_up_at posé), en_livraison (vers le
-- client). NULL = pas encore démarré / anciennes commandes.
ALTER TABLE orders ADD COLUMN IF NOT EXISTS courier_trip_stage TEXT;
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint
                 WHERE conname = 'orders_courier_trip_stage_check') THEN
    ALTER TABLE orders ADD CONSTRAINT orders_courier_trip_stage_check
      CHECK (courier_trip_stage IS NULL OR courier_trip_stage IN
        ('en_route_commerce', 'ramassage_confirme', 'en_livraison'));
  END IF;
END $$;
-- Rétro-remplissage honnête : en livraison avec ramassage prouvé
-- = en_livraison ; sans ramassage = en_route_commerce.
UPDATE orders SET courier_trip_stage = 'en_livraison'
 WHERE status = 'en_livraison' AND picked_up_at IS NOT NULL
   AND courier_trip_stage IS NULL;
UPDATE orders SET courier_trip_stage = 'en_route_commerce'
 WHERE status = 'en_livraison' AND picked_up_at IS NULL
   AND courier_trip_stage IS NULL;

-- LIV-TRIP-02 : incident SAV créé par le livreur (dépôt bloqué
-- paiement dû, décision Riad 2026-12-28). Ticket lié au livreur
-- et à la commande ; customer_id devient nullable (commandes
-- manuelles sans compte client).
ALTER TABLE support_tickets
  ADD COLUMN IF NOT EXISTS courier_id INTEGER
  REFERENCES couriers(id) ON DELETE SET NULL;
ALTER TABLE support_tickets ALTER COLUMN customer_id DROP NOT NULL;
CREATE INDEX IF NOT EXISTS idx_support_tickets_courier
  ON support_tickets (courier_id, id DESC);

-- Paiement comptant et débit réservés aux clients vérifiés par pièce
-- d'identité (décision Riad 2026-12-28). Minimisation Loi 25 :
-- aucun numéro de pièce stocké ; image privée supprimée après
-- décision, seuls statut/type/dates/admin/motif subsistent.
ALTER TABLE customers ADD COLUMN IF NOT EXISTS
  identity_verification_status TEXT NOT NULL DEFAULT 'none';
ALTER TABLE customers ADD COLUMN IF NOT EXISTS
  identity_document_type TEXT;
ALTER TABLE customers ADD COLUMN IF NOT EXISTS
  identity_image_key TEXT;
ALTER TABLE customers ADD COLUMN IF NOT EXISTS
  identity_consent_at TEXT;
ALTER TABLE customers ADD COLUMN IF NOT EXISTS
  identity_submitted_at TEXT;
ALTER TABLE customers ADD COLUMN IF NOT EXISTS
  identity_decided_at TEXT;
ALTER TABLE customers ADD COLUMN IF NOT EXISTS
  identity_decided_by TEXT;
ALTER TABLE customers ADD COLUMN IF NOT EXISTS
  identity_refusal_reason TEXT;
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint
                 WHERE conname = 'customers_identity_status_check') THEN
    ALTER TABLE customers ADD CONSTRAINT customers_identity_status_check
      CHECK (identity_verification_status IN
        ('none', 'pending', 'verified', 'refused'));
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_constraint
                 WHERE conname = 'customers_identity_doc_check') THEN
    ALTER TABLE customers ADD CONSTRAINT customers_identity_doc_check
      CHECK (identity_document_type IS NULL OR identity_document_type IN
        ('passport', 'driver_license'));
  END IF;
END $$;
CREATE INDEX IF NOT EXISTS idx_customers_identity_status
  ON customers (identity_verification_status, id);

-- ID-PRIV-01 + LIV-TRIP-02 résiduel (revue ChatGPT 0.9.4,
-- 2026-12-28) : suppression de pièce en quarantaine traçable
-- (métadonnée privée conservée jusqu'à suppression disque
-- confirmée, jamais d'orphelin public) ; consigne de dépôt
-- enregistrée par le CLIENT (checkout ou modification
-- authentifiée), la seule déclaration du livreur ne suffit plus.
ALTER TABLE uploaded_files ADD COLUMN IF NOT EXISTS
  deletion_pending BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE uploaded_files ADD COLUMN IF NOT EXISTS
  deletion_requested_at TEXT;
-- ID-PRIV-01-R1 (2026-12-29) : tombstone durable + alerte admin.
ALTER TABLE uploaded_files ADD COLUMN IF NOT EXISTS
  deletion_attempts INTEGER NOT NULL DEFAULT 0;
ALTER TABLE uploaded_files ADD COLUMN IF NOT EXISTS
  deletion_last_attempt_at TEXT;
ALTER TABLE uploaded_files ADD COLUMN IF NOT EXISTS
  deletion_last_error TEXT;
ALTER TABLE orders ADD COLUMN IF NOT EXISTS
  dropoff_customer_authorized BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE orders ADD COLUMN IF NOT EXISTS
  dropoff_instruction TEXT;
ALTER TABLE orders ADD COLUMN IF NOT EXISTS
  dropoff_instruction_at TEXT;
ALTER TABLE orders ADD COLUMN IF NOT EXISTS
  dropoff_instruction_source TEXT;

-- Règle livreur Riad 2026-12-30 (0.9.8) : propriété du véhicule.
-- 'personnel' (défaut, modèle actuel) = sa voiture, commission,
-- montant complet (livraison + pourboire + complément).
-- 'soukly' = voiture à Soukly, payé à l'heure hors app, gain
-- dans l'app = pourboire seulement, livraison pour Soukly.
-- Réglable par l'admin seulement. Snapshot sur la commande à
-- l'assignation (et sur l'offre batching à la proposition) :
-- l'historique ne change pas si le type change après.
ALTER TABLE couriers ADD COLUMN IF NOT EXISTS
  vehicle_ownership TEXT NOT NULL DEFAULT 'personnel';
ALTER TABLE orders ADD COLUMN IF NOT EXISTS
  courier_vehicle_ownership TEXT;
ALTER TABLE batching_offers ADD COLUMN IF NOT EXISTS
  courier_vehicle_ownership TEXT;
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint
                 WHERE conname = 'couriers_vehicle_ownership_check') THEN
    ALTER TABLE couriers ADD CONSTRAINT
      couriers_vehicle_ownership_check
      CHECK (vehicle_ownership IN ('personnel', 'soukly'));
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_constraint
                 WHERE conname = 'orders_courier_vehicle_ownership_check') THEN
    ALTER TABLE orders ADD CONSTRAINT
      orders_courier_vehicle_ownership_check
      CHECK (courier_vehicle_ownership IS NULL
        OR courier_vehicle_ownership IN ('personnel', 'soukly'));
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_constraint
                 WHERE conname = 'batching_offers_vehicle_ownership_check') THEN
    ALTER TABLE batching_offers ADD CONSTRAINT
      batching_offers_vehicle_ownership_check
      CHECK (courier_vehicle_ownership IS NULL
        OR courier_vehicle_ownership IN ('personnel', 'soukly'));
  END IF;
END $$;
