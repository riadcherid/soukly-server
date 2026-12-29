// Serveur API REST Soukly — appli mobile (Flutter, Android + iOS).
// Voir plan : ../files/plan-appli-mobile-flutter.md (§4 tableau des routes).
import 'dotenv/config';
import express from 'express';
import { get, initSchema } from './db.js';
import { checkReadiness, SERVER_VERSION } from './ops.js';
import { seedCatalogIfEmpty, syncCatalogCategories, syncProductImages, syncReceiptProducts } from './seed.js';
import { catalogRouter } from './catalog.js';
import { authRouter } from './auth.js';
import { ordersRouter } from './orders.js';
import { adminRouter } from './admin.js';
import { courierRouter } from './courier.js';
import { fcmStatus, notificationsRouter } from './notifications.js';
import { googleRouter } from './google.js';
import { imagesRouter, uploadRouter } from './photos.js';
import { quoteFees } from './fees.js';
import { rateLimit } from './rate-limit.js';
import { PRIVACY_HTML } from './privacy.js';
import { TRACKING_HTML } from './tracking.js';
import { addressRouter } from './address.js';
import { reportsRouter } from './reports.js';
import { statsRouter } from './stats.js';
import { messagesRouter } from './messages.js';
import { merchantsRouter, adminMerchantsRouter } from './merchants.js';
import { reviewsRouter, adminReviewsRouter } from './reviews.js';
import { favoritesRouter } from './favorites.js';
import { authV2Router, adminAccountsRouter } from './auth-v2.js';
import { identityRouter, migrateIdentities } from './identity.js';
import { adminBatchingRouter, batchingRouter } from './batching.js';
import { adminSupportRouter, supportRouter } from './support.js';
import { adminFinanceRouter, financeRouter } from './finance-routes.js';

await initSchema();

// Identité unique multirôle (v28) : rattache les comptes
// historiques (client/commerce/livreur) par courriel, idempotent.
// Un échec ne bloque pas le démarrage : les anciennes connexions
// par rôle continuent et le rattachement se refait à la session.
try {
  const migrated = await migrateIdentities();
  console.log('[identity] rattachement multirôle :', migrated);
} catch (err) {
  console.error('[identity] migration multirôle échouée :', err.message);
}

// Base neuve (ex. premier démarrage sur Render) : on remplit le catalogue
// depuis catalog.json. Sinon on ne touche à rien (prix du matin préservés).
await seedCatalogIfEmpty();

// Photos ajoutées au catalogue depuis le dernier déploiement : on
// remplit image_key quand il est vide, sans toucher aux prix ni aux dispos.
await syncProductImages();

// Refonte des rayons (v0.7.18) : ne fait quelque chose que si le rayon
// « poulet » existe encore en base (nouvelle liste de 18 rayons).
await syncCatalogCategories();

// Nouveaux produits des reçus Épilys (v0.7.11) : insère les absents,
// remplit les prix encore à 0, sans jamais écraser un prix ni une dispo.
await syncReceiptProducts();

const app = express();
// Derrière le proxy Render (une seule couche) : req.ip = IP réelle
// du client, nécessaire au rate limiting par IP.
app.set('trust proxy', 1);
app.disable('x-powered-by');
app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  next();
});
app.use(express.json({ limit: '2mb' }));

// CORS (v0.7.16) : le futur site web public (page statique hébergée
// ailleurs) appelle l'API directement depuis le navigateur. Le catalogue
// est déjà public et les commandes exigent un JWT — « * » ne change rien
// à l'authentification.
app.use('/api', (req, res, next) => {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PUT, PATCH, DELETE, OPTIONS');
  if (req.method === 'OPTIONS') {
    return res.sendStatus(204);
  }
  next();
});

// Liveness (B04) : le processus répond. Ne vérifie ni la base
// ni les services — c'est le rôle de /api/ready.
app.get('/api/health', (req, res) => {
  res.json({ ok: true, service: 'soukly-server', version: SERVER_VERSION });
});

// Readiness (B04) : SELECT 1 PostgreSQL + état minimal sans
// secrets. 503 si la base ne répond pas (aucune commande ne
// peut être conservée), 200 sinon. SMS non configuré rapporté
// tel quel (différé par décision Riad, jamais simulé).
app.get('/api/ready', async (req, res) => {
  const { status, body } = await checkReadiness({
    query: (sql) => get(sql),
  });
  res.status(status).json(body);
});

// Page de confidentialité (URL exigée par Google Play et l'App Store).
app.get('/privacy', (req, res) => {
  res.type('html').send(PRIVACY_HTML);
});

// Suivi client sans compte (lien partagé par le commerce, v29).
app.get('/track/:token', (req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  res.type('html').send(TRACKING_HTML);
});

app.use('/api', catalogRouter);
app.use('/api', authRouter);
app.use('/api', authV2Router);
app.use('/api', identityRouter);
app.use('/api', ordersRouter);
app.use('/api', courierRouter);
app.use('/api', notificationsRouter);
app.use('/api', messagesRouter);
app.use('/api', merchantsRouter);
app.use('/api', reviewsRouter);
app.use('/api', favoritesRouter);
app.use('/api', batchingRouter);
app.use('/api', financeRouter);
app.use('/api', addressRouter);
app.use('/api', supportRouter);
app.use('/api/admin', adminRouter);
app.use('/api/admin', uploadRouter);
app.use('/api/admin', reportsRouter);
app.use('/api/admin', statsRouter);
app.use('/api/admin', adminMerchantsRouter);
app.use('/api/admin', adminAccountsRouter);
app.use('/api/admin', adminReviewsRouter);
app.use('/api/admin', adminBatchingRouter);
app.use('/api/admin', adminFinanceRouter);
app.use('/api/admin', adminSupportRouter);
app.use('/api/images', imagesRouter);
app.use('/api', googleRouter);

app.post('/api/fees/quote', rateLimit({ max: 120 }), (req, res) => {
  const { postal_code, mode } = req.body || {};
  if (mode !== 'livraison' && mode !== 'cueillette') {
    return res.status(400).json({ ok: false, error: 'mode_invalid' });
  }
  return res.json({ ok: true, ...quoteFees({ postal_code, mode }) });
});

// 404 JSON pour les routes API inconnues.
app.use('/api', (req, res) => {
  res.status(404).json({ ok: false, error: 'not_found' });
});

// Gestionnaire d'erreurs — jamais de trace brute au client.
app.use((err, req, res, next) => {
  if (err?.type === 'entity.parse.failed' || err instanceof SyntaxError) {
    return res.status(400).json({ ok: false, error: 'json_invalid' });
  }
  if (err?.type === 'entity.too.large') {
    return res.status(413).json({ ok: false, error: 'body_too_large' });
  }
  console.error(err);
  return res.status(500).json({ ok: false, error: 'internal_error' });
});

const PORT = Number(process.env.PORT || 3000);
app.listen(PORT, () => {
  console.log(`Soukly API en écoute sur http://localhost:${PORT}`);
  // État FCM visible dès le démarrage dans les journaux Render :
  // sans FIREBASE_SERVICE_ACCOUNT_JSON, aucune notification ne part.
  const fcm = fcmStatus();
  console.log(
    fcm.configured
      ? `[fcm] notifications activées (projet ${fcm.project_id})`
      : `[fcm] notifications DÉSACTIVÉES (${fcm.reason}) — vérifier FIREBASE_SERVICE_ACCOUNT_JSON sur Render`,
  );
});
