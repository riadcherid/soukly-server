// Page de suivi client sans compte (v29) : le commerce partage le
// lien /track/<jeton> au client d'une commande par téléphone.
// Statut + position du livreur quand en route, rien d'autre.
// HTML statique : le jeton est lu côté navigateur depuis l'URL,
// aucune donnée injectée côté serveur.
export const TRACKING_HTML = `<!DOCTYPE html>
<html lang="fr">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Soukly — Suivi de votre livraison</title>
<style>
  body { font-family: system-ui, sans-serif; margin: 0; background: #fff; color: #262626; }
  header { background: #E32636; color: #fff; padding: 20px; }
  header h1 { margin: 0; font-size: 24px; }
  main { padding: 20px; max-width: 560px; margin: 0 auto; }
  #status { font-size: 22px; font-weight: 700; margin: 12px 0; }
  .muted { color: #666; }
  a.btn { display: inline-block; background: #E32636; color: #fff; text-decoration: none;
          padding: 12px 18px; border-radius: 10px; font-weight: 600; margin-top: 16px; }
</style>
</head>
<body>
<header><h1>soukly</h1></header>
<main>
  <p class="muted" id="merchant"></p>
  <p id="status">Chargement du suivi…</p>
  <p id="courier"></p>
  <p id="amount" class="muted"></p>
  <p id="map"></p>
  <p class="muted">Cette page se met à jour automatiquement.</p>
</main>
<script>
  var token = location.pathname.split('/').pop();
  function money(cents) {
    return (cents / 100).toFixed(2).replace('.', ',') + ' $';
  }
  function refresh() {
    fetch('/api/track/' + encodeURIComponent(token))
      .then(function (r) { return r.json(); })
      .then(function (data) {
        if (!data.ok) {
          document.getElementById('status').textContent = 'Lien de suivi introuvable.';
          return;
        }
        var t = data.tracking;
        document.getElementById('merchant').textContent =
          t.merchant_name ? 'Commande chez ' + t.merchant_name : '';
        document.getElementById('status').textContent = t.status_label;
        document.getElementById('courier').textContent =
          t.courier_first_name ? 'Votre livreur : ' + t.courier_first_name : '';
        var amount = '';
        if (t.amount_cents != null) {
          amount = 'Montant à payer à la livraison : ' + money(t.amount_cents) +
            (t.payment_method === 'debit' ? ' (débit)' : ' (comptant)');
        }
        document.getElementById('amount').textContent = amount;
        var map = document.getElementById('map');
        map.textContent = '';
        if (t.courier_position) {
          var a = document.createElement('a');
          a.className = 'btn';
          a.target = '_blank';
          a.rel = 'noopener';
          a.href = 'https://www.google.com/maps?q=' +
            t.courier_position.lat + ',' + t.courier_position.lng;
          a.textContent = 'Voir le livreur sur la carte';
          map.appendChild(a);
        }
      })
      .catch(function () {
        document.getElementById('status').textContent =
          'Suivi momentanément indisponible, réessayez dans un instant.';
      });
  }
  refresh();
  setInterval(refresh, 15000);
</script>
</body>
</html>`;
