// Adaptateur SMS (auth v22) — envoi du code de vérification par
// téléphone. Aucun fournisseur n'est encore choisi par Riad : sans
// configuration, isSmsConfigured() est faux et sendSms() répond
// `sms_not_configured` SANS générer ni envoyer de faux code.
//
// Fournisseurs supportés (variable SMS_PROVIDER) :
// - twilio : TWILIO_ACCOUNT_SID + TWILIO_AUTH_TOKEN +
//   TWILIO_FROM_NUMBER (ou TWILIO_MESSAGING_SERVICE_SID)
// - vonage : VONAGE_API_KEY + VONAGE_API_SECRET + VONAGE_FROM
// - brevo  : BREVO_API_KEY + BREVO_SMS_SENDER (nom d'expéditeur,
//   11 caractères max, ou numéro international)
//
// Les clés vivent uniquement dans les variables d'environnement
// (Render) — jamais dans le code, jamais journalisées. Le corps du
// SMS (qui contient le code) n'est jamais journalisé non plus.

const SMS_TIMEOUT_MS = 15000;

export const SMS_PROVIDERS = ['twilio', 'vonage', 'brevo'];

const REQUIRED_ENV = {
  twilio: ['TWILIO_ACCOUNT_SID', 'TWILIO_AUTH_TOKEN'],
  vonage: ['VONAGE_API_KEY', 'VONAGE_API_SECRET', 'VONAGE_FROM'],
  brevo: ['BREVO_API_KEY', 'BREVO_SMS_SENDER'],
};

/// Configuration SMS lue depuis l'environnement (injectable pour
/// les tests). Renvoie { provider, configured, missing } :
/// `missing` liste les variables absentes (noms seulement, jamais
/// de valeurs).
export function smsConfig(env = process.env) {
  const provider = String(env.SMS_PROVIDER || '').trim().toLowerCase();
  if (!SMS_PROVIDERS.includes(provider)) {
    return { provider: provider || null, configured: false, missing: ['SMS_PROVIDER'] };
  }
  const missing = REQUIRED_ENV[provider].filter(
    (name) => !String(env[name] || '').trim(),
  );
  // Twilio exige un expéditeur : numéro OU Messaging Service.
  if (
    provider === 'twilio' &&
    !String(env.TWILIO_FROM_NUMBER || '').trim() &&
    !String(env.TWILIO_MESSAGING_SERVICE_SID || '').trim()
  ) {
    missing.push('TWILIO_FROM_NUMBER');
  }
  return { provider, configured: missing.length === 0, missing };
}

export function isSmsConfigured(env = process.env) {
  return smsConfig(env).configured;
}

/// Numéro stocké (chiffres seulement, ex. 5145550100) → format
/// international E.164 (+15145550100). Canada par défaut : 10
/// chiffres → +1 ; 11 chiffres commençant par 1 → +… ; sinon on
/// préfixe « + » aux chiffres tels quels (7 à 15 chiffres).
/// Renvoie null si le numéro est inutilisable.
export function toE164(phone) {
  const digits = String(phone || '').replace(/\D/g, '');
  if (digits.length === 10) return `+1${digits}`;
  if (digits.length === 11 && digits.startsWith('1')) return `+${digits}`;
  if (digits.length >= 7 && digits.length <= 15) return `+${digits}`;
  return null;
}

async function fetchWithTimeout(fetchImpl, url, options) {
  return fetchImpl(url, {
    ...options,
    signal: AbortSignal.timeout(SMS_TIMEOUT_MS),
  });
}

async function sendViaTwilio(env, fetchImpl, to, body) {
  const sid = String(env.TWILIO_ACCOUNT_SID).trim();
  const auth = Buffer.from(`${sid}:${String(env.TWILIO_AUTH_TOKEN).trim()}`)
    .toString('base64');
  const form = new URLSearchParams({ To: to, Body: body });
  if (String(env.TWILIO_MESSAGING_SERVICE_SID || '').trim()) {
    form.set('MessagingServiceSid', String(env.TWILIO_MESSAGING_SERVICE_SID).trim());
  } else {
    form.set('From', String(env.TWILIO_FROM_NUMBER).trim());
  }
  const resp = await fetchWithTimeout(
    fetchImpl,
    `https://api.twilio.com/2010-04-01/Accounts/${encodeURIComponent(sid)}/Messages.json`,
    {
      method: 'POST',
      headers: {
        Authorization: `Basic ${auth}`,
        'Content-Type': 'application/x-www-form-urlencoded',
      },
      body: form.toString(),
    },
  );
  const data = await resp.json().catch(() => null);
  if (!resp.ok) {
    return { ok: false, error: 'sms_send_failed', provider: 'twilio', status: resp.status };
  }
  return { ok: true, provider: 'twilio', id: data?.sid || null };
}

async function sendViaVonage(env, fetchImpl, to, body) {
  const resp = await fetchWithTimeout(fetchImpl, 'https://rest.nexmo.com/sms/json', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      api_key: String(env.VONAGE_API_KEY).trim(),
      api_secret: String(env.VONAGE_API_SECRET).trim(),
      from: String(env.VONAGE_FROM).trim(),
      // Vonage attend le numéro international sans « + ».
      to: to.replace(/^\+/, ''),
      text: body,
    }),
  });
  const data = await resp.json().catch(() => null);
  const message = data?.messages?.[0];
  // Vonage répond HTTP 200 même en échec : statut « 0 » = accepté.
  if (!resp.ok || !message || String(message.status) !== '0') {
    return { ok: false, error: 'sms_send_failed', provider: 'vonage', status: resp.status };
  }
  return { ok: true, provider: 'vonage', id: message['message-id'] || null };
}

async function sendViaBrevo(env, fetchImpl, to, body) {
  const resp = await fetchWithTimeout(
    fetchImpl,
    'https://api.brevo.com/v3/transactionalSMS/sms',
    {
      method: 'POST',
      headers: {
        'api-key': String(env.BREVO_API_KEY).trim(),
        'Content-Type': 'application/json',
        accept: 'application/json',
      },
      body: JSON.stringify({
        sender: String(env.BREVO_SMS_SENDER).trim(),
        // Brevo attend le numéro international sans « + ».
        recipient: to.replace(/^\+/, ''),
        content: body,
        type: 'transactional',
      }),
    },
  );
  const data = await resp.json().catch(() => null);
  if (!resp.ok) {
    return { ok: false, error: 'sms_send_failed', provider: 'brevo', status: resp.status };
  }
  return { ok: true, provider: 'brevo', id: data?.messageId || null };
}

/// Envoie un SMS. Ne lève jamais : renvoie { ok: true, provider, id }
/// ou { ok: false, error } avec `sms_not_configured` (aucun
/// fournisseur configuré — aucun faux envoi), `phone_invalid` ou
/// `sms_send_failed`. `env` et `fetchImpl` sont injectables (tests).
export async function sendSms({ to, body }, env = process.env, fetchImpl = fetch) {
  const { provider, configured } = smsConfig(env);
  if (!configured) return { ok: false, error: 'sms_not_configured' };
  const e164 = toE164(to);
  if (!e164) return { ok: false, error: 'phone_invalid' };
  try {
    if (provider === 'twilio') return await sendViaTwilio(env, fetchImpl, e164, body);
    if (provider === 'vonage') return await sendViaVonage(env, fetchImpl, e164, body);
    return await sendViaBrevo(env, fetchImpl, e164, body);
  } catch (err) {
    // Réseau / délai dépassé : message générique, jamais le corps
    // du SMS (il contient le code) ni les clés dans les journaux.
    console.error(`[sms] échec d'envoi via ${provider} :`, err?.name || 'erreur');
    return { ok: false, error: 'sms_send_failed', provider };
  }
}
