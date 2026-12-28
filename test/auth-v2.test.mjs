// Tests auth v22 : validation d'inscription par rôle, adaptateur
// SMS (non configuré = aucun faux envoi), masquage, besoins de
// vérification, version de session, courriels de code étendus.
// Logique pure / fetch simulé, sans base (comme les autres tests).
import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import {
  PASSWORD_MIN_LENGTH,
  SMS_NOT_CONFIGURED_MESSAGE,
  accountNeeds,
  ageFromDateOfBirth,
  isDoubleVerified,
  isValidPhone,
  maskPhone,
  passwordResetOutcomeMetadata,
  validateV2Registration,
} from '../src/auth-v2.js';
import {
  isSmsConfigured,
  sendSms,
  smsConfig,
  toE164,
} from '../src/sms.js';
import { hashCode, sessionVersionMatches } from '../src/verification.js';
import {
  buildSecurityNotificationEmail,
  buildVerificationCodeEmail,
} from '../src/email.js';
import {
  adminEnvConfigured,
  normalizeAdminCourierEmail,
} from '../src/admin.js';
import { validateMerchantRegistration } from '../src/merchants.js';

const clientBody = {
  role: 'client',
  first_name: 'Test',
  last_name: 'Client',
  email: 'Test@Exemple.ca',
  phone: '+1 (514) 555-0100',
  password: 'mot-de-passe-long',
  password_confirmation: 'mot-de-passe-long',
  terms_accepted: true,
  language: 'fr',
};

test('inscription client valide : champs normalisés', () => {
  const { error, fields } = validateV2Registration(clientBody);
  assert.equal(error, undefined);
  assert.equal(fields.email, 'test@exemple.ca');
  assert.equal(fields.phone, '15145550100');
  assert.equal(fields.name, 'Test Client');
  assert.equal(fields.language, 'fr');
});

test('inscription : rôle, conditions, mot de passe 12+, confirmation', () => {
  assert.equal(PASSWORD_MIN_LENGTH, 12);
  assert.equal(
    validateV2Registration({ ...clientBody, role: 'admin' }).error,
    'role_invalid',
  );
  assert.equal(
    validateV2Registration({ ...clientBody, terms_accepted: false }).error,
    'terms_not_accepted',
  );
  assert.equal(
    validateV2Registration({
      ...clientBody,
      password: 'court12345', // 10 caractères
      password_confirmation: 'court12345',
    }).error,
    'password_too_short',
  );
  assert.equal(
    validateV2Registration({
      ...clientBody,
      password_confirmation: 'autre-mot-de-passe',
    }).error,
    'password_confirmation_mismatch',
  );
  assert.equal(
    validateV2Registration({ ...clientBody, email: 'pas-un-courriel' }).error,
    'email_invalid',
  );
  assert.equal(
    validateV2Registration({ ...clientBody, phone: '12345' }).error,
    'phone_invalid',
  );
  assert.equal(
    validateV2Registration({ ...clientBody, first_name: ' ' }).error,
    'name_required',
  );
  assert.equal(
    validateV2Registration({ ...clientBody, language: 'es' }).error,
    'language_invalid',
  );
  // Langue absente = français par défaut.
  const { language, ...sansLangue } = clientBody;
  assert.equal(validateV2Registration(sansLangue).fields.language, 'fr');
});

test('inscription commerce : sous-objet merchant validé', () => {
  const body = {
    ...clientBody,
    role: 'merchant',
    merchant: {
      name: 'Marché Test Halal',
      type: 'marche',
      address: '123 rue Test',
      city: 'Laval',
      postal_code: 'H7N 1A1',
      description: 'Produits maghrébins',
    },
  };
  const { error, fields } = validateV2Registration(body);
  assert.equal(error, undefined);
  assert.equal(fields.merchant.type, 'marche');
  assert.equal(
    validateV2Registration({
      ...body,
      merchant: { ...body.merchant, type: 'autre' },
    }).error,
    'type_invalid',
  );
  assert.equal(
    validateV2Registration({ ...body, merchant: { type: 'marche' } }).error,
    'name_required',
  );
  assert.equal(
    validateV2Registration({
      ...body,
      merchant: { ...body.merchant, city: '' },
    }).error,
    'city_required',
  );
});

test('inscription livreur : naissance 18+, adresse, véhicule', () => {
  const body = {
    ...clientBody,
    role: 'courier',
    courier: {
      date_of_birth: '1990-05-01',
      address: '456 rue Test',
      city: 'Montréal',
      postal_code: 'H2X 1Y1',
      vehicle_type: 'auto',
      license_number: 'A1234-567890-01',
      insurance_number: 'POL-123',
    },
  };
  const { error, fields } = validateV2Registration(body);
  assert.equal(error, undefined);
  assert.equal(fields.courier.vehicle_type, 'auto');
  assert.equal(
    validateV2Registration({
      ...body,
      courier: { ...body.courier, date_of_birth: '01/05/1990' },
    }).error,
    'date_of_birth_invalid',
  );
  const dans10Ans = new Date();
  dans10Ans.setFullYear(dans10Ans.getFullYear() - 10);
  const jeune = dans10Ans.toISOString().slice(0, 10);
  assert.equal(
    validateV2Registration({
      ...body,
      courier: { ...body.courier, date_of_birth: jeune },
    }).error,
    'courier_too_young',
  );
  assert.equal(
    validateV2Registration({
      ...body,
      courier: { ...body.courier, vehicle_type: '' },
    }).error,
    'vehicle_type_required',
  );
  assert.equal(ageFromDateOfBirth('2000-02-30'), null);
  assert.equal(ageFromDateOfBirth('2999-01-01'), null);
});

test('ancien endpoint commerce : mot de passe 12+ aussi', () => {
  const body = {
    name: 'Marché Test',
    type: 'marche',
    address: '1 rue A',
    city: 'Laval',
    postal_code: 'H7N 1A1',
    phone: '5145550100',
    email: 'a@exemple.ca',
    password: 'motdepasse1', // 11 caractères : refusé depuis la v22
  };
  assert.equal(validateMerchantRegistration(body).error, 'password_too_short');
  assert.equal(
    validateMerchantRegistration({ ...body, password: 'motdepasse123' }).error,
    undefined,
  );
});

test('besoins de vérification et double vérification', () => {
  assert.deepEqual(accountNeeds({}), ['email', 'phone']);
  assert.deepEqual(
    accountNeeds({ email_verified_at: '2026-12-26T00:00:00Z' }),
    ['phone'],
  );
  assert.deepEqual(
    accountNeeds({
      email_verified_at: '2026-12-26T00:00:00Z',
      phone_verified_at: '2026-12-26T00:00:00Z',
    }),
    [],
  );
  assert.equal(isDoubleVerified({}), false);
  assert.equal(
    isDoubleVerified({
      email_verified_at: 'x',
      phone_verified_at: 'y',
    }),
    true,
  );
});

test('masquage téléphone et validation', () => {
  assert.equal(maskPhone('5145550100'), '+1 514 *** **00');
  assert.equal(maskPhone('15145550100'), '+1 514 *** **00');
  assert.equal(maskPhone(''), '***');
  assert.equal(isValidPhone('+1 (514) 555-0100'), true);
  assert.equal(isValidPhone('514555010'), false);
});

test('hash de code : SHA-256, jamais le code en clair', () => {
  const expected = crypto.createHash('sha256').update('123456').digest('hex');
  assert.equal(hashCode('123456'), expected);
  assert.notEqual(hashCode('123456'), '123456');
});

test('version de session : anciens JWT sans sv = version 0', () => {
  assert.equal(sessionVersionMatches({}, { session_version: 0 }), true);
  assert.equal(sessionVersionMatches({}, {}), true);
  assert.equal(sessionVersionMatches({}, { session_version: 2 }), false);
  assert.equal(sessionVersionMatches({ sv: 2 }, { session_version: 2 }), true);
  assert.equal(sessionVersionMatches({ sv: 1 }, { session_version: 2 }), false);
  assert.equal(sessionVersionMatches({ sv: 'x' }, { session_version: 0 }), false);
});

test('SMS non configuré : aucun faux envoi', async () => {
  assert.equal(isSmsConfigured({}), false);
  assert.deepEqual(smsConfig({}).missing, ['SMS_PROVIDER']);
  assert.equal(
    smsConfig({ SMS_PROVIDER: 'twilio', TWILIO_ACCOUNT_SID: 'ACx' }).configured,
    false,
  );
  assert.ok(
    smsConfig({ SMS_PROVIDER: 'twilio', TWILIO_ACCOUNT_SID: 'ACx' })
      .missing.includes('TWILIO_AUTH_TOKEN'),
  );
  let fetchCalled = false;
  const result = await sendSms(
    { to: '5145550100', body: 'code 123456' },
    {},
    async () => {
      fetchCalled = true;
      throw new Error('ne doit pas être appelé');
    },
  );
  assert.equal(result.ok, false);
  assert.equal(result.error, 'sms_not_configured');
  assert.equal(fetchCalled, false);
  assert.equal(
    SMS_NOT_CONFIGURED_MESSAGE,
    'La vérification par SMS arrive bientôt. Votre compte est créé mais pas encore activé.',
  );
});

test('SMS configuré : les trois fournisseurs', () => {
  assert.equal(
    isSmsConfigured({
      SMS_PROVIDER: 'twilio',
      TWILIO_ACCOUNT_SID: 'ACx',
      TWILIO_AUTH_TOKEN: 'secret',
      TWILIO_FROM_NUMBER: '+15145550199',
    }),
    true,
  );
  assert.equal(
    isSmsConfigured({
      SMS_PROVIDER: 'vonage',
      VONAGE_API_KEY: 'k',
      VONAGE_API_SECRET: 's',
      VONAGE_FROM: 'Soukly',
    }),
    true,
  );
  assert.equal(
    isSmsConfigured({
      SMS_PROVIDER: 'brevo',
      BREVO_API_KEY: 'k',
      BREVO_SMS_SENDER: 'Soukly',
    }),
    true,
  );
  assert.equal(isSmsConfigured({ SMS_PROVIDER: 'autre' }), false);
});

test('toE164 : Canada par défaut', () => {
  assert.equal(toE164('5145550100'), '+15145550100');
  assert.equal(toE164('1 (514) 555-0100'), '+15145550100');
  assert.equal(toE164('+33 6 12 34 56 78'), '+33612345678');
  assert.equal(toE164('123'), null);
});

test('envoi Twilio : Basic auth + formulaire, numéro E.164', async () => {
  let seen;
  const env = {
    SMS_PROVIDER: 'twilio',
    TWILIO_ACCOUNT_SID: 'ACtest',
    TWILIO_AUTH_TOKEN: 'jeton-test',
    TWILIO_FROM_NUMBER: '+15145550199',
  };
  const result = await sendSms(
    { to: '5145550100', body: 'Soukly : code 123456' },
    env,
    async (url, options) => {
      seen = { url, options };
      return { ok: true, status: 201, json: async () => ({ sid: 'SM1' }) };
    },
  );
  assert.equal(result.ok, true);
  assert.equal(result.id, 'SM1');
  assert.ok(seen.url.includes('/Accounts/ACtest/Messages.json'));
  assert.equal(
    seen.options.headers.Authorization,
    `Basic ${Buffer.from('ACtest:jeton-test').toString('base64')}`,
  );
  const form = new URLSearchParams(seen.options.body);
  assert.equal(form.get('To'), '+15145550100');
  assert.equal(form.get('From'), '+15145550199');
});

test('envoi Vonage : statut 0 accepté, autre statut refusé', async () => {
  const env = {
    SMS_PROVIDER: 'vonage',
    VONAGE_API_KEY: 'k',
    VONAGE_API_SECRET: 's',
    VONAGE_FROM: 'Soukly',
  };
  const ok = await sendSms({ to: '5145550100', body: 'x' }, env, async () => ({
    ok: true,
    status: 200,
    json: async () => ({ messages: [{ status: '0', 'message-id': 'M1' }] }),
  }));
  assert.equal(ok.ok, true);
  const ko = await sendSms({ to: '5145550100', body: 'x' }, env, async () => ({
    ok: true,
    status: 200,
    json: async () => ({ messages: [{ status: '4' }] }),
  }));
  assert.equal(ko.ok, false);
  assert.equal(ko.error, 'sms_send_failed');
});

test('envoi Brevo SMS : en-tête api-key, destinataire sans +', async () => {
  let seen;
  const env = {
    SMS_PROVIDER: 'brevo',
    BREVO_API_KEY: 'cle-test',
    BREVO_SMS_SENDER: 'Soukly',
  };
  const result = await sendSms(
    { to: '5145550100', body: 'Soukly : code 123456' },
    env,
    async (url, options) => {
      seen = { url, options };
      return { ok: true, status: 201, json: async () => ({ messageId: 42 }) };
    },
  );
  assert.equal(result.ok, true);
  assert.equal(seen.options.headers['api-key'], 'cle-test');
  const payload = JSON.parse(seen.options.body);
  assert.equal(payload.recipient, '15145550100');
  assert.equal(payload.sender, 'Soukly');
  assert.equal(payload.type, 'transactional');
});

test('échec réseau SMS : erreur propre, pas d’exception', async () => {
  const env = {
    SMS_PROVIDER: 'brevo',
    BREVO_API_KEY: 'cle-test',
    BREVO_SMS_SENDER: 'Soukly',
  };
  const result = await sendSms({ to: '5145550100', body: 'x' }, env, async () => {
    throw new Error('réseau coupé');
  });
  assert.equal(result.ok, false);
  assert.equal(result.error, 'sms_send_failed');
});

test('courriels de code : nouveaux buts, anciens inchangés', () => {
  const register = buildVerificationCodeEmail({ purpose: 'register', code: '123456' });
  assert.equal(register.subject, 'Soukly — Votre code de vérification');
  assert.ok(register.text.includes('123456'));
  const login = buildVerificationCodeEmail({ purpose: 'login', code: '123456' });
  assert.equal(login.subject, 'Soukly — Code de connexion');
  const reset = buildVerificationCodeEmail({ purpose: 'reset', code: '654321' });
  assert.ok(reset.subject.includes('Réinitialisation'));
  assert.ok(reset.text.includes('654321'));
  const mfa = buildVerificationCodeEmail({ purpose: 'admin_mfa', code: '111222' });
  assert.ok(mfa.subject.includes('administrateur'));
  const change = buildVerificationCodeEmail({ purpose: 'change_email', code: '333444' });
  assert.ok(change.text.includes('333444'));
});

test('notification de sécurité : aucun code, avis clair', () => {
  const mail = buildSecurityNotificationEmail({ event: 'password_reset' });
  assert.ok(mail.text.includes('réinitialisé'));
  assert.ok(mail.text.includes("Si ce n'était pas vous"));
});

test('config admin env : courriel + hash requis', () => {
  assert.equal(adminEnvConfigured({}), false);
  assert.equal(adminEnvConfigured({ ADMIN_EMAIL: 'a@exemple.ca' }), false);
  assert.equal(
    adminEnvConfigured({
      ADMIN_EMAIL: 'a@exemple.ca',
      ADMIN_PASSWORD_HASH: '$2a$10$hash',
    }),
    true,
  );
});

test('mot de passe oublié : résultat journalisable sans code ni adresse', () => {
  assert.deepEqual(passwordResetOutcomeMetadata({ ok: true }), {
    outcome: 'sent',
  });
  assert.deepEqual(
    passwordResetOutcomeMetadata({ ok: false, error: 'email_not_configured' }),
    { outcome: 'failed', error: 'email_not_configured' },
  );
  assert.deepEqual(passwordResetOutcomeMetadata(null), {
    outcome: 'failed',
    error: 'internal_error',
  });
});

test('livreur créé par admin : courriel optionnel normalisé', () => {
  assert.equal(normalizeAdminCourierEmail(undefined), null);
  assert.equal(normalizeAdminCourierEmail('  '), null);
  assert.equal(
    normalizeAdminCourierEmail(' Livreur@Exemple.ca '),
    'livreur@exemple.ca',
  );
  assert.equal(normalizeAdminCourierEmail('pas-un-courriel'), undefined);
});

test('inscription commerce v2 : types multiples + café', () => {
  const body = {
    ...clientBody,
    role: 'merchant',
    merchant: {
      name: 'Marché Complet',
      types: ['cafe', 'marche', 'boucherie', 'cafe'],
      address: '123 rue Test',
      city: 'Laval',
      postal_code: 'H7N 1A1',
      description: '',
    },
  };
  const { error, fields } = validateV2Registration(body);
  assert.equal(error, undefined);
  assert.deepEqual(fields.merchant.types, ['marche', 'boucherie', 'cafe']);
  assert.equal(fields.merchant.type, 'marche');
  assert.equal(
    validateV2Registration({
      ...body,
      merchant: { ...body.merchant, types: [] },
    }).error,
    'types_required',
  );
});
