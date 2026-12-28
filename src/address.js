// Suggestions d'adresse pour la livraison, via OpenStreetMap Nominatim
// (gratuit, sans clé ni compte). C'est le serveur qui appelle Nominatim :
// l'appli n'a jamais besoin de l'appeler directement.
//
// Le client tape son adresse à la main et se trompe souvent de code
// postal (format A1A 1A1 requis, sinon la commande est refusée) : la
// suggestion remplit l'adresse ET le code postal d'un coup.
//
// La route ne fait jamais échouer le paiement : requête trop courte,
// erreur ou délai de Nominatim → liste vide, la saisie manuelle reste
// possible.
import express from 'express';
import { fetchJson } from './http.js';
import { rateLimit } from './rate-limit.js';

export const addressRouter = express.Router();

const NOMINATIM_URL = 'https://nominatim.openstreetmap.org/search';
const USER_AGENT = 'Soukly/1.0 (riadcherid@gmail.com)';
const TIMEOUT_MS = 5000;

// Une suggestion : adresse (rue + numéro), code postal et ville.
// Le code postal peut être absent (null) : l'appli ne remplit alors
// que l'adresse et le client tape le code postal à la main.
function toSuggestion(place) {
  const a = place.address || {};
  const house = a.house_number ? String(a.house_number) : '';
  const road = a.road ? String(a.road) : '';
  const address = [house, road].filter(Boolean).join(' ');
  if (!address) return null;
  const city =
    a.city || a.town || a.village || a.municipality || a.suburb || '';
  return {
    label: place.display_name || address,
    address,
    postal_code: a.postcode ? String(a.postcode) : null,
    city: String(city),
  };
}

addressRouter.get('/address/suggest', rateLimit({ max: 120 }), async (req, res) => {
  const q = String(req.query.q || '').trim();
  if (q.length < 3 || q.length > 200) {
    return res.json({ ok: true, suggestions: [] });
  }
  try {
    const params = new URLSearchParams({
      q,
      countrycodes: 'ca',
      addressdetails: '1',
      limit: '5',
      format: 'json',
    });
    const { ok, data } = await fetchJson(`${NOMINATIM_URL}?${params}`, {
      headers: {
        'User-Agent': USER_AGENT,
        'Accept-Language': 'fr',
      },
    }, TIMEOUT_MS);
    if (!ok || !Array.isArray(data)) {
      return res.json({ ok: true, suggestions: [] });
    }
    const suggestions = data
      .map(toSuggestion)
      .filter((s) => s !== null);
    return res.json({ ok: true, suggestions });
  } catch {
    return res.json({ ok: true, suggestions: [] });
  }
});

// --- Adresse complète partout (Riad, 2026-12-28) ---
// Rue, ville, code postal et pays — Canada par défaut — avec
// coordonnées GPS facultatives choisies sur la carte / par la
// position du téléphone. Validation partagée commerce, livreur,
// client et commande. Aucune clé Google Places : l'application
// ouvre Google Maps par lien (coordonnées ou adresse) et
// enregistre la position GPS choisie ; la suggestion automatique
// Google attendra la facturation Google Cloud de Riad (la
// suggestion Nominatim ci-dessus reste en place).

export const DEFAULT_COUNTRY = 'Canada';

/// Normalise un code postal canadien « A1A 1A1 », null si invalide.
export function normalizeCanadianPostalCode(value) {
  const compact = String(value || '')
    .toUpperCase()
    .replace(/\s+/g, '');
  if (!/^[A-Z]\d[A-Z]\d[A-Z]\d$/.test(compact)) return null;
  return `${compact.slice(0, 3)} ${compact.slice(3)}`;
}

/// Pays normalisé : vide/absent = Canada (défaut), « CA » = Canada,
/// sinon texte borné tel quel. null si trop long.
export function normalizeCountry(value) {
  const country = String(value || '').trim();
  if (!country) return DEFAULT_COUNTRY;
  if (country.length > 80) return null;
  if (/^(ca|canada)$/i.test(country)) return DEFAULT_COUNTRY;
  return country;
}

/// Coordonnées GPS facultatives : les deux ou aucune, bornées.
/// Renvoie { latitude, longitude } ou { error: 'position_invalid' }.
export function normalizeCoordinates(body) {
  const latRaw = body?.latitude;
  const lngRaw = body?.longitude;
  const latEmpty = latRaw == null || latRaw === '';
  const lngEmpty = lngRaw == null || lngRaw === '';
  if (latEmpty && lngEmpty) return { latitude: null, longitude: null };
  const latitude = Number(latRaw);
  const longitude = Number(lngRaw);
  if (
    latEmpty ||
    lngEmpty ||
    !Number.isFinite(latitude) ||
    latitude < -90 ||
    latitude > 90 ||
    !Number.isFinite(longitude) ||
    longitude < -180 ||
    longitude > 180
  ) {
    return { error: 'position_invalid' };
  }
  return { latitude, longitude };
}

/// Valide le bloc adresse d'une inscription (commerce, livreur) :
/// adresse + ville + code postal canadien obligatoires, pays
/// Canada par défaut, GPS facultatif. Renvoie { error } ou
/// { address } normalisée.
export function validateFullAddress(source) {
  const address = String(source?.address || '').trim();
  const city = String(source?.city || '').trim();
  if (!address) return { error: 'address_required' };
  if (address.length > 300) return { error: 'address_too_long' };
  if (!city) return { error: 'city_required' };
  if (city.length > 120) return { error: 'city_too_long' };
  const postalCode = normalizeCanadianPostalCode(source?.postal_code);
  if (!postalCode) return { error: 'postal_invalid' };
  const country = normalizeCountry(source?.country);
  if (!country) return { error: 'country_invalid' };
  const coords = normalizeCoordinates(source);
  if (coords.error) return { error: coords.error };
  return {
    address: {
      address,
      city,
      postal_code: postalCode,
      country,
      latitude: coords.latitude,
      longitude: coords.longitude,
    },
  };
}

// --- Suggestions Google Places (Riad, 2026-12-28) ---
// Places API (New) Autocomplete restreint au Canada, via le
// serveur seulement : la clé GOOGLE_PLACES_API_KEY vit sur Render,
// jamais dans Flutter. Session tokens : le même jeton pour les
// suggestions et le détail choisi (facturation Google par
// session). Sans clé configurée, repli honnête 503
// google_places_not_configured : l'application garde la saisie
// manuelle + le bouton Google Maps / GPS. Anti-abus : rate limit
// par IP, saisie bornée, identifiant de lieu validé.

const GOOGLE_PLACES_BASE = 'https://places.googleapis.com/v1';

export function googlePlacesConfigured() {
  return Boolean(String(process.env.GOOGLE_PLACES_API_KEY || '').trim());
}

/// Jeton de session valide (généré par l'application par
/// formulaire), sinon null = pas de session envoyée à Google.
export function normalizeSessionToken(value) {
  const token = String(value || '').trim();
  return /^[A-Za-z0-9_-]{8,128}$/.test(token) ? token : null;
}

/// Réponse Autocomplete Google → suggestions simples pour l'app.
export function parseGoogleAutocomplete(data) {
  const suggestions = Array.isArray(data?.suggestions)
    ? data.suggestions
    : [];
  return suggestions
    .map((s) => s?.placePrediction)
    .filter((p) => p?.placeId)
    .map((p) => ({
      place_id: String(p.placeId),
      label: String(p.text?.text || ''),
      main_text: String(p.structuredFormat?.mainText?.text || ''),
      secondary_text: String(p.structuredFormat?.secondaryText?.text || ''),
    }))
    .filter((s) => s.label || s.main_text)
    .slice(0, 5);
}

/// Détail Google → adresse complète Soukly (rue, ville, code
/// postal normalisé si canadien, pays, coordonnées).
export function parseGooglePlaceDetails(data) {
  const components = Array.isArray(data?.addressComponents)
    ? data.addressComponents
    : [];
  const byType = (type) =>
    components.find((c) => (c.types || []).includes(type))?.longText || '';
  const street = [byType('street_number'), byType('route')]
    .filter(Boolean)
    .join(' ')
    .trim();
  const city =
    byType('locality') || byType('postal_town') || byType('sublocality') || '';
  const postalRaw = byType('postal_code');
  return {
    place_id: data?.id ? String(data.id) : null,
    formatted_address: String(data?.formattedAddress || ''),
    address: street || String(data?.formattedAddress || ''),
    city,
    province: byType('administrative_area_level_1'),
    postal_code: normalizeCanadianPostalCode(postalRaw) || postalRaw || null,
    country: normalizeCountry(byType('country')) || DEFAULT_COUNTRY,
    latitude:
      data?.location?.latitude == null
        ? null
        : Number(data.location.latitude),
    longitude:
      data?.location?.longitude == null
        ? null
        : Number(data.location.longitude),
  };
}

function googlePlacesHeaders(fieldMask) {
  return {
    'Content-Type': 'application/json',
    'X-Goog-Api-Key': String(process.env.GOOGLE_PLACES_API_KEY || '').trim(),
    'X-Goog-FieldMask': fieldMask,
  };
}

// POST /api/address/autocomplete { input, session_token }
// Suggestions d'adresses pendant la saisie (Canada seulement).
addressRouter.post(
  '/address/autocomplete',
  rateLimit({ windowMs: 60 * 1000, max: 60 }),
  async (req, res) => {
    const input = String(req.body?.input || '').trim();
    if (input.length < 3 || input.length > 200) {
      return res.json({ ok: true, suggestions: [] });
    }
    if (!googlePlacesConfigured()) {
      return res.status(503).json({
        ok: false,
        error: 'google_places_not_configured',
        suggestions: [],
      });
    }
    const sessionToken = normalizeSessionToken(req.body?.session_token);
    try {
      const { ok, data } = await fetchJson(
        `${GOOGLE_PLACES_BASE}/places:autocomplete`,
        {
          method: 'POST',
          headers: googlePlacesHeaders(
            'suggestions.placePrediction.placeId,' +
              'suggestions.placePrediction.text,' +
              'suggestions.placePrediction.structuredFormat',
          ),
          body: JSON.stringify({
            input,
            ...(sessionToken ? { sessionToken } : {}),
            includedRegionCodes: ['ca'],
            regionCode: 'ca',
            languageCode: 'fr',
          }),
        },
        TIMEOUT_MS,
      );
      if (!ok) {
        return res
          .status(502)
          .json({ ok: false, error: 'google_places_error', suggestions: [] });
      }
      return res.json({ ok: true, suggestions: parseGoogleAutocomplete(data) });
    } catch {
      return res
        .status(502)
        .json({ ok: false, error: 'google_places_error', suggestions: [] });
    }
  },
);

// POST /api/address/place-details { place_id, session_token }
// Détail du lieu choisi : remplit adresse/ville/code postal/pays
// et coordonnées dans le formulaire.
addressRouter.post(
  '/address/place-details',
  rateLimit({ windowMs: 60 * 1000, max: 60 }),
  async (req, res) => {
    const placeId = String(req.body?.place_id || '').trim();
    if (!/^[A-Za-z0-9_-]{5,300}$/.test(placeId)) {
      return res.status(400).json({ ok: false, error: 'place_id_invalid' });
    }
    if (!googlePlacesConfigured()) {
      return res
        .status(503)
        .json({ ok: false, error: 'google_places_not_configured' });
    }
    const sessionToken = normalizeSessionToken(req.body?.session_token);
    const query = sessionToken
      ? `?sessionToken=${encodeURIComponent(sessionToken)}`
      : '';
    try {
      const { ok, data } = await fetchJson(
        `${GOOGLE_PLACES_BASE}/places/${encodeURIComponent(placeId)}${query}`,
        {
          headers: googlePlacesHeaders(
            'id,formattedAddress,addressComponents,location',
          ),
        },
        TIMEOUT_MS,
      );
      if (!ok || !data) {
        return res
          .status(502)
          .json({ ok: false, error: 'google_places_error' });
      }
      return res.json({ ok: true, place: parseGooglePlaceDetails(data) });
    } catch {
      return res.status(502).json({ ok: false, error: 'google_places_error' });
    }
  },
);
