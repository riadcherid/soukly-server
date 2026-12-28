// Adresse complète + Google Places (Riad, 2026-12-28) : validation
// code postal/pays/coordonnées, analyse des réponses Google
// (sans appel réseau, sans clé).
import test from 'node:test';
import assert from 'node:assert/strict';
import {
  googlePlacesConfigured,
  normalizeCanadianPostalCode,
  normalizeCountry,
  normalizeSessionToken,
  parseGoogleAutocomplete,
  parseGooglePlaceDetails,
  validateFullAddress,
} from '../src/address.js';

test('code postal canadien normalisé, invalide refusé', () => {
  assert.equal(normalizeCanadianPostalCode('h7n1a1'), 'H7N 1A1');
  assert.equal(normalizeCanadianPostalCode('H7N 1A1'), 'H7N 1A1');
  assert.equal(normalizeCanadianPostalCode('75001'), null);
  assert.equal(normalizeCanadianPostalCode(''), null);
});

test('pays : Canada par défaut, CA normalisé', () => {
  assert.equal(normalizeCountry(''), 'Canada');
  assert.equal(normalizeCountry(undefined), 'Canada');
  assert.equal(normalizeCountry('ca'), 'Canada');
  assert.equal(normalizeCountry('France'), 'France');
  assert.equal(normalizeCountry('x'.repeat(81)), null);
});

test('adresse complète : obligatoire, GPS facultatif borné', () => {
  const ok = validateFullAddress({
    address: '123 rue Test',
    city: 'Laval',
    postal_code: 'h7n1a1',
    latitude: 45.55,
    longitude: -73.75,
  });
  assert.equal(ok.error, undefined);
  assert.deepEqual(ok.address, {
    address: '123 rue Test',
    city: 'Laval',
    postal_code: 'H7N 1A1',
    country: 'Canada',
    latitude: 45.55,
    longitude: -73.75,
  });
  assert.equal(
    validateFullAddress({ address: '1 rue A', city: 'Laval' }).error,
    'postal_invalid',
  );
  assert.equal(
    validateFullAddress({
      address: '1 rue A',
      city: 'Laval',
      postal_code: 'H7N 1A1',
      latitude: 45.55,
    }).error,
    'position_invalid',
  );
});

test('Google Autocomplete : suggestions analysées, max 5', () => {
  const data = {
    suggestions: [
      {
        placePrediction: {
          placeId: 'ChIJ123',
          text: { text: '123 Rue Test, Laval, QC, Canada' },
          structuredFormat: {
            mainText: { text: '123 Rue Test' },
            secondaryText: { text: 'Laval, QC, Canada' },
          },
        },
      },
      { queryPrediction: { text: { text: 'ignoré' } } },
    ],
  };
  assert.deepEqual(parseGoogleAutocomplete(data), [
    {
      place_id: 'ChIJ123',
      label: '123 Rue Test, Laval, QC, Canada',
      main_text: '123 Rue Test',
      secondary_text: 'Laval, QC, Canada',
    },
  ]);
  assert.deepEqual(parseGoogleAutocomplete(null), []);
});

test('Google détail : adresse/ville/code postal/pays/coordonnées', () => {
  const place = parseGooglePlaceDetails({
    id: 'ChIJ123',
    formattedAddress: '123 Rue Test, Laval, QC H7N 1A1, Canada',
    location: { latitude: 45.55, longitude: -73.75 },
    addressComponents: [
      { longText: '123', types: ['street_number'] },
      { longText: 'Rue Test', types: ['route'] },
      { longText: 'Laval', types: ['locality'] },
      { longText: 'Québec', types: ['administrative_area_level_1'] },
      { longText: 'H7N 1A1', types: ['postal_code'] },
      { longText: 'Canada', types: ['country'] },
    ],
  });
  assert.equal(place.address, '123 Rue Test');
  assert.equal(place.city, 'Laval');
  assert.equal(place.postal_code, 'H7N 1A1');
  assert.equal(place.country, 'Canada');
  assert.equal(place.latitude, 45.55);
  assert.equal(place.longitude, -73.75);
});

test('session token validé, clé absente = non configuré', () => {
  assert.equal(normalizeSessionToken('abc12345-_XYZ'), 'abc12345-_XYZ');
  assert.equal(normalizeSessionToken('court'), null);
  assert.equal(normalizeSessionToken('avec espaces!!'), null);
  const previous = process.env.GOOGLE_PLACES_API_KEY;
  delete process.env.GOOGLE_PLACES_API_KEY;
  assert.equal(googlePlacesConfigured(), false);
  if (previous !== undefined) process.env.GOOGLE_PLACES_API_KEY = previous;
});
