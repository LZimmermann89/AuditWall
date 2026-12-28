import { describe, expect, it } from 'vitest';

import {
  istBeschreibung,
  istDateiverweis,
  istGeheimeVariable,
  istGeheimerWert,
  istGeheimnisBehaelter,
  istGeheimnisName,
  istKeinWert,
  istPasswortName,
  istVariablenname,
  namensteile,
} from './geheimnis-namen.js';

describe('namensteile', () => {
  it.each([
    ['DB_PASSWORD', ['db', 'password']],
    ['apiKey', ['api', 'key']],
    ['x-api-key', ['x', 'api', 'key']],
    ['PASSWORD2', ['password']],
    ['token_1', ['token']],
    ['ｐａｓｓｗｏｒｄ', ['password']],
    ['--', []],
  ])('zerlegt %s', (name, teile) => {
    expect(namensteile(name)).toEqual(teile);
  });
});

describe('istGeheimnisName', () => {
  it.each([
    'password',
    'dbPassword',
    'PGPASSWORD',
    'DB_PASS',
    'mysql_pw',
    'Pwd',
    'kennwort',
    'client_secret',
    'clientsecret',
    'ACCESS_TOKEN',
    'refreshtoken',
    'X-Auth-Token',
    'api-key',
    'apikey',
    'AWS_SECRET_ACCESS_KEY',
    'service_role_key',
    'credential',
    'Authorization',
  ])('%s trägt ein Geheimnis', (name) => {
    expect(istGeheimnisName(name)).toBe(true);
  });

  it.each([
    'token_type',
    'max_tokens',
    'password_hint',
    'passwordRequired',
    'primary_key',
    'storageKey',
    'key',
    'pass',
    'monkey',
    'no-password',
    'no_token',
    'secretary',
    '',
  ])('%s trägt keines', (name) => {
    expect(istGeheimnisName(name)).toBe(false);
  });

  it('trennt Passwörter von anderen Geheimnissen', () => {
    expect(istPasswortName('DB_PASSWORD')).toBe(true);
    expect(istPasswortName('API_TOKEN')).toBe(false);
  });
});

describe('Behälter', () => {
  it('erkennt Behälter und ihre beschreibenden Einträge', () => {
    expect(['secrets', 'dbCredentials', 'passwords'].every(istGeheimnisBehaelter)).toBe(true);
    expect(['settings', 'secretary', ''].some(istGeheimnisBehaelter)).toBe(false);
    expect(['name', 'username', 'created'].every(istBeschreibung)).toBe(true);
    expect(istBeschreibung('stripe')).toBe(false);
  });

  it('erkennt Namen von Umgebungsvariablen', () => {
    expect(istVariablenname('DB_PASSWORD')).toBe(true);
    expect(istVariablenname('GEHEIM')).toBe(false);
    expect(istVariablenname('db_password')).toBe(false);
  });
});

describe('istKeinWert', () => {
  it.each([
    '',
    '  ',
    'null',
    'True',
    '***',
    '…',
    '<token>',
    '[entfernt]',
    '%s',
    '${NAME}',
    '${konfig.zugang[0]}',
    '${{ secrets.X }}',
    '{{ .Values.x }}',
    '{token}',
    '%NAME%',
    'process.env.X',
    '${NAME:-}',
    '${NAME:?fehlt}',
    '$(cat datei)',
  ])('%j ist kein Geheimnis', (wert) => {
    expect(istKeinWert(wert)).toBe(true);
  });

  it.each(['geheim', '${NAME:-geheim}', '${NAME-geheim}', 'a$(b)', '1', 'nullnummer', '{"a":1}'])(
    '%j ist ein Wert',
    (wert) => {
      expect(istKeinWert(wert)).toBe(false);
    },
  );

  it('wertet $NAME nur in der Shell als Verweis', () => {
    expect(istKeinWert('$NAME', true)).toBe(true);
    expect(istKeinWert('$NAME')).toBe(false);
    expect(istKeinWert('$NAME!', true)).toBe(false);
  });
});

describe('istGeheimerWert', () => {
  it('lässt Dateipfade hinter Schlüsselnamen stehen, hinter Passwörtern nicht', () => {
    expect(istDateiverweis('$HOME/.ssh/id')).toBe(true);
    expect(istGeheimerWert('private_key', '~/.ssh/id')).toBe(false);
    expect(istGeheimerWert('pwd', '/Users/a')).toBe(false);
    expect(istGeheimerWert('password', '/Users/a')).toBe(true);
    expect(istGeheimerWert('secret_key', '/aB3xK9mQ2vL7wR5tY8pN4cD6')).toBe(true);
  });
});

describe('istGeheimeVariable', () => {
  it.each([
    ['DB_PASSWORD', 'geheim', true],
    ['DB_PASSWORD', '4711', true],
    ['DB_PASSWORD', '/geheim', true],
    ['API_TOKEN', 'geheim', true],
    ['API_TOKEN', '/run/secrets/token', false],
    ['API_TOKEN', '$ANDERE', false],
    ['TOKEN_FARBE', 'gruen', true],
    ['TOKEN_LENGTH', '32', false],
    ['TOKEN_MAX', '4096', false],
    ['TOKEN_URL', 'https://x.de/token', false],
    ['SECRET_KEY_NAME', 'aB3xK9mQ2vL7wR5tY8pN4cD6', true],
  ])('%s=%s', (name, wert, erwartet) => {
    expect(istGeheimeVariable(name, wert, true)).toBe(erwartet);
  });
});
