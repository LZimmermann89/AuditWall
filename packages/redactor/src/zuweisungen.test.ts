import { describe, expect, it } from 'vitest';

import { redactText, redactValue } from './redact.js';
import { generateRedactionReport } from './report.js';

/** Kurz und schlicht: ohne den Namen davor fiele der Wert nirgends auf. */
const WERT = 'geheim';

function ids(text: string): string[] {
  return redactText(text, 'standard').findings.map((fund) => fund.pattern_id);
}

/** Erwartet genau einen Fund, der nur den Wert ersetzt. */
function erwarteErsetzt(text: string, muster: string, wert = WERT): void {
  const { redacted } = redactText(text, 'standard');
  expect(ids(text), text).toEqual([muster]);
  const stelle = text.lastIndexOf(wert);
  expect(redacted, text).toBe(
    `${text.slice(0, stelle)}[REDACTED:${muster}]${text.slice(stelle + wert.length)}`,
  );
}

function erwarteUnveraendert(text: string): void {
  expect(redactText(text, 'standard'), text).toEqual({ redacted: text, findings: [] });
}

describe('Zuweisungen mit sensiblem Namen', () => {
  it.each([
    'password="geheim"',
    "'password' => 'geheim'",
    '{"password":"geheim"}',
    `curl -d '{\\"password\\":\\"geheim\\"}' x.de`,
    'const dbPassword = "geheim";',
    'my_db_password := `geheim`',
    'Passwort: „geheim“',
    // Eine gekürzte Vorschau endet mitten im Wert.
    '"password": "geheim',
  ])('ersetzt den angeführten Wert: %s', (text) => {
    erwarteErsetzt(text, 'sensitive-assignment-quoted');
  });

  it.each([
    'mysqldump --password=geheim shop',
    'https://x.de/?token=geheim&a=1',
    'Server=x;Uid=sa;Pwd=geheim;',
    'app --api-key=geheim',
    'bash -lc "mysql --password=geheim shop"',
    'Host=db,Password=geheim,Port=1',
    'db:\n  password: geheim\n  host: x',
    '- token: geheim # Test',
  ])('ersetzt den offenen Wert: %s', (text) => {
    erwarteErsetzt(text, 'sensitive-assignment');
  });

  it.each(['password: abc123', 'passwort = Som!mer', 'db_password : 4711'])(
    'ersetzt hinter Doppelpunkt und Leerzeichen, was nach Passwort aussieht: %s',
    (text) => {
      erwarteErsetzt(text, 'sensitive-assignment', text.split(' ').at(-1));
    },
  );

  it('ersetzt einen Ersatzwert in der Shell-Variablen', () => {
    erwarteErsetzt('DB="${DB_PASSWORD:-geheim}"', 'sensitive-assignment');
    expect(redactText('password: ${ANGABE:-geheim}', 'standard').redacted).toBe(
      'password: [REDACTED:sensitive-assignment]',
    );
  });

  it('ersetzt einen Wert mit Escapes, Komma und Klammer vollständig', () => {
    expect(redactText('password="a\\"b c"', 'standard').redacted).toBe(
      'password="[REDACTED:sensitive-assignment-quoted]"',
    );
    expect(redactText('x password=ab,cd}ef y', 'standard').redacted).toBe(
      'x password=[REDACTED:sensitive-assignment] y',
    );
  });

  it('findet das Geheimnis auch in einem harmlosen äußeren Wert', () => {
    erwarteErsetzt('token="$(login --password geheim)"', 'cli-option');
    erwarteErsetzt('secret="$(login --password="geheim")"', 'sensitive-assignment-quoted');
    erwarteErsetzt(`cmd='mysql --password="geheim"'`, 'sensitive-assignment-quoted');
  });

  it.each([
    'password: string;',
    'password: z.string().min(12)',
    'interface A {\n  password: string\n  token: SecretStr\n}',
    'permissions:\n  id-token: write\n',
    'password: passwort,',
    'login(user=user, password=password)',
    'this.token=self.token',
    'const token = await lese();',
    'token = lies1(x)',
    'token = antwort.daten.benutzerSitzung.zugriffsToken;',
    'token = teile[1].trim();',
    'const token = zeilen[12];',
    'const LIMIT_TOKEN = 9_999;',
    'max_tokens: 4096',
    '"token_type": "Bearer"',
    'primary_key="id"',
    'password_hint = "siehe Handbuch"',
    'if (password == geheim1) {',
    'password: "Passwort"',
    'der Kopf (`password=`), dann `when`',
    'Das Passwort: siehe Tresor',
    '<Feld token={token} setPassword={setzePasswort} />',
    'ssl_private_key: /etc/ssl/key.pem',
    'private_key="~/.ssh/id_rsa"',
  ])('lässt Quelltext, Fließtext und Angaben stehen: %s', (text) => {
    erwarteUnveraendert(text);
  });

  it.each([
    'password="$DB_PASSWORD"',
    'password=${DB_PASSWORD}',
    'REDIS_PASSWORD: ${REDIS_PASSWORD:-}',
    'P: ${DB_PASSWORD:?DB_PASSWORD fehlt}',
    'password: "${{ secrets.DB }}"',
    'password: {{ .Values.db.password }}',
    'export TOKEN=$OTHER_TOKEN',
    'SECRET="$(openssl rand -hex 32)"',
    'token: process.env.API_TOKEN',
    'api_key = "env(OPENAI_API_KEY)"',
    'password="***"',
    'token=<token>',
    'password=null',
    'PASSWORD=',
  ])('lässt Verweise und leere Werte als Beleg stehen: %s', (text) => {
    erwarteUnveraendert(text);
  });

  it('hält eine Variable in einfachen Anführungszeichen für den Wert selbst', () => {
    erwarteErsetzt("password='$geheim'", 'sensitive-assignment-quoted', '$geheim');
    erwarteErsetzt("DB_PASSWORD='$geheim'", 'env-assignment', "'$geheim'");
  });

  it('ersetzt Umgebungsvariablen mit Passwort im Namen, auch kurze', () => {
    for (const name of ['PGPASSWORD', 'MYSQL_PWD', 'DB_PASS', 'SSHPASS', 'APP_KENNWORT']) {
      erwarteErsetzt(`${name}=geheim psql`, 'env-assignment');
    }
    erwarteUnveraendert('PWD=/Users/x/projekt');
    erwarteUnveraendert('KEY_FILE="${ORDNER}/lizenz.key"');
    erwarteUnveraendert('TOKEN_URL=https://x.de/token');
    erwarteUnveraendert('PASS_ERZEUGT=1');
  });
});

describe('Paare aus Name und Wert', () => {
  it.each([
    '- name: DB_PASSWORD\n  value: geheim',
    '- name: DB_PASSWORD\n  value: "geheim"',
    '{"name":"API_TOKEN","value":"geheim"}',
  ])('ersetzt den Wert: %s', (text) => {
    erwarteErsetzt(text, 'name-value-pair');
  });

  it('lässt andere Paare stehen', () => {
    erwarteUnveraendert('- name: LOG_LEVEL\n  value: debug');
  });
});

describe('Befehlszeilen', () => {
  it.each([
    'app --password geheim run',
    'app --db-password "geheim" run',
    'app --token \\\n  geheim',
    'keytool -storepass geheim -list',
    'args: ["--password", "geheim"]',
    "ssh a@b 'app --password geheim'",
  ])('ersetzt den Wert hinter einer sprechenden Option: %s', (text) => {
    erwarteErsetzt(text, 'cli-option');
  });

  it.each([
    'mysql -u root -pgeheim shop',
    "mysql -u root -p'geheim' shop",
    'mysql \\\n  -u root \\\n  -pgeheim',
    'sshpass -p geheim ssh a@b',
    'docker login -u dev -p geheim reg.de',
    'redis-cli -h x -a geheim ping',
    'zip -r -P geheim a.zip b',
    '7z a -pgeheim a.7z b',
    'openssl enc -aes-256-cbc -k geheim',
    'ls && mysql -pgeheim',
  ])('ersetzt den Wert hinter einer Kurzoption: %s', (text) => {
    erwarteErsetzt(text, 'cli-short-option');
  });

  it.each([
    'curl -u admin:geheim https://x.de',
    'curl -sSu admin:geheim x.de',
    'curl -s --user "admin:geheim" x.de',
  ])('ersetzt nur das Passwort hinter dem Benutzernamen: %s', (text) => {
    erwarteErsetzt(text, 'cli-user-password');
  });

  it.each([
    'echo geheim | sudo -S reboot',
    'echo "geheim" | docker login --password-stdin',
    "printf '%s' 'geheim' | gh auth login --with-token",
    'echo geheim | passwd --stdin root',
    'sudo -S reboot <<< geheim',
    'openssl rsa -passin pass:geheim -in k',
  ])('ersetzt ein Passwort, das über die Eingabe kommt: %s', (text) => {
    erwarteErsetzt(text, 'cli-stdin-password');
  });

  it.each([
    'mkdir -p src/lib',
    'docker run -p 8080:80 -u 1000:1000 abbild',
    'ps -p 1234',
    'ssh -p 22 a@b',
    'mysql shop; gcc -pipe a.c',
    'mysql -u root -p shop',
    'mysql --password -u root',
    'psql --no-password db',
    'curl -u "$USER:$PASS" x.de',
    'curl -u "admin:$PASS" x.de',
    'app --password "$DB_PASSWORD"',
    'docker build --secret id=npm,src=.npmrc .',
    'tar -xzf a.tgz -k',
    'echo hallo | grep -S x',
    'cat <<< hallo',
    'echo "$PASS" | sudo -S reboot',
    'gh pr list --state open',
  ])('lässt andere Befehle unverändert: %s', (text) => {
    erwarteUnveraendert(text);
  });
});

describe('Kopfzeilen und Fließtext', () => {
  it.each([
    'curl -H "Authorization: Bearer geheim" x.de',
    'curl -H "authorization: Basic geheim" x.de',
    'headers.set("Authorization", "Bearer geheim")',
    '{"authorization":"geheim"}',
  ])('ersetzt den Anmeldewert, das Verfahren bleibt sichtbar: %s', (text) => {
    erwarteErsetzt(text, 'auth-header');
  });

  it('ersetzt Kopfzeilen mit sensiblem Namen', () => {
    erwarteErsetzt("curl -H 'X-Api-Key: geheim' x.de", 'secret-header');
    erwarteUnveraendert("curl -H 'Content-Type: text/plain' x.de");
  });

  it.each([
    'curl -H "Authorization: Bearer $TOKEN" x.de',
    'authorization: `Bearer ${schluessel}`',
    'authorization: `Bearer ${await hole(x, y)}`',
    'curl -H "Authorization: Bearer $(cat ~/.token)" x.de',
    'authorization: kopfzeile2(token)',
  ])('lässt eine Variable im Anmeldewert stehen: %s', (text) => {
    erwarteUnveraendert(text);
  });

  it('ersetzt ein Passwort im Satz, wenn es als solches erkennbar ist', () => {
    erwarteErsetzt('Das Passwort lautet „geheim“.', 'password-in-text');
    erwarteErsetzt('password is geheim1', 'password-in-text', 'geheim1');
    erwarteUnveraendert('Das Passwort ist falsch');
    erwarteUnveraendert('Das Passwort ist abgelaufen, bitte ändern');
  });

  it('lässt eine Variable in einer Adresse stehen', () => {
    erwarteUnveraendert('mysql://root:$DB_PASS@db/shop');
    erwarteUnveraendert('mysql://${NUTZER}:${PASSWORT}@db/shop');
    expect(ids('mysql://root:geheim@db/shop')).toEqual(['url-credentials']);
  });
});

describe('Verhalten über alle Schreibweisen', () => {
  const beispiele = [
    'password="geheim"',
    'Passwort: „geheim“',
    'PGPASSWORD=geheim psql',
    'mysqldump --password=geheim shop',
    'DB="${DB_PASSWORD:-geheim}"',
    '- name: DB_PASSWORD\n  value: geheim',
    'app --password geheim',
    'mysql -pgeheim',
    'curl -u admin:geheim x.de',
    'echo geheim | sudo -S reboot',
    'curl -H "Authorization: Bearer geheim" x.de',
    "curl -H 'X-Api-Key: geheim' x.de",
    'Das Passwort lautet „geheim“.',
    'redis://:geheim@host',
  ];

  it.each(beispiele)('ein zweiter Durchlauf ändert nichts mehr: %s', (text) => {
    const { redacted } = redactText(text, 'standard');
    expect(redacted).not.toContain(WERT);
    expect(redactText(redacted, 'standard')).toEqual({ redacted, findings: [] });
  });

  it('findet alle Geheimnisse in einem gemeinsamen Text', () => {
    const { redacted, findings } = redactText(beispiele.join('\n'), 'standard');
    expect(redacted).not.toContain(WERT);
    expect(findings).toHaveLength(beispiele.length);
  });

  it.each([
    [' ', ' '],
    ['a=', ''],
    ['token=', ''],
    ['x ', 'token:'],
    ['token=', 'a'],
    ['token=', '${'],
    ['token=', '{{'],
    ['token={', 'a.'],
    ['password="', 'a'],
    ['password="', '\\"'],
    ['x="', ''],
    ['"a:', ''],
    ['name: token, value: ', ''],
    ['--password ', ''],
    ['--password \\\n', ''],
    ['mysql ', '-p '],
    ['curl ', '-u a:b '],
    ['echo a|sudo ', ''],
    ['printf ', '%s '],
    ['<<< a ', ''],
    ['authorization: ', ''],
    ['-pass pass:', ''],
    ['A_TOKEN=', ''],
    ['PASSWORD', ''],
    ['\\\n', ''],
  ])('bleibt bei 200.000 Zeichen aus %j und %j schnell', (anfang, rest) => {
    const text =
      rest === ''
        ? anfang.repeat(200_000 / anfang.length)
        : anfang + rest.repeat(200_000 / rest.length);
    const start = process.cpuUsage().user;
    redactText(text, 'standard');
    expect((process.cpuUsage().user - start) / 1000).toBeLessThan(2000);
  });
});

describe('Schlüsselkontext in Objekten', () => {
  const MARKE = '[REDACTED:sensitive-key-value]';

  it.each<[object, object]>([
    [{ password: WERT }, { password: MARKE }],
    [{ dbPassword: WERT }, { dbPassword: MARKE }],
    [{ config: { api_key: WERT } }, { config: { api_key: MARKE } }],
    [{ passwords: [WERT, WERT] }, { passwords: [MARKE, MARKE] }],
    [{ secrets: { stripe: WERT } }, { secrets: { stripe: MARKE } }],
    [
      { credentials: { username: 'dev', wert: WERT } },
      { credentials: { username: 'dev', wert: MARKE } },
    ],
    [
      { name: 'DB_PASSWORD', value: WERT },
      { name: 'DB_PASSWORD', value: MARKE },
    ],
    [
      { key: 'API_TOKEN', value: WERT },
      { key: 'API_TOKEN', value: MARKE },
    ],
    [{ password: 4711 }, { password: MARKE }],
  ])('ersetzt auch kurze Werte: %j', (eingabe, erwartet) => {
    expect(redactValue(eingabe).redacted).toEqual(erwartet);
  });

  it.each<[object]>([
    [{ pwd: '/Users/a/projekt' }],
    [{ private_key: '/etc/ssl/key.pem' }],
    [{ secrets: ['DB_PASSWORD', 'API_TOKEN'] }],
    [{ password: '${DB_PASSWORD}' }],
    [{ password: '' }],
    [{ token_type: 'Bearer', max_tokens: 4096 }],
    [{ name: 'LOG_LEVEL', value: 'debug' }],
    [{ key: 'Enter' }],
    [{ passwordRequired: true }],
  ])('lässt Verweise, Pfade und Angaben stehen: %j', (eingabe) => {
    expect(redactValue(eingabe)).toEqual({ redacted: eingabe, findings: [] });
  });

  it('benennt den Fund im Redaktionsbericht', () => {
    const bericht = generateRedactionReport([
      {
        event_id: 'evt_1',
        pattern_id: 'sensitive-key-value',
        severity: 'high',
        location: '$.password (Zeile 1)',
        timestamp: '2026-12-26T12:00:00.000Z',
      },
    ]);
    expect(bericht).toContain('Wert unter sensiblem Schlüssel');
    expect(bericht).not.toContain('unbekanntes Muster');
  });
});
