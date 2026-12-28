import { describe, expect, it } from 'vitest';

import {
  HIGH_ENTROPY_THRESHOLD,
  PATH_ENTROPY_OVERRIDE,
  SECRET_PATTERNS,
  SECRET_PATTERN_IDS,
  getSecretPattern,
  istKartennummer,
  isLikelyFalsePositiveToken,
  isLikelyPathToken,
  isSensitiveKeyName,
  luhnCheck,
  shannonEntropy,
} from './patterns.js';
import { redactText, redactValue } from './redact.js';

/** Muster-IDs aller Funde eines Texts (Modus Standard). */
function findingIds(text: string): string[] {
  return redactText(text, 'standard').findings.map((finding) => finding.pattern_id);
}

describe('patterns: Bibliotheksstruktur', () => {
  it('jedes Muster hat id, name, regex, severity und beschreibung', () => {
    expect(SECRET_PATTERNS.length).toBeGreaterThanOrEqual(10);
    for (const pattern of SECRET_PATTERNS) {
      expect(pattern.id).toMatch(/^[a-z0-9-]+$/);
      expect(pattern.name.length).toBeGreaterThan(0);
      expect(pattern.regex).toBeInstanceOf(RegExp);
      expect(['low', 'medium', 'high', 'critical']).toContain(pattern.severity);
      expect(pattern.beschreibung.length).toBeGreaterThan(0);
    }
  });

  it('Muster-IDs sind eindeutig und über getSecretPattern auffindbar', () => {
    expect(new Set(SECRET_PATTERN_IDS).size).toBe(SECRET_PATTERN_IDS.length);
    for (const id of SECRET_PATTERN_IDS) {
      expect(getSecretPattern(id)?.id).toBe(id);
    }
    expect(getSecretPattern('gibt-es-nicht')).toBeUndefined();
  });
});

describe('patterns: AWS', () => {
  it('erkennt eine AWS Access Key ID (positiv)', () => {
    expect(findingIds('key: AKIAIOSFODNN7EXAMPLE')).toContain('aws-access-key-id');
    expect(findingIds('temp: ASIAIOSFODNN7EXAMPLE')).toContain('aws-access-key-id');
  });

  it('ignoriert zu kurze oder kleingeschriebene AKIA-Strings (negativ)', () => {
    expect(findingIds('AKIA1234')).not.toContain('aws-access-key-id');
    expect(findingIds('akiaiosfodnn7example')).not.toContain('aws-access-key-id');
  });

  it('erkennt eine AWS-Secret-Zuweisung und lässt den Namen stehen (positiv)', () => {
    const secret = 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY';
    const { redacted, findings } = redactText(`aws_secret_access_key = "${secret}"`, 'standard');
    expect(findings.map((f) => f.pattern_id)).toContain('aws-secret-access-key');
    expect(redacted).not.toContain(secret);
    expect(redacted).toContain('aws_secret_access_key');
  });

  it('ignoriert zu kurze AWS-Secret-Werte (negativ)', () => {
    expect(findingIds('aws_secret_access_key=kurz')).not.toContain('aws-secret-access-key');
  });
});

describe('patterns: Anthropic / OpenAI', () => {
  it('erkennt Anthropic-Keys (positiv)', () => {
    expect(findingIds('sk-ant-api03-Zx9qW3eR7tY2uI5oP8aS0dF6g')).toContain('anthropic-api-key');
  });

  it('ignoriert das reine Präfix sk-ant- (negativ)', () => {
    expect(findingIds('Das Präfix sk-ant- allein ist harmlos')).not.toContain('anthropic-api-key');
  });

  it('erkennt OpenAI-Keys (positiv)', () => {
    expect(findingIds('OPENAI: sk-Zx9qW3eR7tY2uI5oP8aS0dF6gH1jK4lM')).toContain('openai-api-key');
  });

  it('klassifiziert sk-ant-Keys nicht als OpenAI (negativ)', () => {
    expect(findingIds('sk-ant-api03-Zx9qW3eR7tY2uI5oP8aS0dF6g')).not.toContain('openai-api-key');
  });

  it('ignoriert kurze oder wortartige sk-Strings (negativ)', () => {
    expect(findingIds('siehe Ticket sk-1234 für Details')).not.toContain('openai-api-key');
  });
});

describe('patterns: GitHub / Slack / JWT', () => {
  it('erkennt klassische GitHub-Tokens und Fine-grained PATs (positiv)', () => {
    expect(findingIds('ghp_AbCdEfGhIjKlMnOpQrStUvWxYz0123456789')).toContain('github-token');
    expect(findingIds('gho_AbCdEfGhIjKlMnOpQrStUvWxYz0123456789')).toContain('github-token');
    expect(findingIds('github_pat_11ABCDEFG0123456789_Zx9qW3eR7tY2uI5oP8aS0dF6gH1jK4lM')).toContain(
      'github-token',
    );
  });

  it('ignoriert zu kurze ghp-Strings (negativ)', () => {
    expect(findingIds('ghp_kurz')).not.toContain('github-token');
  });

  it('erkennt Slack-Tokens (positiv)', () => {
    expect(findingIds('xoxb-123456789012-AbCdEfGhIjKlMnOp')).toContain('slack-token');
  });

  it('ignoriert xox ohne Token-Struktur (negativ)', () => {
    expect(findingIds('xox ist kein Token, xoxy-123 auch nicht')).not.toContain('slack-token');
  });

  it('erkennt JWTs (positiv)', () => {
    const jwt =
      'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.' +
      'eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.' +
      'SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c';
    const { redacted, findings } = redactText(`Header: Bearer ${jwt}`, 'standard');
    expect(findings.map((f) => f.pattern_id)).toContain('jwt');
    expect(redacted).not.toContain(jwt);
  });

  it('ignoriert einzelne base64-Teile ohne JWT-Struktur (negativ)', () => {
    expect(findingIds('eyJhbGciOiJIUzI1NiJ9 ohne Punkte')).not.toContain('jwt');
  });
});

describe('patterns: URLs, .env und generische Zuweisungen', () => {
  it('erkennt Zugangsdaten in URLs und erhält Protokoll/Host (positiv)', () => {
    const { redacted, findings } = redactText(
      'DB: postgres://admin:S3cretPass99@db.example.internal:5432/app',
      'standard',
    );
    expect(findings.map((f) => f.pattern_id)).toContain('url-credentials');
    expect(redacted).not.toContain('S3cretPass99');
    expect(redacted).toContain('postgres://');
    expect(redacted).toContain('@db.example.internal');
  });

  it('ignoriert URLs ohne Userinfo (negativ)', () => {
    expect(findingIds('siehe https://beispiel.de/pfad/ohne/zugangsdaten')).not.toContain(
      'url-credentials',
    );
  });

  it('erkennt .env-Zuweisungen mit sensiblen Namen und erhält den Namen (positiv)', () => {
    const { redacted, findings } = redactText('DB_PASSWORD=supergeheim123', 'standard');
    expect(findings.map((f) => f.pattern_id)).toContain('env-assignment');
    expect(redacted).toBe('DB_PASSWORD=[REDACTED:env-assignment]');

    expect(findingIds('export API_TOKEN=abc123def456')).toContain('env-assignment');
    expect(findingIds('MEIN_CREDENTIAL_STORE=wert123')).toContain('env-assignment');
  });

  it('ignoriert unsensible .env-Namen, auch KEY als Teilwort (negativ)', () => {
    expect(findingIds('LOG_LEVEL=debug')).not.toContain('env-assignment');
    expect(findingIds('MONKEY=banane')).not.toContain('env-assignment');
    expect(findingIds('NODE_ENV=production')).not.toContain('env-assignment');
  });

  it('erfasst präfixierte, schwache Secrets in Diff-Hunks und Ketten (Regression: Klartext-Leak im Diff)', () => {
    // Diff-Marker (+/-) am Zeilenanfang darf die Erkennung NICHT aushebeln:
    for (const [text, secret] of [
      ['+export DB_PASSWORD="hunter2weakpass"', 'hunter2weakpass'],
      ['+MYSQL_PASSWORD="letmein42"', 'letmein42'],
      ['-AWS_SECRET_KEY="short1234"', 'short1234'],
      ['  DB_PASSWORD=plainweakvalue', 'plainweakvalue'],
    ] as const) {
      const { redacted } = redactText(text, 'standard');
      expect(redacted, text).not.toContain(secret);
    }
    // Mitten in einer verketteten Bash-Zeile (nach &&):
    const { redacted } = redactText(
      'curl https://x && export DB_PASSWORD="hunter2weakpass"',
      'standard',
    );
    expect(redacted).not.toContain('hunter2weakpass');
  });

  it('redigiert NUR den unangeführten Wert, nicht das Folgekommando (Regression: Evidenz-Zerstörung)', () => {
    // Der ausgeführte Befehl nach && MUSS in der Akte sichtbar bleiben.
    const { redacted } = redactText('export DB_PASSWORD=weakvalue && rm -rf /data', 'standard');
    expect(redacted).not.toContain('weakvalue');
    expect(redacted).toContain('rm -rf /data');
    // Auch mit ; und | bleibt das Folgekommando erhalten.
    expect(redactText('DB_PASSWORD=weakvalue; echo done', 'standard').redacted).toContain(
      'echo done',
    );
    expect(redactText('DB_PASSWORD=weakvalue | tee log', 'standard').redacted).toContain('tee log');
  });

  it('erfasst unangeführte Passwörter mit # vollständig (Regression: #-Suffix-Leak)', () => {
    // '#' ist ein gültiges Passwort-Zeichen und darf den Wert NICHT abschneiden.
    for (const [text, secret] of [
      ['DB_PASSWORD=P@ss#w0rd', 'P@ss#w0rd'],
      ['export API_TOKEN=Val#With#Multiple#Hashes#Here', 'Val#With#Multiple#Hashes#Here'],
    ] as const) {
      const { redacted } = redactText(text, 'standard');
      expect(redacted, text).not.toContain(secret);
      expect(redacted, text).not.toContain('#');
    }
    // Ein echter, durch Whitespace getrennter Kommentar bleibt aber erhalten.
    const { redacted } = redactText('DB_PASSWORD=weakval # nur ein Kommentar', 'standard');
    expect(redacted).not.toContain('weakval');
    expect(redacted).toContain('# nur ein Kommentar');
  });

  it('env-assignment-Namensteil ist ReDoS-frei (Regression: O(n²)-Backtracking)', () => {
    // Lange Kette aus Keyword-Underscore-Segmenten OHNE abschließendes '='
    // erzwang früher katastrophales Backtracking (Minuten). Jetzt linear.
    const evil = `${'PASSWORD_'.repeat(200000)} kein-gleichheitszeichen`;
    const t0 = Date.now();
    redactText(evil, 'standard');
    expect(Date.now() - t0).toBeLessThan(2000);
  });

  it('zerstört keine harmlose Prosa/Pfade mit sensiblen Teilwörtern (negativ)', () => {
    // Kein Zuweisungswert → keine Redaktion; Kontext bleibt erhalten.
    expect(redactText('const password_hint = "see docs";', 'standard').redacted).toContain(
      'see docs',
    );
    expect(redactText('file: /home/user/keychain/notes.txt', 'standard').redacted).toContain(
      '/home/user/keychain/notes.txt',
    );
  });

  it('erkennt generische api_key-/token-Zuweisungen mit zufälligem Wert (positiv)', () => {
    const { redacted, findings } = redactText('api_key = "q7Pz9X2vR4mK8wN1tL5cB3hJ"', 'standard');
    expect(findings.map((f) => f.pattern_id)).toContain('generic-api-key');
    expect(redacted).not.toContain('q7Pz9X2vR4mK8wN1tL5cB3hJ');
    expect(redacted).toContain('api_key');
  });

  it('ignoriert Zuweisungen mit niedriger Entropie (negativ)', () => {
    expect(findingIds('token = "aaaabbbbccccdddd"')).not.toContain('generic-api-key');
    expect(findingIds('password = beispielbeispiel')).not.toContain('generic-api-key');
  });
});

describe('patterns: angeführte Zuweisung an sensiblen Namen (Regression: Diff-Leak)', () => {
  it('redigiert niedrig-entropische, ANGEFÜHRTE Passwörter (password="hunter2supersecret")', () => {
    const { redacted, findings } = redactText('password="hunter2supersecret"', 'standard');
    expect(redacted).not.toContain('hunter2supersecret');
    expect(findings.map((f) => f.pattern_id)).toContain('sensitive-assignment-quoted');
    // Der Name bleibt als Metadatum erhalten.
    expect(redacted).toContain('password=');
  });

  it('greift auch bei JSON-Schlüssel-Schreibweise ("secret": "…") und secret=/token=', () => {
    expect(findingIds('"secret": "changemeplease"')).toContain('sensitive-assignment-quoted');
    expect(findingIds("token = 'abcdefabcdef'")).toContain('sensitive-assignment-quoted');
  });

  it('greift NICHT bei Quelltext ohne Anführungszeichen und bei Vergleichen', () => {
    // Ohne Ziffer oder Sonderzeichen ist das eher ein Variablenname.
    expect(findingIds('password = beispielbeispiel')).toEqual([]);
    // Gleichheitsvergleich (==) ist keine Zuweisung.
    expect(findingIds('if (password == "test1234")')).not.toContain('sensitive-assignment-quoted');
  });

  it('lässt hoch-entropische Werte weiter dem generischen Detektor (Priorität)', () => {
    const hex40 = 'a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0';
    expect(findingIds(`token:"${hex40}"`)).toContain('generic-api-key');
  });
});

describe('patterns: private Schlüssel (PEM)', () => {
  const pem = [
    '-----BEGIN RSA PRIVATE KEY-----',
    'MIIEfakePrivateKeyMaterial000111',
    'nochMehrFakeSchluesselMaterial222',
    '-----END RSA PRIVATE KEY-----',
  ].join('\n');

  it('erfasst den vollständigen PEM-Block (positiv)', () => {
    const { redacted, findings } = redactText(`Vorher\n${pem}\nNachher`, 'standard');
    expect(findings.map((f) => f.pattern_id)).toContain('private-key-block');
    expect(redacted).not.toContain('BEGIN RSA PRIVATE KEY');
    expect(redacted).not.toContain('MIIEfakePrivateKeyMaterial000111');
    expect(redacted).not.toContain('END RSA PRIVATE KEY');
    expect(redacted).toContain('Vorher');
    expect(redacted).toContain('Nachher');
  });

  it('erkennt auch OPENSSH-/ENCRYPTED-Blöcke (positiv)', () => {
    const openssh =
      '-----BEGIN OPENSSH PRIVATE KEY-----\nfakeMaterial\n-----END OPENSSH PRIVATE KEY-----';
    expect(findingIds(openssh)).toContain('private-key-block');
  });

  it('ignoriert öffentliche Schlüssel (negativ)', () => {
    const publicPem = '-----BEGIN PUBLIC KEY-----\nPUBKEYDATA\n-----END PUBLIC KEY-----';
    expect(findingIds(publicPem)).not.toContain('private-key-block');
  });
});

describe('patterns: Entropie-Detektor', () => {
  it('berechnet die Shannon-Entropie korrekt', () => {
    expect(shannonEntropy('')).toBe(0);
    expect(shannonEntropy('aaaa')).toBe(0);
    expect(shannonEntropy('abcd')).toBe(2);
    expect(shannonEntropy('abcdefghijklmnop')).toBe(4);
  });

  it('erkennt zufällige Strings hoher Entropie (positiv)', () => {
    const random = 'Zx9qW3eR7tY2uI5oP8aS0dF6gH1jK4lM';
    expect(shannonEntropy(random)).toBeGreaterThan(HIGH_ENTROPY_THRESHOLD);
    expect(findingIds(`Wert: ${random}`)).toContain('high-entropy');
  });

  it('erkennt base64-artige Strings mit Padding (positiv)', () => {
    expect(findingIds('blob R9kQ2mX7vB4nT8wZ5cJ1hL6pY3sD0fG=')).toContain('high-entropy');
  });

  it('schlägt bei SHA-256-Hashes NICHT an (Negativliste, hash-chain-Kontext)', () => {
    const sha256 = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855';
    expect(findingIds(sha256)).toEqual([]);
    expect(findingIds(`"event_hash":"sha256:${sha256}"`)).toEqual([]);
  });

  it('schlägt bei ULIDs, Event-IDs und UUIDs NICHT an (Negativliste)', () => {
    expect(findingIds('01ARZ3NDEKTSV4RRFFQ69G5FAV')).toEqual([]);
    expect(findingIds('evt_01ARZ3NDEKTSV4RRFFQ69G5FAV')).toEqual([]);
    expect(isLikelyFalsePositiveToken('01ARZ3NDEKTSV4RRFFQ69G5FAV')).toBe(true);
    expect(isLikelyFalsePositiveToken('evt_01ARZ3NDEKTSV4RRFFQ69G5FAV')).toBe(true);
  });

  it('schlägt bei Dateipfaden NICHT an (Negativliste)', () => {
    expect(findingIds('/Users/lars/projekte/auditwall/packages/redactor/src/index.ts')).toEqual([]);
    expect(findingIds('siehe packages/redactor/src/index.ts')).toEqual([]);
    expect(isLikelyFalsePositiveToken('/Users/lars/projekte/auditwall')).toBe(true);
    expect(isLikelyFalsePositiveToken('packages/redactor/src/index')).toBe(true);
  });

  it('schlägt bei gewöhnlichem deutschen Text NICHT an (negativ)', () => {
    expect(
      findingIds('Die Zusammenfassung beschreibt ausschließlich beobachtbare Handlungen.'),
    ).toEqual([]);
  });
});

describe('patterns: Regressionen', () => {
  it('redigiert 40-Hex-Werte im Zuweisungskontext (token:"<40-hex>"): Hex-Negativliste gilt dort NICHT', () => {
    const hex40 = 'a3f81b2c9d4e5f6071829304a5b6c7d8e9f0a1b2';
    const { redacted, findings } = redactText(`token:"${hex40}"`, 'standard');
    expect(redacted).not.toContain(hex40);
    expect(findings.map((f) => f.pattern_id)).toContain('generic-api-key');

    // Auch 32-Hex (z. B. Datadog-API-Keys) im Zuweisungskontext:
    const hex32 = '9d4e5f6071829304a5b6c7d8e9f0a1b2';
    expect(redactText(`api_key = ${hex32}`, 'standard').redacted).not.toContain(hex32);
  });

  it('alleinstehende Hex-Hashes (ohne Zuweisung) bleiben erhalten (Hash-Ketten-Kontext)', () => {
    const sha256 = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855';
    const { redacted } = redactText(`prev_event_hash sha256:${sha256}`, 'standard');
    expect(redacted).toContain(sha256);
  });

  it('url-credentials: leerer Nutzername (https://:pass@host) wird redigiert', () => {
    const { redacted, findings } = redactText(
      'DB: postgres://:NurPasswort99@db.example.internal/app',
      'standard',
    );
    expect(findings.map((f) => f.pattern_id)).toContain('url-credentials');
    expect(redacted).not.toContain('NurPasswort99');
    expect(redacted).toContain('@db.example.internal');
  });

  it('url-credentials: Passwörter mit @ werden bis zum letzten @ vor dem Host redigiert', () => {
    const { redacted } = redactText(
      'URL: https://nutzer:p@ssw0rt@geheim@host.example.de/pfad',
      'standard',
    );
    expect(redacted).not.toContain('p@ssw0rt');
    expect(redacted).not.toContain('geheim');
    expect(redacted).toContain('@host.example.de');
    expect(redacted).toContain('https://');
  });
});

describe('patterns: Pfad-Ausnahme vs. base64-Secrets', () => {
  // Der KANONISCHE AWS Secret Access Key aus der AWS-Doku: 2 Slashes,
  // 3 kurze Segmente, nur Pfadzeichen — sah für die alte Heuristik wie ein
  // Dateipfad aus und wurde vom kontextfreien Detektor übersprungen.
  const AWS_SECRET = 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY';

  it('stuft den kanonischen AWS Secret Access Key NICHT als Pfad ein (Entropie > Override)', () => {
    expect(shannonEntropy(AWS_SECRET)).toBeGreaterThan(PATH_ENTROPY_OVERRIDE);
    expect(isLikelyPathToken(AWS_SECRET)).toBe(false);
    expect(isLikelyFalsePositiveToken(AWS_SECRET)).toBe(false);
  });

  it('redigiert den Wert KONTEXTFREI (ohne Zuweisung/sensiblen Key) über den High-Entropy-Detektor', () => {
    const { redacted, findings } = redactText(
      `deploy meldet ${AWS_SECRET} als Ausgabe`,
      'standard',
    );
    expect(redacted).not.toContain(AWS_SECRET);
    expect(findings.map((f) => f.pattern_id)).toContain('high-entropy');
  });

  it('redigiert den Wert auch in risk.signals-artigen Strings (leak:<wert>)', () => {
    const { redacted } = redactText(`leak:${AWS_SECRET}`, 'standard');
    expect(redacted).not.toContain(AWS_SECRET);
  });

  it('echte Pfade bleiben Pfade: Präfix-, Extensions- und Entropie-Signal', () => {
    expect(isLikelyPathToken('/usr/local/bin/node')).toBe(true);
    expect(isLikelyPathToken('./relativ/zum/projekt')).toBe(true);
    expect(isLikelyPathToken('packages/audit-store/src/hash-chain.ts')).toBe(true);
    expect(isLikelyPathToken('node_modules/.bin/vitest')).toBe(true);
    expect(isLikelyPathToken('dist/assets/index-Bx7Qk3.js')).toBe(true);
  });

  it('typische relative Pfade in Tool-Output werden weiterhin NICHT redigiert', () => {
    const text = 'geändert: packages/audit-store/src/hash-chain.ts und node_modules/.bin/vitest';
    const { redacted, findings } = redactText(text, 'standard');
    expect(redacted).toBe(text);
    expect(findings).toEqual([]);
  });
});

describe('patterns: Passwort-Satzzeichen im High-Entropy-Detektor', () => {
  // Repro: das `@` zerteilte den Wert in Fragmente < 20
  // Zeichen (alte Zeichenklasse ohne `@`), sodass KEIN Muster griff.
  const PASSWORT_MIT_AT = 'sup3rS3cr3tP@ssw0rdValue123';

  it('redigiert einen @-Passwort-Wert kontextfrei (high-entropy-symbol)', () => {
    const { redacted, findings } = redactText(`Ausgabe: ${PASSWORT_MIT_AT}`, 'standard');
    expect(redacted).not.toContain(PASSWORT_MIT_AT);
    expect(redacted).not.toContain('sup3rS3cr3tP');
    expect(findings.map((f) => f.pattern_id)).toContain('high-entropy-symbol');
  });

  it('redigiert den Wert auch unter einem NICHT-sensiblen JSON-Key (output)', () => {
    const { redacted, findings } = redactValue({ output: PASSWORT_MIT_AT }, 'standard');
    expect(JSON.stringify(redacted)).not.toContain(PASSWORT_MIT_AT);
    expect(findings.map((f) => f.pattern_id)).toContain('high-entropy-symbol');
  });

  it('derselbe Wert ohne @ wird weiterhin vom klassischen Detektor erfasst', () => {
    const ohneAt = 'sup3rS3cr3tPassw0rdValue1234';
    const { redacted } = redactText(`Ausgabe: ${ohneAt}`, 'standard');
    expect(redacted).not.toContain(ohneAt);
  });

  it('E-Mail-Adressen werden NICHT als Passwort-Kandidaten redigiert', () => {
    const texte = [
      'Kontakt: max.mustermann89@beispiel-mail.de bitte anschreiben',
      'Autorin: firstname.lastname+tag@example-corp.co.uk (Review)',
    ];
    for (const text of texte) {
      const { redacted, findings } = redactText(text, 'standard');
      expect(redacted).toBe(text);
      expect(findings).toEqual([]);
    }
  });

  it('Dateinamen mit Punkten und normale Sätze bleiben unangetastet', () => {
    const texte = [
      'geladen: node-v22.11.0-darwin-arm64.tar.gz (33 MB)',
      'Achtung! Bitte alle Änderungen sorgfältig prüfen, danke.',
    ];
    for (const text of texte) {
      const { redacted, findings } = redactText(text, 'standard');
      expect(redacted).toBe(text);
      expect(findings).toEqual([]);
    }
  });

  it('niedrig-entropische Werte mit Satzzeichen bleiben unangetastet (konservative Schwelle)', () => {
    const text = 'aaaaaaaaaaaaaaaaaaaa@bbbb';
    const { redacted, findings } = redactText(text, 'standard');
    expect(redacted).toBe(text);
    expect(findings).toEqual([]);
  });
});

describe('patterns: Homoglyphen-Härtung von isSensitiveKeyName', () => {
  it('erkennt Mischschrift-Keys (kyrillisches а in pаssword) als sensibel', () => {
    // "pаssword" mit U+0430: die Namenszerlegung erzeugte "p"/"ssword" —
    // kein Segment matchte die SENSITIVE_KEY_SEGMENTS.
    expect(isSensitiveKeyName('pаssword')).toBe(true);
  });

  it('erkennt Fullwidth-Keys per NFKC-Normalisierung (ｐａｓｓｗｏｒｄ)', () => {
    expect(isSensitiveKeyName('ｐａｓｓｗｏｒｄ')).toBe(true);
  });

  it('deutsche Schlüsselnamen mit Umlauten/ß bleiben NICHT-sensibel (Latin-Schrift)', () => {
    expect(isSensitiveKeyName('begründung')).toBe(false);
    expect(isSensitiveKeyName('straße')).toBe(false);
    expect(isSensitiveKeyName('größe_px')).toBe(false);
  });

  it('redactValue: Wert unter Homoglyph-Key wird als sensitive-key-value redigiert', () => {
    const geheim = 'Zx9qW3eR7tY2uI5oP8aS0dF6gH1jK4lM';
    const { redacted, findings } = redactValue({ ['pаssword']: geheim }, 'standard');
    expect(JSON.stringify(redacted)).not.toContain(geheim);
    expect(findings.map((f) => f.pattern_id)).toContain('sensitive-key-value');
  });

  it('dokumentierte Grenze: rein fremdschriftliche Keys (пароль) sind NICHT sensibel', () => {
    expect(isSensitiveKeyName('пароль')).toBe(false);
  });
});

describe('patterns: Token bekannter Anbieter', () => {
  // Zusammengesetzt, damit kein Prüfwerkzeug diese Datei für ein Leck hält.
  const zufall = 'aB3xK9mQ2vL7wR5tY8pN4cD6fG1hJ0sZ';
  const hex = '0123456789abcdef'.repeat(4);
  it.each([
    ['sk_' + 'live_' + zufall],
    ['whsec' + '_' + zufall],
    ['sbp' + '_' + hex.slice(0, 40)],
    ['sb_' + 'secret_' + zufall],
    ['glpat' + '-' + zufall],
    ['npm' + '_' + zufall + 'abcd'],
    ['hf' + '_' + zufall],
    ['dckr_' + 'pat_' + zufall],
    ['dop' + '_v1_' + hex],
    ['shpat' + '_' + hex.slice(0, 32)],
    ['SG' + '.' + zufall + '.' + zufall],
    ['AIza' + zufall + 'abc'],
    ['GOCSPX' + '-' + zufall],
    ['key' + '-' + hex.slice(0, 32)],
  ])('erkennt %s ohne weiteren Zusammenhang', (token) => {
    expect(findingIds(`siehe ${token} dort`)).toEqual(['provider-token']);
  });

  it('lässt Bezeichner mit ähnlichem Anfang stehen', () => {
    expect(findingIds('npm_config_registry key-value sk_live_modus hf_modelle')).toEqual([]);
  });
});

describe('patterns: Kartennummern', () => {
  it.each(['4111111111111111', '5555555555554444', '378282246310005', '30569309025904'])(
    'erkennt %s',
    (nummer) => {
      expect(istKartennummer(nummer)).toBe(true);
      expect(findingIds(`Karte ${nummer}`)).toEqual(['pan-number']);
    },
  );

  it('hält Zeitstempel und Messwerte mit gültiger Prüfsumme nicht für Karten', () => {
    const zeitstempel = Array.from({ length: 200 }, (_, i) => String(1_798_243_200_000 + i));
    expect(zeitstempel.some(luhnCheck)).toBe(true);
    expect(zeitstempel.filter(istKartennummer)).toEqual([]);
    expect(findingIds('Dauer 0.4111111111111111 s')).toEqual([]);
  });
});

describe('patterns: Zufallswerte und zusammengesetzte Namen', () => {
  it.each([
    'docs/recherche/ADAPTER-ABDECKUNG-2026-12-26_Entwurf-Fassung3.md',
    'actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683',
    '/Users/dev/projekte/kunden-portal-2026/packages/web/src/index.tsx',
    'https://github.com/advisories/GHSA-9f3x-7q2m-4c8v',
    'sicherung-2026-12-26T10-15-00_vollstaendig.tar.gz',
    'const zugriff = antwort.daten.benutzerSitzung.zugriffsToken2;',
    'BenutzerkontoEinstellungenDialogKomponente',
  ])('lässt %s stehen', (text) => {
    expect(findingIds(text)).toEqual([]);
  });

  it('erkennt einen Schlüssel am Ende eines langen Namens', () => {
    expect(findingIds('sicherung-der-datenbank-aB3xK9mQ2vL7wR5tY8pN4cD6')).toEqual([
      'high-entropy',
    ]);
  });
});

describe('patterns: Umgebungsvariablen', () => {
  it('liest eine Zeile aus vielen Leerzeichen in linearer Zeit', () => {
    const start = process.cpuUsage().user;
    redactText(' '.repeat(300_000), 'standard');
    expect((process.cpuUsage().user - start) / 1000).toBeLessThan(2000);
  });

  it('greift auch hinter einem Diff-Zeichen mit Einrückung', () => {
    expect(redactText('  +  DB_PASSWORD=schwach', 'standard').redacted).toBe(
      '  +  DB_PASSWORD=[REDACTED:env-assignment]',
    );
  });
});
