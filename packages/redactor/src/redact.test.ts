import { describe, expect, it } from 'vitest';

import { MODE_1_PLACEHOLDER } from './modes.js';
import {
  MAX_SCAN_LENGTH,
  SCAN_TRUNCATED_PATTERN_ID,
  SENSITIVE_KEY_VALUE_PATTERN_ID,
  redactText,
  redactValue,
  redactionPlaceholder,
} from './redact.js';

describe('redactText', () => {
  it('lässt harmlose Texte unverändert', () => {
    const text = 'npm test lief fehlerfrei durch: 12 Tests bestanden.';
    const result = redactText(text);
    expect(result.redacted).toBe(text);
    expect(result.findings).toEqual([]);
  });

  it('ersetzt Funde durch [REDACTED:<pattern-id>]', () => {
    const { redacted, findings } = redactText('Schlüssel: AKIAIOSFODNN7EXAMPLE');
    expect(redacted).toBe('Schlüssel: [REDACTED:aws-access-key-id]');
    expect(findings).toHaveLength(1);
    expect(findings[0]?.replacement).toBe(redactionPlaceholder('aws-access-key-id'));
    expect(findings[0]?.location).toBe('Zeile 1');
    expect(findings[0]?.severity).toBe('high');
  });

  it('meldet Fundstellen mit korrekter Zeilennummer', () => {
    const text = 'Zeile eins\nZeile zwei\nDB_PASSWORD=supergeheim123';
    const { findings } = redactText(text);
    expect(findings).toHaveLength(1);
    expect(findings[0]?.location).toBe('Zeile 3');
  });

  it('AWS-Key + .env-Block + PEM-Block: kein Secret bleibt erhalten', () => {
    const awsKey = 'AKIAIOSFODNN7EXAMPLE';
    const envSecret = 'hunter2geheim';
    const pemBody = 'MIIEfakePrivateKeyMaterial000111';
    const text = [
      `AWS_ACCESS_KEY_ID=${awsKey}`,
      `DB_PASSWORD=${envSecret}`,
      '-----BEGIN RSA PRIVATE KEY-----',
      pemBody,
      '-----END RSA PRIVATE KEY-----',
    ].join('\n');

    const { redacted, findings } = redactText(text);

    // String-Assertion: KEINES der Secrets darf im Ergebnis auftauchen.
    expect(redacted).not.toContain(awsKey);
    expect(redacted).not.toContain(envSecret);
    expect(redacted).not.toContain(pemBody);
    expect(redacted).not.toContain('BEGIN RSA PRIVATE KEY');

    // findings listet alle drei Funde.
    const ids = findings.map((finding) => finding.pattern_id);
    expect(ids).toContain('aws-access-key-id');
    expect(ids).toContain('env-assignment');
    expect(ids).toContain('private-key-block');
    expect(findings.length).toBeGreaterThanOrEqual(3);

    // Und kein Finding enthält jemals den Rohwert.
    const findingsJson = JSON.stringify(findings);
    expect(findingsJson).not.toContain(awsKey);
    expect(findingsJson).not.toContain(envSecret);
    expect(findingsJson).not.toContain(pemBody);
  });

  it('redigiert mehrere Funde in einer Zeile', () => {
    const { redacted, findings } = redactText(
      'AKIAIOSFODNN7EXAMPLE und xoxb-123456789012-AbCdEfGhIjKlMnOp',
    );
    expect(redacted).toBe('[REDACTED:aws-access-key-id] und [REDACTED:slack-token]');
    expect(findings).toHaveLength(2);
  });

  it('Modus minimal: Inhalt wird komplett ersetzt, keine Funde', () => {
    const result = redactText('AKIAIOSFODNN7EXAMPLE', 'minimal');
    expect(result.redacted).toBe(MODE_1_PLACEHOLDER);
    expect(result.findings).toEqual([]);
  });
});

describe('redactValue (rekursiv)', () => {
  it('redigiert verschachtelte Objekte und Arrays mit JSONPath-Fundstellen', () => {
    const event = {
      tool: {
        name: 'Bash',
        input: {
          command: 'export AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE && npm test',
          description: 'Testlauf',
        },
      },
      args: ['--token', 'ghp_AbCdEfGhIjKlMnOpQrStUvWxYz0123456789'],
      exit_code: 0,
      ok: true,
      nichts: null,
    };

    const { redacted, findings } = redactValue(event);
    const json = JSON.stringify(redacted);

    expect(json).not.toContain('AKIAIOSFODNN7EXAMPLE');
    expect(json).not.toContain('ghp_AbCdEfGhIjKlMnOpQrStUvWxYz0123456789');
    expect(json).toContain('[REDACTED:aws-access-key-id]');
    expect(json).toContain('[REDACTED:github-token]');

    const locations = findings.map((finding) => finding.location);
    expect(locations).toContain('$.tool.input.command (Zeile 1)');
    expect(locations).toContain('$.args[1] (Zeile 1)');

    // Metadaten bleiben erhalten.
    const result = redacted as typeof event;
    expect(result.exit_code).toBe(0);
    expect(result.ok).toBe(true);
    expect(result.nichts).toBeNull();
    expect(result.tool.name).toBe('Bash');
    expect(result.tool.input.description).toBe('Testlauf');
  });

  it('nutzt Klammer-Notation für Schlüssel mit Sonderzeichen', () => {
    const { findings } = redactValue({ 'mein wert': 'AKIAIOSFODNN7EXAMPLE' });
    expect(findings[0]?.location).toBe('$["mein wert"] (Zeile 1)');
  });

  it('lässt Objekte ohne Funde strukturell unverändert', () => {
    const input = { a: 1, b: 'harmlos', c: [true, null, 'auch harmlos'] };
    const { redacted, findings } = redactValue(input);
    expect(redacted).toEqual(input);
    expect(findings).toEqual([]);
  });

  it('Modus minimal: alle Strings werden ersetzt, Metadaten bleiben', () => {
    const { redacted, findings } = redactValue(
      { command: 'npm test', exit_code: 0, liste: ['text'] },
      'minimal',
    );
    expect(redacted).toEqual({
      command: MODE_1_PLACEHOLDER,
      exit_code: 0,
      liste: [MODE_1_PLACEHOLDER],
    });
    expect(findings).toEqual([]);
  });

  it('redigiert auch einen einzelnen String-Wert (Basisfall)', () => {
    const { redacted } = redactValue('sk-ant-api03-Zx9qW3eR7tY2uI5oP8aS0dF6g');
    expect(redacted).toBe('[REDACTED:anthropic-api-key]');
  });

  it('bricht bei zirkulären Strukturen mit deutscher Fehlermeldung ab', () => {
    const zirkulaer: Record<string, unknown> = {};
    zirkulaer['selbst'] = zirkulaer;
    expect(() => redactValue(zirkulaer)).toThrow(/zirkuläre Objektstruktur/);
  });

  it('erlaubt mehrfach referenzierte (nicht zirkuläre) Teilobjekte', () => {
    const shared = { wert: 'harmlos' };
    const { redacted } = redactValue({ a: shared, b: shared });
    expect(redacted).toEqual({ a: { wert: 'harmlos' }, b: { wert: 'harmlos' } });
  });
});

describe('Schlüsselkontext (Modus 2): Angriffstests', () => {
  // Path-artiger Wert mit Slashes und kurzen Segmenten: Der kontextfreie
  // Entropie-Detektor stuft ihn als "Dateipfad" ein (Pfad-Negativliste) —
  // der Schlüsselkontext MUSS ihn trotzdem redigieren.
  const PFAD_ARTIGES_SECRET = 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYzKx91';

  it('Angriffstest sensibler Key: Wert unter AWS_SECRET_ACCESS_KEY wird IMMER redigiert', () => {
    const { redacted, findings } = redactValue({
      env: { AWS_SECRET_ACCESS_KEY: PFAD_ARTIGES_SECRET },
    });
    const json = JSON.stringify({ redacted, findings });
    expect(json).not.toContain(PFAD_ARTIGES_SECRET);
    expect(findings.map((f) => f.pattern_id)).toContain(SENSITIVE_KEY_VALUE_PATTERN_ID);
    expect((redacted as { env: { AWS_SECRET_ACCESS_KEY: string } }).env.AWS_SECRET_ACCESS_KEY).toBe(
      redactionPlaceholder(SENSITIVE_KEY_VALUE_PATTERN_ID),
    );
  });

  it('greift auch für camelCase- und Bindestrich-Keys (apiKey, client-secret)', () => {
    const { redacted } = redactValue({
      apiKey: 'q7Pz9X2vR4mK8wN1tL5cB3hJ',
      'client-secret': 'Zx9qW3eR7tY2uI5oP8aS0dF6g',
    });
    const json = JSON.stringify(redacted);
    expect(json).not.toContain('q7Pz9X2vR4mK8wN1tL5cB3hJ');
    expect(json).not.toContain('Zx9qW3eR7tY2uI5oP8aS0dF6g');
  });

  it('lässt niedrig-entropische Werte unter sensiblen Keys unangetastet (kein Fehlalarm)', () => {
    const { redacted, findings } = redactValue({ token_type: 'Bearer', key: 'aaaa' });
    expect(redacted).toEqual({ token_type: 'Bearer', key: 'aaaa' });
    expect(findings).toEqual([]);
  });

  it('Array-Einträge erben den sensiblen Schlüsselkontext (tokens: [...])', () => {
    const { redacted } = redactValue({ tokens: [PFAD_ARTIGES_SECRET] });
    expect(JSON.stringify(redacted)).not.toContain(PFAD_ARTIGES_SECRET);
  });
});

describe('Objekt-SCHLÜSSEL werden gescannt: Angriffstests', () => {
  const KEY_SECRET = 'sk-ant-api03-Zx9qW3eR7tY2uI5oP8aS0dF6g';

  it('Angriffstest: Secret als JSON-Key wird redigiert und leakt nicht in die Findings', () => {
    const { redacted, findings } = redactValue({ [KEY_SECRET]: 'metadaten' });
    const json = JSON.stringify({ redacted, findings });
    expect(json).not.toContain(KEY_SECRET);
    // Der redigierte Key trägt den Platzhalter, der Wert bleibt erhalten.
    expect(redacted).toEqual({ '[REDACTED:anthropic-api-key]': 'metadaten' });
    // Die Fundstelle wird aus dem REDIGIERTEN Key gebaut (Location-Leak-Schutz).
    const keyFindings = findings.filter((f) => f.location.includes('Objektschlüssel'));
    expect(keyFindings.length).toBeGreaterThan(0);
    for (const fund of keyFindings) {
      expect(fund.location).not.toContain(KEY_SECRET);
      expect(fund.location).toContain('[REDACTED:anthropic-api-key]');
    }
  });

  it('löst Kollisionen redigierter Keys per Suffix #2 auf (kein Datenverlust)', () => {
    const zweitesSecret = 'sk-ant-api03-Ab1cD2eF3gH4iJ5kL6mN7oP8';
    const { redacted } = redactValue({ [KEY_SECRET]: 'erster', [zweitesSecret]: 'zweiter' });
    const keys = Object.keys(redacted as Record<string, unknown>).sort();
    expect(keys).toEqual(['[REDACTED:anthropic-api-key]', '[REDACTED:anthropic-api-key]#2']);
    const werte = Object.values(redacted as Record<string, unknown>).sort();
    expect(werte).toEqual(['erster', 'zweiter']);
  });

  it('Location-Pfade unterhalb redigierter Keys bleiben secretfrei', () => {
    const { findings } = redactValue({
      [KEY_SECRET]: { inner: 'AKIAIOSFODNN7EXAMPLE' },
    });
    for (const fund of findings) {
      expect(fund.location).not.toContain(KEY_SECRET);
      expect(fund.location).not.toContain('AKIAIOSFODNN7EXAMPLE');
    }
  });
});

describe('Zahlen und Wahrheitswerte', () => {
  it('redigiert Kartennummern als JSON-Zahl (Luhn-geprüft) in Modus 2', () => {
    // 4111111111111111 ist die klassische Visa-Testnummer (Luhn-gültig).
    const { redacted, findings } = redactValue({ karte: 4111111111111111 });
    expect(JSON.stringify(redacted)).not.toContain('4111111111111111');
    expect(findings.map((f) => f.pattern_id)).toContain('pan-number');
  });

  it('lässt gewöhnliche Zahlen und Booleans in Modus 2 unangetastet', () => {
    const input = { exit_code: 0, duration_ms: 4821, ok: true, ts: 1751800000000 };
    const { redacted, findings } = redactValue(input);
    expect(redacted).toEqual(input);
    expect(findings).toEqual([]);
  });

  it('Modus 1: Zahlen/Booleans nur unter Whitelist-Metadaten-Keys erhalten', () => {
    const { redacted } = redactValue(
      { exit_code: 1, duration_ms: 42, success: true, pin: 9714, geheimzahl: 1234, aktiv: true },
      'minimal',
    );
    expect(redacted).toEqual({
      exit_code: 1,
      duration_ms: 42,
      success: true,
      pin: MODE_1_PLACEHOLDER,
      geheimzahl: MODE_1_PLACEHOLDER,
      aktiv: MODE_1_PLACEHOLDER,
    });
  });
});

describe('Performance (lineare Engine)', () => {
  it('redigiert 20.000 Funde in unter 5 Sekunden (Grenzwert)', () => {
    // Quadratische Engine: >80s bei 50k Funden. Die sortierte Intervallliste
    // mit binärer Suche + Newline-Prefix-Array muss deutlich darunter bleiben.
    const zeilen: string[] = [];
    for (let i = 0; i < 20_000; i += 1) {
      zeilen.push(`export MY_TOKEN=q7Pz9X2vR4mK8wN1tL5c${i}`);
    }
    const text = zeilen.join('\n');
    const start = Date.now();
    const { redacted, findings } = redactText(text);
    const dauerMs = Date.now() - start;
    expect(findings.length).toBeGreaterThanOrEqual(20_000);
    expect(redacted).not.toContain('q7Pz9X2vR4mK8wN1tL5c');
    expect(dauerMs).toBeLessThan(5000);
    // Zeilennummern stimmen trotz Prefix-Array-Optimierung.
    expect(findings[0]?.location).toBe('Zeile 1');
    expect(findings[findings.length - 1]?.location).toBe(`Zeile 20000`);
  });

  it('kappt pathologisch überlange Einzeltexte OHNE Stack-Overflow (Regression)', () => {
    // Früher: ~20 MB Einzeltoken → RangeError (V8-Regex-Rekursion) → fail-open
    // → große Payload weder redigiert noch protokolliert (stille Audit-Lücke).
    const riesig = 'A'.repeat(MAX_SCAN_LENGTH + 5_000_000);
    const start = Date.now();
    const { redacted, findings } = redactText(riesig, 'standard');
    const dauerMs = Date.now() - start;
    // Kein Wurf, Kürzungs-Marker, Rest NICHT im Klartext übernommen.
    expect(redacted).toContain('gekürzt');
    expect(redacted.length).toBeLessThan(riesig.length);
    expect(findings.some((f) => f.pattern_id === SCAN_TRUNCATED_PATTERN_ID)).toBe(true);
    expect(dauerMs).toBeLessThan(5000);
  });

  it('kappt auch überlange Werte innerhalb von Objekten (redactValue)', () => {
    const riesig = 'B'.repeat(MAX_SCAN_LENGTH + 1_000_000);
    // Darf NICHT werfen.
    const { redacted } = redactValue({ note: riesig }, 'standard');
    const note = (redacted as { note: string }).note;
    expect(note).toContain('gekürzt');
    expect(note.length).toBeLessThan(riesig.length);
  });
});
