import { describe, expect, it } from 'vitest';

import {
  DEFAULT_REDACTION_MODE,
  MODE_1_PLACEHOLDER,
  REDACTION_MODES,
  applyRedactionMode,
  isRedactionMode,
  type RedactionMode,
} from './modes.js';
import { decryptRawText } from './vault.js';

const SECRET = 'AKIAIOSFODNN7EXAMPLE';

describe('Redaktionsmodi', () => {
  it('exportiert die drei Modi und Modus 2 (standard) als Default', () => {
    expect(REDACTION_MODES).toEqual(['minimal', 'standard', 'vollbeleg']);
    expect(DEFAULT_REDACTION_MODE).toBe('standard');
  });

  it('isRedactionMode erkennt gültige und ungültige Werte', () => {
    expect(isRedactionMode('standard')).toBe(true);
    expect(isRedactionMode('minimal')).toBe(true);
    expect(isRedactionMode('vollbeleg')).toBe(true);
    expect(isRedactionMode('maximal')).toBe(false);
    expect(isRedactionMode(2)).toBe(false);
  });

  it('lehnt unbekannte Modi mit deutscher Fehlermeldung ab', () => {
    expect(() => applyRedactionMode('text', 'maximal' as unknown as RedactionMode)).toThrow(
      /Unbekannter Redaktionsmodus/,
    );
  });
});

describe('Modus 1: Minimal', () => {
  it('ersetzt Textinhalte komplett durch den Platzhalter', () => {
    const result = applyRedactionMode(`geheim: ${SECRET}`, 'minimal');
    expect(result.redacted).toBe(MODE_1_PLACEHOLDER);
    expect(result.findings).toEqual([]);
    expect(result.rawVault).toBeUndefined();
  });

  it('ersetzt String-Felder in Objekten, Metadaten der Whitelist bleiben erhalten', () => {
    // Modus 1: Metadaten wie Toolname, Zeit, Pfade, Exit-Code
    // und Dauer bleiben über eine Key-WHITELIST erhalten — alles andere
    // (auch Zahlen unter unbekannten Schlüsseln) wird ersetzt.
    const result = applyRedactionMode(
      {
        command: `export KEY=${SECRET}`,
        exit_code: 1,
        duration_ms: 42,
        file_path: '/tmp/projekt/src/auth.ts',
        // NICHT auf der Whitelist: numerisches Geheimnis unter fremdem Key.
        pin: 9714,
        dauer_ms: 42,
      },
      'minimal',
    );
    expect(result.redacted).toEqual({
      command: MODE_1_PLACEHOLDER,
      exit_code: 1,
      duration_ms: 42,
      file_path: '/tmp/projekt/src/auth.ts',
      pin: MODE_1_PLACEHOLDER,
      dauer_ms: MODE_1_PLACEHOLDER,
    });
    expect(JSON.stringify(result)).not.toContain(SECRET);
  });

  it('scannt erhaltene Pfad-Metadaten zusätzlich auf Secrets', () => {
    const result = applyRedactionMode({ file_path: `/tmp/${SECRET}/config` }, 'minimal');
    expect(JSON.stringify(result)).not.toContain(SECRET);
    expect(result.findings.map((f) => f.pattern_id)).toContain('aws-access-key-id');
  });
});

describe('Modus 2: Standard (Default)', () => {
  it('ist der Default und gibt niemals Rohwerte zurück', () => {
    const result = applyRedactionMode({ befehl: `aws configure set key ${SECRET}` });
    expect(result.mode).toBe('standard');
    expect(JSON.stringify(result)).not.toContain(SECRET);
    expect(result.findings.map((f) => f.pattern_id)).toContain('aws-access-key-id');
    expect(result.rawVault).toBeUndefined();
  });

  it('liefert redigierte Inhalte mit Platzhaltern', () => {
    const result = applyRedactionMode(`Schlüssel: ${SECRET}`, 'standard');
    expect(result.redacted).toBe('Schlüssel: [REDACTED:aws-access-key-id]');
  });
});

describe('Modus 3: Vollbeleg', () => {
  const passphrase = 'lokale-test-passphrase';

  it('redigiert wie Modus 2 und liefert zusätzlich einen verschlüsselten Rohdaten-Blob', () => {
    const content = { befehl: `export AWS_ACCESS_KEY_ID=${SECRET}` };
    const standard = applyRedactionMode(content, 'standard');
    const vollbeleg = applyRedactionMode(content, 'vollbeleg', { passphrase });

    expect(vollbeleg.redacted).toEqual(standard.redacted);
    expect(vollbeleg.findings).toEqual(standard.findings);
    expect(vollbeleg.rawVault).toBeDefined();

    // Der redigierte Teil und der Blob enthalten das Secret nicht im Klartext.
    expect(JSON.stringify(vollbeleg)).not.toContain(SECRET);

    // Nur mit der Passphrase sind die Rohdaten wiederherstellbar.
    const raw = JSON.parse(decryptRawText(vollbeleg.rawVault!, passphrase)) as typeof content;
    expect(raw).toEqual(content);
  });

  it('verweigert Modus 3 ohne Passphrase (deutsche Fehlermeldung)', () => {
    expect(() => applyRedactionMode('inhalt', 'vollbeleg')).toThrow(/Passphrase/);
    expect(() => applyRedactionMode('inhalt', 'vollbeleg', { passphrase: '' })).toThrow(
      /Passphrase/,
    );
  });

  it('verschlüsselt auch undefined-Inhalte robust (als null)', () => {
    const result = applyRedactionMode(undefined, 'vollbeleg', { passphrase });
    expect(result.rawVault).toBeDefined();
    expect(JSON.parse(decryptRawText(result.rawVault!, passphrase))).toBeNull();
  });
});
