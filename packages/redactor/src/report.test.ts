import { existsSync, mkdtempSync, readFileSync, rmSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';

import { afterAll, describe, expect, it } from 'vitest';

import { redactText } from './redact.js';
import {
  REDACTION_REPORTS_SUBDIR,
  buildRedactionEntries,
  generateRedactionReport,
  severityLabel,
  writeRedactionReport,
} from './report.js';

const tempDirs: string[] = [];

function makeSessionDir(): string {
  const dir = mkdtempSync(path.join(tmpdir(), 'auditwall-report-test-'));
  tempDirs.push(dir);
  return dir;
}

afterAll(() => {
  for (const dir of tempDirs) {
    rmSync(dir, { recursive: true, force: true });
  }
});

const SECRET = 'AKIAIOSFODNN7EXAMPLE';
const EVENT_ID = 'evt_01ARZ3NDEKTSV4RRFFQ69G5FAV';
const TIMESTAMP = '2026-07-06T12:00:00.000Z';

function beispielEntries() {
  const { findings } = redactText(`key=${SECRET}\nDB_PASSWORD=hunter2geheim`);
  return buildRedactionEntries(findings, EVENT_ID, TIMESTAMP);
}

describe('buildRedactionEntries', () => {
  it('erzeugt Einträge für redactions.jsonl, ohne das Secret selbst', () => {
    const entries = beispielEntries();
    expect(entries.length).toBeGreaterThanOrEqual(2);
    for (const entry of entries) {
      expect(entry.event_id).toBe(EVENT_ID);
      expect(entry.timestamp).toBe(TIMESTAMP);
      expect(entry.location).toMatch(/Zeile \d+/);
      expect(Object.keys(entry).sort()).toEqual([
        'event_id',
        'location',
        'pattern_id',
        'severity',
        'timestamp',
      ]);
    }
    expect(JSON.stringify(entries)).not.toContain(SECRET);
    expect(JSON.stringify(entries)).not.toContain('hunter2geheim');
  });

  it('verwendet ohne expliziten Zeitstempel die aktuelle Zeit (ISO-8601 UTC)', () => {
    const { findings } = redactText(`key=${SECRET}`);
    const entries = buildRedactionEntries(findings, EVENT_ID);
    expect(entries[0]?.timestamp).toMatch(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/);
  });

  it('verlangt eine Event-ID', () => {
    expect(() => buildRedactionEntries([], '')).toThrow(/Event-ID/);
  });
});

describe('generateRedactionReport', () => {
  it('erzeugt einen deutschen Markdown-Report mit Zusammenfassung und Einzelfunden', () => {
    const report = generateRedactionReport(beispielEntries(), TIMESTAMP);
    expect(report).toContain('# Redaktionsbericht');
    expect(report).toContain(`Erstellt: ${TIMESTAMP}`);
    expect(report).toContain('## Zusammenfassung nach Muster');
    expect(report).toContain('## Einzelne Redaktionen');
    expect(report).toContain('aws-access-key-id');
    expect(report).toContain('env-assignment');
    expect(report).toContain('hoch'); // deutscher Schweregrad
    expect(report).toContain(EVENT_ID);
    // Ehrlichkeit: keine 100%-Garantie behaupten.
    expect(report).toContain('100%-Erkennung');
    // Niemals das Secret selbst.
    expect(report).not.toContain(SECRET);
    expect(report).not.toContain('hunter2geheim');
  });

  it('meldet leere Eintragslisten verständlich', () => {
    const report = generateRedactionReport([], TIMESTAMP);
    expect(report).toContain('Anzahl Redaktionen: 0');
    expect(report).toContain('Keine Redaktionen erforderlich');
  });

  it('escaped Pipe-Zeichen in Fundstellen (Markdown-Tabellen bleiben intakt)', () => {
    const report = generateRedactionReport(
      [
        {
          event_id: EVENT_ID,
          pattern_id: 'high-entropy',
          severity: 'low',
          location: '$["a|b"] (Zeile 1)',
          timestamp: TIMESTAMP,
        },
      ],
      TIMESTAMP,
    );
    expect(report).toContain('$["a\\|b"]');
  });

  it('übersetzt Schweregrade ins Deutsche', () => {
    expect(severityLabel('low')).toBe('niedrig');
    expect(severityLabel('medium')).toBe('mittel');
    expect(severityLabel('high')).toBe('hoch');
    expect(severityLabel('critical')).toBe('kritisch');
  });
});

describe('writeRedactionReport', () => {
  it('schreibt den Report nach evidence/redaction-reports/', () => {
    const sessionDir = makeSessionDir();
    const filePath = writeRedactionReport(sessionDir, beispielEntries(), 'bericht.md');
    expect(filePath).toBe(path.join(sessionDir, REDACTION_REPORTS_SUBDIR, 'bericht.md'));
    expect(existsSync(filePath)).toBe(true);
    const inhalt = readFileSync(filePath, 'utf8');
    expect(inhalt).toContain('# Redaktionsbericht');
    expect(inhalt).not.toContain(SECRET);
  });

  it.skipIf(process.platform === 'win32')('schreibt den Report nur für den Eigentümer', () => {
    const filePath = writeRedactionReport(makeSessionDir(), [], 'bericht.md');
    expect(statSync(filePath).mode & 0o777).toBe(0o600);
    expect(statSync(path.dirname(filePath)).mode & 0o777).toBe(0o700);
  });

  it('erzeugt ohne Dateinamen einen Zeitstempel-Namen', () => {
    const sessionDir = makeSessionDir();
    const filePath = writeRedactionReport(sessionDir, []);
    expect(path.basename(filePath)).toMatch(/^redaktionsbericht-.+\.md$/);
    expect(existsSync(filePath)).toBe(true);
  });

  it('verweigert Dateinamen mit Pfad-Zeichen', () => {
    const sessionDir = makeSessionDir();
    expect(() => writeRedactionReport(sessionDir, [], '../boese.md')).toThrow(
      /Ungültiger Dateiname/,
    );
  });
});
