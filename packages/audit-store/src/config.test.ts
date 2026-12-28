import {
  chmodSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  symlinkSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import {
  CONFIG_DIR_NAME,
  configDir,
  ensureConfig,
  ensureKeyPair,
  loadConfig,
  loadPrivateKey,
  loadPublicKey,
  offeneAblageordner,
  resolveAuditRoot,
  schliesseAblage,
} from './config.js';

let tmpRoot: string;
let vorherigesHome: string | undefined;

beforeEach(() => {
  tmpRoot = mkdtempSync(path.join(os.tmpdir(), 'auditwall-config-'));
  vorherigesHome = process.env['AUDITWALL_HOME'];
  process.env['AUDITWALL_HOME'] = tmpRoot;
});

afterEach(() => {
  if (vorherigesHome === undefined) {
    delete process.env['AUDITWALL_HOME'];
  } else {
    process.env['AUDITWALL_HOME'] = vorherigesHome;
  }
  rmSync(tmpRoot, { recursive: true, force: true });
});

describe('resolveAuditRoot', () => {
  it('bevorzugt AUDITWALL_HOME (wichtig für Tests)', () => {
    expect(resolveAuditRoot()).toBe(path.resolve(tmpRoot));
  });

  it('fällt ohne AUDITWALL_HOME auf ~/AuditWall zurück', () => {
    expect(resolveAuditRoot({})).toBe(path.join(os.homedir(), 'AuditWall'));
    expect(resolveAuditRoot({ AUDITWALL_HOME: '   ' })).toBe(path.join(os.homedir(), 'AuditWall'));
  });
});

describe('ensureConfig', () => {
  it('legt config.json mit Defaults an (Redaktionsmodus 2)', () => {
    const config = ensureConfig();
    expect(config).toEqual({
      schema_version: '0.1.0',
      redaction_mode: 2,
      workspace_default: 'default',
    });
    const pfad = path.join(configDir(), 'config.json');
    expect(JSON.parse(readFileSync(pfad, 'utf8'))).toEqual(config);
  });

  it('legt policy.json als leeres Regelwerk mit Hinweis an', () => {
    ensureConfig();
    const roh = JSON.parse(readFileSync(path.join(configDir(), 'policy.json'), 'utf8')) as {
      hinweis: string;
      rules: unknown[];
    };
    expect(roh.rules).toEqual([]);
    expect(roh.hinweis).toContain('Standardregeln');
  });

  it('überschreibt eine bestehende Konfiguration nicht', () => {
    ensureConfig();
    const pfad = path.join(configDir(), 'config.json');
    const eigene = { schema_version: '0.1.0', redaction_mode: 3, workspace_default: 'firma-x' };
    writeFileSync(pfad, `${JSON.stringify(eigene, null, 2)}\n`, 'utf8');
    expect(ensureConfig()).toEqual(eigene);
  });

  it('loadConfig wirft deutsche Fehler bei fehlender oder ungültiger Datei', () => {
    expect(() => loadConfig()).toThrowError(/Konfiguration fehlt/);
    ensureConfig();
    const pfad = path.join(configDir(), 'config.json');
    writeFileSync(pfad, '{kein json', 'utf8');
    expect(() => loadConfig()).toThrowError(/kein gültiges JSON/);
    writeFileSync(pfad, JSON.stringify({ schema_version: '0.1.0', redaction_mode: 7 }), 'utf8');
    expect(() => loadConfig()).toThrowError(/Konfiguration ungültig/);
  });
});

describe('ensureKeyPair', () => {
  it('erzeugt ein Ed25519-Schlüsselpaar; private-key.pem hat Rechte 0600', () => {
    const ergebnis = ensureKeyPair();
    expect(ergebnis.created).toBe(true);
    expect(ergebnis.publicKeyPath).toBe(path.join(tmpRoot, CONFIG_DIR_NAME, 'public-key.pem'));
    expect(readFileSync(ergebnis.publicKeyPath, 'utf8')).toContain('BEGIN PUBLIC KEY');
    expect(readFileSync(ergebnis.privateKeyPath, 'utf8')).toContain('BEGIN PRIVATE KEY');
    const modus = statSync(ergebnis.privateKeyPath).mode & 0o777;
    expect(modus).toBe(0o600);
  });

  it('erzeugt bestehende Schlüssel nicht neu', () => {
    const erste = ensureKeyPair();
    const publicPem = readFileSync(erste.publicKeyPath, 'utf8');
    const zweite = ensureKeyPair();
    expect(zweite.created).toBe(false);
    expect(readFileSync(zweite.publicKeyPath, 'utf8')).toBe(publicPem);
  });

  it('meldet einen inkonsistenten Schlüsselzustand', () => {
    const paths = ensureKeyPair();
    unlinkSync(paths.privateKeyPath);
    expect(() => ensureKeyPair()).toThrowError(/inkonsistent/);
  });

  it('loadPublicKey/loadPrivateKey liefern Ed25519-KeyObjects', () => {
    ensureKeyPair();
    const publicKey = loadPublicKey();
    const privateKey = loadPrivateKey();
    expect(publicKey.type).toBe('public');
    expect(privateKey.type).toBe('private');
    expect(publicKey.asymmetricKeyType).toBe('ed25519');
    expect(privateKey.asymmetricKeyType).toBe('ed25519');
  });

  it('loadPublicKey/loadPrivateKey werfen deutsche Fehler bei fehlenden Schlüsseln', () => {
    expect(() => loadPublicKey()).toThrowError(/Public Key fehlt/);
    expect(() => loadPrivateKey()).toThrowError(/Private Key fehlt/);
  });
});

describe.skipIf(process.platform === 'win32')('Zugriff anderer Benutzer', () => {
  const rechte = (pfad: string): number => statSync(pfad).mode & 0o777;

  /** Ordner mit den Leserechten, die frühere Versionen gesetzt haben. */
  function offenerOrdner(...teile: string[]): string {
    const ordner = path.join(tmpRoot, ...teile);
    mkdirSync(ordner, { recursive: true });
    chmodSync(ordner, 0o755);
    return ordner;
  }

  it('legt einen neuen Audit-Root geschlossen an', () => {
    const root = path.join(tmpRoot, 'neu', 'AuditWall');
    ensureConfig(root);
    expect(rechte(root)).toBe(0o700);
    expect(rechte(configDir(root))).toBe(0o700);
    expect(rechte(path.join(configDir(root), 'policy.json'))).toBe(0o600);
  });

  it('schließt eine Ablage früherer Versionen', () => {
    const ablage = [
      offenerOrdner(CONFIG_DIR_NAME),
      offenerOrdner('export'),
      offenerOrdner('default', 'sessions'),
      offenerOrdner('kunde', 'sessions'),
    ];
    expect(offeneAblageordner(tmpRoot).sort()).toEqual([...ablage].sort());
    ensureConfig();
    expect(offeneAblageordner(tmpRoot)).toEqual([]);
    expect(ablage.map(rechte)).toEqual([0o700, 0o700, 0o700, 0o700]);
  });

  it('lässt den Root, fremde Ordner und Ziele von Links unverändert', () => {
    chmodSync(tmpRoot, 0o755);
    const fremd = offenerOrdner('bilder');
    const ziel = offenerOrdner('ziel');
    offenerOrdner('verlinkt');
    symlinkSync(ziel, path.join(tmpRoot, 'verlinkt', 'sessions'));
    writeFileSync(path.join(tmpRoot, 'readiness-report.md'), 'x');
    schliesseAblage(tmpRoot);
    expect([tmpRoot, fremd, ziel].map(rechte)).toEqual([0o755, 0o755, 0o755]);
  });

  it('schließt auch Ordner, die nur die eigene Gruppe öffnen kann', () => {
    const sessions = offenerOrdner('default', 'sessions');
    chmodSync(sessions, 0o750);
    schliesseAblage(tmpRoot);
    expect(rechte(sessions)).toBe(0o700);
  });

  it('kommt mit einem fehlenden Root zurecht', () => {
    expect(() => schliesseAblage(path.join(tmpRoot, 'fehlt'))).not.toThrow();
  });
});
