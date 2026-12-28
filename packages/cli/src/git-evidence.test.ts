/**
 * Tests für die Dateibelege einer Aktion an echten Git-Projekten: Zeigt der Beleg nur,
 * was während der Aktion dazukam, und sagt er, was er zeigt?
 */

import { execFileSync } from 'node:child_process';
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  realpathSync,
  rmSync,
  symlinkSync,
  utimesSync,
  writeFileSync,
} from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { EVIDENCE_SUBDIRS } from '@auditwall/audit-store';

import {
  captureGitEvidence,
  currentHead,
  emptyGitEvidence,
  MAX_DATEIEN,
  MAX_DIFF_ZEICHEN,
  type GitEvidenceResult,
} from './git-evidence.js';
import { holeVorstand, MAX_GEAENDERTE_DATEIEN, merkeVorstand } from './git-snapshot.js';

let tmp: string;
let repo: string;
let root: string;
let sessionDir: string;

function git(...args: string[]): string {
  return execFileSync('git', args, {
    cwd: repo,
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'ignore'],
  });
}

function schreibe(datei: string, inhalt: string | Buffer): void {
  mkdirSync(path.dirname(path.join(repo, datei)), { recursive: true });
  writeFileSync(path.join(repo, datei), inhalt);
}

function commit(): void {
  git('add', '-A');
  git('commit', '-qm', 'Stand');
}

beforeEach(() => {
  tmp = realpathSync(mkdtempSync(path.join(os.tmpdir(), 'auditwall-gitev-')));
  repo = path.join(tmp, 'repo');
  root = path.join(tmp, 'akten');
  sessionDir = path.join(root, 'default', 'sessions', 's');
  mkdirSync(repo);
  for (const unter of EVIDENCE_SUBDIRS) {
    mkdirSync(path.join(sessionDir, 'evidence', unter), { recursive: true });
  }
  git('init', '-q', '-b', 'main');
  git('config', 'user.email', 't@t.de');
  git('config', 'user.name', 'Test');
  git('config', 'commit.gpgsign', 'false');
});

afterEach(() => {
  rmSync(tmp, { recursive: true, force: true });
});

interface Beleg extends GitEvidenceResult {
  /** Text des Belegs; leer, wenn keiner geschrieben wurde. */
  diff: string;
  /** Kurzform je Datei: Pfad, Art und ein Stern, wenn sie schon vorher geändert war. */
  dateien: string[];
}

function belege(optionen: { modus?: 1 | 2; cwd?: string } = {}): Beleg {
  const ergebnis = captureGitEvidence({
    cwd: optionen.cwd ?? repo,
    root,
    sessionDir,
    eventId: 'evt_A',
    redactionMode: optionen.modus ?? 2,
    vorstand: holeVorstand(root, 'aufruf'),
  });
  const { diff_ref: ref, files = [] } = ergebnis.evidence;
  return {
    ...ergebnis,
    diff: ref === '' ? '' : readFileSync(path.join(sessionDir, ref), 'utf8'),
    dateien: files.map((d) => `${d.path} ${d.change}${d.changed_before === true ? '*' : ''}`),
  };
}

/** Merkt sich den Stand, führt die Aktion aus und erfasst den Beleg. */
function aktion(tun: () => void, optionen: Parameters<typeof belege>[0] = {}): Beleg {
  merkeVorstand(root, 'aufruf', repo);
  tun();
  return belege(optionen);
}

describe('Beleg mit bekanntem Stand vor der Aktion', () => {
  it('schreibt der Aktion nicht zu, was vorher schon geändert war', () => {
    schreibe('von-hand.txt', 'alt\n');
    schreibe('agent.txt', 'alt\n');
    commit();
    schreibe('von-hand.txt', 'von Hand geändert\n');
    schreibe('notiz.txt', 'eigene Notiz\n');

    const { evidence, dateien, diff } = aktion(() => schreibe('agent.txt', 'vom Agenten\n'));

    expect(dateien).toEqual(['agent.txt modified']);
    expect(evidence).toMatchObject({
      repo_root: repo,
      branch: 'main',
      compared_to: 'before-action',
      files_total: 1,
      diff_ref: 'evidence/diffs/evt_A.diff',
    });
    expect(evidence.head_before).toBe(evidence.head_after);
    expect(diff).toContain('+vom Agenten');
    expect(diff).not.toContain('von Hand geändert\n+');
    expect(diff).not.toContain('von-hand.txt');
    expect(diff).not.toContain('notiz.txt');
    expect(diff).toMatch(/^# Dieser Beleg zeigt, was sich zwischen Beginn und Ende der Aktion/);
    expect(diff).not.toContain('schon vor der Aktion geändert');
  });

  it('nimmt neue Dateien mit Inhalt auf', () => {
    schreibe('a.txt', 'a\n');
    commit();
    const { dateien, diff } = aktion(() => {
      schreibe('src/neu.ts', 'eins\nzwei\n');
      schreibe('ohne-ende.txt', 'x');
      schreibe('leer.txt', '');
      schreibe('start.sh', '#!/bin/sh\n');
      chmodSync(path.join(repo, 'start.sh'), 0o755);
    });
    expect(dateien).toEqual([
      'leer.txt created',
      'ohne-ende.txt created',
      'src/neu.ts created',
      'start.sh created',
    ]);
    expect(diff).toContain(
      'diff --git a/src/neu.ts b/src/neu.ts\nnew file mode 100644\n--- /dev/null\n+++ b/src/neu.ts\n@@ -0,0 +1,2 @@\n+eins\n+zwei\n',
    );
    expect(diff).toContain('@@ -0,0 +1,1 @@\n+x\n\\ No newline at end of file\n');
    expect(diff).toContain('new file mode 100755\n--- /dev/null\n+++ b/start.sh');
    // Der Beleg bleibt ein gültiger Diff: Auf den alten Stand angewendet ergibt er den neuen.
    git('clean', '-qf', 'src/neu.ts', 'ohne-ende.txt', 'leer.txt', 'start.sh');
    git('apply', path.join(sessionDir, 'evidence', 'diffs', 'evt_A.diff'));
    expect(readFileSync(path.join(repo, 'src/neu.ts'), 'utf8')).toBe('eins\nzwei\n');
    expect(readFileSync(path.join(repo, 'ohne-ende.txt'), 'utf8')).toBe('x');
  });

  it('kennzeichnet Dateien, die schon vorher geändert waren', () => {
    schreibe('a.txt', 'alt\n');
    commit();
    schreibe('a.txt', 'von Hand\n');
    schreibe('entwurf.txt', 'von Hand\n');
    const { dateien, diff } = aktion(() => {
      schreibe('a.txt', 'von Hand\nvom Agenten\n');
      schreibe('entwurf.txt', 'von Hand\nvom Agenten\n');
    });
    expect(dateien).toEqual(['a.txt modified*', 'entwurf.txt modified*']);
    expect(diff).toContain('# auch die früheren Änderungen:\n#   a.txt\n#   entwurf.txt\n');
  });

  it('erkennt gelöschte und auf den letzten Commit zurückgesetzte Dateien', () => {
    schreibe('weg.txt', 'x\n');
    schreibe('zurueck.txt', 'alt\n');
    commit();
    schreibe('zurueck.txt', 'von Hand\n');
    schreibe('entwurf.txt', 'von Hand\n');
    const { dateien, diff } = aktion(() => {
      rmSync(path.join(repo, 'weg.txt'));
      rmSync(path.join(repo, 'entwurf.txt'));
      git('checkout', '--', 'zurueck.txt');
    });
    expect(dateien).toEqual(['entwurf.txt deleted*', 'weg.txt deleted', 'zurueck.txt modified*']);
    expect(diff).toContain('deleted file mode');
  });

  it('nennt bei einem Commit nur, was sich dabei am Inhalt geändert hat', () => {
    schreibe('a.txt', 'alt\n');
    commit();
    schreibe('a.txt', 'von Hand\n');
    schreibe('entwurf.txt', 'von Hand\n');
    const nurCommit = aktion(commit);
    expect(nurCommit.dateien).toEqual([]);
    expect(nurCommit.evidence.files_total).toBe(0);
    expect(nurCommit.evidence.diff_ref).toBe('');
    expect(nurCommit.evidence.head_before).not.toBe(nurCommit.evidence.head_after);

    const mitAenderung = aktion(() => {
      schreibe('a.txt', 'vom Agenten\n');
      schreibe('neu.txt', 'vom Agenten\n');
      commit();
    });
    expect(mitAenderung.dateien).toEqual(['a.txt modified', 'neu.txt created']);
    expect(mitAenderung.diff).toContain('-von Hand\n+vom Agenten\n');
  });

  it('zählt das Zurücknehmen eines Commits nicht als Dateiänderung', () => {
    schreibe('a.txt', '1\n');
    commit();
    schreibe('a.txt', '2\n');
    commit();
    expect(aktion(() => git('reset', '-q', '--soft', 'HEAD~1')).dateien).toEqual([]);
  });

  it('zählt gleichen Inhalt mit neuer Zeit nicht als Änderung, neue Rechte schon', () => {
    schreibe('a.sh', 'x\n');
    schreibe('b.sh', 'x\n');
    commit();
    schreibe('a.sh', 'y\n');
    schreibe('b.sh', 'y\n');
    const { dateien } = aktion(() => {
      utimesSync(path.join(repo, 'a.sh'), 1, 1);
      schreibe('a.sh', 'y\n');
      chmodSync(path.join(repo, 'b.sh'), 0o755);
    });
    expect(dateien).toEqual(['b.sh modified*']);
  });

  it('vergleicht große Dateien über Größe und Zeiten', () => {
    schreibe('a.txt', 'a\n');
    commit();
    schreibe('gross.bin', Buffer.alloc(1024 * 1024 + 1, 1));
    schreibe('ruhig.bin', Buffer.alloc(1024 * 1024 + 1, 1));
    const { dateien, diff } = aktion(() => schreibe('gross.bin', Buffer.alloc(1024 * 1024 + 1, 2)));
    expect(dateien).toEqual(['gross.bin modified*']);
    expect(diff).toContain('#   gross.bin (1048577 Bytes groß)');
  });

  it('hält Dateien, die nur nicht mehr ausgeschlossen sind, nicht für neu', async () => {
    schreibe('.gitignore', 'alt/\n');
    schreibe('raus.txt', 'x\n');
    commit();
    schreibe('alt/lange-da.txt', 'x\n');
    await new Promise((weiter) => setTimeout(weiter, 20));
    const { dateien } = aktion(() => {
      schreibe('.gitignore', '\n');
      schreibe('alt/neu.txt', 'x\n');
      git('rm', '-q', '--cached', 'raus.txt');
    });
    expect(dateien).toEqual(['.gitignore modified', 'alt/neu.txt created']);
  });

  it('zählt eine Datei, die Git nur nicht mehr führt, nicht als Änderung', async () => {
    schreibe('a.txt', 'x\n');
    schreibe('b.txt', 'x\n');
    commit();
    await new Promise((weiter) => setTimeout(weiter, 20));
    const { dateien } = aktion(() => {
      git('rm', '-q', '--cached', 'a.txt', 'b.txt');
      schreibe('b.txt', 'neu\n');
    });
    expect(dateien).toEqual(['b.txt modified']);
  });

  it('erkennt Dateien in einem ungelösten Konflikt und einen losgelösten Commit', () => {
    schreibe('a.txt', 'alt\n');
    commit();
    git('checkout', '-q', '-b', 'zweig');
    schreibe('a.txt', 'zweig\n');
    commit();
    git('checkout', '-q', '--detach', 'main');
    schreibe('a.txt', 'main\n');
    commit();
    expect(() => git('merge', '-q', 'zweig')).toThrow();
    const { dateien, evidence } = aktion(() => schreibe('b.txt', 'neu\n'));
    expect(dateien).toEqual(['b.txt created']);
    expect(evidence.branch).toBe('HEAD');
  });

  it('kommt mit Umlauten, Leerzeichen, Zeilenumbruch und Sternchen im Namen zurecht', () => {
    schreibe('Größe messen.txt', 'alt\n');
    schreibe('a*.txt', 'alt\n');
    schreibe('ab.txt', 'alt\n');
    commit();
    schreibe('ab.txt', 'eigene Zeile\n');
    const { dateien, diff } = aktion(() => {
      schreibe('Größe messen.txt', 'neu\n');
      schreibe('a*.txt', 'neu\n');
      schreibe('zwei\nZeilen.txt', 'neu\n');
    });
    expect(dateien.map((d) => d.normalize('NFC'))).toEqual([
      'Größe messen.txt modified',
      'a*.txt modified',
      'zwei\nZeilen.txt created',
    ]);
    expect(diff.normalize('NFC')).toContain('+++ b/Größe messen.txt');
    expect(diff).toContain('new file mode 100644\n--- /dev/null\n+++ "b/zwei\\nZeilen.txt"\n');
    expect(diff).not.toContain('eigene Zeile');
  });

  it('arbeitet auch vor dem ersten Commit', () => {
    schreibe('von-hand.txt', 'x\n');
    const erste = aktion(() => {
      schreibe('neu.txt', 'inhalt\n');
      git('add', 'neu.txt');
    });
    expect(erste.dateien).toEqual(['neu.txt created']);
    expect(erste.evidence.head_before).toBe('');
    expect(erste.diff).toContain('+inhalt');
    const commitErgebnis = aktion(commit);
    expect(commitErgebnis.dateien).toEqual([]);
    expect(commitErgebnis.evidence.head_after).toMatch(/^[0-9a-f]{40}$/);
  });

  it('bleibt beim Projekt vom Beginn, wenn das Kommando den Ordner wechselt', () => {
    schreibe('a.txt', 'alt\n');
    commit();
    const { dateien, evidence } = aktion(() => schreibe('a.txt', 'neu\n'), { cwd: tmp });
    expect(dateien).toEqual(['a.txt modified']);
    expect(evidence.repo_root).toBe(repo);
  });

  it('findet das Projekt auch aus einem Unterordner und über einen leeren .git-Ordner hinweg', () => {
    schreibe('unter/tief/a.txt', 'alt\n');
    commit();
    mkdirSync(path.join(repo, 'unter', '.git'));
    merkeVorstand(root, 'aufruf', path.join(repo, 'unter', 'tief'));
    schreibe('unter/tief/a.txt', 'neu\n');
    const { dateien, evidence } = belege();
    expect(dateien).toEqual(['unter/tief/a.txt modified']);
    expect(evidence.repo_root).toBe(repo);
  });

  it('richtet sich nach dem Ordner und nicht nach Git-Variablen aus der Umgebung', () => {
    schreibe('a.txt', 'alt\n');
    commit();
    vi.stubEnv('GIT_DIR', path.join(tmp, 'anderswo'));
    vi.stubEnv('GIT_INDEX_FILE', path.join(tmp, 'anderer-index'));
    try {
      expect(aktion(() => schreibe('a.txt', 'neu\n')).dateien).toEqual(['a.txt modified']);
    } finally {
      vi.unstubAllEnvs();
    }
  });

  it('lässt die eigene Ablage außen vor, wenn sie im Projekt liegt', () => {
    schreibe('a.txt', 'a\n');
    commit();
    root = path.join(repo, 'akten');
    sessionDir = path.join(root, 'default', 'sessions', 's');
    mkdirSync(path.join(sessionDir, 'evidence', 'diffs'), { recursive: true });
    const { dateien } = aktion(() => {
      schreibe('akten/default/sessions/s/events.jsonl', '{}\n');
      schreibe('akten-notiz.txt', 'x\n');
    });
    expect(dateien).toEqual(['akten-notiz.txt created']);
  });

  it('nennt Dateien mit Zugangsdaten, zeigt aber ihren Inhalt nicht', () => {
    schreibe('.npmrc', 'alt\n');
    commit();
    const { dateien, diff } = aktion(() => {
      schreibe('.npmrc', 'hallo-npmrc\n');
      schreibe('id_ed25519', 'hallo-schluessel\n');
      schreibe('bild.bin', Buffer.from([1, 0, 2]));
    });
    expect(dateien).toEqual(['.npmrc modified', 'bild.bin created', 'id_ed25519 created']);
    expect(diff).toContain('#   .npmrc (kann Zugangsdaten enthalten)\n');
    expect(diff).toContain('#   id_ed25519 (kann Zugangsdaten enthalten)\n');
    expect(diff).toContain('#   bild.bin (kein Text)\n');
    expect(diff).not.toMatch(/hallo-/);
  });

  it('folgt Verweisen nicht', () => {
    schreibe('a.txt', 'a\n');
    commit();
    writeFileSync(path.join(tmp, 'fremd.txt'), 'fremder Inhalt\n');
    const { diff } = aktion(() => symlinkSync('../fremd.txt', path.join(repo, 'v')));
    expect(diff).toContain('new file mode 120000');
    expect(diff).toContain('+../fremd.txt');
    expect(diff).not.toContain('fremder Inhalt');
  });

  it('redigiert Geheimnisse in bekannten und neuen Dateien und meldet die Fundstelle', () => {
    const geheim = 'AKIAABCDEFGHIJKLMNOP';
    schreibe('conf.txt', 'leer\n');
    commit();
    const { diff, findings } = aktion(() => {
      schreibe('conf.txt', `key=${geheim}\n`);
      schreibe('neu.txt', `key=${geheim}\n`);
    });
    expect(diff).not.toContain(geheim);
    expect(diff.match(/\[REDACTED:aws-access-key-id\]/g)).toHaveLength(2);
    expect(findings.length).toBeGreaterThanOrEqual(2);
    expect(findings.every((f) => f.location === 'evidence/diffs/evt_A.diff')).toBe(true);
  });

  it('erhält das Vorzeichen, wenn eine Zeile mit einem Geheimnis beginnt', () => {
    schreibe('conf.txt', 'a\n');
    commit();
    const zufall = 'q7Zk1Rw9Tn4Yb8Lm2Xc6Vd3Hf5Jg0Ps';
    const { diff } = aktion(() => schreibe('conf.txt', `a\n${zufall}\n`));
    expect(diff).toContain('\n+[REDACTED:high-entropy]');
  });

  it('redigiert einen privaten Schlüssel über alle Zeilen', () => {
    schreibe('a.txt', 'a\n');
    commit();
    const zeilen = ['b3BlbnNzaC1rZXktdjEAAAAABG5vbmU', 'QyNTUxOQAAACBmYWxzY2hlci1zY2hsdWVzc2Vs'];
    const pem = ['-----BEGIN PRIVATE KEY-----', ...zeilen, '-----END PRIVATE KEY-----', ''];
    const { diff } = aktion(() => schreibe('notiz.txt', pem.join('\n')));
    for (const zeile of zeilen) expect(diff).not.toContain(zeile.slice(4, 20));
  });

  it('speichert im Minimalmodus nur die Anzahl', () => {
    schreibe('m.txt', '1\n');
    commit();
    const { evidence, findings } = aktion(() => schreibe('m.txt', '2\n'), { modus: 1 });
    expect(evidence.files_total).toBe(1);
    expect(evidence.files).toBeUndefined();
    expect(evidence.diff_ref).toBe('');
    expect(findings).toHaveLength(0);
    expect(existsSync(path.join(sessionDir, 'evidence', 'diffs', 'evt_A.diff'))).toBe(false);
  });

  it('begrenzt Zahl der Dateien und Länge und sagt das', () => {
    schreibe('a.txt', 'a\n');
    commit();
    const viele = aktion(() => {
      for (let i = 0; i < MAX_DATEIEN + 5; i += 1) schreibe(`d/${1000 + i}.txt`, 'x\n');
    });
    expect(viele.evidence.files).toHaveLength(MAX_DATEIEN);
    expect(viele.evidence.files_total).toBe(MAX_DATEIEN + 5);
    commit();
    const lang = aktion(() => schreibe('a.txt', 'kurze Zeile\n'.repeat(200_000)));
    expect(lang.diff).toContain('# Gekürzt: ');
    expect(lang.diff.length).toBeLessThan(MAX_DIFF_ZEICHEN + 1000);
    expect(lang.diff.endsWith('+kurze Zeile\n')).toBe(true);
  });

  it('lässt sich von Git-Einstellungen des Projekts nicht beirren', () => {
    schreibe('a.txt', 'alt\n');
    commit();
    git('config', 'diff.external', 'false');
    git('config', 'diff.noprefix', 'true');
    git('config', 'color.diff', 'always');
    writeFileSync(path.join(tmp, 'monitor'), `#!/bin/sh\ntouch '${tmp}/gelaufen'\n`, {
      mode: 0o755,
    });
    git('config', 'core.fsmonitor', path.join(tmp, 'monitor'));
    const { diff } = aktion(() => schreibe('a.txt', 'neu\n'));
    expect(diff).toContain('--- a/a.txt\n+++ b/a.txt\n@@ -1 +1 @@\n-alt\n+neu\n');
    // Ein im Projekt eingetragenes Programm startet der Hook nicht mit.
    expect(existsSync(path.join(tmp, 'gelaufen'))).toBe(false);
  });
});

describe('Beleg ohne bekannten Stand vor der Aktion', () => {
  it('zeigt alles seit dem letzten Commit und sagt das', () => {
    schreibe('a.txt', 'alt\n');
    commit();
    schreibe('a.txt', 'neu\n');
    schreibe('neu.txt', 'Inhalt der neuen Datei\n');
    const { evidence, dateien, diff } = belege();
    expect(evidence.compared_to).toBe('last-commit');
    expect(dateien).toEqual(['a.txt modified', 'neu.txt created']);
    expect(diff).toMatch(/^# Der Stand vor der Aktion ist nicht bekannt\./);
    expect(diff).toContain('+neu');
    expect(diff).toContain('#   neu.txt (neu, Zeitpunkt nicht bekannt)\n');
    expect(diff).not.toContain('Inhalt der neuen Datei');
  });

  it('liefert außerhalb eines Git-Projekts leere Felder', () => {
    const { evidence } = belege({ cwd: tmp });
    expect(evidence).toEqual(emptyGitEvidence());
    merkeVorstand(root, 'aufruf', tmp);
    expect(existsSync(path.join(root, '.auditwall', 'git-vorstand'))).toBe(false);
  });
});

describe('gemerkter Stand', () => {
  const ordner = (): string => path.join(root, '.auditwall', 'git-vorstand');

  it('enthält keine Inhalte, ist nur für den Benutzer lesbar und wird abgeholt gelöscht', () => {
    schreibe('a.txt', 'streng vertraulich\n');
    merkeVorstand(root, 'aufruf-1', repo);
    merkeVorstand(root, 'aufruf-2', repo);
    const [datei = ''] = readdirSync(ordner());
    expect(readdirSync(ordner())).toHaveLength(2);
    expect(datei).not.toContain('aufruf');
    expect(readFileSync(path.join(ordner(), datei), 'utf8')).not.toContain('vertraulich');
    if (process.platform !== 'win32') {
      const rechte = execFileSync('ls', ['-l', path.join(ordner(), datei)], { encoding: 'utf8' });
      expect(rechte.slice(0, 10)).toBe('-rw-------');
    }
    expect(holeVorstand(root, 'aufruf-1')?.dateien.has('a.txt')).toBe(true);
    expect(holeVorstand(root, 'aufruf-1')).toBeNull();
    expect(readdirSync(ordner())).toHaveLength(1);
  });

  it('entfällt bei sehr vielen offenen Änderungen', () => {
    for (let i = 0; i <= MAX_GEAENDERTE_DATEIEN; i += 1) writeFileSync(path.join(repo, `${i}`), '');
    merkeVorstand(root, 'aufruf', repo);
    expect(holeVorstand(root, 'aufruf')).toBeNull();
  });

  it('räumt Stände auf, zu denen kein Ende kam', () => {
    merkeVorstand(root, 'abgebrochen', repo);
    const [alt = ''] = readdirSync(ordner());
    const vorZweiTagen = Date.now() / 1000 - 2 * 24 * 60 * 60;
    utimesSync(path.join(ordner(), alt), vorZweiTagen, vorZweiTagen);
    merkeVorstand(root, 'neu', repo);
    expect(readdirSync(ordner())).toHaveLength(1);
    expect(holeVorstand(root, 'abgebrochen')).toBeNull();
    expect(holeVorstand(root, 'neu')).not.toBeNull();
  });
});

describe('currentHead', () => {
  it('liefert den HEAD eines Projekts und sonst null', () => {
    expect(currentHead(repo)).toBeNull();
    schreibe('y.txt', '1\n');
    commit();
    expect(currentHead(repo)).toMatch(/^[0-9a-f]{40}$/);
    expect(currentHead(tmp)).toBeNull();
  });
});
