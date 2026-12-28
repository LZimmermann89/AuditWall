/**
 * Guard-Test: KEIN Shell-Aufruf im Produkt-Code (fail-closed).
 *
 * Der Produkt-Code (`packages/<name>/src` ohne Tests, `src/main`, `src/preload`,
 * `src/renderer`, `hooks`) darf `child_process` NUR ohne Shell, mit festem
 * Binary und Argument-Array nutzen. Dieser Test scannt den Produkt-Code statisch
 * und SCHLÄGT FEHL, sobald eine der folgenden Shell-Formen eingeführt wird:
 *
 *   - `exec` / `execSync` aus `child_process` (führen ihr Argument über eine
 *     Shell aus — potenziell mit interpoliertem Nutzerwert),
 *   - eine `shell: true`- oder `shell: '<pfad>'`-Option (auch an `spawn`/
 *     `execFile`/`spawnSync`/`execFileSync`).
 *
 * Ergänzend fällt JEDE NEUE `child_process`-Nutzung auf: nur die bekannten,
 * belegten no-shell-Stellen stehen auf der Allowlist. Der Meta-Test unten stellt
 * sicher, dass der reine Scan GENAU diese Dateien findet. Eine weitere
 * `child_process`-Datei (auch ohne Shell) lässt den Test scheitern und erzwingt
 * eine bewusste Prüfung + Allowlist-Begründung.
 *
 * Die Regex-Methode `String.prototype.match`/`RegExp.prototype.exec` und der
 * Text `find … -exec` (Bash-Klassifikator) sind KEINE `child_process`-Nutzung
 * und werden nicht fälschlich markiert (Negativtest).
 */

import { mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');

const CODE_ENDUNGEN = new Set(['.ts', '.mts', '.cts', '.js', '.mjs', '.cjs', '.tsx']);
const TESTDATEI = /\.(?:test|spec)\.[cm]?tsx?$|\.(?:test|spec)\.[cm]?js$/i;

/**
 * Allowlist der einzigen erlaubten `child_process`-Stellen im Produkt-Code.
 * Jede Stelle: festes Binary, Argument-Array, OHNE Shell, OHNE nutzergesteuerte
 * Kommandozeichenkette (kein `shell:true`, kein `exec`/`execSync`-String).
 */
const ALLOWLIST: ReadonlyArray<{ relPfad: string; api: string; begruendung: string }> = [
  {
    relPfad: 'packages/cli/src/git-snapshot.ts',
    api: "execFileSync('git', args)",
    begruendung:
      'Nur lesende Git-Kommandos (rev-parse/status/diff/hash-object). Festes Binary »git«, ' +
      'Argument-Array; das cwd wird als Option übergeben, NICHT in eine ' +
      'Kommandozeile interpoliert. Keine Shell, kein Nutzerwert in argv[0].',
  },
  {
    relPfad: 'packages/cli/src/commands/selftest.ts',
    api: "spawnSync('lsof', [...])",
    begruendung:
      'Laufzeit-Socket-Prüfung des eigenen Prozesses. Festes Binary »lsof«, ' +
      'feste Argumente (-a -p <pid> -i -n -P); keine Shell, keine ' +
      'nutzergesteuerte Kommandozeichenkette.',
  },
  {
    relPfad: 'src/main/node-interpreter.ts',
    api: "spawnSync(<gefundenes node>, ['--version'])",
    begruendung:
      'Fragt ein gefundenes Node nach seiner Version, bevor es als Hook-Interpreter ' +
      'eingetragen wird. Der Pfad stammt aus dem Suchpfad oder einer festen Liste üblicher ' +
      'Orte, das Argument ist fest; keine Shell, kein Renderer-Wert.',
  },
  {
    relPfad: 'src/main/process-scan.ts',
    api: "spawnSync('pgrep'|'ps'|'lsof', [...])",
    begruendung:
      'Read-only OS-Prozess-Erkennung laufender Claude-Code-Sessions. Feste ' +
      'Binaries (»pgrep«/»ps«/»lsof«), feste Argument-Arrays; keine Shell, kein ' +
      'Renderer-Wert in argv, das einzige variable Argument ist eine zuvor als ' +
      'Ganzzahl geparste PID.',
  },
];

/** Ein Shell-Fund im Produkt-Code (hart, nicht per Allowlist unterdrückbar). */
interface ShellFund {
  relPfad: string;
  zeile: number;
  grund: string;
  kontext: string;
}

/** Ergebnis eines statischen Scans. */
interface ScanErgebnis {
  /** Relative Pfade aller Dateien, die `child_process` importieren/nutzen. */
  cpDateien: string[];
  /** Shell-Funde (exec/execSync oder shell-Option) — jeder ist ein Verstoß. */
  shellFunde: ShellFund[];
}

/** Importiert die Datei `node:child_process` / `child_process`? */
function nutztChildProcess(inhalt: string): boolean {
  return /(?:require\(\s*|from\s+)['"](?:node:)?child_process['"]/.test(inhalt);
}

/** Namen, die aus `child_process` importiert werden (benannter Import). */
function importierteNamen(inhalt: string): Set<string> {
  const namen = new Set<string>();
  const re = /import\s*(?:type\s*)?\{([^}]*)\}\s*from\s*['"](?:node:)?child_process['"]/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(inhalt)) !== null) {
    for (const teil of (m[1] ?? '').split(',')) {
      const name = teil
        .trim()
        .split(/\s+as\s+/)[0]
        ?.trim();
      if (name !== undefined && name !== '') {
        namen.add(name);
      }
    }
  }
  return namen;
}

/** Escaped einen Bezeichner für die Verwendung in einer RegExp. */
function escapeRegExp(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

/**
 * Lokale Binder, die auf das gesamte `child_process`-Modul-Objekt zeigen
 * (Namespace-/Default-Import oder `require`). Über solche Binder erreichbare
 * Aufrufe `X.exec(...)` / `X.execSync(...)` sind echte Shell-Ausführungen und
 * müssen — anders als der benannte Import — am Aufrufort erkannt werden:
 *
 *   - `import * as X from 'child_process'`      → X
 *   - `import X from 'child_process'`            → X (Default/CJS-Interop)
 *   - `import X, { … } from 'child_process'`     → X
 *   - `const X = require('child_process')`       → X
 *   - `import X = require('child_process')`       → X (TS)
 */
function childProcessBinder(inhalt: string): Set<string> {
  const binder = new Set<string>();
  const quelle = '[\'"](?:node:)?child_process[\'"]';
  const muster: RegExp[] = [
    // import * as X from 'child_process'
    new RegExp(`import\\s+\\*\\s+as\\s+([A-Za-z_$][\\w$]*)\\s+from\\s*${quelle}`, 'g'),
    // import X = require('child_process')  (TS)
    new RegExp(`import\\s+([A-Za-z_$][\\w$]*)\\s*=\\s*require\\(\\s*${quelle}\\s*\\)`, 'g'),
    // const/let/var X = require('child_process')
    new RegExp(
      `(?:const|let|var)\\s+([A-Za-z_$][\\w$]*)\\s*=\\s*require\\(\\s*${quelle}\\s*\\)`,
      'g',
    ),
    // import X from 'child_process'  /  import X, { … } from 'child_process' (Default)
    new RegExp(
      `import\\s+(?!type[\\s{])([A-Za-z_$][\\w$]*)\\s*(?:,[^;\\n]*?)?\\s+from\\s*${quelle}`,
      'g',
    ),
  ];
  for (const re of muster) {
    let m: RegExpExecArray | null;
    while ((m = re.exec(inhalt)) !== null) {
      const name = m[1];
      if (name !== undefined && name !== '') {
        binder.add(name);
      }
    }
  }
  return binder;
}

/**
 * Analysiert eine `child_process`-Datei auf Shell-Formen. Erfasst:
 *   - benannten Import von `exec`/`execSync`,
 *   - direkten Aufruf `exec(`/`execSync(` (benannter Import),
 *   - Aufruf über einen `child_process`-Binder `X.exec(`/`X.execSync(`
 *     (Namespace-/Default-Import oder `require`) sowie
 *     `require('child_process').exec(…)` inline,
 *   - jede `shell: true`- / `shell: '<pfad>'`-Option (truthy).
 *
 * `execFile`/`execFileSync` (auch `X.execFile*`) sind AUSGENOMMEN — sie starten
 * das Programm ohne Shell. Ein `.exec` auf einem NICHT-Binder-Objekt (z. B.
 * `RegExp.prototype.exec`) wird NICHT markiert.
 */
function findeShellFormen(relPfad: string, inhalt: string): ShellFund[] {
  const funde: ShellFund[] = [];
  const zeilen = inhalt.split('\n');

  const namen = importierteNamen(inhalt);
  if (namen.has('exec') || namen.has('execSync')) {
    funde.push({
      relPfad,
      zeile: 0,
      grund: 'Import einer Shell-API (exec/execSync) aus child_process',
      kontext: [...namen].join(', '),
    });
  }

  // Aufrufe über einen child_process-Binder (X.exec/X.execSync) und inline
  // require('child_process').exec — genau die namespaced/property-Formen, die
  // der Wortgrenzen-Test des direkten Aufrufs (Punkt ausgeschlossen) nicht sieht.
  const binder = childProcessBinder(inhalt);
  const binderRes = [...binder].map(
    (b) => new RegExp(`(?:^|[^.\\w])${escapeRegExp(b)}\\s*\\.\\s*exec(?:Sync)?\\s*\\(`),
  );
  const requireExecRe =
    /require\(\s*['"](?:node:)?child_process['"]\s*\)\s*\.\s*exec(?:Sync)?\s*\(/;

  for (let i = 0; i < zeilen.length; i += 1) {
    const zeile = zeilen[i] as string;
    const istExecFile = /execFile/.test(zeile);
    // Direkter (benannter) exec(/execSync( Aufruf. execFile/execFileSync sind
    // AUSGENOMMEN (kein Shell) — daher Wortgrenze ohne folgendes „File".
    if (/(?:^|[^.\w])exec(?:Sync)?\s*\(/.test(zeile) && !istExecFile) {
      funde.push({
        relPfad,
        zeile: i + 1,
        grund: 'Aufruf von exec()/execSync() (Shell-Ausführung)',
        kontext: zeile.trim().slice(0, 200),
      });
    } else if (
      !istExecFile &&
      (binderRes.some((re) => re.test(zeile)) || requireExecRe.test(zeile))
    ) {
      // cp.exec(…) / cp.execSync(…) / require('child_process').exec(…)
      funde.push({
        relPfad,
        zeile: i + 1,
        grund: 'Aufruf von exec()/execSync() über child_process-Binder (Shell-Ausführung)',
        kontext: zeile.trim().slice(0, 200),
      });
    }
    // shell-Option truthy (true oder ein String) — an spawn/execFile/exec/…
    if (/\bshell\s*:\s*(?:true|['"`])/.test(zeile)) {
      funde.push({
        relPfad,
        zeile: i + 1,
        grund: 'shell-Option (shell:true / shell:"<pfad>")',
        kontext: zeile.trim().slice(0, 200),
      });
    }
  }
  return funde;
}

/** Sammelt alle relevanten Produkt-Code-Dateien unterhalb `wurzel`. */
function sammleDateien(wurzel: string, ergebnis: string[]): void {
  let eintraege;
  try {
    eintraege = readdirSync(wurzel, { withFileTypes: true });
  } catch {
    return;
  }
  for (const eintrag of eintraege) {
    if (
      eintrag.name === 'node_modules' ||
      eintrag.name === 'dist' ||
      eintrag.name.startsWith('.')
    ) {
      continue;
    }
    const pfad = path.join(wurzel, eintrag.name);
    if (eintrag.isDirectory()) {
      sammleDateien(pfad, ergebnis);
    } else if (
      eintrag.isFile() &&
      CODE_ENDUNGEN.has(path.extname(eintrag.name).toLowerCase()) &&
      !TESTDATEI.test(eintrag.name) &&
      !eintrag.name.endsWith('.d.ts')
    ) {
      ergebnis.push(pfad);
    }
  }
}

/** Ermittelt die zu scannenden Produkt-Code-Wurzeln relativ zu `repoRoot`. */
function produktRoots(repoRoot: string): string[] {
  const roots: string[] = [];
  const packagesDir = path.join(repoRoot, 'packages');
  let pakete: string[] = [];
  try {
    pakete = readdirSync(packagesDir, { withFileTypes: true })
      .filter((e) => e.isDirectory() && !e.name.startsWith('.'))
      .map((e) => e.name);
  } catch {
    pakete = [];
  }
  for (const name of pakete) {
    roots.push(path.join(packagesDir, name, 'src'));
  }
  roots.push(path.join(repoRoot, 'src', 'main'));
  roots.push(path.join(repoRoot, 'src', 'preload'));
  roots.push(path.join(repoRoot, 'src', 'renderer'));
  roots.push(path.join(repoRoot, 'hooks'));
  return roots;
}

/** Führt den statischen Scan über die Produkt-Code-Wurzeln aus. */
function scanne(repoRoot: string): ScanErgebnis {
  const dateien: string[] = [];
  for (const wurzel of produktRoots(repoRoot)) {
    sammleDateien(wurzel, dateien);
  }
  const cpDateien: string[] = [];
  const shellFunde: ShellFund[] = [];
  for (const datei of dateien) {
    let inhalt: string;
    try {
      inhalt = readFileSync(datei, 'utf8');
    } catch {
      continue;
    }
    if (!nutztChildProcess(inhalt)) {
      continue;
    }
    const rel = path.relative(repoRoot, datei).split(path.sep).join('/');
    cpDateien.push(rel);
    shellFunde.push(...findeShellFormen(rel, inhalt));
  }
  cpDateien.sort();
  return { cpDateien, shellFunde };
}

describe('child_process-Shell-Guard: echter Produkt-Code', () => {
  const ergebnis = scanne(REPO_ROOT);

  it('findet KEINE Shell-Form im Produkt-Code (exec/execSync/shell-Option)', () => {
    expect(ergebnis.shellFunde, JSON.stringify(ergebnis.shellFunde, null, 2)).toEqual([]);
  });

  it('nutzt child_process ausschließlich an den bekannten Stellen ohne Shell', () => {
    const erwartet = ALLOWLIST.map((e) => e.relPfad).sort();
    expect(ergebnis.cpDateien).toEqual(erwartet);
  });

  it('jede gefundene child_process-Datei ist allowlistet (keine neue Nutzung)', () => {
    const erlaubt = new Set(ALLOWLIST.map((e) => e.relPfad));
    for (const datei of ergebnis.cpDateien) {
      expect(erlaubt.has(datei), `Nicht allowlistete child_process-Nutzung: ${datei}`).toBe(true);
    }
    // Allowlist enthält keine veralteten Einträge (jede Stelle existiert noch).
    for (const eintrag of ALLOWLIST) {
      expect(
        ergebnis.cpDateien.includes(eintrag.relPfad),
        `Allowlist-Eintrag ohne Fundstelle: ${eintrag.relPfad}`,
      ).toBe(true);
    }
  });
});

describe('child_process-Shell-Guard: Fixtures (Positiv/Negativ)', () => {
  let root: string;

  beforeEach(() => {
    root = mkdtempSync(path.join(os.tmpdir(), 'auditwall-cpguard-'));
    mkdirSync(path.join(root, 'src', 'main'), { recursive: true });
    mkdirSync(path.join(root, 'packages', 'x', 'src'), { recursive: true });
    mkdirSync(path.join(root, 'hooks'), { recursive: true });
  });

  afterEach(() => {
    rmSync(root, { recursive: true, force: true });
  });

  function schreibe(rel: string, inhalt: string): void {
    const abs = path.join(root, ...rel.split('/'));
    mkdirSync(path.dirname(abs), { recursive: true });
    writeFileSync(abs, inhalt, 'utf8');
  }

  it('markiert einen exec()-String-Aufruf als Shell-Verstoß', () => {
    schreibe(
      'src/main/boese.ts',
      "import { exec } from 'node:child_process';\nexec(`rm -rf ${ziel}`);\n",
    );
    const { shellFunde } = scanne(root);
    expect(shellFunde.length).toBeGreaterThan(0);
    expect(shellFunde.some((f) => f.relPfad === 'src/main/boese.ts')).toBe(true);
  });

  it('markiert execSync() als Shell-Verstoß', () => {
    schreibe(
      'packages/x/src/boese.ts',
      "import { execSync } from 'child_process';\nconst out = execSync('ls ' + dir);\n",
    );
    const { shellFunde } = scanne(root);
    expect(shellFunde.some((f) => f.relPfad === 'packages/x/src/boese.ts')).toBe(true);
  });

  it('markiert cp.exec() über Namespace-Import (import * as cp) als Shell-Verstoß', () => {
    schreibe(
      'src/main/boese.ts',
      "import * as cp from 'node:child_process';\nexport function run(u) { return cp.exec('git log ' + u); }\n",
    );
    const { shellFunde } = scanne(root);
    expect(shellFunde.some((f) => f.relPfad === 'src/main/boese.ts')).toBe(true);
  });

  it('markiert cp.execSync() über Namespace-Import als Shell-Verstoß', () => {
    schreibe(
      'packages/x/src/boese.ts',
      "import * as cp from 'child_process';\nconst out = cp.execSync('rm -rf ' + ziel);\n",
    );
    const { shellFunde } = scanne(root);
    expect(shellFunde.some((f) => f.relPfad === 'packages/x/src/boese.ts')).toBe(true);
  });

  it('markiert childProcess.execSync() über Default-Import als Shell-Verstoß', () => {
    schreibe(
      'src/main/boese.ts',
      "import childProcess from 'node:child_process';\nchildProcess.execSync('rm -rf ' + ziel);\n",
    );
    const { shellFunde } = scanne(root);
    expect(shellFunde.some((f) => f.relPfad === 'src/main/boese.ts')).toBe(true);
  });

  it('markiert cp.exec() über require-Binder (const cp = require(...)) als Shell-Verstoß', () => {
    schreibe(
      'hooks/boese.cjs',
      "const cp = require('node:child_process');\ncp.exec('git log ' + u);\n",
    );
    const { shellFunde } = scanne(root);
    expect(shellFunde.some((f) => f.relPfad === 'hooks/boese.cjs')).toBe(true);
  });

  it("markiert require('child_process').exec(...) inline als Shell-Verstoß", () => {
    schreibe('hooks/boese.cjs', "require('node:child_process').exec(cmd);\n");
    const { shellFunde } = scanne(root);
    expect(shellFunde.some((f) => f.relPfad === 'hooks/boese.cjs')).toBe(true);
  });

  it('markiert NICHT cp.execFile()/cp.execFileSync() über einen Binder (kein Shell)', () => {
    schreibe(
      'src/main/ok.ts',
      "import * as cp from 'node:child_process';\ncp.execFile('git', ['status']);\ncp.execFileSync('git', ['diff']);\n",
    );
    const { cpDateien, shellFunde } = scanne(root);
    expect(shellFunde).toEqual([]);
    expect(cpDateien).toContain('src/main/ok.ts');
  });

  it('markiert shell:true an spawn als Shell-Verstoß', () => {
    schreibe(
      'src/main/boese.ts',
      "import { spawn } from 'node:child_process';\nspawn('sh', [cmd], { shell: true });\n",
    );
    const { shellFunde } = scanne(root);
    expect(shellFunde.some((f) => f.grund.includes('shell-Option'))).toBe(true);
  });

  it('markiert eine shell:"<pfad>"-Option an execFile als Shell-Verstoß', () => {
    schreibe(
      'src/main/boese.ts',
      "import { execFile } from 'node:child_process';\nexecFile(bin, args, { shell: '/bin/bash' });\n",
    );
    const { shellFunde } = scanne(root);
    expect(shellFunde.some((f) => f.grund.includes('shell-Option'))).toBe(true);
  });

  it('markiert eine NEUE no-shell child_process-Nutzung als nicht-allowlistet (cpDatei)', () => {
    schreibe(
      'hooks/neu.mjs',
      "import { execFileSync } from 'node:child_process';\nexecFileSync('git', ['status']);\n",
    );
    const { cpDateien, shellFunde } = scanne(root);
    // Kein Shell-Fund (execFileSync ist erlaubt) …
    expect(shellFunde).toEqual([]);
    // … aber die Datei taucht als child_process-Nutzung auf und wäre gegen die
    // Allowlist ein Verstoß (der echte Guard oben prüft die Allowlist-Deckung).
    expect(cpDateien).toContain('hooks/neu.mjs');
  });

  it('ignoriert RegExp.exec, String-Splits und den Text „find -exec" ohne child_process-Import', () => {
    schreibe(
      'packages/x/src/harmlos.ts',
      [
        'const m = /(\\d+)\\s+passed/.exec(stdout);',
        "const teile = pfad.split('/');",
        '// Löschprogramme: find mit -delete/-exec/-execdir werden erkannt.',
        "const s = 'find . -exec rm {} +';",
        'export const x = 1;',
        '',
      ].join('\n'),
    );
    const { cpDateien, shellFunde } = scanne(root);
    expect(cpDateien).toEqual([]);
    expect(shellFunde).toEqual([]);
  });

  it('ignoriert Testdateien (*.test.ts) auch bei Shell-Nutzung', () => {
    schreibe(
      'packages/x/src/etwas.test.ts',
      "import { execSync } from 'node:child_process';\nexecSync('echo hi');\n",
    );
    const { cpDateien, shellFunde } = scanne(root);
    expect(cpDateien).toEqual([]);
    expect(shellFunde).toEqual([]);
  });
});

describe('child_process-Shell-Guard: Allowlist-Integrität', () => {
  it('jeder Allowlist-Eintrag trägt eine nachvollziehbare Begründung', () => {
    for (const eintrag of ALLOWLIST) {
      expect(eintrag.begruendung.length).toBeGreaterThan(40);
      expect(eintrag.api.length).toBeGreaterThan(0);
    }
    expect(ALLOWLIST.length).toBe(4);
  });
});
