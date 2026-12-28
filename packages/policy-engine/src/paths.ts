/**
 * Pfad-Guard der Policy Engine.
 *
 * Beantwortet die Frage „Liegt dieser Pfad noch innerhalb des erlaubten
 * Workspace?" für die Regeln `block-write-outside-workspace` und
 * `ask-production-path`. Die Auflösung ist LEXIKALISCH (rein rechnerisch,
 * ohne Dateisystemzugriff), damit sie deterministisch und testbar bleibt und
 * keine Seiteneffekte hat.
 *
 * Erkannt werden:
 *   - `../`-Traversal (`../../etc/passwd`),
 *   - absolute Ausbrüche (`/etc/passwd`),
 *   - `~`- und `$HOME`-Expansion außerhalb des Workspace.
 *
 * GRENZE (docs/POLICY.md): Symlinks werden standardmäßig
 * NICHT verfolgt. Ein Symlink INNERHALB des Workspace, der nach außen zeigt,
 * wird von der lexikalischen Prüfung nicht erkannt. Optional lässt sich per
 * `pruefeSymlinks` ein `realpath`-Abgleich zuschalten (best effort, mit
 * Dateisystemzugriff).
 */

import { existsSync, realpathSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';

/** Grund einer Außerhalb-Einstufung (für Signale/Begründung). */
export type PathGrund = 'ok' | 'traversal' | 'absolut-ausserhalb' | 'home-ausserhalb' | 'leer';

/** Ergebnis von {@link resolveInsideWorkspace}. */
export interface PathResolution {
  /** Liegt der Pfad (lexikalisch) innerhalb des Workspace? */
  inside: boolean;
  /** Absolut aufgelöster Pfad. */
  resolved: string;
  /** Grund der Einstufung. */
  grund: PathGrund;
  /** Wurde per `realpath` auf Symlink-Ausbruch geprüft? */
  symlinkGeprueft: boolean;
  /** Zeigte der `realpath`-Abgleich einen Ausbruch aus dem Workspace? */
  symlinkAusbruch: boolean;
}

/** Optionen für {@link resolveInsideWorkspace}. */
export interface ResolveOptions {
  /** Home-Verzeichnis (für Tests injizierbar). Default: `os.homedir()`. */
  homedir?: string;
  /**
   * `realpath`-Abgleich einschalten (Dateisystemzugriff). Default: aus.
   * Nur sinnvoll, wenn die Pfade tatsächlich existieren.
   */
  pruefeSymlinks?: boolean;
}

/**
 * Expandiert führendes `~`, `~/…`, `$HOME` und `${HOME}` zum Home-Verzeichnis.
 * Andere Formen bleiben unverändert.
 */
export function expandHome(pfad: string, homedir: string): string {
  if (pfad === '~') return homedir;
  if (pfad.startsWith('~/')) return path.join(homedir, pfad.slice(2));
  if (pfad === '$HOME' || pfad === '${HOME}') return homedir;
  if (pfad.startsWith('$HOME/')) return path.join(homedir, pfad.slice('$HOME/'.length));
  if (pfad.startsWith('${HOME}/')) return path.join(homedir, pfad.slice('${HOME}/'.length));
  return pfad;
}

function istInnerhalb(resolved: string, root: string): boolean {
  return resolved === root || resolved.startsWith(root + path.sep);
}

/**
 * Löst `pfad` gegen `workspaceRoot`/`cwd` auf und beurteilt, ob er innerhalb
 * des Workspace liegt.
 */
export function resolveInsideWorkspace(
  pfad: string,
  workspaceRoot: string,
  cwd: string,
  options: ResolveOptions = {},
): PathResolution {
  const homedir = options.homedir ?? os.homedir();
  const root = path.resolve(workspaceRoot);

  if (pfad.trim() === '') {
    return {
      inside: false,
      resolved: root,
      grund: 'leer',
      symlinkGeprueft: false,
      symlinkAusbruch: false,
    };
  }

  const hatTilde = pfad.startsWith('~') || pfad.startsWith('$HOME') || pfad.startsWith('${HOME}');
  const expanded = expandHome(pfad, homedir);
  const absolut = path.isAbsolute(expanded);
  const resolved = absolut ? path.resolve(expanded) : path.resolve(cwd, expanded);
  const inside = istInnerhalb(resolved, root);

  let grund: PathGrund;
  if (inside) {
    grund = 'ok';
  } else if (hatTilde) {
    grund = 'home-ausserhalb';
  } else if (absolut) {
    grund = 'absolut-ausserhalb';
  } else {
    // Relativer Pfad, der außerhalb landet ⇒ es gab `..`-Traversal.
    grund = 'traversal';
  }

  let symlinkGeprueft = false;
  let symlinkAusbruch = false;
  if (options.pruefeSymlinks) {
    try {
      if (existsSync(resolved)) {
        const real = realpathSync(resolved);
        const realRoot = existsSync(root) ? realpathSync(root) : root;
        symlinkGeprueft = true;
        symlinkAusbruch = inside && !istInnerhalb(real, realRoot);
      }
    } catch {
      // realpath fehlgeschlagen (Rechte/Race): Prüfung gilt als nicht erfolgt.
      symlinkGeprueft = false;
    }
  }

  return { inside, resolved, grund, symlinkGeprueft, symlinkAusbruch };
}

/**
 * Entfernt abschließende `/`-Zeichen NICHT-backtrackend (linear). Das frühere
 * anchored-Regex `/\/+$/` backtrackt auf einem langen, nicht am Ende stehenden
 * Slash-Lauf O(n²) und konnte die PreToolUse-Auswertung einfrieren (DoS).
 */
export function stripTrailingSlashes(s: string): string {
  let end = s.length;
  while (end > 0 && s.charCodeAt(end - 1) === 47 /* '/' */) end -= 1;
  return end === s.length ? s : s.slice(0, end);
}

/** Basename eines (auch Windows-)Pfades, robust ohne FS-Zugriff. */
function basename(p: string): string {
  const norm = stripTrailingSlashes(p.replace(/\\/g, '/'));
  const idx = norm.lastIndexOf('/');
  return idx === -1 ? norm : norm.slice(idx + 1);
}

/** Ist der Pfad ein sensibler Geheimnis-Pfad (`.env`, Keys, `.ssh/` …)? */
export function isSensitiveSecretPath(p: string): boolean {
  const norm = p.replace(/\\/g, '/');
  const lower = norm.toLowerCase();
  const base = basename(norm).toLowerCase();

  // Auch `prod.env`, wie es für Docker üblich ist.
  if (base.endsWith('.env') || base.startsWith('.env.')) return true;
  if (/\.(pem|key)$/.test(base)) return true;
  if (base === 'id_rsa' || base === 'id_ed25519' || base === 'id_ecdsa' || base === 'id_dsa') {
    return true;
  }
  if (base.startsWith('secrets.') || base.startsWith('credentials.')) return true;
  if (base === '.npmrc') return true;
  if (/(?:^|\/)\.aws(?:\/|$)/.test(lower) || /(?:^|\/)\.ssh(?:\/|$)/.test(lower)) return true;
  return false;
}
