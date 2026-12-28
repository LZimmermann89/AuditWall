/**
 * Bash-Kommando-Klassifizierer der Policy Engine.
 *
 * Ziel: Ein Kommando so weit zerlegen und normalisieren, dass jeder Befehl
 * bewertet wird, den die Shell ausführen würde. `echo x && rm -rf /` muss als
 * zwei Segmente erkannt werden, damit die `rm -rf /`-Regel greift.
 *
 * Das Lesen der Shell-Sprache übernimmt `shell-parser.ts`. Hier kommt dazu, was
 * erst mit Kenntnis der Programme möglich ist: transparente Wrapper (`sudo`,
 * `xargs` …) und Code, den ein Programm als Text bekommt (`bash -c "…"`,
 * `eval "…"`, `su -c`, `env -S`, Here-Dokumente und Pipes in eine Shell). Er
 * wird erneut gelesen, begrenzt durch {@link MAX_SUBSTITUTION_DEPTH}.
 *
 * GRENZEN (siehe docs/POLICY.md):
 * Eine Shell ist Turing-vollständig; eine statische Zerlegung kann nicht jede
 * Umgehung auflösen. Nicht (vollständig) erkannt werden u. a.:
 *   - Variablen-Indirektion (`X=rm; $X -rf /`), Aliase, Funktionsargumente,
 *   - dynamisch dekodierte Payloads (`base64 -d | sh`, `eval "$(…)"`).
 * Solche Fälle werden, soweit als Muster sichtbar, KONSERVATIV als
 * `suspicious` markiert, damit die Engine eskalieren kann; eine Garantie ist
 * das ausdrücklich nicht.
 */

import {
  MAX_SUBSTITUTION_DEPTH,
  parseShell,
  type ParseState,
  type SegmentOperator,
  type ShellCommand,
} from './shell-parser.js';

export { MAX_SUBSTITUTION_DEPTH, type SegmentOperator };

/** Ein einzelnes einfaches Kommando (ein Glied der Zerlegung). */
export interface CommandSegment {
  /** Normalisierter, entquoteter Text (Tokens und Schreibumleitungen). */
  text: string;
  /** Erstes echtes Token (Programmname, ohne führende `VAR=wert`-Zuweisungen). */
  binary: string;
  /** Alle normalisierten Tokens (Zuweisungen und Argumente, keine Umleitungen). */
  tokens: string[];
  /** Dateien, in die das Glied umleitet (`> datei`, `&>> datei` …). */
  writeRedirects?: readonly string[];
  /** Dateien, aus denen das Glied liest (`< datei`). */
  readRedirects?: readonly string[];
  /** Hat das Glied irgendeine Umleitung? */
  redirected?: boolean;
  /** Bekommt das Programm Text aus einem Here-Dokument oder Here-String? */
  hasInlineStdin?: boolean;
  /** Dieser Text selbst; bei einem Interpreter ist er Programmcode. */
  inlineStdin?: readonly string[];
  /**
   * Kennung der Shell-Umgebung. Ein `cd` gilt nur dort und in den Umgebungen,
   * die von ihr abgeleitet sind (Subshell, Substitution, `bash -c`).
   */
  scope?: number;
  parentScope?: number;
  /** Operator, der dieses Kommando-Glied einleitete. */
  precedingOperator: SegmentOperator;
  /**
   * Konservatives Umgehungs-Signal: gesetzt bei Pipe in eine Shell
   * (`… | sh`), `eval`, quote-/backslash-obfuskiertem Programmnamen (`r''m`)
   * und einem Programmnamen, der erst zur Laufzeit entsteht (`$X`, `$(…)`).
   * Die Engine kann daraufhin eskalieren.
   */
  suspicious: boolean;
  /**
   * Harte Analysegrenze: gesetzt, wenn die statische Zerlegung an der
   * Verschachtelungsgrenze ({@link MAX_SUBSTITUTION_DEPTH}) abbrechen musste,
   * das Kommando unvollständig ist (offene Anführung oder Klammer) oder das
   * innere Programm eines Wrappers unklar bleibt. Anders als
   * {@link suspicious} (heuristisch → `flag`) ist dies ein blinder Fleck:
   * Die Engine eskaliert fail-CLOSED zu `ask`, weil ein tief verschachteltes
   * `$( … )` ein destruktives Kommando verstecken kann, das wir nicht mehr
   * bewerten konnten.
   */
  analysisTruncated?: boolean;
}

/** Interpreter, in die hineingepipte Payloads ein Umgehungssignal sind. */
const SHELL_INTERPRETERS = new Set(['sh', 'bash', 'zsh', 'dash', 'ksh', 'ash']);

/**
 * Shell-Optionen, die ein SEPARATES Wert-Token konsumieren (`bash -o posix`,
 * `bash --rcfile datei`). Beim Suchen des `-c`-Inline-Flags muss dieser Wert
 * übersprungen werden, sonst maskiert `bash -o posix -c "…"` das nachfolgende
 * `-c` und der Inline-Code liefe unklassifiziert durch.
 */
const SHELL_INLINE_VALUE_OPTS = new Set(['-o', '+o', '-O', '+O', '--rcfile', '--init-file']);

/** Wrapper-Programme, die transparent „durchgereicht" werden. */
const COMMAND_WRAPPERS = new Set([
  'sudo',
  'doas',
  'nice',
  'ionice',
  'nohup',
  'time',
  'command',
  'builtin',
  'exec',
  // Vorsätze der zsh ohne eigene Optionen.
  'noglob',
  'nocorrect',
  'setsid',
  'stdbuf',
  // `busybox <applet> …` ist ein Applet-Multiplexer: das erste Nicht-Flag-Token
  // ist das effektive Programm (`busybox rm -rf /` → `rm`, `busybox sh -c …` →
  // `sh`). Ohne transparentes Durchreichen umginge `busybox` JEDE kommando-
  // basierte Regel.
  'busybox',
  // `watch <cmd>` führt <cmd> periodisch aus — transparenter Wrapper. Die
  // eigenen Flags (`-n <sek>`, `-d`, …) werden übersprungen.
  'watch',
  // `xargs <cmd>` führt <cmd> mit Argumenten aus stdin aus. Ohne transparentes
  // Durchreichen bliebe das effektive Programm (`xargs rm -rf`) unklassifiziert
  // und JEDE kommandobasierte Regel liefe ins Leere. Die eigenen xargs-Flags
  // (inkl. wertetragender wie `-I`/`-n`/`-P`) werden über WRAPPER_VALUE_FLAGS
  // übersprungen; die ZIELE stammen jedoch aus stdin (dynamisch) — die
  // Lösch-Analyse in rules.ts behandelt ein so erreichtes Löschprogramm daher
  // fail-closed (siehe reachedViaDynamicRunner / analyzeDeletions).
  'xargs',
  // `parallel <cmd>` (GNU parallel) führt <cmd> je Eingabezeile aus — wie xargs
  // ein Kommando-Runner. Ohne transparentes Durchreichen bliebe `parallel rm
  // -rf` unklassifiziert. Die eigenen (auch wertetragenden) parallel-Flags
  // werden über WRAPPER_VALUE_FLAGS übersprungen; stdin-Ziele sind dynamisch
  // (siehe reachedViaDynamicRunner).
  'parallel',
  // `su`/`runuser` wechseln den Nutzer und führen dann ein Programm aus (wie
  // sudo/doas). Die argv-Form (`runuser -u root -- rm -rf /`) wird transparent
  // durchgereicht; die INLINE-Form (`su -c '<code>'`, `runuser -c '<code>'`)
  // führt einen SHELL-Kommando-String aus und wird — wie env -S / sh -c — als
  // rekursiv zu klassifizierender Inline-Code behandelt (siehe unwrapSegment /
  // detectRunnerCommand).
  'su',
  'runuser',
  // `nsenter`/`unshare` betreten bzw. erzeugen Namespaces und führen danach ein
  // Programm aus. Ihre Options-Flags (inkl. wertetragender wie `--target`,
  // `--setuid`) werden übersprungen, dann steht das effektive Programm am Anfang
  // (`nsenter --target 1 rm -rf /` → `rm`, `unshare -m rm -rf /` → `rm`).
  'nsenter',
  'unshare',
  // `setpriv <opts> <prog>` (util-linux) setzt Privilegien und führt dann ein
  // Programm aus — Geschwister zu nsenter/unshare. Ohne Durchreichen bliebe
  // `setpriv --reuid 0 rm -rf /` unklassifiziert.
  'setpriv',
  // Weitere transparente Kommando-Runner. JEDER führt nach seinen
  // eigenen Optionen ein Programm aus; ohne Durchreichen gälte der Runner selbst
  // als effektives Programm und JEDE kommandobasierte Regel würde umgangen
  // (`taskset -c 0 rm -rf /`, `strace rm -rf /` → stiller ALLOW). Ihre
  // wertetragenden/positionsgebundenen Flags werden über WRAPPER_VALUE_FLAGS bzw.
  // skipWrapperFlags übersprungen; bleibt danach ein Flag/kein Programm übrig,
  // greift das Fail-closed-Rückgrat (unresolved → ask), NIE ein stiller ALLOW.
  'taskset', // `taskset -c <maske>` ODER positionsgebundene CPU-Maske, dann Programm
  'chrt', // `chrt [opts] <prio> <prog>` (positionsgebundene Priorität)
  'numactl', // `numactl --cpubind=0 <prog>` / `numactl -- <prog>`
  'eatmydata', // `eatmydata <prog>` (LD_PRELOAD-Wrapper, keine eigenen Positional)
  'catchsegv', // `catchsegv <prog>`
  'firejail', // `firejail [opts] <prog>` (Sandbox)
  'torify', // `torify <prog>` (torsocks-Wrapper)
  'proot', // `proot [opts] <prog>` (User-space-chroot)
  // Tracer/Debugger, die ein Zielprogramm STARTEN und ausführen — ebenfalls
  // Kommando-Runner: `strace rm -rf /` führt rm tatsächlich aus.
  'strace',
  'ltrace',
  'valgrind',
  'gdb', // `gdb --args <prog> …` (bzw. positionsgebundenes Executable)
]);

/**
 * Wrapper, die vor dem effektiven Programm ein EINZELNES positionsgebundenes
 * Argument tragen, das übersprungen wird: `timeout 5 …` (Dauer), `env …`
 * (Zuweisungen/`-S`), `flock <lockdatei> …` (Sperrdatei/FD), `chroot <dir> …`
 * (neues Wurzelverzeichnis). Ohne dieses Überspringen würde das führende
 * Argument (`/tmp/lock`, `/`) fälschlich als Programmname gewählt und die
 * Kommandoregeln liefen ins Leere.
 */
const WRAPPERS_WITH_ARG = new Set([
  'timeout',
  'env',
  'flock',
  'chroot',
  // `setarch <arch> [opts] <prog>` trägt vor dem Programm eine positions-
  // gebundene Architektur (`setarch x86_64 rm -rf /`); sie wird in
  // skipWrapperFlags übersprungen.
  'setarch',
]);

/**
 * Kurz-Flags, die pro Wrapper einen SEPARATEN Wert konsumieren (`sudo -u root`,
 * `nice -n 10`, `ionice -c 3`, `timeout -s KILL`). Ohne dieses Wissen würde der
 * Wert (z. B. `root`) oder das Flag selbst (`-u`) fälschlich als Programmname
 * gewählt und JEDE kommandobasierte Regel umgangen. Best-effort und
 * konservativ: Bleibt nach dem Überspringen ein Flag übrig, eskaliert der
 * Aufrufer fail-CLOSED (siehe `analysisTruncated`).
 */
const WRAPPER_VALUE_FLAGS: Record<string, Set<string>> = {
  sudo: new Set(['-u', '-g', '-h', '-p', '-C', '-r', '-t', '-T', '-U', '-R', '--user', '--group']),
  doas: new Set(['-u', '-C']),
  nice: new Set(['-n', '--adjustment']),
  ionice: new Set(['-c', '-n', '-p', '-P', '--class', '--classdata', '--pid']),
  timeout: new Set(['-s', '-k', '--signal', '--kill-after']),
  stdbuf: new Set(['-i', '-o', '-e', '--input', '--output', '--error']),
  // `-S`/`--split-string` sind hier NICHT gelistet: Ihr Argument ist ein
  // von env whitespace-gesplittetes KOMMANDO (kein simpler Optionswert). Es wird
  // in unwrapSegment gesondert als rekursiv zu klassifizierender Inline-Code
  // behandelt, damit alle Regeln darauf greifen.
  // `-C`/`--chdir <dir>` WECHSELT das Arbeitsverzeichnis VOR exec. Das Flag/der
  // Wert werden hier übersprungen; das Zielverzeichnis wird jedoch zusätzlich in
  // detectEnvChdir SICHTBAR gemacht, damit analyzeDeletions relative Löschziele
  // desselben Glieds dagegen re-basiert (analog cd/pushd).
  env: new Set(['-u', '-C', '--unset', '--chdir']),
  // `watch -n <sekunden> …` (Intervall) trägt einen separaten Wert; die übrigen
  // watch-Flags (`-d`, `-t`, `-b`, …) sind boolesch (generisch skip 1).
  watch: new Set(['-n', '--interval']),
  // `flock -w <timeout>` / `-E <code>` tragen einen Wert; die übrigen flock-Flags
  // (`-s`, `-x`, `-n`, `-u`, `-o`) sind boolesch. Die Sperrdatei selbst ist ein
  // positionsgebundenes Argument (siehe skipWrapperFlags, flock/chroot).
  flock: new Set(['-w', '-E', '--wait', '--conflict-exit-code']),
  chroot: new Set(['--userspec', '--groups']),
  // xargs: wertetragende Flags konsumieren EIN Argument; die booleschen
  // (`-0`/`-r`/`-t`/`-p`/`-x`) werden generisch (skip 1) übersprungen.
  xargs: new Set([
    '-I',
    '-i',
    '-n',
    '-P',
    '-s',
    '-E',
    '-d',
    '-L',
    '-a',
    '--replace',
    '--max-lines',
    '--max-args',
    '--max-procs',
    '--max-chars',
    '--delimiter',
    '--eof',
    '--arg-file',
  ]),
  // parallel: wertetragende Flags konsumieren EIN Argument; die booleschen
  // (`-k`/`-t`/`-u`/`--dry-run` …) werden generisch (skip 1) übersprungen. Ohne
  // die wertetragenden würde z. B. `4` in `parallel -j 4 rm -rf /` fälschlich als
  // Programm gewählt.
  parallel: new Set([
    '-j',
    '--jobs',
    '-P',
    '-n',
    '--max-args',
    '-N',
    '-L',
    '--max-lines',
    '-l',
    '-S',
    '--sshlogin',
    '-a',
    '--arg-file',
    '-I',
    '--replace',
    '-C',
    '--colsep',
    '-d',
    '--delimiter',
    '--retries',
    '--timeout',
    '--results',
    '--joblog',
    '--tmpdir',
  ]),
  // su/runuser: der wertetragende Nutzer-/Gruppen-/Shell-Kontext wird
  // übersprungen; `-c`/`--command` (Inline-Shell-Code) wird VORHER gesondert in
  // detectRunnerCommand behandelt (rekursive Klassifikation), nicht hier.
  su: new Set(['-g', '-G', '-s', '-w', '--group', '--supp-group', '--shell', '--session-command']),
  runuser: new Set(['-u', '-g', '-G', '-s', '-w', '--user', '--group', '--supp-group', '--shell']),
  // nsenter: `-t/--target <pid>`, `-S/--setuid <uid>`, `-G/--setgid <gid>` tragen
  // einen Wert; die Namespace-Auswahl-Flags (`-m`/`-u`/`-i`/`-n`/`-p`/`-U`/`-C`/
  // `-T`) sind boolesch (generisch skip 1).
  nsenter: new Set(['-t', '--target', '-S', '--setuid', '-G', '--setgid']),
  // unshare: `-S/--setuid`, `-G/--setgid`, `--map-user`, `--map-group`,
  // `--propagation` tragen einen Wert; die Namespace-Flags (`-m`/`-u`/`-i`/`-n`/
  // `-p`/`-U`/`-C`/`-T`/`-f`) sind boolesch (generisch skip 1).
  unshare: new Set([
    '-S',
    '--setuid',
    '-G',
    '--setgid',
    '--map-user',
    '--map-group',
    '--propagation',
  ]),
  // `exec -a <name> <prog>` setzt argv[0] und führt dann <prog> aus. Ohne das
  // wertetragende `-a`/`--argv0` würde `<name>` fälschlich als Programm gewählt.
  exec: new Set(['-a', '--argv0']),
  // GNU `time -o <datei>` / `-f <format>` schreiben die Messung; ihr Wert-Token
  // ist NICHT das Programm. Ohne diese Flags umginge `time -o /tmp/x rm -rf /`
  // die Regeln (auch via externem /usr/bin/time → Basename `time`).
  time: new Set(['-o', '--output', '-f', '--format']),
  // setpriv setzt Privilegien und führt danach ein Programm aus (util-linux,
  // Geschwister zu nsenter/unshare). Ohne Durchreichen bliebe `setpriv --reuid 0
  // rm -rf /` unklassifiziert; die wertetragenden Flags konsumieren ihr Argument.
  setpriv: new Set([
    '--reuid',
    '--regid',
    '--groups',
    '--securebits',
    '--pdeathsig',
    '--selinux-label',
    '--apparmor-profile',
    '--landlock-access',
    '--landlock-rule',
  ]),
  // taskset: `-c/--cpu-list <maske>` bzw. `-p/--pid <pid>` tragen einen Wert; die
  // positionsgebundene CPU-Maske (`taskset 0x1 rm …`) wird in skipWrapperFlags
  // gesondert (nur bei Masken-Muster) übersprungen, damit `rm` nicht als Maske
  // gilt.
  taskset: new Set(['-c', '--cpu-list', '-p', '--pid']),
  // chrt: `-p/--pid <pid>` und die Echtzeit-Parameter tragen einen Wert; die
  // Policy-Flags (`-f`/`-r`/`-b`/`-o`/`-i`) sind boolesch. Die positions-
  // gebundene Priorität (`chrt 1 rm …`) wird in skipWrapperFlags (numerisch)
  // übersprungen.
  chrt: new Set([
    '-p',
    '--pid',
    '-T',
    '--sched-runtime',
    '-P',
    '--sched-period',
    '-D',
    '--sched-deadline',
  ]),
  // numactl: die CPU-/Speicher-Bindungen tragen einen Wert (bare Form). Die
  // `--flag=wert`-Form (`--cpubind=0`) ist selbstständig und wird generisch
  // übersprungen; `numactl -- <prog>` beendet die Optionen.
  numactl: new Set([
    '-C',
    '--physcpubind',
    '-N',
    '--cpunodebind',
    '-m',
    '--membind',
    '-p',
    '--preferred',
    '-i',
    '--interleave',
  ]),
  // strace: `-o <datei>`, `-e <expr>`, `-p <pid>` u. a. tragen einen Wert; ohne
  // sie würde `strace -o log npm test` bei `log` als Programm hängen bleiben
  // (Fehlalarm) bzw. das Zielprogramm verfehlt.
  strace: new Set([
    '-o',
    '--output',
    '-e',
    '-p',
    '-s',
    '-a',
    '-u',
    '-E',
    '-P',
    '-b',
    '-O',
    '-S',
    '-A',
    '-I',
    '-x',
  ]),
  ltrace: new Set(['-o', '--output', '-e', '-p', '--pid', '-s', '-a', '-u', '-l', '-x', '-b']),
  // valgrind nutzt fast durchweg die `--flag=wert`-Form (generisch übersprungen);
  // die wenigen bare-Wert-Flags werden hier ergänzt.
  valgrind: new Set(['--tool', '--log-file', '--suppressions']),
  // gdb: `-ex/--eval-command <cmd>`, `-x/--command <datei>`, `-p/--pid <pid>` und
  // Init-/Core-Angaben tragen einen Wert. `--args <prog> …` ist KEIN Wert-Flag
  // (es leitet Programm+Argumente ein) und wird generisch als boolesches Flag
  // übersprungen, sodass danach das effektive Programm steht (`gdb --args rm …`).
  gdb: new Set([
    '-ex',
    '--eval-command',
    '-x',
    '--command',
    '-ix',
    '-iex',
    '-p',
    '--pid',
    '--cd',
    '--se',
    '-c',
    '--core',
    '-b',
  ]),
  // proot: `-r/--rootfs <dir>`, `-b/--bind <spec>`, `-w/--cwd <dir>`,
  // `-q/--qemu <emu>`, `-k/--kernel-release <str>` tragen einen Wert.
  proot: new Set([
    '-r',
    '--rootfs',
    '-b',
    '--bind',
    '-w',
    '--cwd',
    '-q',
    '--qemu',
    '-k',
    '--kernel-release',
    '-i',
    '--change-id',
  ]),
};

/**
 * Wertetragende `env`-Optionen in barer Form: Ihr FOLGE-Token ist ein Wert (kein
 * Positional/Programm). Beim Scannen der env-Optionen (detectEnvSplit /
 * detectEnvChdir) muss dieser Wert übersprungen werden, sonst maskiert ein
 * vorangestelltes `-u PATH` ein nachfolgendes `-S`/`-C` (Umgehung).
 */
const ENV_VALUE_FLAGS = new Set(['-u', '--unset', '-C', '--chdir', '-S', '--split-string']);

/**
 * Überspringt hinter einem bekannten Wrapper dessen Options-Flags (und die Werte
 * value-tragender Flags). Liefert die restlichen Tokens ab dem effektiven
 * Programm sowie `unresolved=true`, falls danach immer noch ein Flag am Anfang
 * steht (dann kann das Programm nicht sicher bestimmt werden → fail-closed).
 */
function skipWrapperFlags(
  wrapper: string,
  rest: string[],
): { tokens: string[]; unresolved: boolean } {
  const valueFlags = WRAPPER_VALUE_FLAGS[wrapper] ?? new Set<string>();
  let idx = 0;
  while (idx < rest.length) {
    const t = rest[idx] as string;
    if (t === '--') {
      idx += 1;
      break;
    }
    if (wrapper === 'env' && ASSIGNMENT_RE.test(t)) {
      idx += 1;
      continue;
    }
    if (t.startsWith('-')) {
      // Lange Flags mit `=` sind selbstständig (`--chdir=/x`).
      if (t.includes('=')) {
        idx += 1;
        continue;
      }
      // Value-tragendes Flag? Prüfe das Flag selbst ODER — bei einem gebündelten
      // Kurzflag-Cluster (`-Hu`, `-nu`) — dessen LETZTES Zeichen, denn nur die
      // letzte Option eines Clusters kann einen Wert nehmen (`sudo -Hu root`:
      // `u` = --user, `root` ist der Wert, NICHT das Programm).
      const letztesClusterFlag = /^-[A-Za-z]+$/.test(t)
        ? `-${t[t.length - 1] as string}`
        : undefined;
      const istValueFlag =
        valueFlags.has(t) ||
        (letztesClusterFlag !== undefined && valueFlags.has(letztesClusterFlag));
      const naechstes = rest[idx + 1];
      if (istValueFlag && naechstes !== undefined && !naechstes.startsWith('-')) {
        idx += 2;
        continue;
      }
      idx += 1;
      continue;
    }
    // `timeout 5 cmd` / `chrt 1 cmd`: eine führende Dauer bzw. Priorität
    // (numerisch) überspringen, dann steht das Programm am Anfang.
    if ((wrapper === 'timeout' || wrapper === 'chrt') && /^[0-9]/.test(t)) {
      idx += 1;
      break;
    }
    // `taskset <maske> cmd`: die positionsgebundene CPU-Maske (Hex `0x1`, Liste
    // `0,2-4`) überspringen — NUR wenn sie WIE eine Maske aussieht, sonst würde
    // das effektive Programm (`rm`) fälschlich als Maske geschluckt.
    if (wrapper === 'taskset' && /^(?:0x[0-9a-f]+|[0-9,\-]+)$/i.test(t)) {
      idx += 1;
      break;
    }
    // `flock <lockdatei> cmd` / `chroot <dir> cmd` / `setarch <arch> cmd`: das
    // führende positionsgebundene Argument (Sperrdatei/FD, neues Wurzel-
    // verzeichnis bzw. Architektur) überspringen, dann steht das effektive
    // Programm am Anfang.
    if (wrapper === 'flock' || wrapper === 'chroot' || wrapper === 'setarch') {
      idx += 1;
      break;
    }
    break;
  }
  const tokens = rest.slice(idx);
  const unresolved = tokens.length > 0 && (tokens[0] as string).startsWith('-');
  return { tokens, unresolved };
}

const ASSIGNMENT_RE = /^[A-Za-z_][A-Za-z0-9_]*=/;

/**
 * Erkennt `env -S '<cmd>'` bzw. `env --split-string=<cmd>` in den Argumenten
 * eines `env`-Aufrufs. `-S`/`--split-string` weist env an, den
 * Folge-String an Whitespace in ein KOMMANDO zu zerlegen und dieses
 * auszuführen — ein kommando-tragendes Konstrukt, das jede Regel verstecken
 * kann (`env -S 'rm -rf /'`).
 *
 * Rückgabe:
 *   - `found=false`: kein Split-String (normales `env VAR=x cmd`),
 *   - `found=true, code=<string>`: der statisch sichtbare Kommando-String,
 *   - `found=true, code=null`: Split-String angekündigt, aber kein Folge-Token
 *     (dynamisch/leer) → der Aufrufer eskaliert fail-CLOSED.
 */
function detectEnvSplit(args: readonly string[]): { found: boolean; code: string | null } {
  for (let i = 0; i < args.length; i += 1) {
    const t = args[i] as string;
    if (t === '--') return { found: false, code: null };
    if (t === '-S' || t === '--split-string') return { found: true, code: args[i + 1] ?? null };
    if (t.startsWith('--split-string='))
      return { found: true, code: t.slice('--split-string='.length) };
    // Gebündelt: `-S'rm …'` (selten). Alles nach `-S` ist der Kommando-String.
    if (t.startsWith('-S') && t.length > 2) return { found: true, code: t.slice(2) };
    // Ein wertetragendes env-Flag in barer Form (`-u PATH`, `-C /dir`) konsumiert
    // sein Folge-Token als WERT — sonst würde `env -u PATH -S "rm -rf /"` bei
    // `PATH` fälschlich abbrechen und das nachfolgende `-S` maskieren.
    if (ENV_VALUE_FLAGS.has(t)) {
      i += 1;
      continue;
    }
    // Vorangestellte Zuweisungen (`env FOO=bar -S …`) und andere env-Optionen
    // überspringen; erst ein Nicht-Options-Token beendet die env-Optionsliste.
    if (ASSIGNMENT_RE.test(t) || t.startsWith('-')) continue;
    return { found: false, code: null };
  }
  return { found: false, code: null };
}

/**
 * Erkennt `env -C <dir>` / `env --chdir <dir>` / `env --chdir=<dir>` in den
 * Argumenten eines `env`-Aufrufs. `-C`/`--chdir` weist env
 * an, VOR dem exec ins Verzeichnis `<dir>` zu wechseln — ein relatives
 * Löschziel desselben Glieds (`env -C / rm -rf *`) bezieht sich dann NICHT auf
 * das Original-cwd, sondern auf `<dir>`. Ohne dieses Sichtbarmachen würde
 * analyzeDeletions das Ziel gegen den Workspace auflösen → stiller ALLOW,
 * während bash im System-Verzeichnis löscht.
 *
 * Rückgabe (spiegelt {@link detectEnvSplit}):
 *   - `found=false`: kein chdir (normales `env VAR=x cmd`),
 *   - `found=true, dir=<string>`: das statisch sichtbare Zielverzeichnis,
 *   - `found=true, dir=null`: chdir angekündigt, aber kein Folge-Token
 *     (dynamisch/leer) → der Aufrufer eskaliert fail-CLOSED.
 */
function detectEnvChdir(args: readonly string[]): { found: boolean; dir: string | null } {
  for (let i = 0; i < args.length; i += 1) {
    const t = args[i] as string;
    if (t === '--') return { found: false, dir: null };
    if (t === '-C' || t === '--chdir') return { found: true, dir: args[i + 1] ?? null };
    if (t.startsWith('--chdir=')) return { found: true, dir: t.slice('--chdir='.length) };
    // Gebündelt: `-C/etc` (selten). Alles nach `-C` ist das Zielverzeichnis.
    if (t.startsWith('-C') && t.length > 2) return { found: true, dir: t.slice(2) };
    // Anderes wertetragendes env-Flag (`-u X`, `-S cmd`) konsumiert sein
    // Folge-Token, damit ein späteres `-C` nicht maskiert wird.
    if (ENV_VALUE_FLAGS.has(t)) {
      i += 1;
      continue;
    }
    if (ASSIGNMENT_RE.test(t) || t.startsWith('-')) continue;
    return { found: false, dir: null };
  }
  return { found: false, dir: null };
}

/** Wrapper, die per `-c '<code>'` einen SHELL-Kommando-String ausführen. */
const RUNNER_WITH_INLINE = new Set(['su', 'runuser']);

/**
 * Erkennt die INLINE-Form `su -c '<code>'` / `runuser -c '<code>'`
 * (`--command`) in den Argumenten eines su/runuser-Aufrufs. `-c`
 * übergibt einen SHELL-Kommando-String (kein argv), der — wie `env -S` bzw.
 * `sh -c` — rekursiv zu klassifizieren ist, damit alle Regeln greifen
 * (`su -c "rm -rf /"` → block). Die argv-Form (`runuser -u root -- rm -rf /`)
 * enthält KEIN `-c` und wird stattdessen als transparenter Wrapper entpackt.
 *
 * Ein `--` beendet die Optionen (argv-Form) BEVOR ein späteres `-c` als Inline
 * gälte. Der Nutzername (`su root -c …`) wird beim Scan übersprungen.
 *
 * Rückgabe:
 *   - `found=false`: kein `-c` (argv-/interaktive Form),
 *   - `found=true, code=<string>`: der sichtbare Kommando-String,
 *   - `found=true, code=null`: `-c` ohne Folge-Token (dynamisch/leer) → der
 *     Aufrufer eskaliert fail-CLOSED.
 */
function detectRunnerCommand(args: readonly string[]): { found: boolean; code: string | null } {
  for (let i = 0; i < args.length; i += 1) {
    const t = args[i] as string;
    if (t === '--') return { found: false, code: null };
    if (t === '-c' || t === '--command') return { found: true, code: args[i + 1] ?? null };
    if (t.startsWith('--command=')) return { found: true, code: t.slice('--command='.length) };
    // Gebündelt: `-c'rm …'` (selten). Alles nach `-c` ist der Kommando-String.
    if (t.startsWith('-c') && t.length > 2) return { found: true, code: t.slice(2) };
    // Optionen und den Nutzernamen überspringen; erst ein `--`/`-c` entscheidet.
    // (Ein reines Nicht-Options-Token ist der Nutzer — weiter scannen.)
  }
  return { found: false, code: null };
}

/**
 * Ist ein statisch erfasster Wert dynamisch (enthält Variablen-/Substitutions-
 * Expansion)? Ein `$`/Backtick bedeutet, dass der effektive Wert erst zur
 * Laufzeit entsteht — dann ist er NICHT sicher statisch bewertbar (fail-closed).
 */
function containsExpansion(value: string): boolean {
  return value.includes('$') || value.includes('`');
}

/**
 * Reduziert einen Programm-Token auf seinen Basename (entfernt führende
 * Pfad-Anteile). `/bin/rm` → `rm`, `./rm` → `rm`, `/sbin/mkfs.ext4` →
 * `mkfs.ext4`, `C:\\Windows\\cmd.exe` → `cmd.exe`. Ohne diese Normalisierung
 * würde ein absoluter/relativer Pfad vor dem Programmnamen (`/bin/rm -rf /`)
 * SÄMTLICHE kommandobasierten Regeln umgehen, weil diese gegen nackte Namen
 * (`rm`, `git`, `mkfs`, NETWORK_BINS …) vergleichen.
 */
export function programBasename(token: string): string {
  if (token === '') return '';
  const norm = token.replace(/\\/g, '/');
  const idx = norm.lastIndexOf('/');
  return idx === -1 ? norm : norm.slice(idx + 1);
}

/**
 * Name, unter dem ein Programm mit den Regeln verglichen wird: ohne Pfad und
 * klein geschrieben, weil macOS `RM` und `rm` als dieselbe Datei findet. `=rm`
 * ist in der zsh die Kurzform für den vollen Pfad von `rm`.
 */
function programmName(token: string): string {
  return programBasename(token.replace(/^=(?=[A-Za-z])/, '')).toLowerCase();
}

/**
 * Erkennt einen Shell-Interpreter-Aufruf mit Inline-Code-Flag (`sh -c`,
 * `bash -c`, `zsh -lc`, `dash -c`, kombinierte Bündel wie `-lc`/`-ic`) und
 * liefert den als Nächstes stehenden Code-String. Ohne diese Erkennung würde
 * `bash -c "rm -rf /"` NIE analysiert (das innere Kommando steckt in einem
 * String-Argument) → jede kommandobasierte Regel liefe ins Leere.
 *
 * Options-Parsing endet am ersten Operanden (`bash script.sh -c` ist KEIN
 * Inline-Code, sondern `-c` ist ein Argument des Skripts).
 *
 * Rückgabe:
 *   - `hasInlineFlag`: ein `-c`-Flag wurde als Shell-Option erkannt,
 *   - `code`: der Code-String hinter dem Flag (oder `null`, wenn keiner folgt
 *     bzw. der String dynamisch/leer ist).
 */
function extractShellInlineCode(
  binary: string,
  tokens: string[],
): { hasInlineFlag: boolean; code: string | null } {
  if (!SHELL_INTERPRETERS.has(binary)) return { hasInlineFlag: false, code: null };
  for (let i = 1; i < tokens.length; i += 1) {
    const t = tokens[i] as string;
    if (t === '--') break;
    // Kurzflag-Bündel, das auf `c` endet (`-c`, `-lc`, `-ic`, `-lic`): das
    // nächste Token ist der Inline-Code-String.
    if (/^-[a-z]*c$/.test(t)) {
      const code = tokens[i + 1];
      return { hasInlineFlag: true, code: code ?? null };
    }
    // Wertetragende Shell-Option (`-o posix`, `--rcfile datei`): ihr Folge-Token
    // ist der WERT, nicht das erste Programm — sonst maskierte `bash -o posix -c
    // "rm -rf /"` das nachfolgende `-c` und liefe still durch.
    if (SHELL_INLINE_VALUE_OPTS.has(t)) {
      i += 1;
      continue;
    }
    // Weiteres Flag → überspringen; erster Operand → Optionsende.
    if (!t.startsWith('-') || t === '-') break;
  }
  return { hasInlineFlag: false, code: null };
}

/** Steht der Programmname erst nach einer Expansion fest (`$X`, `{rm,{-r,x}}`)? */
function istUnaufgeloest(token: string): boolean {
  if (containsExpansion(programBasename(token))) return true;
  const auf = token.indexOf('{');
  return auf !== -1 && token[auf - 1] !== '$' && token.includes(',', auf);
}

/** Ein Text, den die Shell als weiteres Kommando ausführt. */
interface InnererCode {
  code: string;
  /** Läuft er in derselben Umgebung (`eval`), wirkt ein `cd` weiter. */
  gleicheUmgebung: boolean;
  /** Pfad des Skripts, aus dem er stammt. */
  skript?: string;
}

/** Zustand über alle Leseläufe zu einem Kommando. */
interface Lesestand extends ParseState {
  /** Dateien, die das Kommando selbst mit sichtbarem Text beschreibt. */
  skripte: Map<string, string>;
  /** Skripte, deren Text gerade gelesen wird (verhindert Endlosschleifen). */
  offen: Set<string>;
  /** Noch erlaubter Leseaufwand für inneren Code, in Zeichen. */
  vorrat: number;
}

/**
 * Obergrenze für inneren Code insgesamt. Ein Kommando ist höchstens 32 KB lang;
 * mehrfach gestartete Skripte und Verschachtelungen lesen denselben Text öfter.
 */
const LESEVORRAT = 400_000;
/** Grundaufwand je Leselauf, damit auch sehr kurze Texte zählen. */
const LESEGRUNDLAST = 50;

/**
 * Baut aus einem gelesenen Befehl ein normalisiertes Kommando-Glied und
 * verankert dabei das FAIL-CLOSED-RÜCKGRAT: Enthält das Glied ein kommando-
 * tragendes Konstrukt (Wrapper wie `sudo`/`env`/`flock`, `sh -c`, `env -S`),
 * dessen effektives inneres Programm NICHT sicher statisch bestimmbar ist, wird
 * `analysisTruncated=true` gesetzt (→ Engine eskaliert fail-CLOSED zu `ask`).
 * So wird aus jeder künftigen „unbekannter Wrapper"-Lücke höchstens ein ASK
 * statt eines stillen ALLOW.
 *
 * Statisch sichtbarer innerer Code wird an `innen` übergeben und erneut gelesen.
 */
function makeSegment(
  befehl: ShellCommand,
  op: SegmentOperator,
  vorher: ShellCommand | undefined,
  innen: InnererCode[],
): CommandSegment {
  const tokens = befehl.words.map((wort) => wort.text);
  const programm = befehl.words.find((wort) => !ASSIGNMENT_RE.test(wort.text));
  const binary = programmName(programm?.text ?? '');
  const seg: CommandSegment = {
    text: [...tokens, ...befehl.writeRedirects.map((ziel) => `> ${ziel}`)].join(' '),
    binary,
    tokens,
    writeRedirects: befehl.writeRedirects,
    readRedirects: befehl.readRedirects,
    redirected: befehl.redirected,
    hasInlineStdin: befehl.stdin.length > 0,
    inlineStdin: befehl.stdin,
    scope: befehl.scope,
    parentScope: befehl.parentScope,
    precedingOperator: op,
    suspicious: false,
  };

  const eff = unwrapSegment(seg);
  const ausPipe = befehl.operator === '|' && SHELL_INTERPRETERS.has(eff.binary);
  seg.suspicious =
    programm?.quoted === true ||
    befehl.dynamicProgram ||
    ausPipe ||
    eff.binary === 'eval' ||
    istUnaufgeloest(binary) ||
    istUnaufgeloest(eff.tokens[0] ?? '');

  // `env -S '<cmd>'` / `env --split-string=<cmd>`: Der Split-String
  // ist ein kommando-tragendes Konstrukt. Statisch sichtbar → rekursiv
  // klassifizieren; dynamisch/leer → fail-CLOSED.
  if (eff.splitString !== undefined) {
    const code = eff.splitString;
    if (code !== null && code.trim() !== '') {
      innen.push({ code, gleicheUmgebung: false });
      // Enthält der Split-String eine Variablen-/Substitutions-Expansion
      // (`env -S "$CMD"`, `su -c "$CMD"`, Backticks), ist das effektive Programm
      // NICHT statisch sichtbar → zusätzlich fail-CLOSED markieren (der sichtbare
      // Teil wird dennoch klassifiziert, falls er ein destruktives Fragment
      // enthält).
      if (containsExpansion(code)) seg.analysisTruncated = true;
    } else {
      seg.analysisTruncated = true;
    }
  }
  // `env -C/--chdir <dir>` mit dynamischem/nicht sichtbarem
  // Ziel (kein Folge-Token oder Variablen-Expansion `env -C "$DIR" …`) → das
  // Verzeichnis, gegen das relative Löschziele aufzulösen wären, ist statisch
  // nicht bestimmbar → fail-CLOSED (Rückgrat), statt ein relatives Ziel still
  // gegen den Workspace aufzulösen. Ein statisch sichtbares Ziel bleibt harmlos
  // (analyzeDeletions re-basiert dagegen).
  if (eff.chdir !== undefined && (eff.chdir === null || containsExpansion(eff.chdir))) {
    seg.analysisTruncated = true;
  }
  // Fail-CLOSED-Rückgrat: Konnte hinter einem kommando-tragenden Wrapper
  // (sudo/nice/timeout/flock/chroot/busybox …) das effektive Programm nicht
  // sicher bestimmt werden (es blieb ein Flag am Anfang stehen ODER GAR KEIN
  // Programm übrig), ist das Glied un-analysierbar → `ask` statt ein
  // Flag/Leeres als harmloses „Programm" zu behandeln und Regeln zu umgehen.
  if (eff.unresolved) seg.analysisTruncated = true;
  // Shell-Inline-Code (`sh -c/bash -c/zsh -lc "<cmd>"`, auch hinter `sudo`):
  // den Code-String rekursiv weiterreichen, damit ALLE Kommando-/Pfad-Regeln
  // erneut auf dem inneren Kommando laufen. Fehlt ein statisch sichtbarer
  // Code-String (dynamisch, z. B. `bash -c` ohne folgendes Token), bleibt ein
  // blinder Fleck → fail-CLOSED markieren; der Inline-Code-Interpreter-
  // Sicherheitsnetz-Flag greift zusätzlich (siehe rules.ts).
  const shellInline = extractShellInlineCode(eff.binary, eff.tokens);
  if (shellInline.hasInlineFlag) {
    if (shellInline.code !== null && shellInline.code.trim() !== '') {
      innen.push({ code: shellInline.code, gleicheUmgebung: false });
    } else seg.analysisTruncated = true;
  }
  if (eff.binary === 'eval') {
    innen.push({ code: eff.tokens.slice(1).join(' '), gleicheUmgebung: true });
  }
  if (liestShellCode(tokens, eff.binary)) {
    for (const code of befehl.stdin) innen.push({ code, gleicheUmgebung: false });
  }
  if (ausPipe && vorher !== undefined) {
    for (const code of pipeText(vorher)) innen.push({ code, gleicheUmgebung: false });
  }
  return seg;
}

/**
 * Führt das Programm seinen Eingabetext als Shell-Befehle aus? Auch eine Shell,
 * die ein anderes Programm startet, zählt (`docker exec -i c sh <<EOF`), ebenso
 * eine Schleife oder Gruppe (`done <<EOF`), deren Befehle den Text lesen.
 */
function liestShellCode(tokens: readonly string[], binary: string): boolean {
  if (tokens.length === 0 || binary === 'source' || binary === '.') return true;
  return tokens.some((token) => SHELL_INTERPRETERS.has(programmName(token)));
}

const pfadform = (pfad: string): string => pfad.replace(/^(?:\.\/+)+/, '');

/** Merkt sich Text, den der Befehl erkennbar in Dateien schreibt. */
function merkeSkripte(
  befehl: ShellCommand,
  vorher: ShellCommand | undefined,
  eff: { binary: string; tokens: string[] },
  skripte: Map<string, string>,
): void {
  const istTee = eff.binary === 'tee';
  const ziele = istTee
    ? [...befehl.writeRedirects, ...eff.tokens.slice(1).filter((token) => !token.startsWith('-'))]
    : befehl.writeRedirects;
  if (ziele.length === 0) return;
  const ausPipe =
    (istTee || eff.binary === 'cat') && befehl.operator === '|' && vorher !== undefined;
  const text = [...pipeText(befehl), ...(istTee ? befehl.stdin : [])]
    .concat(ausPipe ? pipeText(vorher) : [])
    .join('\n');
  if (text === '') return;
  for (const ziel of ziele) {
    const pfad = pfadform(ziel);
    const bisher = skripte.get(pfad);
    skripte.set(pfad, bisher === undefined ? text : `${bisher}\n${text}`);
  }
}

/** Startet der Befehl ein Skript, dessen Text dasselbe Kommando geschrieben hat? */
function gestarteteSkripte(
  eff: { binary: string; tokens: string[] },
  skripte: ReadonlyMap<string, string>,
): InnererCode[] {
  if (skripte.size === 0) return [];
  const eingelesen = eff.binary === 'source' || eff.binary === '.';
  // Von `zsh lauf.sh x.ts` führt die Shell nur `lauf.sh` aus, der Rest sind Argumente.
  const shell = eff.tokens.findIndex((token) => SHELL_INTERPRETERS.has(programmName(token)));
  const ausgefuehrt = eff.tokens.findIndex(
    (token, i) =>
      shell !== -1 &&
      i > shell &&
      !/^[-+]/.test(token) &&
      !SHELL_INLINE_VALUE_OPTS.has(eff.tokens[i - 1] as string),
  );
  const treffer: InnererCode[] = [];
  eff.tokens.forEach((token, stelle) => {
    const skript = pfadform(token);
    const code = skripte.get(skript);
    if (code === undefined) return;
    if (shell !== -1 && stelle > ausgefuehrt) return;
    if (!eingelesen && shell === -1) {
      const fremd = /^#!.*/.exec(code)?.[0];
      if (stelle !== 0 || (fremd !== undefined && !/sh\b/.test(fremd))) return;
    }
    treffer.push({ code, gleicheUmgebung: eingelesen, skript });
  });
  return treffer;
}

/** Text, den `echo`, `printf` oder `cat <<EOF` erkennbar ausgeben. */
function pipeText(befehl: ShellCommand): string[] {
  const { binary, tokens } = unwrapSegment({
    text: '',
    binary: '',
    tokens: befehl.words.map((wort) => wort.text),
    precedingOperator: '',
    suspicious: false,
  });
  if (binary === 'cat') return befehl.stdin;
  if (binary !== 'echo' && binary !== 'printf') return [];
  const teile = tokens.slice(1).map((token) => token.replace(/\\n/g, '\n'));
  const text = teile.filter((teil) => !/^-[neE]+$/.test(teil)).join(' ');
  return binary === 'echo' ? [text] : [text, ...teile];
}

/**
 * Extrahiert die von `find … -exec/-execdir <prog> … ;|+` ausgeführten
 * Kommandos aus einem bereits entpackten (unwrapSegment) find-Glied. Pro
 * `-exec`/`-execdir` werden die Folge-Tokens bis zum Terminator (`;` oder `+`)
 * gesammelt, das Platzhalter-Token `{}` entfernt. Linearer Einzeldurchlauf.
 */
function extractFindExecCommands(eff: { binary: string; tokens: string[] }): string[][] {
  if (eff.binary !== 'find') return [];
  const out: string[][] = [];
  const toks = eff.tokens;
  for (let i = 0; i < toks.length; i += 1) {
    if (toks[i] !== '-exec' && toks[i] !== '-execdir') continue;
    const cmd: string[] = [];
    let j = i + 1;
    for (; j < toks.length; j += 1) {
      const t = toks[j] as string;
      if (t === ';' || t === '+') break;
      if (t === '{}') continue;
      cmd.push(t);
    }
    if (cmd.length > 0) out.push(cmd);
    i = j;
  }
  return out;
}

/**
 * Entfernt Backslash-Newline-Zeilenfortsetzungen (`\<newline>`) außerhalb
 * einfacher Anführungszeichen, für Regeln, die den Kommandotext als Ganzes
 * durchsuchen. Die Zerlegung liest den unveränderten Text.
 */
export function stripLineContinuations(command: string): string {
  if (!command.includes('\\\n')) return command;
  let out = '';
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < command.length; i += 1) {
    const c = command[i] as string;
    if (c === "'" && !inDouble) inSingle = !inSingle;
    else if (c === '"' && !inSingle) inDouble = !inDouble;
    else if (c === '\\' && !inSingle) {
      const next = command[i + 1] ?? '';
      if (next !== '\n') out += c + next;
      i += 1;
      continue;
    }
    out += c;
  }
  return out;
}

/**
 * Zerlegt ein Bash-Kommando in normalisierte Segmente.
 * Ein leerer/whitespace-Text ergibt ein leeres Array.
 */
export function classifyCommand(command: string): CommandSegment[] {
  if (command.trim() === '') return [];
  const state: Lesestand = {
    nextScope: 1,
    truncated: false,
    skripte: new Map(),
    offen: new Set(),
    vorrat: LESEVORRAT,
  };
  const segments: CommandSegment[] = [];
  klassifiziere(parseShell(command, state, 0, 0, 0), state, 0, false, segments);
  if (state.truncated) {
    // Ein Teil des Kommandos wurde nicht oder unsicher gelesen: eskalieren
    // statt still durchlassen.
    segments.push({
      text: '',
      binary: '',
      tokens: [],
      precedingOperator: 'subst',
      suspicious: true,
      analysisTruncated: true,
    });
  }
  return segments;
}

/**
 * Hängt die Segmente zu `befehle` an `out` an. Innere Befehle stehen direkt
 * hinter dem Befehl, zu dem sie gehören, damit ein vorausgehendes `cd` für sie
 * gilt und ein späteres nicht.
 */
function klassifiziere(
  befehle: readonly ShellCommand[],
  state: Lesestand,
  tiefe: number,
  istInneres: boolean,
  out: CommandSegment[],
): void {
  let vorher: ShellCommand | undefined;
  for (const befehl of befehle) {
    const innen: InnererCode[] = [];
    if (befehl.words.length > 0 || befehl.redirected) {
      const seg = makeSegment(befehl, istInneres ? 'subst' : befehl.operator, vorher, innen);
      out.push(seg);
      // `find … -exec/-execdir <prog> … ;|+` führt <prog> aus. Dieses
      // innere Kommando (ohne `{}` und Terminator) wird als EIGENES Kommando-Glied
      // klassifiziert, damit ALLE Regeln (rm/dd/mkfs/tee/curl/sh -c …) darauf
      // laufen, nicht nur die find-Suchpfade.
      const eff = unwrapSegment(seg);
      innen.push(...gestarteteSkripte(eff, state.skripte));
      merkeSkripte(befehl, vorher, eff, state.skripte);
      for (const execTokens of extractFindExecCommands(eff)) {
        const ausgefuehrt: ShellCommand = {
          words: execTokens.map((text) => ({ text, quoted: false })),
          operator: 'subst',
          scope: befehl.scope,
          parentScope: befehl.parentScope,
          writeRedirects: [],
          readRedirects: [],
          redirected: false,
          stdin: [],
          nested: [],
          dynamicProgram: false,
        };
        out.push(makeSegment(ausgefuehrt, 'subst', undefined, innen));
      }
    }
    klassifiziere(befehl.nested, state, tiefe, true, out);
    for (const { code, gleicheUmgebung, skript } of innen) {
      if (skript !== undefined && state.offen.has(skript)) continue;
      state.vorrat -= code.length + LESEGRUNDLAST;
      if (tiefe >= MAX_SUBSTITUTION_DEPTH || state.vorrat < 0) {
        state.truncated = true;
        continue;
      }
      if (skript !== undefined) state.offen.add(skript);
      const scope = gleicheUmgebung ? befehl.scope : state.nextScope++;
      const parent = gleicheUmgebung ? befehl.parentScope : befehl.scope;
      klassifiziere(parseShell(code, state, tiefe + 1, scope, parent), state, tiefe + 1, true, out);
      if (skript !== undefined) state.offen.delete(skript);
    }
    vorher = befehl;
  }
}

/** Schalter von `npx`, `npm`, `pnpm` und `yarn`, die einen eigenen Wert tragen. */
const PAKET_WERT_SCHALTER = new Set(
  '-p --package -w --workspace --prefix --registry --userconfig --filter -F -C --dir --cwd'.split(
    ' ',
  ),
);

/**
 * `npx rimraf x`, `pnpm exec rm x`, `yarn dlx …`: Hinter dem Paketverwalter steht
 * ein ganz normales Kommando. Liefert es, bei `-c` als Shell-Text, sonst `null`.
 */
function ausPaketverwaltung(
  head: string,
  tokens: readonly string[],
): { tokens: string[] } | { code: string } | null {
  let braucht = /^(?:npm|pnpm|yarn|bun)$/.test(head);
  if (!braucht && !/^(?:npx|pnpx|bunx)$/.test(head)) return null;
  for (let i = 1; i < tokens.length; i += 1) {
    const token = tokens[i] as string;
    if (token === '-c' || token === '--call' || token === '--shell-mode') {
      const code = tokens.slice(i + 1).join(' ');
      return braucht || code === '' ? null : { code };
    }
    if (token.startsWith('--call=')) return { code: token.slice('--call='.length) };
    if (token.startsWith('-')) {
      if (PAKET_WERT_SCHALTER.has(token)) i += 1;
    } else if (braucht) {
      if (!/^(?:exec|x|dlx)$/.test(token)) return null;
      braucht = false;
    } else {
      // `supabase@latest` startet dasselbe Programm wie `supabase`.
      return { tokens: [token.replace(/(.)@[^/]*$/, '$1'), ...tokens.slice(i + 1)] };
    }
  }
  return null;
}

/**
 * Entfernt transparente Wrapper (`sudo`, `env VAR=x`, `timeout 5`, `nice`, …)
 * vom Anfang eines Segments und liefert das effektive Programm samt Argumenten.
 * `sudo rm -rf /` ⇒ `{ binary: 'rm', tokens: ['rm','-rf','/'] }`.
 */
export function unwrapSegment(seg: CommandSegment): {
  binary: string;
  tokens: string[];
  unresolved: boolean;
  /**
   * Bei `env -S/--split-string`, `su -c`/`runuser -c` oder `npx -c`: der als Kommando
   * auszuführende Shell-String (statisch sichtbar), `null` bei
   * dynamischem/leerem String, `undefined`, wenn kein solches Konstrukt
   * vorliegt. Der Aufrufer klassifiziert einen sichtbaren String rekursiv
   * bzw. eskaliert bei `null`.
   */
  splitString?: string | null;
  /**
   * Bei `env -C/--chdir <dir>`: das VOR exec gewählte Arbeitsverzeichnis
   * (statisch sichtbar), `null` bei dynamischem/leerem Ziel, `undefined`, wenn
   * kein env-chdir vorliegt. Der Aufrufer (analyzeDeletions) re-basiert relative
   * Löschziele desselben Glieds dagegen, analog cd/pushd.
   */
  chdir?: string | null;
} {
  let unresolved = false;
  let wrapperStripped = false;
  let chdir: string | null | undefined;
  // Führende Zuweisungen (FOO=bar cmd) per INDEX überspringen (linear) — nicht
  // per wiederholtem slice(1), das bei vielen Zuweisungen O(n²) wäre und den
  // Hook einfrieren könnte (`A=b A=b … rm -rf /etc`).
  const ohneZuweisungen = (liste: string[]): string[] => {
    let start = 0;
    while (start < liste.length && ASSIGNMENT_RE.test(liste[start] as string)) start += 1;
    return start === 0 ? liste : liste.slice(start);
  };
  let tokens = ohneZuweisungen(seg.tokens);
  let changed = true;
  while (changed && tokens.length > 0) {
    changed = false;
    const head = programmName(tokens[0] as string);
    // `command -v rm` sieht nur nach, wo das Programm liegt.
    if (head === 'command' && /^-[pvV]*[vV]/.test(tokens[1] ?? '')) break;
    // `exec > datei` leitet die laufende Shell um und startet kein Programm.
    if (head === 'exec' && tokens.length === 1 && seg.redirected === true) break;
    // `env -S '<cmd>'` — env zerlegt den Folge-String selbst in ein
    // Kommando. NICHT weiter entpacken (env verschluckt sonst das Programm und
    // ließe binary='' → stiller ALLOW); den Kommando-String gesondert melden.
    if (head === 'env') {
      const split = detectEnvSplit(tokens.slice(1));
      if (split.found) {
        // Basename-Normalisierung greift hier nicht (der String ist Code, kein
        // Programm-Token) → binary='' und tokens=[] sind gewollt; der Aufrufer
        // übernimmt die rekursive Klassifikation des Split-Strings.
        return { binary: '', tokens: [], unresolved, splitString: split.code };
      }
      // `env -C/--chdir <dir>`: Zielverzeichnis merken (erstes env gewinnt),
      // dann regulär weiter-entpacken (env verschluckt das Programm NICHT — rm
      // steht dahinter). analyzeDeletions re-basiert relative Ziele dagegen.
      if (chdir === undefined) {
        const cd = detectEnvChdir(tokens.slice(1));
        if (cd.found) chdir = cd.dir;
      }
    }
    // `su -c`/`runuser -c '<code>'`: der Inline-String ist ein Shell-Kommando
    // (kein argv) → wie `env -S` gesondert melden und NICHT weiter entpacken.
    // Die argv-Form (`runuser -u root -- rm`) enthält kein `-c` und fällt in die
    // reguläre Wrapper-Entpackung darunter.
    if (RUNNER_WITH_INLINE.has(head)) {
      const inline = detectRunnerCommand(tokens.slice(1));
      if (inline.found) {
        return {
          binary: '',
          tokens: [],
          unresolved,
          splitString: inline.code,
          ...(chdir !== undefined ? { chdir } : {}),
        };
      }
    }
    const paket = ausPaketverwaltung(head, tokens);
    if (paket !== null && 'code' in paket) {
      return {
        binary: '',
        tokens: [],
        unresolved,
        splitString: paket.code,
        ...(chdir !== undefined ? { chdir } : {}),
      };
    }
    if (paket !== null) {
      tokens = paket.tokens;
      changed = true;
    } else if (COMMAND_WRAPPERS.has(head) || WRAPPERS_WITH_ARG.has(head)) {
      // Wrapper-Namen entfernen, dann seine Options-Flags (und deren Werte)
      // überspringen — sonst würde `sudo -u root rm` bei `-u`/`root` hängen
      // bleiben und rm nie als Programm erkannt (Policy-Bypass).
      const ergebnis = skipWrapperFlags(head, tokens.slice(1));
      tokens = ohneZuweisungen(ergebnis.tokens);
      if (ergebnis.unresolved) unresolved = true;
      wrapperStripped = true;
      changed = true;
    }
  }
  // Fail-closed-Netz: Bleibt am Anfang ein Flag stehen (unbekannte
  // Wrapper-Option, deren Wert-Semantik wir nicht kennen), kann das Programm
  // nicht sicher bestimmt werden — als un-analysierbar melden.
  if (tokens.length > 0 && (tokens[0] as string).startsWith('-')) unresolved = true;
  // Fail-CLOSED-Rückgrat: Wurde ein kommando-tragender Wrapper entfernt, aber es
  // blieb GAR KEIN Programm übrig (z. B. ein value-tragendes Flag hat das
  // Programm verschluckt, oder `sudo`/`chroot /` ohne Folgekommando), ist das
  // Glied un-analysierbar → `unresolved` (Engine eskaliert zu ask), statt es
  // still als harmlos zu behandeln.
  if (wrapperStripped && tokens.length === 0) unresolved = true;
  // Basename-Normalisierung: `/bin/rm` → `rm`, damit alle kommandobasierten
  // Regeln (rm/mkfs/dd/find/git/NETWORK_BINS …) auch bei absolutem/relativem
  // Pfad vor dem Programmnamen greifen. Die Argument-Tokens bleiben unberührt.
  return {
    binary: programmName(tokens[0] ?? ''),
    tokens,
    unresolved,
    ...(chdir !== undefined ? { chdir } : {}),
  };
}
