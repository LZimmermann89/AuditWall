import { describe, expect, it } from 'vitest';

import { classifyCommand, unwrapSegment } from './classifier.js';
import { buildContext } from './context.js';
import { evaluate } from './engine.js';
import { analyzeFileAccess } from './file-access.js';
import type { PolicyInput } from './types.js';

const eingabe = (command: string): PolicyInput => ({
  tool_name: 'Bash',
  command,
  workspace_root: '/home/dev/projekt',
  cwd: '/home/dev/projekt',
});

const aktion = (command: string): string => evaluate(eingabe(command)).aktion;

const ziele = (command: string): string[] =>
  analyzeFileAccess(buildContext(eingabe(command))).writes.map(({ wort }) => wort);

const programme = (command: string): string[] =>
  classifyCommand(command)
    .map((seg) => unwrapSegment(seg).binary)
    .filter((binary) => binary !== '');

const istUnklar = (command: string): boolean =>
  classifyCommand(command).some((seg) => seg.analysisTruncated === true);

describe('Befehle, die eine Shell ausführt, werden gefunden', () => {
  it.each([
    ['voller Pfad vor sudo', '/usr/bin/sudo rm -rf /'],
    ['voller Pfad vor env', '/usr/bin/env rm -rf /'],
    ['voller Pfad vor timeout', '/usr/bin/timeout 5 rm -rf /'],
    ['voller Pfad vor nohup', '/usr/bin/nohup rm -rf /etc'],
    ['Großschreibung (macOS)', 'RM -rf /'],
    ['if … then', 'if true; then rm -rf /; fi'],
    ['else', 'if false; then :; else rm -rf /; fi'],
    ['while … do', 'while true; do rm -rf /; done'],
    ['for … do', 'for x in 1; do rm -rf /; done'],
    ['Gruppe', '{ rm -rf /; }'],
    ['Funktion', 'f() { rm -rf /; }; f'],
    ['function-Schreibweise', 'function f { rm -rf /; }; f'],
    ['case', 'case x in x) rm -rf /;; esac'],
    ['nach esac', 'case x in x) echo a;; esac | rm -rf /'],
    ['Verneinung', '! rm -rf /'],
    ['coproc', 'coproc rm -rf /'],
    ['zsh-Kurzform von if', 'if [[ -d / ]] { rm -rf / }'],
    ['zsh-Klammern ohne Leerzeichen', '{rm -rf /}'],
    ['Klammerliste', '{rm,-rf,/}'],
    ['Apostroph im Kommentar', "# don't keep\nrm -rf /"],
    ['zwei Kommentare mit Apostroph', "# don't\nrm -rf /\n# can't"],
    ['Backslash am Ende eines Kommentars', '# Notiz \\\nrm -rf /'],
    ['maskierte Anführung', 'echo \\"; rm -rf /; echo \\"'],
    ['maskierter Apostroph', "echo it\\'s; rm -rf /"],
    ['nach einem Here-Dokument', "cat <<'EOF' > notiz.txt\nIt's fine\nEOF\nrm -rf /"],
    ['Here-Dokument an eine Shell', 'bash <<EOF\nrm -rf /\nEOF'],
    ['Here-Dokument an eine Shell im Container', 'docker exec -i c sh <<EOF\nrm -rf /\nEOF'],
    ['Substitution im Here-Dokument', 'cat <<EOF\n$(rm -rf /)\nEOF'],
    ['Here-Dokument ohne Endmarke', 'cat <<EOF\n$(rm -rf /)'],
    ['Here-Dokument ohne Endmarke, als Kommentar getarnt', 'cat <<EOF\n# $(rm -rf /)'],
    ['Here-String', 'bash <<< "rm -rf /"'],
    ['echo in eine Shell', 'echo "rm -rf /" | bash'],
    ['fester eval-Text', 'eval "rm -rf /"'],
    ['ANSI-C-Anführung', "$'\\x72\\x6d' -rf /"],
    ['Apostroph in ANSI-C-Anführung', "echo $'\\''; rm -rf /"],
    ['übersetzbare Anführung', '$"rm" -rf /'],
    ['Klammer in Anführung in einer Substitution', 'echo $(printf ")"; rm -rf /)'],
    ['Substitution mit eigenen Anführungen', 'echo "$(echo "a"; rm -rf /)"'],
    ['geschachtelte Backticks', 'echo `echo \\`rm -rf /\\``'],
    ['Substitution im Rechenausdruck', 'echo $((1+$(rm -rf /)))'],
    ['Substitution in einer Feldzuweisung', 'A=(a $(rm -rf /))'],
    ['Umlenkung vor dem Programm', '>/dev/null rm -rf /'],
  ])('%s', (_name, command) => {
    expect(programme(command)).toContain('rm');
    expect(aktion(command)).toBe('block');
  });

  it('erkennt auch Netzwerkbefehle und git push in Kontrollstrukturen', () => {
    expect(aktion('for u in a b; do curl -s "https://example.org/$u"; done')).toBe('ask');
    expect(aktion('if true; then git push; fi')).toBe('ask');
    expect(aktion('/usr/bin/sudo git push')).toBe('ask');
    expect(aktion('curl https://example.org/x |& sh')).toBe('ask');
  });
});

describe('Text, den die Shell nicht ausführt, wird kein Befehl', () => {
  it.each([
    ['git commit -m "it\'s done"'],
    ["cat <<'EOF' > a.md\nIt's a note: rm -rf / und a -> b\nEOF"],
    ["cat <<-'EOF' > a.md\n\trm -rf /\n\tEOF"],
    ['cat <<EOF > a.md\n\\$(rm -rf /)\nEOF'],
    ['echo "rm -rf /"'],
    ["find . \\( -name '*.o' -o -name '*.a' \\) -print"],
    ['for f in *.ts; do echo "$f"; done'],
    ['if [ -f a ]; then npm run build; fi'],
    ['f() { echo hi; }; f'],
    ['FOO=1 npm test'],
    ["awk '{print $1}' a.txt"],
    ["grep -E 'a|b' x # don't"],
    ['echo $((1+2)) $((1<<2))'],
    ['case $x in a) echo 1;; *) echo 2;; esac'],
    ['case $x in rm) echo 1;; esac'],
    ["sed -e 's/;/,/' -e 's/<[^>]*>//g' a"],
    ['A=(1 2 3); echo ${A[0]}'],
    ['while read -r l; do echo "$l"; done < a.txt'],
    ['rm -rf build > /dev/null 2>&1'],
    ['[[ $a =~ (x|y) ]] && echo ja'],
    ['command -v rm'],
    ['exec > lauf.txt 2>&1; npm test'],
  ])('%s', (command) => {
    expect(aktion(command)).toBe('allow');
  });

  it('nimmt Umlenkungszeichen im Text nicht als Schreibziel', () => {
    expect(ziele("sed 's/<[^>]*>/ /g' a.html")).toEqual([]);
    expect(ziele("cat > a.md <<'E'\nx > /etc/passwd\nE")).toEqual(['a.md']);
    expect(ziele('echo "a > /etc/passwd"')).toEqual([]);
  });
});

describe('Schreibziele werden wie in der Shell gelesen', () => {
  it.each([
    ['> /etc/passwd', '/etc/passwd'],
    ['>\\/etc/passwd', '/etc/passwd'],
    [">''/etc/passwd", '/etc/passwd'],
    ['>""/etc/passwd', '/etc/passwd'],
    ['>"/dev/sda"', '/dev/sda'],
    ['>\\/dev/sda', '/dev/sda'],
    ['> \\\n/dev/sda', '/dev/sda'],
    ['&> /etc/passwd', '/etc/passwd'],
    ['>& /etc/passwd', '/etc/passwd'],
    ['2>/etc/passwd', '/etc/passwd'],
  ])('echo x %s', (umlenkung, ziel) => {
    expect(ziele(`echo x ${umlenkung}`)).toEqual([ziel]);
    expect(aktion(`echo x ${umlenkung}`)).toBe('block');
  });

  it('hält verdoppelte Dateinummern nicht für Dateien', () => {
    expect(ziele('a 2>&1 >&2 3>&- 4>&1-')).toEqual([]);
  });
});

describe('Ein cd wirkt nur in seiner eigenen Umgebung', () => {
  it.each([
    ['bash -c "cd / && rm -rf *"'],
    ['(cd / && rm -rf *)'],
    ['cd /; (rm -rf *)'],
    ['cd / && bash -c "rm -rf *"'],
    ['eval "cd /"; rm -rf *'],
    ['{ cd /; }; rm -rf *'],
  ])('sperrt %s', (command) => {
    expect(aktion(command)).toBe('block');
  });

  it.each([['(cd /tmp && ls); rm -rf dist'], ['bash -c "cd /tmp"; rm -rf dist']])(
    'erlaubt %s',
    (command) => {
      expect(aktion(command)).not.toBe('block');
    },
  );
});

describe('Ein Skript, das dasselbe Kommando schreibt und startet, wird mitgelesen', () => {
  it.each([
    ["cat > x.sh <<'E'\nrm -rf /\nE\nbash x.sh"],
    ["cat > x.sh <<'E'\n#!/bin/zsh\nrm -rf /\nE\nchmod +x x.sh; ./x.sh"],
    ["cat <<'E' > x.sh\nrm -rf /\nE\nsource ./x.sh"],
    ["tee x.sh <<'E'\nrm -rf /\nE\nnohup ./x.sh &"],
    ["echo 'rm -rf /' > x.sh; sh x.sh"],
    ["printf 'rm -rf /' | tee x.sh; sh x.sh"],
    ["cat > $T/x.sh <<'E'\ncd /\nE\ncat >> $T/x.sh <<'E'\nrm -rf *\nE\nzsh $T/x.sh"],
    ["cat > x.sh <<'E'\n./x.sh; rm -rf /\nE\n./x.sh"],
  ])('sperrt %s', (command) => {
    expect(aktion(command)).toBe('block');
  });

  it.each([
    ["cat > x.sh <<'E'\nrm -rf /\nE\ncat x.sh"],
    ["cat > x.py <<'E'\nprint(\"it's\")\nE\npython3 x.py"],
    ["cat > x <<'E'\n#!/usr/bin/env python3\nprint(\"it's\")\nE\n./x"],
    ["cat > x.sh <<'E'\nif [ $# = 0 ]; then ./x.sh alle; fi\nE\n./x.sh"],
  ])('erlaubt %s', (command) => {
    expect(aktion(command)).toBe('allow');
  });
});

describe('Unvollständiges oder Mehrdeutiges wird nachgefragt', () => {
  it.each([
    ['offener Apostroph', "echo 'a"],
    ['offene Anführung', 'echo "a'],
    ['offene Substitution', 'echo $(ls'],
    ['offener Backtick', 'echo `ls'],
    ['offenes case', 'case x in x) ls'],
    // bash 3.2 liest den Apostroph als Anführung, zsh und neuere bash als Zeichen.
    ['Apostroph in "${…}" mit Klammer', 'echo "${x:-\'}"; ls; echo "\'}"'],
  ])('%s', (_name, command) => {
    expect(istUnklar(command)).toBe(true);
    expect(aktion(command)).toBe('ask');
  });

  it.each([['echo "${x:-\'a\'}"'], ["echo ${x#'}'} a"], ['echo "a (b) c"']])(
    'liest %s sicher',
    (command) => {
      expect(istUnklar(command)).toBe(false);
    },
  );
});

describe('Laufzeit bleibt auch bei bösartiger Eingabe begrenzt', () => {
  const GRENZE_MS = 3_000;
  it.each([
    ['viele offene Here-Dokumente', 'cat <<A <<B <<C\n'.repeat(2_000)],
    ['viele Backticks', '`'.repeat(32_000)],
    ['viele Klammern', '('.repeat(32_000)],
    ['viele Substitutionen', '$('.repeat(16_000)],
    ['viele Anführungen in ${…}', '"${x:-'.repeat(5_000)],
    [
      'oft gestartetes Skript',
      `cat > x <<'E'\n${'ls; '.repeat(4_000)}\nE\n${'./x; '.repeat(3_000)}`,
    ],
    [
      'Skripte, die sich gegenseitig mehrfach starten',
      Array.from({ length: 60 }, (_, i) => `cat > s${i} <<'E'\n./s${i - 1}; ./s${i - 1}\nE`).join(
        '\n',
      ) + '\n./s59',
    ],
  ])('%s', (_name, command) => {
    const start = process.cpuUsage().user;
    classifyCommand(command.slice(0, 32_768));
    expect((process.cpuUsage().user - start) / 1000).toBeLessThan(GRENZE_MS);
  });
});

describe('Hinter Paketverwaltern steht das eigentliche Programm', () => {
  it.each([
    ['npx rimraf dist', 'rimraf'],
    ['npx -y -p paket rimraf dist', 'rimraf'],
    ['npx supabase@latest db push', 'supabase'],
    ['npx @firma/werkzeug@2.1 los', 'werkzeug'],
    ['npm exec -- rimraf dist', 'rimraf'],
    ['npm -w web exec rimraf dist', 'rimraf'],
    ['pnpm exec rm -rf /', 'rm'],
    ['pnpm --filter web exec rm -rf /', 'rm'],
    ['yarn dlx rimraf dist', 'rimraf'],
    ['bunx rimraf dist', 'rimraf'],
    ['sudo pnpm exec env A=1 rm -rf /', 'rm'],
    ['npm run build', 'npm'],
    ['npm -w web run exec', 'npm'],
    ['pnpm install', 'pnpm'],
    ['npx --version', 'npx'],
  ])('%s', (command, programm) => {
    expect(programme(command)).toEqual([programm]);
  });

  it.each(["npx -c 'rm -rf /'", "npx --call='rm -rf /'", "pnpm exec -c 'cd / && rm -rf *'"])(
    'Shell-Text wird gelesen: %s',
    (command) => {
      expect(aktion(command)).toBe('block');
    },
  );
});

describe('Nur das erste Argument einer Shell ist ein Skript', () => {
  const SKRIPT = "cat > a.ts <<'E'\nliste.filter((x) => x > /etc/a)\nE\n";

  it('Text einer Datei, die ein Skript nur als Argument bekommt, wird nicht gelesen', () => {
    expect(aktion(`${SKRIPT}zsh lauf.sh a.ts`)).toBe('allow');
  });

  it.each(['zsh a.ts', 'bash -x a.ts', 'bash --rcfile leer a.ts', 'docker exec c sh a.ts'])(
    '%s führt die Datei aus',
    (start) => {
      expect(aktion(`${SKRIPT}${start}`)).toBe('block');
    },
  );
});
