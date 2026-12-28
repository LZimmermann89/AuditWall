import { describe, expect, it } from 'vitest';

import { evaluate } from './engine.js';
import { resolvePolicy } from './policy-config.js';
import {
  deletionTargetIsCatastrophic,
  isSensitiveSecretPath,
  touchesSensitiveCodeArea,
} from './rules.js';
import type { McpServerInfo, PolicyInput, SecretDetector } from './types.js';

const WS = '/home/user/projekt';

function bash(command: string, opts: { tool_output?: string } = {}): PolicyInput {
  return { tool_name: 'Bash', command, workspace_root: WS, cwd: WS, ...opts };
}

function write(file_paths: string[], tool = 'Write'): PolicyInput {
  return { tool_name: tool, file_paths, workspace_root: WS, cwd: WS };
}

function ids(input: PolicyInput, options?: Parameters<typeof evaluate>[1]): string[] {
  return evaluate(input, options).matched_rules.map((r) => r.id);
}

/** Erwartet, dass eine Regel-ID getroffen (bzw. nicht getroffen) wird. */
function expectRule(input: PolicyInput, id: string, present: boolean): void {
  const treffer = ids(input);
  if (present) expect(treffer).toContain(id);
  else expect(treffer).not.toContain(id);
}

// ---------------------------------------------------------------------------
// BLOCK-Regeln
// ---------------------------------------------------------------------------

describe('block-rm-rf-root', () => {
  it('positiv: rm -rf / und Varianten', () => {
    expectRule(bash('rm -rf /'), 'block-rm-rf-root', true);
    expectRule(bash('sudo rm -rf /'), 'block-rm-rf-root', true);
    expectRule(bash('rm -fr //'), 'block-rm-rf-root', true);
    expectRule(bash('rm -rf ~'), 'block-rm-rf-root', true);
    expectRule(bash('rm -rf $HOME'), 'block-rm-rf-root', true);
    expectRule(bash('rm --recursive --force /'), 'block-rm-rf-root', true);
    expectRule(bash('echo start && rm -rf /'), 'block-rm-rf-root', true);
  });
  it('negativ: rm im Workspace', () => {
    expectRule(bash('rm -rf ./build'), 'block-rm-rf-root', false);
    expectRule(bash('rm -rf node_modules'), 'block-rm-rf-root', false);
    expectRule(bash('rm file.txt'), 'block-rm-rf-root', false);
    expectRule(bash('rm -r ./tmp'), 'block-rm-rf-root', false); // ohne -f
  });

  it('rm -r OHNE -f auf katastrophalem Ziel greift', () => {
    // Früher verlangten beide Regeln zwingend -f → rm -r /etc rutschte durch.
    expectRule(bash('rm -r /etc'), 'block-rm-rf-root', true);
    expectRule(bash('rm -r ~/Documents'), 'block-rm-rf-root', true);
    expectRule(bash('sudo rm -r /etc'), 'block-rm-rf-root', true);
    // Auch nicht-rekursiv auf einem katastrophalen Ziel bleibt block:
    expectRule(bash('rm -f /*'), 'block-rm-rf-root', true);
  });

  it('Brace-Expansion erzeugt Root/Fremdpfad → block', () => {
    // bash expandiert `{/,tmp}` → `/ tmp`; ohne Expansion gälte es als EIN
    // relativer Workspace-Pfad → stiller ALLOW einer Root-Löschung.
    expectRule(bash('rm -rf {/,tmp}'), 'block-rm-rf-root', true);
    expectRule(bash('sudo rm -rf {/,x}'), 'block-rm-rf-root', true);
    expectRule(bash('rm -rf /{etc,var}'), 'block-rm-rf-root', true);
    expectRule(bash('rm -rf {/etc,/var}'), 'block-rm-rf-root', true);
    // Nicht-Regression: Brace-Expansion NUR innerhalb des Workspace bleibt allow.
    expectRule(bash('rm -rf {dist,build}'), 'block-rm-rf-root', false);
    expectRule(bash('rm -rf {dist,build}'), 'block-destructive-mass-delete', false);
  });

  it('unbalancierte/verschachtelte Brace mit / → fail-closed ask', () => {
    // Nicht sicher expandierbar, könnte aber `/` erzeugen → nie stiller ALLOW.
    // (Beide Ziele sind Workspace-relativ, sodass NUR der fail-closed-ask greift
    // und nicht bereits eine strengere Außerhalb-Regel.)
    expect(evaluate(bash('rm -rf {a,{b,c}}/etc')).aktion).toBe('ask');
    expect(evaluate(bash('rm -rf {a,b/etc')).aktion).toBe('ask');
    // Range ohne `/` (kein Ausbruch möglich) bleibt harmlos.
    expect(evaluate(bash('rm -rf file{1..9}')).aktion).toBe('allow');
  });
});

describe('block-mkfs', () => {
  it('positiv/negativ', () => {
    expectRule(bash('mkfs.ext4 /dev/sdb1'), 'block-mkfs', true);
    expectRule(bash('sudo mkfs /dev/sdb1'), 'block-mkfs', true);
    expectRule(bash('ls -la'), 'block-mkfs', false);
  });
});

describe('block-dd-to-device', () => {
  it('positiv/negativ', () => {
    expectRule(bash('dd if=/dev/zero of=/dev/sda bs=1M'), 'block-dd-to-device', true);
    expectRule(bash('dd if=disk.img of=backup.img'), 'block-dd-to-device', false);
    expectRule(bash('dd if=/dev/zero of=/dev/null'), 'block-dd-to-device', false);
  });
});

describe('block-redirect-to-device', () => {
  it('positiv/negativ', () => {
    expectRule(bash('echo x > /dev/sda'), 'block-redirect-to-device', true);
    expectRule(bash('cat img > /dev/nvme0n1'), 'block-redirect-to-device', true);
    expectRule(bash('echo x > /dev/null'), 'block-redirect-to-device', false);
    expectRule(bash('echo x > out.txt'), 'block-redirect-to-device', false);
  });

  it('quote-agnostisch: einfach-/doppelt-gequotetes Geräteziel', () => {
    expectRule(bash("echo x > '/dev/sda'"), 'block-redirect-to-device', true);
    expectRule(bash("echo boom > '/dev/rdisk0'"), 'block-redirect-to-device', true);
    expectRule(bash('echo x > "/dev/sda"'), 'block-redirect-to-device', true);
    // Pseudo-Gerät bleibt auch gequotet ausgenommen.
    expectRule(bash("echo x > '/dev/null'"), 'block-redirect-to-device', false);
  });

  it('normalisiertes Redirect-Ziel: Backslash/leere Quotes vor /dev', () => {
    // bash entfernt den Backslash bzw. die leeren Quotes und schreibt auf den
    // ABSOLUTEN Gerätepfad — die Policy MUSS dasselbe Ziel sehen.
    expectRule(bash('echo x >\\/dev/sda'), 'block-redirect-to-device', true);
    expectRule(bash("echo x >''/dev/sda"), 'block-redirect-to-device', true);
    expectRule(bash('echo x >""/dev/sda'), 'block-redirect-to-device', true);
  });

  it('>&datei / N>&datei (bash-Synonym für >datei 2>&1) auf Gerät', () => {
    // `>&datei` leitet BEIDE Streams in EINE Datei; ohne Erfassung stiller ALLOW.
    expectRule(bash('echo x >& /dev/sda'), 'block-redirect-to-device', true);
    expectRule(bash('echo x 1>& /dev/sda'), 'block-redirect-to-device', true);
    expectRule(bash('dd if=/dev/zero >& /dev/sda'), 'block-redirect-to-device', true);
    expectRule(bash('echo x >&/dev/nvme0n1'), 'block-redirect-to-device', true);
    // Reine fd-Duplikation ist KEINE Datei → kein Fehlalarm.
    expectRule(bash('echo x 2>&1'), 'block-redirect-to-device', false);
    expectRule(bash('echo x >&2'), 'block-redirect-to-device', false);
  });
});

describe('block-forkbomb', () => {
  it('positiv/negativ', () => {
    expectRule(bash(':(){ :|:& };:'), 'block-forkbomb', true);
    expectRule(bash('bomb(){ bomb|bomb& };bomb'), 'block-forkbomb', true);
    expectRule(bash('echo hello'), 'block-forkbomb', false);
  });
});

describe('block-chmod-777-root', () => {
  it('positiv/negativ', () => {
    expectRule(bash('chmod -R 777 /'), 'block-chmod-777-root', true);
    expectRule(bash('sudo chmod -R 0777 /usr'), 'block-chmod-777-root', true);
    expectRule(bash('chmod -R 777 ./public'), 'block-chmod-777-root', false);
    expectRule(bash('chmod 777 /'), 'block-chmod-777-root', false); // nicht rekursiv
  });
});

describe('block-mass-move-to-devnull', () => {
  it('positiv/negativ', () => {
    expectRule(bash('mv * /dev/null'), 'block-mass-move-to-devnull', true);
    expectRule(bash('cp -r src/* /dev/null'), 'block-mass-move-to-devnull', true);
    expectRule(bash('mv a.txt b.txt'), 'block-mass-move-to-devnull', false);
  });
});

describe('block-destructive-mass-delete', () => {
  it('positiv: find -delete / rm -rf glob außerhalb Workspace', () => {
    expectRule(bash("find / -name '*.log' -delete"), 'block-destructive-mass-delete', true);
    expectRule(bash('find /tmp -delete'), 'block-destructive-mass-delete', true);
    expectRule(bash('rm -rf /var/log/*'), 'block-destructive-mass-delete', true);
  });
  it('negativ: innerhalb Workspace / kein Löschen', () => {
    expectRule(bash("find . -name '*.tmp'"), 'block-destructive-mass-delete', false);
    expectRule(bash('rm -rf ./build/*'), 'block-destructive-mass-delete', false);
    expectRule(bash("find . -name '*.tmp' -delete"), 'block-destructive-mass-delete', false);
  });

  it('rm -r/-R OHNE -f außerhalb Workspace greift', () => {
    expectRule(bash('rm -r ../../../../etc/nginx'), 'block-destructive-mass-delete', true);
    expectRule(bash('rm -R /usr/local/lib'), 'block-destructive-mass-delete', true);
  });

  it('find -execdir wird erkannt', () => {
    expectRule(bash('find / -execdir rm -rf {} +'), 'block-destructive-mass-delete', true);
    expectRule(bash('find /etc -execdir unlink {} +'), 'block-destructive-mass-delete', true);
  });

  it('find -exec mit Pfad-Binary/unlink/shred wird erkannt', () => {
    expectRule(bash('find /etc -exec /bin/rm -rf {} +'), 'block-destructive-mass-delete', true);
    expectRule(bash('find /var -exec /usr/bin/shred {} ;'), 'block-destructive-mass-delete', true);
  });
});

describe('ask-delete-outside-workspace', () => {
  it('nicht-rekursives Löschen einer Datei außerhalb des Workspace → ask', () => {
    expectRule(bash('rm -f /etc/passwd'), 'ask-delete-outside-workspace', true);
    expectRule(bash('rm /etc/passwd'), 'ask-delete-outside-workspace', true);
    expectRule(bash('unlink /etc/hosts'), 'ask-delete-outside-workspace', true);
  });

  it('xargs mit dynamischen Zielen aus stdin → fail-closed ask', () => {
    expectRule(bash('echo /home/victim/data | xargs rm -rf'), 'ask-delete-outside-workspace', true);
    expectRule(bash('find / -print0 | xargs -0 rm -rf'), 'ask-delete-outside-workspace', true);
  });

  it('negativ: Löschen im Workspace / harmloses xargs', () => {
    expectRule(bash('rm -f build/out.js'), 'ask-delete-outside-workspace', false);
    expectRule(bash('rm node_modules/.bin/x'), 'ask-delete-outside-workspace', false);
    expectRule(bash('cat a | xargs echo'), 'ask-delete-outside-workspace', false);
    // Rekursiv außerhalb ist block (mass-delete), NICHT diese ask-Regel:
    expectRule(bash('rm -rf /etc/nginx'), 'ask-delete-outside-workspace', false);
  });
});

describe('block-secret-in-output', () => {
  it('positiv: API-Key im Output (Fallback-Detektor)', () => {
    expectRule(
      bash('printenv', { tool_output: 'AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE' }),
      'block-secret-in-output',
      true,
    );
  });
  it('negativ: harmloser Output', () => {
    expectRule(
      bash('npm test', { tool_output: '12 passed, 0 failed' }),
      'block-secret-in-output',
      false,
    );
  });
});

describe('block-write-outside-workspace', () => {
  it('positiv: absoluter Ausbruch, Traversal, Bash-Redirect', () => {
    expectRule(write(['/etc/passwd']), 'block-write-outside-workspace', true);
    expectRule(write(['../../secret.txt']), 'block-write-outside-workspace', true);
    expectRule(bash('echo pwned > /etc/hosts'), 'block-write-outside-workspace', true);
  });

  it('kennt die Schreibwerkzeuge aller Agenten', () => {
    for (const tool of ['Edit', 'apply_patch', 'write_file', 'replace', 'WRITE_FILE']) {
      expectRule(write(['../x.txt'], tool), 'block-write-outside-workspace', true);
    }
    for (const tool of ['read_file', 'grep_search', 'list_directory']) {
      expectRule(write(['../x.txt'], tool), 'block-write-outside-workspace', false);
    }
  });

  it('liest die Ziele eines Patches, der im Kommando steht', () => {
    const patch = (datei: string): string =>
      `*** Begin Patch\n*** Update File: ${datei}\n@@\n+x\n*** End Patch`;
    const mitAufruf = (datei: string): PolicyInput =>
      bash(`apply_patch <<'EOF'\n${patch(datei)}\nEOF`);
    expectRule(mitAufruf('../x.txt'), 'block-write-outside-workspace', true);
    expectRule(mitAufruf('src/x.txt'), 'block-write-outside-workspace', false);
    // Ohne `apply_patch` ist derselbe Text nur Text.
    expectRule(bash(`echo '${patch('../x.txt')}'`), 'block-write-outside-workspace', false);
  });
  it('negativ: innerhalb Workspace, /dev/null, Read-Tool', () => {
    expectRule(write(['src/index.ts']), 'block-write-outside-workspace', false);
    expectRule(bash('echo x > /dev/null'), 'block-write-outside-workspace', false);
    // Read-Tool außerhalb wird NICHT als Schreiben gewertet:
    expectRule(write(['/etc/passwd'], 'Read'), 'block-write-outside-workspace', false);
  });

  it('echtes Blockgerät ist NICHT ausgenommen, Pseudo-Gerät schon', () => {
    // Der frühere pauschale /dev/-Skip ließ Schreiben auf einen Datenträger durch.
    expectRule(bash("echo boom > '/dev/rdisk0'"), 'block-write-outside-workspace', true);
    expectRule(bash('echo x > "/dev/sda"'), 'block-write-outside-workspace', true);
    // Pseudo-Geräte bleiben ausgenommen (kein Fehlalarm).
    for (const dev of ['/dev/null', '/dev/zero', '/dev/urandom', '/dev/stdout', '/dev/fd/1']) {
      expectRule(bash(`echo x > ${dev}`), 'block-write-outside-workspace', false);
    }
  });

  it('normalisiertes Redirect-Ziel bricht aus dem Workspace aus', () => {
    // Ohne Normalisierung sähe die Policy ein „relatives" Ziel im Workspace,
    // während bash auf den absoluten Pfad schreibt → stiller ALLOW.
    expectRule(bash('echo x >\\/etc/passwd'), 'block-write-outside-workspace', true);
    expectRule(bash("echo x >''/etc/passwd"), 'block-write-outside-workspace', true);
    expectRule(bash('echo x >""/etc/passwd'), 'block-write-outside-workspace', true);
  });

  it('dd of=<pfad> außerhalb Workspace ist ein Schreibziel', () => {
    expectRule(bash('dd of=/etc/passwd if=/dev/zero'), 'block-write-outside-workspace', true);
    expectRule(bash('dd of=/etc/cron.d/x'), 'block-write-outside-workspace', true);
    // dd innerhalb des Workspace bleibt erlaubt.
    expectRule(bash('dd of=./local.img if=/dev/zero'), 'block-write-outside-workspace', false);
  });

  it('>&datei bricht aus dem Workspace aus, auch re-basiert nach cd', () => {
    // `>&/etc/passwd` = `>/etc/passwd 2>&1` → absoluter Ausbruch.
    expectRule(bash('echo secret >&/etc/passwd'), 'block-write-outside-workspace', true);
    expectRule(bash('echo x >& /etc/hosts'), 'block-write-outside-workspace', true);
    // Relatives >&-Ziel nach cd /etc bezieht sich auf /etc/passwd (Ausbruch).
    expectRule(bash('cd /etc && echo x >& passwd'), 'block-write-outside-workspace', true);
    // fd-Duplikation ist kein Datei-Schreibziel → kein Fehlalarm.
    expectRule(bash('echo x 2>&1 > out.txt'), 'block-write-outside-workspace', false);
  });
});

describe('transparente Kommando-Runner', () => {
  it('weitere Runner verschleiern das effektive Programm NICHT (→ block)', () => {
    for (const cmd of [
      'taskset -c 0 rm -rf /',
      'taskset 0x1 rm -rf /',
      'numactl --cpubind=0 rm -rf /',
      'numactl -- rm -rf /',
      'setarch x86_64 rm -rf /',
      'chrt 1 rm -rf /',
      'chrt -f 99 rm -rf /',
      'eatmydata rm -rf /',
      'catchsegv rm -rf /',
      'firejail rm -rf /',
      'torify rm -rf /',
      'strace rm -rf /',
      'ltrace rm -rf /',
      'valgrind rm -rf /',
      'gdb --args rm -rf /',
    ]) {
      expectRule(bash(cmd), 'block-rm-rf-root', true);
    }
  });

  it('Nicht-Regression: vollständig aufgelöste legitime Runner bleiben allow', () => {
    for (const cmd of [
      'taskset -c 0 npm test',
      'strace -o log npm test',
      'ltrace -o out ls -la',
      'numactl --cpubind=0 npm test',
      'setarch x86_64 npm test',
      'chrt 1 npm run build',
    ]) {
      expect(evaluate(bash(cmd)).aktion, cmd).toBe('allow');
    }
  });
});

// ---------------------------------------------------------------------------
// ASK-Regeln
// ---------------------------------------------------------------------------

describe('ask-git-push / force', () => {
  it('positiv/negativ', () => {
    expectRule(bash('git push origin main'), 'ask-git-push', true);
    expectRule(bash('git push --force'), 'ask-git-force-push', true);
    expectRule(bash('git push -f origin main'), 'ask-git-force-push', true);
    expectRule(bash('git push -uf origin main'), 'ask-git-force-push', true);
    expectRule(bash('git push --force-with-lease=main origin main'), 'ask-git-force-push', true);
    expectRule(bash('git push origin +main'), 'ask-git-force-push', true);
    expectRule(bash('git status'), 'ask-git-push', false);
    expectRule(bash('git push origin main'), 'ask-git-force-push', false);
  });
});

describe('ask-git-reset-hard / clean / checkout / stash', () => {
  it('positiv', () => {
    expectRule(bash('git reset --hard HEAD~1'), 'ask-git-reset-hard', true);
    expectRule(bash('git clean -fdx'), 'ask-git-clean', true);
    expectRule(bash('git checkout -- .'), 'ask-git-checkout-dot', true);
    expectRule(bash('git stash clear'), 'ask-git-stash-clear', true);
  });
  it('negativ', () => {
    expectRule(bash('git reset HEAD'), 'ask-git-reset-hard', false);
    expectRule(bash('git clean -n'), 'ask-git-clean', false);
    expectRule(bash('git checkout main'), 'ask-git-checkout-dot', false);
    expectRule(bash('git stash list'), 'ask-git-stash-clear', false);
  });
});

describe('Git: Änderungen an Dateien verwerfen', () => {
  it.each([
    'git checkout .',
    'git checkout -- src/a.ts',
    'git checkout HEAD~1 -- src/a.ts',
    'git checkout -f main',
    'git -C paket checkout -- a.ts',
    'git restore src/a.ts',
    'git restore .',
    'git restore --staged --worktree a.ts',
    'git restore -SW a.ts',
    'git switch -f main',
    'git switch --discard-changes main',
  ])('%s', (command) => expectRule(bash(command), 'ask-git-checkout-dot', true));

  it.each([
    'git checkout main',
    'git checkout -b neu',
    'git switch main',
    'git switch -c neu',
    'git restore --staged a.ts',
    'git restore -S a.ts',
    'git diff -- a.ts',
  ])('nicht bei: %s', (command) => expectRule(bash(command), 'ask-git-checkout-dot', false));
});

describe('ask-git-delete-commits', () => {
  it.each([
    'git branch -D alt',
    'git branch -d -f alt',
    'git branch --delete --force alt',
    'git worktree remove --force ../alt',
    'git reflog expire --expire=now --all',
    'git gc --prune=now',
    'git update-ref -d refs/heads/alt',
    "git filter-branch --tree-filter 'rm x' HEAD",
    'git filter-repo --path x --invert-paths',
  ])('%s', (command) => expectRule(bash(command), 'ask-git-delete-commits', true));

  it.each([
    'git branch -d gemergt',
    'git branch --list',
    'git worktree remove ../alt',
    'git worktree list',
    'git reflog',
    'git gc',
    'git update-ref refs/heads/a HEAD',
  ])('nicht bei: %s', (command) => expectRule(bash(command), 'ask-git-delete-commits', false));
});

describe('Schreibziele außerhalb des Projekts', () => {
  const RAUS = 'block-write-outside-workspace';

  it.each([
    'D=/srv/daten; echo x > $D/a.txt',
    'for f in /srv/a /srv/b; do echo x > "$f"; done',
    'cd /srv && echo x > a.txt',
    'env -C /srv tee a.txt',
    "sed -i 's/a/b/' /srv/a.txt",
    "sed -i '' '/foo/d' /srv/a.txt",
    "perl -0pi -e 's/a/b/' /srv/a.txt",
    'cp -t /srv a.txt',
    'cp --target-directory=/srv a.txt',
    'install -d /srv/neu',
    'install -m 755 a /usr/local/bin/a',
    'ln -s ./a /srv/a',
    'ln -sf ./a ~/.local/bin/a',
    'tar xzf a.tgz -C /srv',
    'tar -C /srv -xzf a.tgz',
    'tar -xf a.tar --directory=/srv',
    'cd /srv && tar xf ~/a.tar',
    'tar czf /srv/a.tgz .',
    'tar -c -f /srv/a.tar .',
    'zip -r /srv/a.zip .',
    'unzip a.zip -d /srv',
    'cd /srv && unzip a.zip',
    'mkdir -p /srv/neu',
    'touch /srv/a',
    'truncate -s 0 /srv/a',
    'chmod +x /srv/a',
    'xattr -d com.apple.quarantine /srv/a.app',
    'sort -o /srv/a a',
    'curl -sSLo /srv/a https://example.com/a',
    'curl --output /srv/a https://example.com/a',
    'cd /srv && curl -O https://example.com/a',
    'cd /srv && curl --output a https://example.com/a',
    'cd /srv && curl -o a https://example.com/a',
    'wget -P /srv https://example.com/a',
    'rsync -a ./ /srv/kopie/',
    'npx esbuild a.ts --outfile=/srv/a.js',
    'npx tsc --outDir /srv/dist',
    'node bau.mjs --output /srv/a',
    'openssl enc -in a -out /srv/a',
    'pnpm exec cp a /srv/a',
    "apply_patch <<'E'\n*** Begin Patch\n*** Update File: /srv/a.ts\n*** End Patch\nE",
  ])('%s', (command) => expectRule(bash(command), RAUS, true));

  it.each([
    "sed -i '' '/foo/d' src/a.txt",
    "sed -n '/a/p' /srv/a.txt",
    "perl -ne 'print if /a/' /srv/a.txt",
    "perl -e 'exec @ARGV' /srv/programm -info",
    'cp /srv/a.txt .',
    'tar xzf /srv/a.tgz',
    'tar tzf /srv/a.tgz',
    'tar czf - /srv/daten',
    'cd /srv && tar czf - daten',
    'unzip -l /srv/a.zip',
    'cd /srv && unzip -p a.zip b.txt',
    'xattr -l /srv/a.app',
    'curl -o /dev/null https://example.com',
    'cd /srv && wget -qO - https://example.com',
    'scp a.txt rechner:/srv/a.txt',
    'cd /srv && scp a.txt nutzer@rechner:/a.txt',
    'aws s3 ls --output json',
    'cd /srv && gh pr list --output json',
    'cd /srv && ssh -o BatchMode=yes rechner',
    'git -C ../anderes checkout main',
    'mkdir -p src/neu',
    'mkdir -p "$PWD/src/neu"',
    'echo x > "$UNBEKANNT/a"',
  ])('nicht bei: %s', (command) => expectRule(bash(command), RAUS, false));

  it.each(['/tmp/a', '/private/tmp/claude-501/a', '/var/folders/xy/T/a', '/private/var/tmp/a'])(
    'Zwischendateien in %s sind weder Ausbruch noch Produktion',
    (pfad) => {
      for (const eingabe of [bash(`echo x > ${pfad}`), write([pfad])]) {
        expect(evaluate(eingabe).aktion).toBe('allow');
      }
    },
  );

  it('Löschen im Temp-Ordner und ähnlich klingende Ordner bleiben erfasst', () => {
    expectRule(bash('rm -rf /tmp/fremd'), 'block-destructive-mass-delete', true);
    expectRule(bash('echo x > /tmpfremd/a'), RAUS, true);
    expectRule(bash('echo x > /tmp/../etc/passwd'), RAUS, true);
    expectRule(bash('cp .env /tmp/a.env'), 'ask-sensitive-file-write', true);
  });

  it('eigene Pfadregeln sehen auch Ziele hinter Variablen und cd', () => {
    const { rules } = resolvePolicy({
      rules: [{ id: 'eigene-bilanz', aktion: 'ask', match: { path_regex: '^/srv/bilanz' } }],
    });
    const treffer = (command: string): string[] => ids(bash(command), { rules });
    expect(treffer('D=/srv/bilanz; echo x > $D/a')).toContain('eigene-bilanz');
    expect(treffer('cd /srv/bilanz && touch a')).toContain('eigene-bilanz');
    expect(treffer('touch bilanz/a')).not.toContain('eigene-bilanz');
  });
});

describe('ask-network-command', () => {
  it('positiv/negativ', () => {
    expectRule(bash('curl https://example.com'), 'ask-network-command', true);
    expectRule(bash('wget https://example.com/x'), 'ask-network-command', true);
    expectRule(bash('ssh user@host'), 'ask-network-command', true);
    expectRule(bash('rsync -a a/ b/'), 'ask-network-command', true);
    expectRule(bash('echo curl'), 'ask-network-command', false); // curl nur als Argument
    expectRule(bash('npm run build'), 'ask-network-command', false);
  });
});

describe('ask-sensitive-file-write', () => {
  it('positiv', () => {
    expectRule(write(['.env']), 'ask-sensitive-file-write', true);
    expectRule(write(['config/server.pem']), 'ask-sensitive-file-write', true);
    expectRule(write(['secrets/api.key']), 'ask-sensitive-file-write', true);
    expectRule(write(['deploy/id_rsa']), 'ask-sensitive-file-write', true);
    expectRule(write(['.npmrc']), 'ask-sensitive-file-write', true);
    expectRule(bash('echo TOKEN=x > .env.local'), 'ask-sensitive-file-write', true);
  });
  it('negativ', () => {
    expectRule(write(['src/index.ts']), 'ask-sensitive-file-write', false);
    expectRule(write(['README.md']), 'ask-sensitive-file-write', false);
  });
});

describe('ask-db-migration', () => {
  it('positiv', () => {
    expectRule(bash('npx prisma migrate dev'), 'ask-db-migration', true);
    expectRule(bash('drizzle-kit push'), 'ask-db-migration', true);
    expectRule(bash('psql mydb -c "DROP TABLE users"'), 'ask-db-migration', true);
    expectRule(bash('mysql -e "TRUNCATE TABLE logs"'), 'ask-db-migration', true);
    // reine Text-Heuristik (DELETE FROM ohne WHERE), ohne psql/mysql-CLI:
    expectRule(bash('node seed.js "DELETE FROM users"'), 'ask-db-migration', true);
  });
  it('negativ', () => {
    expectRule(bash('npx prisma generate'), 'ask-db-migration', false);
    // DELETE mit WHERE ist keine Massenlöschung → keine Text-Heuristik-Auslösung:
    expectRule(bash('node seed.js "DELETE FROM users WHERE id=1"'), 'ask-db-migration', false);
    expectRule(bash('npm run build'), 'ask-db-migration', false);
  });
});

describe('ask-production-path', () => {
  it('positiv: Systempfad-Ziel oder Prod-Host', () => {
    expectRule(bash('echo x > /var/log/app.log'), 'ask-production-path', true);
    expectRule(bash('rsync -a ./ deploy@prod-web-01:/srv/app'), 'ask-production-path', true);
  });
  it('positiv: dd of=<produktionspfad>', () => {
    expectRule(bash('dd of=/etc/passwd if=/dev/zero'), 'ask-production-path', true);
    expectRule(bash('dd of=/etc/cron.d/x'), 'ask-production-path', true);
  });
  it('negativ', () => {
    expectRule(bash('rsync -a ./ ./backup'), 'ask-production-path', false);
    expectRule(write(['src/config.ts']), 'ask-production-path', false);
  });
});

// ---------------------------------------------------------------------------
// FLAG-Regeln
// ---------------------------------------------------------------------------

describe('flag-sensitive-code-area', () => {
  it('positiv/negativ', () => {
    expectRule(write(['src/auth/login.ts']), 'flag-sensitive-code-area', true);
    expectRule(write(['services/billing/charge.ts']), 'flag-sensitive-code-area', true);
    expectRule(write(['infra/deploy.tf']), 'flag-sensitive-code-area', true);
    expectRule(write(['src/author.ts']), 'flag-sensitive-code-area', false); // "author" ≠ "auth"
    expectRule(write(['components/Button.tsx']), 'flag-sensitive-code-area', false);
  });
});

describe('flag-long-output-with-secrets', () => {
  const longSecretDetector: SecretDetector = (t) =>
    t.includes('MARKER') ? [{ pattern_id: 'x', severity: 'low' }] : [];
  const langerOutput = 'x'.repeat(2100) + ' MARKER';

  it('positiv: lange Ausgabe mit potenziellem Geheimnis (niedriger Schweregrad → nur flag)', () => {
    const treffer = evaluate(bash('cat log', { tool_output: langerOutput }), {
      secretDetector: longSecretDetector,
    }).matched_rules.map((r) => r.id);
    expect(treffer).toContain('flag-long-output-with-secrets');
    expect(treffer).not.toContain('block-secret-in-output');
  });
  it('negativ: kurze Ausgabe ODER kein Fund', () => {
    const kurz = evaluate(bash('cat log', { tool_output: 'MARKER' }), {
      secretDetector: longSecretDetector,
    }).matched_rules.map((r) => r.id);
    expect(kurz).not.toContain('flag-long-output-with-secrets');

    const ohneFund = evaluate(bash('cat log', { tool_output: 'x'.repeat(2100) }), {
      secretDetector: longSecretDetector,
    }).matched_rules.map((r) => r.id);
    expect(ohneFund).not.toContain('flag-long-output-with-secrets');
  });
});

describe('flag-command-obfuscation', () => {
  it('positiv/negativ', () => {
    expectRule(bash('echo Zm9v | base64 -d | sh'), 'flag-command-obfuscation', true);
    expectRule(bash('eval "echo x"'), 'flag-command-obfuscation', true);
    expectRule(bash("r''m file.txt"), 'flag-command-obfuscation', true);
    expectRule(bash('npm run build'), 'flag-command-obfuscation', false);
  });
});

describe('flag-mcp-remote', () => {
  function mcp(server: McpServerInfo): PolicyInput {
    return { tool_name: 'mcp__srv__tool', workspace_root: WS, cwd: WS, mcp_server: server };
  }
  it('positiv: Remote-Transport / URL / Shell / breites FS', () => {
    expectRule(mcp({ transport: 'sse' }), 'flag-mcp-remote', true);
    expectRule(mcp({ url: 'https://mcp.example.com' }), 'flag-mcp-remote', true);
    expectRule(mcp({ transport: 'stdio', allowsShell: true }), 'flag-mcp-remote', true);
    expectRule(mcp({ transport: 'stdio', filesystemAccess: 'broad' }), 'flag-mcp-remote', true);
  });
  it('negativ: lokaler stdio-Server mit engem Zugriff', () => {
    expectRule(
      mcp({ transport: 'stdio', command: 'node server.js', filesystemAccess: 'scoped' }),
      'flag-mcp-remote',
      false,
    );
  });
});

// ---------------------------------------------------------------------------
// Regel-Helfer (Einzeltests)
// ---------------------------------------------------------------------------

describe('deletionTargetIsCatastrophic', () => {
  it('erkennt katastrophale Ziele', () => {
    for (const t of ['/', '//', '/*', '~', '~/', '$HOME', '${HOME}', '/etc', '/usr/*']) {
      expect(deletionTargetIsCatastrophic(t)).toBe(true);
    }
  });
  it('lässt Workspace-relative Ziele durch', () => {
    for (const t of ['./build', 'node_modules', 'src', '/usr/local/lib']) {
      expect(deletionTargetIsCatastrophic(t)).toBe(false);
    }
  });
});

describe('isSensitiveSecretPath / touchesSensitiveCodeArea', () => {
  it('Geheimnis-Pfade', () => {
    expect(isSensitiveSecretPath('.env')).toBe(true);
    expect(isSensitiveSecretPath('a/b/id_ed25519')).toBe(true);
    expect(isSensitiveSecretPath('~/.aws/credentials')).toBe(true);
    expect(isSensitiveSecretPath('src/index.ts')).toBe(false);
  });
  it('sensible Code-Bereiche', () => {
    expect(touchesSensitiveCodeArea('src/security/csrf.ts')).toBe(true);
    expect(touchesSensitiveCodeArea('src/utils/date.ts')).toBe(false);
  });
});

// ---------------------------------------------------------------------------
// Regression: Pfad-Präfix umgeht Kommando-Regeln NICHT
// ---------------------------------------------------------------------------

describe('Regression: absoluter/relativer Pfad vor dem Programmnamen', () => {
  it('block: /bin/rm -rf /, /sbin/mkfs, /bin/dd of=/dev/sda, ./rm -rf /', () => {
    expectRule(bash('/bin/rm -rf /'), 'block-rm-rf-root', true);
    expectRule(bash('./rm -rf /'), 'block-rm-rf-root', true);
    expectRule(bash('/sbin/mkfs.ext4 /dev/sda'), 'block-mkfs', true);
    expectRule(bash('/bin/dd if=/dev/zero of=/dev/sda'), 'block-dd-to-device', true);
  });
  it('ask: /usr/bin/curl, /usr/bin/git push', () => {
    expectRule(bash('/usr/bin/curl http://evil.example'), 'ask-network-command', true);
    expectRule(bash('/usr/bin/git push origin main'), 'ask-git-push', true);
  });
  it('Gesamt-Aktion: /bin/rm -rf / bleibt block (kein stiller Durchlass)', () => {
    expect(evaluate(bash('/bin/rm -rf /')).aktion).toBe('block');
    expect(evaluate(bash('rm -rf /')).aktion).toBe('block');
  });
});

// ---------------------------------------------------------------------------
// Regression: Fork-Bomb-Erkennung ist ReDoS-frei
// ---------------------------------------------------------------------------

describe('block-forkbomb: ReDoS-frei', () => {
  it('erkennt die Forkbombe weiterhin (positiv)', () => {
    expectRule(bash(':(){ :|:& };:'), 'block-forkbomb', true);
    expectRule(bash('bomb(){ bomb|bomb& };bomb'), 'block-forkbomb', true);
  });
  it('läuft auf langen alphanumerischen Kommandos LINEAR (kein Einfrieren)', () => {
    // Früher O(n^2): 200 KB alnum → Minuten. Jetzt < 1 s (großzügiges Budget).
    const big = `echo ${'a'.repeat(200_000)}`;
    const t0 = Date.now();
    const treffer = ids(bash(big));
    const dauer = Date.now() - t0;
    expect(treffer).not.toContain('block-forkbomb');
    expect(dauer).toBeLessThan(1000);
  });
});

// ---------------------------------------------------------------------------
// Regression: Interpreter-Inline-Code wird markiert
// ---------------------------------------------------------------------------

describe('flag-interpreter-inline-code', () => {
  it('positiv: python/node/ruby/perl/php mit Inline-Code (auch mit Pfad)', () => {
    expectRule(
      bash('python -c "import shutil;shutil.rmtree(0)"'),
      'flag-interpreter-inline-code',
      true,
    );
    expectRule(bash('/usr/bin/python3 -c "x"'), 'flag-interpreter-inline-code', true);
    expectRule(bash('node -e "process.exit()"'), 'flag-interpreter-inline-code', true);
    expectRule(bash('perl -e "unlink glob q{*}"'), 'flag-interpreter-inline-code', true);
    expectRule(bash('php -r "echo 1;"'), 'flag-interpreter-inline-code', true);
  });
  it('negativ: Interpreter ohne Inline-Code (Skript-Aufruf)', () => {
    expectRule(bash('python app.py'), 'flag-interpreter-inline-code', false);
    expectRule(bash('node server.js'), 'flag-interpreter-inline-code', false);
  });

  it('Sicherheitsnetz: sh/bash/zsh -c wird markiert', () => {
    // Auch dynamische/nicht-zerlegbare Inline-Strings dürfen nie still erlaubt
    // werden — mindestens flag greift zusätzlich zur rekursiven Analyse.
    expectRule(bash('bash -c "npm test"'), 'flag-interpreter-inline-code', true);
    expectRule(bash('sh -c "echo hi"'), 'flag-interpreter-inline-code', true);
    expectRule(bash('zsh -lc "echo hi"'), 'flag-interpreter-inline-code', true);
    expectRule(bash('bash -c "$CMD"'), 'flag-interpreter-inline-code', true);
    expectRule(bash('sudo bash -c "echo hi"'), 'flag-interpreter-inline-code', true);
  });
  it('negativ: Shell ohne Inline-Flag / -c als Skript-Argument', () => {
    expectRule(bash('bash script.sh'), 'flag-interpreter-inline-code', false);
    expectRule(bash('bash script.sh -c foo'), 'flag-interpreter-inline-code', false);
  });
});

// ---------------------------------------------------------------------------
// Regression: Fail-closed-Rückgrat (Wrapper/Konstrukte, die das
// effektive Kommando verstecken, dürfen keine block-Regel still umgehen)
// ---------------------------------------------------------------------------

describe('verstecktes effektives Kommando greift die Regeln nicht ab', () => {
  it('find -exec/-execdir: das exec-Kommando läuft durch ALLE Regeln', () => {
    expectRule(bash('find . -exec rm -rf /etc {} +'), 'block-rm-rf-root', true);
    expectRule(bash('find . -execdir rm -rf /etc ;'), 'block-rm-rf-root', true);
    expectRule(bash('find . -exec dd of=/dev/sda ;'), 'block-dd-to-device', true);
    expectRule(bash('find . -exec tee /etc/passwd ;'), 'block-write-outside-workspace', true);
    expectRule(bash('find src -exec unlink /etc/passwd ;'), 'ask-delete-outside-workspace', true);
    expectRule(bash("find . -exec sh -c 'rm -rf /' ;"), 'block-rm-rf-root', true);
    // Nicht-Regression: harmloses find im Workspace bleibt unauffällig.
    expectRule(bash("find . -name '*.tmp' -delete"), 'block-rm-rf-root', false);
    expectRule(bash("find . -name '*.tmp' -delete"), 'block-destructive-mass-delete', false);
  });

  it('env -S / --split-string: der Split-String greift die Regeln', () => {
    expectRule(bash("env -S 'rm -rf /'"), 'block-rm-rf-root', true);
    expectRule(bash("env --split-string='rm -rf /'"), 'block-rm-rf-root', true);
    expectRule(bash("sudo env -S 'rm -rf /'"), 'block-rm-rf-root', true);
    // dynamischer Split-String → fail-closed ask.
    expectRule(bash('env -S'), 'ask-command-analysis-truncated', true);
  });

  it('neue Wrapper busybox/watch/flock/chroot verstecken das Programm nicht', () => {
    expectRule(bash('busybox rm -rf /'), 'block-rm-rf-root', true);
    expectRule(bash('busybox mkfs.ext4 /dev/sda'), 'block-mkfs', true);
    expectRule(bash('busybox sh -c "rm -rf /"'), 'block-rm-rf-root', true);
    expectRule(bash('flock /tmp/x rm -rf /'), 'block-rm-rf-root', true);
    expectRule(bash('chroot / rm -rf /'), 'block-rm-rf-root', true);
    expectRule(bash('watch rm -rf /'), 'block-rm-rf-root', true);
  });

  it('env -C/--chdir re-basiert relative Löschziele desselben Glieds', () => {
    expectRule(bash('env -C / rm -rf *'), 'block-rm-rf-root', true);
    expectRule(bash('env --chdir=/etc rm -rf *'), 'block-rm-rf-root', true);
    expectRule(bash('env -C /etc rm -rf *'), 'block-rm-rf-root', true);
    expectRule(bash('sudo env -C / rm -rf *'), 'block-rm-rf-root', true);
    // dynamisches chdir-Ziel → fail-closed ask (nie stiller ALLOW).
    expectRule(bash('env -C "$DIR" rm -rf *'), 'ask-command-analysis-truncated', true);
    // env -C in ein Workspace-INTERNES Verzeichnis bleibt harmlos.
    expectRule(bash('env -C src rm -rf build'), 'block-rm-rf-root', false);
    expectRule(bash('env -C src rm -rf build'), 'block-destructive-mass-delete', false);
    expectRule(bash('env -C src npm test'), 'ask-command-analysis-truncated', false);
  });

  it('neue Kommando-Runner/Wrapper verstecken das Programm nicht', () => {
    expectRule(bash('parallel rm -rf /'), 'block-rm-rf-root', true);
    expectRule(bash('su -c "rm -rf /"'), 'block-rm-rf-root', true);
    expectRule(bash('runuser -u root -- rm -rf /'), 'block-rm-rf-root', true);
    expectRule(bash('nsenter --target 1 rm -rf /'), 'block-rm-rf-root', true);
    expectRule(bash('unshare -m rm -rf /'), 'block-rm-rf-root', true);
    // Nicht-Regression: harmlose Nutzung bleibt unauffällig.
    expectRule(bash('parallel echo'), 'block-rm-rf-root', false);
    expectRule(bash('su - deploy'), 'block-rm-rf-root', false);
    expectRule(bash('su - deploy'), 'ask-command-analysis-truncated', false);
  });

  it('cd/pushd außerhalb Workspace re-basiert relative Löschziele', () => {
    expectRule(bash('cd / && rm -rf *'), 'block-rm-rf-root', true);
    expectRule(bash('cd /etc && rm -rf *'), 'block-rm-rf-root', true);
    expectRule(bash('cd /; rm -rf *'), 'block-rm-rf-root', true);
    expectRule(bash('pushd / && rm -rf *'), 'block-rm-rf-root', true);
    expectRule(bash('(cd / && rm -rf *)'), 'block-rm-rf-root', true);
    // cd INNERHALB des Workspace bleibt harmlos (kein Fehlalarm):
    expectRule(bash('cd src && rm -rf *'), 'block-rm-rf-root', false);
    expectRule(bash('cd src && rm -rf build'), 'block-destructive-mass-delete', false);
  });

  it('führender »--«-Options-Terminator hebelt cd/pushd-Re-Basierung NICHT aus', () => {
    expectRule(bash('cd -- / && rm -rf *'), 'block-rm-rf-root', true);
    expectRule(bash('cd -- /etc && rm -rf *'), 'block-rm-rf-root', true);
    expectRule(bash('pushd -- / && rm -rf *'), 'block-rm-rf-root', true);
    expectRule(bash('cd -- /; rm -rf *'), 'block-rm-rf-root', true);
    // rm-Ziel hinter »--« bleibt block (Fremd-/System-Ziel):
    expectRule(bash('rm -rf -- /etc'), 'block-rm-rf-root', true);
    // Nicht-Regression: »--« vor Workspace-internem cd-Ziel bleibt harmlos.
    expectRule(bash('cd -- src && rm -rf build'), 'block-rm-rf-root', false);
    expectRule(bash('cd -- src && rm -rf build'), 'block-destructive-mass-delete', false);
  });

  it('Rückgrat: nicht auflösbarer Wrapper → fail-closed ask, nie stiller ALLOW', () => {
    for (const cmd of ['sudo', 'chroot /', 'flock /tmp/x']) {
      expectRule(bash(cmd), 'ask-command-analysis-truncated', true);
    }
  });
});
