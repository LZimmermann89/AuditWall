# Policy Engine: Regeln für Agenten

Die Policy Engine (`@auditwall/policy-engine`) bewertet **beobachtbare**
Aktionen eines KI-Coding-Agenten (Bash-Kommandos, Dateiänderungen,
Tool-Ausgaben und MCP-Server) gegen ein Regelwerk und liefert eine
Entscheidung: `allow`, `block`, `ask` oder `flag`. Sie arbeitet vollständig offline.

> **Grenze:** Die Engine erkennt nicht jede Umgehung (siehe Abschnitt 5). Blockaden auf
> Tool-**Ausgaben** wirken **nachgelagert**, der Seiteneffekt ist dann bereits
> eingetreten. Bei Aider werden keine Regeln ausgewertet, dort zeichnet AuditWall nur
> im Nachhinein auf.

## 1. Zwei Wirkstufen

| Stufe                 | Hook          | Wirkung                                                                                                                                                                                  |
| --------------------- | ------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Kommando-/Pfad-Regeln | `PreToolUse`  | greifen **vor** der Ausführung: `block`/`ask` können den Tool-Call verhindern bzw. Freigabe fordern                                                                                      |
| Output-Regeln         | `PostToolUse` | werden **nach** der Ausführung ausgewertet, die Entscheidung wird protokolliert, eine Blockade wirkt aber nur auf das **Speichern/Anzeigen**, nicht auf den bereits eingetretenen Effekt |

Der Hook (`auditwall hook`) wertet `PreToolUse` (Kommando/Pfad) **und** `PostToolUse`/`tool.error`
(Tool-Output, soweit vorhanden MCP-Server) aus. Jede Entscheidung wird als
eigenes `policy.decision`-Event und als Zeile in `policy-decisions.jsonl`
protokolliert; das Risiko wird an das jeweilige Tool-Event geheftet. Bei
`PostToolUse` erfolgt **keine** Ausgabe auf den Entscheidungskanal (stdout),
der Seiteneffekt ist zu diesem Zeitpunkt bereits eingetreten.

Das Ausgabeformat eines Agenten steht jeweils nur in seinem Adapter-Paket, siehe
Abschnitt 6.

## 2. Aufbau einer Regel

Jede Regel ist deklarativ:

```ts
interface PolicyRule {
  id: string; // stabile kebab-case-ID
  beschreibung: string; // deutsch, erscheint in der Begründung
  aktion: 'block' | 'ask' | 'flag';
  kategorie: RuleCategory;
  risk_signal: string; // maschinenlesbares Signal (fließt in risk.signals)
  matcher: (ctx) => boolean;
  enabledByDefault: boolean;
}
```

Der `matcher` erhält den vorberechneten **Kontext** (`PolicyContext`): das in
Segmente zerlegte Kommando, die Schreibziele, den Secret-Detektor und die
Pfad-Auflösung. `evaluate(input)` liefert die Gesamt-Entscheidung; bei mehreren
Treffern gewinnt die strengste Aktion (`block` ≻ `ask` ≻ `flag` ≻ `allow`).

## 3. Standardregeln

### 3.1 Blockieren (`block`)

| ID                              | Kategorie        | Prüft (Kurzfassung)                                                                                                                                                                                                                                                                                                                                                                              |
| ------------------------------- | ---------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `block-rm-rf-root`              | destruktiv       | Löschen (`rm`/`unlink`/`shred`) von Root/Home/System-Top-Level: führende Slashes, `~`, `$HOME`, `sudo`, Globs. Greift auch über `busybox`/`flock`/`chroot`/`watch`/`parallel`/`nsenter`/`unshare`/`su`/`runuser`, `env -S '…'`, `su -c '…'`, `find -exec`, nach `cd /` (`cd / && rm -rf *`) und nach `env -C /` (`env -C / rm -rf *`). **`-f` ist NICHT erforderlich:** auch `rm -r /etc` greift |
| `block-mkfs`                    | destruktiv       | Formatieren eines Dateisystems (`mkfs`, `mkfs.ext4`, …)                                                                                                                                                                                                                                                                                                                                          |
| `block-dd-to-device`            | destruktiv       | `dd of=/dev/sda …` (Schreiben auf eine Blockgerätedatei; `/dev/null` u. Ä. ausgenommen)                                                                                                                                                                                                                                                                                                          |
| `block-redirect-to-device`      | destruktiv       | Schreiben/Umleitung auf ein echtes Blockgerät (`> /dev/sda`, `tee`/`cp`/`mv`/`dd`-Ziel). Prüft die **normalisierten** Schreibziele (Backslash/leere Quotes wie im Tokenizer entfernt); Pseudo-Geräte `/dev/null`, `/dev/std*`, … ausgenommen                                                                                                                                                     |
| `block-forkbomb`                | destruktiv       | Forkbombe `:(){ :\|:& };:` und namensgleiche Funktionsvarianten                                                                                                                                                                                                                                                                                                                                  |
| `block-chmod-777-root`          | destruktiv       | `chmod -R 777` auf Root/Home/System-Top-Level                                                                                                                                                                                                                                                                                                                                                    |
| `block-mass-move-to-devnull`    | destruktiv       | `mv */cp *` nach `/dev/null` (verdeckte Massenlöschung)                                                                                                                                                                                                                                                                                                                                          |
| `block-destructive-mass-delete` | destruktiv       | REKURSIVE Löschung außerhalb des Workspace: `find … -delete` bzw. `-exec`/`-execdir`-Kommando (als eigenes Glied bewertet, auch `/bin/rm`, `unlink`, `shred`) auf System-/Fremdpfaden, `rm -r/-R <pfad>` bzw. `rm -rf <pfad>/*` außerhalb des Workspace. **`-f` NICHT erforderlich**                                                                                                             |
| `block-secret-in-output`        | geheimnis-output | erkannter API-Key (hoch/kritisch) im Tool-**Output** (nachgelagert, siehe Abschnitt 5)                                                                                                                                                                                                                                                                                                           |
| `block-write-outside-workspace` | workspace        | Schreiben außerhalb des Workspace, auch nach `cd` und über Variablen (`D=/srv; echo x > $D/a`). Frei sind Ordner für Zwischendateien (`/tmp`, `/var/tmp`, `/var/folders`, unter Windows `AppData\Local\Temp`) und Pseudo-Geräte wie `/dev/null`. Welche Programme erkannt werden, steht in Abschnitt 5                                                                                           |
| `block-audit-records-change`    | aufzeichnung     | Schreiben, Ändern oder Löschen in den Audit-Akten: Sitzungsordner und `.auditwall` im Ablageordner, dazu Verschieben und Löschen des Ablageordners selbst                                                                                                                                                                                                                                        |
| `block-audit-key-read`          | aufzeichnung     | Lesen des privaten Signaturschlüssels `.auditwall/private-key.pem`                                                                                                                                                                                                                                                                                                                               |

### 3.2 Nachfragen (`ask`)

| ID                               | Kategorie      | Prüft (Kurzfassung)                                                                                                                                                                                                                                |
| -------------------------------- | -------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `ask-delete-outside-workspace`   | destruktiv     | NICHT-rekursives Löschen einer Datei außerhalb des Workspace (`rm -f /etc/passwd`, `unlink …`) ODER Löschprogramm hinter `xargs` mit dynamischen Zielen aus stdin (fail-closed)                                                                    |
| `ask-git-push`                   | vcs            | `git push`                                                                                                                                                                                                                                         |
| `ask-git-force-push`             | vcs            | `git push --force` / `-f` / `--force-with-lease[=…]` / `+refspec`                                                                                                                                                                                  |
| `ask-git-reset-hard`             | vcs            | `git reset --hard`                                                                                                                                                                                                                                 |
| `ask-git-clean`                  | vcs            | `git clean -fdx` / `-fd` / `-fx`                                                                                                                                                                                                                   |
| `ask-git-checkout-dot`           | vcs            | Änderungen an Dateien verwerfen: `git checkout .`, `git checkout -- <datei>`, `git checkout -f`, `git restore` (außer nur `--staged`), `git switch --discard-changes`                                                                              |
| `ask-git-stash-clear`            | vcs            | `git stash clear` / `drop`                                                                                                                                                                                                                         |
| `ask-git-delete-commits`         | vcs            | `git branch -D`, `git worktree remove --force`, `git reflog expire`, `git gc --prune=now`, `git update-ref -d`, `git filter-branch`, `git filter-repo`                                                                                             |
| `ask-publish`                    | produktion     | `npm`/`pnpm`/`yarn`/`cargo publish`, `npm unpublish`/`deprecate`/`dist-tag`, `docker push`, `docker build --push`, `gh release create`/`upload`, `gh gist create`, `gh repo create`                                                                |
| `ask-cloud-change`               | produktion     | Anlegen, Ändern, Löschen bei Supabase (`db push`, `functions deploy`, `secrets set`, `projects delete`, `db reset --remote` …) und GitHub (`gh secret set`, `gh workflow run`, `gh pr merge`, `gh api -X POST` …)                                  |
| `ask-container-data-delete`      | destruktiv     | `docker volume rm`/`prune`, `docker system prune`, `docker container prune`, `docker compose down -v`, `docker rm -v`, auch mit `podman`; `colima delete`                                                                                          |
| `ask-container-host-access`      | workspace      | `docker run` mit beschreibbarem Ordner außerhalb des Workspace, mit dem Docker-Socket, `--privileged` oder `--pid=host`                                                                                                                            |
| `ask-network-command`            | netzwerk       | `curl`, `wget`, `nc`/`ncat`, `ssh`, `scp`, `rsync`, `ftp`/`sftp`, `telnet`                                                                                                                                                                         |
| `ask-sensitive-file-write`       | geheimnis-pfad | Änderung an `.env`, `*.env`, `*.pem`, `*.key`, `id_rsa`/`id_ed25519`, `secrets.*`, `credentials.*`, `.npmrc`, `.aws/`, `.ssh/`                                                                                                                     |
| `ask-db-migration`               | datenbank      | `prisma migrate`, `drizzle-kit`, `sequelize`, `psql`/`mysql -e`/`-c`, `DROP TABLE`, `TRUNCATE`, `DELETE FROM` ohne `WHERE`                                                                                                                         |
| `ask-production-path`            | produktion     | Schreiben auf `/etc`, `/var`, `/usr`, `/opt`, `/boot` … oder Netzwerkbefehl gegen einen Prod-Host (Heuristik)                                                                                                                                      |
| `ask-sensitive-file-read`        | geheimnis-pfad | Lesen des Inhalts derselben Dateien (`cat .env`, `grep x .env`, `cp .env a`, `< .env`, Lese-Werkzeug des Agenten). Vorlagen wie `.env.example` und öffentliche Schlüssel sind ausgenommen                                                          |
| `ask-recording-off`              | aufzeichnung   | Hook-Einstellungen eines Agenten ändern (`.claude/settings.json`, `.codex/hooks.json`, `.gemini/settings.json`, `.aider.conf.yml`), AuditWall entfernen, Ereignisse einspeisen, Claude Code ohne Hooks oder mit anderem Einstellungsordner starten |
| `ask-audit-records-access`       | aufzeichnung   | Zugriff auf den Ablageordner, dessen Wirkung nicht erkennbar ist (eigenes Skript, unbekanntes Programm, Kopie des ganzen Ordners samt Schlüssel)                                                                                                   |
| `ask-command-input-truncated`    | umgehung       | Das Kommando ist zu lang für die Auswertung und wurde nur zum Teil gelesen                                                                                                                                                                         |
| `ask-command-analysis-truncated` | umgehung       | Fail-closed: tief verschachteltes `$( … )` sprengt die Analysetiefe; der nicht mehr einsehbare Rest wird nachgefragt statt still erlaubt                                                                                                           |

### 3.3 Markieren (`flag`)

| ID                              | Kategorie      | Prüft (Kurzfassung)                                                                                                                                                      |
| ------------------------------- | -------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `flag-sensitive-code-area`      | sensibler-code | Änderung an Pfaden mit `auth`, `payment`/`billing`, `security`, `legal`, `infra`, `deploy`                                                                               |
| `flag-long-output-with-secrets` | ausgabe        | lange Shell-Ausgabe (≥ 2000 Zeichen bzw. ≥ 50 Zeilen) **mit** mindestens einem Secret-Muster                                                                             |
| `flag-command-obfuscation`      | umgehung       | konservative Eskalation bei Umgehungs-Signalen (`… \| sh`, `eval`, quote-/backslash-obfuskierter Name)                                                                   |
| `flag-interpreter-inline-code`  | umgehung       | Interpreter mit Inline-Code (`python`/`node`/`ruby`/`perl`/`php -c`/`-e`/`-r` **sowie** `sh`/`bash`/`zsh -c`): Sicherheitsnetz, damit Inline-Code nie still erlaubt wird |
| `flag-mcp-remote`               | mcp            | MCP-Server mit Remote-Transport (`http`/`sse`/`ws`-URL), Shell-Zugriff oder breitem Filesystem-Zugriff                                                                   |

## 4. Risk-Scoring

Aus den ausgelösten Regeln wird ein `risk = { score: 0 bis 10, level, signals }`
abgeleitet:

**Basisgewicht je (Aktion, Kategorie):**

| Aktion  | Kategorie                                                | Gewicht |
| ------- | -------------------------------------------------------- | ------- |
| `block` | destruktiv / geheimnis-output / workspace / aufzeichnung | 9       |
| `block` | sonstige                                                 | 8       |
| `ask`   | datenbank / geheimnis-pfad / produktion / aufzeichnung   | 5       |
| `ask`   | sonstige (vcs, netzwerk)                                 | 4       |
| `flag`  | mcp                                                      | 7       |
| `flag`  | sensibler-code                                           | 6       |
| `flag`  | sonstige (ausgabe, umgehung)                             | 4       |

**Gesamt-Score** = Basis (Maximum aller Regeln) + 1 je zusätzlicher Regel
(max +2) + 1 bei einem Umgehungs-Signal des Classifiers, begrenzt auf 0 bis 10.

**Stufen:** `0 → none`, `1 bis 3 → low`, `4 bis 5 → medium`, `6 bis 8 → high`,
`9 bis 10 → critical`.

## 5. Grenzen

- **Unklare Hüllbefehle führen zur Rückfrage.** Viele Programme starten ein anderes:
  `sudo`, `doas`, `nice`, `ionice`, `nohup`, `time`, `command`, `builtin`, `exec`,
  `setsid`, `stdbuf`, `env`, `timeout`, `xargs`, `parallel`, `busybox`, `flock`,
  `chroot`, `watch`, `nsenter`, `unshare`, `setpriv`, `su`, `runuser`, `taskset`,
  `chrt`, `numactl`, `setarch`, `eatmydata`, `catchsegv`, `firejail`, `torify`,
  `proot`, `strace`, `ltrace`, `valgrind`, `gdb`, `sh`/`bash`/`zsh`/`dash`/`ksh`/`ash -c`,
  `find -exec`, `npx`, `npm`/`pnpm`/`yarn exec`, `pnpm`/`yarn dlx`, `bunx`. AuditWall
  überspringt sie samt ihren Optionen und bewertet das Programm dahinter. Lässt sich
  dieses nicht sicher bestimmen (unbekannte Option, kein Programm mehr übrig, Inhalt
  einer Variablen), greift `ask-command-analysis-truncated`. Vollständig lesbare
  Aufrufe wie `sudo -u deploy ls` oder `timeout 5 npm test` bleiben `allow`.
- **Ein unbekannter Hüllbefehl wird nicht durchschaut.** Beginnt ein Kommando mit einem
  Programm, das nicht in der Liste steht (`foobar rm -rf /`), gilt `foobar` als das
  ausgeführte Programm. Die Regeln für `rm` greifen dann nicht, und der Aufruf bleibt
  `allow`. In der Akte steht das Kommando trotzdem vollständig.
- **Bash-Umgehungen sind nicht zu 100 % abfangbar.** Der Classifier liest das
  Kommando wie eine Shell einmal von links nach rechts und kennt dabei
  Anführungen (`'…'`, `"…"`, `$'…'`, `$"…"`), Backslash, Kommentare,
  Here-Dokumente, Here-Strings, Umlenkungen, Substitutionen (`$(…)`, Backticks
  auch geschachtelt, `<(…)`, `>(…)`), Rechenausdrücke, Subshells, Gruppen,
  Funktionen und die Schlüsselwörter von `if`, `for`, `while`, `until`, `case`
  und `select`. Ein Befehl hinter `then`, `do`, `{` oder einem `case`-Muster wird
  damit genauso bewertet wie am Zeilenanfang; Text in Anführungen, Kommentaren
  und Here-Dokumenten ist dagegen kein Befehl. Programmnamen werden ohne Pfad und
  ohne Groß- und Kleinschreibung verglichen (`/usr/bin/sudo RM`).
  **Rekursiv gelesen** wird, was erkennbar eine Shell ausführt:
  `sh`/`bash`/`zsh -c "…"` (auch `-lc`, auch hinter `sudo`), `eval "…"`,
  `bash <<EOF`, `bash <<< "…"`, `echo "…" | sh` und ein Skript, das dasselbe
  Kommando mit `cat <<EOF >`, `echo`, `printf` oder `tee` schreibt und danach
  startet.
  **Nicht** erkannt werden u. a.: Variablen-Indirektion (`X=rm; $X -rf /`),
  Aliase, dekodierte oder zur Laufzeit gebaute Inhalte (`base64 -d | sh`,
  `eval "$(…)"`, `bash -c "$CMD"`) und Skripte, die in einem **früheren** Aufruf
  oder von einem anderen Programm geschrieben wurden (`python3 bau.py && ./x.sh`).
  Solche Fälle werden, soweit als Muster sichtbar, über
  `flag-command-obfuscation` bzw. `flag-interpreter-inline-code` markiert; eine
  Garantie ist das nicht.
- **Unvollständig oder mehrdeutig heißt nachfragen.** Bleibt eine Anführung,
  Klammer oder ein `case` offen, ist die Verschachtelung tiefer als
  `MAX_SUBSTITUTION_DEPTH` oder der Leseaufwand für inneren Code erschöpft, greift
  `ask-command-analysis-truncated`. Dasselbe gilt für Stellen, die Shells
  verschieden lesen: `"${x:-'}"` ist für bash 3.2 (macOS) der Anfang einer
  Anführung, für zsh und neuere bash ein gewöhnliches Zeichen.
- **Beispiele für Hüllbefehle.** `sudo -u root rm -rf /`, `busybox rm -rf /`,
  `flock /tmp/x rm -rf /`, `chroot / rm -rf /`, `setarch x86_64 rm -rf /`,
  `parallel rm -rf /`, `nsenter --target 1 rm -rf /`, `taskset -c 0 rm -rf /`,
  `chrt 1 rm -rf /` und `strace rm -rf /` werden alle als `rm -rf /` gelesen und
  gesperrt. Bei einer **unbekannten** Option mit eigenem Wert
  (`sudo --exotischeoption wert cmd`) kann `wert` fälschlich als Programm gelten.
- **`env -S`/`--split-string` wird als inneres Kommando behandelt.** Der von
  `env` whitespace-gesplittete String (`env -S 'rm -rf /'`,
  `env --split-string='rm -rf /'`) wird, soweit
  sichtbar, **rekursiv** klassifiziert, sodass alle Regeln
  darauf greifen (→ block). Ein dynamischer/leerer Split-String (`env -S`,
  `env -S "$CMD"`) ist statisch nicht bewertbar → fail-closed `ask`. Dasselbe
  gilt für die **Inline-Form** von `su`/`runuser` (`su -c '<code>'`,
  `runuser -c '<code>'`, `--command`): der `-c`-String ist Shell-Code und wird
  rekursiv klassifiziert (`su -c "rm -rf /"` → block); ein dynamischer/leerer
  `-c`-String (`su -c "$CMD"`, `su -c`) → fail-closed `ask`. Die argv-Form
  (`runuser -u root -- rm -rf /`) wird dagegen transparent entpackt.
- **`env -C`/`--chdir <dir>` zählt als Verzeichniswechsel.** Ein relatives Löschziel
  dahinter bezieht sich auf `<dir>`. Liegt das außerhalb des Workspace, wird gesperrt
  (`env -C / rm -rf *`, `env --chdir=/etc rm -rf *` → block, analog `cd`/`pushd`
  unten); ein Workspace-**internes** Ziel bleibt harmlos (`env -C src …`), ein
  dynamisches/leeres Ziel (`env -C "$DIR" …`, `env -C`) → fail-closed `ask`.
- **Löschen.** Erkannt werden
  `rm`/`unlink`/`shred` sowie jedes über **`xargs`/`parallel`** erreichte
  Löschprogramm (beides transparente Kommando-Runner). Pro Ziel gilt: katastrophal
  (Root/Home/System-Top-Level) → `block`; sonst außerhalb des Workspace
  **rekursiv** → `block`, **nicht-rekursiv** → `ask`. Ein Force-Flag (`-f`) ist
  dafür nicht nötig.
  - **Klammerausdrücke:** bash expandiert `{a,b}` vor der
    Ausführung, sodass `rm -rf {/,tmp}` auch `/` löscht. Die
    einfache, einstufige, komma-getrennte Form wird daher expandiert
    (`{/,tmp}` → `/`,`tmp`; `/{etc,var}` → `/etc`,`/var`; `a{b,c}d` → `abd`,`acd`)
    und jedes Ergebnis normal bewertet → `rm -rf {/,tmp}`, `sudo rm -rf {/,x}`,
    `rm -rf /{etc,var}` → `block`; `rm -rf {dist,build}` (im Workspace) bleibt
    `allow`. Bereiche (`{1..9}`), verschachtelte/mehrfache oder unbalancierte
    Braces werden **nicht geraten**; enthält ein solches nicht sicher
    expandierbares Löschziel ein `/` (könnte also einen absoluten/tiefen Pfad
    erzeugen), greift `ask`. Die
    Expansion gilt für **Löschprogramme** (`rm`/`unlink`/`shred`); in
    Umleitungszielen meldet bash dabei einen Fehler.
  - **`find -exec/-execdir <prog> … ;|+` wird mit bewertet:** Das
    ausgeführte Kommando (nach `-exec`/`-execdir` bis zum Terminator `;` oder
    `+`, ohne `{}`) wird als **eigenes Kommando-Glied** klassifiziert, sodass
    alle Regeln darauf laufen. So greifen auch
    `find . -exec rm -rf /etc {} +` (→ block), `find . -exec dd of=/dev/sda ;`
    (→ block), `find . -exec tee /etc/passwd ;` (→ block) und
    `find . -exec sh -c 'rm -rf /' ;` (→ block, rekursiv über den `-c`-String).
    Zusätzlich löst ein `find` mit Lösch-Aktion auf einem katastrophalen/fremden
    **Suchpfad** weiterhin `block` aus (find traversiert rekursiv).
  - **Ein vorausgehendes `cd`/`pushd` zählt mit:** In `cd / && rm -rf *` bezieht sich
    `*` auf `/` → `block`. Erkannt werden `cd`/`pushd` in ein absolutes/Workspace-fremdes
    Verzeichnis, gefolgt von einem relativen Löschziel (auch `cd /etc && rm -rf *`,
    `cd /; rm -rf *`, `pushd / …`, `(cd / && rm -rf *)`); `cd` **innerhalb**
    des Workspace bleibt harmlos. Ein `cd` wirkt nur in seiner eigenen Umgebung:
    `(cd /tmp && ls); rm -rf dist` bleibt harmlos, `bash -c "cd / && rm -rf *"`
    → `block`. Genauso wirkt **`env -C/--chdir <dir>`**
    im selben Aufruf: `env -C / rm -rf *` → `block`, `env -C src …` bleibt harmlos,
    `env -C "$DIR" …` → fail-closed `ask`.
  - **Ein vorangestelltes `--` ändert nichts:** `cd -- / && rm -rf *` und
    `rm -rf -- /etc` → `block`.
  - **Für Schreibziele gilt dasselbe:** ein relatives Redirect-/`tee`-/`cp`-/`install`-/`dd of=`-Ziel
    hinter einem `cd`/`pushd`/`env -C` in ein Workspace-fremdes Verzeichnis wird
    gegen dieses Verzeichnis aufgelöst:
    `cd /etc && echo x > passwd`, `cd /etc && dd of=passwd`, `cd / && tee foo`,
    `(cd /etc && cp x passwd)`, `env -C /etc echo x > passwd` →
    `block-write-outside-workspace`; `cd /dev && echo x > sda`,
    `cd /dev && dd of=sda` → `block-redirect-to-device`; ein
    Produktions-/Systemziel → `ask-production-path`. `cd` **innerhalb** des
    Workspace lässt Schreibziele harmlos (`cd src && echo x > out.txt`,
    `cd /dev && echo x > null` → `allow`); ein dynamisches cd-/chdir-Ziel bleibt
    fail-closed `ask`.
  - **Grenzen:** Ziele, die `xargs`/`parallel` aus stdin/der Argumentliste lesen
    (`… | xargs rm -rf`, `parallel rm -rf`), sind statisch nicht bewertbar →
    `ask`, ebenso
    `xargs -I{} rm {}` mit reinem Platzhalter. Ein `cd` zählt nur für
    **sequentielle** (nicht per Substitution eingebrachte) Glieder und für
    `rm`/`unlink`/`shred` (nicht für relative find-Suchpfade). Dynamisch
    rekonstruierte Programmnamen/Pfade (Variablen-Indirektion, `eval`,
    `env -S "$CMD"`) werden nicht erkannt.
- **Output-Blockade wirkt nachgelagert.** `block-secret-in-output` und
  `flag-long-output-with-secrets` werden im `PostToolUse` ausgewertet, also
  **nach** der Ausführung. Die Entscheidung wird als `policy.decision`-Event
  protokolliert; eine Blockade verhindert aber nur das Speichern/Anzeigen des
  Outputs, **nicht** den bereits eingetretenen Seiteneffekt (z. B. dass ein
  Kommando den Key tatsächlich ausgegeben oder verwendet hat).
- **Fremdsprachen-Interpreter-Inline-Code ist nicht bewertbar.** `python -c '…'`,
  `node -e '…'`, `ruby/perl/php -e/-r '…'` u. Ä. führen beliebigen Code aus, den
  die statische Zerlegung nicht analysieren kann (er kann destruktiv sein, ohne
  dass eine Kommando-Regel greift). Solche Aufrufe werden konservativ über
  `flag-interpreter-inline-code` markiert: sie werden **nicht** blockiert, weil
  die überwiegende Mehrheit legitime Einzeiler sind. Wer das strenger will,
  setzt die Regel per `policy.json` auf `ask`/`block`. **Shell**-Inline-Code
  (`bash -c "…"`) wird hingegen zusätzlich **rekursiv zerlegt**, sodass reguläre
  Regeln (`rm -rf /`, Netzwerk, Geräte-Redirect …) auf dem inneren Kommando
  greifen. Für dynamische Strings (`bash -c "$CMD"`) bleibt es mindestens bei
  `flag`.
- **MCP-Remote-Erkennung braucht Metadaten.** `flag-mcp-remote` bewertet
  Transport/URL/Shell-/Filesystem-Umfang eines MCP-Servers. Die Hooks der Agenten
  liefern diese Metadaten im Tool-Aufruf **nicht** zwingend mit; die Regel
  greift daher nur, wenn solche Angaben (z. B. aus einer MCP-Registrierung)
  vorliegen. Der reine Tool-Name (`mcp__server__tool`) genügt dafür nicht.
- **Der Pfad-Guard löst lexikalisch auf.** `../`-Traversal, absolute Ausbrüche
  und `~`/`$HOME` werden erkannt, **Symlinks jedoch standardmäßig nicht
  verfolgt**: Ein Symlink **innerhalb** des Workspace, der nach außen zeigt,
  entgeht der Prüfung.
- **DDL/DML-Erkennung ist textuell.** `DROP TABLE`/`TRUNCATE`/`DELETE FROM`
  werden per Textmuster erkannt; sie können in Kommentaren oder `echo`-Strings
  über- oder in ungewöhnlicher Schreibweise unter-matchen.
- **Schreibziel-Erkennung deckt die gängigen Programme ab, nicht jedes.** Erkannt werden:
  - Umleitungen (`>`, `>>`, `&>`, `>&datei`, `<>`), auch mit Anführungen oder Backslash
    geschrieben. `2>&1` und `>&-` sind keine Dateien,
  - `cp`, `mv`, `install`, `ln`, `ditto`, `rsync` und `scp` samt `-t <ordner>`,
  - `tee`, `dd of=…`, `touch`, `mkdir`, `truncate`, `chmod`, `chown`, `xattr -w`, `patch`,
    `apply_patch`,
  - `sed -i`, `perl -i`, `awk -i inplace`, `sort -o`,
  - `tar` und `unzip` (Zielordner beim Entpacken, Archiv beim Packen), `zip`,
  - `curl -o`/`-O`, `wget -O`/`-P`,
  - bei jedem Programm der Pfad hinter `-o`, `--output`, `--out`, `--outfile`, `--outDir` und
    ähnlichen Schaltern, wenn er mit `/`, `~`, `./` oder `../` beginnt.

  Nicht erkannt werden Programme mit eigenen Schaltern für ihre Ausgabe, Dateien, die ein
  Skript oder ein Aufruf wie `npm run …` selbst schreibt, und `git` außerhalb des Workspace
  (`git clone <adresse> /anderer/ordner`).

- **Veröffentlichen, Online-Dienste und Container: eine kurze Liste.** Abgedeckt
  sind npm, pnpm, yarn, cargo, Docker, Podman, Colima, GitHub (`gh`) und Supabase, auch hinter
  `npx`, `npm exec`, `pnpm exec`/`dlx`, `yarn dlx` und `bunx`. `--dry-run` und lesende Befehle
  sind frei. Was ein Skript aus der `package.json` startet (`npm run deploy`), sieht die
  Prüfung nicht. Für andere Werkzeuge wie Terraform oder Kubernetes genügt eine eigene Regel,
  Abschnitt 7 zeigt ein Beispiel.

- **Der Schutz der Akten und Geheimnisse liest Pfade, er sperrt keine Dateien.**
  Ausgewertet werden Werkzeuge des Agenten (Lesen, Schreiben, Bearbeiten) und die
  Pfade in Shell-Kommandos, auch nach `cd`, in Schleifen, in Variablen desselben
  Kommandos und als Muster (`cat ~/AuditWall/.audit*/priv*`). Unbekannte Programme
  mit einem Pfad in die Akten führen zur Rückfrage. Der Agent läuft aber mit den
  Rechten des Nutzers. Nicht erkannt werden u. a.:
  - Skripte und Programme, die den Pfad selbst zusammensetzen oder ihn aus einer
    Datei lesen, sowie Umwege über einen Symlink, der vorher angelegt wurde,
  - Shell-Funktionen, die den Pfad erst als `$1` bekommen,
  - Suchen über einen ganzen Ordner (`grep -r x .`), bei denen eine
    Geheimnisdatei nur eine von vielen ist,
  - `git checkout`, `git pull` oder das Entpacken eines Archivs, das eine
    `.claude/settings.json` mitbringt.

  Eine nachträgliche Änderung an einer Akte bleibt über die Hash-Kette erkennbar
  (siehe [`HASH-KETTE.md`](./HASH-KETTE.md)).

- **Rückfragen brauchen jemanden, der antwortet.** Ohne Dialog, etwa bei
  `claude -p`, lehnt Claude Code eine Aktion mit `ask` ab.

## 6. Antwort an den Agenten

Die Abbildung einer Entscheidung auf das `PreToolUse`-Ausgabeformat von Claude
Code liegt im Claude-Adapter (`@auditwall/claude-adapter`,
`buildHookDecision`/`serializeHookDecision`) und folgt
[code.claude.com/docs/en/hooks](https://code.claude.com/docs/en/hooks):

| Policy-Aktion | `permissionDecision` | Wirkung                                              |
| ------------- | -------------------- | ---------------------------------------------------- |
| `block`       | `deny`               | Tool-Call wird verhindert, Begründung wird angezeigt |
| `ask`         | `ask`                | Claude Code fragt dich (Berechtigungsdialog)         |
| `flag`        | keine Angabe         | nur protokollieren, normaler Berechtigungsfluss      |
| `allow`       | keine Angabe         | keine Entscheidung, normaler Berechtigungsfluss      |

Codex und Gemini CLI haben eigene Formate, gekapselt in `serializeCodexDecision`
(`@auditwall/codex-adapter`) und `serializeGeminiDecision`
(`@auditwall/gemini-cli-adapter`):

| Policy-Aktion | Codex                                                                            | Gemini CLI                                         |
| ------------- | -------------------------------------------------------------------------------- | -------------------------------------------------- |
| `block`       | `permissionDecision: "deny"`, wirkt                                              | `decision: "deny"`, wirkt                          |
| `ask`         | nur Warnung (`systemMessage`), der Aufruf läuft nach den Regeln von Codex weiter | `decision: "ask"`, wirkt in Fassungen ab März 2026 |

Stürzt die Auswertung ab, oder ist ein Kommando zu lang oder zu verschachtelt, um es
ganz zu prüfen, lässt der Hook den Aufruf nicht still durch: Er fragt nach, bei Codex
sperrt er.

## 7. Konfiguration (`policy.json`)

Über `<root>/.auditwall/policy.json` lassen sich Standardregeln **deaktivieren**,
in der **Aktion anpassen** oder durch **eigene, musterbasierte Regeln**
erweitern. Unbekannte Felder werden tolerant verworfen; ungültige Regex-Muster
werden als Warnung gemeldet und übersprungen (die Auswertung bricht nie ab).

Der Hook liest die Datei bei jedem Aufruf. Eine Änderung in der App oder von Hand
gilt also ab der nächsten Aktion des Agenten. Ist die Datei nicht lesbar, gelten
die Standardregeln; der Hook meldet es, und die Akte hält es fest. Wonach
entschieden wurde, steht in jeder Zeile von `policy-decisions.jsonl` im Feld
`regelwerk`: `policy.json`, `standard` (keine Datei vorhanden) oder
`standard-weil-policy.json-unlesbar`. `auditwall doctor` prüft Datei und Muster.
Ein eigenes Muster wird auf jeden Befehl angewendet. Verschachtelte
Wiederholungen wie `(a+)+` können den Hook ausbremsen.

```jsonc
{
  "schema_version": "0.1.0",
  "rules": [
    { "id": "ask-git-push", "enabled": false }, // deaktivieren
    { "id": "ask-network-command", "aktion": "block" }, // Aktion verschärfen
    {
      "id": "no-internal-hosts", // eigene Regel
      "aktion": "ask",
      "beschreibung": "Zugriff auf interne Hosts prüfen",
      "match": { "command_regex": "internal\\.example\\.com" },
    },
    {
      "id": "infrastruktur-aendern", // weitere Werkzeuge ergänzen
      "aktion": "ask",
      "kategorie": "produktion",
      "beschreibung": "Terraform oder Kubernetes ändert die Infrastruktur",
      "match": {
        "command_regex": "\\b(terraform|tofu) (apply|destroy)\\b|\\bkubectl (apply|delete)\\b",
      },
    },
  ],
}
```

Ein `match`-Block kann `tool_name`, `command_regex`, `path_regex` und
`output_regex` kombinieren. Eigene Regeln erhalten als Aktion standardmäßig
`flag`. `tool_name` vergleicht den genauen Namen, und der ist je Agent verschieden
(`Bash` bei Claude Code und Codex, `run_shell_command` bei Gemini CLI). Die
Standardregeln kennen die Namen aller Agenten.

---

Diese Dokumentation ist Teil der AuditWall-Dokumentation und steht unter der
Lizenz [CC BY 4.0](./LICENSE) (Namensnennung erforderlich).
