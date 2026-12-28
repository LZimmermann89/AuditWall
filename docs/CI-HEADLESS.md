# Headless-/CI-Recording: AuditWall ohne GUI betreiben

AuditWall braucht **keine** Desktop-App, um aufzuzeichnen. Der eigentliche
Rekorder ist ein reiner `node`-Prozess, der ein Agenten-Event als JSON über
**stdin** entgegennimmt, es normalisiert, die Policy prüft und append-only in die
Audit-Wurzel schreibt, komplett lokal, ohne Fenster, ohne offenen Port, ohne
Telemetrie. Damit lässt sich die Aufzeichnung genauso in einer **CI-Pipeline**
oder auf einem **headless Server** betreiben wie auf dem Entwickler-Laptop.

Dieses Dokument zeigt, wie das geht, und verweist auf das mitgelieferte
Skript, das diesen Ablauf durchspielt und mit `verify` prüft.

## Die Grenzen zuerst

- **Was ohne Oberfläche funktioniert:** Das Aufzeichnen (Hook liest stdin,
  schreibt in `AUDITWALL_HOME`), die **Policy-Durchsetzung** über die
  stdout-Entscheidung (z. B. `deny` bei `rm -rf /`) und die **Prüfung**
  (`verify`) laufen ausschließlich mit Node-Bordmitteln: **kein Electron, keine
  GUI-Abhängigkeit** auf diesem Pfad.
- **Was entfällt:** Die Desktop-App (`AuditWall.app`, Electron) ist nur
  eine **Anzeige-/Bedienoberfläche** über denselben Belegen. In CI gibt es kein
  Fenster und keinen „Freigabe“-Klick, eine `ask`-Entscheidung kann niemand
  bestätigen. Was der Agent dann tut, hängt von ihm und seinen Einstellungen ab. Wer
  in der Pipeline sicher sperren will, stellt die Regel in `policy.json` auf `block`.
- **AuditWall nimmt den Agenten nicht vom Netz.** Es zeichnet dessen
  beobachtbare Handlungen auf; die Cloud-Verbindung des Agenten selbst bleibt
  unberührt (siehe [`KI-TRANSPARENZ.md`](./KI-TRANSPARENZ.md),
  [`THREAT-MODEL.md`](./THREAT-MODEL.md)).

## Die zwei Bausteine

### 1. Das Hook-Kommando (schreibt)

Es gibt zwei gleichwertige Einstiegspunkte. Beide lesen das Event von stdin und
schreiben in die Audit-Wurzel:

| Variante      | Kommando                                                     | Einsatz                                                                                                                                                 |
| ------------- | ------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **CLI**       | `auditwall hook` (bzw. `node packages/cli/dist/bin.js hook`) | wenn die CLI installiert ist. Der Standard, den `auditwall install claude` einträgt. Braucht `auditwall` im Suchpfad (`npm install -g ./packages/cli`). |
| **Repo-Hook** | `node /abs/pfad/hooks/auditwall-hook.mjs`                    | dünner Wrapper, der die CLI relativ lädt; nützlich ohne globale Installation.                                                                           |

Beide sind **fail-open**: Kann nicht geladen/protokolliert werden, wird der
Fehler auf stderr gemeldet und der Prozess endet mit Exit 0 **ohne** Blockade,
der Agent läuft weiter. stdout ist ausschließlich der
Entscheidungskanal an den Agenten (`deny`/`ask`).

Für Codex gilt derselbe Einstieg mit `--codex` (`auditwall hook --codex`), für Gemini
CLI mit `--gemini`. Codex führt Hooks auch in der CI erst aus, wenn ihnen vertraut
wurde. Prüfe deshalb nach dem ersten Lauf mit `auditwall sessions`, ob eine Akte
entstanden ist.

### 2. `AUDITWALL_HOME` (wohin geschrieben wird)

Die Audit-Wurzel ist standardmäßig `~/AuditWall`. In CI setzt man sie über die
Umgebungsvariable **`AUDITWALL_HOME`** auf einen Ordner im
Workspace, z. B. `$GITHUB_WORKSPACE/.auditwall-home`. Dann liegen alle Belege
an einer bekannten Stelle und lassen sich als Artefakt einsammeln:

```bash
export AUDITWALL_HOME="$PWD/.auditwall-home"
```

Beim ersten Event legt AuditWall unter `$AUDITWALL_HOME/.auditwall/`
automatisch `config.json`, `policy.json` und ein **Ed25519-Schlüsselpaar** an
(kein Setup nötig). Sessions landen unter
`$AUDITWALL_HOME/<workspace>/sessions/<datum>/…`.

> Hinweis zum Signieren: In CI erzeugt jeder frische `AUDITWALL_HOME` ein neues
> Schlüsselpaar. Für **reproduzierbar signierte** Audit-Packs sollte der
> CI-Runner ein persistentes, geschütztes Schlüsselpaar bereitstellen
> (Secret-Store) statt bei jedem Lauf ein neues zu generieren.

## Ein Event von Hand aufzeichnen (headless)

Ein Claude-Hook-Event ist schlicht JSON auf stdin. Minimalbeispiel:

```bash
export AUDITWALL_HOME="$PWD/.auditwall-home"

echo '{"session_id":"ci-demo-1","hook_event_name":"SessionStart","model":"claude-opus-4","cwd":"'"$PWD"'"}' \
  | node packages/cli/dist/bin.js hook

echo '{"session_id":"ci-demo-1","hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"rm -rf /"},"cwd":"'"$PWD"'"}' \
  | node packages/cli/dist/bin.js hook
# → stdout enthält die deny-Entscheidung (permissionDecision: "deny", block-rm-rf-root)

echo '{"session_id":"ci-demo-1","hook_event_name":"SessionEnd","cwd":"'"$PWD"'"}' \
  | node packages/cli/dist/bin.js hook

node packages/cli/dist/bin.js verify ci-demo-1
# → "Ergebnis: GÜLTIG", Exit 0
```

Alle Events mit **derselben `session_id`** werden zu **einer** Session
zusammengeführt. `SessionEnd` finalisiert die Session (schreibt die
Manifest-Datei-Hashes, die `verify` mitprüft). Ein späteres `SessionStart` mit
derselben `session_id` legt eine Folgeakte an; `verify <session_id>` prüft dann die
jüngste Akte und alle früheren.

## `verify` als Pipeline-Schritt

Nach dem Lauf prüft ein einziger Aufruf die Integrität der Akte:

```bash
node packages/cli/dist/bin.js verify <session_id>   # Exit 0 = gültig
```

Exit-Codes (für die Pipeline-Bewertung):

| Exit | Bedeutung                                                                                |
| ---- | ---------------------------------------------------------------------------------------- |
| `0`  | **GÜLTIG:** Hash-Kette und verankerte Dateien unverändert.                               |
| `1`  | **UNGÜLTIG:** nachträglich verändert/beschädigt (Pipeline rot).                          |
| `2`  | Bedienungsfehler (falsche Session-Referenz o. Ä.).                                       |
| `3`  | **UNVOLLSTÄNDIG:** Kette ok, aber es sind verworfene Ereignisse bekannt (Lücken-Marker). |

Soll jemand anderes die Akte prüfen, exportiere zusätzlich ein signiertes
Audit-Pack. Zum Prüfen genügt dort das Pack:

```bash
node packages/cli/dist/bin.js export <session_id> --report --out audit-pack.zip
node packages/cli/dist/bin.js verify --pack audit-pack.zip
```

## Beispiel: GitHub-Actions-Schritt

```yaml
- name: AuditWall-Aufzeichnung prüfen (headless)
  env:
    AUDITWALL_HOME: ${{ github.workspace }}/.auditwall-home
  run: |
    npm run build
    node scripts/verify-headless-recording.mjs

- name: Audit-Belege als Artefakt sichern
  if: always()
  uses: actions/upload-artifact@v4
  with:
    name: auditwall-home
    path: ${{ github.workspace }}/.auditwall-home
```

Der Recording-/Prüf-Pfad ist ein reiner `node`-Job. Er braucht **keinen**
X-Server, **keinen** `xvfb`, **kein** Electron. (Nur die separaten App-Skripte
`app:build`/`app:e2e` benötigen Electron; für Aufzeichnung + `verify` sind sie
irrelevant.)

## Das mitgelieferte Prüfskript: `scripts/verify-headless-recording.mjs`

Das Skript spielt einen **CI-typischen Lauf** ohne Oberfläche durch und
prüft jeden Schritt:

```bash
node scripts/verify-headless-recording.mjs
```

Was es tut (alles in einer Wegwerf-Sandbox via `mkdtemp`, damit weder `~/.claude`
noch `~/AuditWall` berührt werden):

1. Legt ein Sandbox-`AUDITWALL_HOME` und ein isoliertes `HOME` an sowie ein
   kleines Git-Repo als CI-Workspace.
2. Füttert den **Repo-Hook** (`hooks/auditwall-hook.mjs`) nacheinander mit
   mehreren Events über **stdin**:
   `SessionStart → UserPromptSubmit → PreToolUse(Edit) → PostToolUse(Edit,
Git-Evidenz) → PreToolUse(Bash rm -rf / ⇒ BLOCK) → PreToolUse(Bash npm test)
→ PostToolUse(Bash) → Stop → SessionEnd`.
3. Prüft, dass genau **eine** Session mit den erwarteten Ereignistypen entstand,
   der Block als `policy.decision` protokolliert ist und die Git-Diff-Evidenz als
   Datei vorliegt.
4. Ruft `node packages/cli/dist/bin.js verify <session_id>` auf und erwartet
   **Exit 0 / „Ergebnis: GÜLTIG"** inkl. gültiger Manifest-Datei-Hashes.
5. Prüft im Quelltext, dass weder der Hook noch das CLI-Bundle ein Electron-/
   GUI-Symbol referenzieren.

Ausgabe (gekürzt):

```
--- 1) CI-Lauf: mehrere Hook-Events über stdin (eine Session) ---
  [OK]   SessionStart aufgezeichnet (Exit 0, keine Blockade)
  ...
  [OK]   PreToolUse(Bash `rm -rf /`) headless GEBLOCKT (deny, block-rm-rf-root)
  ...
--- 3) verify über die CLI (`packages/cli/dist/bin.js verify`) ---
  | Hash-Kette: gültig, 14 Event(s) nachgerechnet.
  | Manifest-Datei-Hashes: gültig, 6 Datei(en) nachgerechnet.
  | Ergebnis: GÜLTIG. Hash-Kette und verankerte Dateien sind unverändert. ...
--- 4) Keine Electron-/GUI-Abhängigkeit auf dem Aufzeichnungspfad ---
  [OK]   Hook-Quelle referenziert kein Electron/GUI-Symbol
  [OK]   CLI-Bundle (cli.js) referenziert kein Electron/GUI-Symbol

ERGEBNIS: GRÜN. Aufzeichnung ohne Oberfläche nachgewiesen (verify GÜLTIG).
```

Das Skript endet mit **Exit 0**, wenn alle Prüfungen bestanden sind, sonst mit
Exit 1. So lässt es sich direkt in der CI verwenden.

### Grenzen des Skripts

- Die Event-**Inhalte** sind deterministisch (feste `session_id`, feste
  Kommandos). Die **Event-IDs (ULID)** und **`observed_at`-Zeitstempel** sind
  bei jedem Lauf neu.
- Geprüft werden Aufzeichnung und `verify`, nicht die Desktop-App. Für beides wird
  sie nicht gebraucht.
- Die Git-Diff-Evidenz setzt ein `git`-Binary im CI-Runner voraus (Standard).
  Fehlt es, bleibt die Aufzeichnung fail-open funktionsfähig, nur ohne Diff.
