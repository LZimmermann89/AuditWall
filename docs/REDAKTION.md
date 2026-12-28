# Redaktion: wie Geheimnisse unkenntlich werden

AuditWall zeichnet auf, was KI-Coding-Agenten tun. Darin können Geheimnisse stehen:
in Prompts, Quellcode, `.env`-Fragmenten, API-Keys, Pfaden, Zugangsdaten. Das Paket
`@auditwall/redactor` ersetzt erkannte Geheimnisse **vor dem Speichern** durch
Platzhalter.

Jeder Fund wird durch einen Platzhalter der Form `[REDACTED:<pattern-id>]` ersetzt. Die
Fundliste (`redactions.jsonl`) enthält nur Muster-ID, Schweregrad, Fundstelle und
Zeitpunkt, **niemals das Geheimnis selbst**. Unredigierte Rohdaten speichert nur Modus 3,
und zwar verschlüsselt.

## Die drei Redaktionsmodi

### Modus 1: Minimal (`minimal`)

Modus 1 behält nur Metadaten wie Toolname, Zeit, betroffene Pfade und Exit-Code. Erhalten
bleibt ausschließlich, was auf einer festen **Liste von Schlüsseln** steht. Alles andere
wird durch den Platzhalter `[NICHT ERFASST: Redaktionsmodus 1]` ersetzt:

- **Pfad-Metadaten (Strings):** Werte unter den Schlüsseln `file_path`,
  `path`, `notebook_path`, `file_paths` bleiben erhalten. Sie durchlaufen
  den Standard-Secret-Scan, ein Secret im Dateinamen wird also redigiert.
- **Skalar-Metadaten (Zahlen/Wahrheitswerte):** nur unter den Schlüsseln
  `exit_code`, `duration_ms`, `duration`, `timeout`, `success`, `is_error`,
  `interrupted`. Zahlen unter allen anderen Schlüsseln werden ersetzt, auch
  eine PIN oder Kartennummer als JSON-Zahl.
- **Alle übrigen Inhalte** (Prompt-/Output-Texte, Befehle, unbekannte
  Zahlen/Booleans) werden ersetzt; die Objektstruktur bleibt erhalten.
- Toolname, Zeitstempel und Event-Metadaten liegen außerhalb der
  Inhaltsfelder und sind von der Redaktion nicht betroffen.
- Secret-Funde entstehen nur aus den erhaltenen Metadaten (Pfad-Felder,
  Objekt-Schlüssel). Alle übrigen Inhalte werden gar nicht erst erfasst.

### Modus 2: Standard (`standard`), Voreinstellung

- Alle Inhaltsfelder durchlaufen den Secret-Scanner
  (siehe Muster-Übersicht unten).
- **Auch die freiformatigen Metadatenfelder** (`git.branch`,
  `git.head_before`, `git.head_after`, `session.turn_id`, `agent.model`,
  `agent.version`) durchlaufen den Standard-Secret-Scan, bevor sie in
  `events.jsonl` (Teil der Hash-Kette und des Audit-Packs) geschrieben
  werden. Echte Git-Hashes, Branchnamen und Pfade sind keine Secrets und
  bleiben unverändert erhalten.
- Funde werden durch `[REDACTED:<pattern-id>]` ersetzt.
- **Rohwerte werden nicht gespeichert** und lassen sich nicht
  wiederherstellen.

### Modus 3: Vollbeleg (`vollbeleg`)

- Für den redigierten Teil identisch zu Modus 2.
- Zusätzlich werden die Rohdaten **lokal verschlüsselt** abgelegt:
  AES-256-GCM, Schlüsselableitung per scrypt (N = 2¹⁵, zufälliges Salt)
  aus einer lokalen Passphrase. Ohne Passphrase arbeitet der Modus
  nicht.
- Ablageort: `evidence/snapshots/raw-vault/<event-id>.vault.json`
  (Dateirechte 0600).
- Der Export bleibt standardmäßig redigiert; ein Export von Rohdaten
  erfordert eine ausdrückliche Bestätigung.

## Muster-Übersicht

Bei Überlappungen gewinnt das spezifischere Muster:

| Muster-ID                     | Erkennt                                                                                                                                      | Schweregrad |
| ----------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------- | ----------- |
| `private-key-block`           | Private Schlüssel als vollständiger PEM-Block (RSA, EC, OpenSSH, PKCS#8)                                                                     | kritisch    |
| `aws-access-key-id`           | AWS Access Key IDs (`AKIA…`/`ASIA…`, 20 Zeichen)                                                                                             | hoch        |
| `aws-secret-access-key`       | Zuweisungen eines AWS Secret Access Keys (nur der Wert wird ersetzt)                                                                         | kritisch    |
| `anthropic-api-key`           | Anthropic API-Keys (`sk-ant-…`)                                                                                                              | kritisch    |
| `openai-api-key`              | OpenAI API-Keys (`sk-…`, inkl. `sk-proj-…`), mit Entropie-Prüfung                                                                            | kritisch    |
| `github-token`                | GitHub-Tokens (`ghp_`/`gho_`/`ghu_`/`ghs_`/`ghr_`, `github_pat_…`)                                                                           | kritisch    |
| `slack-token`                 | Slack-Tokens (`xoxb-`, `xoxp-`, …)                                                                                                           | hoch        |
| `jwt`                         | JSON Web Tokens (`eyJ…`-Struktur mit drei base64url-Teilen)                                                                                  | mittel      |
| `provider-token`              | Tokens mit bekanntem Anfang: Stripe, Supabase, GitLab, npm, PyPI, Hugging Face, Docker Hub, DigitalOcean, Shopify, SendGrid, Google, Mailgun | kritisch    |
| `url-credentials`             | Passwörter in URLs (`protokoll://nutzer:passwort@host`; Protokoll und Host bleiben erhalten)                                                 | hoch        |
| `env-assignment`              | `.env`-Zeilen mit sensiblen Namen (`DB_PASSWORD`, `PGPASSWORD`, `MYSQL_PWD`, `API_TOKEN`, …); der Variablenname bleibt erhalten              | hoch        |
| `generic-api-key`             | Generische Zuweisungen (`api_key=…`, `token=…`) mit zufälligem Wert (Shannon-Entropie > 3,5)                                                 | mittel      |
| `sensitive-assignment-quoted` | Angeführte Werte hinter sensiblen Namen (`password="…"`, `"token": "…"`), unabhängig von Länge und Zufallsgehalt                             | hoch        |
| `sensitive-assignment`        | Dasselbe ohne Anführungszeichen (`--password=…`, `?token=…`, `password: …` in einer eigenen Zeile)                                           | hoch        |
| `name-value-pair`             | Paare aus sensiblem Namen und Wert (`name: DB_PASSWORD`, `value: …`)                                                                         | hoch        |
| `cli-option`                  | Werte hinter sprechenden Optionen (`--password …`, `--token …`, `-storepass …`)                                                              | hoch        |
| `cli-short-option`            | Passwörter hinter Kurzoptionen bekannter Programme (`mysql -p…`, `sshpass -p …`, `docker login -p …`, `redis-cli -a …`, `zip -P …`)          | hoch        |
| `cli-user-password`           | Das Passwort in `curl -u nutzer:passwort`                                                                                                    | hoch        |
| `cli-stdin-password`          | Passwörter über die Eingabe (`echo … \| sudo -S`, `… \| docker login --password-stdin`, `-passin pass:…`)                                    | hoch        |
| `auth-header`                 | Wert der Kopfzeile `Authorization`; das Verfahren (Basic, Bearer) bleibt sichtbar                                                            | hoch        |
| `secret-header`               | Andere Kopfzeilen mit sensiblem Namen (`X-Api-Key: …`)                                                                                       | hoch        |
| `password-in-text`            | Passwörter im Satz („das Passwort ist …“), wenn sie angeführt sind oder eine Ziffer enthalten                                                | mittel      |
| `pan-number`                  | 13- bis 19-stellige Zahlungskartennummern (PAN) mit gültiger Luhn-Prüfsumme und dem Anfang eines Kartennetzes, auch als JSON-Zahl            | hoch        |
| `sensitive-key-value`         | Werte unter sensiblen JSON-Schlüsseln (siehe Schlüsselkontext)                                                                               | hoch        |
| `high-entropy-symbol`         | Alleinstehende Zufallswerte mit Passwort-Satzzeichen (@, !, #, $, %, ^, &, \*, ?, ~); E-Mails ausgenommen                                    | niedrig     |
| `high-entropy`                | Alleinstehende Zufallswerte (> 4,0 Bit/Zeichen, Länge ≥ 20)                                                                                  | niedrig     |

Steht das Geheimnis hinter einem sensiblen Namen, zählt nur der Name: Auch ein kurzes
oder einfaches Passwort wird ersetzt. Maßgeblich ist das Ende des Namens, also
`access_token`, aber nicht `token_type`. Ersetzt wird nur der Wert, der übrige Befehl
bleibt lesbar.

**Verweise bleiben stehen.** `--password "$DB_PASSWORD"`, `${{ secrets.X }}`,
`process.env.API_KEY` oder `$(cat datei)` enthalten kein Geheimnis. In der Akte ist damit
zu sehen, dass der Agent eine Variable benutzt hat. Enthält die Variable einen Ersatzwert
(`${DB_PASSWORD:-wert}`), wird dieser ersetzt.

Drei Kontexte gehen dabei über die reine Muster-Suche hinaus:

- **Schlüsselkontext:** Steht ein JSON-Schlüssel für ein Geheimnis (`password`,
  `apiKey`, `client-secret`), wird sein Wert **immer** ersetzt (`sensitive-key-value`),
  auch ein kurzer, hinter Passwortnamen auch eine Zahl. Dasselbe gilt für die Einträge
  eines Behälters (`secrets`, `credentials`) und für Paare aus `name` und `value`.
  Enthält der Schlüssel nur irgendwo ein sensibles Namenssegment (`key`, `token_type`),
  entscheidet der Zufallsgehalt, **ohne** die Pfad-/Hex-Negativliste des generischen
  Detektors. Dateipfade hinter Schlüsselnamen (`private_key: /etc/ssl/key.pem`) bleiben
  stehen.
  Gegen Homoglyph-Smuggling ist der Schlüsselabgleich gehärtet: Schlüssel
  werden **NFKC-normalisiert** (Fullwidth-Formen wie `ｐａｓｓｗｏｒｄ`
  werden erkannt), und Schlüssel in **Mischschrift** (lateinische plus
  fremdschriftliche Buchstaben, z. B. kyrillisches `а` in `pаssword`)
  gelten konservativ als potenziell sensibel. Deutsche/lateinische
  Sonderbuchstaben (`ä`, `ö`, `ü`, `ß`, `é`, …) lösen dabei nicht aus.
- **Objekt-SCHLÜSSEL werden selbst gescannt:** Ein Secret, das als JSON-Key
  auftaucht, wird durch den Platzhalter ersetzt (Kollisionen per Suffix
  `#2`, `#3`, …). Fundstellen (`location`) werden ausschließlich aus den
  **redigierten** Schlüsseln gebaut, damit auch `redactions.jsonl` und die Berichte
  keine Secrets enthalten.
- **`risk.signals`:** Risiko-Signale aus dem Roh-Event durchlaufen vor der
  Speicherung immer den Standard-Secret-Scan (sie werden in `events.jsonl`
  gespeichert und in `session.md` gerendert).

Im **Zuweisungskontext** (`token=…`, `secret=…`, `env-assignment`,
`generic-api-key`) gilt nur die Pfad-Ausnahme, **nicht** die
Hex-/ULID-/UUID-Negativliste: 32/40-stellige Hex-API-Keys werden dort also
redigiert.

Der High-Entropy-Detektor unterscheidet Zufallswerte von zusammengesetzten Namen.
Lange Dateinamen und Bezeichner wie `ADAPTER-ABDECKUNG-2026-12-26` haben denselben
Zufallsgehalt wie ein kurzer Schlüssel. Zusätzlich zählen deshalb, wie oft die Zeichenart
wechselt und wie viele Buchstabenpaare in deutschen und englischen Wörtern üblich sind.
Außerdem führt er eine Negativliste, um Fehlalarme zu vermeiden. **Nicht** gemeldet werden:

- Hex-Hashes (MD5/SHA-1/SHA-256/SHA-512), wie sie in der Hash-Kette
  (`hash-chain.jsonl`) massenhaft vorkommen,
- ULIDs und Event-IDs (`evt_…`),
- UUIDs,
- Dateipfade mit **echtem Pfad-Signal**: führendes `/`, `./`, `../`,
  `~/`, eine Datei-Extension oder moderate Gesamt-Entropie
  (≤ 4,3 Bit/Zeichen). Ein base64-Geheimnis mit `/` und sehr hoher Entropie (z. B. ein AWS Secret
  Access Key) wird trotz Slashes redigiert.

## Protokollierung der Redaktionen

Jede Redaktion wird in `redactions.jsonl` protokolliert:

```json
{
  "event_id": "evt_01ARZ3NDEKTSV4RRFFQ69G5FAV",
  "pattern_id": "aws-access-key-id",
  "severity": "high",
  "location": "$.tool.input.command (Zeile 1)",
  "timestamp": "2026-07-06T12:00:00.000Z"
}
```

Zusätzlich erzeugt der Redaktionsbericht
(`evidence/redaction-reports/…​.md`) eine menschenlesbare deutsche
Zusammenfassung: Anzahl der Funde je Muster, Schweregrade und
Fundstellen. Auch hier gilt: **Der Bericht enthält niemals die
redigierten Werte selbst.**

## Grenzen

Kein Secret-Scanner erkennt alles. Diese Lücken sind bekannt:

- **Musterbasierte Erkennung hat blinde Flecken.** Unerkannt bleiben kann
  ein Geheimnis ohne bekanntes Format, dem kein sensibler Name vorausgeht:
  ein selbstgewähltes Passwort im Fließtext, in einer ungewöhnlichen
  Kodierung, über mehrere Zeilen verteilt oder hinter einer Kurzoption, die
  der Scanner bei diesem Programm nicht kennt.
- **Ein schlichtes Wort hinter `password =` mit Leerzeichen bleibt stehen**,
  wenn es weder angeführt ist noch eine Ziffer oder ein Sonderzeichen enthält.
  Dort stehen in Quelltext meist Variablennamen.
- **Über mehrere Felder verteilte Geheimnisse sind nicht erfassbar.**
  Der Scanner arbeitet feld- bzw. stringweise. Wird ein Geheimnis auf
  mehrere benachbarte JSON-Felder aufgeteilt (z. B.
  `{"part1": "AKIAIOSFODNN7", "part2": "EXAMPLE"}`), ist kein Teil
  für sich ein gültiges Muster, und beide bleiben im Klartext.
- **Passwörter mit Satzzeichen werden nur heuristisch erkannt.** Der
  Detektor `high-entropy-symbol` erfasst alleinstehende Werte mit
  gebräuchlichen Passwort-Satzzeichen (@, !, #, $, %, ^, &, \*, ?, ~) ab
  4,0 Bit/Zeichen Entropie und Länge ≥ 20. Kürzere oder
  niedrig-entropische Passwörter mit Satzzeichen sowie Werte mit
  Satzzeichen außerhalb dieser Liste können ohne sensiblen Namen davor
  unerkannt bleiben.
- **Ein bis zwei Prozent der Zufallswerte ohne jeden Zusammenhang können durchrutschen.**
  Besteht ein Schlüssel nur aus Kleinbuchstaben und Ziffern und ähnelt zufällig
  einem Namen, hält ihn der Detektor für einen. Schlüssel mit bekanntem Anfang
  oder einem Namen davor sind davon nicht betroffen.
- **Homoglyphen-Härtung deckt Mischschrift ab, nicht Fremdschrift.**
  Sensible Schlüsselnamen werden NFKC-normalisiert abgeglichen; Schlüssel,
  die lateinische mit fremdschriftlichen Buchstaben mischen (klassisches
  Homoglyph-Smuggling wie `pаssword` mit kyrillischem `а`), gelten
  konservativ als sensibel. Ein VOLLSTÄNDIG fremdschriftlicher Schlüssel
  (z. B. `пароль`) wird dagegen nicht als sensibel erkannt, dort greifen
  nur die inhaltsbasierten Muster.
- **Die Entropie-Heuristik ist vorsichtig eingestellt.** Damit nicht zu viel
  Harmloses ersetzt wird, meldet der Detektor im Zweifel nicht. Die Pfad-Ausnahme des generischen Detektors verlangt dafür
  ein **echtes Pfad-Signal** (führendes `/`, `./`, `../`, `~/`, eine
  Datei-Extension oder moderate Gesamt-Entropie ≤ 4,3 Bit/Zeichen):
  base64-artige Geheimnisse mit `/` und sehr hoher Entropie, etwa AWS
  Secret Access Keys, werden auch **ohne** Zuweisungs- oder
  Schlüsselkontext redigiert. Sehr zufällig benannte Pfade mit
  Datei-Extension bleiben als Pfade erhalten.
- **`url-credentials` verlangt ein URL-Schema.** Zugangsdaten der Form
  `protokoll://nutzer:passwort@host` (auch mit leerem Nutzernamen oder
  `@` im Passwort) werden redigiert. Die **schemalose** Form
  `nutzer:passwort@host.example.com` wird **nicht** erfasst, weil
  `a:b@c` mehrdeutig ist (Zeitangaben, Verhältnisse,
  Mail-Adressen mit Präfix). Schemalose Zugangsdaten mit ausreichend zufälligem Passwort
  fängt ersatzweise der Entropie-Detektor; kurze schwache Passwörter in
  dieser Form können unerkannt bleiben.
- **Redaktion wirkt auf das, was die Hooks sehen.** Inhalte, die
  AuditWall nie erreichen, können auch nicht redigiert werden.
- **Modus 3 schützt nur so gut wie die Passphrase.** Der Rohdaten-Vault
  ist lokal AES-256-GCM-verschlüsselt; eine schwache oder mitgeschriebene
  Passphrase schwächt diesen Schutz.

Nimm in sensiblen Umgebungen Modus 1 oder 2, stell Secrets über einen Secret-Manager
bereit und sieh dir die Redaktionsberichte regelmäßig an.

---

Diese Dokumentation ist Teil der AuditWall-Dokumentation und steht unter der
Lizenz [CC BY 4.0](./LICENSE) (Namensnennung erforderlich).
