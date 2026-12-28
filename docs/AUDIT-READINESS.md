# Audit-Readiness: vorbereitet in die Prüfung

Diese Anleitung zeigt, wie du mit AuditWall eine erste Standortbestimmung machst: Was
tun die KI-Coding-Agenten in deinem Team, und was davon lässt sich belegen? Der Ablauf
ist kurz: **drei typische Sessions aufzeichnen, ein Audit-Pack exportieren, gemeinsam
auswerten.**

Alles bleibt lokal und kostenlos. Der Audit-Readiness-Report sendet keine Daten.

Zeichnest du die Arbeit von Beschäftigten auf, klär das vorher mit den Zuständigen für
Datenschutz und, falls vorhanden, mit dem Betriebsrat (siehe
[`DATENSCHUTZ.md`](./DATENSCHUTZ.md)).

## Schritt 0: Vorbereitung (einmalig)

```bash
auditwall doctor            # Node-Version, Schlüssel, Fingerprint prüfen/anlegen
auditwall install claude    # Claude Code anbinden (oder: install codex)
```

Den bei `doctor` angezeigten **Public-Key-Fingerprint** notierst du dir. Er ist der
Vertrauensanker, mit dem sich exportierte Audit-Packs später unabhängig prüfen
lassen (siehe [`TESTLEITFADEN.md`](./TESTLEITFADEN.md)).

## Schritt 1: Drei typische Sessions aufzeichnen

Ziel ist ein realistisches Bild. Wähle **drei Sessions, die euren Alltag abbilden**,
zum Beispiel:

1. **Feature-Arbeit:** ein kleines Feature oder Bugfix mit dem Agenten umsetzen
   (Dateien ändern, Tests laufen lassen). Zeigt Datei-Diffs und Tool-Aufrufe.
2. **Aufräum-/Infrastruktur-Session:** Abhängigkeiten aktualisieren, Skripte
   ausführen, ggf. ein Befehl, der eine **Rückfrage** oder **Blockade** der
   Policy auslöst (z. B. `git push`, Zugriff auf eine `.env`). Zeigt, wie
   die Regeln greifen.
3. **Recherche-/Analyse-Session:** den Agenten Code lesen und erklären lassen,
   ggf. mit Web- oder MCP-Tools. Zeigt Prompts, Antworten und Tool-Vielfalt.

Nutze den Agenten dabei **ganz normal**. Scheitert die Protokollierung einmal, läuft die
Session trotzdem weiter.

Danach die Aufzeichnung sichten:

```bash
auditwall sessions                 # die drei Sessions erscheinen in der Liste
auditwall report <session>         # je Session: Events, Risiken, Redaktionen
auditwall verify <session>         # je Session: Hash-Kette + Manifest prüfen
```

Alternativ die Desktop-App öffnen und in der **Beleg-Ansicht** und der
**Session-Timeline** durchklicken.

## Schritt 2: Audit-Readiness-Report erzeugen

```bash
auditwall readiness                # Markdown-Report über den Workspace
auditwall readiness --html         # zusätzlich als HTML
```

Der Report beantwortet unter anderem:

- Wie viele Sessions wurden auditiert (und wie viele mit gültigem Manifest)?
- Welche Agenten wurden genutzt?
- Wie viele **auffällige Aktionen** gab es, und wie viele davon wurden gesperrt oder
  abgelehnt?
- Wie viele **Secret-Funde / Redaktionen**?
- Wie viel wäre **in einem strengeren Modus blockierbar**?
- Welche **Audit-Nachweise fehlen** noch?

Am Ende steht:

```text
Dieser Report wurde lokal erstellt. Es wurden keine Daten übertragen.
```

Weitergeben kannst du den Report nur selbst, zum Beispiel an dein Audit-Team.

## Schritt 3: Audit-Pack exportieren

```bash
auditwall export <session>                 # signiertes Audit-Pack (redigiert)
auditwall export <session> --report        # zusätzlich Management-Report (HTML/PDF)
auditwall export <session> --siem          # zusätzlich Forensik-/SIEM-Export (ECS-JSONL)
```

Das Audit-Pack (`auditwall-audit-pack.zip`) enthält Manifest, Ed25519-Signatur,
`session.md`, `events.jsonl`, `hash-chain.jsonl`, `redactions.jsonl`,
`policy-decisions.jsonl`, den Beleg-Baum (`evidence/`) und eine
`README_AUDIT_PACK.md`. Der signierte Beleg-Baum ist vollständig vom Manifest
gedeckt: Jeder nicht verankerte Eintrag lässt die Prüfung fail-closed
fehlschlagen.

Zum Prüfen genügt das Pack selbst. Auf dem anderen Rechner muss AuditWall installiert
sein, ein Netzzugang ist nicht nötig:

```bash
auditwall verify --pack auditwall-audit-pack.zip
```

`verify --pack` rechnet die Hash-Kette nach, prüft die Signatur gegen den
mitgelieferten Fingerprint und lehnt jeden nicht verankerten Pack-Eintrag ab.
Vergleiche den Fingerprint **auf einem anderen Weg** (Telefon, Papier) mit dem aus
Schritt 0.

## Schritt 4: Gemeinsam auswerten

Geht den Readiness-Report gemeinsam Punkt für Punkt durch, am besten mit Entwicklung,
IT-Sicherheit, Datenschutz und Betriebsrat:

- **Riskante Aktionen:** Waren sie beabsichtigt? Braucht es strengere Policies?
- **Redaktionen:** Landen Secrets in Prompts/Dateien? Sollte der Redaktionsmodus
  oder das Secret-Management angepasst werden?
- **„Im strengeren Modus blockierbar":** Was würde eine schärfere Policy
  verhindern, und wollt ihr das? Gezählt werden nur Aktionen von Agenten, die
  AuditWall vor der Ausführung anhalten kann, und nur solche, die nicht ohnehin
  unterblieben.
- **„Sperrregel ohne Wirkung":** Diese Zahl erscheint, wenn eine Regel die Sperre
  verlangte und der Agent sie nicht umsetzt. Solche Aktionen gehören einzeln
  geprüft.
- **Fehlende Nachweise:** Welche Lücken bestehen für ein formales Audit
  (fehlende Policies, Repos ohne KI-Regeln, riskante MCP-Server)?
- **Management-Report:** Ist die Zusammenfassung für Nicht-Techniker
  verständlich? (Ein guter Test: Eine fachfremde Person soll drei Fragen zur
  Session aus dem PDF beantworten können.)

Aus dieser Auswertung ergibt sich eine Aufgabenliste: Policies schärfen,
Redaktionsmodus festlegen, Betriebsvereinbarung anstoßen, Aufbewahrung regeln.

## Was diese Anleitung nicht leistet

- Sie ersetzt **kein** Audit. Drei Sessions sind eine Stichprobe, kein lückenloser
  Nachweis.
- Sie sagt **nichts** darüber aus, was der Agent mit seiner Cloud austauscht (das
  liegt außerhalb von AuditWall, siehe [`KI-TRANSPARENZ.md`](./KI-TRANSPARENZ.md)).
- Änderungen an einer Akte werden erkennbar, verhindert werden sie nicht (siehe
  [`THREAT-MODEL.md`](./THREAT-MODEL.md)).

---

Diese Dokumentation ist Teil der AuditWall-Dokumentation und steht unter der
Lizenz [CC BY 4.0](./LICENSE) (Namensnennung erforderlich).
