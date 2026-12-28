/**
 * Deutsche Empfänger-Anleitung `README_AUDIT_PACK.md`.
 *
 * Zielgruppe: Auditor:innen, Betriebsrat, Security. Der Text erklärt, was die Signatur
 * belegt (nur den Schlüsselbesitz) und warum der Fingerprint über einen zweiten Kanal
 * abgeglichen werden muss. Der Fingerprint wird beim Bau eingesetzt, damit die Anleitung
 * den konkreten Wert nennt.
 *
 * Ohne Zeitstempel: Der Text ist deterministisch, damit zwei Läufe byte-identische
 * Packs liefern.
 */

/** Baut die README-Datei mit eingesetztem Schlüssel-Fingerprint. */
export function buildReadme(fingerprint: string): string {
  return `# AuditWall: Audit-Pack

Dieses Paket enthält die Aufzeichnung einer KI-Coding-Session zum Weitergeben.
Es wurde lokal und offline erzeugt, dabei wurden keine Daten übertragen.

## Inhalt

| Datei | Bedeutung |
|-------|-----------|
| \`manifest.json\` | Metadaten der Session: Agent, Zeit, Redaktionsmodus, Datei-Hashes, Kettenlänge. |
| \`manifest.sig\` | Ed25519-**Signatur** über die kanonischen Bytes von \`manifest.json\` (base64). |
| \`public-key.pem\` | Öffentlicher Schlüssel des Ausstellers (siehe Abschnitt „Fingerprint abgleichen“). |
| \`events.jsonl\` | Eventlog der Session, wird nur ergänzt (eine Zeile = ein Ereignis). |
| \`hash-chain.jsonl\` | Hash-Kette über die Events. Änderungen fallen bei der Prüfung auf. |
| \`session.md\` | Lesbare Zeitleiste, aus den Events erzeugt und kein Teil der Kette. |
| \`redactions.jsonl\` | Protokoll aller Redaktionen (Fundtyp/Stelle, nie das Geheimnis selbst). |
| \`policy-decisions.jsonl\` | Protokoll der Policy-Entscheidungen (block/ask/flag). |
| \`evidence/\` | Belege: Diffs, Command-Outputs, Redaktionsberichte. Bei einer **finalisierten** (versiegelten) Session sind auch diese Belege per Datei-Hash in \`manifest.json\` verankert und damit von der Signatur gedeckt. |

Dieses Pack ist standardmäßig **redigiert**. Der verschlüsselte Rohdaten-Tresor
\`evidence/snapshots/raw-vault/\` ist im Standard-Export **nicht enthalten**. Er liegt
nur bei, wenn der Aussteller den Rohdaten-Export ausdrücklich bestätigt hat.

## Prüfen

Auf einem beliebigen Rechner mit installiertem AuditWall (kein Netzzugang
nötig):

\`\`\`
auditwall verify --pack auditwall-audit-pack.zip
\`\`\`

Die Prüfung rechnet **im Speicher** (ohne Entpacken auf die Platte)

1. die **Hash-Kette** über \`events.jsonl\`/\`hash-chain.jsonl\` neu nach,
2. die im \`manifest.json\` verankerten **Datei-Hashes** gegen die Pack-Inhalte
   (bei finalisierten Sessions inklusive aller Belege unter \`evidence/\`) und
   lehnt JEDEN Pack-Eintrag ab, den das signierte Manifest nicht deckt,
3. die **Ed25519-Signatur** \`manifest.sig\` gegen \`public-key.pem\`.

**Grenze bei OFFENEN (nicht finalisierten) Sessions:** Ein Pack einer noch
offenen Session hat weder einen signierten Längenanker noch verankerte
Datei-Hashes. Die letzten Events lassen sich dann unbemerkt entfernen, und
Änderungen an den Belegen unter \`evidence/\` fallen **nicht** auf. Die Prüfung
zeigt dazu einen **ACHTUNG**-Hinweis. Erst eine **finalisierte** Session deckt
auch die Belege ab.

Exit-Code \`0\` = gültig, \`1\` = ungültig (die erste Bruchstelle wird benannt).
Der öffentliche Schlüssel kann auch separat übergeben werden:
\`auditwall verify --pack <zip> --key <public-key.pem>\`.

## Fingerprint abgleichen (wichtig)

Der Fingerprint des Signaturschlüssels dieses Packs lautet:

\`\`\`
${fingerprint}
\`\`\`

Eine gültige Signatur zeigt **nur**, dass jemand mit dem passenden privaten
Schlüssel dieses Manifest signiert hat. Wer das war, zeigt sie **nicht**. Wer
das Pack verändert, könnte es mit einem **neuen** Schlüssel neu signieren. Die
Signatur wäre dann wieder „gültig", nur der Fingerprint wäre ein anderer.

**Deshalb:** Gleich den oben genannten Fingerprint über einen **zweiten,
unabhängigen Kanal** (Telefon, persönliches Treffen, Aushang) mit dem Aussteller
ab. Erst danach weißt du, von wem das Pack stammt.

## Grenze

AuditWall macht nachträgliche Veränderungen bei der Prüfung **erkennbar**, aber
nicht technisch **unmöglich**. Wer auf dem Rechner des Ausstellers Daten **und**
Schlüssel kontrolliert, kann eine Akte neu berechnen und signieren. Davor schützt
kein Verfahren, das nur auf diesem einen Rechner läuft.

---
_Dieses Pack wurde lokal erstellt. Es wurden keine Daten übertragen._
`;
}
