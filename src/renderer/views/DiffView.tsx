/**
 * View 4 — Diff-Viewer (voll). Liest die Datei-Diffs einer Session aus
 * `evidence/diffs/` (contained über einen eigenen IPC-Kanal) und stellt einen
 * ausgewählten Diff als unified, farblich klassifizierte Ansicht dar. Jede Zeile
 * wird als Preact-Textknoten gerendert und damit automatisch sicher escaped —
 * ein manipulierter Diff kann kein HTML/Script einschleusen.
 */

import type { JSX } from 'preact';

import { getApi } from '../api.js';
import { Fehleranzeige, Ladeanzeige } from '../components.js';
import { diffStatistik, diffZeilenKlasse, parseUnifiedDiff } from '../diff.js';
import { useIpc } from '../hooks.js';
import { buildHash } from '../router.js';

export function DiffView({ params }: { params: string[] }): JSX.Element {
  const ref = params[0] ?? null;
  const diffId = params[1] ?? null;

  if (ref === null) {
    return (
      <section aria-labelledby="titel-diff">
        <h2 id="titel-diff">Diff-Viewer</h2>
        <p class="hinweis">Bitte in der Session-Liste eine Session auswählen.</p>
      </section>
    );
  }

  return (
    <section aria-labelledby="titel-diff">
      <h2 id="titel-diff">Diff-Viewer</h2>
      <p class="beschreibung">
        Arbeitsbaum-Diffs der Session <code>{ref}</code> (aus <code>evidence/diffs/</code>, lokal
        und contained gelesen).
      </p>
      {diffId === null ? (
        <DiffListe sitzung={ref} />
      ) : (
        <DiffAnzeige sitzung={ref} diffId={diffId} />
      )}
    </section>
  );
}

/**
 * Liste aller verfügbaren Diffs einer Session. Die Eigenschaft darf nicht `ref` heißen:
 * Den Namen behält Preact für sich und reicht ihn nicht weiter.
 */
function DiffListe({ sitzung }: { sitzung: string }): JSX.Element {
  const { loading, error, data } = useIpc(() => getApi().getDiffIndex(sitzung), [sitzung]);
  return (
    <div aria-live="polite">
      {loading && <Ladeanzeige />}
      {error !== null && <Fehleranzeige text={error} />}
      {data !== null && data.diffs.length === 0 && (
        <p class="hinweis">Für diese Session wurden keine Datei-Diffs erfasst.</p>
      )}
      {data !== null && data.diffs.length > 0 && (
        <ul class="liste liste--diffs">
          {data.diffs.map((d) => (
            <li key={d.id}>
              <a class="knopf-link" href={buildHash('diff', sitzung, d.id)}>
                {d.id}
              </a>{' '}
              <span class="dezent">{d.sizeBytes} Bytes</span>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

/** Darstellung eines einzelnen, contained gelesenen Diffs (unified, escaped). */
function DiffAnzeige({ sitzung, diffId }: { sitzung: string; diffId: string }): JSX.Element {
  const { loading, error, data } = useIpc(
    () => getApi().getDiff(sitzung, diffId),
    [sitzung, diffId],
  );
  const zeilen = data === null ? [] : parseUnifiedDiff(data.text);
  const stat = diffStatistik(zeilen);

  return (
    <div aria-live="polite">
      <p>
        <a class="knopf-link" href={buildHash('diff', sitzung)}>
          ← Alle Diffs
        </a>{' '}
        <code>{diffId}</code>
      </p>
      {loading && <Ladeanzeige />}
      {error !== null && <Fehleranzeige text={error} />}
      {data !== null && (
        <>
          <p class="dezent">
            <span class="status--ok">+{stat.hinzugefuegt}</span>{' '}
            <span class="status--fehler">−{stat.entfernt}</span>
            {data.gekuerzt && ' · Anzeige gekürzt (sehr großer Diff)'}
          </p>
          {zeilen.length === 0 ? (
            <p class="hinweis">Leerer Diff.</p>
          ) : (
            <div class="tabelle-scroll">
              <pre class="diff" aria-label={`Diff ${diffId}`}>
                {zeilen.map((z) => (
                  <span key={z.nr} class={diffZeilenKlasse(z.art)}>
                    {z.text}
                    {'\n'}
                  </span>
                ))}
              </pre>
            </div>
          )}
        </>
      )}
    </div>
  );
}
