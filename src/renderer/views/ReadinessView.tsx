/**
 * View 9 — Audit-Readiness-Report (voll). Zeigt den lokal
 * erzeugten Readiness-Report über einen wählbaren Workspace (oder alle) inkl.
 * der wortgetreuen Pflicht-Fußzeile. Nicht-technische Zielgruppen brauchen dafür
 * kein Terminal. Lokal erstellt, keine Datenübertragung.
 */

import type { JSX } from 'preact';
import { useState } from 'preact/hooks';

import { getApi } from '../api.js';
import { Fehleranzeige, Ladeanzeige } from '../components.js';
import { useIpc } from '../hooks.js';

export function ReadinessView(): JSX.Element {
  const workspaces = useIpc(() => getApi().getWorkspaces(), []);
  const [workspace, setWorkspace] = useState<string | null>(null);
  const { loading, error, data } = useIpc(() => getApi().getReadiness(workspace), [workspace]);

  return (
    <section aria-labelledby="titel-readiness">
      <h2 id="titel-readiness">Audit-Readiness-Report</h2>
      <p class="beschreibung">
        Überblick über die auditierten Sessions: lokal erstellt, keine Datenübertragung.
      </p>

      <form class="filterleiste" aria-label="Readiness filtern">
        <label class="filterleiste__feld">
          <span>Workspace</span>
          <select
            value={workspace ?? ''}
            onChange={(e) => {
              const v = (e.currentTarget as HTMLSelectElement).value;
              setWorkspace(v === '' ? null : v);
            }}
          >
            <option value="">alle Workspaces</option>
            {(workspaces.data ?? []).map((w) => (
              <option key={w.name} value={w.name}>
                {w.name} ({w.sessionCount})
              </option>
            ))}
          </select>
        </label>
      </form>

      <div aria-live="polite">
        {loading && <Ladeanzeige />}
        {error !== null && <Fehleranzeige text={error} />}
        {data !== null && (
          <>
            <p class="beschreibung">
              Über {data.sessionCount} Session(s)
              {data.workspace === null ? ' (alle Workspaces)' : ` (Workspace ${data.workspace})`}.
            </p>
            <pre class="code-block code-block--report">{data.markdown}</pre>
            <p class="dezent">
              Der Report kann im Export-Center zusätzlich als Markdown/HTML abgelegt werden.
            </p>
          </>
        )}
      </div>
    </section>
  );
}
