/**
 * App-Shell: Seiten-Navigation (deutsch) + hash-basiertes Routing zwischen den
 * neun Views. Kein Remote, keine externe Navigation.
 */

import type { JSX } from 'preact';
import { useEffect, useState } from 'preact/hooks';

import { AgentUeberwachung } from './AgentUeberwachung.js';
import { getApi } from './api.js';
import { HookWarnung } from './HookWarnung.js';
import { OnboardingWizard } from './OnboardingWizard.js';
import { buildHash, parseHash, type RouteName } from './router.js';
import { localStorageMarker, sollWizardAutomatischOeffnen } from './wizard.js';
import { BelegView } from './views/BelegView.js';
import { DiffView } from './views/DiffView.js';
import { EventDetailView } from './views/EventDetailView.js';
import { ExportView } from './views/ExportView.js';
import { LiveView } from './views/LiveView.js';
import { PolicyView } from './views/PolicyView.js';
import { ProjekteView } from './views/ProjekteView.js';
import { ReadinessView } from './views/ReadinessView.js';
import { SelftestView } from './views/SelftestView.js';
import { SessionListView } from './views/SessionListView.js';
import { SessionTimelineView } from './views/SessionTimelineView.js';

/** Navigationseinträge (Reihenfolge = Anzeige). */
const NAV: ReadonlyArray<{ name: RouteName; label: string }> = [
  { name: 'sessions', label: 'Session-Liste' },
  { name: 'live', label: 'Live-Monitor' },
  { name: 'projekte', label: 'Projekte' },
  { name: 'timeline', label: 'Session-Timeline' },
  { name: 'event', label: 'Event-Detail' },
  { name: 'diff', label: 'Diff-Viewer' },
  { name: 'beleg', label: 'Beleg-Ansicht' },
  { name: 'selftest', label: 'Netzwerk-Selbsttest' },
  { name: 'policy', label: 'Policy-Editor' },
  { name: 'export', label: 'Export-Center' },
  { name: 'readiness', label: 'Audit-Readiness' },
];

function renderView(name: RouteName, params: string[]): JSX.Element {
  switch (name) {
    case 'sessions':
      return <SessionListView />;
    case 'live':
      return <LiveView />;
    case 'projekte':
      return <ProjekteView />;
    case 'timeline':
      return <SessionTimelineView params={params} />;
    case 'event':
      return <EventDetailView params={params} />;
    case 'diff':
      return <DiffView params={params} />;
    case 'beleg':
      return <BelegView />;
    case 'selftest':
      return <SelftestView />;
    case 'policy':
      return <PolicyView />;
    case 'export':
      return <ExportView />;
    case 'readiness':
      return <ReadinessView />;
  }
}

export function App(): JSX.Element {
  const [route, setRoute] = useState(() => parseHash(window.location.hash));
  const [wizardOffen, setWizardOffen] = useState(false);

  useEffect(() => {
    const onHashChange = (): void => setRoute(parseHash(window.location.hash));
    window.addEventListener('hashchange', onHashChange);
    return () => window.removeEventListener('hashchange', onHashChange);
  }, []);

  // Erststart-Automatik: Wizard nur öffnen, wenn der „erledigt"-Marker fehlt
  // UND noch kein Adapter installiert ist (Kriterium aus wizard.ts). Bei
  // IPC-Fehler/fehlender Brücke bleibt er zu (drängt sich nicht auf).
  useEffect(() => {
    let aktiv = true;
    const marker = localStorageMarker();
    if (marker.lesen()) {
      return;
    }
    let api;
    try {
      api = getApi();
    } catch {
      return;
    }
    api
      .getSetupStatus()
      .then((res) => {
        if (aktiv && sollWizardAutomatischOeffnen(res.ok ? res.data : null, false)) {
          setWizardOffen(true);
        }
      })
      .catch(() => {
        /* Status unbekannt — Wizard bleibt zu. */
      });
    return () => {
      aktiv = false;
    };
  }, []);

  const wizardFertig = (): void => {
    localStorageMarker().schreiben();
    setWizardOffen(false);
  };

  // Schließen ohne Abschluss (Überspringen, X, Escape, Overlay-Klick) setzt
  // ebenfalls den „erledigt"-Marker: Der Wizard drängt sich danach NICHT bei
  // jedem Start erneut auf. Er bleibt jederzeit
  // über den „Einrichtung"-Knopf erreichbar.
  const wizardSchliessen = (): void => {
    localStorageMarker().schreiben();
    setWizardOffen(false);
  };

  return (
    <div class="layout">
      <header class="kopf">
        <div class="kopf__marke">
          <span class="kopf__logo" aria-hidden="true">
            ◆
          </span>
          <span>AuditWall</span>
          <button
            type="button"
            class="kopf__einrichtung"
            onClick={() => setWizardOffen(true)}
            aria-haspopup="dialog"
          >
            Einrichtung
          </button>
        </div>
        <p class="kopf__unterzeile">Lokale Audit-Akte: kein Port, keine Cloud, keine Telemetrie.</p>
      </header>

      <OnboardingWizard
        offen={wizardOffen}
        onSchliessen={wizardSchliessen}
        onFertig={wizardFertig}
      />

      {/* App-weite Agent-Überwachung: Auto-Popup bei neuer Aus-Session +
          Auto-Öffnen des Log-Ordners bei Sitzungsende. Immer eingehängt, damit
          sie unabhängig von der aktuellen Ansicht reagiert. */}
      <AgentUeberwachung pausiert={wizardOffen} />

      <nav class="nav" aria-label="Hauptnavigation">
        <ul>
          {NAV.map((eintrag) => (
            <li key={eintrag.name}>
              <a
                href={buildHash(eintrag.name)}
                class={route.name === eintrag.name ? 'nav__link nav__link--aktiv' : 'nav__link'}
                aria-current={route.name === eintrag.name ? 'page' : undefined}
              >
                {eintrag.label}
              </a>
            </li>
          ))}
        </ul>
      </nav>

      <main class="inhalt" tabindex={-1}>
        <HookWarnung pausiert={wizardOffen} />
        {renderView(route.name, route.params)}
      </main>
    </div>
  );
}
