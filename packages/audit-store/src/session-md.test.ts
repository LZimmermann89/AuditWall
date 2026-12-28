import { describe, expect, it } from 'vitest';

import { generateSessionMd } from './session-md.js';
import type { SessionManifest } from './store.js';
import { makeEvent } from './testing/fixtures.js';
import type { AuditEvent } from './schema.js';

function festesManifest(): SessionManifest {
  return {
    schema_version: '0.1.0',
    workspace: 'firma-x',
    session: {
      session_id: 'abc123',
      agent: { name: 'claude-code', version: 'unknown', model: 'claude-sonnet' },
      cwd: '/tmp/projekt',
      started_at: '2026-07-05T14:32:10.000Z',
      ended_at: '2026-07-05T14:33:22.000Z',
    },
    tool_version: '0.1.0',
    redaction_mode: 2,
    machine_name: 'sha256:0123456789abcdef',
    user_id: null,
    repo_hash: null,
    hook_config_hash: null,
    build_hash: null,
    sbom_hash: null,
    network_selftest: null,
    created_at: '2026-07-05T14:32:10.000Z',
    finalized_at: '2026-07-05T14:33:22.000Z',
    files: {},
    hash_chain: { valid: true, event_count: 5 },
  };
}

function festeEvents(): AuditEvent[] {
  const id = (n: number): string => `evt_01ARZ3NDEKTSV4RRFFQ69G5FA${String.fromCharCode(65 + n)}`;
  return [
    makeEvent({
      event_id: id(0),
      event_type: 'session.start',
      time: { observed_at: '2026-07-05T14:32:10.000Z' },
      explanation: { summary: '', basis: [] },
    }),
    makeEvent({
      event_id: id(1),
      event_type: 'prompt.user',
      prompt: {
        text_redacted: 'Bitte behebe den Fehler in der Login-Prüfung\nund führe die Tests aus.',
      },
      time: { observed_at: '2026-07-05T14:32:22.000Z' },
      explanation: { summary: '', basis: [] },
    }),
    makeEvent({
      event_id: id(2),
      event_type: 'tool.pre',
      tool: { name: 'Edit', input_redacted: { file_path: 'src/auth.ts' }, response_redacted: null },
      time: { observed_at: '2026-07-05T14:32:33.000Z' },
      explanation: {
        summary: 'Die KI plant eine Änderung an src/auth.ts.',
        basis: ['tool_input.file_path'],
      },
    }),
    makeEvent({
      event_id: id(3),
      event_type: 'tool.post',
      time: { observed_at: '2026-07-05T14:33:01.000Z', duration_ms: 14_000 },
      risk: { score: 6, level: 'medium', signals: ['auth-code-betroffen'] },
      explanation: {
        summary: 'Die KI hat npm test ausgeführt. Ergebnis: 12 passed, 1 failed.',
        basis: ['tool_input.command', 'exit_code', 'stdout'],
      },
    }),
    makeEvent({
      event_id: id(4),
      event_type: 'session.end',
      time: { observed_at: '2026-07-05T14:33:22.000Z' },
      explanation: { summary: '', basis: [] },
    }),
  ];
}

describe('generateSessionMd', () => {
  it('erzeugt die deutsche Timeline (Snapshot)', () => {
    const md = generateSessionMd(festeEvents(), festesManifest(), { hashChainStatus: 'gültig' });
    expect(md).toMatchSnapshot();
  });

  it('enthält Kopfbereich, Timeline-Zeiten, Risiko-Hinweis und Fußzeile', () => {
    const md = generateSessionMd(festeEvents(), festesManifest(), { hashChainStatus: 'gültig' });
    expect(md).toContain('# Audit-Session abc123');
    expect(md).toContain('Derivat');
    expect(md).toContain('| Agent | claude-code (Version: unknown) |');
    expect(md).toContain(
      '**14:32:10**: Session gestartet (Agent: claude-code, Modell: claude-sonnet)',
    );
    expect(md).toContain('**14:32:22**: User-Prompt eingereicht');
    expect(md).toContain('**14:32:33**: Tool-Aufruf geplant: Edit');
    expect(md).toContain('⚠️ Risiko: mittel (auth-code-betroffen)');
    expect(md).toContain('**14:33:22**: Session beendet');
    expect(md).toContain('Hash-Kette: gültig');
    expect(md).toContain('Es wurden keine Daten übertragen');
  });

  it('weist den Erfassungsgrad ehrlich pro Adapter aus (Claude vs. Codex)', () => {
    // Claude: vollständiger Lebenszyklus, aber keine Modell-„Gedanken".
    const claudeMd = generateSessionMd(festeEvents(), festesManifest(), {
      hashChainStatus: 'gültig',
    });
    expect(claudeMd).toContain('## Erfassungsgrad');
    expect(claudeMd).toContain('Adapter: Claude Code (Agent-Kennung `claude-code`)');
    // Real erfasste Ereignisarten kommen aus den TATSÄCHLICHEN Events.
    expect(claudeMd).toContain(
      'In dieser Session real erfasste Ereignisarten: prompt.user, session.end, session.start, tool.post, tool.pre',
    );

    // Codex: identische Events, aber die Lücken dieses Agenten.
    const codexManifest = festesManifest();
    codexManifest.session.agent = { name: 'codex', version: 'unknown', model: 'gpt-x' };
    const codexMd = generateSessionMd(festeEvents(), codexManifest, { hashChainStatus: 'gültig' });
    expect(codexMd).toContain('Adapter: Codex (Agent-Kennung `codex`)');
    expect(codexMd).toContain('Nicht (verlässlich) erfasst:');
    expect(codexMd).toContain('der Exit-Code von Shell-Befehlen');
    expect(codexMd).toContain('mit `/hooks` vertraut');
  });

  it('setzt die Fußzeile nach Vorgabe des Aufrufers', () => {
    const ungueltig = generateSessionMd([], festesManifest(), { hashChainStatus: 'ungültig' });
    expect(ungueltig).toContain('Hash-Kette: ungültig');
    const ungeprueft = generateSessionMd([], festesManifest());
    expect(ungeprueft).toContain('Hash-Kette: nicht geprüft');
    expect(ungeprueft).toContain('_Noch keine Events aufgezeichnet._');
  });

  it('kürzt lange redigierte Prompt-Auszüge auf eine Zeile', () => {
    const langerText = 'Sehr langer Prompt '.repeat(20);
    const md = generateSessionMd(
      [
        makeEvent({
          event_type: 'prompt.user',
          prompt: { text_redacted: langerText },
          time: { observed_at: '2026-07-05T14:32:22.000Z' },
        }),
      ],
      festesManifest(),
    );
    const zeile = md.split('\n').find((z) => z.includes('User-Prompt eingereicht'));
    expect(zeile).toBeDefined();
    expect(zeile).toContain('…');
    expect((zeile as string).length).toBeLessThan(140);
  });

  it('sagt bei Freigaben und Regelprüfungen nur, was belegt ist', () => {
    const zeileFuer = (ereignis: Parameters<typeof makeEvent>[0]): string => {
      const md = generateSessionMd([makeEvent(ereignis)], festesManifest(), {
        hashChainStatus: 'gültig',
      });
      return md.split('\n').find((z) => z.startsWith('- **')) ?? '';
    };
    const tool = { name: 'Bash', input_redacted: {}, response_redacted: {} };
    const regel = (action: 'allow' | 'flag' | 'ask' | 'block', enforced: boolean): string =>
      zeileFuer({
        event_type: 'policy.decision',
        policy: { action, enforced, event_ref: festeEvents()[0]?.event_id ?? '' },
      });
    expect(zeileFuer({ event_type: 'approval.requested', tool })).toContain(
      'Freigabe angefragt: Bash',
    );
    // Ältere Akten führen die Bitte als `approval.blocked` ohne Kennung.
    expect(zeileFuer({ event_type: 'approval.blocked', tool })).toContain('Freigabe angefragt');
    expect(
      zeileFuer({ event_type: 'approval.blocked', tool: { ...tool, use_id: 'toolu_1' } }),
    ).toContain('Freigabe abgelehnt: Bash');
    expect(regel('allow', false)).toContain('Regelprüfung ohne Einwand');
    expect(regel('flag', false)).toContain('Von einer Regel vermerkt');
    expect(regel('ask', true)).toContain('Von AuditWall zur Freigabe vorgelegt');
    expect(regel('ask', false)).toContain('ohne Wirkung auf die Ausführung');
    expect(regel('block', true)).toContain('Von AuditWall gesperrt');
    expect(regel('block', false)).toContain('ohne Wirkung auf die Ausführung');
  });
});

describe('Zwischenstand', () => {
  it('steht nur in der Timeline einer Sitzung ohne Abschluss', () => {
    const manifest = festesManifest();
    expect(generateSessionMd(festeEvents(), manifest)).not.toContain('Zwischenstand');
    const offen = generateSessionMd(festeEvents(), { ...manifest, finalized_at: null });
    expect(offen).toContain('> Zwischenstand: Die Sitzung war noch nicht abgeschlossen.');
    expect(offen).toContain('## Timeline');
  });
});

describe('Beginn einer Sitzung', () => {
  const zeile = (start?: AuditEvent['start']): string =>
    generateSessionMd(
      [makeEvent({ event_type: 'session.start', ...(start !== undefined ? { start } : {}) })],
      festesManifest(),
      { hashChainStatus: 'gültig' },
    );

  it.each([
    [undefined, 'Session gestartet (Agent: claude-code'],
    ['startup', 'Session gestartet (Agent: claude-code'],
    ['resume', 'Session fortgesetzt (Agent: claude-code'],
    ['compact', 'Gespräch verdichtet, Sitzung läuft weiter (Agent: claude-code'],
    ['clear', 'Session nach dem Leeren des Gesprächs gestartet (Agent: claude-code'],
    ['fork', 'Session als Abzweigung gestartet (Agent: claude-code'],
  ] as const)('nennt den Anlass „%s“', (source, text) => {
    expect(zeile(source === undefined ? undefined : { source })).toContain(text);
  });

  it('nennt die Akte, an die sie anschließt', () => {
    const continues = {
      folder: '2026-07-05-claude-code-abc',
      event_hash: `sha256:${'a'.repeat(64)}`,
    };
    expect(zeile({ source: 'resume', continues })).toContain(
      ', Fortsetzung der Akte 2026-07-05-claude-code-abc',
    );
    expect(zeile({ source: 'resume' })).not.toContain('Fortsetzung der Akte');
  });
});
