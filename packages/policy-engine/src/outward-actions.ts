/**
 * Befehle, die über den Rechner hinaus wirken oder Daten in Containern löschen:
 * Pakete und Images veröffentlichen, etwas in einem Online-Dienst anlegen, ändern
 * oder löschen, Volumes entfernen.
 *
 * Die Tabelle deckt die Werkzeuge ab, deren Befehle an ihrer eigenen Hilfe
 * geprüft sind. Weitere Werkzeuge ergänzt eine Regel in policy.json, siehe
 * docs/POLICY.md, Abschnitt 7.
 */

import { unwrapSegment, type CommandSegment } from './classifier.js';

export type OutwardAction = 'publish' | 'cloud' | 'container-data';

/** Schalter, die vor dem Unterbefehl stehen können und einen eigenen Wert tragen. */
const WERT_SCHALTER: Readonly<Record<string, readonly string[]>> = {
  npm: ['-w', '--workspace', '--prefix', '--registry', '--userconfig', '--tag', '--otp'],
  pnpm: ['-F', '--filter', '-C', '--dir', '--registry', '--tag', '--otp'],
  yarn: ['--cwd', '--registry', '--tag'],
  cargo: ['--color', '--config', '-C', '-Z', '--manifest-path'],
  gh: ['-R', '--repo', '-H', '--header', '-q', '--jq', '-X', '--method'],
  supabase: ['--workdir', '--profile', '--output', '-o', '--network-id'],
  colima: ['-p', '--profile'],
  docker: [
    ...['-c', '--context', '-H', '--host', '-l', '--log-level', '--config'],
    // Für `docker compose`, das eigene Schalter vor seinem Unterbefehl hat.
    ...['-f', '--file', '-p', '--project-name', '--profile', '--env-file'],
    ...['--project-directory', '--ansi', '--progress', '--parallel'],
  ],
};

/** Ein Aufruf: die Wörter ohne Schalter, dazu alle Argumente. */
interface Aufruf {
  worte: string;
  args: readonly string[];
}

const hat = (args: readonly string[], schalter: RegExp): boolean =>
  args.some((arg) => schalter.test(arg));

/** Baut aus Wörtern (`'secret set|delete'`) ein Muster für den Anfang des Aufrufs. */
const beginnt = (...befehle: readonly string[]): RegExp =>
  new RegExp(`^(?:${befehle.map((b) => b.replace(/ (.+)$/, ' (?:$1)')).join('|')})(?= |$)`);

const NPM_VEROEFFENTLICHEN = beginnt(
  'publish',
  'npm publish',
  'stage publish|approve',
  'unpublish',
  'deprecate',
  'undeprecate',
  'dist-tag add|rm',
);
const CARGO_VEROEFFENTLICHEN = beginnt('publish', 'yank');

const DOCKER_VEROEFFENTLICHEN = beginnt(
  'push',
  'image push',
  'manifest push',
  'plugin push',
  'compose push|publish',
);
const DOCKER_BAUEN = beginnt('build', 'buildx build|bake|b', 'image build', 'builder build');
const DOCKER_LOESCHT_DATEN = beginnt('volume rm|remove|prune', 'system prune', 'container prune');
/** Löschen mit `-v` auch die Volumes. */
const DOCKER_MIT_VOLUMES = beginnt('rm', 'container rm|remove', 'compose down|rm');

const GH_VEROEFFENTLICHEN = beginnt(
  'release create|new|upload',
  'gist create|new',
  'repo create|new',
);
const GH_AENDERN = new RegExp(
  '^(?:release|gist|repo|secret|variable|workflow|run|cache|pr|issue|label|project|ssh-key|gpg-key) ' +
    '(?:deploy-key |autolink )?' +
    '(?:create|new|add|set|edit|update|upload|delete|delete-asset|remove|rename|archive|unarchive|' +
    'transfer|sync|enable|disable|run|cancel|rerun|close|reopen|merge|ready|review|revert|comment|' +
    'lock|unlock|pin|unpin|update-branch)(?= |$)',
);

/** Wirken immer auf das Projekt in der Cloud. */
const SUPABASE_ONLINE = beginnt(
  'functions deploy|delete',
  'secrets set|unset',
  'projects create|delete',
  'orgs create',
  'branches create|update|pause|unpause|delete',
  'config push',
  'notebooks push',
  'backups restore',
  'domains create|activate|reverify|delete',
  'vanity-subdomains activate|delete',
  'sso add|update|remove',
  'postgres-config update|delete',
  'network-bans remove',
  'network-restrictions update',
  'ssl-enforcement update',
  'encryption update-root-key',
);
/** Je nach Fassung ohne Schalter in der Cloud; nur `--local` schließt das aus. */
const SUPABASE_MEIST_ONLINE = beginnt('db push', 'migration repair');
/** Ohne Schalter auf der lokalen Datenbank. */
const SUPABASE_WAHLWEISE = beginnt(
  'db reset|query',
  'migration up|down|squash',
  'storage cp|mv|rm',
  'seed buckets',
);

function supabase({ worte, args }: Aufruf): OutwardAction | null {
  if (SUPABASE_ONLINE.test(worte)) return 'cloud';
  if (SUPABASE_MEIST_ONLINE.test(worte)) return args.includes('--local') ? null : 'cloud';
  const online = hat(args, /^--(?:remote|linked|db-url|project-ref)(?:=|$)/);
  return SUPABASE_WAHLWEISE.test(worte) && online && !args.includes('--read-only') ? 'cloud' : null;
}

function gh({ worte, args }: Aufruf): OutwardAction | null {
  if (GH_VEROEFFENTLICHEN.test(worte)) return 'publish';
  if (GH_AENDERN.test(worte)) return 'cloud';
  if (!/^api(?= |$)/.test(worte)) return null;
  // Mit Feldern sendet `gh api` von selbst ein POST, bei GraphQL auch zum Lesen.
  const stelle = args.findIndex((arg) => /^(?:-X|--method)/.test(arg));
  const schalter = args[stelle] ?? '';
  const methode =
    /^(?:-X=?|--method=)(.+)$/.exec(schalter)?.[1] ??
    (stelle === -1 ? '' : (args[stelle + 1] ?? ''));
  if (methode !== '') return /^(?:get|head)$/i.test(methode) ? null : 'cloud';
  if (/^api graphql(?= |$)/.test(worte)) return hat(args, /\bmutation\b|^query=@/) ? 'cloud' : null;
  return hat(args, /^(?:-[fF]|--(?:raw-)?field(?:=|$)|--input(?:=|$))/) ? 'cloud' : null;
}

function docker({ worte, args }: Aufruf): OutwardAction | null {
  if (DOCKER_VEROEFFENTLICHEN.test(worte)) return 'publish';
  if (DOCKER_BAUEN.test(worte) || /^compose build(?= |$)/.test(worte)) {
    return hat(args, /^--push(?:=true)?$/) ? 'publish' : null;
  }
  if (DOCKER_LOESCHT_DATEN.test(worte)) return 'container-data';
  const mitVolumes = hat(args, /^(?:-[a-z]*v[a-z]*|--volumes(?:=true)?)$/);
  return DOCKER_MIT_VOLUMES.test(worte) && mitVolumes ? 'container-data' : null;
}

/** Was ein Kommando-Glied nach außen bewirkt, `null` bei allem anderen. */
export function outwardAction(seg: CommandSegment): OutwardAction | null {
  const eff = unwrapSegment(seg);
  let programm = eff.binary.toLowerCase();
  let args = eff.tokens.slice(1);
  // `pnpm supabase db push` startet das Programm aus dem Projekt.
  if ((programm === 'pnpm' || programm === 'yarn') && args[0] === 'supabase') {
    programm = 'supabase';
    args = args.slice(1);
  }
  if (programm === 'podman') programm = 'docker';
  const compose = programm === 'docker-compose';
  if (compose) programm = 'docker';

  const mitWert = WERT_SCHALTER[programm];
  if (mitWert === undefined) return null;
  if (hat(args, /^(?:--dry-run(?:=true)?|--help)$/)) return null;
  const worte = args
    .filter((arg, i) => !arg.startsWith('-') && !mitWert.includes(args[i - 1] ?? ''))
    .slice(0, 4);
  const aufruf: Aufruf = { worte: [...(compose ? ['compose'] : []), ...worte].join(' '), args };

  switch (programm) {
    case 'npm':
    case 'pnpm':
    case 'yarn':
      return NPM_VEROEFFENTLICHEN.test(aufruf.worte) ? 'publish' : null;
    case 'cargo':
      return CARGO_VEROEFFENTLICHEN.test(aufruf.worte) && !args.includes('-n') ? 'publish' : null;
    case 'gh':
      return gh(aufruf);
    case 'supabase':
      return supabase(aufruf);
    case 'colima':
      return /^delete(?= |$)/.test(aufruf.worte) ? 'container-data' : null;
    default:
      return docker(aufruf);
  }
}
