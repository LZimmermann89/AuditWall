import { describe, expect, it } from 'vitest';

import { evaluate } from './engine.js';

const WS = '/home/dev/projekt';

const regeln = (command: string): string[] =>
  evaluate({ tool_name: 'Bash', command, workspace_root: WS, cwd: WS }).matched_rules.map(
    (regel) => regel.id,
  );

const VEROEFFENTLICHEN = 'ask-publish';
const ONLINE = 'ask-cloud-change';
const DATEN = 'ask-container-data-delete';
const RECHNER = 'ask-container-host-access';
const EIGENE = [VEROEFFENTLICHEN, ONLINE, DATEN, RECHNER];

const eigene = (command: string): string[] => regeln(command).filter((id) => EIGENE.includes(id));

describe('Veröffentlichen führt zur Rückfrage', () => {
  it.each([
    'npm publish',
    'npm publish --access public',
    'npm -w packages/cli publish',
    'cd packages/cli && npm publish',
    'pnpm -r publish',
    'pnpm --filter web publish',
    'yarn npm publish',
    'npm unpublish paket@1.0.0',
    'npm dist-tag add paket@1.0.0 latest',
    'npm stage approve 123',
    'cargo publish',
    'cargo yank --version 1.0.0',
    'docker push firma/app:1',
    'docker image push firma/app:1',
    'docker compose push',
    'docker compose -f prod.yml push',
    'docker-compose push',
    'docker build -t firma/app --push .',
    'docker buildx build --push .',
    'podman push firma/app',
    'gh release create v1.0.0 app.zip',
    'gh release -R firma/app upload v1.0.0 app.zip',
    'gh gist create notiz.txt',
    'gh repo create firma/app --public --source .',
    'npx -y npm@latest publish',
    'bash -c "npm publish"',
  ])('%s', (command) => {
    expect(eigene(command)).toEqual([VEROEFFENTLICHEN]);
  });
});

describe('Ändern in einem Online-Dienst führt zur Rückfrage', () => {
  it.each([
    'supabase db push',
    'supabase db push --remote',
    'npx supabase db push',
    'npx supabase@latest db push --yes',
    'pnpm exec supabase functions deploy',
    'pnpm supabase functions deploy',
    'yarn dlx supabase functions delete alt',
    'supabase --workdir backend db push',
    'supabase db reset --linked',
    'supabase db reset --remote=abc',
    'supabase db query --remote "update t set a = 1"',
    'supabase migration repair --status applied 20260101',
    'supabase migration up --linked',
    'supabase storage rm ss:///bilder --remote -r',
    'supabase secrets set KEY=wert',
    'supabase projects delete abc',
    'supabase config push',
    'supabase branches pause test',
    'gh secret set TOKEN',
    'gh workflow run release.yml --ref main',
    'gh run cancel 12',
    'gh pr merge 12 --squash',
    'gh pr create --title x --body y',
    'gh issue comment 3 --body x',
    'gh repo delete firma/app --yes',
    'gh repo edit --visibility public',
    'gh release delete v1.0.0',
    'gh api -X DELETE repos/firma/app',
    'gh api --method=PATCH repos/firma/app -f name=x',
    'gh api -XPUT repos/firma/app/topics',
    'gh api repos/firma/app/issues -f title=x',
    'gh api repos/firma/app/issues --input daten.json',
    "gh api graphql -f query='mutation { a }'",
    "gh api -H 'Accept: x' graphql -F query=@aenderung.graphql",
  ])('%s', (command) => {
    expect(eigene(command)).toEqual([ONLINE]);
  });
});

describe('Löschen von Container-Daten führt zur Rückfrage', () => {
  it.each([
    'docker volume rm pgdata',
    'docker volume prune -f',
    'docker --context prod volume rm pgdata',
    'docker system prune -af --volumes',
    'docker container prune',
    'docker compose down -v',
    'docker compose -p test down --volumes',
    'docker-compose down -v',
    'docker rm -fv datenbank',
    'podman volume rm pgdata',
    'colima delete',
    'colima -p test delete -f',
  ])('%s', (command) => {
    expect(eigene(command)).toEqual([DATEN]);
  });
});

describe('Container mit Zugriff auf den Rechner führen zur Rückfrage', () => {
  it.each([
    'docker run -v /:/host alpine rm -rf /host/etc',
    'docker run --rm --volume ~/Dokumente:/d alpine ls',
    'docker run --volume=$HOME:/h alpine sh',
    'docker run -v ../anderes:/a alpine sh',
    'cd /srv && docker run -v .:/a alpine sh',
    'D=/etc; docker run -v $D:/e alpine sh',
    'docker run -v /var/run/docker.sock:/var/run/docker.sock:ro werkzeug',
    'docker run --mount type=bind,source=/etc,target=/e alpine sh',
    'docker run --privileged alpine sh',
    'docker run --pid=host alpine sh',
    'docker run --pid host alpine sh',
    'docker exec --privileged web sh',
    'docker container create -v /etc:/e alpine',
    'docker compose run -v /etc:/e web sh',
    'podman run -v /etc:/e alpine sh',
  ])('%s', (command) => {
    expect(eigene(command)).toEqual([RECHNER]);
  });
});

describe('Lesen, Bauen und lokale Arbeit bleiben frei', () => {
  it.each([
    'npm install',
    'npm run publish',
    'yarn publish-seite',
    'npm publish --dry-run',
    'npm view paket dist-tags',
    'npm install publish',
    'cargo publish -n',
    'cargo build --release',
    'npx vitest run publish',
    'pnpm exec tsc --noEmit',
    'docker build -t app .',
    'docker compose up -d',
    'docker compose down',
    'docker compose -v',
    'docker rm -f alt',
    'docker volume ls',
    'docker system df -v',
    'docker run --rm -v "$PWD":/app -w /app node:24 npm test',
    'docker run -v pgdata:/var/lib/postgresql/data postgres',
    'cd /srv && docker run -v pgdata:/d postgres',
    'cd /srv && docker run --mount source=pgdata,target=/d postgres',
    'docker run -v ./src:/src:ro alpine ls',
    'docker run -v /etc/localtime:/etc/localtime:ro alpine date',
    'docker run --mount type=bind,source=/etc,target=/e,readonly alpine ls',
    'docker run --mount type=volume,source=pgdata,target=/d alpine ls',
    'docker exec datenbank psql -l',
    'colima status',
    'gh release list',
    'gh release download v1 -p "*.zip"',
    'gh pr view 12 --json state',
    'gh pr checkout 12',
    'gh run watch 12 --exit-status',
    'gh workflow list',
    'gh repo set-default firma/app',
    'gh api repos/firma/app',
    'gh api -X GET search/issues -f q=x',
    "gh api graphql -f query='query { viewer { login } }'",
    'gh pr create --help',
    'supabase start',
    'supabase db push --local',
    'supabase db push --dry-run',
    'supabase db reset',
    'supabase db diff --linked',
    'supabase db query --remote --read-only "select 1"',
    'supabase migration new tabelle',
    'supabase functions serve',
    'supabase secrets list',
    'echo "npm publish"',
    'git commit -m "npm publish vorbereiten"',
  ])('%s', (command) => {
    expect(eigene(command)).toEqual([]);
  });
});
