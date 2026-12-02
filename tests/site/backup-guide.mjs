import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {mkdir, mkdtemp, readFile, rm, writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {test} from 'node:test';

const guide = await readFile(new URL('../../docs/backup-and-restore.md', import.meta.url), 'utf8');
const commands = heading => [...guide.split(`## ${heading}\n`)[1].split('\n## ')[0].matchAll(/```sh\n([\s\S]*?)```/g)]
  .map(match => match[1]).join('\n');

async function fixture(t) {
  const directory = await mkdtemp(join(tmpdir(), 'auth-backup-guide-'));
  t.after(() => rm(directory, {recursive: true, force: true}));
  const bin = join(directory, 'bin');
  const source = join(directory, 'run-auth');
  const backup = join(source, 'exports/auth.rer');
  const trace = join(directory, 'commands');
  await mkdir(bin);
  await mkdir(join(source, 'exports'), {recursive: true});
  await writeFile(backup, 'archive fixture', {mode: 0o600});
  await writeFile(join(source, '.gitignore'), 'exports/\n');
  await writeFile(join(source, 'branding.json'), '{"name":"Company"}\n');
  await writeFile(trace, '');
  const git = (...args) => {
    const result = spawnSync('git', args, {cwd: source, encoding: 'utf8'});
    assert.equal(result.status, 0, result.stderr);
    return result.stdout.trim();
  };
  git('init', '--quiet');
  git('add', '.');
  git('-c', 'user.name=Test', '-c', 'user.email=test@example.com',
    'commit', '--quiet', '-m', 'Company version [skip ci]');
  const env = {...process.env, PATH: bin + ':' + process.env.PATH, TRACE: trace,
    BACKUP_SOURCE: source, BACKUP_COMMIT: git('rev-parse', 'HEAD'), BACKUP_ARCHIVE: backup,
    OWNER_EMAIL: 'owner@example.com', AUTH_HOST: 'localhost', AUTH_PORT: '4310'};
  // Test the guide's shell control flow with real Git and file operations.
  // The integration archive journeys exercise the actual rer commands.
  await writeFile(join(bin, 'pnpm'), `#!/bin/sh
if [ "$1" = install ]; then
  printf '%s\\n' 'install dependencies' >> "$TRACE"
  touch .dependencies-installed
  exit
fi
[ "$1" = exec ] && [ "$2" = rer ] || exit 92
shift 2
[ -f .dependencies-installed ] || exit 127
exec "$(dirname "$0")/rer" "$@"
`, {mode: 0o700});
  await writeFile(join(bin, 'rer'), `#!/bin/sh
printf '%s\\n' "$1" >> "$TRACE"
[ "$1" != "$FAIL_VERB" ] || exit 4
if [ "$1" = import ]; then
  [ -f "$3" ] || exit 5
  cmp "$3" "$BACKUP_ARCHIVE" || exit 6
fi
`, {mode: 0o700});
  await writeFile(join(source, '.dependencies-installed'), '');
  await writeFile(join(source, '.git/info/exclude'), '.dependencies-installed\n');
  const run = async (heading, extra = {}) => {
    const result = spawnSync('sh', ['-c', commands(heading)], {
      cwd: heading === 'Export' ? source : directory, env: {...env, ...extra}, encoding: 'utf8',
    });
    assert.ifError(result.error);
    return {status: result.status, calls: (await readFile(trace, 'utf8')).trim().split('\n').filter(Boolean)};
  };
  return {directory, source, run};
}

test('backup guide refuses to export a source commit that omits company changes', async t => {
  const {source, run} = await fixture(t);
  await writeFile(join(source, 'branding.json'), '{"name":"New Company Name"}\n');
  const result = await run('Export');
  assert.notEqual(result.status, 0);
  assert.deepEqual(result.calls, []);
});

test('backup guide does not export after a failed stop', async t => {
  const {run} = await fixture(t);
  const result = await run('Export', {FAIL_VERB: 'dev'});
  assert.equal(result.status, 4);
  assert.deepEqual(result.calls, ['dev']);
});

test('restore guide leaves an existing checkout untouched when clone fails', async t => {
  const {directory, run} = await fixture(t);
  await mkdir(join(directory, 'auth-restored'));
  await writeFile(join(directory, 'auth-restored', 'keep'), 'existing installation');
  const result = await run('Restore');
  assert.notEqual(result.status, 0);
  assert.deepEqual(result.calls, []);
});

test('restore guide installs the checkout pin before importing and stops on failure', async t => {
  const {directory, run} = await fixture(t);
  const result = await run('Restore', {FAIL_VERB: 'import'});
  assert.equal(result.status, 4);
  assert.deepEqual(result.calls, ['install dependencies', 'import']);
  await assert.rejects(readFile(join(directory, 'auth-restored', '.rer/recovery/auth.rer')), {code: 'ENOENT'});
});

test('restore guide does not start Auth after failed setup', async t => {
  const {run} = await fixture(t);
  const result = await run('Restore', {FAIL_VERB: 'setup'});
  assert.equal(result.status, 4);
  assert.deepEqual(result.calls, ['install dependencies', 'import', 'setup']);
});
