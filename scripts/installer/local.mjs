import { readFile, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { operatorInstaller, developmentTarget, previewTarget } from '@runeditrun/rer/operator-installer';
import { selectLocalState } from '@runeditrun/rer/local/state';
import { commandAdapter as createCommandAdapter } from '@runeditrun/rer/adapter';
import { ownerDeploy } from '@runeditrun/rer/deploy';
import { localInstaller } from '@runeditrun/rer/local-installer';
import { browserInstaller, browserSignIn } from './auth-signin.mjs';
import * as model from './ui/seed.mjs';
import { portability } from './transfer.mjs';

export { selectLocalState };
const foundation = operatorInstaller({
 database: 'auth', features: model.features,
 async prepare({ root, input, store }) {
  // export and import run prepare without answers; the saved branding stays.
  if (input.APP_NAME === undefined && input.PRIMARY_COLOR === undefined) return;
  const path = join(root, 'src/branding.json');
  const previous = await readFile(path, 'utf8');
  const branding = JSON.parse(previous);
  const next = JSON.stringify({ ...branding, name: input.APP_NAME ?? branding.name, primaryColor: input.PRIMARY_COLOR ?? branding.primaryColor }, null, 2) + '\n';
  if (next === previous) return;
  await store.step('Saving application branding');
  await writeFile(path, next);
 },
});
// Auth claims the owner through the emitted Worker during setup. The managed
// dev command supplies its own Vite target after setup.
const lifecycle = { ...foundation, ...localInstaller({ ...foundation.hooks, start: previewTarget, signIn: browserSignIn }), install: browserInstaller(foundation.install) };
// Append newly declared managed secrets on setup reruns; the shared writer
// preserves existing generated values and unchanged settings bytes.
lifecycle.settings.keepExisting = false;
export const adapter = lifecycle;
export const { install } = lifecycle;
export const commandAdapter = createCommandAdapter(lifecycle, {
 dev: developmentTarget, preview: previewTarget, verify: ['pnpm', ['run', 'verify:app']], deploy: ownerDeploy('deploy.json', lifecycle),
 // The SWA extension journey uses the full Chromium channel in headless mode.
 browser: { headless: false },
 mailOffSignIn: 'rer signin',
 portability,
 setup: { manifestFile: 'rer-setup.json' }, browserModule: 'scripts/installer/ui/seed.mjs',
 // The run site (run-auth.com): the approved homepage, /run and the docs, built by rer build --site.
 site: { entry: 'src/site/pages.tsx', output: 'dist/site', declaration: 'deploy-site.json', config: 'vite.site.config.mjs' },
 // Local dev identity: the local-only Worker entry, the build output rer build
 // scans for the dev layer, and the kept end-to-end email-link test.
 devIdentity: { entry: 'src/server.dev.ts', output: ['dist'], emailLinkTest: 'tests/email-link.mjs' },
 localOnlyKeys: ['RER_DEV_ORIGIN', 'RER_DEV_IDENTITY'],
 // A fresh checkout serves on localhost: WebAuthn refuses 127.0.0.1 as a relying-party ID,
 // so passkeys need a domain. A saved origin and an explicit --host keep theirs.
 host: 'localhost',
 product: model.product.name, input: { names: { email: 'OWNER_EMAIL', name: 'displayName' }, async defaults(root) { const branding = JSON.parse(await readFile(join(root, 'src/branding.json'), 'utf8')); return { APP_NAME: branding.name, PRIMARY_COLOR: branding.primaryColor }; } },
});
