import { fileURLToPath as __rerTestEntryPath } from 'node:url';
const __rerTestEntry = __rerTestEntryPath(import.meta.resolve('@runeditrun/rer/internal/global/rer.mjs'));
const __rerTestEntryArgs = args => args[1] === 'dev' && !args.some(arg => ['--foreground', '--detach', '--stop', '--help'].includes(arg)) ? [...args, '--foreground'] : args;
import {test} from 'node:test';
import {agentDocsFlow} from '../agent-door/docs-flow.mjs';
import './backup-guide.mjs';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {readFile} from 'node:fs/promises';
import {join} from 'node:path';
import {runInNewContext} from 'node:vm';
import {createServer} from 'vite';
import {RECIPES} from '../../src/auth/catalog/recipes.mjs';

// The run site (run-auth.com) through its public door: `rer build --site` builds the
// homepage, /run, /catalog and every docs page site.json lists.
test("The built public site includes every listed page and shares current recipe verification with Company Apps",async t=>{
 t.diagnostic("rer build --site writes the homepage, Run, app catalog and every listed docs page");
 await checkBuiltRunSite(t);
 t.diagnostic("the public catalog and Company Apps setup show the same verification dates and statuses");
 await checkCatalogVerification(t);
});

async function checkBuiltRunSite(t) {
 const root=join(import.meta.dirname,'..','..');
 const built=spawnSync(process.execPath,__rerTestEntryArgs([__rerTestEntry,'build','--site','--non-interactive']),{cwd:root,encoding:'utf8'});
 assert.equal(built.status,0,built.stderr+built.stdout);
 const site=join(root,'dist/site'),page=path=>readFile(join(site,path),'utf8');
 const home=await page('index.html');
 assert.match(home,/<a class="run-button" href="\/run">Run Auth/);
 assert.match(home,/href="\/docs"/);
 assert.match(home,/href="\/catalog">Browse the app catalog/);
 assert.doesNotMatch(home,/href="\/(signin|setup|app)\b/);
 assert.match(await page('run.html'),/rer dev/);
 const catalog=await page('catalog.html');
 assert.match(catalog,/<h1>App catalog<\/h1>/);
 assert.ok(catalog.includes(`${RECIPES.length} app recipes`));
 for(const recipe of RECIPES){
  const row=catalog.match(new RegExp(`<li data-catalog-recipe="${recipe.id}">.*?<\\/li>`))?.[0];
  assert.ok(row,recipe.id);
  assert.ok(row.includes(`<h2>${recipe.name}</h2>`),recipe.id);
  assert.ok(row.includes(`<dd>${recipe.protocols.join(', ')}</dd>`),recipe.id);
  assert.ok(row.includes(`<dd>${recipe.edition}</dd>`),recipe.id);
  if (recipe.verifiedAt == null) {
   assert.match(row,/<strong>Unverified<\/strong>/);
   assert.doesNotMatch(row,/<time\b/);
  } else {
   const date=new Date(recipe.verifiedAt).toISOString().slice(0,10);
   assert.ok(row.includes(`<time dateTime="${date}">${date}</time>`),recipe.id);
  }
 }
 assert.equal(await page('auth-assets/catalog-status.js'),await readFile(join(root,'public/auth-assets/catalog-status.js'),'utf8'));
 await agentDocsFlow(t,await page('docs/agents.html'));
 const {sections}=JSON.parse(await readFile(join(root,'docs/site.json'),'utf8'));
 const index=await page('docs.html');
 for(const {slug,title} of sections.flatMap(section=>section.pages)){
  assert.ok(index.includes(`href="/docs/${slug}"`),slug);
  assert.ok((await page(`docs/${slug}.html`)).includes(`<h1>${title}</h1>`),slug);
 }
}

async function checkCatalogVerification(t) {
 const vite=await createServer({configFile:'vite.site.config.mjs',server:{middlewareMode:true,watch:null,ws:false},appType:'custom'});
 t.after(()=>vite.close());
 const {RECIPES,catalog}=await vite.ssrLoadModule('/src/auth/catalog/recipes.mjs');
 const {sitePages}=await vite.ssrLoadModule('/src/site/pages.tsx');
 const {renderAuthPage}=await vite.ssrLoadModule('/src/ui/index.ts');
 const now=Date.parse('2026-12-01T12:00:00Z'),day=86400000;
 t.mock.method(Date,'now',()=>now);
 RECIPES.find(recipe=>recipe.id==='salesforce').verifiedAt=null;
 RECIPES.find(recipe=>recipe.id==='slack').verifiedAt=now-90*day-1;
 RECIPES.find(recipe=>recipe.id==='zoom').verifiedAt=now-90*day;
 RECIPES.find(recipe=>recipe.id==='microsoft-365').verifiedAt=now+1;
 RECIPES.find(recipe=>recipe.id==='google-workspace').verifiedAt='2026-11-30';
 const publicPage=sitePages({styles:[]}).pages.find(page=>page.path==='/catalog').html;
 const companyApps=renderAuthPage({page:'apps',isAdmin:true,user:{id:'owner',email:'owner@example.com',name:'Owner',role:'owner'},workforce:{
  catalog:catalog(now),companyApps:[],groups:[],samlKeys:[],idp:{entityId:'https://auth.example.com/saml/metadata',metadataUrl:'/saml/metadata',ssoUrl:'/saml/sso',sloUrl:'/saml/slo'},
 }});
 assert.match(companyApps,/action="\/api\/auth\/catalog\/add"/);
 for (const [html,tag] of [[publicPage,'li'],[companyApps,'div']]) {
  const row=id=>html.match(new RegExp(`<${tag}[^>]*data-catalog-recipe="${id}">.*?(?=<${tag}[^>]*data-catalog-recipe=|</(?:ul|section)>)`))?.[0]??'';
  for (const id of ['salesforce','microsoft-365','google-workspace']) {
   assert.match(row(id),/>Unverified</);
   assert.doesNotMatch(row(id),/<time\b/);
  }
  assert.match(row('slack'),/>Stale<.*<time datetime="2026-09-02">2026-09-02<\/time>/i);
  assert.match(row('zoom'),/<time datetime="2026-09-02">2026-09-02<\/time>/i);
 }
 assert.match(companyApps,/<option value="salesforce">Salesforce · Unverified<\/option>/);
 assert.match(companyApps,/<option value="slack">Slack · Stale<\/option>/);
 const expiry=publicPage.match(/data-verification-expires-at="(\d+)">Verification recorded</)?.[1];
 assert.equal(expiry,String(now));
 assert.match(companyApps,new RegExp(`<option value="zoom" data-verification-expires-at="${expiry}" data-verification-name="Zoom">Zoom · Verified</option>`));
 for (const html of [publicPage,companyApps]) assert.match(html,/src="\/auth-assets\/catalog-status\.js"/);
 const script=await readFile(new URL('../../public/auth-assets/catalog-status.js',import.meta.url),'utf8');
 const publicStatus={textContent:'Verification recorded',dataset:{verificationExpiresAt:expiry}};
 const setupStatus={textContent:'Zoom · Verified',dataset:{verificationExpiresAt:expiry,verificationName:'Zoom'}};
 let currentTime=now,expire;
 runInNewContext(script,{
  Date:{now:()=>currentTime},document:{querySelectorAll:()=>[publicStatus,setupStatus]},window:{addEventListener(){}},
  clearTimeout(){},setTimeout(run,delay){assert.equal(delay,1);expire=run;},
 });
 assert.equal(publicStatus.textContent,'Verified');
 assert.equal(setupStatus.textContent,'Zoom · Verified');
 currentTime+=1;expire();
 assert.equal(publicStatus.textContent,'Stale');
 assert.equal(setupStatus.textContent,'Zoom · Stale');
 const cachedStatus={textContent:'Verification recorded',dataset:{verificationExpiresAt:expiry}};
 runInNewContext(script,{
  Date:{now:()=>currentTime},document:{querySelectorAll:()=>[cachedStatus]},window:{addEventListener(){}},
  clearTimeout(){},setTimeout(){assert.fail('An expired status should not schedule a refresh');},
 });
 assert.equal(cachedStatus.textContent,'Stale');
}
