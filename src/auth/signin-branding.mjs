import {fail,json,one,random,requireSession} from './core.mjs';
import {authority,requireAuthority,requireLocalEmail} from './local-email.mjs';

const actions=['/signin-branding/preview','/signin-branding/publish','/signin-branding/rollback'];
export const isSignInBrandingAction=path=>actions.includes(path);

export async function publishedSignInBranding(ctx) {
 const row=await one(ctx,'SELECT published FROM auth_signin_branding WHERE singleton=1');
 return JSON.parse(row?.published??'null');
}

const current=async ctx=>await one(ctx,'SELECT revision,draft,published,previous FROM auth_signin_branding WHERE singleton=1')
 ??{revision:'',draft:null,published:null,previous:null};

export async function signInBrandingModel(ctx) {
 const {revision,draft,published,previous}=await current(ctx);
 return {revision,draft:JSON.parse(draft),published:JSON.parse(published),canRollback:previous!==null};
}

function draftCopy(data) {
 if(typeof data.name!=='string'||typeof data.welcome!=='string')fail('invalid_signin_branding');
 const name=data.name.trim(),welcome=data.welcome.replace(/\r\n?/g,'\n').trim();
 if(!name||name.length>100||welcome.length>500||/[\x00-\x1f\x7f]/.test(name)
  ||/[\x00-\x08\x0b-\x1f\x7f]/.test(welcome))fail('invalid_signin_branding');
 return JSON.stringify({name,welcome});
}

export async function signInBrandingAction(ctx,request,path,data) {
 const s=await requireSession(ctx,request,true);
 requireLocalEmail(ctx,s);
 const state=await current(ctx);
 if(data?.revision!==state.revision)fail('signin_branding_changed',409);

 let {draft,published,previous}=state,event;
 if(path==='/signin-branding/preview') {
  draft=draftCopy(data);
 } else if(path==='/signin-branding/publish') {
  if(draft===null)fail('signin_branding_no_preview',409);
  if(draft!==published)previous=published??'null';
  published=draft;
  draft=null;
  event='signin_branding_published';
 } else {
  if(previous===null)fail('signin_branding_no_rollback',409);
  published=previous==='null'?null:previous;
  previous=null;
  event='signin_branding_rolled_back';
 }

 // Check both the administrator's authority and the reviewed revision at commit.
 const guard=authority(ctx,s,['owner','admin']);
 const write=ctx.db.prepare(`INSERT INTO auth_signin_branding(singleton,revision,draft,published,previous)
  SELECT 1,?,?,?,? WHERE ${guard.clause}
  AND COALESCE((SELECT revision FROM auth_signin_branding WHERE singleton=1),'')=?
  ON CONFLICT(singleton) DO UPDATE SET revision=excluded.revision,draft=excluded.draft,
   published=excluded.published,previous=excluded.previous`)
  .bind(random(),draft,published,previous,...guard.args,state.revision);
 const [result]=await ctx.db.batch(event?[write,ctx.db.prepare(
  'INSERT INTO auth_activity(actor_id,event,created_at) SELECT ?,?,? WHERE changes()=1'
 ).bind(s.person_id,event,ctx.now())]:[write]);
 if(!result.meta.changes) {
  await requireAuthority(ctx,s,guard);
  fail('signin_branding_changed',409);
 }
 return json({ok:true});
}
