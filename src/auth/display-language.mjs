import {cookie,cookies,fail,json,one,requireSession,run,scopedCookieName,session} from './core.mjs';
import {sessionGuard} from './profiles/profile.mjs';

export const isDisplayLanguage=value=>value==='en'||value==='es'||value==='ar';

const languageCookie=ctx=>scopedCookieName(ctx,ctx.local?'auth_language':'__Host-auth_language');
export const previewLanguageCookie=(ctx,language)=>cookie(ctx,languageCookie(ctx),language,30*86400);

export function browserLanguage(ctx,request) {
 const preview=cookies(request)[languageCookie(ctx)];
 if(isDisplayLanguage(preview))return preview;
 const ranges=(request.headers.get('accept-language')??'').split(',').map(range=>{
  const [tag,quality]=range.trim().toLowerCase().split(';');
  return {language:tag.split('-')[0],quality:quality===undefined?1:Number(quality.trim().replace(/^q=/,''))};
 });
 return ranges.sort((a,b)=>b.quality-a.quality)
  .find(({language,quality})=>isDisplayLanguage(language)&&quality>0&&quality<=1)?.language??'en';
}

export async function savedDisplayLanguage(ctx,personId) {
 const row=await one(ctx,'SELECT language FROM auth_display_languages WHERE person_id=?',personId);
 return row?.language??null;
}

export async function signInLanguage(ctx,request) {
 const current=await session(ctx,request);
 const saved=current&&await savedDisplayLanguage(ctx,current.person_id);
 return {signedIn:Boolean(current),language:saved??browserLanguage(ctx,request)};
}

export async function saveDisplayLanguage(ctx,request,data) {
 const current=await requireSession(ctx,request);
 const language=data?.language;
 if(!isDisplayLanguage(language))fail('invalid_display_language');
 const guard=sessionGuard(ctx,current);
 const updated=await run(ctx,`INSERT INTO auth_display_languages(person_id,language)
  SELECT ?,? WHERE ${guard.clause} ON CONFLICT(person_id) DO UPDATE SET language=excluded.language`,
  current.person_id,language,...guard.args);
 if(!updated.meta.changes)fail('sign_in_required',401);
 return json({ok:true},200,{'set-cookie':previewLanguageCookie(ctx,language)});
}
