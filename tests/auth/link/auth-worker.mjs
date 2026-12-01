// Auth's runtime on a real clock. Apps are reached through the APP binding;
// mail lands in test_mail (the only faked edge besides that network hop).
import {createAuthRuntime,maintainAuth} from '../../../src/auth/index.mjs';
import {authResponse} from '../../../src/auth.server.ts';
import {AUTH_ORIGIN,APP_ORIGIN} from './origins.mjs';
const SECRET='1a'.repeat(32);
function runtime(env,background) {
 return createAuthRuntime({db:env.DB,origin:AUTH_ORIGIN,secret:SECRET,local:false,waitUntil:work=>background.push(work),
  linkFetch:async(input,init)=>{
   const request=new Request(input,init),url=new URL(request.url);
   if(url.origin===APP_ORIGIN)return env.APP.fetch(request);
   // Scripted apps answer from the test process; 599 is its "no such app".
   const response=env.SCRIPTED?await env.SCRIPTED.fetch(request):null;
   if(!response||response.status===599)throw new TypeError('network unreachable');
   return response;
  },
  mail:async message=>{await env.DB.prepare('INSERT INTO test_mail(message) VALUES(?)').bind(JSON.stringify(message)).run();}});
}
export default {
 async fetch(request,env) {
  // Tests observe finished background work (mail, logout deliveries) with each response.
  const background=[],url=new URL(request.url);
  if(url.pathname==='/app'||url.pathname==='/app/account') {
   const headers=new Headers(request.headers);headers.set('host',url.host);
   return authResponse(new Request(request,{headers}),{DB:env.DB,AUTH_ORIGIN,AUTH_ENCRYPTION_KEY:SECRET},{waitUntil:work=>background.push(work)});
  }
  const response=url.pathname==='/__test/maintain'?(await maintainAuth(runtime(env,background).context),new Response(null,{status:204})):await runtime(env,background).fetch(request)??new Response(null,{status:404});
  await Promise.allSettled(background);
  return response;
 },
};
