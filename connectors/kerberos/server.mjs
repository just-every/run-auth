import {execFile} from 'node:child_process';
import {CompactEncrypt} from 'jose';
import {DESKTOP_ALGORITHMS,DESKTOP_NEGOTIATE,DESKTOP_PATH,DESKTOP_TYPE,desktopKey,desktopNonce,desktopPrincipal,desktopRealm,desktopUrl} from '../../src/auth/federation/desktop-protocol.mjs';

const headers={'cache-control':'no-store','referrer-policy':'no-referrer','x-content-type-options':'nosniff',
 'content-security-policy':"default-src 'none'; frame-ancestors 'none'; base-uri 'none'"};
const reply=(res,status,extra={},body='')=>res.writeHead(status,{...headers,...extra}).end(body);

function accept(helper,service,token) {
 return new Promise((resolve,reject)=>{
  const child=execFile(helper,[service],{encoding:'buffer',timeout:5000,maxBuffer:65536},(error,output)=>{
   if(error){reject(error);return;}
   const end=output.indexOf(10);
   if(end<1){reject(new Error('invalid_acceptor_output'));return;}
   resolve({principal:output.subarray(0,end).toString('utf8'),mutualToken:output.subarray(end+1)});
  });
  child.stdin.on('error',reject);
  child.stdin.end(token);
 });
}

export function kerberosHandler({issuer,connectorOrigin,realm,key:encodedKey,helper,local=false}) {
 const auth=desktopUrl(issuer,local),connector=desktopUrl(connectorOrigin,local),key=desktopKey(encodedKey);
 if(!auth||!/^\/(?:org\/[a-f0-9]{32})?$/.test(auth.pathname)||!connector||connector.pathname!=='/'||
    auth.hostname===connector.hostname||!desktopRealm(realm)||!key||!helper)throw new Error('Invalid Kerberos connector configuration');
 const audience=auth.href.replace(/\/$/,''),returnUrl=audience+DESKTOP_PATH+'/return';
 const service=`HTTP/${connector.hostname}@${realm}`;
 const fallback=new URL(audience+'/signin');fallback.searchParams.set('desktop','unavailable');
 let exchanges=0;
 const denied=(res,status,extra={})=>reply(res,status,{'content-type':'text/html; charset=utf-8',...extra},
  `<!doctype html><title>Company desktop sign-in</title><h1>Company desktop sign-in</h1><p><a href="${fallback.href}">Return to Auth to use another sign-in method</a></p>`);
 return async(req,res)=>{
  const url=new URL(req.url,connector.origin),state=url.searchParams.get('state');
  if(req.headers.host!==connector.host||url.origin!==connector.origin||url.pathname!==DESKTOP_NEGOTIATE||!desktopNonce(state))return reply(res,404);
  if(req.method!=='GET')return reply(res,405,{allow:'GET'});
  const authorization=req.headers.authorization;
  if(!authorization)return denied(res,401,{'www-authenticate':'Negotiate'});
  const match=/^Negotiate ([A-Za-z0-9+/]{1,65536}={0,2})$/i.exec(authorization);
  if(!match)return denied(res,403);
  if(exchanges>=16)return denied(res,503,{'retry-after':'1'});
  exchanges++;
  try {
   const {principal,mutualToken}=await accept(helper,service,Buffer.from(match[1],'base64'));
   if(!desktopPrincipal(principal,realm))return denied(res,403);
   const payload=new TextEncoder().encode(JSON.stringify({aud:audience,state,principal,iat:Date.now()}));
   const proof=await new CompactEncrypt(payload).setProtectedHeader({...DESKTOP_ALGORITHMS,typ:DESKTOP_TYPE}).encrypt(key);
   return reply(res,303,{location:`${returnUrl}#${proof}`,...(mutualToken.length?{'www-authenticate':`Negotiate ${mutualToken.toString('base64')}`}:{})});
  } catch {return denied(res,403);}
  finally {exchanges--;}
 };
}
