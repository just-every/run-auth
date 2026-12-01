import assert from 'node:assert/strict';
import {execFile,spawn} from 'node:child_process';
import {once} from 'node:events';
import {mkdir,mkdtemp,rm,writeFile} from 'node:fs/promises';
import {createServer} from 'node:net';
import {join} from 'node:path';
import {randomBytes} from 'node:crypto';
import {setTimeout as delay} from 'node:timers/promises';

export const realm='DESKTOP.TEST';
export const connectorHost='desktop.localhost';
const config=(key,value)=>value===undefined?{}:{[key]:value};

function command(file,args,{env=process.env,input}={}) {
 return new Promise((resolve,reject)=>{
  const child=execFile(file,args,{env,timeout:10000},(error,stdout)=>{
   if(error){reject(new Error(`${file} failed (${error.code})`));return;}
   resolve(stdout);
  });
  child.stdin.on('error',()=>{});
  child.stdin.end(input);
 });
}

export async function kerberosRealm(t) {
 const root=new URL('../../.cache/',import.meta.url).pathname;
 await mkdir(root,{recursive:true});
 const directory=await mkdtemp(join(root,'kerberos-realm-'));
 t.after(()=>rm(directory,{recursive:true,force:true}));
 const reserve=createServer().listen(0,'127.0.0.1');await once(reserve,'listening');
 const port=reserve.address().port;await new Promise(resolve=>reserve.close(resolve));
 const krbConf=join(directory,'krb5.conf'),kdcConf=join(directory,'kdc.conf'),keytab=join(directory,'http.keytab');
 await writeFile(krbConf,`[libdefaults]
 default_realm = ${realm}
 dns_lookup_kdc = false
 dns_lookup_realm = false
 dns_canonicalize_hostname = false
 rdns = false
 udp_preference_limit = 1
[realms]
 ${realm} = {
  kdc = 127.0.0.1:${port}
 }
`);
 const modules=process.env.AUTH_KRB5_KDB_MODULE_DIR;
 await writeFile(kdcConf,`[kdcdefaults]
 kdc_listen = 127.0.0.1:${port}
 kdc_tcp_listen = 127.0.0.1:${port}
[realms]
 ${realm} = {
  database_name = ${join(directory,'principal')}
  key_stash_file = ${join(directory,'stash')}
 }
${modules?`[dbmodules]\n db_module_dir = ${modules}\n`:''}`);
 const env={...process.env,KRB5_CONFIG:krbConf,KRB5_KDC_PROFILE:kdcConf,KRB5_KTNAME:keytab,KRB5RCACHETYPE:'dfl',KRB5RCACHEDIR:directory};
 const password=randomBytes(24).toString('base64url');
 await command('kdb5_util',['create','-s'],{env,input:`${password}\n${password}\n`});
 const add=async(principal,keytabFile)=>{
  await command('kadmin.local',['-q',`addprinc -randkey ${principal}`],{env});
  await command('kadmin.local',['-q',`ktadd -k ${keytabFile} ${principal}`],{env});
 };
 await add(`HTTP/${connectorHost}`,keytab);
 const users=['ada','unmapped','suspended'];
 for(const user of users)await add(user,join(directory,`${user}.keytab`));
 const kdc=spawn('krb5kdc',['-n'],{env,stdio:'ignore'});
 const finished=once(kdc,'close');
 t.after(async()=>{kdc.kill();await finished;});
 const credentials=user=>({...env,KRB5CCNAME:`FILE:${join(directory,`${user}.cache`)}`});
 const kinit=user=>command('kinit',['-k','-t',join(directory,`${user}.keytab`),user],{env:credentials(user)});
 for(let attempt=0;;attempt++) {
  try {await kinit(users[0]);break;}
  catch(error){if(attempt===20||kdc.exitCode!==null)throw error;await delay(50);}
 }
 for(const user of users.slice(1))await kinit(user);
 const helper=join(directory,'accept');
 const flags=(await command('krb5-config',['--cflags','--libs','gssapi'])).trim().split(/\s+/);
 await command('cc',['-Wall','-Wextra','-Werror','-o',helper,new URL('../../connectors/kerberos/accept.c',import.meta.url).pathname,...flags]);
 const previous=Object.fromEntries(['KRB5_CONFIG','KRB5_KTNAME','KRB5RCACHETYPE','KRB5RCACHEDIR'].map(key=>[key,process.env[key]]));
 for(const key of Object.keys(previous))process.env[key]=env[key];
 t.after(()=>{for(const [key,value] of Object.entries(previous)){if(value===undefined)delete process.env[key];else Object.assign(process.env,config(key,value));}});
 return {helper,credentials,async negotiate(url,user){
  const location=await command('curl',['--silent','--show-error','--noproxy','*','--negotiate','-u',':','--output','/dev/null','--write-out','%{http_code}\n%{redirect_url}',
   '--resolve',`${url.hostname}:${url.port}:127.0.0.1`,url.href],{env:credentials(user)});
  const [status,target]=location.split('\n');
  assert.equal(status,'303','the private connector should accept the Kerberos ticket');
  return new URL(target);
 }};
}
