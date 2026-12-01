#!/usr/bin/env node
import {createHash,randomUUID,webcrypto} from 'node:crypto';
import {chmod,mkdir,readFile,rename,rm,writeFile} from 'node:fs/promises';
import {homedir} from 'node:os';
import {isAbsolute,join} from 'node:path';
import {setTimeout as delay} from 'node:timers/promises';

const {subtle}=webcrypto,curve={name:'ECDSA',namedCurve:'P-256'},algorithm={name:'ECDSA',hash:'SHA-256'};
const digest=value=>createHash('sha256').update(value).digest('base64url');
const encode=value=>Buffer.from(value).toString('base64url');
const isId=value=>typeof value==='string'&&/^[A-Za-z0-9_-]{43}$/.test(value);

function issuerUrl(value) {
 const url=new URL(value);
 const local=['localhost','127.0.0.1','[::1]'].includes(url.hostname);
 if((url.protocol!=='https:'&&!(local&&url.protocol==='http:'))||url.username||url.password||
  url.search||url.hash||!/^\/(?:org\/[a-f0-9]{32}\/?)?$/.test(url.pathname)) {
  throw new Error('Use the HTTPS Auth issuer shown on Sign-in methods (HTTP is allowed on localhost).');
 }
 return url.href.replace(/\/$/,'');
}

const sign=(key,message)=>subtle.sign(algorithm,key,Buffer.from(JSON.stringify(message)));

async function pair(file,issuer,challenge) {
 if(!isId(challenge))throw new Error('Copy the pairing command from Auth.');
 let stored;
 try {stored=JSON.parse(await readFile(file,'utf8'));}
 catch(error){if(error.code!=='ENOENT')throw error;}
 const generated=stored?null:await subtle.generateKey(curve,true,['sign','verify']);
 const privateKey=stored?await subtle.importKey('jwk',stored.key,curve,true,['sign']):generated.privateKey;
 const key=stored?.key??await subtle.exportKey('jwk',privateKey);
 const publicPoint=Buffer.concat([Buffer.from([4]),Buffer.from(key.x,'base64url'),Buffer.from(key.y,'base64url')]);
 const publicKey=encode(publicPoint),id=digest(publicKey),pairingId=digest(challenge);
 const signature=await sign(privateKey,['run-auth-linux-pair-v1',issuer,challenge]);
 const temporary=file+'.'+randomUUID();
 try {
  await writeFile(temporary,JSON.stringify({key,id,pairingId}),{mode:0o600,flag:'wx'});
  await rename(temporary,file);
 } finally {await rm(temporary,{force:true});}
 process.stdout.write(encode(Buffer.concat([publicPoint,Buffer.from(signature)]))+'\n');
}

async function checkIn(file,issuer) {
 const {key,id,pairingId}=JSON.parse(await readFile(file,'utf8'));
 const privateKey=await subtle.importKey('jwk',key,curve,false,['sign']);
 const issuedAt=Date.now(),signature=encode(await sign(privateKey,['run-auth-linux-check-in-v1',issuer,id,pairingId,issuedAt]));
 const response=await fetch(issuer+'/api/auth/devices/check-in',{
  method:'POST',headers:{'content-type':'application/json',origin:new URL(issuer).origin},
  body:JSON.stringify({id,pairingId,issuedAt,signature}),redirect:'error',signal:AbortSignal.timeout(10000),
 });
 await response.body?.cancel();
 if(!response.ok)throw new Error(`Auth refused the check-in (HTTP ${response.status}). Check the clock, session and device status in Sign-in methods.`);
}

async function main() {
 const [command,address,arg]=process.argv.slice(2);
 if(!['pair','check-in','watch'].includes(command)||!address)throw new Error('Usage: node linux-device.mjs pair ISSUER CHALLENGE | check-in ISSUER | watch ISSUER [SECONDS]');
 const issuer=issuerUrl(address),xdg=process.env.XDG_STATE_HOME;
 const directory=join(xdg&&isAbsolute(xdg)?xdg:join(homedir(),'.local','state'),'run-auth-device');
 const file=join(directory,digest(issuer)+'.json');
 if(command==='pair') {
  await mkdir(directory,{recursive:true,mode:0o700});
  await chmod(directory,0o700);
  return pair(file,issuer,arg);
 }
 if(command==='check-in') {
  await checkIn(file,issuer);
  process.stdout.write('Check-in accepted.\n');
  return;
 }
 const seconds=Number(arg??30);
 if(!Number.isSafeInteger(seconds)||seconds<1||seconds>60)throw new Error('Choose a check-in interval from 1 to 60 seconds.');
 for(;;) {
  try {await checkIn(file,issuer);}
  catch(error){console.error(error.code==='ENOENT'?'Pair this connector in Auth first.':error.message);}
  await delay(seconds*1000);
 }
}

main().catch(error=>{
 console.error(error.code==='ENOENT'?'Pair this connector in Auth first.':error.message);
 process.exitCode=1;
});
