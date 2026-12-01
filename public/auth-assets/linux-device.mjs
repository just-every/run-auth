#!/usr/bin/env node
import {createHash,randomUUID,webcrypto} from 'node:crypto';
import {chmod,link,mkdir,readFile,rm,writeFile} from 'node:fs/promises';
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

async function loadOrCreateKey(file,pairingId) {
 try {return JSON.parse(await readFile(file,'utf8'));}
 catch(error){if(error.code!=='ENOENT')throw error;}
 const {privateKey,publicKey}=await subtle.generateKey(curve,true,['sign','verify']);
 const key=await subtle.exportKey('jwk',privateKey);
 const id=digest(encode(await subtle.exportKey('raw',publicKey)));
 const temporary=file+'.'+randomUUID();
 try {
  await writeFile(temporary,JSON.stringify({key,id,pairingId}),{mode:0o600,flag:'wx'});
  await link(temporary,file);
 } catch(error) {
  if(error.code!=='EEXIST')throw error;
 } finally {await rm(temporary,{force:true});}
 return JSON.parse(await readFile(file,'utf8'));
}

async function pair(file,issuer,challenge) {
 if(!isId(challenge))throw new Error('Copy the pairing command from Auth.');
 // An abandoned pairing must leave the running check-in command usable.
 const {key}=await loadOrCreateKey(file,digest(challenge));
 const privateKey=await subtle.importKey('jwk',key,curve,false,['sign']);
 const publicPoint=Buffer.concat([Buffer.from([4]),Buffer.from(key.x,'base64url'),Buffer.from(key.y,'base64url')]);
 const signature=await sign(privateKey,['run-auth-linux-pair-v1',issuer,challenge]);
 process.stdout.write(encode(Buffer.concat([publicPoint,Buffer.from(signature)]))+'\n');
}

async function checkIn(file,issuer,selectedPairing) {
 const {key,id,pairingId:originalPairing}=JSON.parse(await readFile(file,'utf8'));
 const pairingId=selectedPairing??originalPairing;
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
 const [command,address,...args]=process.argv.slice(2);
 if(!['pair','check-in','watch'].includes(command)||!address)throw new Error('Usage: node linux-device.mjs pair ISSUER CHALLENGE | check-in ISSUER [--pairing ID] | watch ISSUER [--pairing ID] [SECONDS]');
 const issuer=issuerUrl(address),xdg=process.env.XDG_STATE_HOME;
 const directory=join(xdg&&isAbsolute(xdg)?xdg:join(homedir(),'.local','state'),'run-auth-device');
 const file=join(directory,digest(issuer)+'.json');
 if(command==='pair') {
  await mkdir(directory,{recursive:true,mode:0o700});
  await chmod(directory,0o700);
  return pair(file,issuer,args[0]);
 }
 let pairingId;
 if(args[0]==='--pairing') {
  args.shift();
  pairingId=args.shift();
  if(!isId(pairingId))throw new Error('Copy the check-in command from the paired device in Auth.');
 }
 if(command==='check-in') {
  await checkIn(file,issuer,pairingId);
  process.stdout.write('Check-in accepted.\n');
  return;
 }
 const seconds=Number(args[0]??30);
 if(!Number.isSafeInteger(seconds)||seconds<1||seconds>60)throw new Error('Choose a check-in interval from 1 to 60 seconds.');
 for(;;) {
  try {await checkIn(file,issuer,pairingId);}
  catch(error){console.error(error.code==='ENOENT'?'Pair this connector in Auth first.':error.message);}
  await delay(seconds*1000);
 }
}

main().catch(error=>{
 console.error(error.code==='ENOENT'?'Pair this connector in Auth first.':error.message);
 process.exitCode=1;
});
