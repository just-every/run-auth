import {fail,utf8} from '../core.mjs';
import {seal,unseal} from '../keys.mjs';

const algorithm='Ed25519', keyType='ssh-ed25519', certType='ssh-ed25519-cert-v01@openssh.com';
const sshsig=utf8.encode('SSHSIG'), namespace='auth-ssh';
const signatureLength=64;
const empty=new Uint8Array();
const b64=bytes=>btoa(String.fromCharCode(...bytes));
const decode=value=>Uint8Array.from(atob(value),char=>char.charCodeAt(0));
const keyLabel=ctx=>'ssh-ca:'+ctx.organizationId;
const randomBytes=count=>crypto.getRandomValues(new Uint8Array(count));

function concat(...parts) {
 const bytes=new Uint8Array(parts.reduce((length,part)=>length+part.length,0));
 let offset=0;
 for(const part of parts){bytes.set(part,offset);offset+=part.length;}
 return bytes;
}

function uint32(value) {
 const bytes=new Uint8Array(4);
 new DataView(bytes.buffer).setUint32(0,value);
 return bytes;
}

function uint64(value) {
 const bytes=new Uint8Array(8);
 new DataView(bytes.buffer).setBigUint64(0,BigInt(value));
 return bytes;
}

// OpenSSH strings are length-prefixed byte sequences (RFC 4251).
function field(value) {
 const bytes=typeof value==='string'?utf8.encode(value):value;
 return concat(uint32(bytes.length),bytes);
}

const publicPrefix=concat(field(keyType),uint32(32));
const startsWith=(bytes,prefix)=>prefix.every((byte,index)=>bytes[index]===byte);

export function publicKey(value) {
 const match=typeof value==='string'&&value.length<=1024&&/^ssh-ed25519[ \t]+([A-Za-z0-9+/]{68})(?:[ \t]+[^\r\n]*)?$/.exec(value.trim());
 if(!match)fail('invalid_ssh_public_key');
 const blob=decode(match[1]);
 if(!startsWith(blob,publicPrefix))fail('invalid_ssh_public_key');
 return blob;
}

export const proofMessage=transaction=>'Auth SSH certificate request '+transaction;

// OpenSSH ssh-keygen -Y sign, using PROTOCOL.sshsig with SHA-512. Matching
// the exact prefix also checks the key, namespace, version and all lengths.
export async function verifyProof(blob,transaction,armored) {
 const match=typeof armored==='string'&&armored.length<=1024&&/^-----BEGIN SSH SIGNATURE-----\r?\n([A-Za-z0-9+/=\r\n]+)\r?\n-----END SSH SIGNATURE-----$/.exec(armored.trim());
 if(!match)fail('invalid_ssh_key_proof',403);
 let signature;
 try{signature=decode(match[1].replace(/[\r\n]/g,''));}catch{fail('invalid_ssh_key_proof',403);}
 const signatureType=field(keyType);
 const signatureSize=uint32(signatureLength);
 const prefix=concat(sshsig,uint32(1),field(blob),field(namespace),field(empty),field('sha512'),
  uint32(signatureType.length+signatureSize.length+signatureLength),signatureType,signatureSize);
 if(signature.length!==prefix.length+signatureLength||!startsWith(signature,prefix))fail('invalid_ssh_key_proof',403);
 const hash=new Uint8Array(await crypto.subtle.digest('SHA-512',utf8.encode(proofMessage(transaction))));
 const message=concat(sshsig,field(namespace),field(empty),field('sha512'),field(hash));
 const key=await crypto.subtle.importKey('raw',blob.slice(publicPrefix.length),algorithm,false,['verify']);
 if(!await crypto.subtle.verify(algorithm,key,signature.slice(prefix.length),message))fail('invalid_ssh_key_proof',403);
}

export async function generateCA(ctx) {
 const keys=await crypto.subtle.generateKey(algorithm,true,['sign','verify']);
 const blob=concat(field(keyType),field(new Uint8Array(await crypto.subtle.exportKey('raw',keys.publicKey))));
 return {
  publicKey:`${keyType} ${b64(blob)} auth-ssh-ca`,
  sealedPrivate:await seal(ctx,keyLabel(ctx),await crypto.subtle.exportKey('jwk',keys.privateKey)),
 };
}

// OpenSSH PROTOCOL.certkeys. The single principal is scoped to one server
// group and person, and only PTY allocation is enabled in the certificate.
export async function signCertificate(ctx,ca,blob,principal) {
 const key=await crypto.subtle.importKey('jwk',await unseal(ctx,keyLabel(ctx),ca.sealed_private),algorithm,false,['sign']);
 const serial=new DataView(randomBytes(8).buffer).getBigUint64(0);
 const validAfter=Math.floor(ctx.now()/1000), validBefore=validAfter+600;
 const body=concat(field(certType),field(randomBytes(32)),field(blob.slice(publicPrefix.length)),uint64(serial),uint32(1),
  field(`${principal}:${serial}`),field(field(principal)),uint64(validAfter),uint64(validBefore),field(empty),
  field(concat(field('permit-pty'),field(empty))),field(empty),field(publicKey(ca.public_key)));
 const signature=new Uint8Array(await crypto.subtle.sign(algorithm,key,body));
 const certificate=`${certType} ${b64(concat(body,field(concat(field(keyType),field(signature)))))}\n`;
 const fingerprint='SHA256:'+b64(new Uint8Array(await crypto.subtle.digest('SHA-256',blob))).replace(/=+$/,'');
 return {certificate,serial:String(serial),expiresAt:validBefore*1000,fingerprint};
}
