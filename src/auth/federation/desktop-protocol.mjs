// Shared wire format for the private Kerberos connector and the Auth Worker.
export const DESKTOP_PATH='/auth/identity/desktop';
export const DESKTOP_NEGOTIATE='/negotiate';
export const DESKTOP_TYPE='auth-desktop+jwe';
export const DESKTOP_ALGORITHMS={alg:'dir',enc:'A256GCM'};
export const DESKTOP_PROOF_AGE=60_000;
export const desktopNonce=value=>typeof value==='string'&&/^[A-Za-z0-9_-]{43}$/.test(value);
export const desktopRealm=value=>typeof value==='string'&&/^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$/.test(value);
export const desktopPrincipal=(value,realm)=>typeof value==='string'&&/^[A-Za-z0-9_.-]{1,256}@[A-Za-z0-9.-]+$/.test(value)&&value.endsWith('@'+realm);

export function desktopKey(value) {
 if(!desktopNonce(value))return null;
 const key=Uint8Array.from(atob(value.replace(/-/g,'+').replace(/_/g,'/')),character=>character.charCodeAt(0));
 return key.length===32?key:null;
}

export function desktopUrl(value,local=false) {
 let url;
 try {url=new URL(value);}catch{return null;}
 if(url.username||url.password||url.search||url.hash)return null;
 if(url.protocol==='https:'||local&&url.protocol==='http:'&&(url.hostname==='localhost'||url.hostname.endsWith('.localhost')||url.hostname==='127.0.0.1'))return url;
 return null;
}
