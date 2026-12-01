import {createServer} from 'node:http';
import {SAML} from '@node-saml/node-saml';
import {spCredentials} from '../../auth/saml-helpers.mjs';

// A company app at the far edge: a real SAML service provider on its own port.
export async function serviceProvider(t,authOrigin,{validateInResponseTo='never'}={}) {
 const sp=await spCredentials('expenses.localhost');let saml;
 const server=createServer(async(req,res)=>{
  let body='';for await(const chunk of req)body+=chunk;
  if(req.url==='/login'){res.writeHead(302,{location:await saml.getAuthorizeUrlAsync('',undefined,{})});return res.end();}
  if(req.url==='/acs'&&req.method==='POST') {
   try {const {profile}=await saml.validatePostResponseAsync(Object.fromEntries(new URLSearchParams(body)));res.writeHead(200,{'content-type':'text/html'});res.end(`<!doctype html><title>Expenses</title><h1>Signed in as ${profile.email} (${profile.role})</h1><p>Cost center ${profile.cost_center??'none'}</p>`);}
   catch(error){res.writeHead(403,{'content-type':'text/plain'});res.end('Refused: '+error.message);}
   return;
  }
  res.writeHead(404);res.end();
 });
 await new Promise(done=>server.listen(0,'127.0.0.1',done));t.after(()=>new Promise(done=>server.close(done)));
 const origin=`http://localhost:${server.address().port}`;
 const metadata=await (await fetch(authOrigin+'/saml/metadata')).text();
 const idpCert=[...metadata.matchAll(/<ds:X509Certificate>([^<]+)</g)].map(m=>m[1]);
 saml=new SAML({entryPoint:authOrigin+'/saml/sso',issuer:origin,audience:origin,callbackUrl:origin+'/acs',idpCert,idpIssuer:authOrigin+'/saml/metadata',privateKey:sp.key,publicCert:sp.cert,signatureAlgorithm:'sha256',digestAlgorithm:'sha256',identifierFormat:null,disableRequestedAuthnContext:true,wantAssertionsSigned:true,wantAuthnResponseSigned:true,validateInResponseTo});
 return {origin,metadata:saml.generateServiceProviderMetadata(null,sp.cert)};
}
