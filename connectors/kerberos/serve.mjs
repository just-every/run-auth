import {readFileSync} from 'node:fs';
import {createServer as http} from 'node:http';
import {createServer as https} from 'node:https';
import {fileURLToPath} from 'node:url';
import {kerberosHandler} from './server.mjs';

const env=process.env;
const local=env.AUTH_DESKTOP_LOCAL==='true';
if(!env.KRB5_KTNAME||env.KRB5RCACHETYPE?.toLowerCase()==='none')throw new Error('A Kerberos keytab and replay cache are required');
const origin=new URL(env.AUTH_DESKTOP_CONNECTOR_ORIGIN);
const handler=kerberosHandler({issuer:env.AUTH_DESKTOP_ISSUER,connectorOrigin:origin.href,realm:env.AUTH_DESKTOP_REALM,
 key:env.AUTH_DESKTOP_KEY,helper:fileURLToPath(new URL('./accept',import.meta.url)),local});
const options={maxHeaderSize:72*1024,headersTimeout:10000,requestTimeout:10000};
const handle=(req,res)=>handler(req,res).catch(()=>res.writeHead(400,{'cache-control':'no-store'}).end());
const server=origin.protocol==='http:'?http(options,handle):https({ ...options,
 cert:readFileSync(env.AUTH_DESKTOP_TLS_CERT),key:readFileSync(env.AUTH_DESKTOP_TLS_KEY),minVersion:'TLSv1.2'},handle);
server.listen(Number(env.AUTH_DESKTOP_PORT||origin.port||(origin.protocol==='https:'?443:80)),local?'127.0.0.1':env.AUTH_DESKTOP_BIND||'127.0.0.1');
