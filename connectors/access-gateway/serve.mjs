import {once} from 'node:events';
import {createAccessGateway} from './server.mjs';

try {
  const port = Number(process.env.AUTH_GATEWAY_PORT ?? 4174);
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error('invalid_port');
  const gateway = await createAccessGateway({
    issuer: process.env.AUTH_GATEWAY_ISSUER,
    origin: process.env.AUTH_GATEWAY_ORIGIN,
    target: process.env.AUTH_GATEWAY_TARGET,
    clientId: process.env.AUTH_GATEWAY_CLIENT_ID,
    clientSecret: process.env.AUTH_GATEWAY_CLIENT_SECRET,
  });
  gateway.listen(port, '127.0.0.1');
  await once(gateway, 'listening');
  const stop = () => gateway.close();
  process.once('SIGINT', stop);
  process.once('SIGTERM', stop);
  console.log('Auth access gateway ready');
} catch {
  console.error('Auth access gateway failed; check its configuration, the Auth issuer and the listener.');
  process.exitCode = 1;
}
