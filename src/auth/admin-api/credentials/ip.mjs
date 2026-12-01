import {fail} from '../../core.mjs';
import {address,matchedIpRange,normalizeIpRanges} from '../../network-address.mjs';

export function allowedIps(value) {
 const ranges=normalizeIpRanges(value===undefined?[]:value);
 if(!ranges)fail('invalid_admin_service_ips');
 return ranges;
}
// Cloudflare supplies this header at the trusted Worker boundary. Forwarded and
// X-Forwarded-For are deliberately not accepted as alternate address sources.
export function permitsIp(allowlist,request) {
 return !allowlist.length||matchedIpRange(allowlist,address(request.headers.get('cf-connecting-ip')))!==null;
}
