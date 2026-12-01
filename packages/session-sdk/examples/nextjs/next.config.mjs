import { fileURLToPath } from 'node:url';

export default {
  turbopack: { root: fileURLToPath(new URL('.', import.meta.url)) },
  poweredByHeader: false,
  async headers() {
    return [{
      source: '/:path*',
      headers: [
        { key: 'Cache-Control', value: 'private, no-store' },
        { key: 'Referrer-Policy', value: 'no-referrer' },
        { key: 'X-Frame-Options', value: 'DENY' },
      ],
    }, {
      // Preserve Origin on the logout form's POST without sending a page URL.
      source: '/protected',
      headers: [{ key: 'Referrer-Policy', value: 'strict-origin' }],
    }];
  },
};
