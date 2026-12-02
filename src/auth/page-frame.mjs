import copy from '../ui/display-copy.json' with {type:'json'};

// The sign-in card that Auth's small protocol documents (email confirmation, app
// sign-out) share with /signin: same stylesheets, mark and door, no script.
import {brandingStylesheet,defaultBranding} from './branding.mjs';
import {escapeHtml} from '../modules/operator-auth/http.mjs';

export const FRAME_SOURCES="style-src 'self'; font-src 'self'; img-src 'self'";
export const framedPage=(title,body,language='en',branding=defaultBranding)=>`<!doctype html><html lang="${language}" dir="${language==='ar'?'rtl':'ltr'}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="color-scheme" content="light dark"><title>${title}</title><link rel="icon" href="/brand/mark.svg" type="image/svg+xml"><link rel="stylesheet" href="/fonts/fonts.css"><link rel="stylesheet" href="/rer-theme.css"><link rel="stylesheet" href="/auth-assets/auth.css"><link rel="stylesheet" href="/auth-assets/signin.css">${brandingStylesheet(branding)}</head><body><main class="app-signin"><img class="signin-door" src="/brand/door.webp" alt="" width="620" height="910"><section class="signin-card"><div class="brand"><img class="brand-mark" src="/brand/mark.svg" alt="" width="32" height="32"><span class="brand-text"><strong>${escapeHtml(branding.name)}</strong><span class="brand-line">${escapeHtml(branding.tagline && branding.tagline!==defaultBranding.tagline ? branding.tagline : copy[language].brand)}</span></span></div>${body}</section></main></body></html>`;
