import type {AuthRuntime} from './index.mjs';
type Context = AuthRuntime['context'];
export type DisplayLanguage = 'en' | 'es' | 'ar';
export function isDisplayLanguage(value: unknown): value is DisplayLanguage;
export function browserLanguage(ctx: Context, request: Request): DisplayLanguage;
export function previewLanguageCookie(ctx: Context, language: DisplayLanguage): string;
