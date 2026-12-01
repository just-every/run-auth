import type { DisplayLanguage } from '../auth/display-language.mjs'
import copy from './display-copy.json'
import { escape } from './helpers.js'

const catalogs: Record<DisplayLanguage, typeof copy.en> = copy
export const displayCopy = (language: DisplayLanguage = 'en') => catalogs[language]
export const languageAttributes = (language: DisplayLanguage = 'en') =>
  `lang="${language}" dir="${language === 'ar' ? 'rtl' : 'ltr'}"`

const names: ReadonlyArray<readonly [DisplayLanguage, string]> = [['en', 'English'], ['es', 'Español'], ['ar', 'العربية']]
export const languageSelect = (id: string, language: DisplayLanguage, name = 'lang') =>
  `<select id="${id}" name="${name}">${names.map(([code, label]) =>
    `<option value="${code}" ${languageAttributes(code)}${code === language ? ' selected' : ''}>${label}</option>`).join('')}</select>`

export const clientCopy = (language: DisplayLanguage, keys: readonly (keyof typeof copy.en)[]) =>
  escape(JSON.stringify(Object.fromEntries(keys.map(key => [key, displayCopy(language)[key]]))))

export const actionCopy = ['sending', 'refreshing', 'requestFailed', 'sign_in_required'] as const
