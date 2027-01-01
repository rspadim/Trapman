// The languages that a part of the group can have next to English, for TRAP_LANGUAGE.
// Each entry has the full form a tongue needs (see letters.tr.js): AFFAIRS by
// topic, more(), reply/word, greetings, leads, towns and names. Turkish is
// complete; Portuguese, Spanish, Chinese, French and Russian carry a translated
// core (two letters per affair) and the same fields — extend the affairs to grow them.
import { TURKISH } from './letters.tr.js';
import { PORTUGUESE } from './letters.pt.js';
import { SPANISH } from './letters.es.js';
import { CHINESE } from './letters.zh.js';
import { FRENCH } from './letters.fr.js';
import { RUSSIAN } from './letters.ru.js';

export const LANGUAGES = { tr: TURKISH, pt: PORTUGUESE, es: SPANISH, zh: CHINESE, fr: FRENCH, ru: RUSSIAN };
