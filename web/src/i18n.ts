export type Lang = 'es' | 'en'

const en: Record<string, string> = {
  'Revisión de cabeceras': 'Header check',
  'Pega las cabeceras de una respuesta de tu sitio y mira qué le falta para protegerse.':
    'Paste the headers of a response from your site and see what it is missing to protect itself.',
  'Cabeceras de la respuesta': 'Response headers',
  'Cómo obtenerlas': 'How to get them',
  'En una terminal:': 'In a terminal:',
  'o en las herramientas del navegador, pestaña Red, la petición de la página.':
    'or in the browser dev tools, Network tab, the request for the page.',
  'Usar el ejemplo': 'Use the example',
  'Borrar': 'Clear',
  'Esta página no se conecta a ningún sitio: revisa solo lo que pegas, en tu navegador, con las mismas reglas en Rust que usa Centinela.':
    'This page does not connect to any site: it only checks what you paste, in your browser, with the same Rust rules Centinela uses.',
  'Resultado': 'Result',
  'Pega cabeceras para ver el resultado.': 'Paste headers to see the result.',
  'cabeceras leídas': 'headers read',
  'Sin hallazgos: las cabeceras están bien configuradas.': 'No findings: the headers are well configured.',
  'Visto': 'Seen',
  'Arreglo': 'Fix',
  'Software anunciado': 'Announced software',
  'Con una versión visible, un atacante sabe qué vulnerabilidades probar. En la versión completa, Centinela cruza estas versiones con el catálogo KEV de CISA.':
    'With a visible version, an attacker knows which vulnerabilities to try. In the full version, Centinela matches these versions against the CISA KEV catalog.',
  'Se revisaron solo los primeros 64 KB.': 'Only the first 64 KB were checked.',
  'Cargando las reglas…': 'Loading the rules…',
  'Crítica': 'Critical',
  'Alta': 'High',
  'Media': 'Medium',
  'Baja': 'Low',
  'Informativa': 'Info',
  'Código': 'Code',
  'Escáner de seguridad para sitios y chatbots propios': 'Security scanner for your own sites and chatbots',
}

// Títulos y arreglos del núcleo (en español) por identificador de hallazgo.
const findingsEn: Record<string, { title: string; fix: string }> = {
  'headers.hsts.missing': {
    title: 'Strict-Transport-Security is missing',
    fix: 'Add `Strict-Transport-Security: max-age=31536000; includeSubDomains` so the browser never uses http.',
  },
  'headers.hsts.short': {
    title: 'HSTS with a short or invalid lifetime',
    fix: 'Use a max-age of at least 15552000 seconds (six months); a year is common.',
  },
  'headers.csp.missing': {
    title: 'Content-Security-Policy is missing',
    fix: "Define a CSP that limits where scripts load from; start with `default-src 'self'` and adjust.",
  },
  'headers.csp.unsafe_inline': {
    title: 'The CSP allows inline scripts',
    fix: "Remove 'unsafe-inline' from script-src and use nonces or hashes for inline scripts.",
  },
  'headers.csp.wildcard': {
    title: 'The CSP allows scripts from any origin',
    fix: 'List the origins you load scripts from instead of using wildcards.',
  },
  'headers.framing.missing': {
    title: 'The page can be embedded in other sites',
    fix: "Add `frame-ancestors 'none'` (or the allowed origins) to the CSP to prevent clickjacking.",
  },
  'headers.nosniff.missing': {
    title: 'X-Content-Type-Options: nosniff is missing',
    fix: 'Add `X-Content-Type-Options: nosniff`.',
  },
  'headers.referrer.missing': {
    title: 'Referrer-Policy is missing',
    fix: 'Add `Referrer-Policy: strict-origin-when-cross-origin` or a stricter one.',
  },
  'headers.version_disclosure': {
    title: 'The response reveals the software version',
    fix: 'Hide the version in the server configuration; it also helps to prioritise updates.',
  },
  'headers.cookie.flags': {
    title: 'Cookie without security attributes',
    fix: 'Mark session cookies with Secure, HttpOnly and SameSite=Lax (or Strict).',
  },
}

const evidenceEn: [RegExp, string][] = [
  [/^la respuesta no trae HSTS$/, 'the response has no HSTS'],
  [/^max-age de (\d+) segundos, menos de seis meses$/, 'max-age of $1 seconds, less than six months'],
  [/^sin un max-age válido$/, 'no valid max-age'],
  [/^la respuesta no trae CSP$/, 'the response has no CSP'],
  [/^sin frame-ancestors en la CSP ni X-Frame-Options$/, 'no frame-ancestors in the CSP and no X-Frame-Options'],
  [/^el navegador puede adivinar el tipo de contenido$/, 'the browser may guess the content type'],
  [/^se usa la política por defecto del navegador$/, "the browser's default policy is used"],
  [/^la cabecera (.+) anuncia una versión$/, 'the $1 header announces a version'],
  [/^cookie `(.*)` sin (.+)$/, 'cookie `$1` without $2'],
]

export function translate(lang: Lang, text: string): string {
  return lang === 'en' ? (en[text] ?? text) : text
}

export function findingText(lang: Lang, id: string, field: 'title' | 'fix', fallback: string): string {
  return lang === 'en' ? (findingsEn[id]?.[field] ?? fallback) : fallback
}

export function evidenceText(lang: Lang, text: string): string {
  if (lang === 'es') return text
  for (const [re, out] of evidenceEn) if (re.test(text)) return text.replace(re, out)
  return text
}

export const keys = Object.keys(en)
export const findingIds = Object.keys(findingsEn)
