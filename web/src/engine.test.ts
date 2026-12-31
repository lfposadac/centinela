import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { beforeAll, describe, expect, it } from 'vitest'
import { initSync } from './wasm/centinela_wasm.js'
import { check, checkMessage, count, vulnerabilities } from './engine'
import { EXAMPLE } from './example'
import { evidenceText, findingIds, findingText, keys, signalIds, translate } from './i18n'

beforeAll(() => {
  initSync({ module: readFileSync(join(__dirname, 'wasm/centinela_wasm_bg.wasm')) })
})

describe('las reglas en WebAssembly', () => {
  it('cruzan el software del ejemplo con la NVD y KEV, primero lo explotado', () => {
    const src = {
      table: readFileSync(join(__dirname, '../../data/cve/web-software.json'), 'utf8'),
      kev: readFileSync(join(__dirname, '../../data/kev/known_exploited_vulnerabilities.json'), 'utf8'),
    }
    const [apache, php] = vulnerabilities(src, check(EXAMPLE).software)
    if (!apache || !php) throw new Error('faltan productos')
    expect(apache.product).toBe('apache')
    expect(apache.vulnerabilities[0]?.exploited).toBe(true)
    expect(apache.vulnerabilities.map((v) => v.cve)).toContain('CVE-2021-41773')
    expect(php.vulnerabilities.length).toBeGreaterThan(0)
    expect(apache.kev_version).toMatch(/^\d{4}\./)
  })

  it('revisan el ejemplo igual que el núcleo', () => {
    const r = check(EXAMPLE)
    const ids = r.findings.map((f) => f.id)
    expect(ids).toContain('headers.hsts.short')
    expect(ids).toContain('headers.cookie.flags')
    expect(ids).toContain('headers.csp.missing')
    expect(r.software.map((s) => `${s.product} ${s.version}`)).toEqual(['apache 2.4.49', 'php 8.1.2'])
    expect(count(r).medium).toBeGreaterThan(0)
  })

  it('nunca devuelven el valor de una cookie', () => {
    const out = JSON.stringify(check('Set-Cookie: sid=valor-secreto; Path=/'))
    expect(out).not.toContain('valor-secreto')
  })

  it('el ejemplo es el mismo de la documentación', () => {
    expect(EXAMPLE).toBe(readFileSync(join(__dirname, '../../docs/examples/cabeceras.txt'), 'utf8'))
  })
})

describe('inglés', () => {
  it('cada hallazgo del núcleo tiene título y arreglo en inglés', () => {
    const all = check('Server: nginx/1.0\nSet-Cookie: a=b\nStrict-Transport-Security: max-age=1\nContent-Security-Policy: script-src * \'unsafe-inline\'\nX-Content-Type-Options: no')
    const empty = check('X: y')
    for (const f of [...all.findings, ...empty.findings]) {
      expect(findingIds).toContain(f.id)
      expect(findingText('en', f.id, 'title', f.title)).not.toBe(f.title)
      // La evidencia de la CSP es la directiva tal cual: no tiene idioma.
      if (!f.evidence.startsWith('script-src')) expect(evidenceText('en', f.evidence)).not.toBe(f.evidence)
    }
  })

  it('cada texto tiene traducción', () => {
    for (const k of keys) expect(translate('en', k)).not.toBe(k)
  })
})

describe('enlaces y mensajes', () => {
  it('marcan el mensaje de ejemplo como riesgo alto, con la evidencia', () => {
    const r = checkMessage('Su cuenta sera BLOQUEADA hoy mismo. Ingrese su clave en bancolombia.com.alertas.top/validar', '')
    expect(r.risk).toBe('high')
    expect(r.links[0]!.registrable).toBe('alertas.top')
    expect(r.signals.map((s) => s.id)).toContain('message.credentials')
  })

  it('cada señal tiene título en inglés', () => {
    const r = checkMessage(
      'URGENTE ganaste un premio, confidencial, de la DIAN: transfiera y envie su clave dinamica a http://203.0.113.5/login o bit.ly/x o https://xn--pple-43d.com o https://nequi.com.co@a.b.c.d.e.top/verify',
      '',
    )
    const ids = [...r.signals, ...r.links.flatMap((l) => l.signals)].map((s) => s.id)
    for (const id of ids) expect(signalIds).toContain(id)
  })
})
