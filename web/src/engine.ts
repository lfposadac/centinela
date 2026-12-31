import init, {
  check as wasmCheck,
  check_message as wasmMessage,
  vulnerabilities as wasmVulnerabilities,
} from './wasm/centinela_wasm.js'

export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info'

export interface Finding {
  id: string
  severity: Severity
  title: string
  evidence: string
  observed: { name: string; value: string }[]
  fix: string
}

export interface Report {
  headers: number
  findings: Finding[]
  software: { product: string; version: string }[]
  truncated: boolean
}

let ready: Promise<unknown> | null = null

/** Carga el módulo de WebAssembly una sola vez. */
export function load(): Promise<unknown> {
  ready ??= init()
  return ready
}

/** Las reglas del núcleo de Centinela, en Rust, sobre lo que pegó el usuario. */
export function check(raw: string): Report {
  return JSON.parse(wasmCheck(raw)) as Report
}

export const SEVERITIES: Severity[] = ['critical', 'high', 'medium', 'low', 'info']

export function count(report: Report): Record<Severity, number> {
  const out = { critical: 0, high: 0, medium: 0, low: 0, info: 0 }
  for (const f of report.findings) out[f.severity]++
  return out
}

export type Risk = 'high' | 'medium' | 'low'

export interface Signal {
  id: string
  severity: Severity
  title: string
  evidence: string
}

export interface LinkReport {
  input: string
  host: string
  host_unicode: string
  registrable: string
  risk: Risk
  signals: Signal[]
}

export interface MessageReport {
  risk: Risk
  signals: Signal[]
  links: LinkReport[]
  brands_version: string
  truncated: boolean
}

/** Revisa un enlace o un mensaje sin abrir ningún enlace. */
export function checkMessage(text: string, ownDomains: string): MessageReport {
  return JSON.parse(wasmMessage(text, ownDomains)) as MessageReport
}

export interface KnownVulnerability {
  cve: string
  cvss: number | null
  exploited: boolean
  ransomware: boolean
  kev_name: string | null
  /** Sistemas operativos a los que se limita (`microsoft:windows`); vacío si aplica en todos. */
  only_on: string[]
}

export interface Assessment {
  product: string
  version: string
  distro_build: boolean
  vulnerabilities: KnownVulnerability[]
  table_generated: string
  kev_version: string
}

export interface Sources {
  table: string
  kev: string
}

let sources: Promise<Sources> | null = null

/** La tabla de CVE y el catálogo KEV, servidos por la propia consola. Se piden una vez. */
export function loadSources(base = import.meta.env.BASE_URL): Promise<Sources> {
  const get = (f: string) =>
    fetch(`${base}data/${f}`).then((r) => {
      if (!r.ok) throw new Error(`${f}: ${r.status}`)
      return r.text()
    })
  sources ??= Promise.all([get('web-software.json'), get('kev.json')]).then(([table, kev]) => ({ table, kev }))
  sources.catch(() => {
    sources = null
  })
  return sources
}

/** CVE que aplicarían a cada versión anunciada, primero los que se explotan hoy. */
export function vulnerabilities(src: Sources, software: Report['software']): Assessment[] {
  const out = JSON.parse(wasmVulnerabilities(src.table, src.kev, JSON.stringify(software))) as Assessment[] | { error: string }
  if (!Array.isArray(out)) throw new Error(out.error)
  return out
}
