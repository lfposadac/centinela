import init, { check as wasmCheck } from './wasm/centinela_wasm.js'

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
