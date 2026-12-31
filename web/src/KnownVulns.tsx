import { useEffect, useMemo, useState } from 'react'
import { loadSources, vulnerabilities, type Report, type Sources } from './engine'
import { translate, type Lang } from './i18n'

const SHOWN = 5

function platform(p: string): string {
  const names: Record<string, string> = { 'microsoft:windows': 'Windows', 'apple:macos': 'macOS', 'linux:linux_kernel': 'Linux' }
  return names[p] ?? p.replace(':', ' ')
}

/** Cruza el software anunciado con la tabla de CVE de la NVD y el catálogo KEV. */
export function KnownVulns({ lang, software }: { lang: Lang; software: Report['software'] }) {
  const t = (s: string) => translate(lang, s)
  const [src, setSrc] = useState<Sources | null>(null)
  const [failed, setFailed] = useState(false)

  useEffect(() => {
    let live = true
    loadSources()
      .then((s) => live && setSrc(s))
      .catch(() => live && setFailed(true))
    return () => {
      live = false
    }
  }, [])

  const results = useMemo(() => (src ? vulnerabilities(src, software) : null), [src, software])

  if (failed) return <p className="muted">{t('No se pudieron cargar las fuentes de vulnerabilidades.')}</p>
  if (!results) return <p className="muted">{t('Buscando vulnerabilidades conocidas…')}</p>

  const fmt = new Intl.DateTimeFormat(lang === 'es' ? 'es-CO' : 'en-US', { dateStyle: 'medium', timeZone: 'UTC' })
  const first = results[0]

  return (
    <div className="known">
      {results.map((a) => {
        const exploited = a.vulnerabilities.filter((v) => v.exploited).length
        const top = a.vulnerabilities.slice(0, SHOWN)
        const rest = a.vulnerabilities.slice(SHOWN)
        return (
          <section key={`${a.product}-${a.version}`} className="product" aria-label={`${a.product} ${a.version}`}>
            <h4>
              <code>
                {a.product} {a.version}
              </code>
              <span>
                {a.vulnerabilities.length === 0
                  ? t('sin CVE conocidos para esta versión')
                  : `${a.vulnerabilities.length} ${t('CVE posibles')}${exploited > 0 ? ` · ${exploited} ${t('explotados hoy (KEV)')}` : ''}`}
              </span>
            </h4>
            {a.distro_build && (
              <p className="muted">
                {t('La versión trae la marca de una distribución: es probable que tenga parches que el número no muestra.')}
              </p>
            )}
            {top.length > 0 && <CveList lang={lang} items={top} />}
            {rest.length > 0 && (
              <details>
                <summary>
                  {t('Ver los otros')} {rest.length}
                </summary>
                <CveList lang={lang} items={rest} />
              </details>
            )}
          </section>
        )
      })}
      {first && (
        <p className="muted sources">
          {t('Sospecha por la versión anunciada, no una prueba. Fuentes:')}{' '}
          <a href="https://nvd.nist.gov/">NVD</a> ({fmt.format(new Date(first.table_generated))}) {t('y catálogo KEV de CISA')}{' '}
          <a href="https://www.cisa.gov/known-exploited-vulnerabilities-catalog">{first.kev_version}</a>.
        </p>
      )}
    </div>
  )
}

function CveList({ lang, items }: { lang: Lang; items: ReturnType<typeof vulnerabilities>[number]['vulnerabilities'] }) {
  const t = (s: string) => translate(lang, s)
  return (
    <ul className="cves">
      {items.map((v) => (
        <li key={v.cve} className={v.exploited ? 'exploited' : undefined}>
          <a href={`https://nvd.nist.gov/vuln/detail/${v.cve}`}>{v.cve}</a>
          <span className="cvss">{v.cvss === null ? 'CVSS —' : `CVSS ${v.cvss.toFixed(1)}`}</span>
          {v.exploited && <span className="tag">{t('Explotada (KEV)')}</span>}
          {v.ransomware && <span className="tag">{t('Usada en ransomware')}</span>}
          {v.only_on.length > 0 && (
            <span className="only">
              {t('Solo en')} {v.only_on.map(platform).join(', ')}
            </span>
          )}
          {v.kev_name && <span className="name">{v.kev_name}</span>}
        </li>
      ))}
    </ul>
  )
}
