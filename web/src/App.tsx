import { useEffect, useMemo, useState } from 'react'
import { check, count, load, SEVERITIES, type Report, type Severity } from './engine'
import { EXAMPLE } from './example'
import { MessageCheck } from './MessageCheck'
import { KnownVulns } from './KnownVulns'
import { evidenceText, findingText, translate, type Lang } from './i18n'

const LABEL: Record<Severity, string> = {
  critical: 'Crítica',
  high: 'Alta',
  medium: 'Media',
  low: 'Baja',
  info: 'Informativa',
}

/** Muestra como código lo que viene entre comillas invertidas. */
function Rich({ text }: { text: string }) {
  return (
    <>
      {text.split('`').map((part, i) => (i % 2 === 1 ? <code key={i}>{part}</code> : part))}
    </>
  )
}

function initialLang(): Lang {
  try {
    const saved = localStorage.getItem('centinela.lang')
    if (saved === 'es' || saved === 'en') return saved
  } catch {
    // Sin almacenamiento (modo privado o marco): se usa el idioma del navegador.
  }
  return navigator.language.toLowerCase().startsWith('es') ? 'es' : 'en'
}

export function App() {
  const [lang, setLang] = useState<Lang>(initialLang)
  const [ready, setReady] = useState(false)
  const [raw, setRaw] = useState(EXAMPLE)
  const [tab, setTab] = useState<'headers' | 'message'>(() => (location.hash === '#mensaje' ? 'message' : 'headers'))
  const t = (s: string) => translate(lang, s)

  useEffect(() => {
    load().then(() => setReady(true))
  }, [])

  useEffect(() => {
    document.documentElement.lang = lang
    try {
      localStorage.setItem('centinela.lang', lang)
    } catch {
      // Ver initialLang.
    }
  }, [lang])

  const report: Report | null = useMemo(() => (ready && raw.trim() ? check(raw) : null), [ready, raw])
  const counts = report ? count(report) : null

  return (
    <>
      <header className="top">
        <a className="brand" href="https://github.com/lfposadac/centinela">
          <svg viewBox="0 0 32 32" aria-hidden="true">
            <path d="M16 5 7 9v7c0 5.5 3.8 9.6 9 11 5.2-1.4 9-5.5 9-11V9z" />
            <circle cx="16" cy="15" r="3" />
          </svg>
          Centinela
        </a>
        <span className="tagline">{t('Escáner de seguridad para sitios y chatbots propios')}</span>
        <button type="button" className="lang" onClick={() => setLang(lang === 'es' ? 'en' : 'es')}>
          {lang === 'es' ? 'English' : 'Español'}
        </button>
      </header>

      <main>
        <nav className="tabs" aria-label={t('Revisión de cabeceras')}>
          {(
            [
              ['headers', t('Cabeceras de tu sitio')],
              ['message', t('Enlace o mensaje')],
            ] as const
          ).map(([key, label]) => (
            <button key={key} type="button" aria-current={tab === key ? 'page' : undefined}
              onClick={() => {
                setTab(key)
                history.replaceState(null, '', key === 'message' ? '#mensaje' : '#')
              }}>
              {label}
            </button>
          ))}
        </nav>

        {tab === 'message' ? (
          <>
            <section className="intro">
              <h1>{t('Revisión de enlaces y mensajes')}</h1>
              <p>{t('¿Te llegó un enlace o un mensaje raro? Pégalo y mira las señales de suplantación o de ingeniería social.')}</p>
            </section>
            <MessageCheck lang={lang} ready={ready} />
          </>
        ) : (
        <>
        <section className="intro">
          <h1>{t('Revisión de cabeceras')}</h1>
          <p>{t('Pega las cabeceras de una respuesta de tu sitio y mira qué le falta para protegerse.')}</p>
        </section>

        <div className="grid">
          <section className="input" aria-labelledby="input-title">
            <h2 id="input-title">{t('Cabeceras de la respuesta')}</h2>
            <textarea
              aria-labelledby="input-title"
              spellCheck={false}
              autoCapitalize="off"
              autoComplete="off"
              value={raw}
              onChange={(e) => setRaw(e.target.value)}
              rows={14}
            />
            <div className="actions">
              <button type="button" onClick={() => setRaw(EXAMPLE)}>
                {t('Usar el ejemplo')}
              </button>
              <button type="button" className="quiet" onClick={() => setRaw('')}>
                {t('Borrar')}
              </button>
            </div>
            <details className="how">
              <summary>{t('Cómo obtenerlas')}</summary>
              <p>
                {t('En una terminal:')} <code>curl -sI https://tu-sitio.example</code>{' '}
                {t('o en las herramientas del navegador, pestaña Red, la petición de la página.')}
              </p>
            </details>
            <p className="note">
              {t(
                'Esta página no se conecta a ningún sitio: revisa solo lo que pegas, en tu navegador, con las mismas reglas en Rust que usa Centinela.',
              )}
            </p>
          </section>

          <section className="output" aria-labelledby="output-title" aria-live="polite">
            <h2 id="output-title">{t('Resultado')}</h2>
            {!ready && <p className="muted">{t('Cargando las reglas…')}</p>}
            {ready && !report && <p className="muted">{t('Pega cabeceras para ver el resultado.')}</p>}
            {report && counts && (
              <>
                <div className="tally">
                  <span className="read">
                    {report.headers} {t('cabeceras leídas')}
                  </span>
                  <ul aria-label={t('Resultado')}>
                    {SEVERITIES.filter((s) => counts[s] > 0).map((s) => (
                      <li key={s} className={`sev sev-${s}`}>
                        {counts[s]} {t(LABEL[s])}
                      </li>
                    ))}
                  </ul>
                </div>
                {report.truncated && <p className="muted">{t('Se revisaron solo los primeros 64 KB.')}</p>}
                {report.findings.length === 0 && (
                  <p className="clean">{t('Sin hallazgos: las cabeceras están bien configuradas.')}</p>
                )}
                <ol className="findings">
                  {report.findings.map((f, i) => (
                    <li key={`${f.id}-${i}`} className={`finding sev-${f.severity}`}>
                      <div className="finding-head">
                        <span className={`badge sev-${f.severity}`}>{t(LABEL[f.severity])}</span>
                        <h3>{findingText(lang, f.id, 'title', f.title)}</h3>
                      </div>
                      <p>
                        <strong>{t('Visto')}:</strong> <Rich text={evidenceText(lang, f.evidence)} />
                      </p>
                      {f.observed.length > 0 && (
                        <pre className="observed">
                          {f.observed.map((o) => `${o.name}: ${o.value}`).join('\n')}
                        </pre>
                      )}
                      <p>
                        <strong>{t('Arreglo')}:</strong> <Rich text={findingText(lang, f.id, 'fix', f.fix)} />
                      </p>
                      <p className="id">{f.id}</p>
                    </li>
                  ))}
                </ol>
                {report.software.length > 0 && (
                  <section className="software" aria-labelledby="software-title">
                    <h3 id="software-title">{t('Software anunciado')}</h3>
                    <ul>
                      {report.software.map((s) => (
                        <li key={`${s.product}-${s.version}`}>
                          <code>
                            {s.product} {s.version}
                          </code>
                        </li>
                      ))}
                    </ul>
                    <p className="muted">
                      {t('Con una versión visible, un atacante sabe qué vulnerabilidades probar. Estas son las que aplicarían:')}
                    </p>
                    <KnownVulns lang={lang} software={report.software} />
                  </section>
                )}
              </>
            )}
          </section>
        </div>
        </>
        )}
      </main>

      <footer>
        <a href="https://github.com/lfposadac/centinela">{t('Código')}</a>
        <span>Luis Fernando Posada Cano</span>
      </footer>
    </>
  )
}
