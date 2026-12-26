import { useMemo, useState } from 'react'
import { checkMessage, type Risk, type Signal } from './engine'
import { signalText, translate, type Lang } from './i18n'

const RISK: Record<Risk, string> = { high: 'Riesgo alto', medium: 'Riesgo medio', low: 'Sin señales fuertes' }

const EXAMPLE = `BANCOLOMBIA: Su cuenta sera BLOQUEADA hoy mismo por actividad inusual. Para evitarlo ingrese su clave dinamica en https://bancolombia.com.alertas-seguridad.top/personas/validar antes de 24 horas.`

function SignalItem({ s, lang }: { s: Signal; lang: Lang }) {
  return (
    <li className={`signal sev-${s.severity}`}>
      <strong>{signalText(lang, s.id, s.title)}</strong>
      <span className="evidence">{s.evidence}</span>
    </li>
  )
}

export function MessageCheck({ lang, ready }: { lang: Lang; ready: boolean }) {
  const t = (s: string) => translate(lang, s)
  const [text, setText] = useState(EXAMPLE)
  const [own, setOwn] = useState('')
  const report = useMemo(() => (ready && text.trim() ? checkMessage(text, own) : null), [ready, text, own])

  return (
    <div className="grid">
      <section className="input" aria-labelledby="msg-title">
        <h2 id="msg-title">{t('Enlace o mensaje sospechoso')}</h2>
        <textarea aria-labelledby="msg-title" spellCheck={false} value={text} onChange={(e) => setText(e.target.value)} rows={9} />
        <label className="own">
          <span>{t('Tus dominios (opcional)')}</span>
          <input value={own} onChange={(e) => setOwn(e.target.value)} placeholder="tuempresa.com" autoCapitalize="off" spellCheck={false} />
          <small>{t('Separados por comas. Así también detecta los dominios que imitan al tuyo.')}</small>
        </label>
        <div className="actions">
          <button type="button" onClick={() => setText(EXAMPLE)}>
            {t('Usar el ejemplo')}
          </button>
          <button type="button" className="quiet" onClick={() => setText('')}>
            {t('Borrar')}
          </button>
        </div>
        <p className="note">
          {t('Ningún enlace se abre ni se consulta: se analiza el texto en tu navegador. Así el remitente no se entera de que lo revisaste.')}
        </p>
      </section>

      <section className="output" aria-labelledby="msg-out" aria-live="polite">
        <h2 id="msg-out">{t('Resultado')}</h2>
        {!report && <p className="muted">{ready ? t('Pega un enlace o un mensaje para revisarlo.') : t('Cargando las reglas…')}</p>}
        {report && (
          <>
            <p className={`verdict risk-${report.risk}`}>{t(RISK[report.risk])}</p>
            {report.risk === 'low' && (
              <p className="muted">{t('Que no haya señales no prueba que sea legítimo. Ante la duda, entra escribiendo tú mismo la dirección de la entidad o llama a su línea oficial.')}</p>
            )}
            {report.signals.length > 0 && (
              <>
                <h3>{t('En el texto')}</h3>
                <ul className="signals">
                  {report.signals.map((s) => (
                    <SignalItem key={s.id} s={s} lang={lang} />
                  ))}
                </ul>
              </>
            )}
            {report.links.map((l) => (
              <section key={l.input} className={`link risk-${l.risk}`}>
                <h3>
                  {t('Enlace')}: <code>{l.input}</code>
                </h3>
                <p>
                  {t('Sitio real')}: <code>{l.registrable}</code>
                  {l.host_unicode !== l.host && (
                    <>
                      {' '}· {t('se ve como')} <code>{l.host_unicode}</code>
                    </>
                  )}
                </p>
                {l.signals.length === 0 ? (
                  <p className="muted">{t('Sin señales en este enlace.')}</p>
                ) : (
                  <ul className="signals">
                    {l.signals.map((s) => (
                      <SignalItem key={s.id} s={s} lang={lang} />
                    ))}
                  </ul>
                )}
              </section>
            ))}
            <p className="id">
              {t('Lista de marcas')} {report.brands_version}
            </p>
          </>
        )}
      </section>
    </div>
  )
}
