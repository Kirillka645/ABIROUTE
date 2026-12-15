import { useEffect, useState } from 'react'
import type { Actions } from '../App'
import { Bridge } from '../lib/bridge'
import { RefreshIcon } from './Icons'

const protocols = [
  ['auto', 'Автовыбор WARP', 'Сравнение узлов с резервным MASQUE'],
  ['proxy', 'Свой прокси', 'VLESS, Hysteria2, Trojan, SS и SOCKS5'],
  ['awg_quic', 'AmneziaWG · QUIC', 'Профиль HTTP/3'],
  ['masque_h3', 'MASQUE · HTTP/3', 'Cloudflare через UDP 443'],
  ['masque_h2', 'MASQUE · HTTP/2', 'Cloudflare через TCP 443'],
  ['awg_dns', 'AmneziaWG · DNS', 'Профиль EDNS0'],
  ['awg_sip', 'AmneziaWG · SIP', 'Профиль VoIP'],
  ['awg_junk', 'AmneziaWG · Junk', 'Дополнительные пакеты'],
]

export function Nodes({ state, run, options, open, boost }: Actions & { boost: () => void }) {
  const s = state.settings
  const [proxy, setProxy] = useState(s.protocol === 'proxy')
  const [input, setInput] = useState('')
  const [saving, setSaving] = useState(false)
  const [query, setQuery] = useState('')
  useEffect(() => {
    setProxy(s.protocol === 'proxy')
    setInput('')
    setQuery('')
  }, [s.protocol])
  useEffect(() => setInput(''), [proxy])
  const active = state.status === 'boosted'
  const warp = s.protocol.startsWith('awg') || s.protocol === 'auto'
  const choose = (endpoint: string) =>
    options({ selectedEndpoint: endpoint, protocol: warp ? s.protocol : 'auto' })
  const choices = s.customTunnel
    ? [...protocols, ['custom', s.customTunnel.name, 'Импортированный профиль']]
    : protocols
  const matches = s.proxies.filter((n) =>
    [n.name, n.server, n.scheme].join(' ').toLowerCase().includes(query.trim().toLowerCase()),
  )
  const locked = state.busy || saving
  return (
    <>
      <section className="panel spread wrap">
        <div>
          <h2>{active ? 'Настройки следующего подключения' : 'Выбор маршрута'}</h2>
          <p>
            {active
              ? `Сейчас подключён ${state.activeNode.city}. Изменения применятся после перезапуска.`
              : state.statusText}
          </p>
        </div>
        <button
          className="btn primary"
          onClick={boost}
          disabled={locked || (active && state.radar.gameRunning && s.raidProtection)}
        >
          {active ? 'Переподключить' : 'Применить и ускорить'}
        </button>
      </section>
      <div className="split">
        <section className="panel stack">
          <div className="spread wrap">
            <div className="segmented">
              <button aria-pressed={!proxy} onClick={() => setProxy(false)}>
                WARP
              </button>
              <button aria-pressed={proxy} onClick={() => setProxy(true)}>
                Прокси · {s.proxies.length}
              </button>
            </div>
            {proxy ? (
              <button className="btn compact" disabled={locked} onClick={() => open('import')}>
                ＋ Добавить ключ
              </button>
            ) : (
              <button
                className="btn compact"
                disabled={locked || active}
                onClick={() => run(Bridge.scanEndpoints)}
              >
                <RefreshIcon className="size-4" />
                Проверить узлы
              </button>
            )}
          </div>
          {proxy ? (
            <>
              <form
                className="row"
                onSubmit={async (e) => {
                  e.preventDefault()
                  setSaving(true)
                  if (await run(() => Bridge.syncSubscription(input.trim()), 'Подписка обновлена'))
                    setInput('')
                  setSaving(false)
                }}
              >
                <input
                  aria-label="Ссылка подписки"
                  className="field"
                  type="password"
                  autoComplete="off"
                  value={input}
                  onChange={(e) => setInput(e.target.value)}
                  placeholder={state.hasSubscription ? 'Подписка сохранена' : 'Ссылка на подписку https://…'}
                />
                <button className="btn" disabled={locked || (!input.trim() && !state.hasSubscription)}>
                  {saving ? 'Загрузка…' : 'Обновить'}
                </button>
              </form>
              {s.proxies.length > 0 && (
                <input
                  className="field"
                  type="search"
                  placeholder="Имя, адрес или протокол"
                  value={query}
                  onChange={(e) => setQuery(e.target.value)}
                />
              )}
              <p>
                Замер TCP показывает время подключения к узлу. Для UDP без подтверждённого ответа стоит
                прочерк.
              </p>
              <div className="node-list">
                {matches.map((n) => (
                  <div className="row" key={n.id}>
                    <button
                      className="choice grow"
                      disabled={locked}
                      aria-pressed={s.protocol === 'proxy' && n.id === s.activeProxyId}
                      onClick={() => run(() => Bridge.selectProxy(n.id))}
                    >
                      <span>
                        <b>{n.name}</b>
                        <small>
                          {n.scheme.toUpperCase()} · {n.server}:{n.port}
                        </small>
                      </span>
                      <b>{n.pingMs ? `${n.pingMs} мс` : '—'}</b>
                    </button>
                    <button
                      className="btn compact"
                      aria-label={`Удалить ${n.name}`}
                      disabled={locked}
                      onClick={() => run(() => Bridge.deleteProxy(n.id))}
                    >
                      ×
                    </button>
                  </div>
                ))}
              </div>
              {!matches.length && (
                <div className="blank">
                  {s.proxies.length ? 'Узлы не найдены' : 'Добавьте свой ключ или загрузите подписку'}
                </div>
              )}
            </>
          ) : (
            <>
              <button
                className="choice"
                disabled={locked}
                aria-pressed={warp && s.selectedEndpoint === 'auto'}
                onClick={() => choose('auto')}
              >
                <span>
                  <b>Автоматический выбор</b>
                  <small>Сначала стабильность, затем пинг до цели</small>
                </span>
                <b>Авто</b>
              </button>
              <p>
                {active
                  ? 'Остановите ускорение перед новой проверкой узлов.'
                  : 'Замеры последней проверки. При подключении в режиме «Авто» программа проверит доступность заново.'}
              </p>
              <div className="node-list">
                {s.nodes.map((n, i) => (
                  <button
                    key={n.endpoint}
                    className="choice"
                    aria-pressed={warp && s.selectedEndpoint === n.endpoint}
                    disabled={locked}
                    onClick={() => choose(n.endpoint)}
                  >
                    <span>
                      <b>
                        {n.city} · {n.coloCode}
                      </b>
                      <small>
                        {n.endpoint} · ±{n.jitterMs} мс · {n.lossPct}% потерь
                      </small>
                      {n.targetIp && <small>Цель {n.targetIp}</small>}
                    </span>
                    <span className="text-right">
                      <b>{n.gamePingMs || n.tunnelPingMs} мс</b>
                      <small>
                        {n.gamePingMs ? 'до цели' : 'до 1.1.1.1'} · №{i + 1}
                      </small>
                    </span>
                  </button>
                ))}
              </div>
              {!s.nodes.length && (
                <div className="blank">
                  Пока нет замеров. Нажмите «Проверить узлы» или запустите ускорение.
                </div>
              )}
              <form
                className="row border-top"
                onSubmit={async (e) => {
                  e.preventDefault()
                  setSaving(true)
                  if (await run(() => Bridge.applyWarpPlus(input.trim()), 'Ключ WARP+ привязан')) setInput('')
                  setSaving(false)
                }}
              >
                <input
                  aria-label="Ключ WARP+"
                  type="password"
                  autoComplete="off"
                  className="field"
                  placeholder={s.warp?.warpPlus ? 'WARP+ активен' : 'Ключ WARP+'}
                  value={input}
                  onChange={(e) => setInput(e.target.value)}
                />
                <button className="btn" disabled={locked || active || !input.trim()}>
                  Привязать
                </button>
              </form>
              <div className="row wrap">
                <button
                  className="link"
                  disabled={active || locked}
                  onClick={() => run(Bridge.generateWarpProfile)}
                >
                  Новый ключ WARP
                </button>
                <button className="link" disabled={locked} onClick={() => open('import')}>
                  Импорт .conf
                </button>
                <button className="link" onClick={() => run(Bridge.exportConfFile)}>
                  Экспорт .conf
                </button>
              </div>
            </>
          )}
        </section>
        <section className="panel stack">
          <h2>Протокол</h2>
          {choices.map(([id, title, desc]) => (
            <button
              key={id}
              disabled={locked}
              className="choice"
              aria-pressed={s.protocol === id}
              onClick={() => {
                setProxy(id === 'proxy')
                options({ protocol: id, selectedEndpoint: id === 'auto' ? 'auto' : s.selectedEndpoint })
              }}
            >
              <span>
                <b>{title}</b>
                <small>{desc}</small>
              </span>
              <i className="radio" />
            </button>
          ))}
        </section>
      </div>
    </>
  )
}
