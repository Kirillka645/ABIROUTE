import { useEffect, useRef, useState } from 'react'
import { Bridge, formatBytes, formatDuration } from './lib/bridge'
import type { DashboardState, LogEntry, Settings, DiagReport } from './types'
import {
  ActivityIcon,
  BoltIcon,
  GlobeIcon,
  GridIcon,
  PlayIcon,
  SearchIcon,
  ShieldIcon,
  SlidersIcon,
} from './components/Icons'
import { AddGameModal, ImportModal, RouteEditorModal } from './components/Modals'
import { Scenery } from './components/Scenery'
import { RouteMap } from './components/RouteMap'
import { Nodes } from './components/Nodes'
import { Radar, Preferences } from './components/Controls'

const tabs = [
  ['library', 'Мои игры', GridIcon],
  ['boost', 'Ускорение', ActivityIcon],
  ['nodes', 'Узлы и прокси', GlobeIcon],
  ['diag', 'Радар и фильтр', ShieldIcon],
  ['settings', 'Настройки', SlidersIcon],
] as const
type Tab = (typeof tabs)[number][0]
type Modal = 'game' | 'import' | 'routes'

export type Actions = {
  state: DashboardState
  options: (patch: Partial<Settings>) => void
  run: (action: () => Promise<unknown>, success?: string) => Promise<boolean>
  open: (modal: Modal) => void
}

function SessionTime({ start }: { start: number }) {
  const [now, setNow] = useState(() => Date.now())
  useEffect(() => {
    const timer = window.setInterval(() => setNow(Date.now()), 1000)
    return () => clearInterval(timer)
  }, [])
  return <time className="font-mono-num accent">{formatDuration(start, Math.floor(now / 1000))}</time>
}

function message(error: unknown) {
  return error instanceof Error ? error.message : String(error)
}

export function App() {
  const [state, setState] = useState<DashboardState | null>(null)
  const [bootError, setBootError] = useState('')
  const [tab, go] = useState<Tab>('library')
  const [modal, open] = useState<Modal | null>(null)
  const [search, setSearch] = useState('')
  const [progress, setProgress] = useState<{ done: number; total: number } | null>(null)
  const [notice, setNotice] = useState<{ text: string; error: boolean } | null>(null)
  const [diag, setDiag] = useState<DiagReport | null>(null)
  const [diagRunning, setDiagRunning] = useState(false)
  const searchBox = useRef<HTMLInputElement>(null)
  const dialog = useRef<HTMLDialogElement>(null)
  const activeID = state?.activeGame.id

  useEffect(() => {
    let mounted = true
    const offState = Bridge.onEvent('engine:state', (next: DashboardState) => {
      setState(next)
      if (!next.busy) setProgress(null)
    })
    const offLog = Bridge.onEvent('engine:log', (entry: LogEntry) => {
      setState((prev) => (prev ? { ...prev, logs: [...prev.logs.slice(-149), entry] } : prev))
      if (entry.level === 'err') setNotice({ text: entry.message, error: true })
    })
    const offProgress = Bridge.onEvent('engine:scan_progress', setProgress)
    Bridge.getState()
      .then((next) => {
        if (mounted) setState((prev) => prev ?? next)
      })
      .catch((err) => {
        if (mounted) setBootError(message(err))
      })
    return () => {
      mounted = false
      offState()
      offLog()
      offProgress()
    }
  }, [])
  useEffect(() => {
    setDiag(null)
    setSearch('')
  }, [activeID])
  useEffect(() => {
    if (modal) dialog.current?.showModal()
    else dialog.current?.close()
  }, [modal])
  useEffect(() => {
    if (!notice) return
    const timeout = window.setTimeout(() => setNotice(null), notice.error ? 7500 : 3500)
    return () => clearTimeout(timeout)
  }, [notice])
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (modal || tab !== 'library') return
      if (e.ctrlKey && e.code === 'KeyF') {
        e.preventDefault()
        searchBox.current?.focus()
      }
      if (e.key === 'Escape') setSearch('')
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [tab, modal])

  if (!state)
    return (
      <div className="blank h-full" role="status">
        {bootError || 'Подключаемся к ядру ABI Route…'}
        {bootError && (
          <button className="btn" onClick={() => location.reload()}>
            Повторить
          </button>
        )}
      </div>
    )
  const { activeGame: game, settings: s, radar, busy, routeMetrics: m, updateInfo } = state
  const boosted = state.status === 'boosted'
  const locked = busy || boosted
  const run: Actions['run'] = async (action, success) => {
    try {
      const result = await action()
      if (result && typeof result === 'object' && 'activeGame' in result) setState(result as DashboardState)
      if (success) setNotice({ text: success, error: false })
      return true
    } catch (err) {
      setNotice({ text: message(err), error: true })
      return false
    }
  }
  const options: Actions['options'] = (patch) => {
    const v = { ...s, ...patch }
    void run(() =>
      Bridge.updateOptions(
        v.protocol,
        v.selectedEndpoint,
        v.raidProtection,
        v.autoFailover,
        v.autoLearn,
        v.subnetPrefix,
      ),
    )
  }
  const actions = { state, options, run, open }
  const boost = (id: string) => {
    go('boost')
    void run(() => Bridge.boostOneClick(id))
  }
  const testPing = () => {
    go('boost')
    void run(Bridge.testGamePing)
  }
  const diagnose = async () => {
    setDiagRunning(true)
    await run(async () => {
      setDiag(await Bridge.runDiagnostics())
    })
    setDiagRunning(false)
  }
  const query = search.trim().toLocaleLowerCase()
  const catalog = state.catalog.filter((g) =>
    [g.name, g.shortCode, ...g.processes].some((v) => v.toLocaleLowerCase().includes(query)),
  )
  const launch = (
    <button
      className="btn"
      disabled={radar.gameRunning || busy}
      onClick={() => run(Bridge.launchActiveGame, 'Команда запуска отправлена')}
    >
      <PlayIcon />
      {radar.gameRunning ? 'Игра запущена' : 'Запустить игру'}
    </button>
  )
  const primary = boosted ? (
    <button className="btn danger" onClick={() => run(Bridge.stopBoost)}>
      <span className="stop-mark" />
      Остановить
    </button>
  ) : (
    <button className="btn primary" disabled={busy} onClick={() => boost(game.id)}>
      <BoltIcon className="size-4" />
      Ускорить
    </button>
  )
  const nodeName = state.activeNode.city || 'Автовыбор'
  return (
    <div className="shell">
      <aside className="rail">
        <div className="brand">
          <svg viewBox="0 0 40 40" width="36" height="36" aria-hidden="true">
            <path fill="currentColor" d="M1 34 17 5h10L11 34ZM16 34l6-11h6l-3-5 5-9 10 25Z" />
          </svg>
          <span>
            ABI <b>Route</b>
          </span>
        </div>
        <nav aria-label="Основные разделы">
          {tabs.map(([key, label, Icon]) => (
            <button
              key={key}
              title={label}
              aria-label={label}
              aria-current={tab === key ? 'page' : undefined}
              onClick={() => go(key)}
            >
              <Icon />
              <span>{label}</span>
              {key === 'boost' && boosted && <i className="dot live" />}
            </button>
          ))}
        </nav>
        <div className="rail-bottom">
          <div className="network-status" title={state.statusText}>
            <i className={'dot ' + (boosted ? 'live' : busy ? 'pending' : '')} />
            <strong>{boosted ? 'Туннель включён' : busy ? 'Проверка…' : 'Напрямую'}</strong>
            <small>
              {boosted
                ? `${formatBytes(state.tunnelStats.rxBytes)} ↓ · ${formatBytes(state.tunnelStats.txBytes)} ↑`
                : 'Ускорение выключено'}
            </small>
          </div>
          <div className="version">
            v{state.version}
            <button className="link" onClick={() => open('import')}>
              Импорт
            </button>
          </div>
        </div>
      </aside>
      <main>
        <header className="topbar">
          <h1>{tabs.find((t) => t[0] === tab)?.[1]}</h1>
          {tab === 'library' ? (
            <label className="search">
              <SearchIcon />
              <input
                ref={searchBox}
                type="search"
                aria-label="Поиск игры"
                placeholder="Название игры или .exe"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
              />
              {!search && <kbd>Ctrl F</kbd>}
            </label>
          ) : (
            <button className="crumb" onClick={() => go('library')}>
              {game.name}
            </button>
          )}
          <div className="toolbar">
            {updateInfo.available && (
              <button className="link" onClick={() => run(Bridge.installUpdateNow)}>
                Обновить до {updateInfo.latestVer}
              </button>
            )}
            {!state.isAdmin && <span className="warn">Нужны права администратора</span>}
            {boosted ? (
              <SessionTime start={state.startedAt} />
            ) : (
              s.globalHotkey && <kbd className="shortcut">Alt + F9</kbd>
            )}
            <button className="btn compact" onClick={Bridge.hideToTray} title="Свернуть в системный трей">
              В трей
            </button>
          </div>
        </header>
        {busy && (
          <div className="busybar" role="status">
            <span>{diagRunning ? 'Проверяем сеть…' : state.statusText}</span>
            <progress value={progress?.done} max={progress?.total || 1} />
            {progress && `${progress.done}/${progress.total}`}
            <button className="link" onClick={() => run(Bridge.cancelOperation)}>
              Отменить
            </button>
          </div>
        )}
        <div key={tab} className="scrollarea">
          <div className="content">
            {tab === 'library' && (
              <>
                <section className="feature">
                  <div className="banner">
                    <Scenery id={game.id} />
                    <div className="feature-info">
                      <div className="row muted small">
                        <i className={'dot ' + (radar.gameRunning ? 'live' : '')} />
                        {radar.gameRunning ? 'Игра запущена' : 'Ожидание запуска'}
                        <span className="process">{game.processes[0]}</span>
                      </div>
                      <h2>{game.name}</h2>
                      <div className="row wrap">
                        {boosted ? (
                          <button className="btn primary" onClick={() => go('boost')}>
                            <ActivityIcon />
                            Открыть сеанс
                          </button>
                        ) : (
                          primary
                        )}
                        {launch}
                      </div>
                    </div>
                  </div>
                  <div className="quick-actions">
                    <button onClick={() => go('nodes')}>
                      <GlobeIcon />
                      <span>
                        <small>Узел маршрута</small>
                        <b>{nodeName}</b>
                      </span>
                      <em>›</em>
                    </button>
                    <button onClick={boosted ? () => go('boost') : testPing} disabled={busy}>
                      <ActivityIcon />
                      <span>
                        <small>{boosted ? 'Через туннель' : 'Прямой пинг'}</small>
                        <b>
                          {boosted
                            ? m.boostedPingMs
                              ? `${m.boostedPingMs} мс`
                              : 'Открыть график'
                            : m.directPingMs
                              ? `${m.directPingMs} мс`
                              : 'Проверить пинг'}
                        </b>
                      </span>
                      <em>›</em>
                    </button>
                    <button onClick={() => go('diag')}>
                      <ShieldIcon />
                      <span>
                        <small>Фильтр пинга</small>
                        <b>{s.blockHighPing ? `До ${s.maxPingThresholdMs} мс` : 'Выключен'}</b>
                      </span>
                      <em>›</em>
                    </button>
                  </div>
                </section>
                <div className="spread catalog-title">
                  <h2>
                    {query ? 'Результаты поиска' : 'Библиотека'}{' '}
                    <span className="count">{catalog.length}</span>
                  </h2>
                  <button className="btn compact" disabled={locked} onClick={() => open('game')}>
                    ＋ Добавить игру
                  </button>
                </div>
                {boosted && (
                  <div className="muted small">
                    Чтобы выбрать другую игру,{' '}
                    <button className="link" onClick={() => go('boost')}>
                      остановите ускорение
                    </button>
                    .
                  </div>
                )}
                {!catalog.length && (
                  <div className="blank">
                    Игра не найдена
                    <button className="link" onClick={() => setSearch('')}>
                      Очистить поиск
                    </button>
                  </div>
                )}
                <section className="game-grid">
                  {catalog.map((g) => (
                    <article className={'game ' + (g.id === game.id ? 'selected' : '')} key={g.id}>
                      <button
                        className="cover"
                        aria-pressed={g.id === game.id}
                        disabled={locked}
                        title={g.description}
                        onClick={() => {
                          setSearch('')
                          void run(() => Bridge.selectGame(g.id))
                        }}
                      >
                        <Scenery id={g.id} />
                        <span className="game-code">{g.shortCode}</span>
                        {g.id === game.id && <span className="picked">✓</span>}
                        <strong>{g.name}</strong>
                      </button>
                      <button
                        className="tile-action"
                        aria-label={`Ускорить ${g.name}`}
                        title="Ускорить"
                        disabled={locked}
                        onClick={() => boost(g.id)}
                      >
                        <BoltIcon className="size-4" />
                      </button>
                    </article>
                  ))}
                </section>
              </>
            )}
            {tab === 'boost' && (
              <RouteMap
                {...actions}
                changeNode={() => go('nodes')}
                testPing={testPing}
                showRadar={() => go('diag')}
              >
                {launch}
                {primary}
              </RouteMap>
            )}
            {tab === 'nodes' && <Nodes {...actions} boost={() => boost(game.id)} />}
            {tab === 'diag' && <Radar {...actions} diag={diag} diagnose={diagnose} running={diagRunning} />}
            {tab === 'settings' && <Preferences {...actions} />}
          </div>
        </div>
      </main>
      {notice && (
        <button
          role={notice.error ? 'alert' : 'status'}
          onClick={() => setNotice(null)}
          className={'notice ' + (notice.error ? 'error' : '')}
        >
          {notice.text} <span>×</span>
        </button>
      )}
      <dialog
        ref={dialog}
        aria-label={
          modal === 'game' ? 'Добавление игры' : modal === 'routes' ? 'Редактор подсетей' : 'Импорт профиля'
        }
        onCancel={() => open(null)}
      >
        {modal === 'game' && <AddGameModal open onClose={() => open(null)} onAdded={setState} />}
        {modal === 'import' && (
          <ImportModal
            open
            onClose={() => open(null)}
            onUpdated={(next) => {
              setState(next)
              go('nodes')
            }}
          />
        )}
        {modal === 'routes' && (
          <RouteEditorModal
            open
            key={game.id}
            gameName={game.name}
            initialManual={s.manualRanges[game.id] || []}
            initialExcluded={s.excludedRanges[game.id] || []}
            onClose={() => open(null)}
            onSaved={setState}
          />
        )}
      </dialog>
    </div>
  )
}
