import { useEffect, useState } from 'react'
import type { Actions } from '../App'
import type { DiagReport, Settings } from '../types'
import { Bridge } from '../lib/bridge'

type ToggleProps = { label: string; hint: string; on: boolean; change: () => void; disabled?: boolean }
function Toggle({ label, hint, on, change, disabled }: ToggleProps) {
  return (
    <button
      role="switch"
      aria-label={label}
      aria-checked={on}
      disabled={disabled}
      className="choice toggle"
      onClick={change}
    >
      <span>
        <b>{label}</b>
        <small>{hint}</small>
      </span>
      <i />
    </button>
  )
}

export function Radar({
  state,
  run,
  options,
  open,
  diag,
  diagnose,
  running,
}: Actions & { diag: DiagReport | null; diagnose: () => void; running: boolean }) {
  const { settings: s, radar, servers } = state
  const [limit, setLimit] = useState(s.maxPingThresholdMs)
  useEffect(() => setLimit(s.maxPingThresholdMs), [s.maxPingThresholdMs])
  function saveLimit() {
    if (limit !== s.maxPingThresholdMs) void run(() => Bridge.setHighPingFilter(s.blockHighPing, limit))
  }
  const measured = servers.filter((n) => !n.blocked && (n.routed ? n.tunnelMs : n.directMs) > 0)
  const eligible = measured.filter((n) => (n.routed ? n.tunnelMs : n.directMs) <= limit)
  return (
    <>
      <div className="panel split filter">
        <div>
          <Toggle
            label="Фильтр высокого пинга"
            hint="Для новых адресов до начала активного обмена UDP. Блокировка IP в Windows действует на все приложения."
            on={s.blockHighPing}
            change={() => run(() => Bridge.setHighPingFilter(!s.blockHighPing, limit))}
            disabled={!state.isAdmin}
          />
          {s.blockedIps.length > 0 && (
            <button className="link mt-2" onClick={() => run(Bridge.clearBlockedServers)}>
              Снять все блокировки ({s.blockedIps.length})
            </button>
          )}
        </div>
        <div>
          <label htmlFor="ping-limit" className="spread">
            <b>Порог пинга</b>
            <b className="accent">{limit} мс</b>
          </label>
          <input
            id="ping-limit"
            type="range"
            min={50}
            max={350}
            step={5}
            className="w-full my-3"
            value={limit}
            onChange={(e) => setLimit(+e.target.value)}
            onPointerUp={saveLimit}
            onKeyUp={saveLimit}
            onBlur={saveLimit}
          />
          <small>
            {measured.length
              ? `В пределах порога ${eligible.length} из ${measured.length} измеренных адресов`
              : 'Для сравнения нужны ответы игровых серверов'}
          </small>
        </div>
      </div>
      <section className="panel stack">
        <div className="spread wrap">
          <div>
            <h2>Серверы {state.activeGame.shortCode}</h2>
            <p>
              {radar.etwActive ? 'Радар ETW · UDP и TCP' : 'Только TCP · ETW недоступен'} ·{' '}
              {state.effectiveRoutes.length} подсетей в профиле
            </p>
          </div>
          <div className="row wrap">
            <div className="segmented">
              {[24, 20, 16].map((p) => (
                <button
                  key={p}
                  title={`Размер новых подсетей /${p}`}
                  disabled={state.busy}
                  aria-pressed={s.subnetPrefix === p}
                  onClick={() => options({ subnetPrefix: p })}
                >
                  /{p}
                </button>
              ))}
            </div>
            <button className="btn compact" disabled={state.busy} onClick={() => open('routes')}>
              Редактор подсетей
            </button>
          </div>
        </div>
        {!servers.length ? (
          <div className="blank">
            {radar.gameRunning ? 'Ожидаем подключений игры' : 'Запустите игру для поиска серверов'}
          </div>
        ) : (
          <div className="server-list">
            <table>
              <thead>
                <tr>
                  <th>Сервер</th>
                  <th>Регион ≈</th>
                  <th>Напрямую</th>
                  <th>Туннель</th>
                  <th>Действие</th>
                </tr>
              </thead>
              <tbody>
                {servers.map((n) => (
                  <tr key={n.ip}>
                    <td>
                      {n.ip}:{n.port}
                      <small>
                        {n.proto} · {n.blocked ? 'Заблокирован' : n.routed ? 'В туннеле' : 'Напрямую'}
                      </small>
                    </td>
                    <td title={n.role}>{n.region}</td>
                    {[n.directMs, n.tunnelMs].map((v, i) => (
                      <td key={i} className={v > limit ? 'warn' : v ? 'accent' : ''}>
                        {v ? `${v} мс` : '—'}
                      </td>
                    ))}
                    <td>
                      <button
                        className="btn compact"
                        disabled={!state.isAdmin}
                        onClick={() => run(() => Bridge.toggleBlockServer(n.ip))}
                      >
                        {n.blocked ? 'Снять блок' : 'Блокировать'}
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
            <p>Показаны последние измерения при обнаружении адреса. Регион определяется приблизительно.</p>
          </div>
        )}
      </section>
      <section className="panel stack">
        <div className="spread wrap">
          <div>
            <h2>Диагностика</h2>
            <p>{diag?.recommendation || 'Адаптер, профиль, узел, драйвер и игровой адрес'}</p>
          </div>
          <button className="btn" onClick={diagnose} disabled={running || state.busy}>
            {running ? 'Проверяем…' : 'Проверить сеть'}
          </button>
        </div>
        {diag?.steps.map((step) => (
          <div key={step.step} className="row small">
            <b className={step.status === 'ok' ? 'accent' : 'warn'}>{step.title}</b>
            <span className="muted selectable">{step.detail}</span>
          </div>
        ))}
      </section>
      <section className="panel stack">
        <h2>Журнал событий</h2>
        <div className="logs selectable">
          {[...state.logs].reverse().map((l, i) => (
            <div key={i} className={l.level}>
              <time>{l.time}</time>
              <span>{l.message}</span>
            </div>
          ))}
          {!state.logs.length && <small>Событий пока нет</small>}
        </div>
      </section>
    </>
  )
}

const system = [
  ['autoBoost', 'Автоускорение', 'Включать при запуске выбранной игры'],
  ['autoStopOnExit', 'Остановка при выходе', 'Отключать туннель, когда игра закрыта'],
  ['closeToTray', 'При закрытии сворачивать в трей', 'Оставлять приложение в фоне'],
  ['startWithWindows', 'Запуск с Windows', 'Открывать свёрнутым в трей'],
  ['globalHotkey', 'Горячая клавиша Alt + F9', 'Включать и выключать ускорение в игре'],
] as const

export function Preferences({ state, run, options, open }: Actions) {
  const { settings: s, updateInfo: u } = state
  const [mtuBusy, setMtuBusy] = useState(false)
  const [checking, setChecking] = useState(false)
  const update = (patch: Partial<Settings>) => {
    const v = { ...s, ...patch }
    void run(() =>
      Bridge.updateSystemPrefs(
        v.autoBoost,
        v.autoStopOnExit,
        v.closeToTray,
        v.startWithWindows,
        v.globalHotkey,
        v.mtu,
      ),
    )
  }
  return (
    <div className="split">
      <section className="panel stack">
        <h2>Запуск и управление</h2>
        {system.map(([key, label, hint]) => (
          <Toggle key={key} label={label} hint={hint} on={s[key]} change={() => update({ [key]: !s[key] })} />
        ))}
      </section>
      <div className="stack">
        <section className="panel stack">
          <h2>Игровой маршрут</h2>
          <Toggle
            label="Защита матча"
            hint="Отложить новые маршруты для активного UDP до паузы"
            on={s.raidProtection}
            change={() => options({ raidProtection: !s.raidProtection })}
          />
          <Toggle
            label="Автоподбор резерва"
            hint="Для WARP в режиме «Авто» при закрытой игре"
            on={s.autoFailover}
            change={() => options({ autoFailover: !s.autoFailover })}
          />
          <Toggle
            label="Обучение радара"
            hint="Добавлять подсети обнаруженных серверов"
            on={s.autoLearn}
            change={() => options({ autoLearn: !s.autoLearn })}
          />
          <div className="spread wrap">
            <b>MTU · {s.mtu} байт</b>
            <button
              className="btn compact"
              disabled={mtuBusy || state.busy}
              onClick={async () => {
                setMtuBusy(true)
                await run(Bridge.autoOptimizeMTU, 'Размер пакета обновлён для следующего подключения')
                setMtuBusy(false)
              }}
            >
              {mtuBusy ? 'Измеряем…' : 'Подобрать MTU'}
            </button>
          </div>
          <button className="link" onClick={() => open('import')}>
            Импортировать профиль или подписку
          </button>
        </section>
        <section className="panel stack">
          <div className="spread wrap">
            <h2>ABI Route {state.version}</h2>
            <button
              className="btn compact"
              disabled={checking || state.busy}
              onClick={async () => {
                setChecking(true)
                await run(u.available ? Bridge.installUpdateNow : Bridge.checkUpdatesNow)
                setChecking(false)
              }}
            >
              {checking ? 'Проверяем…' : u.available ? `Обновить до ${u.latestVer}` : 'Проверить обновления'}
            </button>
          </div>
          <small>
            {!u.releaseUrl
              ? 'Нет данных о выпуске на GitHub'
              : u.available
                ? 'Доступно обновление'
                : 'Установлена актуальная версия'}
          </small>
          <button className="btn danger" onClick={Bridge.quit}>
            Остановить туннель и выйти
          </button>
        </section>
      </div>
    </div>
  )
}
