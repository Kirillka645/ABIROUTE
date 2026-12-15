export interface GameProfile {
  id: string
  name: string
  shortCode: string
  category: string
  regionHint: string
  description: string
  featured?: boolean
  custom?: boolean
  processes: string[]
  presetRanges: string[]
  wideRanges?: string[]
  ignoreRanges: string[]
  verifyTargets?: string[]
}

export interface NodeInfo {
  endpoint: string
  coloCode: string
  city: string
  country: string
  handshakeMs: number
  tunnelPingMs: number
  jitterMs: number
  lossPct: number
  score: number
  gamePingMs?: number
  targetIp?: string
  checkedAt?: number
}

export interface ProxyNode {
  id: string
  name: string
  scheme: string
  server: string
  port: number
  pingMs: number
  created: string
}

export interface WarpAccount {
  ipv4: string
  warpPlus?: boolean
  created: string
  source: string
}

export interface CustomTunnelConfig {
  name: string
  addressV4: string
  endpoint: string
  mtu: number
  created: string
}

export interface Settings {
  activeGameId: string
  protocol: string
  selectedEndpoint: string
  activeProxyId: string
  mimicSni: string
  mtu: number
  subnetPrefix: number
  raidProtection: boolean
  autoFailover: boolean
  autoLearn: boolean
  autoBoost: boolean
  autoStopOnExit: boolean
  closeToTray: boolean
  startWithWindows: boolean
  globalHotkey: boolean
  blockHighPing: boolean
  maxPingThresholdMs: number
  blockedIps: string[]
  warp?: WarpAccount
  customTunnel?: CustomTunnelConfig
  proxies: ProxyNode[]
  nodes: NodeInfo[]
  manualRanges: Record<string, string[]>
  excludedRanges: Record<string, string[]>
  pingTargets: Record<string, string>
}

export interface RouteMetrics {
  routerPingMs: number
  hop1NodeMs: number
  boostedPingMs: number
  directPingMs: number
  jitterMs: number
  lossPct: number
  targetServerIp: string
  targetSource: string
  replies: number
  measuredAt: number
}

export interface TunnelStats {
  rxBytes: number
  txBytes: number
  lastHandshakeSec: number
  connected: boolean
}

export interface PingSample {
  ts: number
  boostedMs: number
  directMs: number
}

export interface EndpointHit {
  ip: string
  port: number
  proto: string
  role: string
  packets: number
  lastSeen: number
}

export interface RadarSnapshot {
  gameRunning: boolean
  activePids: number[]
  etwActive: boolean
  hits: EndpointHit[]
}

export interface SeenServer {
  ip: string
  port: number
  proto: string
  role: string
  region: string
  directMs: number
  tunnelMs: number
  routed: boolean
  blocked: boolean
  lastSeen: number
}

export interface UpdateInfo {
  available: boolean
  currentVer: string
  latestVer: string
  downloadUrl: string
  releaseUrl: string
  notes: string
}

export interface LogEntry {
  time: string
  level: 'info' | 'ok' | 'warn' | 'err' | string
  message: string
}

export interface DashboardState {
  pingChoices: string[]
  version: string
  isAdmin: boolean
  status: 'idle' | 'connecting' | 'boosted' | 'scanning' | string
  statusText: string
  busy: boolean
  startedAt: number
  activeGame: GameProfile
  catalog: GameProfile[]
  settings: Settings
  activeProtocol: string
  activeProtocolTitle: string
  activeNode: NodeInfo
  routeMetrics: RouteMetrics
  tunnelStats: TunnelStats
  appliedRouteCount: number
  deferredRouteCount: number
  effectiveRoutes: string[]
  updateInfo: UpdateInfo
  hasSubscription: boolean
  history: PingSample[]
  radar: RadarSnapshot
  servers: SeenServer[]
  logs: LogEntry[]
}

export interface DiagStep {
  step: number
  title: string
  status: 'ok' | 'warn' | 'fail' | string
  detail: string
}

export interface DiagReport {
  overallOk: boolean
  summary: string
  recommendation: string
  steps: DiagStep[]
}
