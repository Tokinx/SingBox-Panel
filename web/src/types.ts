// Types mirror the Go API responses (internal/domain/model + handlers).

export type Role = 'admin' | 'user'

export interface User {
  id: number
  email: string
  role: Role
  server_ids: number[]
  inbound_ids: number[]
  inbound_ipv6_ids?: number[]
  forward_ids?: number[]
  node_count?: number
  expire_at: string | null
  enabled: boolean
  last_login_at?: string | null
  last_login_ip?: string
  last_sub_at?: string | null
  last_sub_ip?: string
  last_sub_client?: string
  last_sub_ua?: string
  sub_fetch_count?: number
  // Subscription activity is only present in admin responses.
  sub_fetches_24h?: number
  sub_ips_24h?: number
  // Attributed traffic of the last 30 days (multi-user inbounds only).
  traffic_upload_30d?: number
  traffic_download_30d?: number
  // sub_token intentionally absent: the API never returns it (see model.User).
  // Subscription URLs come from the current-user or admin user-detail endpoints.
  created_at: string
  updated_at: string
}

export interface Server {
  id: number
  name: string
  address: string
  ipv6_mode?: '' | 'auto' | 'custom'
  address_v6?: string
  remark: string
  region: string
  online: boolean
  last_seen: string | null
  hostname: string
  os: string
  arch: string
  kernel: string
  public_ip: string
  public_ipv6?: string
  agent_version: string
  agent_has_update?: boolean
  agent_latest_version?: string
  singbox_installed: boolean
  singbox_version: string
  singbox_active: boolean
  singbox_has_update?: boolean
  singbox_latest_version?: string
  uptime: number
  load1: number
  mem_used: number
  mem_total: number
  final_outbound: string
  traffic_available?: boolean
  traffic_upload_rate?: number
  traffic_download_rate?: number
  traffic_reset_day?: number
  config_mode: 'managed' | 'raw' | ''
  agent_url: string
  firewall_state?: FirewallState | ''
  firewall_backend?: FirewallBackend | ''
  firewall_active?: boolean
  firewall_conflict?: string
  firewall_mode?: FirewallMode | ''
  firewall_auto_sync?: boolean
  inbounds?: Inbound[]
  forwards?: PortForward[]
  created_at: string
  updated_at: string
}

export type TrafficRange = '15m' | '30m' | '1h' | '12h' | '24h' | '7d' | '30d'

export interface TrafficPoint {
  time: string
  upload: number
  download: number
  upload_rate: number
  download_rate: number
  tcp_connections: number
  udp_connections: number
}

export interface TrafficPortSeries {
  inbound_id: number
  tag: string
  port: number
  type: string
  upload: number
  download: number
  points: TrafficPoint[]
}

export interface TrafficForwardSeries {
  forward_id: number
  tag: string
  port: number
  network: string
  upload: number
  download: number
  points: TrafficPoint[]
}

export interface TrafficSeries {
  available: boolean
  range: TrafficRange
  step_seconds: number
  timezone?: string
  traffic_reset_day: number
  updated_at: string | null
  upload: number
  download: number
  peak_upload_rate?: number
  peak_download_rate?: number
  unattributed_upload?: number
  unattributed_download?: number
  upload_rate: number
  download_rate: number
  tcp_connections: number
  udp_connections: number
  points: TrafficPoint[]
  ports: TrafficPortSeries[]
  forwards?: TrafficForwardSeries[]
}

export type UserTrafficRange = '24h' | '7d' | '30d'

export interface UserTrafficInbound {
  server_id: number
  server_name: string
  inbound_id: number
  tag: string
  port: number
  type: string
  deleted: boolean
  upload: number
  download: number
}

export interface UserTrafficSeries {
  range: UserTrafficRange
  step_seconds: number
  timezone: string
  upload: number
  download: number
  points: TrafficPoint[]
  inbounds: UserTrafficInbound[]
}

export type InboundType =
  | 'shadowsocks'
  | 'snell'
  | 'vless'
  | 'anytls'
  | 'vmess'
  | 'tuic'
  | 'trojan'
  | 'hysteria2'
  | 'socks'

export interface RealitySettings {
  enabled?: boolean
  handshake_server?: string
  handshake_server_port?: number
  private_key?: string
  public_key?: string
  short_id?: string[]
  max_time_difference?: string
  guard?: RealityGuardSettings
}

// RealityGuardSettings describes the optional front SNI filter: the public
// port runs a sniffing `direct` inbound that only relays allowlisted SNI
// handshakes to the real VLESS listener on 127.0.0.1:<internal_port>.
export interface RealityGuardSettings {
  enabled?: boolean
  internal_port?: number
  sniff_timeout?: string
  server_names?: string[]
  tag?: string
}

export interface TLSSettings {
  enabled?: boolean
  server_name?: string
  alpn?: string[]
  self_signed?: boolean
  certificate?: string
  key?: string
  certificate_path?: string
  key_path?: string
  acme_domain?: string
  acme_email?: string
  reality?: RealitySettings
  insecure?: boolean
  fingerprint?: string
}

export interface TransportSettings {
  type?: string // '' (tcp) | ws | httpupgrade
  path?: string
  headers?: Record<string, string | string[]>
  max_early_data?: number
  early_data_header?: string
}

export interface FallbackSettings {
  server?: string
  server_port?: number
}

export interface InboundSettings {
  method?: string
  ss_server_psk?: string
  flow?: string
  packet_encoding?: string
  vmess_security?: string
  vmess_alter_id?: number
  up_mbps?: number
  down_mbps?: number
  obfs_type?: string
  obfs_password?: string
  gecko_min_packet_size?: number
  gecko_max_packet_size?: number
  ignore_client_bandwidth?: boolean
  congestion_control?: string
  auth_timeout?: string
  zero_rtt_handshake?: boolean
  heartbeat?: string
  tuic_udp_relay_mode?: string
  anytls_udp_over_stream?: boolean
  trojan_fallback?: FallbackSettings
  snell_version?: number
  snell_psk?: string
  snell_reuse?: boolean
  snell_network?: string
  snell_obfs_mode?: string
  snell_obfs_host?: string
  snell_mode?: string
  // single-credential mode
  single_user?: boolean
  multi_user?: boolean
  username?: string
  uuid?: string
  password?: string
  transport?: TransportSettings
  tls?: TLSSettings
}

// OutboundType is a routing target protocol (plus "direct").
export type OutboundType =
  | 'direct'
  | 'vless'
  | 'vmess'
  | 'trojan'
  | 'shadowsocks'
  | 'hysteria2'
  | 'tuic'
  | 'socks'
  | 'anytls'
  | 'snell'

export interface OutboundSettings {
  server?: string
  server_port?: number
  username?: string
  uuid?: string
  password?: string
  settings?: InboundSettings
}

export interface Outbound {
  id: number
  server_id: number
  tag: string
  type: OutboundType
  settings: OutboundSettings
  remark: string
  sort: number
}

// RuleMatch mirrors singbox.RuleInput match fields.
export interface RuleMatch {
  action?: 'route' | 'sniff' | 'reject' | 'hijack-dns'
  inbound?: string[]
  domain?: string[]
  domain_suffix?: string[]
  domain_keyword?: string[]
  ip_cidr?: string[]
  source_ip_cidr?: string[]
  port?: number[]
  protocol?: string[]
  sniffer?: string[]
  method?: 'default' | 'drop'
  network?: string
  rule_set?: string[]
  rule_set_ip_cidr_match_source?: boolean
}

export interface RouteRule {
  id: number
  server_id: number
  sort: number
  match: RuleMatch
  outbound: string
  remark: string
  enabled: boolean
}

export interface RoutingNode {
  tag: string
  name: string
  type: string
}

export interface RuleSet {
  id: number
  tag: string
  type: 'remote' | 'local'
  format: 'binary' | 'source'
  url?: string
  path?: string
  download_detour?: string
  update_interval?: string
  created_at?: string
  updated_at?: string
}

export interface Inbound {
  id: number
  server_id: number
  tag: string
  type: InboundType
  listen_port: number
  enabled: boolean
  settings: InboundSettings
  remark: string
  created_at: string
  updated_at: string
}

export type ForwardNetwork = '' | 'tcp' | 'udp'
export type ForwardTargetType = 'custom' | 'inbound'

export interface PortForward {
  id: number
  server_id: number
  tag: string
  listen_port: number
  network: ForwardNetwork
  target_type: ForwardTargetType
  target_server_id: number
  target_inbound_id: number
  target_address: string
  target_port: number
  outbound: string
  remark: string
  enabled: boolean
  created_at: string
  updated_at: string
  target_server_name?: string
  target_inbound_tag?: string
  resolved_address?: string
  resolved_port?: number
}

export interface Overview {
  servers_total: number
  servers_online: number
  users_total: number
  users_enabled: number
  users_expiring: number
  inbounds_total: number
  outbounds_total: number
  rules_total: number
  cpu_percent: number
  mem_used: number
  mem_total: number
  mem_percent: number
  uptime_seconds: number
}

export interface InboundBrief {
  tag: string
  type: string
  listen_port: number
}

export interface StatusData {
  singbox_installed: boolean
  singbox_version: string
  service_active: boolean
  service_enabled: boolean
  has_config?: boolean
  inbounds?: InboundBrief[]
  hostname?: string
  os?: string
  arch?: string
  kernel?: string
  public_ip?: string
  public_ipv6?: string
  load1?: number
  mem_used?: number
  mem_total?: number
  uptime?: number
  firewall?: FirewallSummary
}

export interface RemoteConfig {
  path: string
  exists: boolean
  raw: string
  inbounds?: InboundBrief[]
}

export type FirewallBackend = 'ufw' | 'firewalld' | 'nftables' | 'iptables' | 'none'
export type FirewallState = 'active' | 'inactive' | 'none' | 'conflict'
export type FirewallMode = 'observe' | 'managed'
export type FirewallRuleOrigin = 'panel' | 'user' | 'system'
export type FirewallAction = 'allow' | 'deny' | 'reject'
export type FirewallDirection = 'in' | 'out' | 'forward'
export type FirewallProtocol = 'tcp' | 'udp' | 'any' | 'icmp'
export type FirewallPortDiagnosticStatus = 'allowed' | 'blocked' | 'inactive' | 'unknown'

export interface FirewallSummary {
  state: FirewallState
  backend: FirewallBackend
  active: boolean
  installed_backends?: FirewallBackend[]
  conflict_backends?: FirewallBackend[]
  conflict_reason?: string
  recommended_install?: FirewallBackend
  install_options?: FirewallBackend[]
  can_manage: boolean
  default_inbound_policy?: string
  protected_ssh_ports?: number[]
  pending_transaction_id?: string
  pending_expires_at?: number
}

export interface FirewallRule {
  id: string
  backend: FirewallBackend
  origin: FirewallRuleOrigin
  direction: FirewallDirection
  action: FirewallAction
  protocol: FirewallProtocol
  port?: string
  source?: string
  family?: string
  comment?: string
  raw?: string
  editable: boolean
  deletable: boolean
  protected?: boolean
  table?: string
  chain?: string
  handle?: string
}

export interface FirewallSnapshot {
  summary: FirewallSummary
  ruleset_hash: string
  rules: FirewallRule[]
  conflict_rules?: Record<string, FirewallRule[]>
}

export interface FirewallRuleSpec {
  direction: FirewallDirection
  action: FirewallAction
  protocol: FirewallProtocol
  port?: string
  source?: string
  family?: string
  comment?: string
}

export interface FirewallPortSpec {
  port: number
  protocol: string
  tag?: string
  source_type?: string
}

export interface FirewallPortDiagnostic {
  port: number
  protocol: string
  tag?: string
  source_type?: string
  status: FirewallPortDiagnosticStatus
  reason?: string
  rule_id?: string
}

export interface FirewallResponse {
  snapshot?: FirewallSnapshot | null
  required_ports: FirewallPortSpec[]
  port_diagnostics: FirewallPortDiagnostic[]
  firewall_mode: FirewallMode
  firewall_auto_sync: boolean
  agent_unsupported?: boolean
  message?: string
  warnings?: string[]
}

export interface FirewallMutationResult {
  snapshot: FirewallSnapshot
  pending_confirm: boolean
  transaction_id?: string
  rollback_seconds?: number
  expires_at?: number
  warnings?: string[]
  port_diagnostics?: FirewallPortDiagnostic[]
  required_ports?: FirewallPortSpec[]
  firewall_mode?: FirewallMode
  firewall_auto_sync?: boolean
}
