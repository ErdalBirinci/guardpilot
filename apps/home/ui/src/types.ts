export type UiMode = "simple" | "advanced" | "expert";
export type Classification = "NORMAL" | "SUSPICIOUS" | "MALICIOUS" | "UNKNOWN";
export type Severity = "info" | "low" | "medium" | "high" | "critical";

export interface EvidenceItem {
  label: string;
  value: string;
}

export interface AlertExplanation {
  whatHappened: string;
  whyFlagged: string;
  whatItMeans: string;
  howSerious: string;
  severity: string;
  confidence: number;
  whatToDo: string[];
  technicalDetails: EvidenceItem[];
}

export interface Capability {
  id: string;
  name: string;
  group: string;
  state: string;
  detail: string;
  limitation: string;
  os: string;
}

export interface SensorHealth {
  id: string;
  name: string;
  state: string;
  lastHeartbeat: number;
  detail: string;
}

export interface PostureItem {
  key: string;
  label: string;
  status: "ok" | "warning" | "critical" | "unknown" | string;
  value: string;
  detail: string;
  checkedAt: number;
  source: string;
}

export interface BootstrapInfo {
  token: string;
  version: string;
  os: string;
  dataDir: string;
  dbPath: string;
  reportsDir: string;
  quarantineDir: string;
  capabilities: Capability[];
  recoveryNotice: string | null;
  publicKeyFingerprint: string;
  rulesetVersion: string;
  rulesetHash: string;
}

export interface SecurityEvent {
  id: string;
  ts: number;
  module: string;
  eventType: string;
  severity: Severity | string;
  classification: Classification | string;
  title: string;
  summary: string;
  pid: number | null;
  processName: string | null;
  executablePath: string | null;
  remoteIp: string | null;
  remoteDomain: string | null;
  remotePort: number | null;
  localPort: number | null;
  protocol: string | null;
  direction: string | null;
  filePath: string | null;
  fileHash: string | null;
  ruleId: string | null;
  riskScore: number;
  confidence: number;
  alertId: string | null;
  evidence: EvidenceItem[];
}

export interface AlertRow {
  id: string;
  eventId: string;
  ruleId: string;
  title: string;
  category: string;
  severity: Severity | string;
  classification: Classification | string;
  riskScore: number;
  confidence: number;
  status: string;
  feedback: string | null;
  explanation: AlertExplanation;
  processName: string | null;
  executablePath: string | null;
  remoteIp: string | null;
  filePath: string | null;
  createdAt: number;
  lastSeen: number;
  occurrences: number;
  riskLevel: string;
  event: SecurityEvent | null;
  recommendedAction: string | null;
  recommendedTarget: string | null;
}

export interface ConnectionRow {
  id: string;
  firstSeen: number;
  lastSeen: number;
  pid: number;
  processName: string;
  executablePath: string | null;
  executableHash: string | null;
  signatureStatus: string;
  remoteIp: string | null;
  remoteDomain: string | null;
  remotePort: number | null;
  localPort: number | null;
  protocol: string;
  direction: string;
  state: string;
  bytesSent: number | null;
  bytesRecv: number | null;
  classification: Classification | string;
  riskScore: number;
  confidence: number;
  explanation: string;
  isActive: boolean;
  alertId: string | null;
}

export interface AppRow {
  id: string;
  name: string;
  executablePath: string | null;
  publisher: string | null;
  version: string | null;
  signatureStatus: string;
  sha256: string | null;
  source: string;
  firstSeen: number;
  lastSeen: number;
  isRunning: boolean;
  blocked: boolean;
  lastRisk: number;
  lastClassification: string;
  activeConnections: number;
}

export interface ProcessRecord {
  id: string;
  pid: number;
  name: string;
  executablePath: string | null;
  exeHash: string | null;
  signatureStatus: string;
  parentPid: number | null;
  parentName: string | null;
  commandLine: string | null;
  startedAt: number;
  endedAt: number | null;
  isRunning: boolean;
}

export interface StartupEntryRow {
  id: string;
  name: string;
  command: string;
  locationType: string;
  location: string;
  enabled: boolean;
  present: boolean;
  signatureStatus: string;
  firstSeen: number;
  lastSeen: number;
}

export interface ProtectedPathRow {
  id: string;
  path: string;
  label: string;
  enabled: boolean;
  builtin: boolean;
  addedAt: number;
  lastScanAt: number | null;
  fileCount: number;
}

export interface FileEventRow {
  id: string;
  ts: number;
  path: string;
  eventType: string;
  oldHash: string | null;
  newHash: string | null;
  size: number | null;
  severity: string;
  explanation: string;
  alertId: string | null;
}

export interface ThreatIntelItem {
  id: string;
  kind: string;
  value: string;
  verdict: string;
  severity: string;
  source: string;
  description: string;
  expiresAt: number | null;
  feedVersion: string;
  importedAt: number;
}

export interface VulnFindingRow {
  id: string;
  cveId: string;
  appId: string | null;
  appName: string;
  appVersion: string;
  severity: string;
  cvss: number | null;
  summary: string;
  recommendation: string;
  source: string;
  feedVersion: string;
  status: string;
  detectedAt: number;
}

export interface FeedInfo {
  kind: string;
  version: string;
  generatedAt: number;
  importedAt: number;
  itemCount: number;
  sha256: string;
  signerFingerprint: string;
  source: string;
  stale: boolean;
  ageHours: number;
}

export interface ActionPreview {
  actionType: string;
  title: string;
  whatWillHappen: string;
  whyRecommended: string;
  affected: string;
  consequences: string[];
  reversible: boolean;
  rollbackNote: string;
  requiresElevation: boolean;
  confirmationPhrase: string;
  confirmationHint: string;
  canExecute: boolean;
  unsupportedReason: string | null;
  params: Record<string, unknown>;
  targetLabel: string;
}

export interface ResponseActionRow {
  id: string;
  actionType: string;
  target: string;
  title: string;
  status: string;
  reversible: boolean;
  params: Record<string, unknown>;
  rollback: { kind?: string; [key: string]: unknown } | null;
  resultMessage: string;
  createdAt: number;
  completedAt: number | null;
  canRollback: boolean;
}

export interface AuditRow {
  id: string;
  ts: number;
  actor: string;
  action: string;
  target: string;
  outcome: string;
  details: string;
}

export interface PrivacyEventRow {
  id: string;
  ts: number;
  appName: string;
  resource: string;
  lastUsed: number;
  source: string;
}

export interface DashboardActivityBucket {
  label: string;
  start: number;
  normal: number;
  suspicious: number;
  malicious: number;
}

export interface DashboardData {
  generatedAt: number;
  overallScore: number;
  overallLabel: string;
  activeAlerts: number;
  criticalAlerts: number;
  suspiciousAlerts: number;
  activeConnections: number;
  flaggedConnections: number;
  runningApps: number;
  installedApps: number;
  newApps24h: number;
  events24h: number;
  monitoredFiles: number;
  vulnOpen: number;
  monitoringActive: boolean;
  sensors: SensorHealth[];
  sensorsHealthy: number;
  sensorsTotal: number;
  capabilities: Capability[];
  topAlerts: AlertRow[];
  recentEvents: SecurityEvent[];
  recommendations: string[];
  activity: DashboardActivityBucket[];
  posture: PostureItem[];
  unhealthySensors: string[];
}

export interface ScoreFactor {
  label: string;
  impact: number;
  detail: string;
}

export interface ScoreComponent {
  key: string;
  label: string;
  score: number;
  weight: number;
  status: string;
  summary: string;
  factors: ScoreFactor[];
  actions: string[];
  dataFreshness: string;
  limitations: string;
}

export interface HealthReport {
  generatedAt: number;
  overallScore: number;
  overallLabel: string;
  summary: string;
  components: ScoreComponent[];
  methodology: string;
}

export interface DestinationChange {
  remoteIp: string | null;
  remoteDomain: string | null;
  remotePort: number | null;
  processName: string;
  firstSeen: number;
  connections: number;
}

export interface PostureChange {
  ts: number;
  checkKey: string;
  status: string;
  value: string;
  detail: string;
}

export interface ChangeReport {
  since: number;
  generatedAt: number;
  newApps: AppRow[];
  newStartupEntries: StartupEntryRow[];
  newDestinations: DestinationChange[];
  modifiedFiles: FileEventRow[];
  newVulnerabilities: VulnFindingRow[];
  configurationChanges: PostureChange[];
  totalChanges: number;
}

export interface AttackStoryStep {
  ts: number;
  title: string;
  detail: string;
  module: string;
  severity: string;
  eventId: string | null;
}

export interface AttackStory {
  id: string;
  title: string;
  processName: string | null;
  startedAt: number;
  endedAt: number;
  severity: string;
  summary: string;
  steps: AttackStoryStep[];
  caveat: string;
}

export interface GraphNode {
  id: string;
  label: string;
  kind: string;
  classification: string;
  detail: string;
  riskScore: number;
}

export interface GraphLink {
  source: string;
  target: string;
  label: string;
  classification: string;
}

export interface NetworkGraph {
  generatedAt: number;
  nodes: GraphNode[];
  links: GraphLink[];
}

export interface AssistantAnswer {
  answer: string;
  facts: string[];
  evidence: string[];
  suggestions: string[];
  uncertainty: string;
  intent: string;
  provider: string;
  model?: string | null;
  usedFallback?: boolean;
  warning?: string | null;
}

export interface AiSettingsInput {
  mode: string;
  runtime: string;
  model: string;
  runtimePath: string | null;
  maxContextChars: number;
  timeoutSeconds: number;
}

export interface AiSettingsView extends AiSettingsInput {
  runtimeFound: boolean;
  runtimeNote: string;
  guidance: string[];
  localModelReady: boolean;
  localAiEntitled: boolean;
}

export interface AssistantMessageRow {
  id: string;
  role: string;
  content: string;
  evidence: string[];
  createdAt: number;
}

export interface ReportFile {
  id: string;
  kind: string;
  format: string;
  path: string;
  createdAt: number;
  periodStart: number;
  periodEnd: number;
  sizeBytes: number;
}

export interface SelfProtectionStatus {
  binaryPath: string;
  binaryHash: string;
  binaryUnchanged: boolean;
  baselineRecordedAt: number | null;
  rulesetVersion: string;
  rulesetHash: string;
  rulesetOk: boolean;
  databaseOk: boolean;
  databaseDetail: string;
  heartbeatAgeSeconds: number;
  checkedAt: number;
}

export interface HomeEntitlements {
  edition: string;
  max_retention_days: number;
  allowed_report_kinds: string[];
  local_ai_available: boolean;
  extended_insights: boolean;
  critical_alerts_always_on: boolean;
  protection_actions_always_on: boolean;
}

export interface LicenseStatus {
  product: string;
  edition: string;
  license_id: string | null;
  subject: string | null;
  valid: boolean;
  expired: boolean;
  expires_at: number | null;
  reason: string;
  features: string[];
  limits: { retention_days: number | null; max_devices: number | null };
  verified_offline: boolean;
}

export interface LicenseInfo {
  status: LicenseStatus;
  entitlements: HomeEntitlements;
  licensePath: string;
  installed: boolean;
  publicKeyFingerprint: string;
}

export interface SettingsData {
  uiMode: UiMode | string;
  theme: string;
  monitoringProfile: string;
  retentionDays: number;
  notifyDesktop: boolean;
  intelPublicKey: string;
  intelPublicKeyFingerprint: string;
}

export interface TimelineData {
  events: SecurityEvent[];
  total: number;
  generatedAt: number;
}

export interface FeedbackResult {
  alert: AlertRow;
  message: string;
}

export interface MaintenanceResult {
  success: boolean;
  message: string;
}

export interface ImportResult {
  kind: string;
  version: string;
  itemCount: number;
  matchedFindings: number;
  signerFingerprint: string;
  message: string;
}

export interface PrivacyData {
  events: PrivacyEventRow[];
  sensorActive: boolean;
  sensorDetail: string;
  capability: Capability | null;
  events24h: number;
}

export interface VulnData {
  findings: VulnFindingRow[];
  feeds: FeedInfo[];
  installedInventoryOk: boolean;
  feedStale: boolean;
  feedPresent: boolean;
  feedHasItems: boolean;
}

export interface ActionResult {
  action: ResponseActionRow | null;
  success: boolean;
  message: string;
}
