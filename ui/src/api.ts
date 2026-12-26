// What the window, the app's Go code and the service say to each other.
// The names must be those of internal/api and internal/desktop; the test in
// ui/ui_test.go compares them.

export interface Request {
  cmd: string;
  app?: string;
  apps?: string[];
  program?: string;
  network?: string;
  route?: string;
  onDrop?: string;
  temporary?: boolean;
  nickname?: string;
  rules?: string;
  networks?: Record<string, string>;
  replace?: boolean;
  after?: number;
  waitMs?: number;
}

export interface ApiError { code: string; text: string }

export interface Move {
  app: string;
  now?: string;
  unchanged?: boolean;
  tcpClosed?: number;
  udpMoved?: number;
  error?: ApiError;
}

export interface Imported {
  added?: string[];
  changed?: string[];
  same?: string[];
  removed?: string[];
  protected?: string[];
  refused?: Record<string, string>;
}

export interface Protection {
  shipped: string[];
  added: string[];
  removed: string[];
  antiCheats: string[];
  running: string[];
}

export interface Response {
  error?: ApiError;
  notes?: string[];
  status?: Status;
  events?: Event[];
  moves?: Move[];
  app?: App;
  found?: string[];
  missing?: boolean;
  affected?: string[];
  unchanged?: boolean;
  shipped?: boolean;
  protection?: Protection;
  network?: Network;
  rules?: string;
  rulesFile?: string;
  count?: number;
  imported?: Imported;
}

export interface Event {
  seq: number;
  time: string;
  kind: string;
  app?: string;
  network?: string;
  text: string;
}

export interface Status {
  version: string;
  pid: number;
  since: string;
  paused?: boolean;
  problem?: string;
  held?: boolean;
  unseen?: string;
  rulesFile: string;
  rulesMistake?: string;
  default: Default;
  networks: Network[];
  apps: App[];
}

export interface Default {
  chosen?: string;
  waiting?: boolean;
  ipv4?: string;
  ipv6?: string;
}

export interface Network {
  guid: string;
  name: string;
  nickname?: string;
  adapter: string;
  type?: string;
  connected: boolean;
  ipv4?: string;
  default?: boolean;
}

export interface App {
  name: string;
  program: string;
  foundAt?: string[];
  port: number;
  route: string;
  routeName: string;
  onDrop: string;
  now?: string;
  temporary?: string;
  temporaryName?: string;
  protected?: string;
  notFound?: boolean;
  waiting?: boolean;
  tcp: number;
  udp: number;
  tcpDown: number;
  tcpUp: number;
  udpDown: number;
  udpUp: number;
}

export interface Live { guid: string; down: number; up: number; ping: number; loss: number; pings: number }
export interface Traffic { down: number; up: number }

export interface State {
  service: "running" | "stopped" | "missing" | "silent";
  error?: string;
  status?: Status;
  live: Record<string, Live>;
  traffic: Record<string, Traffic>;
}

export interface Program {
  name: string;
  path: string;
  protected?: string;
  rule?: string;
  anyVersion?: boolean;
  webView?: boolean;
}

export interface Settings {
  theme: string;
  closeToTray: boolean;
  notifications: boolean;
  trayHint: boolean;
  lost?: string[];
  startWithWindows: boolean;
}

export interface RulesText { name: string; text: string }

/** Everything the window can ask for. */
export interface Bridge {
  onState(f: (s: State) => void): void;
  onEvent(f: (e: Event) => void): void;
  state(): Promise<State>;
  ask(q: Request): Promise<Response>;
  programs(): Promise<Program[]>;
  icon(program: string, foundAt: string[]): Promise<string>;
  /** The program the user chose, or null. */
  browse(): Promise<Program | null>;
  /** Writes the rules where the user says; the file's path, or "". */
  exportRules(): Promise<string>;
  openRules(): Promise<RulesText | null>;
  settings(): Promise<Settings>;
  setSettings(s: Settings): Promise<Settings>;
  setTheme(dark: boolean): Promise<void>;
  /** Runs install, start or restore; Windows asks for permission first. */
  elevate(what: string): Promise<void>;
  openLogFolder(): Promise<void>;
}
