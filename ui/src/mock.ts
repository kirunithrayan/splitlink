// Made-up data, for looking at the window without the service. It is only in
// the preview (go run ./tools/build -preview), never in the app.
import type { App, Bridge, Event, Network, Request, Response, State } from "./api";

const phone = "{AAAAAAAA-0000-0000-0000-000000000001}", wifi = "{BBBBBBBB-0000-0000-0000-000000000002}", cable = "{CCCCCCCC-0000-0000-0000-000000000003}";
const scene = new URLSearchParams(location.search).get("scene") ?? "";
const nets: Network[] = [
  { guid: phone, name: "Phone", nickname: "Phone", adapter: "Ethernet", type: "ethernet", connected: true, ipv4: "10.1.2.3", default: true },
  { guid: wifi, name: "WiFi", adapter: "WiFi", type: "wifi", connected: scene !== "drop", ipv4: "192.168.1.20" },
  { guid: cable, name: "Office cable", nickname: "Office cable", adapter: "Ethernet 2", type: "ethernet", connected: false },
];
const app = (name: string, route: string, more: Partial<App> = {}): App => ({
  name, program: `C:\\Program Files\\${name}\\${name.toLowerCase().replaceAll(" ", "")}.exe`, port: 1, route, routeName: "", onDrop: "block",
  tcp: 0, udp: 0, tcpDown: 0, tcpUp: 0, udpDown: 0, udpUp: 0, ...more,
});
let apps: App[] = scene === "empty" ? [] : [
  app("Discord", wifi, { tcp: 3, udp: 1 }),
  app("Steam", wifi, { onDrop: "fallback", tcp: 9 }),
  app("Spotify", phone, { tcp: 2 }),
  app("Firefox", "default", { temporary: wifi, tcp: 5 }),
  app("OneDrive", "block"),
  app("Rocket League", "default", { protected: "Easy Anti-Cheat is in its folder" }),
  ...(scene === "lost" ? [app("Slack", wifi, { notFound: true, program: "C:\\Users\\me\\AppData\\Local\\slack\\app-*\\slack.exe" }), app("Tool", wifi, { notFound: true, program: "tool.exe" })] : []),
];
let paused = scene === "off";
let f: (s: State) => void = () => {};
let ev: (e: Event) => void = () => {};
let seq = 3;
let prefs = { theme: new URLSearchParams(location.search).get("theme") ?? "system", closeToTray: true, notifications: true, trayHint: true, startWithWindows: false };
const wobble = (n: number) => n * (0.8 + Math.random() * 0.4);
const state = (): State => {
  if (["missing", "stopped", "silent"].includes(scene)) return { service: scene as State["service"], error: "the pipe is busy", live: {}, traffic: {} };
  return {
    service: "running",
    status: { version: "0.7.1", pid: 1, since: "", paused, problem: scene === "problem" ? "the redirector did not start: its driver is missing" : undefined, unseen: scene === "unseen" ? "Office VPN" : undefined,
      rulesFile: "", default: { chosen: "Phone", ipv4: "Phone" }, networks: nets,
      apps: apps.map((a) => ({ ...a, routeName: nets.find((n) => n.guid === a.route)?.name ?? a.route })) },
    live: Object.fromEntries(nets.filter((n) => n.connected).map((n, i) => [n.guid, { guid: n.guid, down: wobble([12e6, 48e6][i]), up: wobble(9e5), ping: wobble([61, 18][i]), loss: [7, 0][i], pings: 30 }])),
    traffic: { Discord: { down: wobble(9e4), up: wobble(8e4) }, Steam: { down: wobble(41e6), up: 3e5 } },
  };
};
const push = () => f(state());
setInterval(push, 1000);

const answer = (q: Request): Response => {
  switch (q.cmd) {
    case "switch":
      if (nets.some((n) => n.guid === q.route && !n.connected)) return { moves: q.apps!.map((a) => ({ app: a, error: { code: "network-down", text: `network is not connected: ${nets.find((n) => n.guid === q.route)!.name}; ${a} stays where it is` } })) };
      apps = apps.map((a) => !q.apps!.includes(a.name) ? a : q.temporary ? { ...a, temporary: q.route } : { ...a, route: q.route!, temporary: undefined });
      setTimeout(() => ev({ seq: ++seq, time: new Date().toISOString(), kind: "reconnected", app: q.apps![0], text: `${q.apps![0]} is receiving over its new network again: TCP after 0.41 s` }), 900);
      return { moves: q.apps!.map((a) => ({ app: a, now: q.route, tcpClosed: 3 })) };
    case "start": case "stop": paused = q.cmd === "stop"; return { status: state().status };
    case "onDrop": apps = apps.map((a) => (a.name === q.app ? { ...a, onDrop: q.onDrop! } : a)); return {};
    case "removeApp": apps = apps.filter((a) => a.name !== q.app); return {};
    case "addApp": apps = [...apps.filter((a) => a.name !== q.app), app(q.app!, q.route!, { program: q.program })]; return { app: apps.at(-1) };
    case "setDefault": nets.forEach((n) => (n.default = n.guid === q.network)); return { network: nets.find((n) => n.default) };
    case "nameNetwork": nets.forEach((n) => { if (n.guid === q.network) { n.nickname = q.nickname; n.name = q.nickname ?? n.adapter; } }); return {};
    case "protected": return { protection: { shipped: ["RocketLeague.exe", "FortniteClient-Win64-Shipping.exe", "VALORANT-Win64-Shipping.exe"], added: ["C:\\Games\\Mine\\mine.exe"], removed: ["VALORANT-Win64-Shipping.exe"], antiCheats: ["BattlEye", "Easy Anti-Cheat"], running: ["Easy Anti-Cheat", "RocketLeague.exe"] } };
    case "events": return { events: [
      { seq: 1, time: new Date().toISOString(), kind: "info", text: "redirecting 5 app(s) (redirector ready in 612 ms)" },
      { seq: 2, time: new Date().toISOString(), kind: "warning", text: "running now: Rocket League. SplitLink does not touch protected games" },
      { seq: 3, time: new Date().toISOString(), kind: "connection", text: "[OneDrive via blocked] TCP refused: blocked by its rule" }] };
  }
  return {};
};
const bridge: Bridge = {
  onState: (g) => { f = g; },
  onEvent: (g) => { ev = g; },
  state: async () => state(),
  ask: async (q) => { const r = answer(q); setTimeout(push); return r; },
  programs: async () => [
    { name: "Google Chrome", path: "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe" },
    { name: "Rocket League", path: "D:\\Games\\rocketleague\\Binaries\\Win64\\RocketLeague.exe", protected: "it is on the protected list" },
    { name: "Discord", path: "C:\\Program Files\\Discord\\discord.exe", rule: scene === "empty" ? undefined : "Discord" },
    { name: "Slack", path: "C:\\Users\\me\\AppData\\Local\\Programs\\slack\\app-4.50.1\\slack.exe", anyVersion: true },
    { name: "WhatsApp", path: "C:\\Program Files\\WindowsApps\\WhatsApp_2.2550.1.0_x64__abc\\WhatsApp.exe", anyVersion: true, webView: true },
    { name: "Microsoft Edge WebView2", path: "C:\\Program Files (x86)\\Microsoft\\EdgeWebView\\Application\\140.0.1.2\\msedgewebview2.exe", anyVersion: true }, { name: "Visual Studio Code", path: "C:\\Program Files\\Microsoft VS Code\\Code.exe" }],
  icon: async () => "",
  browse: async () => ({ name: "My Tool", path: "D:\\Tools\\mytool.exe" }),
  exportRules: async () => "C:\\Users\\me\\Documents\\splitlink-rules.json",
  openRules: async () => ({ name: "rules.json", text: JSON.stringify({ splitlinkRules: 1, apps: [{ name: "Discord", network: "Home WiFi" }, { name: "Steam", network: "Phone" }] }) }),
  settings: async () => prefs,
  setSettings: async (s) => (prefs = s),
  setTheme: async () => {},
  elevate: async () => { throw new Error("Windows was not given permission, so nothing was changed"); },
  openLogFolder: async () => {},
};
export default bridge;
