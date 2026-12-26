// What the numbers and states mean, without anything on screen.
import type { App, Network, State, Status } from "./api";

/** Where an app's traffic is meant to go now: "default", "block" or a GUID. */
export const routeOf = (a: App) => (a.protected ? "default" : a.temporary || a.route);

export const sameRoute = (a: string, b: string) => a.toLowerCase() === b.toLowerCase();

export const defaultNetwork = (s: Status) => s.networks.find((n) => n.default);

export function routeName(route: string, s: Status): string {
  if (route === "default") return defaultNetwork(s)?.name ?? "the default network";
  if (route === "block") return "Blocked";
  return s.networks.find((n) => sameRoute(n.guid, route))?.name ?? "an unknown network";
}

/** "WiFi", or "Default (WiFi)" where the difference matters. */
export function routeLabel(route: string, s: Status): string {
  if (route !== "default") return routeName(route, s);
  const d = defaultNetwork(s);
  return d ? `Default (${d.name})` : "Default network";
}

export function speed(bits: number): string {
  if (bits < 1000) return "0";
  if (bits < 1e6) return `${Math.round(bits / 1000)} kbit/s`;
  if (bits < 1e7) return `${(bits / 1e6).toFixed(1)} Mbit/s`;
  if (bits < 1e9) return `${Math.round(bits / 1e6)} Mbit/s`;
  return `${(bits / 1e9).toFixed(1)} Gbit/s`;
}

export type Mood = "calm" | "busy" | "warn" | "halt";

/** What an app is doing, in a few words. */
export function appState(a: App, state: State): { text: string; mood: Mood } {
  const s = state.status!;
  if (a.protected) return { text: "Protected", mood: "calm" };
  if (s.paused) return { text: "Not routed", mood: "calm" };
  if (s.problem || s.held) return { text: "Waiting for the redirector", mood: "warn" };
  if (a.notFound) return a.program.includes("\\") ? { text: "Program not found", mood: "warn" } : { text: "Not seen running yet", mood: "calm" };
  if (a.waiting) return { text: `Moves to ${a.routeName} once it connects`, mood: "warn" };
  const route = routeOf(a);
  if (route === "block") return { text: "Kept offline", mood: "calm" };
  const net = s.networks.find((n) => sameRoute(n.guid, route));
  if (s.unseen && net && a.onDrop !== "fallback") return { text: `Blocked on ${s.unseen}`, mood: "halt" };
  if (net && !net.connected) {
    return a.onDrop === "fallback"
      ? { text: "On the default network for now", mood: "warn" }
      : { text: `Blocked until ${net.name} returns`, mood: "halt" };
  }
  const t = state.traffic[a.name];
  if (t && t.down + t.up >= 1000) return { text: speed(t.down + t.up), mood: "busy" };
  if (a.tcp + a.udp > 0) return { text: "Connected", mood: "calm" };
  return { text: "Idle", mood: "calm" };
}

const LINES = 6;

/** Each network keeps its colour, also after others come and go. */
export function lineColour(guid: string): number {
  let known: Record<string, number> = {};
  try { known = JSON.parse(localStorage.getItem("lines") ?? "{}"); } catch { /* start again */ }
  if (known[guid] === undefined) {
    const used = Object.values(known);
    let free = 0;
    while (used.includes(free) && free < LINES - 1) free++;
    known[guid] = free;
    localStorage.setItem("lines", JSON.stringify(known));
  }
  return known[guid];
}

export function lineClass(route: string, s: Status): string {
  if (route === "block") return "line-block";
  const guid = route === "default" ? defaultNetwork(s)?.guid : route;
  return guid ? `line-${lineColour(guid.toUpperCase())}` : "line-none";
}

/** Networks in the order the map shows them: the default first. */
export function inOrder(nets: Network[]): Network[] {
  const rank = (n: Network) => (n.default ? 0 : n.connected ? 1 : 2);
  return [...nets].sort((a, b) => rank(a) - rank(b) || a.name.localeCompare(b.name));
}

export function list(names: string[]): string {
  if (names.length < 2) return names.join("");
  return names.slice(0, -1).join(", ") + " and " + names.at(-1);
}

export const count = (n: number, one: string, many = one + "s") => `${n} ${n === 1 ? one : many}`;

export const sentence = (s: string) => s.charAt(0).toUpperCase() + s.slice(1) + (/[.!?)]$/.test(s) ? "" : ".");

/** What went wrong, from anything that was thrown. */
export const reason = (e: unknown) => sentence(e instanceof Error ? e.message : String(e));
