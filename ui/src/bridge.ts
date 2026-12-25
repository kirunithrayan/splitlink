// The real bridge: calls into the app's Go code through Wails. There is no
// web server behind it; WebView2 hands every request to the app itself.
import type { Bridge, Event, State } from "./api";
// @ts-expect-error Wails serves this file itself.
import { Call, Events } from "/wails/runtime.js";

const call = (method: string, ...args: unknown[]) => Call.ByName("main.UI." + method, ...args);

const bridge: Bridge = {
  onState: (f) => { Events.On("state", (e: { data: State }) => f(e.data)); },
  onEvent: (f) => { Events.On("event", (e: { data: Event }) => f(e.data)); },
  state: () => call("State"),
  ask: (q) => call("Ask", q),
  programs: () => call("Programs"),
  icon: (program, foundAt) => call("Icon", program, foundAt),
  browse: () => call("Browse"),
  exportRules: () => call("ExportRules"),
  openRules: () => call("OpenRules"),
  settings: () => call("Settings"),
  setSettings: (s) => call("SetSettings", s),
  setTheme: (dark) => call("SetTheme", dark),
  elevate: (what) => call("Elevate", what),
  openLogFolder: () => call("OpenLogFolder"),
};

export default bridge;
