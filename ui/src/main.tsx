import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { createRoot } from "react-dom/client";
import bridge from "bridge";
import type { Event, Request, Settings as Prefs, State } from "./api";
import { count, list, routeLabel, sentence, reason } from "./model";
import { DefaultDialog, ShellContext, type Shell, type Tone } from "./parts";
import { Home } from "./home";
import { AddDialog, Apps } from "./apps";
import { Networks } from "./networks";
import { Settings } from "./settings";

const PAGES = ["Home", "Apps", "Networks", "Settings"] as const;
type Page = (typeof PAGES)[number];
interface Message { id: number; tone: Tone; text: string }

/** What happened that the user should see even without a notification. */
const TELL: Record<string, Tone> = {
  reconnected: "done", restart: "warn", "not-reconnected": "warn", blocked: "warn", protected: "warn", warning: "warn", error: "fail",
  "network-down": "warn", "network-back": "done",
};

function Window() {
  const [state, setState] = useState<State | null>(null);
  const [prefs, setPrefs] = useState<Prefs | null>(null);
  const [page, setPage] = useState<Page>("Home");
  const [messages, setMessages] = useState<Message[]>([]);
  const [events, setEvents] = useState<Event[]>([]);
  const [dialog, setDialog] = useState<{ kind: "add" } | { kind: "default"; guid?: string; because?: string } | null>(null);
  const [busy, setBusy] = useState(false);
  const next = useRef(0);
  const toasts = useRef<HTMLDivElement>(null);
  // A popover, shown anew for every message, is drawn above an open dialog.
  useEffect(() => {
    toasts.current?.hidePopover();
    if (messages.length > 0) toasts.current?.showPopover();
  }, [messages]);

  const say = useCallback((tone: Tone, text: string) => {
    const id = next.current++;
    setMessages((m) => [...m.filter((x) => x.text !== text), { id, tone, text }].slice(-3));
    if (tone !== "fail") setTimeout(() => setMessages((m) => m.filter((x) => x.id !== id)), tone === "done" ? 6000 : 12000);
  }, []);
  const ask = useCallback(async (q: Request) => {
    try {
      const r = await bridge.ask(q);
      if (!r.error) return r;
      say("fail", sentence(r.error.text));
    } catch (e) { say("fail", reason(e)); }
    return null;
  }, [say]);

  useEffect(() => {
    bridge.onState(setState);
    bridge.onEvent((e) => {
      setEvents((all) => (e.seq <= (all.at(-1)?.seq ?? 0) ? [e] : [...all, e]).slice(-500));
      if (TELL[e.kind]) say(TELL[e.kind], sentence(e.text));
    });
    bridge.state().then(setState);
    bridge.settings().then(setPrefs);
  }, [say]);
  const running = state?.service === "running";
  useEffect(() => { if (running) bridge.ask({ cmd: "events" }).then((r) => setEvents(r.events ?? []), () => {}); }, [running]);

  const theme = prefs?.theme ?? "system";
  useEffect(() => {
    const night = matchMedia("(prefers-color-scheme: dark)");
    const paint = () => {
      const dark = theme === "dark" || theme === "system" && night.matches;
      document.documentElement.dataset.theme = dark ? "dark" : "light";
      bridge.setTheme(dark).catch(() => {});
    };
    paint();
    night.addEventListener("change", paint);
    return () => night.removeEventListener("change", paint);
  }, [theme]);

  const status = state?.status;
  const shell = useMemo<Shell | null>(() => state && status ? {
    state, status, say, ask,
    addApp: () => setDialog({ kind: "add" }),
    changeDefault: (guid, because) => setDialog({ kind: "default", guid, because }),
    async move(apps, route, temporary) {
      const r = await ask({ cmd: "switch", apps, route, ...(temporary && { temporary }) });
      if (!r) return;
      const moves = r.moves ?? [];
      for (const m of moves) if (m.error) say("fail", sentence(m.error.text));
      const went = moves.filter((m) => !m.error && !m.unchanged);
      if (!went.length) { if (moves.length && moves.every((m) => m.unchanged)) say("done", `${list(moves.map((m) => m.app))} ${moves.length === 1 ? "was" : "were"} there already.`); return; }
      const names = list(went.map((m) => m.app));
      const n = went.reduce((sum, m) => sum + (m.tcpClosed ?? 0) + (m.udpMoved ?? 0), 0);
      const until = temporary ? (went.length === 1 ? " until it closes" : " until they close") : "";
      say("done", (route === "block" ? `${names} ${went.length === 1 ? "is" : "are"} kept offline${until}.` : `${names} moved to ${routeLabel(route, status)}${until}.`) +
        (n && route !== "block" ? ` ${count(n, "connection")} ${n === 1 ? "reconnects" : "reconnect"} there.` : ""));
    },
  } : null, [state, status, say, ask]);

  if (!state || !prefs) return null;
  const power = async (on: boolean) => {
    setBusy(true);
    const r = await ask({ cmd: on ? "start" : "stop" });
    setBusy(false);
    if (r?.status?.problem) say("fail", sentence(r.status.problem));
    r?.notes?.forEach((n) => say("warn", n));
  };
  const alarm = status && !status.paused && (status.problem || (status.held && "The redirector is starting. Managed apps are blocked until it is ready, unless their rule allows the default network.") || (status.unseen && `Managed apps are blocked on ${status.unseen}, because the redirector does not see it. Apps whose rule allows the default network still work there.`));
  return (
    <div className="window">
      <nav aria-label="Screens">
        {PAGES.map((p) => <button key={p} type="button" aria-current={page === p ? "page" : undefined} onClick={() => setPage(p)}><NavIcon page={p} />{p}</button>)}
      </nav>
      <main>
        {!shell ? <NoService state={state} say={say} /> : (
          <ShellContext value={shell}>
            {alarm && <p className="banner alarm">{sentence(alarm)}</p>}
            {page === "Home" && <Home onPower={power} busy={busy} />}
            {page === "Apps" && <Apps />}
            {page === "Networks" && <Networks />}
            {page === "Settings" && <Settings prefs={prefs} setPrefs={setPrefs} events={events} />}
            {dialog?.kind === "add" && <AddDialog onClose={() => setDialog((d) => d?.kind === "add" ? null : d)} />}
            {dialog?.kind === "default" && <DefaultDialog first={dialog.guid} because={dialog.because} onClose={() => setDialog(null)} />}
          </ShellContext>
        )}
      </main>
      <div className="messages" role="status" popover="manual" ref={toasts}>
        {messages.map((m) => (
          <p key={m.id} className={m.tone}><span>{m.text}</span>
            <button type="button" aria-label="Dismiss" onClick={() => setMessages((all) => all.filter((x) => x.id !== m.id))}>
              <svg viewBox="0 0 12 12" aria-hidden><path d="m2 2 8 8M10 2l-8 8" /></svg></button></p>))}
      </div>
    </div>
  );
}

function NoService({ state, say }: { state: State; say(tone: Tone, text: string): void }) {
  const [busy, setBusy] = useState("");
  const run = async (what: string, done: string) => {
    setBusy(what);
    try { await bridge.elevate(what); say("done", done); } catch (e) { say("fail", reason(e)); }
    setBusy("");
  };
  const restore = (
    <button type="button" disabled={!!busy} onClick={() => run("restore", "Windows has its original network settings back.")}>Restore original network settings</button>
  );
  if (state.service === "missing") {
    return (
      <div className="no-service"><h1>Install the SplitLink service</h1>
        <p>It does the routing in the background, also while this window is closed. Windows asks for your permission once. Apps without a rule are never touched.</p>
        <div className="buttons"><button type="button" className="primary" disabled={!!busy} onClick={() => run("install", "The service is installed and running.")}>{busy ? "Installing…" : "Install service"}</button></div></div>
    );
  }
  if (state.service === "stopped") {
    return (
      <div className="no-service"><h1>The SplitLink service is not running</h1>
        <p>No app is routed until it runs. If it stopped by itself, Windows starts it again within a few seconds.</p>
        <div className="buttons"><button type="button" className="primary" disabled={!!busy} onClick={() => run("start", "The service is running.")}>{busy === "start" ? "Starting…" : "Start service"}</button>{restore}</div></div>
    );
  }
  return <div className="no-service"><h1>The SplitLink service gives no answer</h1><p>{sentence(state.error ?? "")} This window keeps trying.</p></div>;
}

function NavIcon({ page }: { page: Page }) {
  const d = {
    Home: "M2 5.500h16M2 14.500h16M10 3v14",
    Apps: "M3 3h5v5H3zM12 3h5v5h-5zM3 12h5v5H3zM12 12h5v5h-5z",
    Networks: "M2.500 8a11 11 0 0 1 15 0M5.500 11.500a6.500 6.500 0 0 1 9 0M10 15.500v.01",
    Settings: "M3 5h8M15 5h2M3 10h2M9 10h8M3 15h9M16 15h1M13 3v4M7 8v4M14 13v4",
  }[page];
  return <svg className="nav-icon" viewBox="0 0 20 20" aria-hidden><path d={d} /></svg>;
}

createRoot(document.getElementById("root")!).render(<Window />);
