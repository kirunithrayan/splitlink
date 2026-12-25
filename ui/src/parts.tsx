// Pieces that several screens use.
import { createContext, useContext, useEffect, useId, useRef, useState, type KeyboardEvent, type ReactNode } from "react";
import bridge from "bridge";
import type { App, Request, Response, State, Status } from "./api";
import { inOrder, lineClass, list, sameRoute } from "./model";

export type Tone = "done" | "warn" | "fail";

/** What every screen can do. */
export interface Shell {
  state: State;
  status: Status;
  say(tone: Tone, text: string): void;
  /** Sends a command. A refusal is shown, and then the answer is null. */
  ask(q: Request): Promise<Response | null>;
  move(apps: string[], route: string, temporary: boolean): Promise<void>;
  /** Opens the question about another default network. */
  changeDefault(guid?: string, because?: string): void;
  addApp(): void;
}

export const ShellContext = createContext<Shell>(null!);
export const useShell = () => useContext(ShellContext);

const iconCache = new Map<string, string>();

export function AppIcon({ app }: { app: Pick<App, "name" | "program" | "foundAt"> }) {
  const [url, setUrl] = useState(iconCache.get(app.program) ?? "");
  useEffect(() => {
    if (iconCache.has(app.program)) return setUrl(iconCache.get(app.program)!);
    let here = true;
    bridge.icon(app.program, app.foundAt ?? []).then((u) => {
      if (u) iconCache.set(app.program, u);
      if (here) setUrl(u);
    }, () => {});
    return () => { here = false; };
  }, [app.program, app.foundAt?.length]);
  return url
    ? <img className="app-icon" src={url} alt="" draggable={false} />
    : <span className="app-icon letter" aria-hidden>{app.name.charAt(0).toUpperCase()}</span>;
}

export function Switch({ on, label, onChange, big, disabled }: { on: boolean; label: string; onChange(on: boolean): void; big?: boolean; disabled?: boolean }) {
  return (
    <button type="button" role="switch" aria-checked={on} aria-label={label} disabled={disabled}
      className={big ? "switch big" : "switch"} onClick={() => onChange(!on)}><span /></button>
  );
}

export const LineDot = ({ route }: { route: string }) => {
  const { status } = useShell();
  return <span className={`dot ${lineClass(route, status)}`} aria-hidden />;
};

/** The list of places an app can go. It opens next to the button with the
 *  given id, which must have popoverTarget={id}. */
export function RouteMenu({ id, anchor, apps, current, temporary }: { id: string; anchor: string; apps: string[]; current?: string; temporary?: boolean }) {
  const { status, move, changeDefault } = useShell();
  const [untilClosed, setUntilClosed] = useState(!!temporary);
  const ref = useRef<HTMLDivElement>(null);
  const def = status.networks.find((n) => n.default);
  const places = [
    ...inOrder(status.networks).map((n) => ({ route: n.guid, name: n.name, note: n.connected ? "" : "not connected", off: !n.connected })),
    { route: "default", name: "Default network", note: def ? `now ${def.name}` : "", off: false },
    { route: "block", name: "Block", note: "keep offline", off: false },
  ];
  const keys = (e: KeyboardEvent) => {
    if (e.key !== "ArrowDown" && e.key !== "ArrowUp") return;
    e.preventDefault();
    const all = [...ref.current!.querySelectorAll<HTMLElement>("button, input")];
    const at = all.indexOf(document.activeElement as HTMLElement);
    all[(at + (e.key === "ArrowDown" ? 1 : -1) + all.length) % all.length].focus();
  };
  const who = apps.length === 1 ? apps[0] : `${apps.length} apps`;
  return (
    <div id={id} ref={ref} popover="auto" className="menu" style={{ positionAnchor: anchor } as object} onKeyDown={keys}
      onToggle={(e) => {
        if (e.newState !== "open") return;
        setUntilClosed(!!temporary);
        (ref.current!.querySelector<HTMLElement>("[aria-checked=true]") ?? ref.current!.querySelector("button"))?.focus();
      }}>
      <p className="menu-title">Move {who} to</p>
      <div role="menu" aria-label={`Move ${who} to`}>
        {places.map((p) => (
          <button key={p.route} type="button" role="menuitemradio" aria-checked={!!current && sameRoute(current, p.route)}
            className={p.off ? "off" : ""}
            onClick={() => { ref.current!.hidePopover(); move(apps, p.route, untilClosed); }}>
            <LineDot route={p.route} /><span>{p.name}</span><small>{p.note}</small>
          </button>
        ))}
      </div>
      <label className="check"><input type="checkbox" checked={untilClosed} disabled={status.paused} onChange={(e) => setUntilClosed(e.target.checked)} />
        Only until {apps.length === 1 ? apps[0] + " closes" : "they close"}</label>
      <button type="button" className="quiet" onClick={() => { ref.current!.hidePopover(); changeDefault(); }}>Change the default network</button>
    </div>
  );
}

/** Names an anchor and its menu. */
export function useMenu() {
  const id = "m" + useId().replace(/[^a-zA-Z0-9]/g, "");
  return { id, anchor: "--" + id };
}

export function Dialog({ title, onClose, children, wide }: { title: string; onClose(): void; children: ReactNode; wide?: boolean }) {
  const ref = useRef<HTMLDialogElement>(null);
  const id = useId();
  useEffect(() => { ref.current!.showModal(); }, []);
  return (
    <dialog ref={ref} aria-labelledby={id} className={wide ? "wide" : ""} onClose={onClose}
      onMouseDown={(e) => { if (e.target === ref.current) ref.current!.close(); }}>
      <div className="dialog-body"><h2 id={id}>{title}</h2>{children}</div>
    </dialog>
  );
}

export function DefaultDialog({ first, because, onClose }: { first?: string; because?: string; onClose(): void }) {
  const { status, ask, say } = useShell();
  const others = status.networks.filter((n) => n.connected && !n.default);
  const [guid, setGuid] = useState(first ?? others[0]?.guid);
  const [games, setGames] = useState<string[]>([]);
  const [busy, setBusy] = useState(false);
  useEffect(() => { ask({ cmd: "protected" }).then((r) => setGames(r?.protection?.running ?? [])); }, []);
  const now = status.networks.find((n) => n.default);
  if (others.length === 0) {
    return (
      <Dialog title="No other network is connected" onClose={onClose}>
        <p>{now ? `${now.name} is the only connected network, so it stays the default.` : "Connect a network first."} Connect another one, for example by plugging in your phone, and try again.</p>
        <form method="dialog" className="buttons"><button className="primary">Close</button></form>
      </Dialog>
    );
  }
  const go = async () => {
    setBusy(true);
    const r = await ask({ cmd: "setDefault", network: guid });
    if (r) say(r.notes?.length ? "warn" : "done", [`${r.network?.name} is the default network now.`, ...(r.notes ?? [])].join(" "));
    onClose();
  };
  return (
    <Dialog title="Change the default network" onClose={onClose}>
      {because && <p>{because}</p>}
      <p>Every app without a rule moves with it, and their connections drop for a moment.</p>
      <p className="caution">{games.length
        ? `Running now and protected: ${list(games)}. A running match may be disconnected.`
        : "If a game is running, its match may be disconnected."}</p>
      <fieldset className="choices">
        <legend className="hidden">New default network</legend>
        {others.map((n) => (
          <label key={n.guid}><input type="radio" name="net" checked={guid === n.guid} onChange={() => setGuid(n.guid)} />
            <LineDot route={n.guid} />{n.name}</label>
        ))}
      </fieldset>
      <div className="buttons">
        <button type="button" onClick={onClose}>Keep {now?.name ?? "it"}</button>
        <button type="button" className="primary" disabled={busy || !guid} onClick={go}>Change default network</button>
      </div>
    </Dialog>
  );
}
