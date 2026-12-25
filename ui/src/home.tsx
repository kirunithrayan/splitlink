// Home: the line map. A network is a line and an app is a stop on it;
// dragging a stop to another line moves the app.
import { useRef, useState, type PointerEvent, type ReactNode } from "react";
import type { App, Live, Network } from "./api";
import { appState, count, defaultNetwork, inOrder, lineClass, routeOf, sameRoute, speed } from "./model";
import { AppIcon, RouteMenu, Switch, useMenu, useShell } from "./parts";

interface Drag { app: App; x: number; y: number; over: string }

export function Home({ onPower, busy }: { onPower(on: boolean): void; busy: boolean }) {
  const { status, state, move, addApp } = useShell();
  const [drag, setDrag] = useState<Drag | null>(null);
  const on = !status.paused;
  const def = defaultNetwork(status);
  const placed = (route: string) => status.apps.filter((a) => sameRoute(routeOf(a), route));
  const shown = inOrder(status.networks).filter((n) => n.connected || placed(n.guid).length > 0);
  const drop = (d: Drag) => {
    setDrag(null);
    if (d.over && !sameRoute(d.over, routeOf(d.app))) move([d.app.name], d.over, false);
  };
  const stop = (a: App) => <Stop key={a.name} app={a} drag={drag} setDrag={setDrag} onDrop={drop} />;
  const rules = status.apps.filter((a) => !a.protected).length;

  return (
    <div className={`home ${on ? "" : "paused"} ${drag ? "dragging" : ""}`}>
      <header className="page-head">
        <div>
          <h1>{on ? "Routing is on" : "Routing is off"}</h1>
          <p>{!on ? "Every app uses Windows’ own network settings. Your rules are kept."
            : rules === 0 ? `No app has a rule yet. Everything uses ${def?.name ?? "the default network"}.`
            : `${count(rules, "app has a rule", "apps have a rule")}. Everything else uses ${def?.name ?? "the default network"}.`}</p>
        </div>
        <Switch big on={on} disabled={busy} label="Routing" onChange={onPower} />
      </header>
      {status.default.waiting && on && (
        <p className="banner">{status.default.chosen} is your default network but is not connected. It takes over again as soon as it is.</p>
      )}

      <div className="map">
        {shown.map((n) => (
          <Line key={n.guid} route={n.guid} net={n} live={state.live[n.guid]} drag={drag}>
            {placed(n.guid).map(stop)}
            {n.default && placed("default").map(stop)}
            {n.default && <Terminus />}
          </Line>
        ))}
        {!def && (
          <Line route="default" title="No default network" drag={drag}>{placed("default").map(stop)}<Terminus /></Line>
        )}
        <Line route="block" title="Blocked" drag={drag}>
          {placed("block").map(stop)}
          {placed("block").length === 0 && <span className="line-hint">Drop an app here to keep it offline</span>}
        </Line>
      </div>
      {status.apps.length === 0 && (
        <p className="empty">Add an app to give it a line of its own.
          <button type="button" className="primary" onClick={addApp}>Add app</button></p>
      )}

      {drag && (
        <div className="ghost" style={{ transform: `translate(${drag.x}px, ${drag.y}px)` }}><AppIcon app={drag.app} /></div>
      )}
    </div>
  );
}

function Line({ route, net, title, live, drag, children }: { route: string; net?: Network; title?: string; live?: Live; drag: Drag | null; children: ReactNode }) {
  const { status } = useShell();
  const down = net && !net.connected;
  const target = drag && drag.over === route && !sameRoute(routeOf(drag.app), route);
  return (
    <section data-route={route} aria-label={net?.name ?? title}
      className={`line ${lineClass(route, status)} ${down ? "down" : ""} ${target ? "target" : ""}`}>
      <div className="line-head">
        <h2>{net?.name ?? title}</h2>
        <span className="line-note">{target ? `Move ${drag.app.name} here` : down ? "Not connected" : net?.default ? "Default network" : ""}</span>
        {net?.connected && <Figures live={live} />}
      </div>
      <div className="track"><div className="stops">{children}</div></div>
    </section>
  );
}

function Figures({ live }: { live?: Live }) {
  const few = !live || live.pings < 3;
  const silent = !few && live.loss === 100;
  return (
    <dl className="figures">
      <div><dt>Down</dt><dd>{live ? speed(live.down) : "–"}</dd></div>
      <div><dt>Up</dt><dd>{live ? speed(live.up) : "–"}</dd></div>
      <div title={silent ? "Nothing answers a ping here. Some networks block pings." : "Round trip to 1.1.1.1"}>
        <dt>Ping</dt><dd>{few ? "–" : silent ? "no reply" : live.ping ? `${Math.round(live.ping)} ms` : "–"}</dd></div>
      <div className={!few && live.loss >= 5 ? "bad" : ""} title={live ? `Of the last ${live.pings} pings` : ""}>
        <dt>Lost</dt><dd>{few ? "–" : `${live.loss} %`}</dd></div>
    </dl>
  );
}

const Terminus = () => <span className="stop terminus"><span className="mark" aria-hidden /><b>Everything else</b></span>;

function Stop({ app, drag, setDrag, onDrop }: { app: App; drag: Drag | null; setDrag(d: Drag | null): void; onDrop(d: Drag): void }) {
  const { state, changeDefault } = useShell();
  const { id, anchor } = useMenu();
  const from = useRef<{ x: number; y: number; moved: boolean } | null>(null);
  const { text, mood } = appState(app, state);
  const mine = drag?.app.name === app.name;

  const point = (e: PointerEvent): Drag => {
    const at = document.elementFromPoint(e.clientX, e.clientY)?.closest<HTMLElement>("[data-route]");
    return { app, x: e.clientX, y: e.clientY, over: at?.dataset.route ?? "" };
  };
  const label = <><b>{app.name}</b><small className={mood}>{app.temporary ? `${text}, until it closes` : text}</small></>;

  if (app.protected) {
    return (
      <button type="button" className="stop protected" title={app.protected}
        onClick={() => changeDefault(undefined, `${app.name} is protected, so SplitLink never redirects it. It follows the default network.`)}>
        <span className="mark"><AppIcon app={app} /><Lock /></span>{label}
      </button>
    );
  }
  return (
    <>
      <button type="button" popoverTarget={id} style={{ anchorName: anchor } as object}
        className={`stop ${mine ? "lifted" : ""} ${app.temporary ? "temporary" : ""}`}
        aria-label={`${app.name}: ${text}. Choose another network`}
        onPointerDown={(e) => {
          if (e.button !== 0) return;
          from.current = { x: e.clientX, y: e.clientY, moved: false };
          e.currentTarget.setPointerCapture(e.pointerId); // a quick flick leaves the stop at once
        }}
        onPointerMove={(e) => {
          const f = from.current;
          if (!f) return;
          if (!f.moved && Math.hypot(e.clientX - f.x, e.clientY - f.y) < 6) return;
          f.moved = true;
          setDrag(point(e));
        }}
        onPointerUp={(e) => { if (from.current?.moved) onDrop(point(e)); else from.current = null; }}
        onPointerCancel={() => { from.current = null; setDrag(null); }}
        onKeyDown={(e) => { if (e.key === "Escape" && drag) { from.current = null; setDrag(null); } }}
        onClickCapture={(e) => { if (from.current?.moved) { e.preventDefault(); e.stopPropagation(); } from.current = null; }}>
        <span className="mark"><AppIcon app={app} /></span>{label}
      </button>
      <RouteMenu id={id} anchor={anchor} apps={[app.name]} current={routeOf(app)} temporary={!!app.temporary} />
    </>
  );
}

export const Lock = () => (
  <svg className="lock" viewBox="0 0 16 16" aria-hidden><path d="M8 1a3.5 3.5 0 0 0-3.500 3.500V7H4a1 1 0 0 0-1 1v6a1 1 0 0 0 1 1h8a1 1 0 0 0 1-1V8a1 1 0 0 0-1-1h-.5V4.500A3.500 3.500 0 0 0 8 1Zm0 1.600c1.050 0 1.900.85 1.900 1.900V7H6.100V4.500c0-1.050.85-1.900 1.900-1.900Z" /></svg>
);
