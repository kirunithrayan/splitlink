// Apps: every managed app in a list, and the dialog that adds one.
import { useEffect, useRef, useState } from "react";
import bridge from "bridge";
import type { App, Program, Protection } from "./api";
import { appState, count, defaultNetwork, inOrder, lineClass, list, routeLabel, routeOf, reason } from "./model";
import { AppIcon, Dialog, LineDot, RouteMenu, useMenu, useShell } from "./parts";
import { Lock } from "./home";

export function Apps() {
  const { status, addApp, ask, say, changeDefault } = useShell();
  const [find, setFind] = useState("");
  const [picked, setPicked] = useState<string[]>([]);
  const [leaving, setLeaving] = useState<string[] | null>(null);
  const [guard, setGuard] = useState<Protection | null>(null);
  const many = useMenu();
  useEffect(() => { ask({ cmd: "protected" }).then((r) => setGuard(r?.protection ?? null)); }, [status.apps.length]);

  const words = find.trim().toLowerCase();
  const shown = status.apps.filter((a) => (a.name + " " + a.program).toLowerCase().includes(words));
  const chosen = picked.filter((n) => status.apps.some((a) => a.name === n && !a.protected));
  const free = shown.filter((a) => !a.protected);
  const all = free.length > 0 && free.every((a) => chosen.includes(a.name));
  const def = defaultNetwork(status);

  const remove = async (names: string[]) => {
    setLeaving(null);
    const gone: string[] = [];
    for (const app of names) if (await ask({ cmd: "removeApp", app })) gone.push(app);
    setPicked([]);
    if (gone.length) say("done", `${list(gone)} ${gone.length === 1 ? "has" : "have"} no rule any more and ${gone.length === 1 ? "uses" : "use"} the default network.`);
  };

  return (
    <div className="apps">
      <header className="page-head">
        <div><h1>Apps</h1><p>Apps without a rule use {def?.name ?? "the default network"} and are not touched.</p></div>
        <button type="button" className="primary" onClick={addApp}>Add app</button>
      </header>

      {status.apps.length > 0 && (
        <div className="bar">
          <input type="search" placeholder="Search apps" aria-label="Search apps" value={find} onChange={(e) => setFind(e.target.value)} />
          {chosen.length > 0 && <>
            <span className="picked">{count(chosen.length, "app")} selected</span>
            <button type="button" popoverTarget={many.id} style={{ anchorName: many.anchor } as object}>Move to…</button>
            <button type="button" onClick={() => setLeaving(chosen)}>Remove</button>
            <RouteMenu id={many.id} anchor={many.anchor} apps={chosen} />
          </>}
        </div>
      )}

      {status.apps.length === 0 ? (
        <p className="empty">No app has a rule yet. Add one to choose its network. <button type="button" className="primary" onClick={addApp}>Add app</button></p>
      ) : shown.length === 0 ? <p className="empty">No app matches “{find}”.</p> : (
        <table>
          <thead><tr>
            <th className="tick"><input type="checkbox" aria-label="Select all" checked={all} disabled={!free.length}
              onChange={() => setPicked(all ? [] : free.map((a) => a.name))} /></th>
            <th>App</th><th>Network</th><th>If that network drops</th><th>Now</th><th><span className="hidden">More</span></th>
          </tr></thead>
          <tbody>
            {shown.map((a) => (
              <Row key={a.name} app={a} picked={chosen.includes(a.name)} onRemove={() => setLeaving([a.name])}
                onPick={() => setPicked(chosen.includes(a.name) ? chosen.filter((n) => n !== a.name) : [...chosen, a.name])} />
            ))}
          </tbody>
        </table>
      )}

      {guard && guard.running.length > 0 && (
        <p className="banner"><Lock /><span>Running now and protected: {list(guard.running)}. SplitLink leaves protected programs alone; they use {def?.name ?? "the default network"}.</span>
          <button type="button" onClick={() => changeDefault()}>Change default network</button></p>
      )}

      {leaving && (
        <Dialog title={`Remove ${leaving.length === 1 ? leaving[0] : count(leaving.length, "app")}?`} onClose={() => setLeaving(null)}>
          <p>{leaving.length === 1 ? "It uses" : "They use"} the default network afterwards. {interrupts(status.apps.filter((a) => !leaving.includes(a.name) && !a.protected))}</p>
          <div className="buttons"><button type="button" onClick={() => setLeaving(null)}>Keep</button>
            <button type="button" className="primary" onClick={() => remove(leaving)}>Remove</button></div>
        </Dialog>
      )}
    </div>
  );
}

/** Adding or removing an app restarts the redirector. */
const interrupts = (others: App[]) => others.length === 0 ? ""
  : `This interrupts ${others.length === 1 ? others[0].name : "your other managed apps"} for about 3 seconds.`;

function Row({ app, picked, onPick, onRemove }: { app: App; picked: boolean; onPick(): void; onRemove(): void }) {
  const { state, status, ask, say, changeDefault } = useShell();
  const route = useMenu();
  const more = useMenu();
  const { text, mood } = appState(app, state);
  const now = routeOf(app);
  const close = () => (document.getElementById(more.id) as HTMLElement).hidePopover();
  const protect = async () => {
    close();
    if (await ask({ cmd: "protect", program: app.program })) say("done", `${app.name} is protected now. SplitLink leaves it alone, and it uses the default network.`);
  };
  const drop = async (onDrop: string) => {
    if (await ask({ cmd: "onDrop", app: app.name, onDrop })) {
      say("done", onDrop === "fallback" ? `${app.name} uses the default network whenever its own drops.` : `${app.name} is blocked whenever its network drops.`);
    }
  };
  return (
    <tr className={picked ? "picked" : ""}>
      <td className="tick"><input type="checkbox" aria-label={`Select ${app.name}`} checked={picked} disabled={!!app.protected} onChange={onPick} /></td>
      <td><div className="who"><AppIcon app={app} /><div><b>{app.name}</b><small title={app.program}>{app.program.split("\\").at(-1)}</small></div></div></td>
      {app.protected ? (
        <td colSpan={3}><span className="badge" title={app.protected}><Lock /> Protected</span>
          <button type="button" className="quiet" onClick={() => changeDefault(undefined, `${app.name} is protected, so SplitLink never redirects it. It follows the default network.`)}>Change default network</button></td>
      ) : <>
        <td>
          <button type="button" className={`route ${lineClass(now, status)}`} popoverTarget={route.id} style={{ anchorName: route.anchor } as object}
            aria-label={`${app.name} uses ${routeLabel(now, status)}. Change`}>
            <LineDot route={now} />{routeLabel(now, status)}</button>
          {app.temporary && <small className="note">until it closes, then {routeLabel(app.route, status)}</small>}
          <RouteMenu id={route.id} anchor={route.anchor} apps={[app.name]} current={now} temporary={!!app.temporary} />
        </td>
        <td>{now === "default" || now === "block" ? <span className="na">Does not apply</span> : (
          <select aria-label={`If the network of ${app.name} drops`} value={app.onDrop} onChange={(e) => drop(e.target.value)}>
            <option value="block">Block it until it returns</option>
            <option value="fallback">Use the default network</option>
          </select>)}</td>
      </>}
      {!app.protected && <td className={`now ${mood}`}>{text}
        {mood === "warn" && app.notFound && <small className="note">If it moved, add it again</small>}</td>}
      <td className="more">
        <button type="button" className="dots" aria-label={`More for ${app.name}`} popoverTarget={more.id} style={{ anchorName: more.anchor } as object}>
          <svg viewBox="0 0 16 16" aria-hidden><circle cx="3" cy="8" r="1.500" /><circle cx="8" cy="8" r="1.500" /><circle cx="13" cy="8" r="1.500" /></svg></button>
        <div id={more.id} popover="auto" className="menu end" style={{ positionAnchor: more.anchor } as object}>
          {!app.protected && <button type="button" onClick={protect}>Mark as protected</button>}
          <button type="button" onClick={() => { close(); onRemove(); }}>Remove</button>
        </div>
      </td>
    </tr>
  );
}

export function AddDialog({ onClose }: { onClose(): void }) {
  const { status, ask, say, changeDefault } = useShell();
  const [programs, setPrograms] = useState<Program[] | null>(null);
  const [find, setFind] = useState("");
  const [chosen, setChosen] = useState<Program | null>(null);
  const [name, setName] = useState("");
  const [route, setRoute] = useState("");
  const [busy, setBusy] = useState(false);
  const form = useRef<HTMLFormElement>(null);
  useEffect(() => { bridge.programs().then(setPrograms, () => setPrograms([])); }, []);

  const nets = inOrder(status.networks);
  const named = (n: string) => status.apps.find((a) => a.name.toLowerCase() === n.trim().toLowerCase());
  const choose = (p: Program) => {
    setChosen(p);
    // Two programs can call themselves the same. If the first one is gone,
    // this is probably the same app, and takes over its rule.
    const free = (n: string) => !named(n) || named(n)!.notFound;
    const file = p.path.split("\\").at(-1)!.replace(/\.exe$/i, "");
    const name = free(p.name) ? p.name : free(file) ? file : `${p.name} ${status.apps.length + 1}`;
    setName(named(name)?.name ?? name);
    setRoute(named(name)?.route ?? nets.find((n) => n.connected && !n.default)?.guid ?? "default");
    setTimeout(() => form.current?.querySelector("select")?.focus());
  };
  const browse = async () => {
    try { const p = await bridge.browse(); if (p) choose(p); } catch (e) { say("fail", reason(e)); }
  };
  const add = async () => {
    setBusy(true);
    const r = await ask({ cmd: "addApp", app: name.trim(), program: chosen!.path, route });
    setBusy(false);
    if (!r) return;
    say("done", `${r.app!.name} has a rule now: ${routeLabel(r.app!.route, status)}.`);
    onClose();
  };
  const words = find.trim().toLowerCase();
  const shown = programs?.filter((p) => (p.name + " " + p.path).toLowerCase().includes(words));

  if (chosen) {
    const why = chosen.protected;
    const web = programs?.find((p) => /\\msedgewebview2\.exe$/i.test(p.path))?.rule;
    const lost = named(name)?.notFound && named(name);
    return (
      <Dialog title={`Add ${chosen.name}`} onClose={onClose}>
        {why ? <>
          <p><Lock /> {chosen.name} is protected: {why}. SplitLink never redirects it, because its anti-cheat could take that for cheating. It always uses the default network.</p>
          <div className="buttons"><button type="button" onClick={() => setChosen(null)}>Back</button>
            <button type="button" className="primary" onClick={() => { onClose(); changeDefault(undefined, `${chosen.name} follows the default network.`); }}>Change default network</button></div>
        </> : chosen.rule ? <>
          <p>{chosen.rule} already has a rule for this program.</p>
          <div className="buttons"><button type="button" onClick={() => setChosen(null)}>Back</button></div>
        </> : (
          <form ref={form} onSubmit={(e) => { e.preventDefault(); add(); }}>
            <p className="path">{chosen.path}</p>
            <label className="field">Name<input value={name} maxLength={60} onChange={(e) => setName(e.target.value)} required /></label>
            <label className="field">Network
              <select value={route} onChange={(e) => setRoute(e.target.value)}>
                {nets.map((n) => <option key={n.guid} value={n.guid}>{n.name}{n.connected ? "" : " (not connected)"}</option>)}
                <option value="default">{routeLabel("default", status)}</option>
                <option value="block">Block</option>
              </select></label>
            {lost && <p>{lost.name} has a rule already, but its program is gone. This one takes its place.</p>}
            {chosen.anyVersion && <p className="hint">Updates put this program in a new folder. The rule covers every version.</p>}
            {chosen.webView && <p className="hint">Some of what {chosen.name} loads comes through Microsoft Edge WebView2, a program that several apps share. {web
              ? `The rule of ${web} covers that part.` : "This rule does not move that part. A rule for WebView2 does, for every app that uses it."}</p>}
            <p className="hint">{interrupts(status.apps.filter((a) => !a.protected))} No anti-cheat was found near this program, but detection isn’t perfect. If it is a game with one, mark it as protected instead.</p>
            <div className="buttons"><button type="button" onClick={() => setChosen(null)}>Back</button>
              <button className="primary" disabled={busy || !name.trim()}>{busy ? "Adding…" : "Add app"}</button></div>
          </form>
        )}
      </Dialog>
    );
  }
  return (
    <Dialog title="Add an app" onClose={onClose} wide>
      <div className="bar">
        <input type="search" autoFocus placeholder="Search running apps" aria-label="Search running apps" value={find} onChange={(e) => setFind(e.target.value)} />
        <button type="button" onClick={browse}>Browse for .exe…</button>
      </div>
      <div className="program-list">
        {!shown ? <p className="empty">Looking at what is running…</p>
          : shown.length === 0 ? <p className="empty">{find ? `Nothing running matches “${find}”.` : "Nothing was found."} Start the app, or browse for its .exe file.</p>
          : shown.map((p) => {
            return (
              <button key={p.path} type="button" disabled={!!p.rule} onClick={() => choose(p)} title={p.path}>
                <AppIcon app={{ name: p.name, program: p.path }} />
                <span><b>{p.name}</b><small>{p.path}</small></span>
                {p.protected ? <span className="badge"><Lock /> Protected</span> : p.rule ? <small>has a rule</small> : null}
              </button>
            );
          })}
      </div>
    </Dialog>
  );
}
