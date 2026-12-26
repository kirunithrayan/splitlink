// Settings, the protected list and the log.
import { useEffect, useState } from "react";
import bridge from "bridge";
import type { Event, Protection, RulesText, Settings as Prefs } from "./api";
import { count, list, sentence, reason } from "./model";
import { Dialog, Switch, useShell } from "./parts";

export function Settings({ prefs, setPrefs, events }: { prefs: Prefs; setPrefs(p: Prefs): void; events: Event[] }) {
  const { status, ask, say } = useShell();
  const [log, setLog] = useState(false);
  const [asking, setAsking] = useState(false);
  const [rules, setRules] = useState<RulesText | null>(null);

  const save = async (change: Partial<Prefs>) => {
    try { setPrefs(await bridge.setSettings({ ...prefs, ...change })); } catch (e) { say("fail", reason(e)); }
  };
  const restore = async () => {
    setAsking(false);
    if (await ask({ cmd: "stop" }) && await ask({ cmd: "clearDefault" })) {
      say("done", "Routing is off and Windows has its original network settings back. Your rules are kept.");
    }
  };
  const exportRules = async () => {
    try { const path = await bridge.exportRules(); if (path) say("done", `Your rules are saved in ${path}`); } catch (e) { say("fail", reason(e)); }
  };
  const importRules = async () => {
    try { setRules(await bridge.openRules()); } catch (e) { say("fail", reason(e)); }
  };

  return (
    <div className="settings">
      <header className="page-head"><div><h1>Settings</h1></div></header>
      <section>
        <h2>This app</h2>
        <Setting name="Start with Windows" about="Opens in the tray. Routing starts with Windows either way.">
          <Switch label="Start with Windows" on={prefs.startWithWindows} onChange={(startWithWindows) => save({ startWithWindows })} /></Setting>
        <Setting name="Keep in the tray when closed" about="Closing the window leaves the tray icon there.">
          <Switch label="Keep in the tray when closed" on={prefs.closeToTray} onChange={(closeToTray) => save({ closeToTray })} /></Setting>
        <Setting name="Notifications" about="When a network drops or returns, a rule blocks an app, an app does not reconnect, or a rule’s program is gone.">
          <Switch label="Notifications" on={prefs.notifications} onChange={(notifications) => save({ notifications })} /></Setting>
        <Setting name="Theme">
          <select aria-label="Theme" value={prefs.theme} onChange={(e) => save({ theme: e.target.value })}>
            <option value="system">Same as Windows</option><option value="light">Light</option><option value="dark">Dark</option>
          </select></Setting>
      </section>

      <ProtectedPrograms />

      <section>
        <h2>Rules</h2>
        <Setting name="Move rules to another PC" about="Networks are saved by name, so rules find the network with the same name there.">
          <button type="button" onClick={exportRules}>Export…</button><button type="button" onClick={importRules}>Import…</button></Setting>
        {status.rulesMistake && <p className="caution">The rules file has a mistake, so the last good rules stay in use: {status.rulesMistake}</p>}
      </section>

      <section>
        <h2>Network settings</h2>
        <Setting name="Restore original network settings" about="Turns routing off and gives Windows back the settings it had before SplitLink.">
          <button type="button" onClick={() => setAsking(true)}>Restore…</button></Setting>
        <Setting name="Log" about="What SplitLink did, and which connections it refused.">
          <button type="button" onClick={() => bridge.openLogFolder().catch((e) => say("fail", reason(e)))}>Open folder</button>
          <button type="button" aria-expanded={log} onClick={() => setLog(!log)}>{log ? "Hide log" : "Show log"}</button></Setting>
        {log && <Log events={events} />}
      </section>
      <p className="about">SplitLink {status.version}</p>

      {asking && (
        <Dialog title="Restore original network settings?" onClose={() => setAsking(false)}>
          <p>Routing turns off, and every app uses Windows’ own settings, including the default network Windows prefers. Your rules are kept, and you can turn routing on again at any time.</p>
          <div className="buttons"><button type="button" onClick={() => setAsking(false)}>Cancel</button>
            <button type="button" className="primary" onClick={restore}>Restore</button></div>
        </Dialog>
      )}
      {rules && <ImportDialog file={rules} onClose={() => setRules(null)} />}
    </div>
  );
}

function Setting({ name, about, children }: { name: string; about?: string; children: React.ReactNode }) {
  return <div className="setting"><div><b>{name}</b>{about && <p>{about}</p>}</div><div className="controls">{children}</div></div>;
}

function ProtectedPrograms() {
  const { ask, say, status } = useShell();
  const [p, setP] = useState<Protection | null>(null);
  const load = () => ask({ cmd: "protected" }).then((r) => setP(r?.protection ?? null));
  useEffect(() => { load(); }, []);
  const change = async (cmd: string, program: string, done: string) => {
    const r = await ask({ cmd, program });
    if (r) say(r.affected?.length ? "warn" : "done", done + (r.affected?.length ? ` The rule of ${list(r.affected)} is not used any more.` : ""));
    load();
  };
  const add = async () => {
    try {
      const f = await bridge.browse();
      if (f) change("protect", f.path, `${f.name} is protected now.`);
    } catch (e) { say("fail", reason(e)); }
  };
  const off = (x: string) => p!.removed.some((r) => r.toLowerCase() === x.toLowerCase());
  return (
    <section>
      <h2>Protected programs</h2>
      <Setting name="Games with an anti-cheat" about="SplitLink never redirects these. It knows many games and looks for anti-cheat files next to every program, but detection isn’t perfect. If a game of yours is missing, add it here.">
        <button type="button" onClick={add}>Protect a program…</button></Setting>
      {p && <>
        {p.added.length > 0 && <ul className="protected-list">{p.added.map((x) => (
          <li key={x}><span>{x}</span><button type="button" className="quiet" onClick={() => change("unprotect", x, `${x} is not on your list any more.`)}>Remove</button></li>))}</ul>}
        <details><summary>{count(p.shipped.length - p.removed.length, "game")} on SplitLink’s own list</summary>
          <ul className="protected-list">{p.shipped.map((x) => (
            <li key={x} className={off(x) ? "off" : ""}><span>{x}</span>{off(x)
              ? <button type="button" className="quiet" onClick={() => change("protect", x, `${x} is protected again.`)}>Protect again</button>
              : <button type="button" className="quiet" onClick={() => change("unprotect", x, `${x} is off the list. It stays protected if an anti-cheat is found next to it.`)}>Take off</button>}</li>))}</ul>
          <p className="hint">Also looks for {list(p.antiCheats)}.</p></details>
      </>}
      {status.apps.some((a) => a.protected) && <p className="hint">Protected right now: {list(status.apps.filter((a) => a.protected).map((a) => a.name))}.</p>}
    </section>
  );
}

function Log({ events }: { events: Event[] }) {
  const [refused, setRefused] = useState(false);
  const shown = events.filter((e) => refused || e.kind !== "connection").slice(-300).reverse();
  return (
    <div className="log">
      <label className="check"><input type="checkbox" checked={refused} onChange={(e) => setRefused(e.target.checked)} />Show refused connections</label>
      {shown.length === 0 ? <p className="empty">Nothing has happened since the service started.</p> : (
        <ol>{shown.map((e) => (
          <li key={e.seq} className={e.kind}><time dateTime={e.time}>{new Date(e.time).toLocaleTimeString()}</time><span>{sentence(e.text)}</span></li>))}</ol>)}
    </div>
  );
}

function ImportDialog({ file, onClose }: { file: RulesText; onClose(): void }) {
  const { status, ask, say } = useShell();
  const [names, setNames] = useState<Record<string, string>>({});
  const [replace, setReplace] = useState(false);
  let apps: { name: string; network: string }[] | null = null;
  try { apps = JSON.parse(file.text).apps; } catch { /* the service says what is wrong */ }
  const here = status.networks.flatMap((n) => [n.name.toLowerCase(), n.adapter.toLowerCase()]);
  const unknown = [...new Set((Array.isArray(apps) ? apps : []).map((a) => String(a.network)))]
    .filter((n) => n !== "default" && n !== "block" && !here.includes(n.toLowerCase()));
  const go = async () => {
    const networks = Object.fromEntries(unknown.map((n) => [n, names[n] ?? "default"]));
    const r = await ask({ cmd: "import", rules: file.text, ...(unknown.length && { networks }), ...(replace && { replace }) });
    if (!r) return;
    const i = r.imported ?? {};
    const refused = Object.keys(i.refused ?? {});
    const parts = [
      i.added?.length && `Added ${list(i.added)}.`, i.changed?.length && `Changed ${list(i.changed)}.`, i.removed?.length && `Removed ${list(i.removed)}.`,
      refused.length && `${list(refused)} ${refused.length === 1 ? "is" : "are"} protected here, so ${refused.length === 1 ? "its rule was" : "their rules were"} left out.`,
      r.unchanged && "You had these rules already.", ...(r.notes ?? []),
    ].filter(Boolean);
    say(refused.length ? "warn" : "done", parts.join(" "));
    onClose();
  };
  return (
    <Dialog title="Import rules" onClose={onClose}>
      <p>{file.name} has {count(apps?.length ?? 0, "rule")}{apps?.length ? `: ${list(apps.map((a) => a.name))}` : ""}.</p>
      {unknown.map((n) => (
        <label key={n} className="field">This PC has no network called {n}. Use instead:
          <select value={names[n] ?? "default"} onChange={(e) => setNames({ ...names, [n]: e.target.value })}>
            <option value="default">Default network</option>
            {status.networks.map((x) => <option key={x.guid} value={x.guid}>{x.name}</option>)}
            <option value="block">Block</option>
          </select></label>))}
      <label className="check"><input type="checkbox" checked={replace} onChange={(e) => setReplace(e.target.checked)} />Remove my apps that are not in the file</label>
      <div className="buttons"><button type="button" onClick={onClose}>Cancel</button><button type="button" className="primary" onClick={go}>Import</button></div>
    </Dialog>
  );
}
