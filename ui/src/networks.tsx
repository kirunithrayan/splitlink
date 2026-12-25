// Networks: names, addresses and the default.
import { useState } from "react";
import type { Network } from "./api";
import { count, inOrder, lineClass, routeOf, sameRoute } from "./model";
import { useShell } from "./parts";

const kinds: Record<string, string> = { wifi: "WiFi", ethernet: "Ethernet", ppp: "Dial-up or VPN", tunnel: "Tunnel", wwan: "Mobile broadband" };

export function Networks() {
  const { status, ask, say } = useShell();
  const chosen = status.default.chosen;
  const release = async () => {
    if (await ask({ cmd: "clearDefault" })) say("done", "Windows chooses the default network again, with its own settings.");
  };
  return (
    <div className="networks">
      <header className="page-head">
        <div><h1>Networks</h1>
          <p>{chosen ? `You chose ${chosen} as the default. SplitLink keeps it the default while routing is on.` : "Windows chooses the default network. Apps without a rule use it."}</p></div>
        {chosen && <button type="button" onClick={release}>Let Windows choose</button>}
      </header>
      {status.networks.length === 0 && <p className="empty">No network was found. Connect WiFi, a cable or your phone.</p>}
      <ul className="net-list">{inOrder(status.networks).map((n) => <Item key={n.guid} net={n} />)}</ul>
    </div>
  );
}

function Item({ net }: { net: Network }) {
  const { status, ask, say, changeDefault } = useShell();
  const [name, setName] = useState<string | null>(null);
  const apps = status.apps.filter((a) => sameRoute(routeOf(a), net.guid)).length;
  const save = async () => {
    const nickname = name?.trim() ?? "";
    setName(null);
    if (name === null || nickname === (net.nickname ?? "") || !net.nickname && nickname === net.name) return;
    const r = await ask({ cmd: "nameNetwork", network: net.guid, ...(nickname && { nickname }) });
    if (r) say("done", nickname ? `${net.adapter} is called ${nickname} now.` : `${net.adapter} has its own name again.`);
  };
  return (
    <li className={`${lineClass(net.guid, status)} ${net.connected ? "" : "down"}`}>
      <div className="net-name">
        {name === null ? <>
          <h2>{net.name}</h2><button type="button" className="quiet" onClick={() => setName(net.nickname ?? "")}>Rename</button>
        </> : (
          <form onSubmit={(e) => { e.preventDefault(); save(); }}>
            <input autoFocus aria-label={`Nickname for ${net.adapter}`} value={name} maxLength={40} placeholder={net.adapter}
              onChange={(e) => setName(e.target.value)} onBlur={save}
              onKeyDown={(e) => { if (e.key === "Escape") setName(null); }} />
            <small>Enter saves it. Leave it empty to use {net.adapter}.</small>
          </form>
        )}
      </div>
      <p className="net-facts">
        <span>{net.nickname ? net.adapter : kinds[net.type ?? ""] ?? net.type ?? ""}</span>
        <span>{net.connected ? net.ipv4 : "Not connected"}</span>
        <span>{apps ? count(apps, "app") : "No apps"}</span>
      </p>
      {net.default ? <span className="is-default">Default network</span>
        : net.connected && <button type="button" onClick={() => changeDefault(net.guid)}>Make default</button>}
    </li>
  );
}
