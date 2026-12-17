import { useEffect, useRef, useState } from "react";
import QRCode from "qrcode";
import { Terminal } from "@xterm/xterm";
import { FitAddon } from "@xterm/addon-fit";
import "@xterm/xterm/css/xterm.css";
import { api, type HostOverview, type HostTicket, type PtyOutputEvent } from "../api/tauri";

interface MirrorTab {
  sessionId: string;
  profile: string;
  readOnly: boolean;
  term: Terminal;
  fit: FitAddon;
}

function encodeBase64Utf8(str: string): string {
  const bytes = new TextEncoder().encode(str);
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}

function decodeBase64Bytes(b64: string): Uint8Array {
  const bin = atob(b64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return bytes;
}

export function HostPanel() {
  const [overview, setOverview] = useState<HostOverview | null>(null);
  const [ticket, setTicket] = useState<HostTicket | null>(null);
  const [qrUrl, setQrUrl] = useState<string | null>(null);
  const [role, setRole] = useState("terminal");
  const [password, setPassword] = useState("");
  const [hostBusy, setHostBusy] = useState(false);
  const [vddStatus, setVddStatus] = useState<{ available: boolean; driver_name: string | null } | null>(null);
  const [vddInstalling, setVddInstalling] = useState(false);
  const [msg, setMsg] = useState<string | null>(null);
  const [mirrorTabs, setMirrorTabs] = useState<MirrorTab[]>([]);
  const [activeSid, setActiveSid] = useState<string | null>(null);

  const afterSeqRef = useRef(0);
  const mirrorRef = useRef<MirrorTab[]>([]);
  mirrorRef.current = mirrorTabs;
  const termContainerRef = useRef<HTMLDivElement>(null);

  const attachMirror = async (sessionId: string, profile: string, readOnly: boolean) => {
    if (mirrorRef.current.some((t) => t.sessionId === sessionId)) {
      setActiveSid(sessionId);
      return;
    }
    const snap = await api.hostAttachLocalPty(sessionId, 100, 30, readOnly);
    const term = new Terminal({
      cursorBlink: !readOnly,
      fontSize: 13,
      fontFamily: "Cascadia Code, Consolas, monospace",
      theme: { background: "#0b0d12", foreground: "#e6ebf5" },
    });
    const fit = new FitAddon();
    term.loadAddon(fit);
    if (snap) term.write(decodeBase64Bytes(snap));
    if (!readOnly) {
      term.onData((d) => {
        void api.localPtyWrite(sessionId, encodeBase64Utf8(d));
      });
    }
    const entry: MirrorTab = { sessionId, profile, readOnly, term, fit };
    setMirrorTabs((prev) => [...prev, entry]);
    setActiveSid(sessionId);
  };

  useEffect(() => {
    const unlistenProm = api.onHostPtyOutput((ev: PtyOutputEvent) => {
      const tab = mirrorRef.current.find((t) => t.sessionId === ev.tab_id);
      if (!tab) return;
      if (ev.data_base64) tab.term.write(decodeBase64Bytes(ev.data_base64));
      if (ev.exited_code !== null) {
        tab.term.writeln(`\r\n[session exited: ${ev.exited_code}]`);
      }
    });

    const poll = async () => {
      try {
        const data = await api.hostOverview(afterSeqRef.current);
        setOverview(data);
        for (const ev of data.pty_events) {
          if (ev.seq > afterSeqRef.current) afterSeqRef.current = ev.seq;
          if (ev.kind === "opened" && (ev.mirror_mode === "view" || ev.mirror_mode === "interactive")) {
            await attachMirror(ev.session_id, ev.profile, ev.mirror_mode === "view");
          } else if (ev.kind === "closed") {
            setMirrorTabs((prev) => prev.filter((t) => t.sessionId !== ev.session_id));
          }
        }
      } catch {}
    };
    void poll();
    void api.probeVirtualDisplay().then(setVddStatus).catch(() => {});
    const timer = window.setInterval(() => void poll(), 1000);
    return () => {
      window.clearInterval(timer);
      void unlistenProm.then((u) => u());
    };
  }, []);

  useEffect(() => {
    const active = mirrorTabs.find((t) => t.sessionId === activeSid);
    const el = termContainerRef.current;
    if (!el) return;
    el.innerHTML = "";
    if (!active) return;
    const inner = document.createElement("div");
    inner.style.width = "100%";
    inner.style.height = "100%";
    el.appendChild(inner);
    active.term.open(inner);
    active.fit.fit();
    const ro = new ResizeObserver(() => {
      active.fit.fit();
      void api.localPtyResize(active.sessionId, active.term.cols, active.term.rows);
    });
    ro.observe(el);
    return () => ro.disconnect();
  }, [activeSid, mirrorTabs]);

  const mintTicket = async () => {
    const t = await api.hostPairTicket(role);
    setTicket(t);
    const dataUrl = await QRCode.toDataURL(t.ticket, { width: 180, margin: 1 });
    setQrUrl(dataUrl);
  };

  if (!overview?.running) {
    return (
      <div className="card" style={{ display: "flex", flexDirection: "column", gap: 10, maxWidth: 560 }}>
        <strong>Локальний хост вимкнено</strong>
        <div style={{ fontSize: 12, color: "var(--muted)" }}>
          Увімкніть хост в один клік, щоб цей ПК приймав вхідні підключення, генерував QR-тікети та задавав пароль.
        </div>
        {overview?.endpoint_id && (
          <div className="row">
            <span className="badge" style={{ fontFamily: "monospace", fontSize: 11 }}>
              ID: {overview.endpoint_id.slice(0, 16)}…
            </span>
            <button
              className="btn"
              onClick={() => void navigator.clipboard.writeText(overview.endpoint_id!)}
            >
              Копіювати EndpointId
            </button>
          </div>
        )}
        <div className="row">
          <button
            className="btn primary"
            disabled={hostBusy}
            onClick={async () => {
              setHostBusy(true);
              try {
                await api.hostStart();
                setOverview(await api.hostOverview(afterSeqRef.current));
              } finally {
                setHostBusy(false);
              }
            }}
          >
            {hostBusy ? "Запуск..." : "Увімкнути хост"}
          </button>
          <label className="row" style={{ fontSize: 12, gap: 6, cursor: "pointer" }}>
            <input
              type="checkbox"
              checked={Boolean(overview?.autostart_enabled)}
              onChange={(e) => void api.hostSetAutostart(e.target.checked)}
            />
            Автозапуск при вході в ОС
          </label>
        </div>
      </div>
    );
  }

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 10, flex: 1, minHeight: 0 }}>
      <div className="row card" style={{ justifyContent: "space-between", flexWrap: "wrap", gap: 8 }}>
        <div className="row" style={{ gap: 8 }}>
          <span className="badge ok">Хост активний</span>
          {overview.endpoint_id && (
            <>
              <span className="badge" style={{ fontFamily: "monospace", fontSize: 11 }}>
                {overview.endpoint_id.slice(0, 16)}…
              </span>
              <button
                className="btn"
                onClick={() => {
                  void navigator.clipboard.writeText(overview.endpoint_id!);
                  setMsg("EndpointId скопійовано");
                }}
              >
                Копіювати ID
              </button>
            </>
          )}
        </div>
        <div className="row" style={{ gap: 8 }}>
          <label className="row" style={{ fontSize: 12, gap: 5, cursor: "pointer" }}>
            <input
              type="checkbox"
              checked={overview.autostart_enabled}
              onChange={async (e) => {
                await api.hostSetAutostart(e.target.checked);
                setOverview(await api.hostOverview(afterSeqRef.current));
              }}
            />
            Автозапуск
          </label>
          <button
            className="btn danger"
            disabled={hostBusy}
            onClick={async () => {
              setHostBusy(true);
              try {
                await api.hostStop();
                setOverview(await api.hostOverview(afterSeqRef.current));
              } finally {
                setHostBusy(false);
              }
            }}
          >
            Зупинити хост
          </button>
        </div>
      </div>
      <div className="row card" style={{ justifyContent: "space-between", flexWrap: "wrap", gap: 8 }}>
        <div className="row" style={{ gap: 8 }}>
          <span style={{ fontSize: 12, fontWeight: 500 }}>Віртуальний дисплей:</span>
          {vddStatus?.available ? (
            <span className="badge ok">Встановлено ({vddStatus.driver_name ?? "Parsec VDD"})</span>
          ) : (
            <span className="badge">Не встановлено</span>
          )}
        </div>
        {!vddStatus?.available && (
          <button
            className="btn primary"
            disabled={vddInstalling}
            onClick={async () => {
              setVddInstalling(true);
              setMsg("Завантаження та встановлення Parsec VDD (підтвердіть UAC)...");
              try {
                const res = await api.installVirtualDisplayDriver();
                setVddStatus(res);
                setMsg("Драйвер Parsec VDD встановлено");
              } catch (e) {
                setMsg(`Помилка встановлення драйвера: ${String(e)}`);
              } finally {
                setVddInstalling(false);
              }
            }}
          >
            {vddInstalling ? "Встановлення..." : "Встановити драйвер (Parsec VDD)"}
          </button>
        )}
      </div>
      <div className="row card">
        <select className="select" value={role} onChange={(e) => setRole(e.target.value)}>
          <option value="view">view</option>
          <option value="terminal">terminal</option>
          <option value="admin">admin</option>
          <option value="agent">agent</option>
        </select>
        <button className="btn primary" onClick={() => void mintTicket()}>
          Створити QR-тікет
        </button>
        <input
          className="input"
          type="password"
          placeholder="Новий пароль хоста"
          value={password}
          onChange={(e) => setPassword(e.target.value)}
        />
        <button
          className="btn"
          disabled={!password}
          onClick={async () => {
            const res = await api.hostSetPassword(password, role);
            setMsg(res);
            setPassword("");
          }}
        >
          Задати пароль
        </button>
        {msg && <span className="badge ok">{msg}</span>}
      </div>

      {ticket && (
        <div className="row card">
          {qrUrl && <img src={qrUrl} alt="Pairing QR" style={{ borderRadius: 6 }} />}
          <div style={{ flex: 1, minWidth: 0 }}>
            <div style={{ fontSize: 12, color: "var(--muted)" }}>
              Одноразовий тікет ({ticket.role}):
            </div>
            <input className="input" style={{ width: "100%", marginTop: 4 }} readOnly value={ticket.ticket} />
          </div>
        </div>
      )}

      {overview.pending_confirmations.length > 0 && (
        <div className="card" style={{ borderColor: "var(--warn)" }}>
          <strong>Запити на підтвердження:</strong>
          {overview.pending_confirmations.map((c) => (
            <div key={c.id} className="row" style={{ marginTop: 6 }}>
              <span>
                [{c.kind}] {c.peer_name} {c.detail ? `— ${c.detail}` : ""}
              </span>
              <button
                className="btn primary"
                onClick={() => void api.hostRespondConfirmation(c.id, true)}
              >
                Дозволити
              </button>
              <button
                className="btn danger"
                onClick={() => void api.hostRespondConfirmation(c.id, false)}
              >
                Відхилити
              </button>
            </div>
          ))}
        </div>
      )}

      <div className="row card">
        <strong style={{ fontSize: 12 }}>Авторизовані клієнти ({overview.peers.length}):</strong>
        {overview.peers.map((p) => (
          <span key={p.endpoint_id} className={`badge ${p.connected ? "ok" : ""}`}>
            {p.name} ({p.role}){" "}
            <button
              className="btn danger"
              style={{ padding: "0 5px", marginLeft: 4 }}
              onClick={() => void api.hostRevokePeer(p.name)}
            >
              ×
            </button>
          </span>
        ))}
      </div>

      <div className="row">
        <strong style={{ fontSize: 12 }}>Активні PTY-сесії:</strong>
        {overview.sessions.map((s) => (
          <button
            key={s.session_id}
            className="btn"
            onClick={() => void attachMirror(s.session_id, s.profile, false)}
          >
            {s.session_id} ({s.profile})
          </button>
        ))}
        {mirrorTabs.map((t) => (
          <button
            key={t.sessionId}
            className={`nav-tab ${t.sessionId === activeSid ? "active" : ""}`}
            style={{ border: "1px solid var(--border)" }}
            onClick={() => setActiveSid(t.sessionId)}
          >
            {t.sessionId} ({t.readOnly ? "view" : "interactive"})
          </button>
        ))}
      </div>

      <div ref={termContainerRef} className="term-wrap" />
    </div>
  );
}
