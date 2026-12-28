import { useEffect, useRef, useState } from "react";
import { Terminal } from "@xterm/xterm";
import { FitAddon } from "@xterm/addon-fit";
import "@xterm/xterm/css/xterm.css";
import { api, type PtyOutputEvent, type RemoteSession } from "../api/tauri";
import { useI18n } from "../i18n";

interface Props {
  targetHost: string;
}

interface TabEntry {
  tabId: string;
  sessionId: string;
  title: string;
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

export function TerminalTabs({ targetHost }: Props) {
  const { t: tr } = useI18n();
  const [tabs, setTabs] = useState<TabEntry[]>([]);
  const [activeTabId, setActiveTabId] = useState<string | null>(null);
  const [shell, setShell] = useState("powershell");
  const [visibleOnHost, setVisibleOnHost] = useState(false);
  const [detached, setDetached] = useState<RemoteSession[]>([]);
  const [error, setError] = useState<string | null>(null);

  const containerRef = useRef<HTMLDivElement>(null);
  const tabsRef = useRef<TabEntry[]>([]);
  tabsRef.current = tabs;
  const pendingOutputRef = useRef<Map<string, PtyOutputEvent[]>>(new Map());

  const refreshSessions = async () => {
    try {
      const list = await api.listRemoteSessions(targetHost);
      setDetached(list);
    } catch {
      setDetached([]);
    }
  };

  useEffect(() => {
    void refreshSessions();
    const unlistenProm = api.onPtyOutput((ev: PtyOutputEvent) => {
      const tab = tabsRef.current.find((t) => t.tabId === ev.tab_id);
      if (!tab) {
        const q = pendingOutputRef.current.get(ev.tab_id) ?? [];
        q.push(ev);
        pendingOutputRef.current.set(ev.tab_id, q);
        return;
      }
      if (ev.data_base64) {
        tab.term.write(decodeBase64Bytes(ev.data_base64));
      }
      if (ev.exited_code !== null) {
        tab.term.writeln(`\r\n[process exited with code ${ev.exited_code}]`);
      }
    });
    return () => {
      void unlistenProm.then((u) => u());
    };
  }, [targetHost]);

  useEffect(() => {
    const active = tabs.find((t) => t.tabId === activeTabId);
    const hostEl = containerRef.current;
    if (!hostEl) return;
    hostEl.innerHTML = "";
    if (!active) return;

    if (active.term.element) {
      const wrapper = active.term.element.parentElement ?? active.term.element;
      hostEl.appendChild(wrapper);
    } else {
      const inner = document.createElement("div");
      inner.style.width = "100%";
      inner.style.height = "100%";
      hostEl.appendChild(inner);
      active.term.open(inner);
    }
    active.fit.fit();
    active.term.focus();

    const ro = new ResizeObserver(() => {
      active.fit.fit();
      void api.ptyResize(active.tabId, active.term.cols, active.term.rows);
    });
    ro.observe(hostEl);
    return () => {
      ro.disconnect();
    };
  }, [activeTabId, tabs]);

  const openTab = async (attachId?: string) => {
    try {
      setError(null);
      const term = new Terminal({
        cursorBlink: true,
        fontSize: 13,
        fontFamily: "Cascadia Code, Consolas, monospace",
        theme: { background: "#0b0d12", foreground: "#e6ebf5" },
      });
      const fit = new FitAddon();
      term.loadAddon(fit);

      const opened = await api.openRemotePty(
        targetHost,
        attachId ? "" : shell,
        100,
        30,
        attachId,
        attachId ? false : visibleOnHost,
      );
      term.onData((data) => {
        void api.ptyWrite(opened.tab_id, encodeBase64Utf8(data));
      });
      const entry: TabEntry = {
        tabId: opened.tab_id,
        sessionId: opened.session_id,
        title: attachId ? `reattach ${opened.session_id}` : `${shell} (${opened.session_id})`,
        term,
        fit,
      };
      tabsRef.current = [...tabsRef.current, entry];
      if (opened.snapshot_base64) {
        term.write(decodeBase64Bytes(opened.snapshot_base64));
      }
      const queued = pendingOutputRef.current.get(opened.tab_id);
      if (queued) {
        pendingOutputRef.current.delete(opened.tab_id);
        for (const ev of queued) {
          if (ev.data_base64) term.write(decodeBase64Bytes(ev.data_base64));
          if (ev.exited_code !== null) term.writeln(`\r\n[process exited with code ${ev.exited_code}]`);
        }
      }
      setTabs((prev) => [...prev, entry]);
      setActiveTabId(entry.tabId);
      await refreshSessions();
    } catch (e) {
      setError(String(e));
    }
  };

  const detachTab = async (tabId: string) => {
    await api.ptyDetach(tabId);
    setTabs((prev) => {
      const next = prev.filter((t) => t.tabId !== tabId);
      if (activeTabId === tabId) setActiveTabId(next[0]?.tabId ?? null);
      return next;
    });
    await refreshSessions();
  };

  const popoutTab = async (tabId: string, sessionId: string) => {
    try {
      setError(null);
      await api.ptyDetach(tabId);
      setTabs((prev) => {
        const next = prev.filter((t) => t.tabId !== tabId);
        if (activeTabId === tabId) setActiveTabId(next[0]?.tabId ?? null);
        return next;
      });
      await api.openExternalTerminal(targetHost, sessionId);
      await refreshSessions();
    } catch (e) {
      setError(String(e));
    }
  };

  const closeTab = async (tabId: string) => {
    await api.ptyClose(tabId);
    setTabs((prev) => {
      const next = prev.filter((t) => t.tabId !== tabId);
      if (activeTabId === tabId) setActiveTabId(next[0]?.tabId ?? null);
      return next;
    });
    await refreshSessions();
  };

  const attachableSessions = detached.filter(
    (s) => !tabs.some((t) => t.sessionId === s.session_id),
  );

  return (
    <>
      <div className="row card">
        <select className="select" value={shell} onChange={(e) => setShell(e.target.value)}>
          <option value="powershell">powershell</option>
          <option value="cmd">cmd</option>
          <option value="pwsh">pwsh</option>
          <option value="wsl">wsl</option>
          <option value="sh">sh</option>
        </select>
        <button className="btn primary" onClick={() => void openTab()}>
          {tr("term.new")}
        </button>
        <label className="check" title={tr("term.showOnHostTitle")}>
          <input
            type="checkbox"
            checked={visibleOnHost}
            onChange={(e) => setVisibleOnHost(e.target.checked)}
          />
          {tr("term.showOnHost")}
        </label>
        <button className="btn" onClick={() => void refreshSessions()}>
          {tr("term.refreshSessions", { count: attachableSessions.length })}
        </button>
        {attachableSessions.map((s) => (
          <button key={s.session_id} className="btn" onClick={() => void openTab(s.session_id)}>
            {tr("term.attachSession", { id: s.session_id, profile: s.profile })}
          </button>
        ))}
      </div>

      {tabs.length > 0 && (
        <div className="row">
          {tabs.map((t) => (
            <div
              key={t.tabId}
              className={`nav-tab ${t.tabId === activeTabId ? "active" : ""}`}
              style={{ display: "flex", alignItems: "center", gap: 6, border: "1px solid var(--border)" }}
              onClick={() => setActiveTabId(t.tabId)}
            >
              <span>{t.title}</span>
              <button
                className="btn"
                style={{ padding: "1px 6px" }}
                title={tr("term.popoutTitle")}
                onClick={(e) => {
                  e.stopPropagation();
                  void popoutTab(t.tabId, t.sessionId);
                }}
              >
                ↗
              </button>
              <button
                className="btn"
                style={{ padding: "1px 6px" }}
                title={tr("term.detachTitle")}
                onClick={(e) => {
                  e.stopPropagation();
                  void detachTab(t.tabId);
                }}
              >
                ⏏
              </button>
              <button
                className="btn danger"
                style={{ padding: "1px 6px" }}
                title={tr("term.closeTitle")}
                onClick={(e) => {
                  e.stopPropagation();
                  void closeTab(t.tabId);
                }}
              >
                ×
              </button>
            </div>
          ))}
        </div>
      )}

      {error && <div className="error-banner">{error}</div>}

      <div ref={containerRef} className="term-wrap" />
    </>
  );
}
