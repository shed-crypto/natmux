import { useEffect, useState } from "react";
import { api, type AccountStatus, type PeerStatus, type PeersList } from "./api/tauri";
import { ScreenViewer } from "./components/ScreenViewer";
import { TerminalTabs } from "./components/TerminalTabs";
import { FileManager } from "./components/FileManager";
import { HostPanel } from "./components/HostPanel";

type HostSubTab = "screen" | "terminals" | "files";
type MainSection = "computers" | "local_host" | "account";

function SessionWindow({ initialHost }: { initialHost: string }) {
  const [openHosts, setOpenHosts] = useState<string[]>(initialHost ? [initialHost] : []);
  const [activeHost, setActiveHost] = useState<string | null>(initialHost || null);
  const [hostSubTabs, setHostSubTabs] = useState<Record<string, HostSubTab>>({});
  const [peers, setPeers] = useState<PeersList>({ saved: [], discovered: [] });
  const [peerStatus, setPeerStatus] = useState<PeerStatus | null>(null);
  const [upgrading, setUpgrading] = useState(false);
  const [upgradeInfo, setUpgradeInfo] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const openHostTab = (name: string) => {
    setOpenHosts((prev) => (prev.includes(name) ? prev : [...prev, name]));
    setActiveHost(name);
  };

  const closeHostTab = (name: string) => {
    setOpenHosts((prev) => {
      const next = prev.filter((h) => h !== name);
      if (activeHost === name) {
        setActiveHost(next.length > 0 ? next[next.length - 1] : null);
      }
      return next;
    });
  };

  useEffect(() => {
    const refresh = async () => {
      try {
        setPeers(await api.listPeers(true));
      } catch {}
    };
    void refresh();
    const unlisten = api.onSessionOpenHost((h) => openHostTab(h));
    const t = window.setInterval(() => void refresh(), 4000);
    return () => {
      window.clearInterval(t);
      void unlisten.then((u) => u());
    };
  }, []);

  useEffect(() => {
    if (!activeHost) {
      setPeerStatus(null);
      return;
    }
    const poll = async () => {
      try {
        setPeerStatus(await api.peerStatus(activeHost));
      } catch {
        setPeerStatus(null);
      }
    };
    void poll();
    const t = window.setInterval(() => void poll(), 3000);
    return () => window.clearInterval(t);
  }, [activeHost]);

  const activeSubTab: HostSubTab = activeHost ? (hostSubTabs[activeHost] ?? "screen") : "screen";

  return (
    <div className="app-shell">
      <main className="main-area">
        <div className="host-tabsbar">
          {openHosts.map((h) => {
            const isOnline = peers.saved.some((p) => p.name === h && p.connected);
            const active = activeHost === h;
            return (
              <div
                key={h}
                className={`host-tab ${active ? "active" : ""}`}
                onClick={() => setActiveHost(h)}
              >
                <span className={`dot ${isOnline ? "online" : ""}`} style={{ marginRight: 0 }} />
                <span>{h}</span>
                <button
                  className="host-tab-close"
                  onClick={(e) => {
                    e.stopPropagation();
                    closeHostTab(h);
                  }}
                >
                  ×
                </button>
              </div>
            );
          })}
          <button
            className="host-tab"
            title="Додати вкладку підключення з головного вікна"
            onClick={() => void api.focusMainWindow()}
          >
            +
          </button>
        </div>

        {activeHost && (
          <header className="topbar">
            <div className="nav-tabs">
              <button
                className={`nav-tab ${activeSubTab === "screen" ? "active" : ""}`}
                onClick={() => setHostSubTabs((p) => ({ ...p, [activeHost]: "screen" }))}
              >
                Екран
              </button>
              <button
                className={`nav-tab ${activeSubTab === "terminals" ? "active" : ""}`}
                onClick={() => setHostSubTabs((p) => ({ ...p, [activeHost]: "terminals" }))}
              >
                Термінали
              </button>
              <button
                className={`nav-tab ${activeSubTab === "files" ? "active" : ""}`}
                onClick={() => setHostSubTabs((p) => ({ ...p, [activeHost]: "files" }))}
              >
                Файли
              </button>
            </div>
            <div className="row">
              {peerStatus && (
                <>
                  <span className={`badge ${peerStatus.connected ? "ok" : "warn"}`}>
                    {activeHost}: {peerStatus.path_kind}
                    {peerStatus.rtt_ms !== null ? ` · ${peerStatus.rtt_ms.toFixed(1)} ms` : ""}
                  </span>
                  <button
                    className="btn"
                    disabled={upgrading}
                    onClick={async () => {
                      setError(null);
                      setUpgradeInfo(null);
                      setUpgrading(true);
                      try {
                        const res = await api.upgradeHost(activeHost);
                        setUpgradeInfo(res.detail);
                      } catch (e) {
                        setError(String(e));
                      } finally {
                        setUpgrading(false);
                      }
                    }}
                  >
                    {upgrading ? "Оновлення..." : "Оновити хост"}
                  </button>
                </>
              )}
            </div>
          </header>
        )}

        <div className="content">
          {error && <div className="error-banner">{error}</div>}
          {upgradeInfo && <div className="badge ok">{upgradeInfo}</div>}
          {!activeHost ? (
            <div className="card">
              Усі вкладки сесій закриті. Натисніть «+» або оберіть ПК у головному вікні.
            </div>
          ) : (
            <>
              {activeSubTab === "screen" && <ScreenViewer key={activeHost} targetHost={activeHost} />}
              {openHosts.map((h) => {
                const visible = h === activeHost;
                const sub = hostSubTabs[h] ?? "screen";
                return (
                  <div
                    key={h}
                    style={{
                      display: visible && sub !== "screen" ? "flex" : "none",
                      flex: 1,
                      minHeight: 0,
                      flexDirection: "column",
                    }}
                  >
                    {sub === "terminals" ? <TerminalTabs targetHost={h} /> : <FileManager targetHost={h} />}
                  </div>
                );
              })}
            </>
          )}
        </div>
      </main>
    </div>
  );
}

function MainLauncherWindow() {
  const [peers, setPeers] = useState<PeersList>({ saved: [], discovered: [] });
  const [selectedHost, setSelectedHost] = useState<string | null>(null);
  const [peerStatus, setPeerStatus] = useState<PeerStatus | null>(null);
  const [section, setSection] = useState<MainSection>("computers");
  const [account, setAccount] = useState<AccountStatus | null>(null);
  const [localHostRunning, setLocalHostRunning] = useState(false);
  const [localHostBusy, setLocalHostBusy] = useState(false);

  const [ticketInput, setTicketInput] = useState("");
  const [pwEndpointId, setPwEndpointId] = useState("");
  const [pwValue, setPwValue] = useState("");
  const [accountKeyInput, setAccountKeyInput] = useState("");
  const [error, setError] = useState<string | null>(null);

  const refreshPeers = async () => {
    try {
      const list = await api.listPeers(true);
      setPeers(list);
      if (!selectedHost && list.saved.length > 0) {
        setSelectedHost(list.saved[0].name);
      }
    } catch (e) {
      setError(String(e));
    }
  };

  const refreshLocalHost = async () => {
    try {
      const ov = await api.hostOverview(0);
      setLocalHostRunning(ov.running);
    } catch {}
  };

  const refreshAccount = async () => {
    try {
      setAccount(await api.accountStatus());
    } catch {}
  };

  useEffect(() => {
    void refreshPeers();
    void refreshAccount();
    void refreshLocalHost();
    const t = window.setInterval(() => {
      void refreshPeers();
      void refreshLocalHost();
    }, 4000);
    return () => window.clearInterval(t);
  }, []);

  useEffect(() => {
    if (!selectedHost) {
      setPeerStatus(null);
      return;
    }
    const pollStatus = async () => {
      try {
        setPeerStatus(await api.peerStatus(selectedHost));
      } catch {
        setPeerStatus(null);
      }
    };
    void pollStatus();
    const t = window.setInterval(() => void pollStatus(), 3000);
    return () => window.clearInterval(t);
  }, [selectedHost]);

  const selectedPeer = peers.saved.find((p) => p.name === selectedHost) ?? null;

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="sidebar-header">
          <span>natmux</span>
          <button
            className={`btn ${localHostRunning ? "ok" : ""}`}
            style={{ padding: "2px 8px", fontSize: 11 }}
            disabled={localHostBusy}
            title="1-кліковий запуск/зупинка локального хоста"
            onClick={async () => {
              setLocalHostBusy(true);
              try {
                if (localHostRunning) await api.hostStop();
                else await api.hostStart();
                await refreshLocalHost();
              } catch (e) {
                setError(String(e));
              } finally {
                setLocalHostBusy(false);
              }
            }}
          >
            <span className={`dot ${localHostRunning ? "online" : ""}`} />
            {localHostBusy ? "..." : localHostRunning ? "Хост ON" : "Хост OFF"}
          </button>
        </div>

        <div className="nav-tabs" style={{ flexDirection: "column", gap: 3 }}>
          <button
            className={`nav-tab ${section === "computers" ? "active" : ""}`}
            style={{ textAlign: "left" }}
            onClick={() => setSection("computers")}
          >
            Комп'ютери й підключення
          </button>
          <button
            className={`nav-tab ${section === "local_host" ? "active" : ""}`}
            style={{ textAlign: "left" }}
            onClick={() => setSection("local_host")}
          >
            Панель хоста (цей ПК)
          </button>
          <button
            className={`nav-tab ${section === "account" ? "active" : ""}`}
            style={{ textAlign: "left" }}
            onClick={() => setSection("account")}
          >
            Акаунт
          </button>
        </div>

        <div className="card" style={{ marginTop: "auto", display: "flex", flexDirection: "column", gap: 6 }}>
          <strong style={{ fontSize: 12 }}>Додати хост</strong>
          <input
            className="input"
            placeholder="natmux1... тікет"
            value={ticketInput}
            onChange={(e) => setTicketInput(e.target.value)}
          />
          <button
            className="btn primary"
            disabled={!ticketInput.trim()}
            onClick={async () => {
              try {
                setError(null);
                const name = await api.pairTicket(ticketInput.trim());
                setTicketInput("");
                await refreshPeers();
                setSelectedHost(name);
                setSection("computers");
              } catch (e) {
                setError(String(e));
              }
            }}
          >
            Спарити за тікетом
          </button>

          <input
            className="input"
            placeholder="EndpointId (або клік по LAN)"
            value={pwEndpointId}
            onChange={(e) => setPwEndpointId(e.target.value)}
          />
          <input
            className="input"
            type="password"
            placeholder="Пароль хоста"
            value={pwValue}
            onChange={(e) => setPwValue(e.target.value)}
          />
          <button
            className="btn"
            disabled={!pwEndpointId.trim() || !pwValue}
            onClick={async () => {
              try {
                setError(null);
                const name = await api.pairPassword(pwEndpointId.trim(), pwValue);
                setPwValue("");
                await refreshPeers();
                setSelectedHost(name);
                setSection("computers");
              } catch (e) {
                setError(String(e));
              }
            }}
          >
            Увійти за паролем
          </button>
        </div>
      </aside>

      <main className="main-area">
        <div className="content">
          {error && <div className="error-banner">{error}</div>}

          {section === "local_host" ? (
            <HostPanel />
          ) : section === "account" ? (
            <div className="card" style={{ display: "flex", flexDirection: "column", gap: 10, maxWidth: 560 }}>
              <strong>Особистий акаунт (Ed25519 P2P Sync)</strong>
              {account?.initialized ? (
                <>
                  <div className="badge ok">Account ID: {account.account_id}</div>
                  <div style={{ fontSize: 12, color: "var(--muted)" }}>
                    Синхронізованих хостів: {account.synced_peers}
                  </div>
                  <button
                    className="btn danger"
                    onClick={async () => {
                      await api.accountLogout();
                      await refreshAccount();
                    }}
                  >
                    Вийти з акаунта
                  </button>
                </>
              ) : (
                <>
                  <button
                    className="btn primary"
                    onClick={async () => {
                      setAccount(await api.accountInit());
                      await refreshPeers();
                    }}
                  >
                    Створити новий акаунт
                  </button>
                  <div className="row">
                    <input
                      className="input"
                      style={{ flex: 1 }}
                      placeholder="natmux-acc1... токен або фраза"
                      value={accountKeyInput}
                      onChange={(e) => setAccountKeyInput(e.target.value)}
                    />
                    <button
                      className="btn"
                      disabled={!accountKeyInput.trim()}
                      onClick={async () => {
                        setAccount(await api.accountLogin(accountKeyInput.trim()));
                        setAccountKeyInput("");
                        await refreshPeers();
                      }}
                    >
                      Увійти
                    </button>
                  </div>
                </>
              )}
            </div>
          ) : (
            <div style={{ display: "flex", gap: 12, flex: 1, minHeight: 0 }}>
              <div className="card" style={{ flex: 1, display: "flex", flexDirection: "column", gap: 8, overflowY: "auto" }}>
                <strong>Збережені ПК ({peers.saved.length})</strong>
                {peers.saved.length === 0 ? (
                  <div style={{ color: "var(--muted)", fontSize: 12 }}>
                    Немає збережених пристроїв. Додайте хост ліворуч.
                  </div>
                ) : (
                  peers.saved.map((p) => (
                    <div
                      key={p.endpoint_id}
                      className={`peer-item ${selectedHost === p.name ? "active" : ""}`}
                      onClick={() => setSelectedHost(p.name)}
                      onDoubleClick={() => void api.openSessionWindow(p.name)}
                    >
                      <span>
                        <span className={`dot ${p.connected ? "online" : ""}`} />
                        {p.name}
                      </span>
                      <div className="row" style={{ gap: 6 }}>
                        <button
                          className="btn primary"
                          style={{ padding: "2px 10px", fontSize: 12 }}
                          onClick={(e) => {
                            e.stopPropagation();
                            void api.openSessionWindow(p.name);
                          }}
                        >
                          Підключитися
                        </button>
                        <button
                          className="btn danger"
                          style={{ padding: "2px 7px" }}
                          onClick={async (e) => {
                            e.stopPropagation();
                            await api.forgetPeer(p.name);
                            if (selectedHost === p.name) setSelectedHost(null);
                            await refreshPeers();
                          }}
                        >
                          ×
                        </button>
                      </div>
                    </div>
                  ))
                )}

                {peers.discovered.length > 0 && (
                  <div style={{ marginTop: 8, borderTop: "1px solid var(--border)", paddingTop: 8 }}>
                    <strong style={{ fontSize: 12 }}>Знайдені в LAN ({peers.discovered.length})</strong>
                    {peers.discovered.map((d) => (
                      <div
                        key={d.endpoint_id}
                        className="peer-item"
                        onClick={() => setPwEndpointId(d.endpoint_id)}
                      >
                        <span style={{ fontFamily: "monospace", fontSize: 12 }}>{d.endpoint_id.slice(0, 20)}…</span>
                        <span style={{ fontSize: 11, color: "var(--muted)" }}>клік для пароля</span>
                      </div>
                    ))}
                  </div>
                )}
              </div>

              <div className="card" style={{ width: 320, display: "flex", flexDirection: "column", gap: 10 }}>
                {selectedPeer ? (
                  <>
                    <strong style={{ fontSize: 15 }}>{selectedPeer.name}</strong>
                    <div style={{ fontSize: 11, color: "var(--muted)", fontFamily: "monospace", wordBreak: "break-all" }}>
                      {selectedPeer.endpoint_id}
                    </div>
                    {peerStatus && (
                      <div className={`badge ${peerStatus.connected ? "ok" : "warn"}`}>
                        {peerStatus.path_kind}
                        {peerStatus.rtt_ms !== null ? ` · ${peerStatus.rtt_ms.toFixed(1)} ms` : ""}
                      </div>
                    )}
                    <button
                      className="btn primary"
                      onClick={() => void api.openSessionWindow(selectedPeer.name)}
                    >
                      Дистанційне керування (окреме вікно)
                    </button>
                  </>
                ) : (
                  <div style={{ color: "var(--muted)", fontSize: 12 }}>
                    Оберіть ПК зі списку, щоб переглянути статус і відкрити сесію в окремому вікні.
                  </div>
                )}
              </div>
            </div>
          )}
        </div>
      </main>
    </div>
  );
}

export function App() {
  const params = new URLSearchParams(window.location.search);
  const winKind = params.get("window");
  const initialHost = params.get("host") ?? "";
  if (winKind === "session") {
    return <SessionWindow initialHost={initialHost} />;
  }
  return <MainLauncherWindow />;
}
