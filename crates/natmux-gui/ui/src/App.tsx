import { useEffect, useState } from "react";
import { api, type AccountStatus, type PeerStatus, type PeersList } from "./api/tauri";
import { ScreenViewer } from "./components/ScreenViewer";
import { TerminalTabs } from "./components/TerminalTabs";
import { FileManager } from "./components/FileManager";
import { HostPanel } from "./components/HostPanel";

type HostSubTab = "screen" | "terminals" | "files";
type MainView =
  | { kind: "host"; host: string }
  | { kind: "local_host" }
  | { kind: "account" };

export function App() {
  const [peers, setPeers] = useState<PeersList>({ saved: [], discovered: [] });
  const [openHosts, setOpenHosts] = useState<string[]>([]);
  const [mainView, setMainView] = useState<MainView>({ kind: "local_host" });
  const [hostSubTabs, setHostSubTabs] = useState<Record<string, HostSubTab>>({});
  const [peerStatus, setPeerStatus] = useState<PeerStatus | null>(null);
  const [account, setAccount] = useState<AccountStatus | null>(null);
  const [localHostRunning, setLocalHostRunning] = useState(false);
  const [localHostBusy, setLocalHostBusy] = useState(false);

  const [ticketInput, setTicketInput] = useState("");
  const [pwEndpointId, setPwEndpointId] = useState("");
  const [pwValue, setPwValue] = useState("");
  const [accountKeyInput, setAccountKeyInput] = useState("");
  const [upgrading, setUpgrading] = useState(false);
  const [upgradeInfo, setUpgradeInfo] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const selectedHost = mainView.kind === "host" ? mainView.host : null;
  const activeSubTab: HostSubTab = selectedHost ? (hostSubTabs[selectedHost] ?? "screen") : "screen";

  const openHostTab = (name: string) => {
    setOpenHosts((prev) => (prev.includes(name) ? prev : [...prev, name]));
    setMainView({ kind: "host", host: name });
  };

  const closeHostTab = (name: string) => {
    setOpenHosts((prev) => {
      const next = prev.filter((h) => h !== name);
      if (mainView.kind === "host" && mainView.host === name) {
        if (next.length > 0) setMainView({ kind: "host", host: next[next.length - 1] });
        else setMainView({ kind: "local_host" });
      }
      return next;
    });
  };

  const refreshPeers = async () => {
    try {
      const list = await api.listPeers(true);
      setPeers(list);
      if (openHosts.length === 0 && list.saved.length > 0) {
        const first = list.saved[0].name;
        setOpenHosts([first]);
        setMainView({ kind: "host", host: first });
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

        <div className="peer-list">
          {peers.saved.map((p) => (
            <div
              key={p.endpoint_id}
              className={`peer-item ${selectedHost === p.name ? "active" : ""}`}
              onClick={() => openHostTab(p.name)}
            >
              <span>
                <span className={`dot ${p.connected ? "online" : ""}`} />
                {p.name}
              </span>
              <button
                className="btn danger"
                style={{ padding: "1px 6px" }}
                onClick={async (e) => {
                  e.stopPropagation();
                  await api.forgetPeer(p.name);
                  closeHostTab(p.name);
                  await refreshPeers();
                }}
              >
                ×
              </button>
            </div>
          ))}
        </div>

        {peers.discovered.length > 0 && (
          <div style={{ fontSize: 11, color: "var(--muted)" }}>
            LAN ({peers.discovered.length}):
            {peers.discovered.map((d) => (
              <div
                key={d.endpoint_id}
                style={{ cursor: "pointer", marginTop: 3 }}
                onClick={() => setPwEndpointId(d.endpoint_id)}
              >
                • {d.endpoint_id.slice(0, 12)}…
              </div>
            ))}
          </div>
        )}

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
                openHostTab(name);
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
                openHostTab(name);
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
        <div className="host-tabsbar">
          {openHosts.map((h) => {
            const isOnline = peers.saved.some((p) => p.name === h && p.connected);
            const active = mainView.kind === "host" && mainView.host === h;
            return (
              <div
                key={h}
                className={`host-tab ${active ? "active" : ""}`}
                onClick={() => setMainView({ kind: "host", host: h })}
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
            className={`host-tab ${mainView.kind === "local_host" ? "active" : ""}`}
            onClick={() => setMainView({ kind: "local_host" })}
          >
            <span className={`dot ${localHostRunning ? "online" : ""}`} style={{ marginRight: 0 }} />
            Панель хоста
          </button>
          <button
            className={`host-tab ${mainView.kind === "account" ? "active" : ""}`}
            onClick={() => setMainView({ kind: "account" })}
          >
            Акаунт
          </button>
        </div>

        {mainView.kind === "host" && selectedHost && (
          <header className="topbar">
            <div className="nav-tabs">
              <button
                className={`nav-tab ${activeSubTab === "screen" ? "active" : ""}`}
                onClick={() => setHostSubTabs((p) => ({ ...p, [selectedHost]: "screen" }))}
              >
                Екран
              </button>
              <button
                className={`nav-tab ${activeSubTab === "terminals" ? "active" : ""}`}
                onClick={() => setHostSubTabs((p) => ({ ...p, [selectedHost]: "terminals" }))}
              >
                Термінали
              </button>
              <button
                className={`nav-tab ${activeSubTab === "files" ? "active" : ""}`}
                onClick={() => setHostSubTabs((p) => ({ ...p, [selectedHost]: "files" }))}
              >
                Файли
              </button>
            </div>
            <div className="row">
              {peerStatus && (
                <>
                  <span className={`badge ${peerStatus.connected ? "ok" : "warn"}`}>
                    {selectedHost}: {peerStatus.path_kind}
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
                        const res = await api.upgradeHost(selectedHost);
                        setUpgradeInfo(res.detail);
                        await refreshPeers();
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

          {mainView.kind === "local_host" ? (
            <HostPanel />
          ) : mainView.kind === "account" ? (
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
          ) : !selectedHost ? (
            <div className="card">Оберіть або спарте хост у лівій панелі.</div>
          ) : (
            <>
              {activeSubTab === "screen" && <ScreenViewer key={selectedHost} targetHost={selectedHost} />}
              {openHosts.map((h) => {
                const visible = h === selectedHost;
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
