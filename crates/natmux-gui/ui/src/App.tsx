import { useEffect, useState } from "react";
import { api, type AccountStatus, type PeerStatus, type PeersList } from "./api/tauri";
import { ScreenViewer } from "./components/ScreenViewer";
import { TerminalTabs } from "./components/TerminalTabs";
import { FileManager } from "./components/FileManager";
import { HostPanel } from "./components/HostPanel";

type ActiveTab = "screen" | "terminals" | "files" | "host" | "account";

export function App() {
  const [peers, setPeers] = useState<PeersList>({ saved: [], discovered: [] });
  const [selectedHost, setSelectedHost] = useState<string | null>(null);
  const [peerStatus, setPeerStatus] = useState<PeerStatus | null>(null);
  const [activeTab, setActiveTab] = useState<ActiveTab>("screen");
  const [account, setAccount] = useState<AccountStatus | null>(null);

  const [ticketInput, setTicketInput] = useState("");
  const [pwEndpointId, setPwEndpointId] = useState("");
  const [pwValue, setPwValue] = useState("");
  const [accountKeyInput, setAccountKeyInput] = useState("");
  const [upgrading, setUpgrading] = useState(false);
  const [upgradeInfo, setUpgradeInfo] = useState<string | null>(null);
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

  const refreshAccount = async () => {
    try {
      setAccount(await api.accountStatus());
    } catch {}
  };

  useEffect(() => {
    void refreshPeers();
    void refreshAccount();
    const t = window.setInterval(() => void refreshPeers(), 4000);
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
          <span style={{ fontSize: 11, color: "var(--muted)" }}>P2P</span>
        </div>

        <div className="peer-list">
          {peers.saved.map((p) => (
            <div
              key={p.endpoint_id}
              className={`peer-item ${selectedHost === p.name ? "active" : ""}`}
              onClick={() => setSelectedHost(p.name)}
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
                  if (selectedHost === p.name) setSelectedHost(null);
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
                setSelectedHost(name);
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
        <header className="topbar">
          <div className="nav-tabs">
            <button className={`nav-tab ${activeTab === "screen" ? "active" : ""}`} onClick={() => setActiveTab("screen")}>
              Екран
            </button>
            <button className={`nav-tab ${activeTab === "terminals" ? "active" : ""}`} onClick={() => setActiveTab("terminals")}>
              Термінали
            </button>
            <button className={`nav-tab ${activeTab === "files" ? "active" : ""}`} onClick={() => setActiveTab("files")}>
              Файли
            </button>
            <button className={`nav-tab ${activeTab === "host" ? "active" : ""}`} onClick={() => setActiveTab("host")}>
              Панель хоста
            </button>
            <button className={`nav-tab ${activeTab === "account" ? "active" : ""}`} onClick={() => setActiveTab("account")}>
              Акаунт
            </button>
          </div>
          <div className="row">
            {selectedHost && peerStatus && (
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

        <div className="content">
          {error && <div className="error-banner">{error}</div>}
          {upgradeInfo && <div className="badge ok">{upgradeInfo}</div>}

          {activeTab === "host" ? (
            <HostPanel />
          ) : activeTab === "account" ? (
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
          ) : activeTab === "screen" ? (
            <ScreenViewer targetHost={selectedHost} />
          ) : activeTab === "terminals" ? (
            <TerminalTabs targetHost={selectedHost} />
          ) : (
            <FileManager targetHost={selectedHost} />
          )}
        </div>
      </main>
    </div>
  );
}
