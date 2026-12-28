import { useEffect, useRef, useState } from "react";
import {
  api,
  type AccountStatus,
  type PeerStatus,
  type PeersList,
  type SupportSessionStatus,
} from "./api/tauri";
import { ScreenViewer } from "./components/ScreenViewer";
import { TerminalTabs } from "./components/TerminalTabs";
import { FileManager } from "./components/FileManager";
import { HostPanel } from "./components/HostPanel";
import { I18nProvider, SUPPORTED_LOCALES, useI18n } from "./i18n";
import {
  IconArrowUp,
  IconCopy,
  IconFolder,
  IconLogOut,
  IconMonitor,
  IconMoon,
  IconPlay,
  IconPlus,
  IconServer,
  IconSun,
  IconTerminal,
  IconTrash,
  IconUser,
} from "./components/Icons";

type ThemeMode = "dark" | "light";

function useTheme(): [ThemeMode, () => void] {
  const [theme, setTheme] = useState<ThemeMode>(() =>
    localStorage.getItem("natmux-theme") === "light" ? "light" : "dark",
  );
  useEffect(() => {
    document.documentElement.dataset.theme = theme;
    localStorage.setItem("natmux-theme", theme);
    void api.setWindowTheme(theme).catch(() => {});
  }, [theme]);
  useEffect(() => {
    const onStorage = (e: StorageEvent) => {
      if (e.key === "natmux-theme") {
        setTheme(e.newValue === "light" ? "light" : "dark");
      }
    };
    window.addEventListener("storage", onStorage);
    return () => window.removeEventListener("storage", onStorage);
  }, []);
  const toggle = () => setTheme((t) => (t === "dark" ? "light" : "dark"));
  return [theme, toggle];
}

type HostSubTab = "screen" | "terminals" | "files";
type MainSection = "computers" | "local_host" | "account";

function SessionWindow({
  initialHost,
  initialSource,
  theme,
  toggleTheme,
}: {
  initialHost: string;
  initialSource?: string;
  theme: ThemeMode;
  toggleTheme: () => void;
}) {
  const { locale, setLocale, t } = useI18n();
  const [openHosts, setOpenHosts] = useState<string[]>(initialHost ? [initialHost] : []);
  const [activeHost, setActiveHost] = useState<string | null>(initialHost || null);
  const [hostSubTabs, setHostSubTabs] = useState<Record<string, HostSubTab>>({});
  const [peers, setPeers] = useState<PeersList>({ saved: [], discovered: [] });
  const [peerStatus, setPeerStatus] = useState<PeerStatus | null>(null);
  const [upgrading, setUpgrading] = useState(false);
  const [upgradeElapsed, setUpgradeElapsed] = useState(0);
  const [upgradeInfo, setUpgradeInfo] = useState<string | null>(null);
  const [reconnectSeq, setReconnectSeq] = useState(0);
  const [error, setError] = useState<string | null>(null);
  const [daemonDisconnected, setDaemonDisconnected] = useState(false);
  const daemonFailCountRef = useRef(0);

  useEffect(() => {
    if (!upgrading) {
      setUpgradeElapsed(0);
      return;
    }
    const t = window.setInterval(() => setUpgradeElapsed((s) => s + 1), 1000);
    return () => window.clearInterval(t);
  }, [upgrading]);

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
        daemonFailCountRef.current = 0;
        setDaemonDisconnected(false);
      } catch {
        daemonFailCountRef.current += 1;
        if (daemonFailCountRef.current >= 2) {
          setDaemonDisconnected(true);
        }
      }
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
    const t = window.setInterval(() => void poll(), upgrading ? 1000 : 3000);
    return () => window.clearInterval(t);
  }, [activeHost, upgrading]);

  const activeSubTab: HostSubTab = activeHost ? (hostSubTabs[activeHost] ?? "screen") : "screen";
  const upSent = peerStatus?.upgrade_sent_bytes ?? null;
  const upTotal = peerStatus?.upgrade_total_bytes ?? null;
  const upPct =
    upTotal !== null && upTotal > 0 && upSent !== null
      ? Math.min(100, Math.round((upSent / upTotal) * 100))
      : null;
  const upSpeedKbps =
    upSent !== null && upSent > 0 && upgradeElapsed > 0
      ? Math.round(upSent / 1024 / upgradeElapsed)
      : null;

  return (
    <div className="app-shell">
      <main className="main-area">
        <div className="host-tabsbar">
          {openHosts.map((h) => {
            const active = activeHost === h;
            const isOnline =
              active && peerStatus
                ? peerStatus.connected
                : peers.saved.some((p) => p.name === h && p.connected);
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
            title={t("app.addSessionTabTitle")}
            onClick={() => void api.focusMainWindow()}
          >
            <IconPlus size={13} />
          </button>
          <select
            className="select"
            style={{ marginLeft: "auto", padding: "2px 6px", fontSize: 11, fontWeight: 600 }}
            title={t("app.language")}
            value={locale}
            onChange={(e) => setLocale(e.target.value as typeof locale)}
          >
            {SUPPORTED_LOCALES.map((l) => (
              <option key={l.code} value={l.code}>
                {l.label}
              </option>
            ))}
          </select>
          <button
            className="host-tab"
            title={theme === "dark" ? t("app.lightTheme") : t("app.darkTheme")}
            onClick={toggleTheme}
          >
            {theme === "dark" ? <IconSun size={13} /> : <IconMoon size={13} />}
          </button>
        </div>

        {activeHost && (
          <header className="topbar">
            <div className="nav-tabs">
              <button
                className={`nav-tab ${activeSubTab === "screen" ? "active" : ""}`}
                onClick={() => setHostSubTabs((p) => ({ ...p, [activeHost]: "screen" }))}
              >
                <IconMonitor size={14} />
                {t("tab.screen")}
              </button>
              <button
                className={`nav-tab ${activeSubTab === "terminals" ? "active" : ""}`}
                onClick={() => setHostSubTabs((p) => ({ ...p, [activeHost]: "terminals" }))}
              >
                <IconTerminal size={14} />
                {t("tab.terminals")}
              </button>
              <button
                className={`nav-tab ${activeSubTab === "files" ? "active" : ""}`}
                onClick={() => setHostSubTabs((p) => ({ ...p, [activeHost]: "files" }))}
              >
                <IconFolder size={14} />
                {t("tab.files")}
              </button>
            </div>
            <div className="row">
              {peerStatus && (
                <>
                  <span className={`badge ${peerStatus.connected ? "ok" : "warn"}`}>
                    {activeHost}
                    {peerStatus.host_version ? ` · v${peerStatus.host_version}` : ""} ·{" "}
                    {peerStatus.path_kind}
                    {peerStatus.rtt_ms !== null ? ` · ${peerStatus.rtt_ms.toFixed(1)} ms` : ""}
                  </span>
                  <button
                    className="btn"
                    disabled={upgrading}
                    title={t("tab.upgradeTitle")}
                    onClick={async (e) => {
                      const force = e.shiftKey;
                      setError(null);
                      setUpgradeInfo(null);
                      setUpgrading(true);
                      try {
                        const res = await api.upgradeHost(activeHost, undefined, force);
                        setUpgradeInfo(res.detail);
                        setReconnectSeq((n) => n + 1);
                        try {
                          setPeerStatus(await api.peerStatus(activeHost));
                        } catch {}
                      } catch (err) {
                        setError(String(err));
                      } finally {
                        setUpgrading(false);
                      }
                    }}
                  >
                    <IconArrowUp size={13} />
                    {upgrading
                      ? upPct !== null
                        ? t("tab.upgradingPct", { pct: upPct })
                        : t("tab.upgradingElapsed", { sec: upgradeElapsed })
                      : t("tab.upgrade")}
                  </button>
                </>
              )}
            </div>
          </header>
        )}

        <div className="content">
          {daemonDisconnected && (
            <div className="badge warn" style={{ display: "flex", alignItems: "center", justifyContent: "space-between" }}>
              <span>{t("app.daemonDisconnected")}</span>
            </div>
          )}
          {error && (
            <div className="error-banner">
              <span>{error}</span>
              <div className="row" style={{ gap: 6, flexShrink: 0 }}>
                {!upgrading &&
                  activeHost &&
                  /(--force|already|same version)/i.test(error) && (
                    <button
                      className="btn warn"
                      onClick={async () => {
                        setError(null);
                        setUpgradeInfo(null);
                        setUpgrading(true);
                        try {
                          const res = await api.upgradeHost(activeHost, undefined, true);
                          setUpgradeInfo(res.detail);
                          setReconnectSeq((n) => n + 1);
                          try {
                            setPeerStatus(await api.peerStatus(activeHost));
                          } catch {}
                        } catch (err) {
                          setError(String(err));
                        } finally {
                          setUpgrading(false);
                        }
                      }}
                    >
                      {t("tab.upgradeForce")}
                    </button>
                  )}
                <button className="banner-close" onClick={() => setError(null)}>
                  ×
                </button>
              </div>
            </div>
          )}
          {upgrading && (
            <div className="badge warn" style={{ display: "flex", alignItems: "center", justifyContent: "space-between" }}>
              <span>
                {peerStatus?.upgrade_stage === "restarting"
                  ? t("tab.upgradeRestarting", { host: activeHost ?? "", sec: upgradeElapsed })
                  : upPct !== null && upSent !== null && upTotal !== null
                    ? t("tab.upgradeProgress", {
                        host: activeHost ?? "",
                        pct: upPct,
                        sent: (upSent / 1048576).toFixed(1),
                        total: (upTotal / 1048576).toFixed(1),
                        speed: upSpeedKbps ? ` · ${upSpeedKbps} KB/s` : "",
                      })
                    : t("tab.upgradeWait", { host: activeHost ?? "", sec: upgradeElapsed })}
              </span>
            </div>
          )}
          {upgradeInfo && (
            <div className="badge ok" style={{ display: "flex", alignItems: "center", justifyContent: "space-between" }}>
              <span>{upgradeInfo}</span>
              <button className="banner-close" onClick={() => setUpgradeInfo(null)}>
                ×
              </button>
            </div>
          )}
          {!activeHost ? (
            <div className="card">{t("app.allSessionsClosed")}</div>
          ) : (
            <>
              <div
                style={{
                  display: activeSubTab === "screen" ? "flex" : "none",
                  flex: 1,
                  minHeight: 0,
                  flexDirection: "column",
                }}
              >
                <ScreenViewer
                  key={activeHost}
                  targetHost={activeHost}
                  initialSourceId={activeHost === initialHost ? initialSource : undefined}
                  upgrading={upgrading}
                  reconnectSeq={reconnectSeq}
                />
              </div>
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

function MainLauncherWindow({ theme, toggleTheme }: { theme: ThemeMode; toggleTheme: () => void }) {
  const { locale, setLocale, t } = useI18n();
  const [peers, setPeers] = useState<PeersList>({ saved: [], discovered: [] });
  const [selectedHost, setSelectedHost] = useState<string | null>(null);
  const [peerStatuses, setPeerStatuses] = useState<Record<string, PeerStatus>>({});
  const [section, setSection] = useState<MainSection>("computers");
  const [account, setAccount] = useState<AccountStatus | null>(null);
  const [localHostRunning, setLocalHostRunning] = useState(false);
  const [localHostBusy, setLocalHostBusy] = useState(false);

  const [ticketInput, setTicketInput] = useState("");
  const [pwEndpointId, setPwEndpointId] = useState("");
  const [pwValue, setPwValue] = useState("");
  const [pairMode, setPairMode] = useState<"ticket" | "password">("ticket");
  const [accountKeyInput, setAccountKeyInput] = useState("");
  const [showAccountToken, setShowAccountToken] = useState(false);
  const [copiedField, setCopiedField] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [daemonDisconnected, setDaemonDisconnected] = useState(false);
  const [supportStatus, setSupportStatus] = useState<SupportSessionStatus | null>(null);
  const daemonFailCountRef = useRef(0);
  const statusPollInFlightRef = useRef(false);

  const pollAllPeerStatuses = async (names: string[]) => {
    if (names.length === 0 || statusPollInFlightRef.current) return;
    statusPollInFlightRef.current = true;
    try {
      const results = await Promise.allSettled(
        names.map(async (name) => [name, await api.peerStatus(name)] as const),
      );
      setPeerStatuses((prev) => {
        const next = { ...prev };
        for (const r of results) {
          if (r.status === "fulfilled") {
            next[r.value[0]] = r.value[1];
          }
        }
        return next;
      });
    } finally {
      statusPollInFlightRef.current = false;
    }
  };

  useEffect(() => {
    void api.supportSessionStatus().then(setSupportStatus).catch(() => {});
    const unlisten = api.onSupportSessionEnded(() => setSupportStatus(null));
    return () => {
      void unlisten.then((u) => u());
    };
  }, []);

  const copyText = (field: string, value: string | null | undefined) => {
    if (!value) return;
    void navigator.clipboard.writeText(value).then(() => {
      setCopiedField(field);
      window.setTimeout(() => setCopiedField((cur) => (cur === field ? null : cur)), 1800);
    });
  };

  const refreshPeers = async () => {
    try {
      const list = await api.listPeers(true);
      daemonFailCountRef.current = 0;
      setDaemonDisconnected(false);
      setPeers(list);
      if (!selectedHost && list.saved.length > 0) {
        setSelectedHost(list.saved[0].name);
      }
    } catch (e) {
      daemonFailCountRef.current += 1;
      if (daemonFailCountRef.current >= 2) {
        setDaemonDisconnected(true);
      }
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

  const savedNamesKey = peers.saved.map((p) => p.name).join("\0");

  useEffect(() => {
    const names = savedNamesKey ? savedNamesKey.split("\0") : [];
    if (names.length === 0) {
      setPeerStatuses({});
      return;
    }
    void pollAllPeerStatuses(names);
    const t = window.setInterval(() => void pollAllPeerStatuses(names), 6000);
    return () => window.clearInterval(t);
  }, [savedNamesKey]);

  useEffect(() => {
    if (!selectedHost) return;
    const pollStatus = async () => {
      try {
        const st = await api.peerStatus(selectedHost);
        setPeerStatuses((prev) => ({ ...prev, [selectedHost]: st }));
      } catch {}
    };
    void pollStatus();
    const t = window.setInterval(() => void pollStatus(), 3000);
    return () => window.clearInterval(t);
  }, [selectedHost]);

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="sidebar-header">
          <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8 }}>
            <span>natmux</span>
            <div className="row" style={{ gap: 4, flexWrap: "nowrap" }}>
              <select
                className="select"
                style={{ padding: "2px 4px", fontSize: 10, fontWeight: 600 }}
                title={t("app.language")}
                value={locale}
                onChange={(e) => setLocale(e.target.value as typeof locale)}
              >
                {SUPPORTED_LOCALES.map((l) => (
                  <option key={l.code} value={l.code}>
                    {l.label}
                  </option>
                ))}
              </select>
              <button
                className="btn icon"
                style={{ padding: "2px 5px" }}
                title={theme === "dark" ? t("app.lightTheme") : t("app.darkTheme")}
                onClick={toggleTheme}
              >
                {theme === "dark" ? <IconSun size={12} /> : <IconMoon size={12} />}
              </button>
            </div>
          </div>
          <button
            className={`btn ${localHostRunning ? "ok" : ""}`}
            style={{ width: "100%", justifyContent: "center", padding: "4px 8px", fontSize: 11 }}
            disabled={localHostBusy}
            title={t("app.hostToggleTitle")}
            onClick={async () => {
              setLocalHostBusy(true);
              try {
                if (localHostRunning) await api.hostStop();
                else await api.hostStart();
              } catch (e) {
                setError(String(e));
              } finally {
                await refreshLocalHost();
                setLocalHostBusy(false);
              }
            }}
          >
            <span className={`dot ${localHostRunning ? "online" : ""}`} />
            {localHostBusy ? "..." : localHostRunning ? t("app.hostOn") : t("app.hostOff")}
          </button>
        </div>

        <div className="nav-tabs" style={{ flexDirection: "column", gap: 2 }}>
          <button
            className={`nav-tab ${section === "computers" ? "active" : ""}`}
            onClick={() => setSection("computers")}
          >
            <IconMonitor size={14} />
            {t("app.computers")}
          </button>
          <button
            className={`nav-tab ${section === "local_host" ? "active" : ""}`}
            onClick={() => setSection("local_host")}
          >
            <IconServer size={14} />
            {t("app.thisPcHost")}
          </button>
          <button
            className={`nav-tab ${section === "account" ? "active" : ""}`}
            onClick={() => setSection("account")}
          >
            <IconUser size={14} />
            {t("app.account")}
          </button>
        </div>
      </aside>

      <main className="main-area">
        <div className="content">
          {supportStatus?.active && (
            <div
              style={{
                display: "flex",
                alignItems: "center",
                justifyContent: "space-between",
                gap: 10,
                padding: "8px 12px",
                borderRadius: 6,
                background: "#b42318",
                color: "#ffffff",
                fontWeight: 600,
                fontSize: 12,
              }}
            >
              <span>
                {t("support.activeBanner", {
                  label: supportStatus.label,
                  role: supportStatus.role,
                })}
              </span>
              <button
                className="btn"
                style={{
                  background: "#ffffff",
                  color: "#b42318",
                  borderColor: "#ffffff",
                  fontWeight: 700,
                }}
                onClick={async () => {
                  await api.stopSupportSession();
                  setSupportStatus(null);
                }}
              >
                {t("support.stopBtn")}
              </button>
            </div>
          )}
          {daemonDisconnected && (
            <div className="badge warn" style={{ display: "flex", alignItems: "center", justifyContent: "space-between" }}>
              <span>{t("app.daemonDisconnected")}</span>
            </div>
          )}
          {error && (
            <div className="error-banner">
              <span>{error}</span>
              <button className="banner-close" onClick={() => setError(null)}>
                ×
              </button>
            </div>
          )}

          {section === "local_host" ? (
            <HostPanel onSupportChanged={setSupportStatus} />
          ) : section === "account" ? (
            <div className="card" style={{ display: "flex", flexDirection: "column", gap: 10, maxWidth: 560 }}>
              <strong>{t("account.title")}</strong>
              {account?.initialized ? (
                <>
                  <div className="row">
                    <span className="badge ok" style={{ flex: 1, fontFamily: "monospace", wordBreak: "break-all" }}>
                      Account ID: {account.account_id}
                    </span>
                    <button
                      className="btn"
                      title={t("account.copyIdTitle")}
                      onClick={() => copyText("id", account.account_id)}
                    >
                      <IconCopy size={13} />
                      {copiedField === "id" ? t("account.copied") : t("account.copy")}
                    </button>
                  </div>
                  {account.key_token && (
                    <div className="row">
                      <input
                        className="input"
                        readOnly
                        type={showAccountToken ? "text" : "password"}
                        style={{ flex: 1, fontFamily: "monospace" }}
                        value={account.key_token}
                        title={t("account.keyTitle")}
                      />
                      <button
                        className="btn"
                        onClick={() => setShowAccountToken((v) => !v)}
                      >
                        {showAccountToken ? t("account.hide") : t("account.show")}
                      </button>
                      <button
                        className="btn primary"
                        title={t("account.copyKeyTitle")}
                        onClick={() => copyText("token", account.key_token)}
                      >
                        <IconCopy size={13} />
                        {copiedField === "token" ? t("account.copied") : t("account.copyKey")}
                      </button>
                    </div>
                  )}
                  <div style={{ fontSize: 12, color: "var(--muted)" }}>
                    {t("account.syncedHosts", { count: account.synced_peers })}
                  </div>
                  <button
                    className="btn danger"
                    onClick={async () => {
                      await api.accountLogout();
                      await refreshAccount();
                    }}
                  >
                    <IconLogOut size={13} />
                    {t("account.logout")}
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
                    {t("account.create")}
                  </button>
                  <div className="row">
                    <input
                      className="input"
                      style={{ flex: 1 }}
                      placeholder={t("account.loginPlaceholder")}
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
                      {t("account.login")}
                    </button>
                  </div>
                </>
              )}
            </div>
          ) : (
            <div style={{ display: "flex", flexDirection: "column", gap: 8, flex: 1, minHeight: 0 }}>
              <div className="card" style={{ display: "flex", flexDirection: "column", gap: 6 }}>
                <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between" }}>
                  <strong style={{ fontSize: 12 }}>{t("peers.addHost")}</strong>
                  <div style={{ display: "flex", gap: 4 }}>
                    <button
                      className={`btn ${pairMode === "ticket" ? "primary" : ""}`}
                      style={{ padding: "2px 8px", fontSize: 11 }}
                      onClick={() => setPairMode("ticket")}
                    >
                      {t("peers.ticket")}
                    </button>
                    <button
                      className={`btn ${pairMode === "password" ? "primary" : ""}`}
                      style={{ padding: "2px 8px", fontSize: 11 }}
                      onClick={() => setPairMode("password")}
                    >
                      {t("peers.password")}
                    </button>
                  </div>
                </div>
                {pairMode === "ticket" ? (
                  <div className="row">
                    <input
                      className="input"
                      style={{ flex: 1 }}
                      placeholder={t("peers.ticketPlaceholder")}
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
                      <IconPlus size={13} />
                      {t("peers.pair")}
                    </button>
                  </div>
                ) : (
                  <div className="row">
                    <input
                      className="input"
                      style={{ flex: 2, minWidth: 140 }}
                      placeholder={t("peers.endpointPlaceholder")}
                      value={pwEndpointId}
                      onChange={(e) => setPwEndpointId(e.target.value)}
                    />
                    <input
                      className="input"
                      type="password"
                      style={{ flex: 1, minWidth: 100 }}
                      placeholder={t("peers.hostPasswordPlaceholder")}
                      value={pwValue}
                      onChange={(e) => setPwValue(e.target.value)}
                    />
                    <button
                      className="btn primary"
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
                      <IconPlus size={13} />
                      {t("peers.signIn")}
                    </button>
                  </div>
                )}
              </div>

              <div className="card" style={{ flex: 1, display: "flex", flexDirection: "column", gap: 6, overflowY: "auto" }}>
                <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between" }}>
                  <strong>{t("peers.savedCount", { count: peers.saved.length })}</strong>
                  <span style={{ fontSize: 11, color: "var(--muted)" }}>
                    {t("peers.doubleClickHint")}
                  </span>
                </div>
                {peers.saved.length === 0 ? (
                  <div style={{ color: "var(--muted)", fontSize: 12, padding: "12px 0" }}>
                    {t("peers.empty")}
                  </div>
              ) : (
                peers.saved.map((p) => {
                  const active = selectedHost === p.name;
                  const st = peerStatuses[p.name] ?? null;
                  const isOnline = st ? st.connected : p.connected;
                  return (
                    <div
                      key={p.endpoint_id}
                      className={`peer-item ${active ? "active" : ""}`}
                      onClick={() => setSelectedHost(p.name)}
                      onDoubleClick={() => void api.openSessionWindow(p.name)}
                    >
                      <div style={{ display: "flex", flexDirection: "column", gap: 2, minWidth: 0 }}>
                        <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
                          <span className={`dot ${isOnline ? "online" : ""}`} style={{ marginRight: 0 }} />
                          <strong style={{ fontSize: 13 }}>{p.name}</strong>
                          {st && (st.connected || active) && (
                            <span className={`badge ${st.connected ? "ok" : "warn"}`}>
                              {st.host_version ? `v${st.host_version} · ` : ""}
                              {st.path_kind}
                              {st.rtt_ms !== null ? ` · ${st.rtt_ms.toFixed(1)} ms` : ""}
                            </span>
                          )}
                        </div>
                        <span style={{ fontSize: 11, color: "var(--muted)", fontFamily: "monospace" }}>
                          {p.endpoint_id.slice(0, 18)}…{p.endpoint_id.slice(-6)}
                        </span>
                      </div>
                      <div className="row" style={{ gap: 6, flexShrink: 0 }}>
                        <button
                          className="btn primary"
                          title={t("peers.manageTitle")}
                          onClick={(e) => {
                            e.stopPropagation();
                            void api.openSessionWindow(p.name);
                          }}
                        >
                          <IconPlay size={12} />
                          {t("peers.manage")}
                        </button>
                        <button
                          className="btn danger icon"
                          title={t("peers.deleteTitle")}
                          onClick={async (e) => {
                            e.stopPropagation();
                            await api.forgetPeer(p.name);
                            if (selectedHost === p.name) setSelectedHost(null);
                            await refreshPeers();
                          }}
                        >
                          <IconTrash size={13} />
                        </button>
                      </div>
                    </div>
                  );
                })
              )}

              {peers.discovered.length > 0 && (
                <div style={{ marginTop: 6, borderTop: "1px solid var(--border)", paddingTop: 8 }}>
                  <strong style={{ fontSize: 12 }}>{t("peers.discoveredLan", { count: peers.discovered.length })}</strong>
                  {peers.discovered.map((d) => (
                    <div
                      key={d.endpoint_id}
                      className="peer-item"
                      onClick={() => {
                        setPwEndpointId(d.endpoint_id);
                        setPairMode("password");
                      }}
                    >
                      <span style={{ fontFamily: "monospace", fontSize: 12 }}>{d.endpoint_id.slice(0, 20)}…</span>
                      <span style={{ fontSize: 11, color: "var(--muted)" }}>{t("peers.clickForPassword")}</span>
                    </div>
                  ))}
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
  const [theme, toggleTheme] = useTheme();
  const params = new URLSearchParams(window.location.search);
  const winKind = params.get("window");
  const initialHost = params.get("host") ?? "";
  const initialSource = params.get("source") ?? undefined;
  return (
    <I18nProvider>
      {winKind === "session" ? (
        <SessionWindow
          initialHost={initialHost}
          initialSource={initialSource}
          theme={theme}
          toggleTheme={toggleTheme}
        />
      ) : (
        <MainLauncherWindow theme={theme} toggleTheme={toggleTheme} />
      )}
    </I18nProvider>
  );
}
