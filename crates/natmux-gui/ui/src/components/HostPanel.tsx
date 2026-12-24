import { useEffect, useRef, useState } from "react";
import QRCode from "qrcode";
import { Terminal } from "@xterm/xterm";
import { FitAddon } from "@xterm/addon-fit";
import "@xterm/xterm/css/xterm.css";
import {
  api,
  type HostOverview,
  type HostTicket,
  type PtyOutputEvent,
  type SupportInviteInfo,
  type SupportSessionStatus,
} from "../api/tauri";
import { useI18n } from "../i18n";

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

export function HostPanel({
  onSupportChanged,
}: {
  onSupportChanged?: (status: SupportSessionStatus | null) => void;
} = {}) {
  const { t } = useI18n();
  const [supportInput, setSupportInput] = useState("");
  const [supportRvUrl, setSupportRvUrl] = useState("");
  const [supportBusy, setSupportBusy] = useState(false);
  const [supportError, setSupportError] = useState<string | null>(null);
  const [pendingInvite, setPendingInvite] = useState<SupportInviteInfo | null>(null);
  const [overview, setOverview] = useState<HostOverview | null>(null);
  const [ticket, setTicket] = useState<HostTicket | null>(null);
  const [qrUrl, setQrUrl] = useState<string | null>(null);
  const [role, setRole] = useState("terminal");
  const [ephemeral, setEphemeral] = useState(false);
  const [sessionTtlMins, setSessionTtlMins] = useState(60);
  const [password, setPassword] = useState("");
  const [hostBusy, setHostBusy] = useState(false);
  const [vddStatus, setVddStatus] = useState<{
    supported: boolean;
    available: boolean;
    driver_name: string | null;
  } | null>(null);
  const [vddInstalling, setVddInstalling] = useState(false);
  const [vddUninstalling, setVddUninstalling] = useState(false);
  const [vddProgress, setVddProgress] = useState<{
    phase: string;
    percent: number | null;
    detail: string | null;
  } | null>(null);
  const [vddElapsedSec, setVddElapsedSec] = useState(0);
  const [msg, setMsg] = useState<string | null>(null);
  const [mirrorTabs, setMirrorTabs] = useState<MirrorTab[]>([]);
  const [activeSid, setActiveSid] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    let unlisten: (() => void) | null = null;
    void api.onVddInstallProgress((ev) => {
      if (active) setVddProgress(ev);
    }).then((fn) => {
      if (active) unlisten = fn;
      else fn();
    });
    return () => {
      active = false;
      if (unlisten) unlisten();
    };
  }, []);

  useEffect(() => {
    if (!vddInstalling) {
      setVddElapsedSec(0);
      return;
    }
    const id = window.setInterval(() => setVddElapsedSec((s) => s + 1), 1000);
    return () => window.clearInterval(id);
  }, [vddInstalling]);

  const formatVddPhase = (p: { phase: string; percent: number | null; detail: string | null } | null) => {
    if (!p) return t("host.vddInstallingMsg");
    switch (p.phase) {
      case "checking":
        return t("host.vddPhaseChecking");
      case "fetching_release":
        return t("host.vddPhaseFetching");
      case "downloading":
        return t("host.vddPhaseDownloading", {
          pct: p.percent !== null ? `${p.percent}%${p.detail ? ` (${p.detail})` : ""}` : "",
        });
      case "waiting_uac":
        return t("host.vddPhaseWaitingUac");
      case "installing":
        return t("host.vddPhaseInstalling");
      case "verifying":
        return t("host.vddPhaseVerifying");
      default:
        return t("host.vddInstallingMsg");
    }
  };

  const formatVddError = (err: unknown) => {
    const raw = String(err);
    if (raw.includes("UAC_CANCELLED:")) return t("host.vddErrorCancelled");
    if (raw.includes("NETWORK_ERROR:")) return t("host.vddErrorNetwork");
    if (raw.includes("RATE_LIMITED:")) return t("host.vddErrorRateLimit");
    if (raw.includes("REBOOT_REQUIRED:")) return t("host.vddErrorReboot");
    return t("host.vddInstallError", { err: raw });
  };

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
    const t = await api.hostPairTicket(
      role,
      undefined,
      ephemeral,
      ephemeral ? sessionTtlMins * 60 : undefined,
    );
    setTicket(t);
    const dataUrl = await QRCode.toDataURL(t.ticket, { width: 180, margin: 1 });
    setQrUrl(dataUrl);
  };

  const inspectSupport = async () => {
    setSupportError(null);
    setSupportBusy(true);
    try {
      const info = await api.inspectSupportCode(supportInput.trim(), supportRvUrl.trim() || undefined);
      setPendingInvite(info);
    } catch (e) {
      setSupportError(String(e));
    } finally {
      setSupportBusy(false);
    }
  };

  const confirmSupportJoin = async () => {
    if (!pendingInvite) return;
    setSupportError(null);
    setSupportBusy(true);
    try {
      const status = await api.joinSupportSession(
        supportInput.trim(),
        supportRvUrl.trim() || undefined,
      );
      setPendingInvite(null);
      setSupportInput("");
      onSupportChanged?.(status);
    } catch (e) {
      setSupportError(String(e));
    } finally {
      setSupportBusy(false);
    }
  };

  const supportCard = (
    <>
      <div className="card" style={{ display: "flex", flexDirection: "column", gap: 6 }}>
        <strong style={{ fontSize: 12 }}>{t("support.title")}</strong>
        <span style={{ fontSize: 11, color: "var(--muted)" }}>{t("support.hint")}</span>
        <div className="row" style={{ flexWrap: "wrap", gap: 6 }}>
          <input
            className="input"
            style={{ flex: 2, minWidth: 160 }}
            placeholder={t("support.codePlaceholder")}
            value={supportInput}
            onChange={(e) => setSupportInput(e.target.value)}
          />
          <input
            className="input"
            style={{ flex: 1, minWidth: 160 }}
            placeholder={t("support.rendezvousPlaceholder")}
            value={supportRvUrl}
            onChange={(e) => setSupportRvUrl(e.target.value)}
          />
          <button
            className="btn primary"
            disabled={!supportInput.trim() || supportBusy}
            onClick={() => void inspectSupport()}
          >
            {supportBusy ? "..." : t("support.connectBtn")}
          </button>
        </div>
        {supportError && (
          <span style={{ fontSize: 11, color: "var(--danger, #e5534b)" }}>{supportError}</span>
        )}
      </div>

      {pendingInvite && (
        <div
          style={{
            position: "fixed",
            inset: 0,
            background: "rgba(0,0,0,0.6)",
            display: "flex",
            alignItems: "center",
            justifyContent: "center",
            zIndex: 999,
          }}
        >
          <div
            className="card"
            style={{
              maxWidth: 440,
              width: "92%",
              display: "flex",
              flexDirection: "column",
              gap: 10,
              borderColor: "var(--warn)",
            }}
          >
            <strong style={{ fontSize: 14 }}>{t("support.consentTitle")}</strong>
            <div style={{ fontSize: 12, display: "flex", flexDirection: "column", gap: 4 }}>
              <div>
                <span style={{ color: "var(--muted)" }}>{t("support.consentLabel")}: </span>
                <strong>{pendingInvite.label}</strong>
              </div>
              <div>
                <span style={{ color: "var(--muted)" }}>{t("support.consentOperator")}: </span>
                <span style={{ fontFamily: "monospace", wordBreak: "break-all" }}>
                  {pendingInvite.operator_id}
                </span>
              </div>
              <div>
                <span style={{ color: "var(--muted)" }}>{t("support.consentRole")}: </span>
                <span className="badge warn">{pendingInvite.role}</span>
              </div>
              <div>
                <span style={{ color: "var(--muted)" }}>{t("support.consentTtl")}: </span>
                <span>
                  {pendingInvite.session_ttl_secs
                    ? `${Math.round(pendingInvite.session_ttl_secs / 60)} min`
                    : t("support.consentUntilClosed")}
                </span>
              </div>
            </div>
            <div className="badge warn" style={{ fontSize: 11 }}>
              {t("support.consentTemporary")}
            </div>
            <div className="row" style={{ justifyContent: "flex-end", gap: 8 }}>
              <button
                className="btn"
                disabled={supportBusy}
                onClick={() => setPendingInvite(null)}
              >
                {t("support.cancelBtn")}
              </button>
              <button
                className="btn primary"
                disabled={supportBusy}
                onClick={() => void confirmSupportJoin()}
              >
                {supportBusy ? "..." : t("support.allowBtn")}
              </button>
            </div>
          </div>
        </div>
      )}
    </>
  );

  if (!overview?.running) {
    return (
      <div className="card" style={{ display: "flex", flexDirection: "column", gap: 10, maxWidth: 560 }}>
        <strong>{t("host.offlineTitle")}</strong>
        <div style={{ fontSize: 12, color: "var(--muted)" }}>{t("host.offlineDesc")}</div>
        {overview?.endpoint_id && (
          <div className="row">
            <span className="badge" style={{ fontFamily: "monospace", fontSize: 11 }}>
              ID: {overview.endpoint_id.slice(0, 16)}…
            </span>
            <button
              className="btn"
              onClick={() => void navigator.clipboard.writeText(overview.endpoint_id!)}
            >
              {t("host.copyEndpointId")}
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
            {hostBusy ? t("host.starting") : t("host.start")}
          </button>
          <label className="row" style={{ fontSize: 12, gap: 6, cursor: "pointer" }}>
            <input
              type="checkbox"
              checked={Boolean(overview?.autostart_enabled)}
              onChange={(e) => void api.hostSetAutostart(e.target.checked)}
            />
            {t("host.autostartOs")}
          </label>
        </div>
        <div style={{ width: "100%", maxWidth: 620, marginTop: 12 }}>{supportCard}</div>
      </div>
    );
  }

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 10, flex: 1, minHeight: 0 }}>
      {supportCard}
      <div className="row card" style={{ justifyContent: "space-between", flexWrap: "wrap", gap: 8 }}>
        <div className="row" style={{ gap: 8 }}>
          <span className="badge ok">{t("host.active")}</span>
          {overview.endpoint_id && (
            <>
              <span className="badge" style={{ fontFamily: "monospace", fontSize: 11 }}>
                {overview.endpoint_id.slice(0, 16)}…
              </span>
              <button
                className="btn"
                onClick={() => {
                  void navigator.clipboard.writeText(overview.endpoint_id!);
                  setMsg(t("host.idCopied"));
                }}
              >
                {t("host.copyId")}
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
            {t("host.autostart")}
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
            {t("host.stop")}
          </button>
        </div>
      </div>
      {vddStatus?.supported && (
        <div className="card" style={{ display: "flex", flexDirection: "column", gap: 8 }}>
          <div className="row" style={{ justifyContent: "space-between", flexWrap: "wrap", gap: 8 }}>
            <div className="row" style={{ gap: 8 }}>
              <span style={{ fontSize: 12, fontWeight: 500 }}>{t("host.vddLabel")}</span>
              {vddStatus.available ? (
                <span className="badge ok">
                  {t("host.vddInstalled", { driver: vddStatus.driver_name ?? "Parsec VDD" })}
                </span>
              ) : (
                <span className="badge">{t("host.vddNotInstalled")}</span>
              )}
            </div>
            {vddStatus.available ? (
              <button
                className="btn danger"
                disabled={vddUninstalling}
                onClick={async () => {
                  if (!window.confirm(t("host.vddUninstallConfirm"))) return;
                  setVddUninstalling(true);
                  try {
                    const out = await api.uninstallVirtualDisplayDriver();
                    const probe = await api.probeVirtualDisplay();
                    setVddStatus(probe);
                    setMsg(out);
                  } catch (e) {
                    setMsg(formatVddError(e));
                  } finally {
                    setVddUninstalling(false);
                  }
                }}
              >
                {vddUninstalling ? t("host.vddUninstallingBtn") : t("host.vddUninstallBtn")}
              </button>
            ) : (
              <button
                className="btn primary"
                disabled={vddInstalling}
                onClick={async () => {
                  setVddInstalling(true);
                  setVddProgress({ phase: "checking", percent: null, detail: null });
                  setMsg(t("host.vddInstallingMsg"));
                  try {
                    const res = await api.installVirtualDisplayDriver();
                    setVddStatus(res);
                    setMsg(t("host.vddInstalledMsg"));
                  } catch (e) {
                    setMsg(formatVddError(e));
                  } finally {
                    setVddInstalling(false);
                    setVddProgress(null);
                  }
                }}
              >
                {vddInstalling ? t("host.vddInstallingBtn") : t("host.vddInstallBtn")}
              </button>
            )}
          </div>
          {vddInstalling && (
            <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
              <div className="row" style={{ justifyContent: "space-between", fontSize: 12 }}>
                <span>{formatVddPhase(vddProgress)}</span>
                <span style={{ opacity: 0.7 }}>{vddElapsedSec}s</span>
              </div>
              <div
                style={{
                  height: 6,
                  borderRadius: 999,
                  background: "rgba(148, 163, 184, 0.25)",
                  overflow: "hidden",
                }}
              >
                <div
                  style={{
                    height: "100%",
                    width: `${
                      vddProgress?.percent !== null && vddProgress?.percent !== undefined
                        ? vddProgress.percent
                        : vddProgress?.phase === "verifying"
                          ? 95
                          : vddProgress?.phase === "installing"
                            ? 80
                            : vddProgress?.phase === "waiting_uac"
                              ? 65
                              : vddProgress?.phase === "fetching_release"
                                ? 15
                                : 5
                    }%`,
                    background:
                      vddProgress?.phase === "waiting_uac" ? "#f59e0b" : "var(--accent, #3b82f6)",
                    transition: "width 0.25s ease",
                  }}
                />
              </div>
              {vddProgress?.phase === "waiting_uac" && (
                <div
                  style={{
                    fontSize: 12,
                    padding: "6px 10px",
                    borderRadius: 6,
                    background: "rgba(245, 158, 11, 0.14)",
                    border: "1px solid rgba(245, 158, 11, 0.4)",
                    color: "#fbbf24",
                  }}
                >
                  {t("host.vddUacHint")}
                </div>
              )}
            </div>
          )}
        </div>
      )}
      <div className="row card" style={{ flexWrap: "wrap", gap: 8 }}>
        <select className="select" value={role} onChange={(e) => setRole(e.target.value)}>
          <option value="viewer">viewer</option>
          <option value="diagnostic">{t("host.roleDiagnostic")}</option>
          <option value="terminal">terminal</option>
          <option value="agent">agent</option>
          <option value="admin">admin</option>
        </select>
        <label className="check" style={{ fontSize: 12 }}>
          <input
            type="checkbox"
            checked={ephemeral}
            onChange={(e) => setEphemeral(e.target.checked)}
          />
          {t("host.ephemeralSession")}
        </label>
        {ephemeral && (
          <select
            className="select"
            value={sessionTtlMins}
            title={t("host.sessionTtl")}
            onChange={(e) => setSessionTtlMins(Number(e.target.value))}
          >
            <option value={30}>30m</option>
            <option value={60}>60m</option>
            <option value={120}>120m</option>
          </select>
        )}
        <button className="btn primary" onClick={() => void mintTicket()}>
          {t("host.createQrTicket")}
        </button>
        <input
          className="input"
          type="password"
          placeholder={t("host.newPasswordPlaceholder")}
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
          {t("host.setPassword")}
        </button>
        {msg && <span className="badge ok">{msg}</span>}
      </div>

      {ticket && (
        <div className="row card">
          {qrUrl && <img src={qrUrl} alt="Pairing QR" style={{ borderRadius: 6 }} />}
          <div style={{ flex: 1, minWidth: 0 }}>
            <div style={{ fontSize: 12, color: "var(--muted)" }}>
              {t("host.oneTimeTicket", { role: ticket.role })}
            </div>
            <input className="input" style={{ width: "100%", marginTop: 4 }} readOnly value={ticket.ticket} />
          </div>
        </div>
      )}

      {overview.pending_confirmations.length > 0 && (
        <div className="card" style={{ borderColor: "var(--warn)" }}>
          <strong>{t("host.confirmations")}</strong>
          {overview.pending_confirmations.map((c) => (
            <div key={c.id} className="row" style={{ marginTop: 6 }}>
              <span>
                [{c.kind}] {c.peer_name} {c.detail ? `— ${c.detail}` : ""}
              </span>
              <button
                className="btn primary"
                onClick={() => void api.hostRespondConfirmation(c.id, true)}
              >
                {t("host.allow")}
              </button>
              <button
                className="btn danger"
                onClick={() => void api.hostRespondConfirmation(c.id, false)}
              >
                {t("host.deny")}
              </button>
            </div>
          ))}
        </div>
      )}

      <div className="row card">
        <strong style={{ fontSize: 12 }}>{t("host.authorizedClients", { count: overview.peers.length })}</strong>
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
        <strong style={{ fontSize: 12 }}>{t("host.activePtySessions")}</strong>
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
