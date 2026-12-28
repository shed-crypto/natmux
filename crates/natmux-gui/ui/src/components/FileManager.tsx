import { useEffect, useState } from "react";
import { api, type FsEntry } from "../api/tauri";
import { useI18n } from "../i18n";
import { IconFolder, IconPlus, IconRefresh, IconTrash } from "./Icons";

function formatSize(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

interface Props {
  targetHost: string;
}

export function FileManager({ targetHost }: Props) {
  const { t } = useI18n();
  const [localPath, setLocalPath] = useState("");
  const [localEntries, setLocalEntries] = useState<FsEntry[]>([]);
  const [selectedLocal, setSelectedLocal] = useState<string | null>(null);

  const [remotePath, setRemotePath] = useState("~");
  const [remoteEntries, setRemoteEntries] = useState<FsEntry[]>([]);
  const [selectedRemote, setSelectedRemote] = useState<string | null>(null);

  const [status, setStatus] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [creatingDir, setCreatingDir] = useState(false);
  const [newDirName, setNewDirName] = useState("");
  const [showHidden, setShowHidden] = useState(false);

  const isEntryVisible = (e: FsEntry) =>
    showHidden || (!e.name.startsWith(".") && !(e.is_symlink && e.is_dir));
  const visibleLocalEntries = localEntries.filter(isEntryVisible);
  const visibleRemoteEntries = remoteEntries.filter(isEntryVisible);

  const loadLocal = async (path?: string) => {
    try {
      const res = await api.listLocalDir(path);
      setLocalPath(res.path);
      setLocalEntries(res.entries);
      setSelectedLocal(null);
    } catch (e) {
      setError(String(e));
    }
  };

  const loadRemote = async (path: string, allowFallback = false) => {
    try {
      setError(null);
      const list = await api.listRemoteDir(targetHost, path);
      setRemotePath(path);
      setRemoteEntries(list);
      setSelectedRemote(null);
    } catch (e) {
      if (allowFallback && path === "~") {
        for (const candidate of ["home", "default", "C:/", "c", "f"]) {
          try {
            const list = await api.listRemoteDir(targetHost, candidate);
            setRemotePath(candidate);
            setRemoteEntries(list);
            setSelectedRemote(null);
            return;
          } catch {}
        }
      }
      setError(String(e));
    }
  };

  useEffect(() => {
    void loadLocal();
    void loadRemote(remotePath, true);
  }, [targetHost]);

  const submitNewDir = async () => {
    const trimmed = newDirName.trim();
    if (!trimmed) return;
    try {
      setError(null);
      await api.remoteMkdir(targetHost, joinPath(remotePath, trimmed, "/"));
      setCreatingDir(false);
      setNewDirName("");
      await loadRemote(remotePath);
    } catch (err) {
      setError(String(err));
    }
  };

  const joinPath = (base: string, name: string, sep: string) => {
    if (base === "/" && /^[A-Za-z]:$/.test(name)) {
      return `${name}${sep}`;
    }
    return base.endsWith(sep) ? `${base}${name}` : `${base}${sep}${name}`;
  };

  const parentPath = (p: string, sep: string) => {
    if (p === "/" || p === "~") return "/";
    if (/^[A-Za-z]:[/\\]?$/.test(p)) return "/";
    const trimmed = p.length > 3 && p.endsWith(sep) ? p.slice(0, -1) : p;
    const idx = trimmed.lastIndexOf(sep);
    if (idx === 2 && /^[A-Za-z]:/.test(trimmed)) return trimmed.slice(0, 3);
    if (idx > 0) return trimmed.slice(0, idx);
    if (idx === 0) return "/";
    return trimmed;
  };

  const handleUpload = async (localFilePath?: string) => {
    const src = localFilePath ?? (selectedLocal ? joinPath(localPath, selectedLocal, "\\") : null);
    if (!src) return;
    const fileName = src.split(/[/\\]/).pop() || "upload.bin";
    const dst = joinPath(remotePath, fileName, "/");
    try {
      setError(null);
      setStatus(t("files.uploading", { name: fileName }));
      const bytes = await api.uploadFile(targetHost, src, dst);
      setStatus(t("files.uploaded", { name: fileName, bytes }));
      await loadRemote(remotePath);
    } catch (e) {
      setStatus(null);
      setError(String(e));
    }
  };

  const handleDownload = async () => {
    if (!selectedRemote) return;
    const src = joinPath(remotePath, selectedRemote, "/");
    const dst = joinPath(localPath, selectedRemote, "\\");
    try {
      setError(null);
      setStatus(t("files.downloading", { name: selectedRemote }));
      const bytes = await api.downloadFile(targetHost, src, dst);
      setStatus(t("files.downloaded", { name: selectedRemote, bytes }));
      await loadLocal(localPath);
    } catch (e) {
      setStatus(null);
      setError(String(e));
    }
  };

  return (
    <>
      {error && (
        <div className="error-banner">
          <span>{error}</span>
          <button className="banner-close" onClick={() => setError(null)}>
            ×
          </button>
        </div>
      )}
      {status && (
        <div className="badge ok" style={{ display: "flex", alignItems: "center", justifyContent: "space-between" }}>
          <span>{status}</span>
          <button className="banner-close" onClick={() => setStatus(null)}>
            ×
          </button>
        </div>
      )}

      <div className="dual-pane">
        <div className="pane">
          <div className="row" style={{ justifyContent: "space-between" }}>
            <strong style={{ fontSize: 12 }}>{t("files.localPc")}</strong>
            <div className="row" style={{ gap: 8 }}>
              <label className="check" style={{ fontSize: 11 }} title={t("files.showHiddenTitle")}>
                <input
                  type="checkbox"
                  checked={showHidden}
                  onChange={(e) => setShowHidden(e.target.checked)}
                />
                {t("files.showHidden")}
              </label>
              <button
                className="btn primary"
                disabled={!selectedLocal}
                title={t("files.sendTitle")}
                onClick={() => void handleUpload()}
              >
                {t("files.sendBtn")}
              </button>
            </div>
          </div>
          <div className="row">
            <button
              className="btn icon"
              title={t("files.drivesTitle")}
              onClick={() => void loadLocal("/")}
            >
              {t("files.drives")}
            </button>
            <button
              className="btn icon"
              title={t("files.homeTitle")}
              onClick={() => void loadLocal()}
            >
              <IconFolder size={13} />
            </button>
            <button
              className="btn icon"
              title={t("files.upTitle")}
              onClick={() => void loadLocal(parentPath(localPath, "\\"))}
            >
              ↑
            </button>
            <input
              className="input"
              style={{ flex: 1, minWidth: 0 }}
              value={localPath}
              onChange={(e) => setLocalPath(e.target.value)}
              onKeyDown={(e) => e.key === "Enter" && void loadLocal(localPath)}
            />
            <button
              className="btn icon"
              title={t("files.refreshTitle")}
              onClick={() => void loadLocal(localPath)}
            >
              <IconRefresh size={13} />
            </button>
          </div>
          {creatingDir && (
            <div className="row" style={{ gap: 4 }}>
              <input
                className="input"
                autoFocus
                placeholder={t("files.createFolderPlaceholder")}
                style={{ flex: 1, minWidth: 0 }}
                value={newDirName}
                onChange={(e) => setNewDirName(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === "Escape") {
                    setCreatingDir(false);
                    setNewDirName("");
                  } else if (e.key === "Enter") {
                    void submitNewDir();
                  }
                }}
              />
              <button
                className="btn primary"
                disabled={!newDirName.trim()}
                onClick={() => void submitNewDir()}
              >
                OK
              </button>
              <button
                className="btn icon"
                title={t("files.cancel")}
                onClick={() => {
                  setCreatingDir(false);
                  setNewDirName("");
                }}
              >
                ×
              </button>
            </div>
          )}
          <div className="file-list">
            {visibleLocalEntries.map((e) => (
              <div
                key={e.name}
                className={`file-row ${selectedLocal === e.name ? "selected" : ""}`}
                onClick={() => setSelectedLocal(e.name)}
                onDoubleClick={() => {
                  if (e.is_dir) void loadLocal(joinPath(localPath, e.name, "\\"));
                }}
              >
                <span style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                  {e.is_symlink ? "🔗 " : e.is_dir ? "📁 " : "📄 "}
                  {e.name}
                </span>
                <span style={{ color: "var(--muted)", flexShrink: 0, marginLeft: 8 }}>
                  {e.is_dir ? (e.is_symlink ? t("files.linkLabel") : t("files.folderLabel")) : formatSize(e.size)}
                </span>
              </div>
            ))}
          </div>
        </div>

        <div
          className="pane"
          onDragOver={(e) => e.preventDefault()}
          onDrop={(e) => {
            e.preventDefault();
            const f = e.dataTransfer.files?.[0] as (File & { path?: string }) | undefined;
            if (f?.path) void handleUpload(f.path);
          }}
        >
          <div className="row" style={{ justifyContent: "space-between" }}>
            <strong style={{ fontSize: 12 }}>{t("files.remotePc", { host: targetHost })}</strong>
            <div className="row" style={{ gap: 4 }}>
              <button
                className="btn primary"
                disabled={!selectedRemote}
                title={t("files.receiveTitle")}
                onClick={() => void handleDownload()}
              >
                {t("files.receiveBtn")}
              </button>
              <button
                className="btn icon"
                title={t("files.createFolderTitle")}
                disabled={remotePath === "/"}
                onClick={() => {
                  setCreatingDir((v) => !v);
                  setNewDirName("");
                }}
              >
                <IconPlus size={13} />
              </button>
              <button
                className="btn danger icon"
                disabled={!selectedRemote}
                title={t("files.deleteTitle")}
                onClick={async () => {
                  if (!selectedRemote) return;
                  try {
                    setError(null);
                    await api.remoteRemove(targetHost, joinPath(remotePath, selectedRemote, "/"), true);
                    await loadRemote(remotePath);
                  } catch (err) {
                    setError(String(err));
                  }
                }}
              >
                <IconTrash size={13} />
              </button>
            </div>
          </div>
          <div className="row">
            <button
              className="btn icon"
              title={`${t("files.drivesTitle")} (/)`}
              onClick={() => {
                setCreatingDir(false);
                void loadRemote("/");
              }}
            >
              {t("files.drives")}
            </button>
            <button
              className="btn icon"
              title={`${t("files.homeTitle")} (~)`}
              onClick={() => {
                setCreatingDir(false);
                void loadRemote("~");
              }}
            >
              <IconFolder size={13} />
            </button>
            <button
              className="btn icon"
              title={t("files.upTitle")}
              onClick={() => void loadRemote(parentPath(remotePath, "/"))}
            >
              ↑
            </button>
            <input
              className="input"
              style={{ flex: 1, minWidth: 0 }}
              value={remotePath}
              onChange={(e) => setRemotePath(e.target.value)}
              onKeyDown={(e) => e.key === "Enter" && void loadRemote(remotePath)}
            />
            <button
              className="btn icon"
              title={t("files.refreshTitle")}
              onClick={() => void loadRemote(remotePath)}
            >
              <IconRefresh size={13} />
            </button>
          </div>
          {creatingDir && (
            <div className="row" style={{ gap: 4 }}>
              <input
                className="input"
                autoFocus
                placeholder={t("files.createFolderPlaceholder")}
                style={{ flex: 1, minWidth: 0 }}
                value={newDirName}
                onChange={(e) => setNewDirName(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === "Escape") {
                    setCreatingDir(false);
                    setNewDirName("");
                  } else if (e.key === "Enter") {
                    void submitNewDir();
                  }
                }}
              />
              <button
                className="btn primary"
                disabled={!newDirName.trim()}
                onClick={() => void submitNewDir()}
              >
                OK
              </button>
              <button
                className="btn icon"
                title={t("files.cancel")}
                onClick={() => {
                  setCreatingDir(false);
                  setNewDirName("");
                }}
              >
                ×
              </button>
            </div>
          )}
          <div className="file-list">
            {visibleRemoteEntries.map((e) => (
              <div
                key={e.name}
                className={`file-row ${selectedRemote === e.name ? "selected" : ""}`}
                onClick={() => setSelectedRemote(e.name)}
                onDoubleClick={() => {
                  if (e.is_dir) void loadRemote(joinPath(remotePath, e.name, "/"));
                }}
              >
                <span style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                  {e.is_symlink ? "🔗 " : e.is_dir ? "📁 " : "📄 "}
                  {e.name}
                </span>
                <span style={{ color: "var(--muted)", flexShrink: 0, marginLeft: 8 }}>
                  {e.is_dir ? (e.is_symlink ? t("files.linkLabel") : t("files.folderLabel")) : formatSize(e.size)}
                </span>
              </div>
            ))}
          </div>
        </div>
      </div>
    </>
  );
}
