import { useEffect, useState } from "react";
import { api, type FsEntry } from "../api/tauri";

interface Props {
  targetHost: string;
}

export function FileManager({ targetHost }: Props) {
  const [localPath, setLocalPath] = useState("");
  const [localEntries, setLocalEntries] = useState<FsEntry[]>([]);
  const [selectedLocal, setSelectedLocal] = useState<string | null>(null);

  const [remotePath, setRemotePath] = useState("~");
  const [remoteEntries, setRemoteEntries] = useState<FsEntry[]>([]);
  const [selectedRemote, setSelectedRemote] = useState<string | null>(null);

  const [status, setStatus] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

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

  const joinPath = (base: string, name: string, sep: string) =>
    base.endsWith(sep) ? `${base}${name}` : `${base}${sep}${name}`;

  const parentPath = (p: string, sep: string) => {
    const idx = p.lastIndexOf(sep);
    return idx > 0 ? p.slice(0, idx) : p;
  };

  const handleUpload = async (localFilePath?: string) => {
    const src = localFilePath ?? (selectedLocal ? joinPath(localPath, selectedLocal, "\\") : null);
    if (!src) return;
    const fileName = src.split(/[/\\]/).pop() || "upload.bin";
    const dst = joinPath(remotePath, fileName, "/");
    try {
      setError(null);
      setStatus(`Завантаження ${fileName}...`);
      const bytes = await api.uploadFile(targetHost, src, dst);
      setStatus(`Завантажено ${fileName} (${bytes} байт)`);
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
      setStatus(`Скачування ${selectedRemote}...`);
      const bytes = await api.downloadFile(targetHost, src, dst);
      setStatus(`Скачано ${selectedRemote} (${bytes} байт)`);
      await loadLocal(localPath);
    } catch (e) {
      setStatus(null);
      setError(String(e));
    }
  };

  return (
    <>
      {error && <div className="error-banner">{error}</div>}
      {status && <div className="badge ok">{status}</div>}

      <div className="split-panes">
        <div className="pane">
          <div className="row">
            <strong style={{ fontSize: 13 }}>Локальна ФС</strong>
            <input
              className="input"
              style={{ flex: 1 }}
              value={localPath}
              onChange={(e) => setLocalPath(e.target.value)}
              onKeyDown={(e) => e.key === "Enter" && void loadLocal(localPath)}
            />
            <button className="btn" onClick={() => void loadLocal(parentPath(localPath, "\\"))}>
              ↑
            </button>
            <button className="btn primary" disabled={!selectedLocal} onClick={() => void handleUpload()}>
              → На хост
            </button>
          </div>
          <div className="file-table">
            {localEntries.map((e) => (
              <div
                key={e.name}
                className={`file-row ${selectedLocal === e.name ? "selected" : ""}`}
                onClick={() => setSelectedLocal(e.name)}
                onDoubleClick={() => {
                  if (e.is_dir) void loadLocal(joinPath(localPath, e.name, "\\"));
                }}
              >
                <span>{e.is_dir ? "📁 " : "📄 "}{e.name}</span>
                <span style={{ color: "var(--muted)" }}>{e.is_dir ? "<DIR>" : e.size}</span>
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
          <div className="row">
            <strong style={{ fontSize: 13 }}>Хост ({targetHost})</strong>
            <input
              className="input"
              style={{ flex: 1 }}
              value={remotePath}
              onChange={(e) => setRemotePath(e.target.value)}
              onKeyDown={(e) => e.key === "Enter" && void loadRemote(remotePath)}
            />
            <button className="btn" onClick={() => void loadRemote(parentPath(remotePath, "/"))}>
              ↑
            </button>
            <button className="btn primary" disabled={!selectedRemote} onClick={() => void handleDownload()}>
              ← На ПК
            </button>
            <button
              className="btn danger"
              disabled={!selectedRemote}
              onClick={async () => {
                if (!selectedRemote) return;
                await api.remoteRemove(targetHost, joinPath(remotePath, selectedRemote, "/"), true);
                await loadRemote(remotePath);
              }}
            >
              Видалити
            </button>
          </div>
          <div className="file-table">
            {remoteEntries.map((e) => (
              <div
                key={e.name}
                className={`file-row ${selectedRemote === e.name ? "selected" : ""}`}
                onClick={() => setSelectedRemote(e.name)}
                onDoubleClick={() => {
                  if (e.is_dir) void loadRemote(joinPath(remotePath, e.name, "/"));
                }}
              >
                <span>{e.is_dir ? "📁 " : "📄 "}{e.name}</span>
                <span style={{ color: "var(--muted)" }}>{e.is_dir ? "<DIR>" : e.size}</span>
              </div>
            ))}
          </div>
        </div>
      </div>
    </>
  );
}
