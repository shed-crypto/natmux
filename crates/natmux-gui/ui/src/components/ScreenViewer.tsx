import { useEffect, useRef, useState } from "react";
import { api, CODE_TO_HID, type ScreenEvent, type ScreenSession, type ScreenSources } from "../api/tauri";

interface Props {
  targetHost: string;
}

function initWebGL2(gl: WebGL2RenderingContext) {
  const vsSrc = `#version 300 es
    in vec2 a_pos;
    out vec2 v_uv;
    void main() {
      v_uv = vec2((a_pos.x + 1.0) * 0.5, 1.0 - (a_pos.y + 1.0) * 0.5);
      gl_Position = vec4(a_pos, 0.0, 1.0);
    }`;
  const fsSrc = `#version 300 es
    precision mediump float;
    in vec2 v_uv;
    uniform sampler2D u_tex;
    out vec4 outColor;
    void main() {
      outColor = texture(u_tex, v_uv);
    }`;

  const compile = (type: number, src: string) => {
    const s = gl.createShader(type)!;
    gl.shaderSource(s, src);
    gl.compileShader(s);
    if (!gl.getShaderParameter(s, gl.COMPILE_STATUS)) {
      throw new Error(gl.getShaderInfoLog(s) || "shader compile error");
    }
    return s;
  };
  const prog = gl.createProgram()!;
  gl.attachShader(prog, compile(gl.VERTEX_SHADER, vsSrc));
  gl.attachShader(prog, compile(gl.FRAGMENT_SHADER, fsSrc));
  gl.linkProgram(prog);
  gl.useProgram(prog);

  const vbo = gl.createBuffer();
  gl.bindBuffer(gl.ARRAY_BUFFER, vbo);
  gl.bufferData(gl.ARRAY_BUFFER, new Float32Array([-1, -1, 1, -1, -1, 1, 1, 1]), gl.STATIC_DRAW);
  const loc = gl.getAttribLocation(prog, "a_pos");
  gl.enableVertexAttribArray(loc);
  gl.vertexAttribPointer(loc, 2, gl.FLOAT, false, 0, 0);

  const tex = gl.createTexture();
  gl.bindTexture(gl.TEXTURE_2D, tex);
  gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MIN_FILTER, gl.LINEAR);
  gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MAG_FILTER, gl.LINEAR);
  gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_S, gl.CLAMP_TO_EDGE);
  gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_T, gl.CLAMP_TO_EDGE);
}

function rgbaBase64ToDataUrl(b64: string, width: number, height: number): string {
  const bin = atob(b64);
  const bytes = new Uint8ClampedArray(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  const c = document.createElement("canvas");
  c.width = width;
  c.height = height;
  const ctx = c.getContext("2d");
  if (ctx) {
    ctx.putImageData(new ImageData(bytes, width, height), 0, 0);
  }
  return c.toDataURL();
}

export function ScreenViewer({ targetHost }: Props) {
  const stageRef = useRef<HTMLDivElement>(null);
  const canvasRef = useRef<HTMLCanvasElement>(null);
  const [sources, setSources] = useState<ScreenSources>({ monitors: [], windows: [] });
  const [selectedSource, setSelectedSource] = useState("monitor:monitor:0");
  const [session, setSession] = useState<ScreenSession | null>(null);
  const [fps, setFps] = useState(0);
  const [resLabel, setResLabel] = useState("-");
  const [error, setError] = useState<string | null>(null);
  const [clipboardSync, setClipboardSync] = useState(true);
  const [cursorVis, setCursorVis] = useState(true);
  const [cursorPos, setCursorPos] = useState({ x: 0, y: 0 });
  const [cursorImg, setCursorImg] = useState<{ url: string; hx: number; hy: number } | null>(null);

  const cursorCacheRef = useRef<Map<number, { url: string; hx: number; hy: number }>>(new Map());
  const lastMouseSentAt = useRef(0);
  const lockSyncPendingRef = useRef(false);

  const syncLockStateIfPending = (e: {
    getModifierState: (key: "CapsLock" | "NumLock" | "ScrollLock") => boolean;
  }) => {
    if (!lockSyncPendingRef.current || !session?.allow_control) return;
    lockSyncPendingRef.current = false;
    void api.sendInputLockState(
      e.getModifierState("CapsLock"),
      e.getModifierState("NumLock"),
      e.getModifierState("ScrollLock"),
    );
  };

  const refreshSources = async () => {
    try {
      setError(null);
      const list = await api.listScreenSources(targetHost);
      setSources(list);
      if (list.monitors.length > 0 && !selectedSource) {
        setSelectedSource(`monitor:${list.monitors[0].id}`);
      }
    } catch (e) {
      setError(String(e));
    }
  };

  useEffect(() => {
    refreshSources();
    return () => {
      void api.stopScreenSession();
    };
  }, [targetHost]);

  useEffect(() => {
    if (!session) return;
    let active = true;
    const canvas = canvasRef.current;
    if (!canvas) return;
    const gl = canvas.getContext("webgl2", { alpha: false, desynchronized: true });
    if (!gl) {
      setError("WebGL2 unavailable in WebView2");
      return;
    }
    initWebGL2(gl);

    let configuredW = session.width;
    let configuredH = session.height;
    const allocTex = (w: number, h: number) => {
      canvas.width = w;
      canvas.height = h;
      gl.viewport(0, 0, w, h);
      gl.texImage2D(gl.TEXTURE_2D, 0, gl.RGBA8, w, h, 0, gl.RGBA, gl.UNSIGNED_BYTE, null);
      setResLabel(`${w}x${h}`);
    };
    allocTex(configuredW, configuredH);

    let framesThisSec = 0;
    const fpsTimer = window.setInterval(() => {
      setFps(framesThisSec);
      framesThisSec = 0;
    }, 1000);

    let needKeyframe = true;
    const decoder = new VideoDecoder({
      output(frame) {
        try {
          if (frame.displayWidth !== configuredW || frame.displayHeight !== configuredH) {
            configuredW = frame.displayWidth;
            configuredH = frame.displayHeight;
            allocTex(configuredW, configuredH);
          }
          gl.texSubImage2D(gl.TEXTURE_2D, 0, 0, 0, gl.RGBA, gl.UNSIGNED_BYTE, frame);
          gl.drawArrays(gl.TRIANGLE_STRIP, 0, 4);
          framesThisSec += 1;
        } finally {
          frame.close();
        }
      },
      error() {
        needKeyframe = true;
        void api.screenRequestKeyframe();
      },
    });

    const configureDecoder = (w: number, h: number) => {
      decoder.configure({
        codec: "avc1.640028",
        codedWidth: w,
        codedHeight: h,
        optimizeForLatency: true,
        hardwareAcceleration: "prefer-hardware",
      });
    };
    configureDecoder(configuredW, configuredH);

    const ws = new WebSocket(`${session.ws_url}?token=${session.token}`);
    ws.binaryType = "arraybuffer";
    ws.onmessage = (ev) => {
      if (!active || !(ev.data instanceof ArrayBuffer) || ev.data.byteLength <= 17) return;
      const view = new DataView(ev.data);
      const ptsUs = Number(view.getBigUint64(0, true));
      const w = view.getUint32(8, true);
      const h = view.getUint32(12, true);
      const isKey = (view.getUint8(16) & 1) !== 0;
      if (needKeyframe && !isKey) return;
      needKeyframe = false;
      if (w !== configuredW || h !== configuredH) {
        configuredW = w;
        configuredH = h;
        allocTex(w, h);
        configureDecoder(w, h);
      }
      const annexB = new Uint8Array(ev.data, 17);
      decoder.decode(
        new EncodedVideoChunk({
          type: isKey ? "key" : "delta",
          timestamp: ptsUs,
          data: annexB,
        }),
      );
    };

    const unlistenProm = api.onScreenEvent((ev: ScreenEvent) => {
      if (ev.kind === "cursor_visibility") setCursorVis(ev.visible);
      else if (ev.kind === "cursor_pos") setCursorPos({ x: ev.x, y: ev.y });
      else if (ev.kind === "cursor_shape") {
        let cached = cursorCacheRef.current.get(ev.cursor_id);
        if (!cached && ev.rgba_base64) {
          cached = {
            url: rgbaBase64ToDataUrl(ev.rgba_base64, ev.width, ev.height),
            hx: ev.hotspot_x,
            hy: ev.hotspot_y,
          };
          cursorCacheRef.current.set(ev.cursor_id, cached);
        }
        if (cached) setCursorImg(cached);
      } else if (ev.kind === "stopped") {
        setSession(null);
        setError(`Screen session stopped: ${ev.reason}`);
      }
    });

    const ro = new ResizeObserver((entries) => {
      const rect = entries[0]?.contentRect;
      if (rect) {
        const dpr = window.devicePixelRatio || 1;
        void api.screenViewportUpdate(
          Math.max(320, Math.round(rect.width * dpr)),
          Math.max(240, Math.round(rect.height * dpr)),
        );
      }
    });
    if (stageRef.current) ro.observe(stageRef.current);

    if (clipboardSync) {
      void api.startClipboardSync(targetHost);
    }

    return () => {
      active = false;
      window.clearInterval(fpsTimer);
      ro.disconnect();
      void unlistenProm.then((u) => u());
      ws.close();
      try {
        decoder.close();
      } catch {}
    };
  }, [session, clipboardSync, targetHost]);

  useEffect(() => {
    const unlisten = api.onClipboardText((text) => {
      if (clipboardSync) {
        void navigator.clipboard.writeText(text).catch(() => {});
      }
    });
    return () => {
      void unlisten.then((u) => u());
    };
  }, [clipboardSync]);

  const startSession = async () => {
    try {
      setError(null);
      const colonIdx = selectedSource.indexOf(":");
      const kind = selectedSource.slice(0, colonIdx);
      const id = selectedSource.slice(colonIdx + 1);
      const rect = stageRef.current?.getBoundingClientRect();
      const dpr = window.devicePixelRatio || 1;
      const vw = Math.max(640, Math.round((rect?.width ?? 1280) * dpr));
      const vh = Math.max(360, Math.round((rect?.height ?? 720) * dpr));
      const s = await api.startScreenSession(targetHost, kind, id, vw, vh);
      setSession(s);
      canvasRef.current?.focus();
    } catch (e) {
      setError(String(e));
    }
  };

  const stopSession = async () => {
    await api.stopScreenSession();
    setSession(null);
  };

  const sendCombo = async (codes: number[]) => {
    if (!session?.allow_control) return;
    for (const c of codes) await api.sendInputKey(c, true);
    for (const c of [...codes].reverse()) await api.sendInputKey(c, false);
  };

  const handleMouseMove = (e: React.MouseEvent<HTMLCanvasElement>) => {
    if (!session?.allow_control || !canvasRef.current) return;
    const now = performance.now();
    if (now - lastMouseSentAt.current < 8) return;
    lastMouseSentAt.current = now;
    const rect = canvasRef.current.getBoundingClientRect();
    if (rect.width <= 0 || rect.height <= 0) return;
    const xn = Math.max(0, Math.min(65535, Math.round(((e.clientX - rect.left) / rect.width) * 65535)));
    const yn = Math.max(0, Math.min(65535, Math.round(((e.clientY - rect.top) / rect.height) * 65535)));
    void api.sendInputMouseAbs(xn, yn);
  };

  const mapButton = (btn: number) => (btn === 0 ? 1 : btn === 2 ? 2 : btn === 1 ? 3 : btn + 1);

  return (
    <>
      <div className="row card">
        <select
          className="select"
          value={selectedSource}
          onChange={(e) => setSelectedSource(e.target.value)}
          disabled={!!session}
        >
          {sources.monitors.map((m) => (
            <option key={m.id} value={`monitor:${m.id}`}>
              Monitor: {m.name} ({m.width}x{m.height}){m.is_primary ? " *" : ""}
            </option>
          ))}
          {sources.windows.map((w) => (
            <option key={w.id} value={`window:${w.id}`}>
              Window (view-only): {w.title} [{w.process_name}]
            </option>
          ))}
        </select>
        <button className="btn" onClick={refreshSources} disabled={!!session}>
          Оновити джерела
        </button>
        {!session ? (
          <button className="btn primary" onClick={startSession}>
            Підключити екран
          </button>
        ) : (
          <button className="btn danger" onClick={stopSession}>
            Від&apos;єднати
          </button>
        )}
        <button className="btn" disabled={!session?.allow_control} onClick={() => sendCombo([0xe3])}>
          Win
        </button>
        <button className="btn" disabled={!session?.allow_control} onClick={() => sendCombo([0xe2, 0x2b])}>
          Alt+Tab
        </button>
        <button className="btn" onClick={() => stageRef.current?.requestFullscreen?.()}>
          Fullscreen
        </button>
        <label className="row" style={{ fontSize: 12 }}>
          <input
            type="checkbox"
            checked={clipboardSync}
            onChange={(e) => setClipboardSync(e.target.checked)}
          />
          Буфер обміну
        </label>
        <span className="badge">
          {session ? `${resLabel} · ${fps} FPS · ${session.allow_control ? "керування" : "перегляд"}` : "очікування"}
        </span>
      </div>

      {error && <div className="error-banner">{error}</div>}

      <div ref={stageRef} className="screen-stage">
        <canvas
          ref={canvasRef}
          className="screen-canvas"
          tabIndex={0}
          style={{ cursor: session && cursorVis && cursorImg ? "none" : undefined }}
          onMouseMove={handleMouseMove}
          onMouseDown={(e) => {
            canvasRef.current?.focus();
            syncLockStateIfPending(e);
            if (session?.allow_control) void api.sendInputMouseButton(mapButton(e.button), true);
          }}
          onMouseUp={(e) => {
            if (session?.allow_control) void api.sendInputMouseButton(mapButton(e.button), false);
          }}
          onWheel={(e) => {
            if (session?.allow_control) {
              void api.sendInputMouseWheel(Math.round(-e.deltaX), Math.round(-e.deltaY));
            }
          }}
          onContextMenu={(e) => e.preventDefault()}
          onKeyDown={(e) => {
            e.preventDefault();
            e.stopPropagation();
            if (!session?.allow_control) return;
            syncLockStateIfPending(e);
            const hid = CODE_TO_HID[e.code];
            if (hid !== undefined) void api.sendInputKey(hid, true);
          }}
          onKeyUp={(e) => {
            e.preventDefault();
            e.stopPropagation();
            if (!session?.allow_control) return;
            const hid = CODE_TO_HID[e.code];
            if (hid !== undefined) void api.sendInputKey(hid, false);
          }}
          onBlur={() => {
            if (session?.allow_control) void api.sendInputReleaseAll();
          }}
          onFocus={() => {
            if (session?.allow_control) {
              lockSyncPendingRef.current = true;
            }
            if (clipboardSync) {
              void navigator.clipboard
                .readText()
                .then((t) => (t ? api.sendClipboardText(t) : undefined))
                .catch(() => {});
            }
          }}
        />
        {session && cursorVis && cursorImg && canvasRef.current && stageRef.current && (() => {
          const cRect = canvasRef.current.getBoundingClientRect();
          const sRect = stageRef.current.getBoundingClientRect();
          const scaleX = session.width > 0 ? cRect.width / session.width : 1;
          const scaleY = session.height > 0 ? cRect.height / session.height : 1;
          const left = cRect.left - sRect.left + cursorPos.x * scaleX - cursorImg.hx * scaleX;
          const top = cRect.top - sRect.top + cursorPos.y * scaleY - cursorImg.hy * scaleY;
          return (
            <img
              src={cursorImg.url}
              alt=""
              className="cursor-overlay"
              style={{ left: `${left}px`, top: `${top}px` }}
            />
          );
        })()}
      </div>
    </>
  );
}
