import { useEffect, useRef, useState } from "react";
import { getCurrentWebview } from "@tauri-apps/api/webview";
import { api, CODE_TO_HID, type ScreenEvent, type ScreenSession, type ScreenSources } from "../api/tauri";
import { useI18n } from "../i18n";
import {
  IconClipboard,
  IconEye,
  IconLock,
  IconLogOut,
  IconMaximize,
  IconMonitor,
  IconPlay,
  IconRefresh,
  IconSliders,
  IconSquare,
  IconUnlock,
  IconVolume,
  IconVolumeMuted,
  IconZap,
} from "./Icons";

interface Props {
  targetHost: string;
  initialSourceId?: string;
  upgrading?: boolean;
  reconnectSeq?: number;
}

function initWebGL2(gl: WebGL2RenderingContext, nearest: boolean) {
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
  const filter = nearest ? gl.NEAREST : gl.LINEAR;
  gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MIN_FILTER, filter);
  gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MAG_FILTER, filter);
  gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_S, gl.CLAMP_TO_EDGE);
  gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_T, gl.CLAMP_TO_EDGE);
}

type EscapeMode = "right_ctrl" | "ctrl_alt_shift_z";
type TopBarMode = "hover_delay" | "always" | "hidden";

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

type CursorImg = { url: string; hx: number; hy: number; w: number; h: number };

export function ScreenViewer({
  targetHost,
  initialSourceId,
  upgrading = false,
  reconnectSeq = 0,
}: Props) {
  const { t } = useI18n();
  const toolbarRef = useRef<HTMLDivElement>(null);
  const stageRef = useRef<HTMLDivElement>(null);
  const canvasRef = useRef<HTMLCanvasElement>(null);
  const [sources, setSources] = useState<ScreenSources>({
    monitors: [],
    windows: [],
    virtual_display_available: false,
    virtual_display_driver: null,
  });
  const [selectedSource, setSelectedSource] = useState("monitor:monitor:0");
  const [session, setSession] = useState<ScreenSession | null>(null);
  const [fps, setFps] = useState(0);
  const [bitrateKbps, setBitrateKbps] = useState(0);
  const [resLabel, setResLabel] = useState("-");
  const [error, setError] = useState<string | null>(null);
  const [reconnecting, setReconnecting] = useState<string | null>(null);
  const [privacyActive, setPrivacyActive] = useState(false);
  const [dragOver, setDragOver] = useState(false);
  const [actionNotice, setActionNotice] = useState<string | null>(null);
  const noticeTimerRef = useRef<number | null>(null);
  const showNotice = (msg: string, durationMs = 3000) => {
    setActionNotice(msg);
    if (noticeTimerRef.current !== null) {
      window.clearTimeout(noticeTimerRef.current);
      noticeTimerRef.current = null;
    }
    if (durationMs > 0) {
      noticeTimerRef.current = window.setTimeout(() => {
        setActionNotice(null);
        noticeTimerRef.current = null;
      }, durationMs);
    }
  };
  const [clipboardSync, setClipboardSync] = useState(true);
  const [audioEnabled, setAudioEnabled] = useState<boolean>(() => {
    try {
      const saved = localStorage.getItem("natmux_audio_enabled_v2");
      return saved === null ? true : saved === "1";
    } catch {
      return true;
    }
  });
  const [audioVolume, setAudioVolume] = useState<number>(() => {
    try {
      const raw = localStorage.getItem("natmux_audio_vol_v2");
      if (raw === null || raw.trim() === "") return 0.8;
      const v = Number(raw);
      return Number.isFinite(v) && v >= 0 && v <= 1 ? v : 0.8;
    } catch {
      return 0.8;
    }
  });
  const [audioTransport, setAudioTransport] = useState<"auto" | "datagram" | "stream">("auto");
  const audioGainRef = useRef<GainNode | null>(null);
  const [useVirtualDisplay, setUseVirtualDisplay] = useState(false);
  const [vddPresetRes, setVddPresetRes] = useState<
    "auto" | "1280x720" | "1600x900" | "1920x1080" | "2560x1440" | "3840x2160" | "custom"
  >(() => {
    try {
      const v = localStorage.getItem("natmux_vdd_res_v1");
      if (
        v === "auto" ||
        v === "1280x720" ||
        v === "1600x900" ||
        v === "1920x1080" ||
        v === "2560x1440" ||
        v === "3840x2160" ||
        v === "custom"
      ) {
        return v;
      }
    } catch {}
    return "1920x1080";
  });
  const [vddCustomW, setVddCustomW] = useState<number>(() => {
    try {
      const v = Number(localStorage.getItem("natmux_vdd_custom_w_v1"));
      if (Number.isFinite(v) && v >= 640 && v <= 3840) return Math.round(v);
    } catch {}
    return 1920;
  });
  const [vddCustomH, setVddCustomH] = useState<number>(() => {
    try {
      const v = Number(localStorage.getItem("natmux_vdd_custom_h_v1"));
      if (Number.isFinite(v) && v >= 480 && v <= 2160) return Math.round(v);
    } catch {}
    return 1080;
  });
  const [vddFps, setVddFps] = useState<60 | 120>(() => {
    try {
      return localStorage.getItem("natmux_vdd_fps_v1") === "120" ? 120 : 60;
    } catch {
      return 60;
    }
  });
  const [vddPlacement, setVddPlacement] = useState<"right" | "left" | "above" | "below">(() => {
    try {
      const v = localStorage.getItem("natmux_vdd_place_v1");
      if (v === "left" || v === "above" || v === "below") return v;
    } catch {}
    return "right";
  });
  const autoStartedInitialRef = useRef(false);
  const [virtualMakePrimary, setVirtualMakePrimary] = useState(() => {
    try {
      return localStorage.getItem("natmux_vdd_primary_v1") === "1";
    } catch {
      return false;
    }
  });
  const [vddActive, setVddActive] = useState(false);
  const [installingRemoteVdd, setInstallingRemoteVdd] = useState(false);
  const [vddInstallSecs, setVddInstallSecs] = useState(0);
  const [audioPopoverAlign, setAudioPopoverAlign] = useState<"left" | "right">("right");
  const stopRefreshTimersRef = useRef<number[]>([]);
  useEffect(() => {
    if (!installingRemoteVdd) {
      setVddInstallSecs(0);
      return;
    }
    const id = window.setInterval(() => {
      setVddInstallSecs((s) => s + 1);
    }, 1000);
    return () => window.clearInterval(id);
  }, [installingRemoteVdd]);
  useEffect(() => {
    return () => {
      for (const id of stopRefreshTimersRef.current) {
        window.clearTimeout(id);
      }
      stopRefreshTimersRef.current = [];
    };
  }, []);
  const [sharp1to1, setSharp1to1] = useState(true);
  const [screenMode, setScreenMode] = useState<"auto" | "crisp" | "smooth">("auto");
  const [mouseMode, setMouseMode] = useState<"auto" | "abs" | "rel">("auto");
  const [viewOnly, setViewOnly] = useState(false);
  const [captureKeys, setCaptureKeys] = useState(false);
  const [escapeMode, setEscapeMode] = useState<EscapeMode>("right_ctrl");
  const [topBarMode, setTopBarMode] = useState<TopBarMode>("hover_delay");
  const [topBarX, setTopBarX] = useState(50);
  const [openMenu, setOpenMenu] = useState<"settings" | "actions" | "layout" | "vdd" | null>(null);
  const [popoverAlign, setPopoverAlign] = useState<"left" | "right">("right");
  const toggleMenu = (
    menu: "settings" | "actions" | "layout" | "vdd",
    e: React.MouseEvent<HTMLButtonElement>,
  ) => {
    if (openMenu === menu) {
      setOpenMenu(null);
      return;
    }
    const right = e.currentTarget.getBoundingClientRect().right;
    setPopoverAlign(right < 360 ? "left" : "right");
    setOpenMenu(menu);
  };
  const [isFullscreen, setIsFullscreen] = useState(false);
  const [topBarVisible, setTopBarVisible] = useState(false);
  const [cursorVis, setCursorVis] = useState(true);
  const [cursorPos, setCursorPos] = useState({ x: 0, y: 0 });
  const [cursorImg, setCursorImg] = useState<CursorImg | null>(null);
  const [frameSize, setFrameSize] = useState({ w: 0, h: 0 });
  const [stageSize, setStageSize] = useState({ w: 0, h: 0 });
  const cursorElRef = useRef<HTMLImageElement>(null);
  const cursorImgRef = useRef<CursorImg | null>(null);
  cursorImgRef.current = cursorImg;
  const cssScaleRef = useRef(1);

  const cursorCacheRef = useRef<Map<number, CursorImg>>(new Map());
  const lastMouseSentAt = useRef(0);
  const lockSyncPendingRef = useRef(false);
  const hoverTimerRef = useRef<number | null>(null);
  const hideTimerRef = useRef<number | null>(null);
  const sharp1to1Ref = useRef(sharp1to1);
  sharp1to1Ref.current = sharp1to1;
  const lastFittedRef = useRef<string>("");
  const switchingRef = useRef(false);
  const stoppingRef = useRef(false);
  const switchGenRef = useRef(0);
  const reconnectTimerRef = useRef<number | null>(null);
  const autoRetryCountRef = useRef(0);
  const selectedSourceRef = useRef(selectedSource);
  selectedSourceRef.current = selectedSource;
  const upgradingRef = useRef(upgrading);
  upgradingRef.current = upgrading;
  const wasActiveBeforeUpgradeRef = useRef(false);
  const keyChainRef = useRef<Promise<void>>(Promise.resolve());

  const clearReconnectTimer = () => {
    if (reconnectTimerRef.current !== null) {
      window.clearTimeout(reconnectTimerRef.current);
      reconnectTimerRef.current = null;
    }
  };

  const scheduleAutoReconnect = (reason: string) => {
    if (switchingRef.current || stoppingRef.current || upgradingRef.current) return;
    if (reason === "session closed" || reason === "client closed" || reason === "switch") return;
    if (reconnectTimerRef.current !== null) return;
    const MAX_RETRIES = 5;
    if (autoRetryCountRef.current >= MAX_RETRIES) {
      setReconnecting(null);
      setError(reason);
      return;
    }
    const attempt = autoRetryCountRef.current + 1;
    autoRetryCountRef.current = attempt;
    const delays = [1000, 2000, 4000, 6000, 8000];
    const delay = delays[Math.min(attempt - 1, delays.length - 1)];
    setSession(null);
    setError(null);
    setReconnecting(t("screen.reconnecting", { attempt, max: MAX_RETRIES }));
    reconnectTimerRef.current = window.setTimeout(() => {
      reconnectTimerRef.current = null;
      void startSessionFor(selectedSourceRef.current, false, true);
    }, delay);
  };

  const enqueueKey = (hid: number, pressed: boolean) => {
    keyChainRef.current = keyChainRef.current
      .then(() => api.sendInputKey(hid, pressed))
      .catch(() => {});
  };

  const adjustAudioVolume = (delta: number) => {
    setAudioVolume((volume) => Math.min(1, Math.max(0, Math.round((volume + delta) * 20) / 20)));
  };

  const syncLockStateIfPending = (e: {
    getModifierState: (key: "CapsLock" | "NumLock" | "ScrollLock") => boolean;
  }) => {
    if (!lockSyncPendingRef.current || !canControl) return;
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
      if (initialSourceId && !autoStartedInitialRef.current) {
        const match = list.monitors.find((m) => m.id === initialSourceId);
        if (match) {
          autoStartedInitialRef.current = true;
          const srcStr = `monitor:${match.id}`;
          setSelectedSource(srcStr);
          void startSessionFor(srcStr, false);
          return;
        }
      }
      if (list.monitors.length > 0 && !selectedSource) {
        setSelectedSource(`monitor:${list.monitors[0].id}`);
      }
    } catch (e) {
      setError(String(e));
    }
  };

  useEffect(() => {
    refreshSources();
    const onFs = () => setIsFullscreen(document.fullscreenElement === stageRef.current);
    const onWinBlur = () => {
      setCaptureKeys(false);
      void api.sendInputReleaseAll();
    };
    document.addEventListener("fullscreenchange", onFs);
    window.addEventListener("blur", onWinBlur);
    const unlistenEsc = api.onKeyboardCaptureReleased(() => {
      setCaptureKeys(false);
      if (document.fullscreenElement) {
        void document.exitFullscreen().catch(() => {});
      }
    });
    const unlistenScreen = api.onScreenEvent((ev: ScreenEvent) => {
      if (ev.kind === "cursor_visibility") setCursorVis(ev.visible);
      else if (ev.kind === "cursor_pos") setCursorPos({ x: ev.x, y: ev.y });
      else if (ev.kind === "cursor_shape") {
        let cached = cursorCacheRef.current.get(ev.cursor_id);
        if (!cached && ev.rgba_base64) {
          cached = {
            url: rgbaBase64ToDataUrl(ev.rgba_base64, ev.width, ev.height),
            hx: ev.hotspot_x,
            hy: ev.hotspot_y,
            w: ev.width,
            h: ev.height,
          };
          cursorCacheRef.current.set(ev.cursor_id, cached);
        }
        if (cached) setCursorImg(cached);
      } else if (ev.kind === "privacy_state") {
        setPrivacyActive(ev.active);
        if (ev.active) {
          showNotice(t("screen.privacyEnabledNotice"));
        } else if (ev.detail && ev.detail !== "disabled") {
          setError(ev.detail);
        } else {
          showNotice(t("screen.privacyDisabledNotice"));
        }
      } else if (ev.kind === "stopped") {
        setPrivacyActive(false);
        if (switchingRef.current || stoppingRef.current || ev.reason === "switch") {
          return;
        }
        setSession(null);
        if (upgradingRef.current) {
          clearReconnectTimer();
          autoRetryCountRef.current = 0;
          setReconnecting(null);
          setError(null);
          wasActiveBeforeUpgradeRef.current = true;
        } else if (ev.reason !== "session closed" && ev.reason !== "client closed") {
          scheduleAutoReconnect(`Screen session stopped: ${ev.reason}`);
        }
      }
    });
    return () => {
      clearReconnectTimer();
      document.removeEventListener("fullscreenchange", onFs);
      window.removeEventListener("blur", onWinBlur);
      void unlistenEsc.then((u) => u());
      void unlistenScreen.then((u) => u());
      void api.setKeyboardCapture(false, "right_ctrl");
      void api.stopClipboardSync();
      void api.stopScreenSession();
    };
  }, [targetHost]);

  useEffect(() => {
    if (!openMenu) return;
    const onPointerDown = (ev: MouseEvent) => {
      if (toolbarRef.current && !toolbarRef.current.contains(ev.target as Node)) {
        setOpenMenu(null);
      }
    };
    const onKeyDown = (ev: KeyboardEvent) => {
      if (ev.key === "Escape" && !captureKeys) setOpenMenu(null);
    };
    document.addEventListener("mousedown", onPointerDown);
    document.addEventListener("keydown", onKeyDown);
    return () => {
      document.removeEventListener("mousedown", onPointerDown);
      document.removeEventListener("keydown", onKeyDown);
    };
  }, [openMenu, captureKeys]);

  useEffect(() => {
    const el = stageRef.current;
    if (!el) return;
    const ro = new ResizeObserver((entries) => {
      const r = entries[0]?.contentRect;
      if (r) setStageSize({ w: r.width, h: r.height });
    });
    ro.observe(el);
    return () => ro.disconnect();
  }, []);

  useEffect(() => {
    if (upgrading) {
      clearReconnectTimer();
      autoRetryCountRef.current = 0;
      setReconnecting(null);
      setError(null);
      if (session) {
        wasActiveBeforeUpgradeRef.current = true;
      }
    }
  }, [upgrading, session]);

  useEffect(() => {
    if (reconnectSeq <= 0 || !wasActiveBeforeUpgradeRef.current) return;
    wasActiveBeforeUpgradeRef.current = false;
    const t = window.setTimeout(() => {
      void startSessionFor(selectedSourceRef.current, false);
    }, 350);
    return () => window.clearTimeout(t);
  }, [reconnectSeq]);

  useEffect(() => {
    if (frameSize.w <= 0 || frameSize.h <= 0 || isFullscreen) return;
    const key = `${frameSize.w}x${frameSize.h}`;
    if (lastFittedRef.current === key) return;
    lastFittedRef.current = key;
    void api.fitSessionWindowAspect(frameSize.w, frameSize.h).catch(() => {});
  }, [frameSize.w, frameSize.h, isFullscreen]);

  const canControl = Boolean(session?.allow_control && !viewOnly);

  useEffect(() => {
    void api
      .setKeyboardCapture(!!session && canControl && captureKeys, escapeMode)
      .catch((e) => setError(String(e)));
  }, [session, canControl, captureKeys, escapeMode]);

  useEffect(() => {
    if (!session || !audioEnabled) {
      void api.stopAudioSession();
      return;
    }
    let cancelled = false;
    let ws: WebSocket | null = null;
    let unlisten: (() => void) | null = null;
    let ctx: AudioContext | null = null;
    let proc: ScriptProcessorNode | null = null;

    // 250ms stereo ring buffer for jitter absorption
    const capSamples = 48000 * 2 * 0.25;
    const ring = new Float32Array(capSamples);
    let writePos = 0;
    let readPos = 0;
    let buffered = 0;

    const pushPcm16 = (bytes: Uint8Array) => {
      const count = bytes.byteLength >> 1;
      const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
      for (let i = 0; i < count; i++) {
        const s = view.getInt16(i * 2, true) / 32768;
        ring[writePos] = s;
        writePos = (writePos + 1) % capSamples;
        if (buffered < capSamples) {
          buffered += 1;
        } else {
          readPos = (readPos + 1) % capSamples;
        }
      }
    };

    const startAudio = async () => {
      try {
        const started = await api.startAudioSession(targetHost, audioTransport);
        if (cancelled) {
          void api.stopAudioSession();
          return;
        }
        ctx = new AudioContext({ sampleRate: started.sample_rate || 48000 });
        const gain = ctx.createGain();
        gain.gain.value = audioVolume;
        audioGainRef.current = gain;
        proc = ctx.createScriptProcessor(1024, 0, started.channels || 2);
        proc.onaudioprocess = (ev) => {
          const left = ev.outputBuffer.getChannelData(0);
          const right =
            ev.outputBuffer.numberOfChannels > 1 ? ev.outputBuffer.getChannelData(1) : left;
          const ch = started.channels || 2;
          for (let i = 0; i < left.length; i++) {
            if (buffered >= ch) {
              left[i] = ring[readPos];
              readPos = (readPos + 1) % capSamples;
              if (ch > 1) {
                right[i] = ring[readPos];
                readPos = (readPos + 1) % capSamples;
              }
              buffered -= ch;
            } else {
              left[i] = 0;
              if (ch > 1) right[i] = 0;
            }
          }
        };
        proc.connect(gain);
        gain.connect(ctx.destination);
        if (ctx.state === "suspended") {
          void ctx.resume();
        }

        if (started.ws_url && started.token) {
          ws = new WebSocket(`${started.ws_url}?token=${encodeURIComponent(started.token)}`);
          ws.binaryType = "arraybuffer";
          ws.onerror = () => {
            if (!cancelled) console.warn("Audio WebSocket error");
          };
          ws.onclose = () => {
            if (!cancelled) console.warn("Audio WebSocket disconnected");
          };
          ws.onmessage = (m) => {
            if (m.data instanceof ArrayBuffer && m.data.byteLength > 12) {
              pushPcm16(new Uint8Array(m.data, 12));
            }
          };
        } else {
          const u = await api.onAudioPacket((ev) => {
            const bin = atob(ev.pcm_base64);
            const bytes = new Uint8Array(bin.length);
            for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
            pushPcm16(bytes);
          });
          if (cancelled) {
            u();
          } else {
            unlisten = u;
          }
        }
      } catch (e) {
        if (!cancelled) setError(String(e));
      }
    };

    void startAudio();
    return () => {
      cancelled = true;
      audioGainRef.current = null;
      if (ws) ws.close();
      if (unlisten) unlisten();
      if (proc) proc.disconnect();
      if (ctx) void ctx.close();
      void api.stopAudioSession();
    };
  }, [session?.session_id, audioEnabled, audioTransport, targetHost]);

  useEffect(() => {
    try {
      localStorage.setItem("natmux_audio_enabled_v2", audioEnabled ? "1" : "0");
      localStorage.setItem("natmux_audio_vol_v2", String(audioVolume));
    } catch {
      // ignore storage errors
    }
    if (audioGainRef.current) {
      audioGainRef.current.gain.value = audioVolume;
    }
  }, [audioEnabled, audioVolume]);

  useEffect(() => {
    if (!session) return;
    if (clipboardSync) {
      api.startClipboardSync(targetHost).catch((err) => {
        setError(err instanceof Error ? err.message : String(err));
      });
    } else {
      void api.stopClipboardSync();
    }
  }, [session, clipboardSync, targetHost]);

  useEffect(() => {
    if (!session) {
      setDragOver(false);
      return;
    }
    let cancelled = false;
    let unlisten: (() => void) | null = null;
    void getCurrentWebview()
      .onDragDropEvent((event) => {
        if (cancelled) return;
        const payload = event.payload;
        if (payload.type === "enter" || payload.type === "over") {
          setDragOver(true);
        } else if (payload.type === "leave") {
          setDragOver(false);
        } else if (payload.type === "drop") {
          setDragOver(false);
          if (!payload.paths.length) return;
          showNotice(t("screen.dropUploading"), 0);
          api
            .uploadDroppedPaths(targetHost, payload.paths)
            .then((res) => {
              showNotice(
                t("screen.dropUploaded", { count: res.uploaded, dest: res.destination }),
                4000,
              );
            })
            .catch((err) => {
              const msg = err instanceof Error ? err.message : String(err);
              showNotice(t("screen.dropFailed", { error: msg }), 5000);
            });
        }
      })
      .then((fn) => {
        if (cancelled) fn();
        else unlisten = fn;
      });
    return () => {
      cancelled = true;
      if (unlisten) unlisten();
    };
  }, [session, targetHost, t]);

  useEffect(() => {
    if (!session) return;
    if (sharp1to1) {
      void api.screenViewportUpdate(3840, 2160);
    } else if (stageRef.current) {
      const rect = stageRef.current.getBoundingClientRect();
      const dpr = window.devicePixelRatio || 1;
      void api.screenViewportUpdate(
        Math.max(320, Math.round(rect.width * dpr)),
        Math.max(240, Math.round(rect.height * dpr)),
      );
    }
  }, [sharp1to1, session]);

  useEffect(() => {
    if (!session) return;
    let active = true;
    const canvas = canvasRef.current;
    if (!canvas) return;
    const gl = canvas.getContext("webgl2", { alpha: false, preserveDrawingBuffer: true });
    if (!gl) {
      setError("WebGL2 unavailable in WebView2");
      return;
    }
    initWebGL2(gl, false);

    let configuredW = session.width;
    let configuredH = session.height;
    let decoderW = session.width;
    let decoderH = session.height;
    const allocTex = (w: number, h: number) => {
      canvas.width = w;
      canvas.height = h;
      gl.viewport(0, 0, w, h);
      gl.texImage2D(gl.TEXTURE_2D, 0, gl.RGBA8, w, h, 0, gl.RGBA, gl.UNSIGNED_BYTE, null);
      setResLabel(`${w}x${h}`);
      setFrameSize({ w, h });
    };
    allocTex(configuredW, configuredH);

    let framesThisSec = 0;
    let bytesThisSec = 0;
    const fpsTimer = window.setInterval(() => {
      setFps(framesThisSec);
      setBitrateKbps(Math.round((bytesThisSec * 8) / 1000));
      framesThisSec = 0;
      bytesThisSec = 0;
    }, 1000);

    let needKeyframe = true;
    let lastTilePts = 0;
    const decoder = new VideoDecoder({
      output(frame) {
        try {
          if (frame.timestamp < lastTilePts) {
            return;
          }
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
    ws.onerror = () => {
      if (!active || switchingRef.current || stoppingRef.current) return;
    };
    ws.onclose = () => {
      if (!active || switchingRef.current || stoppingRef.current) return;
      if (upgradingRef.current) {
        wasActiveBeforeUpgradeRef.current = true;
        setError(null);
        setSession(null);
        return;
      }
      scheduleAutoReconnect("Video stream disconnected");
    };
    ws.onmessage = (ev) => {
      if (!active || !(ev.data instanceof ArrayBuffer) || ev.data.byteLength <= 17) return;
      bytesThisSec += ev.data.byteLength;
      const view = new DataView(ev.data);
      const ptsUs = Number(view.getBigUint64(0, true));
      const w = view.getUint32(8, true);
      const h = view.getUint32(12, true);
      const flags = view.getUint8(16);
      const isKey = (flags & 1) !== 0;
      const isTileFrame = (flags & 2) !== 0;

      if (isTileFrame) {
        if (ev.data.byteLength < 21) return;
        lastTilePts = ptsUs;
        if (w !== configuredW || h !== configuredH) {
          configuredW = w;
          configuredH = h;
          decoderW = w;
          decoderH = h;
          allocTex(w, h);
          configureDecoder(w, h);
        }
        const tileCount = view.getUint32(17, true);
        let off = 21;
        for (let i = 0; i < tileCount; i++) {
          if (off + 16 > ev.data.byteLength) break;
          const tx = view.getUint32(off, true);
          const ty = view.getUint32(off + 4, true);
          const tw = view.getUint32(off + 8, true);
          const th = view.getUint32(off + 12, true);
          off += 16;
          const byteLen = tw * th * 4;
          if (off + byteLen > ev.data.byteLength) break;
          const pixels = new Uint8Array(ev.data, off, byteLen);
          gl.texSubImage2D(gl.TEXTURE_2D, 0, tx, ty, tw, th, gl.RGBA, gl.UNSIGNED_BYTE, pixels);
          off += byteLen;
        }
        gl.drawArrays(gl.TRIANGLE_STRIP, 0, 4);
        framesThisSec += 1;
        needKeyframe = true;
        return;
      }

      if (needKeyframe && !isKey) return;
      if (w !== decoderW || h !== decoderH) {
        decoderW = w;
        decoderH = h;
        configureDecoder(w, h);
        if (!isKey) {
          needKeyframe = true;
          void api.screenRequestKeyframe();
          return;
        }
      }
      needKeyframe = false;
      const annexB = new Uint8Array(ev.data, 17);
      decoder.decode(
        new EncodedVideoChunk({
          type: isKey ? "key" : "delta",
          timestamp: ptsUs,
          data: annexB,
        }),
      );
    };

    const ro = new ResizeObserver((entries) => {
      if (sharp1to1Ref.current) return;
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

    return () => {
      active = false;
      window.clearInterval(fpsTimer);
      ro.disconnect();
      ws.close();
      try {
        decoder.close();
      } catch {}
    };
  }, [session, targetHost]);

  const startSessionFor = async (
    sourceStr: string,
    virtualOverride?: boolean,
    isAutoRetry = false,
  ) => {
    const useVdd = virtualOverride ?? useVirtualDisplay;
    clearReconnectTimer();
    if (!isAutoRetry) {
      autoRetryCountRef.current = 0;
      setReconnecting(null);
    }
    const myGen = ++switchGenRef.current;
    const hadSession = session !== null;
    switchingRef.current = true;
    stoppingRef.current = true;
    try {
      setError(null);
      if (hadSession) {
        setSession(null);
        await api.stopScreenSession(true).catch(() => {});
        if (switchGenRef.current !== myGen) return;
        await new Promise((r) => window.setTimeout(r, 80));
        if (switchGenRef.current !== myGen) return;
      }
      setSelectedSource(sourceStr);
      const colonIdx = sourceStr.indexOf(":");
      const kind = sourceStr.slice(0, colonIdx);
      const id = sourceStr.slice(colonIdx + 1);
      const rect = stageRef.current?.getBoundingClientRect();
      const dpr = window.devicePixelRatio || 1;
      const presetDims = useVdd
        ? vddPresetRes === "custom"
          ? [
              Math.max(640, Math.min(3840, Math.round(vddCustomW || 1920))),
              Math.max(480, Math.min(2160, Math.round(vddCustomH || 1080))),
            ]
          : vddPresetRes !== "auto"
            ? vddPresetRes.split("x").map((n) => Number(n))
            : null
        : null;
      const vw = presetDims
        ? presetDims[0]
        : useVdd
          ? Math.max(800, Math.round((rect?.width ?? 1280) * dpr))
          : sharp1to1
            ? 3840
            : Math.max(640, Math.round((rect?.width ?? 1280) * dpr));
      const vh = presetDims
        ? presetDims[1]
        : useVdd
          ? Math.max(600, Math.round((rect?.height ?? 720) * dpr))
          : sharp1to1
            ? 2160
            : Math.max(360, Math.round((rect?.height ?? 720) * dpr));
      let s: ScreenSession;
      try {
        s = await api.startScreenSession(
          targetHost,
          kind,
          id,
          vw,
          vh,
          screenMode,
          useVdd,
          virtualMakePrimary,
          vddFps,
          vddPlacement,
        );
      } catch (firstErr) {
        if (switchGenRef.current !== myGen) return;
        if (String(firstErr).includes("Busy")) {
          await api.stopScreenSession().catch(() => {});
          await new Promise((r) => window.setTimeout(r, 450));
          if (switchGenRef.current !== myGen) return;
          s = await api.startScreenSession(
            targetHost,
            kind,
            id,
            vw,
            vh,
            screenMode,
            useVdd,
            virtualMakePrimary,
            vddFps,
            vddPlacement,
          );
        } else {
          throw firstErr;
        }
      }
      if (switchGenRef.current !== myGen) {
        void api.stopScreenSession(true).catch(() => {});
        return;
      }
      autoRetryCountRef.current = 0;
      setReconnecting(null);
      setSession(s);
      if (useVdd) {
        const prevIds = new Set(sources.monitors.map((m) => m.id));
        setVddActive(true);
        void api.listScreenSources(targetHost).then((list) => {
          setSources(list);
          const vMon =
            list.monitors.find((m) => m.is_virtual && !prevIds.has(m.id)) ??
            [...list.monitors].reverse().find((m) => m.is_virtual);
          if (vMon) setSelectedSource(`monitor:${vMon.id}`);
        }).catch(() => {});
      }
      canvasRef.current?.focus();
    } catch (e) {
      if (switchGenRef.current !== myGen) return;
      if (isAutoRetry) {
        switchingRef.current = false;
        stoppingRef.current = false;
        scheduleAutoReconnect(String(e));
        return;
      }
      setError(String(e));
    } finally {
      if (switchGenRef.current === myGen) {
        switchingRef.current = false;
        stoppingRef.current = false;
      }
    }
  };

  const startSession = () => startSessionFor(selectedSource);

  const removeVirtualDisplay = async (monitorName: string) => {
    clearReconnectTimer();
    autoRetryCountRef.current = 0;
    setReconnecting(null);
    stoppingRef.current = true;
    try {
      setError(null);
      const isRemoveAll = monitorName === "";
      const activeMon = orderedMonitors.find((m) => `monitor:${m.id}` === selectedSource);
      const closingActive =
        isRemoveAll || (activeMon && activeMon.is_virtual && activeMon.name === monitorName);
      if (closingActive && session) {
        setSession(null);
        await api.stopScreenSession(!isRemoveAll).catch(() => {});
      }
      await api.removeRemoteVirtualDisplay(targetHost, monitorName);
      const waitMs = isRemoveAll ? 1200 : 800;
      await new Promise((r) => window.setTimeout(r, waitMs));
      const list = await api.listScreenSources(targetHost);
      setSources(list);
      const hasVirt = list.monitors.some((m) => m.is_virtual);
      setVddActive(hasVirt);
      if (closingActive) {
        const nextMon =
          list.monitors.find((m) => !m.is_virtual) ?? list.monitors[0] ?? null;
        if (nextMon) {
          const nextVal = `monitor:${nextMon.id}`;
          setSelectedSource(nextVal);
          setUseVirtualDisplay(false);
          stoppingRef.current = false;
          await startSessionFor(nextVal, false);
        }
      }
      for (const id of stopRefreshTimersRef.current) {
        window.clearTimeout(id);
      }
      stopRefreshTimersRef.current = [
        window.setTimeout(() => void refreshSources(), 1200),
      ];
    } catch (e) {
      setError(String(e));
    } finally {
      stoppingRef.current = false;
    }
  };

  const stopSession = async () => {
    clearReconnectTimer();
    autoRetryCountRef.current = 0;
    setReconnecting(null);
    stoppingRef.current = true;
    try {
      setCaptureKeys(false);
      setUseVirtualDisplay(false);
      setVddActive(false);
      setSession(null);
      await api.stopClipboardSync();
      await api.stopScreenSession(false);
      void refreshSources();
      for (const id of stopRefreshTimersRef.current) {
        window.clearTimeout(id);
      }
      stopRefreshTimersRef.current = [
        window.setTimeout(() => void refreshSources(), 600),
        window.setTimeout(() => void refreshSources(), 2000),
      ];
    } finally {
      stoppingRef.current = false;
    }
  };

  const exitCaptureAndFullscreen = () => {
    setCaptureKeys(false);
    if (document.fullscreenElement) {
      void document.exitFullscreen().catch(() => {});
    }
  };

  const handleStageMouseMove = (e: React.MouseEvent<HTMLDivElement>) => {
    if (!isFullscreen || topBarMode !== "hover_delay") return;
    const rect = stageRef.current?.getBoundingClientRect();
    if (!rect) return;
    const relX = e.clientX - rect.left;
    const relY = e.clientY - rect.top;
    const barCenterX = (topBarX / 100) * rect.width;
    const inBarZone = relY <= 8 && Math.abs(relX - barCenterX) <= 170;
    if (inBarZone) {
      if (hideTimerRef.current !== null) {
        window.clearTimeout(hideTimerRef.current);
        hideTimerRef.current = null;
      }
      if (!topBarVisible && hoverTimerRef.current === null) {
        hoverTimerRef.current = window.setTimeout(() => {
          hoverTimerRef.current = null;
          setTopBarVisible(true);
        }, 600);
      }
    } else if (hoverTimerRef.current !== null) {
      window.clearTimeout(hoverTimerRef.current);
      hoverTimerRef.current = null;
    }
  };

  const startTopBarDrag = (e: React.MouseEvent) => {
    e.preventDefault();
    const rect = stageRef.current?.getBoundingClientRect();
    if (!rect || rect.width <= 0) return;
    const onMove = (ev: MouseEvent) => {
      const pct = ((ev.clientX - rect.left) / rect.width) * 100;
      setTopBarX(Math.max(12, Math.min(88, pct)));
    };
    const onUp = () => {
      window.removeEventListener("mousemove", onMove);
      window.removeEventListener("mouseup", onUp);
    };
    window.addEventListener("mousemove", onMove);
    window.addEventListener("mouseup", onUp);
  };

  const sendCombo = async (codes: number[]) => {
    if (!canControl) return;
    for (const c of codes) await api.sendInputKey(c, true);
    for (const c of [...codes].reverse()) await api.sendInputKey(c, false);
  };

  const updateLocalCursor = (clientX: number, clientY: number) => {
    const el = cursorElRef.current;
    const img = cursorImgRef.current;
    const stage = stageRef.current;
    if (!el || !img || !stage) return;
    const sRect = stage.getBoundingClientRect();
    const sc = cssScaleRef.current;
    const x = clientX - sRect.left - img.hx * sc;
    const y = clientY - sRect.top - img.hy * sc;
    el.style.transform = `translate(${x}px, ${y}px)`;
  };

  const effectiveRelativeMouse = Boolean(
    canControl &&
      captureKeys &&
      (mouseMode === "rel" || (mouseMode === "auto" && !cursorVis)),
  );

  useEffect(() => {
    void api.setRelativeMouse(effectiveRelativeMouse);
    return () => {
      void api.setRelativeMouse(false);
    };
  }, [effectiveRelativeMouse]);

  const handleMouseMove = (e: React.MouseEvent<HTMLCanvasElement>) => {
    if (effectiveRelativeMouse) return;
    if (!canControl || !canvasRef.current) return;
    updateLocalCursor(e.clientX, e.clientY);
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

  const showOverlayTopBar =
    isFullscreen &&
    (topBarMode === "always" || (topBarMode === "hover_delay" && topBarVisible));

  const dpr = window.devicePixelRatio || 1;
  let canvasStyle: React.CSSProperties = {};
  let cssScale = 1;
  if (frameSize.w > 0 && stageSize.w > 0 && stageSize.h > 0) {
    const s = Math.min(
      (stageSize.w * dpr) / frameSize.w,
      (stageSize.h * dpr) / frameSize.h,
    );
    const cssW = Math.max(1, Math.round(frameSize.w * s)) / dpr;
    const cssH = Math.max(1, Math.round(frameSize.h * s)) / dpr;
    canvasStyle = { width: `${cssW}px`, height: `${cssH}px` };
    cssScale = cssW / frameSize.w;
  }
  cssScaleRef.current = cssScale;

  const escapeLabel = escapeMode === "right_ctrl" ? t("screen.rightCtrl") : "Ctrl+Alt+Shift+Z";

  const orderedMonitors = [...sources.monitors].sort(
    (a, b) => (a.x ?? 0) - (b.x ?? 0) || (a.y ?? 0) - (b.y ?? 0),
  );
  const monitorLabel = (m: { is_virtual?: boolean; name: string }, _fallbackIdx: number) => {
    if (m.is_virtual) {
      const vList = orderedMonitors.filter((x) => x.is_virtual);
      const vIdx = vList.findIndex((x) => x.name === m.name);
      return `V${(vIdx >= 0 ? vIdx : 0) + 1}`;
    }
    const pList = orderedMonitors.filter((x) => !x.is_virtual);
    const pIdx = pList.findIndex((x) => x.name === m.name);
    return String(pIdx >= 0 ? pIdx + 1 : 1);
  };

  return (
    <>
      <div ref={toolbarRef} className="toolbar">
        {orderedMonitors.map((m, idx) => {
          const val = `monitor:${m.id}`;
          const active = selectedSource === val && !!session;
          return (
            <div key={m.id} className="vdd-split" style={{ display: "inline-flex" }}>
              <button
                className={`btn ${active ? "primary" : ""}`}
                onMouseDown={(e) => e.preventDefault()}
                onClick={() => {
                  setUseVirtualDisplay(false);
                  void startSessionFor(val, false);
                }}
                title={`${m.name} (${m.width}×${m.height})${m.is_primary ? " ★" : ""}`}
              >
                <IconMonitor size={13} />
                {monitorLabel(m, idx)}
              </button>
              {m.is_virtual && (
                <button
                  className={`btn ${active ? "primary" : ""}`}
                  style={{ padding: "0 5px", minWidth: 0 }}
                  title={t("screen.virtCloseOne")}
                  aria-label={t("screen.virtCloseOne")}
                  onMouseDown={(e) => e.preventDefault()}
                  onClick={() => {
                    void removeVirtualDisplay(m.name);
                  }}
                >
                  ×
                </button>
              )}
            </div>
          );
        })}
        {orderedMonitors.length > 0 && (
          <div className="popover-wrap">
            <button
              className={`btn icon ${openMenu === "layout" ? "primary" : ""}`}
              title={t("screen.layoutMapTitle")}
              onMouseDown={(e) => e.preventDefault()}
              onClick={(e) => toggleMenu("layout", e)}
            >
              ⊞
            </button>
            {openMenu === "layout" && (() => {
              const minX = Math.min(...orderedMonitors.map((m) => m.x ?? 0));
              const minY = Math.min(...orderedMonitors.map((m) => m.y ?? 0));
              const maxX = Math.max(...orderedMonitors.map((m) => (m.x ?? 0) + Math.max(1, m.width)));
              const maxY = Math.max(...orderedMonitors.map((m) => (m.y ?? 0) + Math.max(1, m.height)));
              const totalW = Math.max(1, maxX - minX);
              const totalH = Math.max(1, maxY - minY);
              const boxW = 240;
              const boxH = 120;
              const pad = 8;
              const scale = Math.min((boxW - pad * 2) / totalW, (boxH - pad * 2) / totalH);
              const drawW = totalW * scale;
              const drawH = totalH * scale;
              const offX = (boxW - drawW) / 2;
              const offY = (boxH - drawH) / 2;
              return (
                <div
                  className={`popover-menu ${popoverAlign === "left" ? "popover-left" : ""}`}
                  style={{ padding: 10, minWidth: boxW + 20 }}
                >
                  <div style={{ fontSize: 12, fontWeight: 500, marginBottom: 6 }}>
                    {t("screen.layoutMapHeading")}
                  </div>
                  <div
                    style={{
                      position: "relative",
                      width: boxW,
                      height: boxH,
                      borderRadius: 6,
                      background: "rgba(15, 23, 42, 0.55)",
                      border: "1px solid rgba(148, 163, 184, 0.25)",
                    }}
                  >
                    {orderedMonitors.map((m, idx) => {
                      const val = `monitor:${m.id}`;
                      const isAct = selectedSource === val && !!session;
                      const left = offX + ((m.x ?? 0) - minX) * scale;
                      const top = offY + ((m.y ?? 0) - minY) * scale;
                      const w = Math.max(24, m.width * scale - 2);
                      const h = Math.max(20, m.height * scale - 2);
                      return (
                        <button
                          key={m.id}
                          type="button"
                          title={`${m.name} (${m.width}×${m.height})${m.is_primary ? " ★" : ""}`}
                          onClick={() => {
                            setUseVirtualDisplay(false);
                            setOpenMenu(null);
                            void startSessionFor(val, false);
                          }}
                          style={{
                            position: "absolute",
                            left,
                            top,
                            width: w,
                            height: h,
                            padding: 2,
                            borderRadius: 4,
                            border: isAct
                              ? "2px solid #60a5fa"
                              : m.is_virtual
                                ? "1px dashed #a78bfa"
                                : "1px solid rgba(148, 163, 184, 0.5)",
                            background: isAct
                              ? "rgba(59, 130, 246, 0.35)"
                              : m.is_virtual
                                ? "rgba(139, 92, 246, 0.2)"
                                : "rgba(51, 65, 85, 0.65)",
                            color: "#f8fafc",
                            fontSize: 10,
                            display: "flex",
                            flexDirection: "column",
                            alignItems: "center",
                            justifyContent: "center",
                            cursor: "pointer",
                            lineHeight: 1.15,
                          }}
                        >
                          <span style={{ fontWeight: 600 }}>
                            {monitorLabel(m, idx)}
                            {m.is_primary ? " ★" : ""}
                          </span>
                          <span style={{ fontSize: 9, opacity: 0.78 }}>
                            {m.width}×{m.height}
                          </span>
                        </button>
                      );
                    })}
                  </div>
                  <div style={{ display: "flex", flexWrap: "wrap", gap: 4, marginTop: 8 }}>
                    {orderedMonitors.map((m, idx) => (
                      <button
                        key={`pop-${m.id}`}
                        type="button"
                        className="btn"
                        style={{ padding: "2px 6px", fontSize: 10 }}
                        title={`${t("screen.openNewWindow")}: ${m.name}`}
                        onClick={() => {
                          setOpenMenu(null);
                          void api.openSessionWindow(targetHost, {
                            newWindow: true,
                            sourceId: m.id,
                          });
                        }}
                      >
                        {monitorLabel(m, idx)} ↗
                      </button>
                    ))}
                  </div>
                </div>
              );
            })()}
          </div>
        )}
        {(sources.virtual_display_available || sources.virtual_display_supported) && (
          <>
            <div className="popover-wrap">
              <div className="vdd-split">
                <button
                  className="btn"
                  disabled={!sources.virtual_display_available}
                  onMouseDown={(e) => e.preventDefault()}
                  onClick={() => {
                    setOpenMenu(null);
                    setUseVirtualDisplay(true);
                    void startSessionFor("monitor:__new_vdd__", true);
                  }}
                  title={
                    sources.virtual_display_available
                      ? t("screen.virtAvailableTitle", { driver: sources.virtual_display_driver ?? "IddCx" })
                      : t("screen.virtMissingTitle")
                  }
                >
                  {t("screen.virtBtn")}
                </button>
                <button
                  className={`btn ${openMenu === "vdd" ? "primary" : ""}`}
                  disabled={!sources.virtual_display_available}
                  title={t("screen.virtOptionsTitle")}
                  onMouseDown={(e) => e.preventDefault()}
                  onClick={(e) => toggleMenu("vdd", e)}
                >
                  ▾
                </button>
              </div>
              {openMenu === "vdd" && (
                <div className={`popover-menu settings-popover ${popoverAlign === "left" ? "popover-left" : ""}`}>
                  <div className="popover-row">
                    <span>{t("screen.virtRes")}</span>
                    <select
                      className="select"
                      value={vddPresetRes}
                      onChange={(e) => {
                        const val = e.target.value as
                          | "auto"
                          | "1280x720"
                          | "1600x900"
                          | "1920x1080"
                          | "2560x1440"
                          | "3840x2160"
                          | "custom";
                        setVddPresetRes(val);
                        try {
                          localStorage.setItem("natmux_vdd_res_v1", val);
                        } catch {}
                      }}
                    >
                      <option value="1280x720">1280×720</option>
                      <option value="1600x900">1600×900</option>
                      <option value="1920x1080">1920×1080</option>
                      <option value="2560x1440">2560×1440</option>
                      <option value="3840x2160">3840×2160</option>
                      <option value="auto">{t("screen.virtResAuto")}</option>
                      <option value="custom">{t("screen.virtResCustom")}</option>
                    </select>
                  </div>
                  {vddPresetRes === "custom" && (
                    <div className="popover-row">
                      <span>W × H</span>
                      <div className="row" style={{ gap: 4, flexWrap: "nowrap" }}>
                        <input
                          type="number"
                          className="input"
                          min={640}
                          max={3840}
                          value={vddCustomW}
                          style={{ width: 68 }}
                          onChange={(e) => {
                            const v = Math.round(Number(e.target.value) || 1920);
                            setVddCustomW(v);
                            try {
                              localStorage.setItem("natmux_vdd_custom_w_v1", String(v));
                            } catch {}
                          }}
                        />
                        <span>×</span>
                        <input
                          type="number"
                          className="input"
                          min={480}
                          max={2160}
                          value={vddCustomH}
                          style={{ width: 68 }}
                          onChange={(e) => {
                            const v = Math.round(Number(e.target.value) || 1080);
                            setVddCustomH(v);
                            try {
                              localStorage.setItem("natmux_vdd_custom_h_v1", String(v));
                            } catch {}
                          }}
                        />
                      </div>
                    </div>
                  )}
                  <div className="popover-row">
                    <span>{t("screen.virtFps")}</span>
                    <select
                      className="select"
                      value={vddFps}
                      onChange={(e) => {
                        const val = Number(e.target.value) === 120 ? 120 : 60;
                        setVddFps(val);
                        try {
                          localStorage.setItem("natmux_vdd_fps_v1", String(val));
                        } catch {}
                      }}
                    >
                      <option value={60}>60 Hz</option>
                      <option value={120}>120 Hz</option>
                    </select>
                  </div>
                  <div className="popover-row">
                    <span>{t("screen.virtPlacement")}</span>
                    <select
                      className="select"
                      value={vddPlacement}
                      onChange={(e) => {
                        const val = e.target.value as "right" | "left" | "above" | "below";
                        setVddPlacement(val);
                        try {
                          localStorage.setItem("natmux_vdd_place_v1", val);
                        } catch {}
                      }}
                    >
                      <option value="right">{t("screen.placeRight")}</option>
                      <option value="left">{t("screen.placeLeft")}</option>
                      <option value="above">{t("screen.placeAbove")}</option>
                      <option value="below">{t("screen.placeBelow")}</option>
                    </select>
                  </div>
                  <div className="popover-row">
                    <span>{t("screen.virtPrimary")}</span>
                    <label className="check">
                      <input
                        type="checkbox"
                        checked={virtualMakePrimary}
                        onChange={(e) => {
                          const val = e.target.checked;
                          setVirtualMakePrimary(val);
                          try {
                            localStorage.setItem("natmux_vdd_primary_v1", val ? "1" : "0");
                          } catch {}
                        }}
                      />
                      {t("screen.virtTempPrimary")}
                    </label>
                  </div>
                  <button
                    className="btn primary"
                    onClick={() => {
                      setOpenMenu(null);
                      setUseVirtualDisplay(true);
                      void startSessionFor("monitor:__new_vdd__", true);
                    }}
                  >
                    {t("screen.virtCreateNow")}
                  </button>
                  {orderedMonitors.some((m) => m.is_virtual) && (
                    <button
                      className="btn danger"
                      onClick={() => {
                        setOpenMenu(null);
                        void removeVirtualDisplay("");
                      }}
                    >
                      {t("screen.virtCloseAll")}
                    </button>
                  )}
                </div>
              )}
            </div>
            {vddActive && (
              <button
                className="btn danger icon"
                title={t("screen.virtOffTitle")}
                onMouseDown={(e) => e.preventDefault()}
                onClick={async () => {
                  setUseVirtualDisplay(false);
                  setVddActive(false);
                  if (session) {
                    await api.stopScreenSession(false).catch(() => {});
                    setSession(null);
                    await refreshSources();
                    await startSessionFor("monitor:monitor:0", false);
                  } else {
                    void refreshSources();
                  }
                }}
              >
                ×
              </button>
            )}
          </>
        )}
        <button
          className="btn icon"
          onClick={refreshSources}
          disabled={!!session}
          title={t("screen.refreshSources")}
        >
          <IconRefresh size={13} />
        </button>
        {!session ? (
          <button className="btn primary" onClick={startSession}>
            <IconPlay size={13} />
            {t("screen.connect")}
          </button>
        ) : (
          <button className="btn danger" onClick={stopSession}>
            <IconSquare size={13} />
            {t("screen.stop")}
          </button>
        )}
        <span className="sep" />
        <button
          className={`btn ${captureKeys ? "ok" : ""}`}
          disabled={!canControl}
          title={t("screen.inputTitle", { escape: escapeLabel })}
          onMouseDown={(e) => e.preventDefault()}
          onClick={() => {
            const next = !captureKeys;
            setCaptureKeys(next);
            if (next) canvasRef.current?.focus();
          }}
        >
          {captureKeys ? <IconLock size={13} /> : <IconUnlock size={13} />}
          {captureKeys ? t("screen.inputRemote") : t("screen.inputForward")}
        </button>
        <button
          className={`btn icon ${viewOnly ? "warn" : ""}`}
          disabled={Boolean(session && !session.allow_control)}
          aria-label={viewOnly ? t("screen.viewOnlyActive") : t("screen.viewOnly")}
          aria-pressed={viewOnly}
          title={viewOnly ? t("screen.viewOnlyActive") : t("screen.viewOnlyTitle")}
          onMouseDown={(e) => e.preventDefault()}
          onClick={() => {
            setViewOnly((prev) => {
              const next = !prev;
              if (next) {
                setCaptureKeys(false);
                void api.sendInputReleaseAll();
              }
              return next;
            });
          }}
        >
          <IconEye size={14} />
        </button>
        <button
          className={`btn icon ${clipboardSync ? "primary" : ""}`}
          aria-label={t("screen.clipboard")}
          aria-pressed={clipboardSync}
          title={t("screen.clipboardTitle")}
          onMouseDown={(e) => e.preventDefault()}
          onClick={() => setClipboardSync((prev) => !prev)}
        >
          <IconClipboard size={14} />
        </button>

        <div className="popover-wrap">
          <button
            className={`btn ${openMenu === "actions" ? "primary" : ""}`}
            disabled={!session?.allow_control}
            title={t("screen.actionsTitle")}
            onMouseDown={(e) => e.preventDefault()}
            onClick={(e) => toggleMenu("actions", e)}
          >
            <IconZap size={13} />
            {t("screen.actions")}
          </button>
          {openMenu === "actions" && (
            <div
              className={`popover-menu ${popoverAlign === "left" ? "popover-left" : ""}`}
              style={{ minWidth: 160 }}
            >
              <button
                className="btn"
                onClick={() => {
                  sendCombo([0xe3]);
                  setOpenMenu(null);
                }}
              >
                Win
              </button>
              <button
                className="btn"
                onClick={() => {
                  sendCombo([0xe2, 0x2b]);
                  setOpenMenu(null);
                }}
              >
                Alt+Tab
              </button>
              <button
                className="btn"
                title={t("screen.actionsServiceTitle")}
                onClick={() => {
                  void api.screenSendSas();
                  setOpenMenu(null);
                }}
              >
                Ctrl+Alt+Del
              </button>
              <button
                className="btn"
                title={t("screen.pasteAsKeystrokesTitle")}
                onClick={() => {
                  setOpenMenu(null);
                  api
                    .pasteClipboardAsKeystrokes()
                    .then((count) => {
                      if (count === 0) showNotice(t("screen.pasteEmpty"));
                      else showNotice(t("screen.pasteSent", { count }));
                    })
                    .catch((err) => {
                      setError(err instanceof Error ? err.message : String(err));
                    });
                }}
              >
                {t("screen.pasteAsKeystrokes")}
              </button>
              <button
                className={`btn ${privacyActive ? "warn" : ""}`}
                title={t("screen.privacyTitle")}
                onClick={() => {
                  setOpenMenu(null);
                  void api.screenSetPrivacyMode(!privacyActive).catch((err) => {
                    setError(err instanceof Error ? err.message : String(err));
                  });
                }}
              >
                {privacyActive ? t("screen.privacyDisable") : t("screen.privacyEnable")}
              </button>
            </div>
          )}
        </div>

        <div className="popover-wrap">
          <button
            className={`btn ${openMenu === "settings" ? "primary" : ""}`}
            title={t("screen.settingsTitle")}
            onMouseDown={(e) => e.preventDefault()}
            onClick={(e) => toggleMenu("settings", e)}
          >
            <IconSliders size={13} />
            {t("screen.settings")}
          </button>
          {openMenu === "settings" && (
            <div className={`popover-menu settings-popover ${popoverAlign === "left" ? "popover-left" : ""}`}>
              <div className="popover-row">
                <span>{t("screen.source")}</span>
                <select
                  className="select"
                  value={selectedSource}
                  onChange={(e) => setSelectedSource(e.target.value)}
                  disabled={!!session}
                >
                  {sources.monitors.map((m) => (
                    <option key={m.id} value={`monitor:${m.id}`}>
                      {m.name} ({m.width}×{m.height}){m.is_primary ? " *" : ""}
                    </option>
                  ))}
                  {sources.windows.map((w) => (
                    <option key={w.id} value={`window:${w.id}`}>
                      {t("screen.windowPrefix")} {w.title} [{w.process_name}]
                    </option>
                  ))}
                </select>
              </div>
              <div className="popover-row">
                <span>{t("screen.quality")}</span>
                <select
                  className="select"
                  value={screenMode}
                  onChange={(e) => {
                    const next = e.target.value as "auto" | "crisp" | "smooth";
                    setScreenMode(next);
                    if (session) {
                      const rect = stageRef.current?.getBoundingClientRect();
                      const dpr = window.devicePixelRatio || 1;
                      const vw = sharp1to1 ? 3840 : Math.max(640, Math.round((rect?.width ?? 1280) * dpr));
                      const vh = sharp1to1 ? 2160 : Math.max(360, Math.round((rect?.height ?? 720) * dpr));
                      void api.screenViewportUpdate(vw, vh, next);
                    }
                  }}
                >
                  <option value="auto">{t("screen.modeAuto")}</option>
                  <option value="crisp">{t("screen.modeCrisp")}</option>
                  <option value="smooth">{t("screen.modeSmooth")}</option>
                </select>
              </div>
              <div className="popover-row">
                <span>{t("screen.scale")}</span>
                <label className="check" title={t("screen.scale1to1Title")}>
                  <input
                    type="checkbox"
                    checked={sharp1to1}
                    onChange={(e) => setSharp1to1(e.target.checked)}
                  />
                  {t("screen.scale1to1")}
                </label>
              </div>
              <div className="popover-row">
                <span>{t("screen.mouse")}</span>
                <select
                  className="select"
                  value={mouseMode}
                  onChange={(e) => setMouseMode(e.target.value as "auto" | "abs" | "rel")}
                >
                  <option value="auto">{t("screen.mouseAuto")}</option>
                  <option value="abs">{t("screen.mouseAbs")}</option>
                  <option value="rel">{t("screen.mouseRel")}</option>
                </select>
              </div>
              <div className="popover-row">
                <span>{t("screen.escape")}</span>
                <select
                  className="select"
                  value={escapeMode}
                  onChange={(e) => setEscapeMode(e.target.value as EscapeMode)}
                >
                  <option value="right_ctrl">{t("screen.rightCtrl")}</option>
                  <option value="ctrl_alt_shift_z">Ctrl+Alt+Shift+Z</option>
                </select>
              </div>
              <div className="popover-row">
                <span>{t("screen.panel")}</span>
                <select
                  className="select"
                  value={topBarMode}
                  onChange={(e) => setTopBarMode(e.target.value as TopBarMode)}
                >
                  <option value="hover_delay">{t("screen.panelHover")}</option>
                  <option value="always">{t("screen.panelAlways")}</option>
                  <option value="hidden">{t("screen.panelHidden")}</option>
                </select>
              </div>
              <div className="popover-row">
                <span>{t("screen.audioTransport")}</span>
                <select
                  className="select"
                  value={audioTransport}
                  onChange={(e) => setAudioTransport(e.target.value as "auto" | "datagram" | "stream")}
                >
                  <option value="auto">{t("screen.audioAuto")}</option>
                  <option value="datagram">{t("screen.audioDatagram")}</option>
                  <option value="stream">{t("screen.audioStream")}</option>
                </select>
              </div>
              <div className="popover-row">
                <span>{t("screen.audio")}</span>
                <label className="check">
                  <input type="checkbox" checked={audioEnabled} onChange={(e) => setAudioEnabled(e.target.checked)} />
                  {audioEnabled ? <IconVolume size={14} /> : <IconVolumeMuted size={14} />}
                  {audioEnabled ? t("screen.enabled") : t("screen.disabled")}
                </label>
              </div>
              {audioEnabled && <div className="popover-row audio-settings-row">
                <span>{t("screen.volume")}</span>
                <label className="audio-settings-range">
                  <input type="range" min={0} max={1} step={0.05} value={audioVolume}
                    aria-label="Remote audio volume" onChange={(e) => setAudioVolume(Number(e.target.value))} />
                  <output>{Math.round(audioVolume * 100)}%</output>
                </label>
              </div>}
              {(sources?.virtual_display_available || sources?.virtual_display_supported) && (
                <div
                  className="popover-row"
                  title={
                    sources?.virtual_display_available
                      ? `Driver: ${sources.virtual_display_driver ?? "IddCx"}`
                      : t("screen.virtMissingTitle")
                  }
                >
                  <span>{t("screen.virtScreen")}</span>
                  {sources?.virtual_display_available ? (
                    <label className="check">
                      <input
                        type="checkbox"
                        checked={useVirtualDisplay}
                        onChange={(e) => setUseVirtualDisplay(e.target.checked)}
                      />
                      {t("screen.virtTemp")}
                    </label>
                  ) : (
                    <button
                      className="btn primary"
                      disabled={installingRemoteVdd}
                      onClick={async () => {
                        setInstallingRemoteVdd(true);
                        setError(null);
                        try {
                          await api.installRemoteVirtualDisplay(targetHost);
                          await refreshSources();
                        } catch (e) {
                          setError(String(e));
                        } finally {
                          setInstallingRemoteVdd(false);
                        }
                      }}
                    >
                      {installingRemoteVdd
                        ? `${t("screen.virtInstalling")} (${vddInstallSecs}s)`
                        : t("screen.virtInstall")}
                    </button>
                  )}
                </div>
              )}
              {sources?.virtual_display_available && (
                <>
                  <div className="popover-row">
                    <span>{t("screen.virtRes")}</span>
                    <select
                      className="select"
                      value={vddPresetRes}
                      onChange={(e) => {
                        const val = e.target.value as
                          | "auto"
                          | "1280x720"
                          | "1600x900"
                          | "1920x1080"
                          | "2560x1440"
                          | "3840x2160"
                          | "custom";
                        setVddPresetRes(val);
                        try {
                          localStorage.setItem("natmux_vdd_res_v1", val);
                        } catch {}
                      }}
                    >
                      <option value="1280x720">1280×720</option>
                      <option value="1600x900">1600×900</option>
                      <option value="1920x1080">1920×1080</option>
                      <option value="2560x1440">2560×1440</option>
                      <option value="3840x2160">3840×2160</option>
                      <option value="auto">{t("screen.virtResAuto")}</option>
                      <option value="custom">{t("screen.virtResCustom")}</option>
                    </select>
                  </div>
                  <div className="popover-row">
                    <span>{t("screen.virtFps")}</span>
                    <select
                      className="select"
                      value={vddFps}
                      onChange={(e) => {
                        const val = Number(e.target.value) === 120 ? 120 : 60;
                        setVddFps(val);
                        try {
                          localStorage.setItem("natmux_vdd_fps_v1", String(val));
                        } catch {}
                      }}
                    >
                      <option value={60}>60 Hz</option>
                      <option value={120}>120 Hz</option>
                    </select>
                  </div>
                  <div className="popover-row">
                    <span>{t("screen.virtPlacement")}</span>
                    <select
                      className="select"
                      value={vddPlacement}
                      onChange={(e) => {
                        const val = e.target.value as "right" | "left" | "above" | "below";
                        setVddPlacement(val);
                        try {
                          localStorage.setItem("natmux_vdd_place_v1", val);
                        } catch {}
                      }}
                    >
                      <option value="right">{t("screen.placeRight")}</option>
                      <option value="left">{t("screen.placeLeft")}</option>
                      <option value="above">{t("screen.placeAbove")}</option>
                      <option value="below">{t("screen.placeBelow")}</option>
                    </select>
                  </div>
                </>
              )}
              {useVirtualDisplay && (
                <div className="popover-row">
                  <span>{t("screen.virtPrimary")}</span>
                  <label className="check">
                    <input
                      type="checkbox"
                      checked={virtualMakePrimary}
                      onChange={(e) => {
                        const val = e.target.checked;
                        setVirtualMakePrimary(val);
                        try {
                          localStorage.setItem("natmux_vdd_primary_v1", val ? "1" : "0");
                        } catch {}
                      }}
                    />
                    {t("screen.virtTempPrimary")}
                  </label>
                </div>
              )}
            </div>
          )}
        </div>

        <button
          className="btn icon"
          title={t("screen.fullscreen")}
          onMouseDown={(e) => e.preventDefault()}
          onClick={() => {
            setOpenMenu(null);
            void stageRef.current?.requestFullscreen?.()?.then(() => {
              const kb = (navigator as { keyboard?: { lock?: (keys?: string[]) => Promise<void> } })
                .keyboard;
              void kb?.lock?.(["Escape"]).catch(() => {});
              canvasRef.current?.focus();
            });
          }}
        >
          <IconMaximize size={13} />
        </button>
        <span className="toolbar-sep" />
        <div
          className="audio-control-group"
          onMouseEnter={(e) => {
            setAudioPopoverAlign(e.currentTarget.getBoundingClientRect().left < 220 ? "left" : "right");
          }}
          onFocus={(e) => {
            setAudioPopoverAlign(e.currentTarget.getBoundingClientRect().left < 220 ? "left" : "right");
          }}
          onWheel={(e) => {
            e.preventDefault();
            adjustAudioVolume(e.deltaY < 0 ? 0.05 : -0.05);
          }}
        >
          <div className="audio-volume-control">
            <button
              className="audio-volume-trigger"
              type="button"
              onClick={() => setAudioEnabled((enabled) => !enabled)}
              title={t("screen.audioToggleTitle", {
                action: audioEnabled ? t("screen.disableAction") : t("screen.enableAction"),
                pct: Math.round(audioVolume * 100),
              })}
              aria-label={`${audioEnabled ? "Disable" : "Enable"} remote audio`}
              aria-pressed={audioEnabled}
            >
              {!audioEnabled || audioVolume === 0 ? <IconVolumeMuted size={15} /> : <IconVolume size={15} />}
            </button>
            <div className={`audio-volume-popover ${audioPopoverAlign === "left" ? "popover-left" : ""}`}>
              <span>{t("screen.volume")}</span>
              <input
                type="range"
                min={0}
                max={1}
                step={0.05}
                value={audioVolume}
                aria-label="Remote audio volume"
                onChange={(e) => setAudioVolume(Number(e.target.value))}
              />
              <output>{Math.round(audioVolume * 100)}%</output>
            </div>
          </div>
        </div>
        <span className="status-text">
          {privacyActive && (
            <span className="badge warn" style={{ marginRight: 6 }}>
              {t("screen.privacyActiveBadge")}
            </span>
          )}
          {session
            ? `${resLabel} · ${fps} FPS · ${bitrateKbps >= 1000 ? `${(bitrateKbps / 1000).toFixed(1)} Mbps` : `${bitrateKbps} kbps`}`
            : t("screen.waiting")}
        </span>
      </div>

      <div
        ref={stageRef}
        className={`screen-stage ${session ? "streaming" : ""}`}
        onMouseMove={handleStageMouseMove}
      >
        {reconnecting && (
          <div className="badge warn" style={{ position: "absolute", top: 10, left: "50%", transform: "translateX(-50%)", zIndex: 20, display: "flex", alignItems: "center", gap: 8 }}>
            <span>{reconnecting}</span>
            <button
              className="banner-close"
              title={t("screen.close")}
              onClick={() => {
                clearReconnectTimer();
                autoRetryCountRef.current = 0;
                setReconnecting(null);
              }}
            >
              ×
            </button>
          </div>
        )}
        {error && (
          <div className="error-banner floating">
            <span>{error}</span>
            <button className="banner-close" title={t("screen.close")} onClick={() => setError(null)}>
              ×
            </button>
          </div>
        )}
        {isFullscreen && topBarMode === "hover_delay" && !showOverlayTopBar && (
          <div className="overlay-notch" style={{ left: `${topBarX}%` }} />
        )}
        {showOverlayTopBar && (
          <div
            className="overlay-topbar"
            style={{ left: `${topBarX}%` }}
            onMouseEnter={() => {
              if (hideTimerRef.current !== null) {
                window.clearTimeout(hideTimerRef.current);
                hideTimerRef.current = null;
              }
            }}
            onMouseLeave={() => {
              if (topBarMode === "hover_delay") {
                hideTimerRef.current = window.setTimeout(() => {
                  setTopBarVisible(false);
                }, 300);
              }
            }}
          >
            <span
              className="overlay-drag-handle"
              title={t("screen.dragBarTitle")}
              onMouseDown={startTopBarDrag}
            >
              ⋮⋮
            </span>
            {orderedMonitors.map((m, idx) => (
              <button
                key={m.id}
                className={`btn ${selectedSource === `monitor:${m.id}` ? "primary" : ""}`}
                onClick={() => {
                  setUseVirtualDisplay(false);
                  void startSessionFor(`monitor:${m.id}`, false);
                }}
                title={`${m.name} (${m.width}×${m.height})${m.is_primary ? " ★" : ""}`}
              >
                <IconMonitor size={12} />
                {monitorLabel(m, idx)}
              </button>
            ))}
            <span className="status-text">
              {resLabel} · {fps} FPS · {t("screen.escape")}: {escapeLabel}
            </span>
            <button className="btn danger" onClick={exitCaptureAndFullscreen}>
              <IconLogOut size={12} />
              {t("screen.escape")}
            </button>
          </div>
        )}
        {!session && (
          <div style={{ display: "flex", flexDirection: "column", alignItems: "center", gap: 8, color: "var(--muted)", fontSize: 13 }}>
            <IconMonitor size={32} style={{ opacity: 0.45 }} />
            <span>{t("screen.emptyHint")}</span>
          </div>
        )}
        <canvas
          ref={canvasRef}
          className="screen-canvas"
          tabIndex={0}
          style={{
            ...canvasStyle,
            display: session ? "block" : "none",
            cursor: session && canControl && cursorVis && cursorImg ? "none" : undefined,
          }}
          onMouseMove={handleMouseMove}
          onMouseDown={(e) => {
            canvasRef.current?.focus();
            syncLockStateIfPending(e);
            if (canControl) void api.sendInputMouseButton(mapButton(e.button), true);
          }}
          onMouseUp={(e) => {
            if (canControl) void api.sendInputMouseButton(mapButton(e.button), false);
          }}
          onWheel={(e) => {
            if (canControl) {
              void api.sendInputMouseWheel(Math.round(-e.deltaX), Math.round(-e.deltaY));
            }
          }}
          onContextMenu={(e) => e.preventDefault()}
          onKeyDown={(e) => {
            e.preventDefault();
            e.stopPropagation();
            if (!canControl || captureKeys) return;
            syncLockStateIfPending(e);
            const hid = CODE_TO_HID[e.code];
            if (hid !== undefined) enqueueKey(hid, true);
          }}
          onKeyUp={(e) => {
            e.preventDefault();
            e.stopPropagation();
            if (!canControl || captureKeys) return;
            const hid = CODE_TO_HID[e.code];
            if (hid !== undefined) enqueueKey(hid, false);
          }}
          onBlur={() => {
            if (canControl) void api.sendInputReleaseAll();
          }}
          onFocus={() => {
            if (canControl) {
              lockSyncPendingRef.current = true;
            }
          }}
        />
        {session && cursorVis && cursorImg && !effectiveRelativeMouse && (
          <img
            ref={cursorElRef}
            src={cursorImg.url}
            alt=""
            className="cursor-overlay"
            style={{
              width: `${cursorImg.w * cssScale}px`,
              height: `${cursorImg.h * cssScale}px`,
              left: 0,
              top: 0,
              ...(canControl
                ? {}
                : {
                    transform: `translate(${
                      (canvasRef.current && stageRef.current
                        ? canvasRef.current.getBoundingClientRect().left -
                          stageRef.current.getBoundingClientRect().left
                        : 0) +
                      (cursorPos.x - cursorImg.hx) * cssScale
                    }px, ${
                      (canvasRef.current && stageRef.current
                        ? canvasRef.current.getBoundingClientRect().top -
                          stageRef.current.getBoundingClientRect().top
                        : 0) +
                      (cursorPos.y - cursorImg.hy) * cssScale
                    }px)`,
                  }),
            }}
          />
        )}
        {session && dragOver && (
          <div
            style={{
              position: "absolute",
              inset: 12,
              border: "2px dashed rgba(96, 165, 250, 0.9)",
              borderRadius: 10,
              background: "rgba(15, 23, 42, 0.72)",
              color: "#e2e8f0",
              display: "flex",
              alignItems: "center",
              justifyContent: "center",
              fontSize: 15,
              fontWeight: 500,
              pointerEvents: "none",
              zIndex: 30,
            }}
          >
            {t("screen.dropFilesHint")}
          </div>
        )}
        {actionNotice && (
          <div
            style={{
              position: "absolute",
              bottom: 16,
              left: "50%",
              transform: "translateX(-50%)",
              padding: "6px 14px",
              borderRadius: 999,
              background: "rgba(15, 23, 42, 0.9)",
              border: "1px solid rgba(148, 163, 184, 0.35)",
              color: "#f8fafc",
              fontSize: 12,
              pointerEvents: "none",
              zIndex: 35,
            }}
          >
            {actionNotice}
          </div>
        )}
      </div>
    </>
  );
}
