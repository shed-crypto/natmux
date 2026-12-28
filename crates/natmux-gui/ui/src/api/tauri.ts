import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";

export interface SavedPeer {
  name: string;
  endpoint_id: string;
  relay_url: string | null;
  direct_addrs: string[];
  connected: boolean;
}

export interface DiscoveredPeer {
  endpoint_id: string;
  addrs: string[];
}

export interface PeersList {
  saved: SavedPeer[];
  discovered: DiscoveredPeer[];
}

export interface PeerStatus {
  connected: boolean;
  path_kind: string;
  remote_addr: string | null;
  rtt_ms: number | null;
  host_name: string | null;
  host_version: string | null;
  upgrade_sent_bytes: number | null;
  upgrade_total_bytes: number | null;
  upgrade_stage: string | null;
}

export interface AccountStatus {
  initialized: boolean;
  account_id: string | null;
  key_token: string | null;
  synced_peers: number;
}

export interface MonitorInfo {
  id: string;
  name: string;
  x?: number;
  y?: number;
  width: number;
  height: number;
  scale_milli: number;
  is_primary: boolean;
  is_virtual?: boolean;
}

export interface WindowInfo {
  id: string;
  title: string;
  process_name: string;
  width: number;
  height: number;
  is_minimized: boolean;
}

export interface ScreenSources {
  monitors: MonitorInfo[];
  windows: WindowInfo[];
  virtual_display_available: boolean;
  virtual_display_supported?: boolean;
  virtual_display_driver: string | null;
}

export interface ScreenSession {
  session_id: string;
  width: number;
  height: number;
  allow_control: boolean;
  ws_url: string;
  token: string;
}

export type ScreenEvent =
  | {
      kind: "cursor_shape";
      cursor_id: number;
      width: number;
      height: number;
      hotspot_x: number;
      hotspot_y: number;
      rgba_base64: string;
    }
  | { kind: "cursor_pos"; x: number; y: number }
  | { kind: "cursor_visibility"; visible: boolean }
  | { kind: "stopped"; reason: string }
  | { kind: "privacy_state"; active: boolean; detail: string };

export interface PtyOutputEvent {
  tab_id: string;
  data_base64: string;
  exited_code: number | null;
}

export interface OpenedPty {
  tab_id: string;
  session_id: string;
  snapshot_base64: string | null;
}

export interface RemoteSession {
  session_id: string;
  profile: string;
  cols: number;
  rows: number;
  attached_clients: number;
  detached_since_unix_ms: number | null;
}

export interface StartedAudio {
  session_id: string;
  ws_url: string | null;
  token: string | null;
  sample_rate: number;
  channels: number;
  frame_ms: number;
  transport: string;
}

export interface AudioPacketEvent {
  pts_us: number;
  seq: number;
  pcm_base64: string;
}

export interface FsEntry {
  name: string;
  is_dir: boolean;
  is_symlink: boolean;
  size: number;
}

export interface LocalDir {
  path: string;
  entries: FsEntry[];
}

export interface HostPeer {
  name: string;
  endpoint_id: string;
  role: string;
  connected: boolean;
}

export interface PendingConfirmation {
  id: string;
  kind: string;
  peer_name: string;
  peer_id: string;
  detail: string;
  created_at_unix_secs: number;
}

export interface HostPtyEvent {
  seq: number;
  kind: string;
  session_id: string;
  profile: string;
  mirror_mode: string;
}

export interface HostOverview {
  running: boolean;
  endpoint_id: string | null;
  autostart_enabled: boolean;
  peers: HostPeer[];
  sessions: RemoteSession[];
  pending_confirmations: PendingConfirmation[];
  pty_events: HostPtyEvent[];
}

export interface HostTicket {
  ticket: string;
  expires_at_unix_secs: number;
  role: string;
}

export interface SupportInviteInfo {
  operator_id: string;
  role: string;
  label: string;
  session_ttl_secs: number | null;
  invite_token: string;
}

export interface SupportSessionStatus {
  active: boolean;
  label: string;
  operator_id: string;
  role: string;
  session_ttl_secs: number | null;
}

export const api = {
  listPeers: (includeLan: boolean) => invoke<PeersList>("list_peers", { includeLan }),
  peerStatus: (targetHost: string) => invoke<PeerStatus>("peer_status", { targetHost }),
  pairTicket: (ticket: string, alias?: string) =>
    invoke<string>("pair_ticket", { ticket, alias: alias || null }),
  pairPassword: (endpointId: string, password: string, alias?: string) =>
    invoke<string>("pair_password", { endpointId, password, alias: alias || null }),
  forgetPeer: (name: string) => invoke<void>("forget_peer", { name }),
  renamePeer: (oldName: string, newName: string) =>
    invoke<void>("rename_peer", { oldName, newName }),

  accountStatus: () => invoke<AccountStatus>("account_status"),
  accountInit: () => invoke<AccountStatus>("account_init"),
  accountLogin: (keyOrPhrase: string) => invoke<AccountStatus>("account_login", { keyOrPhrase }),
  accountLogout: () => invoke<void>("account_logout"),

  listScreenSources: (targetHost: string) =>
    invoke<ScreenSources>("list_screen_sources", { targetHost }),
  startScreenSession: (
    targetHost: string,
    sourceKind: string,
    sourceId: string,
    viewportWidth: number,
    viewportHeight: number,
    mode?: "auto" | "crisp" | "smooth",
    useVirtualDisplay?: boolean,
    virtualMakePrimary?: boolean,
    virtualFps?: number,
    virtualPlacement?: "right" | "left" | "above" | "below",
  ) =>
    invoke<ScreenSession>("start_screen_session", {
      targetHost,
      sourceKind,
      sourceId,
      viewportWidth,
      viewportHeight,
      mode: mode ?? "auto",
      useVirtualDisplay: useVirtualDisplay ?? false,
      virtualMakePrimary: virtualMakePrimary ?? false,
      virtualFps: virtualFps ?? 60,
      virtualPlacement: virtualPlacement ?? "right",
    }),
  stopScreenSession: (keepVdd?: boolean) =>
    invoke<void>("stop_screen_session", { keepVdd: keepVdd ?? false }),
  screenViewportUpdate: (width: number, height: number, mode?: "auto" | "crisp" | "smooth") =>
    invoke<void>("screen_viewport_update", { width, height, mode: mode ?? null }),
  screenRequestKeyframe: () => invoke<void>("screen_request_keyframe"),
  screenSendSas: () => invoke<void>("screen_send_sas"),
  screenSetPrivacyMode: (enabled: boolean) =>
    invoke<void>("screen_set_privacy_mode", { enabled }),

  sendInputKey: (hidUsage: number, pressed: boolean) =>
    invoke<void>("send_input_key", { hidUsage, pressed }),
  sendInputMouseAbs: (xNorm: number, yNorm: number) =>
    invoke<void>("send_input_mouse_abs", { xNorm, yNorm }),
  sendInputMouseButton: (button: number, pressed: boolean) =>
    invoke<void>("send_input_mouse_button", { button, pressed }),
  sendInputMouseWheel: (deltaX: number, deltaY: number) =>
    invoke<void>("send_input_mouse_wheel", { deltaX, deltaY }),
  sendInputLockState: (capsLock: boolean, numLock: boolean, scrollLock: boolean) =>
    invoke<void>("send_input_lock_state", { capsLock, numLock, scrollLock }),
  sendInputReleaseAll: () => invoke<void>("send_input_release_all"),
  sendInputText: (text: string) => invoke<void>("send_input_text", { text }),
  pasteClipboardAsKeystrokes: () => invoke<number>("paste_clipboard_as_keystrokes"),
  setKeyboardCapture: (enabled: boolean, escapeMode: "right_ctrl" | "ctrl_alt_shift_z") =>
    invoke<void>("set_keyboard_capture", { enabled, escapeMode }),
  setRelativeMouse: (enabled: boolean) =>
    invoke<void>("set_relative_mouse", { enabled }),

  startClipboardSync: (targetHost: string) =>
    invoke<void>("start_clipboard_sync", { targetHost }),
  stopClipboardSync: () => invoke<void>("stop_clipboard_sync"),
  sendClipboardText: (text: string) => invoke<void>("send_clipboard_text", { text }),
  startAudioSession: (targetHost: string, transport?: string) =>
    invoke<StartedAudio>("start_audio_session", { targetHost, transport: transport ?? null }),
  stopAudioSession: () => invoke<void>("stop_audio_session"),
  setAudioMuted: (muted: boolean) => invoke<void>("set_audio_muted", { muted }),

  openRemotePty: (
    targetHost: string,
    shell: string,
    cols: number,
    rows: number,
    attachSessionId?: string,
    visibleOnHost?: boolean,
  ) =>
    invoke<OpenedPty>("open_remote_pty", {
      targetHost,
      shell,
      cols,
      rows,
      attachSessionId: attachSessionId || null,
      visibleOnHost: visibleOnHost ?? false,
    }),
  ptyWrite: (tabId: string, dataBase64: string) =>
    invoke<void>("pty_write", { tabId, dataBase64 }),
  ptyResize: (tabId: string, cols: number, rows: number) =>
    invoke<void>("pty_resize", { tabId, cols, rows }),
  ptyDetach: (tabId: string) => invoke<void>("pty_detach", { tabId }),
  ptyClose: (tabId: string) => invoke<void>("pty_close", { tabId }),
  openExternalTerminal: (targetHost: string, sessionId: string) =>
    invoke<void>("open_external_terminal", { targetHost, sessionId }),
  listRemoteSessions: (targetHost: string) =>
    invoke<RemoteSession[]>("list_remote_sessions", { targetHost }),

  listLocalDir: (path?: string) => invoke<LocalDir>("list_local_dir", { path: path || null }),
  listRemoteDir: (targetHost: string, path: string) =>
    invoke<FsEntry[]>("list_remote_dir", { targetHost, path }),
  uploadFile: (targetHost: string, localPath: string, remotePath: string) =>
    invoke<number>("upload_file", { targetHost, localPath, remotePath }),
  uploadDroppedPaths: (targetHost: string, localPaths: string[]) =>
    invoke<{ uploaded: number; bytes: number; destination: string }>("upload_dropped_paths", {
      targetHost,
      localPaths,
    }),
  downloadFile: (targetHost: string, remotePath: string, localPath: string) =>
    invoke<number>("download_file", { targetHost, remotePath, localPath }),
  remoteMkdir: (targetHost: string, path: string) =>
    invoke<void>("remote_mkdir_cmd", { targetHost, path }),
  remoteRemove: (targetHost: string, path: string, recursive: boolean) =>
    invoke<void>("remote_remove_cmd", { targetHost, path, recursive }),
  remoteRename: (targetHost: string, fromPath: string, toPath: string) =>
    invoke<void>("remote_rename_cmd", { targetHost, fromPath, toPath }),
  probeVirtualDisplay: () =>
    invoke<{ supported: boolean; available: boolean; driver_name: string | null }>(
      "probe_virtual_display",
    ),
  installVirtualDisplayDriver: () =>
    invoke<{ supported: boolean; available: boolean; driver_name: string | null }>(
      "install_virtual_display_driver",
    ),
  uninstallVirtualDisplayDriver: () => invoke<string>("uninstall_virtual_display_driver"),
  installRemoteVirtualDisplay: (targetHost: string) =>
    invoke<string>("install_remote_virtual_display", { targetHost }),
  removeRemoteVirtualDisplay: (targetHost: string, monitorName: string) =>
    invoke<void>("remove_remote_virtual_display", { targetHost, monitorName }),
  upgradeHost: (host: string, binaryPath?: string, force?: boolean) =>
    invoke<{ previous_version: string; new_version: string; rolled_back: boolean; detail: string }>(
      "upgrade_host",
      { host, binaryPath: binaryPath ?? null, force: force ?? false },
    ),

  hostOverview: (afterPtySeq: number) => invoke<HostOverview>("host_overview", { afterPtySeq }),
  hostStart: () => invoke<void>("host_start_cmd"),
  hostStop: () => invoke<void>("host_stop_cmd"),
  hostSetAutostart: (enabled: boolean) => invoke<void>("host_set_autostart_cmd", { enabled }),
  openSessionWindow: (
    host: string,
    opts?: { newWindow?: boolean; sourceId?: string },
  ) =>
    invoke<void>("open_session_window", {
      host,
      newWindow: opts?.newWindow ?? false,
      sourceId: opts?.sourceId ?? null,
    }),
  fitSessionWindowAspect: (width: number, height: number) =>
    invoke<void>("fit_session_window_aspect", { width, height }),
  focusMainWindow: () => invoke<void>("focus_main_window"),
  setWindowTheme: (theme: "dark" | "light") => invoke<void>("set_window_theme", { theme }),
  onSessionOpenHost: (cb: (host: string) => void) =>
    listen<string>("session-open-host", (ev) => cb(ev.payload)),
  hostPairTicket: (
    role: string,
    ttlSecs?: number,
    ephemeral?: boolean,
    sessionTtlSecs?: number,
  ) =>
    invoke<HostTicket>("host_pair_ticket", {
      role,
      ttlSecs: ttlSecs ?? null,
      ephemeral: ephemeral ?? false,
      sessionTtlSecs: sessionTtlSecs ?? null,
    }),
  hostRespondConfirmation: (id: string, allow: boolean) =>
    invoke<void>("host_respond_confirmation_cmd", { id, allow }),
  hostRevokePeer: (name: string) => invoke<string>("host_revoke_peer_cmd", { name }),
  hostSetPassword: (password: string, role: string) =>
    invoke<string>("host_set_password_cmd", { password, role }),
  hostAttachLocalPty: (sessionId: string, cols: number, rows: number, readOnly: boolean) =>
    invoke<string | null>("host_attach_local_pty", { sessionId, cols, rows, readOnly }),
  localPtyWrite: (sessionId: string, dataBase64: string) =>
    invoke<void>("local_pty_write", { sessionId, dataBase64 }),
  localPtyResize: (sessionId: string, cols: number, rows: number) =>
    invoke<void>("local_pty_resize", { sessionId, cols, rows }),
  localPtyDetach: (sessionId: string) => invoke<void>("local_pty_detach", { sessionId }),

  inspectSupportCode: (codeOrInvite: string, rendezvousUrl?: string) =>
    invoke<SupportInviteInfo>("inspect_support_code", {
      codeOrInvite,
      rendezvousUrl: rendezvousUrl || null,
    }),
  joinSupportSession: (codeOrInvite: string, rendezvousUrl?: string) =>
    invoke<SupportSessionStatus>("join_support_session", {
      codeOrInvite,
      rendezvousUrl: rendezvousUrl || null,
    }),
  stopSupportSession: () => invoke<void>("stop_support_session"),
  supportSessionStatus: () => invoke<SupportSessionStatus | null>("support_session_status"),
  onSupportSessionEnded: (cb: (reason: string) => void): Promise<UnlistenFn> =>
    listen<string>("support-session-ended", (e) => cb(e.payload)),

  onScreenEvent: (cb: (ev: ScreenEvent) => void): Promise<UnlistenFn> =>
    listen<ScreenEvent>("screen-event", (e) => cb(e.payload)),
  onPtyOutput: (cb: (ev: PtyOutputEvent) => void): Promise<UnlistenFn> =>
    listen<PtyOutputEvent>("pty-output", (e) => cb(e.payload)),
  onHostPtyOutput: (cb: (ev: PtyOutputEvent) => void): Promise<UnlistenFn> =>
    listen<PtyOutputEvent>("host-pty-output", (e) => cb(e.payload)),
  onVddInstallProgress: (
    cb: (ev: { phase: string; percent: number | null; detail: string | null }) => void,
  ): Promise<UnlistenFn> =>
    listen<{ phase: string; percent: number | null; detail: string | null }>(
      "vdd-install-progress",
      (e) => cb(e.payload),
    ),
  onClipboardText: (cb: (text: string) => void): Promise<UnlistenFn> =>
    listen<string>("clipboard-text", (e) => cb(e.payload)),
  onKeyboardCaptureReleased: (cb: () => void): Promise<UnlistenFn> =>
    listen<void>("keyboard-capture-released", () => cb()),
  onAudioPacket: (cb: (ev: AudioPacketEvent) => void): Promise<UnlistenFn> =>
    listen<AudioPacketEvent>("audio-packet", (e) => cb(e.payload)),
};

/** Maps W3C `KeyboardEvent.code` to USB HID Keyboard/Keypad usage (0x07). */
export const CODE_TO_HID: Record<string, number> = {
  KeyA: 0x04, KeyB: 0x05, KeyC: 0x06, KeyD: 0x07, KeyE: 0x08, KeyF: 0x09,
  KeyG: 0x0a, KeyH: 0x0b, KeyI: 0x0c, KeyJ: 0x0d, KeyK: 0x0e, KeyL: 0x0f,
  KeyM: 0x10, KeyN: 0x11, KeyO: 0x12, KeyP: 0x13, KeyQ: 0x14, KeyR: 0x15,
  KeyS: 0x16, KeyT: 0x17, KeyU: 0x18, KeyV: 0x19, KeyW: 0x1a, KeyX: 0x1b,
  KeyY: 0x1c, KeyZ: 0x1d,
  Digit1: 0x1e, Digit2: 0x1f, Digit3: 0x20, Digit4: 0x21, Digit5: 0x22,
  Digit6: 0x23, Digit7: 0x24, Digit8: 0x25, Digit9: 0x26, Digit0: 0x27,
  Enter: 0x28, Escape: 0x29, Backspace: 0x2a, Tab: 0x2b, Space: 0x2c,
  Minus: 0x2d, Equal: 0x2e, BracketLeft: 0x2f, BracketRight: 0x30,
  Backslash: 0x31, Semicolon: 0x33, Quote: 0x34, Backquote: 0x35,
  Comma: 0x36, Period: 0x37, Slash: 0x38, CapsLock: 0x39,
  F1: 0x3a, F2: 0x3b, F3: 0x3c, F4: 0x3d, F5: 0x3e, F6: 0x3f,
  F7: 0x40, F8: 0x41, F9: 0x42, F10: 0x43, F11: 0x44, F12: 0x45,
  PrintScreen: 0x46, ScrollLock: 0x47, Insert: 0x49, Home: 0x4a, PageUp: 0x4b,
  Delete: 0x4c, End: 0x4d, PageDown: 0x4e,
  ArrowRight: 0x4f, ArrowLeft: 0x50, ArrowDown: 0x51, ArrowUp: 0x52,
  NumLock: 0x53, NumpadDivide: 0x54, NumpadMultiply: 0x55, NumpadSubtract: 0x56,
  NumpadAdd: 0x57, NumpadEnter: 0x58,
  Numpad1: 0x59, Numpad2: 0x5a, Numpad3: 0x5b, Numpad4: 0x5c, Numpad5: 0x5d,
  Numpad6: 0x5e, Numpad7: 0x5f, Numpad8: 0x60, Numpad9: 0x61, Numpad0: 0x62,
  NumpadDecimal: 0x63, IntlBackslash: 0x64, ContextMenu: 0x65,
  ControlLeft: 0xe0, ShiftLeft: 0xe1, AltLeft: 0xe2, MetaLeft: 0xe3,
  ControlRight: 0xe4, ShiftRight: 0xe5, AltRight: 0xe6, MetaRight: 0xe7,
  AudioVolumeMute: 0x7f, VolumeMute: 0x7f,
  AudioVolumeUp: 0x80, VolumeUp: 0x80,
  AudioVolumeDown: 0x81, VolumeDown: 0x81,
  MediaTrackNext: 0x100,
  MediaTrackPrevious: 0x101,
  MediaStop: 0x102,
  MediaPlayPause: 0x103,
  BrowserBack: 0x104,
  BrowserForward: 0x105,
  BrowserRefresh: 0x106,
  BrowserHome: 0x107,
  LaunchMail: 0x108,
  LaunchApp2: 0x109,
  LaunchMediaPlayer: 0x10a,
};
