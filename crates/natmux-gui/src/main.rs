#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

//! Desktop GUI entrypoint (`natmux-gui`) powered by Tauri 2 and WebView2.

mod commands;
mod state;
mod win32;

use tauri::{Emitter, Manager};

pub(crate) fn configure_webview_window(window: &tauri::WebviewWindow) {
    #[cfg(windows)]
    {
        if let Ok(hwnd) = window.hwnd() {
            win32::add_window_hwnd(hwnd.0 as isize);
        }
        let _ = window.with_webview(|webview| unsafe {
            use webview2_com::Microsoft::Web::WebView2::Win32::ICoreWebView2Settings3;
            use windows_core::Interface;

            if let Ok(core) = webview.controller().CoreWebView2() {
                let mut wv_pid = 0u32;
                if core.BrowserProcessId(&mut wv_pid).is_ok() {
                    win32::set_webview_pid(wv_pid);
                }
                if let Ok(settings) = core.Settings() {
                    if let Ok(s3) = settings.cast::<ICoreWebView2Settings3>() {
                        let _ = s3.SetAreBrowserAcceleratorKeysEnabled(false);
                    }
                    let _ = settings.SetAreDefaultContextMenusEnabled(false);
                    #[cfg(not(debug_assertions))]
                    let _ = settings.SetAreDevToolsEnabled(false);
                }
            }
        });
    }
    #[cfg(not(windows))]
    let _ = window;
}

fn try_run_embedded_subcommand() -> Option<i32> {
    let mut config_dir: Option<std::path::PathBuf> = None;
    let mut positional: Vec<String> = Vec::new();
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        if arg == "--config-dir" {
            config_dir = args.next().map(std::path::PathBuf::from);
        } else if let Some(rest) = arg.strip_prefix("--config-dir=") {
            config_dir = Some(std::path::PathBuf::from(rest));
        } else if arg == "--background" {
            continue;
        } else {
            positional.push(arg);
        }
    }

    enum EmbeddedMode {
        Daemon,
        HostStart,
    }
    let mode = match positional.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
        ["daemon"] => EmbeddedMode::Daemon,
        ["host", "start"] => EmbeddedMode::HostStart,
        _ => return None,
    };

    let dir = config_dir.or_else(|| natmux_net::config::resolve_config_dir().ok());
    let Some(dir) = dir else {
        return Some(1);
    };
    let paths = natmux_net::config::ConfigPaths::from_dir(dir);
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(_) => return Some(1),
    };

    let res: Result<(), String> = rt.block_on(async move {
        match mode {
            EmbeddedMode::Daemon => {
                let mut handle = natmux_client::ClientDaemon::start_with_options(
                    paths,
                    natmux_client::DaemonOptions::default(),
                )
                .await
                .map_err(|e| e.to_string())?;
                handle.wait().await.map_err(|e| e.to_string())
            }
            EmbeddedMode::HostStart => {
                let runtime = natmux_host::HostRuntime::start_from_paths(&paths)
                    .await
                    .map_err(|e| e.to_string())?
                    .with_tray(cfg!(windows));
                runtime.run().await.map_err(|e| e.to_string())
            }
        }
    });
    Some(if res.is_ok() { 0 } else { 1 })
}

fn main() {
    if let Some(code) = try_run_embedded_subcommand() {
        std::process::exit(code);
    }
    let gui_state = state::GuiState::initialize().expect("initialize natmux GUI state");

    tauri::Builder::default()
        .manage(gui_state)
        .setup(|app| {
            if let Some(window) = app.get_webview_window("main") {
                configure_webview_window(&window);
            }
            let mut hook_rx = win32::init_keyboard_hook();
            let app_handle = app.handle().clone();
            tauri::async_runtime::spawn(async move {
                while let Some(ev) = hook_rx.recv().await {
                    let state = app_handle.state::<state::GuiState>();
                    match ev {
                        win32::HookEvent::Key { hid_usage, pressed } => {
                            commands::forward_hook_key(&state, hid_usage, pressed).await;
                        }
                        win32::HookEvent::Escaped => {
                            commands::forward_hook_release_all(&state).await;
                            let _ = app_handle.emit("keyboard-capture-released", ());
                        }
                    }
                }
            });
            let app_handle_mouse = app.handle().clone();
            tauri::async_runtime::spawn(async move {
                let mut tick = tokio::time::interval(std::time::Duration::from_millis(4));
                loop {
                    tick.tick().await;
                    let (dx, dy) = win32::take_relative_mouse_delta();
                    if dx != 0 || dy != 0 {
                        let state = app_handle_mouse.state::<state::GuiState>();
                        commands::forward_relative_mouse(&state, dx, dy).await;
                    }
                }
            });
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            commands::list_peers,
            commands::peer_status,
            commands::pair_ticket,
            commands::pair_password,
            commands::forget_peer,
            commands::rename_peer,
            commands::upgrade_host,
            commands::account_status,
            commands::account_init,
            commands::account_login,
            commands::account_logout,
            commands::list_screen_sources,
            commands::start_screen_session,
            commands::stop_screen_session,
            commands::screen_viewport_update,
            commands::screen_request_keyframe,
            commands::screen_send_sas,
            commands::screen_set_privacy_mode,
            commands::send_input_key,
            commands::send_input_mouse_abs,
            commands::send_input_mouse_button,
            commands::send_input_mouse_wheel,
            commands::send_input_lock_state,
            commands::send_input_release_all,
            commands::send_input_text,
            commands::paste_clipboard_as_keystrokes,
            commands::set_keyboard_capture,
            commands::set_relative_mouse,
            commands::start_clipboard_sync,
            commands::stop_clipboard_sync,
            commands::send_clipboard_text,
            commands::start_audio_session,
            commands::stop_audio_session,
            commands::set_audio_muted,
            commands::open_remote_pty,
            commands::pty_write,
            commands::pty_resize,
            commands::pty_detach,
            commands::pty_close,
            commands::open_external_terminal,
            commands::list_remote_sessions,
            commands::list_local_dir,
            commands::list_remote_dir,
            commands::upload_file,
            commands::upload_dropped_paths,
            commands::download_file,
            commands::remote_mkdir_cmd,
            commands::remote_remove_cmd,
            commands::remote_rename_cmd,
            commands::probe_virtual_display,
            commands::install_virtual_display_driver,
            commands::uninstall_virtual_display_driver,
            commands::install_remote_virtual_display,
            commands::remove_remote_virtual_display,
            commands::host_overview,
            commands::host_start_cmd,
            commands::host_stop_cmd,
            commands::host_set_autostart_cmd,
            commands::open_session_window,
            commands::fit_session_window_aspect,
            commands::focus_main_window,
            commands::set_window_theme,
            commands::host_pair_ticket,
            commands::host_respond_confirmation_cmd,
            commands::host_revoke_peer_cmd,
            commands::host_set_password_cmd,
            commands::host_attach_local_pty,
            commands::local_pty_write,
            commands::local_pty_resize,
            commands::local_pty_detach,
            commands::inspect_support_code,
            commands::join_support_session,
            commands::stop_support_session,
            commands::support_session_status,
        ])
        .on_window_event(|window, event| {
            if let tauri::WindowEvent::Destroyed = event
                && window.label().starts_with("session")
            {
                let label = window.label().to_owned();
                let app = window.app_handle().clone();
                tauri::async_runtime::spawn(async move {
                    let state = app.state::<state::GuiState>();
                    commands::stop_screen_session_for_window(&state, &label, false).await;
                });
            }
        })
        .build(tauri::generate_context!())
        .expect("error while building natmux GUI")
        .run(|app_handle, event| {
            if let tauri::RunEvent::Exit = event {
                let state = app_handle.state::<state::GuiState>();
                let client = state.client.clone();
                tauri::async_runtime::block_on(async move {
                    let _ = tokio::time::timeout(
                        std::time::Duration::from_millis(500),
                        commands::stop_support_session_inner(&state),
                    )
                    .await;
                    let _ = tokio::time::timeout(
                        std::time::Duration::from_millis(500),
                        commands::stop_all_screen_sessions(&state),
                    )
                    .await;
                    let _ = tokio::time::timeout(
                        std::time::Duration::from_millis(800),
                        client.shutdown(),
                    )
                    .await;
                });
            }
        });
}
