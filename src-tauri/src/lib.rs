mod daemon_client;
#[cfg(windows)]
mod windows_instance;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use daemon_client::{
    LinuxDaemonClient, EVENT_DOWNLOAD_PROGRESS, EVENT_SCAN_PROGRESS, EVENT_STATE_CHANGED,
};
use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::window::Color;
use tauri::{AppHandle, Emitter, Manager, RunEvent, State, WebviewWindowBuilder, Window, WindowEvent};
use tokio::sync::broadcast;
use zhub_core::platform::AppPaths;
use zhub_core::{
    AppEvent, AppManager, AppRouteRule, AppState, CustomEndpointProbeResult,
    CustomServerProbeResult, DiagnosticReport, GameSettingsPatch, GameTestReport, ImportVpnResult,
    InstalledApp, NetworkReport, SaveZapretConfigRequest, SettingsPatch, TgProxySettingsPatch,
    TgProxyTestReport, UiPrefsPatch, ZapretConfig, ZapretConfigPayload,
};

const MAIN_WINDOW_LABEL: &str = "main";
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(3);

const EVENT_WINDOW_PAUSED: &str = "window-paused";

const TRAY_ID_TOGGLE_WINDOW: &str = "toggle_window";
const TRAY_ID_TOGGLE_ZAPRET: &str = "toggle_zapret";
const TRAY_ID_CHECK_SERVICES: &str = "check_services";
const TRAY_ID_QUIT: &str = "quit";

#[cfg(windows)]
fn window_log(event: &str) {
    use std::sync::OnceLock;
    static EVENTS: OnceLock<Mutex<std::collections::VecDeque<String>>> = OnceLock::new();
    let Ok(mut events) = EVENTS.get_or_init(Default::default).lock() else {
        return;
    };
    if events.len() == 32 {
        events.pop_front();
    }
    events.push_back(event.chars().take(512).collect());
    let path = AppPaths::discover().data_dir.join("window-startup.log");
    let text = events.make_contiguous().join("\n");
    let _ = zhub_core::platform::atomic_write_bytes(&path, text.as_bytes(), false);
}

struct ShutdownFlag(Arc<AtomicBool>);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MainWindowPhase {
    Absent,
    Creating,
    Alive,
    Destroying { reopen_requested: bool },
}

#[derive(Debug, Clone, Copy)]
struct SavedWindowBounds {
    #[cfg(windows)]
    x: f64,
    #[cfg(windows)]
    y: f64,
    width: f64,
    height: f64,
    maximized: bool,
}

struct WindowLifecycleState {
    phase: MainWindowPhase,
    minimized: bool,
    bounds: Option<SavedWindowBounds>,
    last_toggle_at: Option<Instant>,
    #[cfg(any(windows, test))]
    fallback: bool,
}

impl Default for WindowLifecycleState {
    fn default() -> Self {
        Self {
            phase: MainWindowPhase::Absent,
            minimized: false,
            bounds: None,
            last_toggle_at: None,
            #[cfg(any(windows, test))]
            fallback: false,
        }
    }
}

struct WindowLifecycle(Arc<Mutex<WindowLifecycleState>>);

#[cfg(any(windows, test))]
impl WindowLifecycleState {
    // Never reopen an intentional close or loop if the recovery window also fails.
    fn recover_unexpected_loss(&mut self) -> bool {
        if self.phase != MainWindowPhase::Alive {
            return false;
        }
        self.phase = MainWindowPhase::Absent;
        self.minimized = false;
        self.bounds = None;
        !std::mem::replace(&mut self.fallback, true)
    }
}

fn window_bg_color(theme_mode: &str) -> Color {
    if theme_mode == "light" {
        Color(0xF6, 0xF6, 0xF7, 0xFF)
    } else {
        Color(0x11, 0x11, 0x13, 0xFF)
    }
}

fn snapshot_window_bounds(window: &Window, lifecycle: &Arc<Mutex<WindowLifecycleState>>) {
    let is_minimized = window.is_minimized().unwrap_or(false);
    if is_minimized {
        return;
    }
    let is_maximized = window.is_maximized().unwrap_or(false);
    if is_maximized {
        if let Ok(mut lc) = lifecycle.lock() {
            if let Some(ref mut b) = lc.bounds {
                b.maximized = true;
            }
        }
        return;
    }

    let Ok(size) = window.inner_size() else {
        return;
    };
    if size.width < 600 || size.height < 400 {
        return;
    }
    let scale = window.scale_factor().unwrap_or(1.0).max(0.5);
    let logical_size = size.to_logical::<f64>(scale);
    if !logical_size.width.is_finite() || !logical_size.height.is_finite() {
        return;
    }

    // Wayland forbids programmatic window positioning and outer_position() fails there;
    // only capture and restore (x, y) coordinates on Windows.
    #[cfg(windows)]
    let (x, y) = {
        let Ok(pos) = window.outer_position() else {
            return;
        };
        // Guard against Windows minimized sentinel coords (-32000, -32000).
        if pos.x <= -16000 || pos.y <= -16000 {
            return;
        }
        let logical_pos = pos.to_logical::<f64>(scale);
        if !logical_pos.x.is_finite() || !logical_pos.y.is_finite() {
            return;
        }
        (logical_pos.x, logical_pos.y)
    };

    if let Ok(mut lc) = lifecycle.lock() {
        lc.bounds = Some(SavedWindowBounds {
            #[cfg(windows)]
            x,
            #[cfg(windows)]
            y,
            width: logical_size.width.max(900.0),
            height: logical_size.height.max(620.0),
            maximized: false,
        });
    }
}

fn build_main_window(
    app: &AppHandle,
    bounds: Option<SavedWindowBounds>,
    theme_mode: &str,
) -> tauri::Result<tauri::WebviewWindow> {
    let mut cfg = app
        .config()
        .app
        .windows
        .first()
        .cloned()
        .ok_or_else(|| tauri::Error::AssetNotFound("main window config missing".into()))?;
    cfg.label = MAIN_WINDOW_LABEL.to_string();
    cfg.create = true;

    if let Some(b) = bounds {
        cfg.width = b.width.max(900.0);
        cfg.height = b.height.max(620.0);
        #[cfg(windows)]
        {
            cfg.center = false;
            cfg.x = Some(b.x);
            cfg.y = Some(b.y);
        }
        cfg.maximized = b.maximized;
    }

    let builder = WebviewWindowBuilder::from_config(app, &cfg)?
        .background_color(window_bg_color(theme_mode))
        .on_navigation(|url| {
            let scheme = url.scheme();
            if scheme == "about" || scheme == "tauri" {
                return true;
            }
            if matches!(scheme, "http" | "https") {
                if let Some(host) = url.host_str() {
                    if host.eq_ignore_ascii_case("tauri.localhost") {
                        return true;
                    }
                    #[cfg(debug_assertions)]
                    if (host == "localhost" || host == "127.0.0.1") && url.port() == Some(1420) {
                        return true;
                    }
                }
            }
            false
        });

    #[cfg(windows)]
    let builder = {
        // A failed WebView must not flash an empty native window on every attempt.
        let builder = builder.visible(false);
        let fallback = app.state::<WindowLifecycle>().0.lock().unwrap().fallback;
        if fallback {
            window_log("creating recovery window");
            builder
                .data_directory(app.path().app_local_data_dir()?.join("recovery-webview"))
                .additional_browser_args("--disable-gpu")
        } else {
            window_log("creating main window");
            builder
        }
    };

    let result = builder.build();
    #[cfg(windows)]
    if let Err(err) = &result {
        window_log(&format!("window creation failed: {err}"));
    }
    result
}

#[cfg(any(windows, test))]
fn title_bar_reachable(window: (i32, i32, u32), work: (i32, i32, u32, u32)) -> bool {
    let (x, y, width) = window;
    let (left, top, w, h) = work;
    // Use physical coordinates throughout, including negative monitor origins.
    let overlap = (i64::from(x) + i64::from(width)).min(i64::from(left) + i64::from(w))
        - i64::from(x.max(left));
    let visible_height = (i64::from(y) + 32).min(i64::from(top) + i64::from(h))
        - i64::from(y.max(top));
    overlap >= 96 && visible_height >= 16
}

#[cfg(windows)]
fn recover_window_position(window: &tauri::WebviewWindow) -> tauri::Result<()> {
    let pos = window.outer_position()?;
    let size = window.outer_size()?;
    let monitors = window.available_monitors()?;
    if monitors.is_empty() || monitors.iter().any(|monitor| {
        let work = monitor.work_area();
        title_bar_reachable(
            (pos.x, pos.y, size.width),
            (work.position.x, work.position.y, work.size.width, work.size.height),
        )
    }) {
        return Ok(());
    }

    let primary = window.primary_monitor()?;
    let work = primary.as_ref().unwrap_or(&monitors[0]).work_area();
    let x = work.position.x + (work.size.width.saturating_sub(size.width) / 2) as i32;
    let y = work.position.y + (work.size.height.saturating_sub(size.height) / 2) as i32;
    window.set_position(tauri::PhysicalPosition::new(x, y))
}

fn reveal_main_window(window: &tauri::WebviewWindow) {
    if window.is_minimized().unwrap_or(true) {
        let _ = window.unminimize();
    }
    if let Err(err) = window.show() {
        tracing::error!("failed to show main window: {err}");
        #[cfg(windows)]
        window_log(&format!("show failed: {err}"));
    }
    #[cfg(windows)]
    if let Err(err) = recover_window_position(window) {
        tracing::warn!("failed to check window position: {err}");
    }
    #[cfg(windows)]
    window_log("show requested");
    let _ = window.set_focus();
    let _ = window.emit(EVENT_WINDOW_PAUSED, false);
}

#[cfg(test)]
mod restore_tests {
    use super::{title_bar_reachable, MainWindowPhase, WindowLifecycleState};

    #[test]
    fn only_unexpected_window_loss_recovers_once() {
        let mut state = WindowLifecycleState::default();
        for phase in [MainWindowPhase::Absent, MainWindowPhase::Creating,
            MainWindowPhase::Destroying { reopen_requested: false },
            MainWindowPhase::Destroying { reopen_requested: true }] {
            state.phase = phase;
            assert!(!state.recover_unexpected_loss());
            assert_eq!(state.phase, phase);
        }
        state.phase = MainWindowPhase::Alive;
        assert!(state.recover_unexpected_loss());
        assert_eq!(state.phase, MainWindowPhase::Absent);
        state.phase = MainWindowPhase::Alive;
        assert!(!state.recover_unexpected_loss());
        assert_eq!(state.phase, MainWindowPhase::Absent);
    }

    #[test]
    fn keeps_visible_windows_on_secondary_monitors() {
        let left = (-1920, 0, 1920, 1080);
        assert!(title_bar_reachable((-1550, 60, 1100), left));
        assert!(title_bar_reachable((-250, -8, 1200), left));
        assert!(title_bar_reachable((0, -8, 1950), (0, 0, 1920, 1080)));
    }

    #[test]
    fn recovers_windows_outside_the_work_area() {
        let work = (0, 0, 1920, 1040);
        assert!(!title_bar_reachable((26000, 25000, 1100), work));
        assert!(!title_bar_reachable((-1550, 60, 1100), work));
        assert!(!title_bar_reachable((50, -300, 900), work));
        assert!(!title_bar_reachable((1900, 100, 900), work));
        assert!(!title_bar_reachable((100, 1030, 900), work));
    }
}

/// Recreates (on a worker thread to avoid WebView2 WndProc / WM_COPYDATA deadlocks)
/// or focuses the `"main"` WebView window.
fn request_open_main_window(app: AppHandle) {
    let lifecycle = app.state::<WindowLifecycle>().0.clone();
    let bounds = {
        let mut lc = lifecycle.lock().expect("window lifecycle lock");
        match lc.phase {
            MainWindowPhase::Alive => {
                if let Some(window) = app.get_webview_window(MAIN_WINDOW_LABEL) {
                    lc.minimized = false;
                    drop(lc);
                    reveal_main_window(&window);
                    return;
                }
                // Window handle disappeared unexpectedly; fall through to recreate.
                lc.phase = MainWindowPhase::Creating;
                lc.bounds
            }
            MainWindowPhase::Creating => return,
            MainWindowPhase::Destroying {
                ref mut reopen_requested,
            } => {
                *reopen_requested = true;
                return;
            }
            MainWindowPhase::Absent => {
                lc.phase = MainWindowPhase::Creating;
                lc.bounds
            }
        }
    };

    std::thread::spawn(move || {
        let theme_mode = app.state::<Arc<AppManager>>().window_prefs().2;
        let mut last_err = None;
        let attempts = if cfg!(windows) { 2 } else { 4 };
        for attempt in 0..attempts {
            match build_main_window(&app, bounds, &theme_mode) {
                Ok(win) => {
                    if let Ok(mut lc) = lifecycle.lock() {
                        lc.phase = MainWindowPhase::Alive;
                        lc.minimized = false;
                    }
                    reveal_main_window(&win);
                    return;
                }
                Err(err) => {
                    tracing::warn!(
                        "main window create attempt {} failed: {err}",
                        attempt + 1
                    );
                    last_err = Some(err);
                    #[cfg(windows)]
                    {
                        let mut lc = lifecycle.lock().expect("window lifecycle lock");
                        if lc.fallback {
                            break;
                        }
                        lc.fallback = true;
                    }
                    std::thread::sleep(Duration::from_millis(200));
                }
            }
        }
        if let Some(err) = last_err {
            tracing::error!("failed to recreate main window after retries: {err}");
        }
        if let Ok(mut lc) = lifecycle.lock() {
            if lc.phase == MainWindowPhase::Creating {
                lc.phase = MainWindowPhase::Absent;
            }
        }
    });
}

/// Destroys the `"main"` WebView window to unload renderer/GPU processes
/// while keeping Rust services and tray icon running.
fn request_destroy_main_window(app: AppHandle) {
    let lifecycle = app.state::<WindowLifecycle>().0.clone();
    {
        let mut lc = lifecycle.lock().expect("window lifecycle lock");
        if lc.phase != MainWindowPhase::Alive {
            return;
        }
        lc.phase = MainWindowPhase::Destroying {
            reopen_requested: false,
        };
    }

    // Defer slightly off Win32 WM_SIZE / menu callbacks so WndProc unwinds cleanly.
    tauri::async_runtime::spawn(async move {
        tokio::time::sleep(Duration::from_millis(25)).await;
        if let Some(window) = app.get_webview_window(MAIN_WINDOW_LABEL) {
            if let Err(err) = window.destroy() {
                tracing::warn!("failed to destroy main window: {err}");
                let reopen = {
                    let mut lc = lifecycle.lock().expect("window lifecycle lock");
                    let requested = matches!(lc.phase, MainWindowPhase::Destroying { reopen_requested: true });
                    lc.phase = MainWindowPhase::Alive;
                    requested
                };
                if reopen {
                    reveal_main_window(&window);
                }
            }
        } else {
            let reopen = {
                let mut lc = lifecycle.lock().expect("window lifecycle lock");
                let requested = matches!(lc.phase, MainWindowPhase::Destroying { reopen_requested: true });
                lc.phase = MainWindowPhase::Absent;
                lc.minimized = false;
                requested
            };
            if reopen {
                request_open_main_window(app);
            }
        }
    });
}

fn request_toggle_main_window(app: AppHandle) {
    let lifecycle = app.state::<WindowLifecycle>().0.clone();
    {
        let mut lc = lifecycle.lock().expect("window lifecycle lock");
        let now = Instant::now();
        if let Some(prev) = lc.last_toggle_at {
            if now.duration_since(prev) < Duration::from_millis(300) {
                return;
            }
        }
        lc.last_toggle_at = Some(now);
    }

    // Visibility queries can wait on the event loop, which also locks lifecycle.
    let visible = app.get_webview_window(MAIN_WINDOW_LABEL).is_some_and(|w| {
        w.is_visible().unwrap_or(false) && !w.is_minimized().unwrap_or(false)
    });
    let alive = lifecycle.lock().expect("window lifecycle lock").phase == MainWindowPhase::Alive;
    if visible && alive {
        request_destroy_main_window(app);
    } else {
        request_open_main_window(app);
    }
}

// Keep the target until React subscribes, including when the WebView was unloaded.
#[derive(Default)]
struct TrayTarget(Mutex<Option<&'static str>>);

#[tauri::command]
fn take_tray_target(target: State<'_, TrayTarget>) -> Option<&'static str> {
    target.0.lock().ok()?.take()
}

fn open_tray_page(app: AppHandle, page: &'static str) {
    if let Ok(mut target) = app.state::<TrayTarget>().0.lock() {
        *target = Some(page);
    }
    request_open_main_window(app.clone());
    let _ = app.emit_to(MAIN_WINDOW_LABEL, "tray-navigate", ());
}

const TRAY_ITEMS: [(&str, &str, &str); 10] = [
    (TRAY_ID_TOGGLE_WINDOW, "Показать / скрыть ZHub", "Show / hide ZHub"),
    (TRAY_ID_TOGGLE_ZAPRET, "Включить / выключить защиту", "Toggle protection"),
    ("toggle_proxy", "Вкл. / выкл. прокси Telegram", "Toggle Telegram proxy"),
    (TRAY_ID_CHECK_SERVICES, "Проверить сервисы", "Check services"),
    ("vpn", "Серверы VPN", "VPN servers"),
    ("apps", "Правила приложений", "App routing"),
    ("telegram", "Telegram", "Telegram"),
    ("history", "История", "History"),
    ("settings", "Настройки", "Settings"),
    (TRAY_ID_QUIT, "Выход", "Quit"),
];

struct TrayLabels(Vec<MenuItem<tauri::Wry>>);

fn refresh_tray_labels(app: &AppHandle, lang: &str) {
    if let Some(items) = app.try_state::<TrayLabels>() {
        for (item, (_, ru, en)) in items.0.iter().zip(TRAY_ITEMS) {
            let _ = item.set_text(if lang == "en" { en } else { ru });
        }
    }
}

async fn stop_managed_services(manager: &Arc<AppManager>, daemon: &Arc<LinuxDaemonClient>) {
    // On Linux when the root systemd daemon is managing system-wide Zapret/VPN/TG proxy,
    // closing or exiting the GUI must NOT tear down active daemon protection.
    if cfg!(unix) && daemon.is_connected() {
        return;
    }

    let state = manager.get_state();
    if !state.scan.running
        && !state.zapret_active
        && state.mode == "off"
        && !state.tg_proxy.running
    {
        return;
    }

    let mgr = manager.clone();
    let result = tokio::time::timeout(SHUTDOWN_TIMEOUT, async move {
        if state.scan.running {
            if let Err(err) = mgr.cancel_scan().await {
                tracing::warn!("failed to cancel scan during shutdown: {err}");
            }
        }
        if state.zapret_active || state.mode != "off" {
            if let Err(err) = mgr.set_mode("off".to_string()).await {
                tracing::warn!("failed to stop active mode during shutdown: {err}");
            }
        }
        if state.tg_proxy.running {
            mgr.stop_tg_proxy().await;
        }
    })
    .await;

    if result.is_err() {
        tracing::warn!("timed out stopping managed services during shutdown");
    }
}

fn spawn_event_bridge(
    app_handle: AppHandle,
    manager: Arc<AppManager>,
    daemon: Arc<LinuxDaemonClient>,
    mut rx: broadcast::Receiver<AppEvent>,
) {
    tauri::async_runtime::spawn(async move {
        loop {
            match rx.recv().await {
                Ok(AppEvent::StateChanged(mut state)) => {
                    if app_handle.webview_windows().is_empty() || daemon.is_connected() {
                        continue;
                    }
                    state.capabilities.daemon_connected = false;
                    if let Err(err) = app_handle.emit(EVENT_STATE_CHANGED, &state) {
                        tracing::warn!("failed to emit {EVENT_STATE_CHANGED}: {err}");
                    }
                }
                Ok(AppEvent::ScanProgress(progress)) => {
                    if app_handle.webview_windows().is_empty() || daemon.is_connected() {
                        continue;
                    }
                    if let Err(err) = app_handle.emit(EVENT_SCAN_PROGRESS, &progress) {
                        tracing::warn!("failed to emit {EVENT_SCAN_PROGRESS}: {err}");
                    }
                }
                Ok(AppEvent::DownloadProgress(progress)) => {
                    if app_handle.webview_windows().is_empty() || daemon.is_connected() {
                        continue;
                    }
                    if let Err(err) = app_handle.emit(EVENT_DOWNLOAD_PROGRESS, &progress) {
                        tracing::warn!("failed to emit {EVENT_DOWNLOAD_PROGRESS}: {err}");
                    }
                }
                Err(broadcast::error::RecvError::Lagged(skipped)) => {
                    if app_handle.webview_windows().is_empty() || daemon.is_connected() {
                        continue;
                    }
                    tracing::warn!("event stream lagged by {skipped} messages; emitting latest state");
                    let mut latest = manager.get_state();
                    latest.capabilities.daemon_connected = false;
                    if let Err(err) = app_handle.emit(EVENT_STATE_CHANGED, &latest) {
                        tracing::warn!("failed to emit resync {EVENT_STATE_CHANGED}: {err}");
                    }
                }
                Err(broadcast::error::RecvError::Closed) => {
                    tracing::debug!("event stream closed; stopping bridge");
                    break;
                }
            }
        }
    });
}

fn setup_tray(
    app: &tauri::App,
    manager: Arc<AppManager>,
    daemon: Arc<LinuxDaemonClient>,
    shutdown_flag: Arc<AtomicBool>,
) -> tauri::Result<()> {
    let lang = manager.get_state().ui_prefs.language;
    let menu = Menu::new(app)?;
    let mut items = Vec::new();
    for (id, ru, en) in TRAY_ITEMS {
        if matches!(id, TRAY_ID_TOGGLE_ZAPRET | "vpn" | TRAY_ID_QUIT) {
            menu.append(&PredefinedMenuItem::separator(app)?)?;
        }
        let item = MenuItem::with_id(app, id, if lang == "en" { en } else { ru }, true, None::<&str>)?;
        menu.append(&item)?;
        items.push(item);
    }
    app.manage(TrayLabels(items));
    app.manage(TrayTarget::default());

    let mut builder = TrayIconBuilder::with_id("zhub-tray")
        .menu(&menu)
        .tooltip("ZHub 1.0")
        .show_menu_on_left_click(false)
        .on_menu_event(move |app_handle, event| {
            let id = event.id().as_ref().to_string();
            let app_handle = app_handle.clone();
            let mgr = manager.clone();
            let daemon = daemon.clone();
            let flag = shutdown_flag.clone();
            tauri::async_runtime::spawn(async move {
                match id.as_str() {
                    TRAY_ID_TOGGLE_WINDOW => {
                        request_toggle_main_window(app_handle);
                    }
                    TRAY_ID_TOGGLE_ZAPRET => {
                        #[cfg(unix)]
                        if daemon.is_connected() {
                            if let Ok(state) =
                                daemon.call::<AppState>("get_state", serde_json::json!({})).await
                            {
                                let target_mode =
                                    if state.mode != "off" { "off" } else { state.last_mode.as_str() };
                                if let Err(err) = daemon
                                    .call::<AppState>(
                                        "set_mode",
                                        serde_json::json!({"mode": target_mode}),
                                    )
                                    .await
                                {
                                    tracing::warn!(
                                        "tray daemon toggle_zapret ({target_mode}) failed: {err}"
                                    );
                                }
                                return;
                            }
                        }
                        let state = mgr.get_state();
                        let target_mode = if state.mode != "off" { "off" } else { state.last_mode.as_str() };
                        if let Err(err) = mgr.set_mode(target_mode.to_string()).await {
                            tracing::warn!("tray toggle_zapret ({target_mode}) failed: {err}");
                        }
                    }
                    "toggle_proxy" => {
                        let result = async {
                            let state = get_state(app_handle.state(), app_handle.state()).await?;
                            toggle_tg_proxy(app_handle.state(), app_handle.state(), !state.tg_proxy.running).await
                        }.await;
                        if let Err(err) = result {
                            tracing::warn!("tray Telegram proxy toggle failed: {err}");
                            open_tray_page(app_handle, "telegram");
                        }
                    }
                    TRAY_ID_CHECK_SERVICES => {
                        open_tray_page(app_handle.clone(), "services");
                        #[cfg(unix)]
                        if daemon.is_connected() {
                            if let Err(err) = daemon
                                .call::<AppState>(
                                    "run_check",
                                    serde_json::json!({"services": null, "failed_only": false}),
                                )
                                .await
                            {
                                tracing::warn!("tray daemon check_services failed: {err}");
                            }
                            return;
                        }
                        if let Err(err) = mgr.run_check(None, false).await {
                            tracing::warn!("tray check_services failed: {err}");
                        }
                    }
                    TRAY_ID_QUIT => {
                        if !flag.swap(true, Ordering::SeqCst) {
                            stop_managed_services(&mgr, &daemon).await;
                            app_handle.exit(0);
                        }
                    }
                    _ => {
                        if let Some((page, _, _)) = TRAY_ITEMS.iter().find(|item| item.0 == id) {
                            open_tray_page(app_handle, page);
                        }
                    }
                }
            });
        })
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                request_open_main_window(tray.app_handle().clone());
            }
        });

    if let Some(icon) = app.default_window_icon().cloned() {
        builder = builder.icon(icon);
    }

    builder.build(app)?;
    Ok(())
}

#[cfg(unix)]
async fn daemon_call_state(
    daemon: &LinuxDaemonClient,
    mgr: &AppManager,
    method: &str,
    params: serde_json::Value,
) -> Result<AppState, String> {
    let mut state: AppState = daemon.call(method, params).await?;
    daemon_client::overlay_local_gui_state(&mut state, mgr, true);
    Ok(state)
}

#[cfg(unix)]
async fn daemon_call_import_vpn(
    daemon: &LinuxDaemonClient,
    mgr: &AppManager,
    method: &str,
    params: serde_json::Value,
) -> Result<ImportVpnResult, String> {
    let mut res: ImportVpnResult = daemon.call(method, params).await?;
    daemon_client::overlay_local_gui_state(&mut res.state, mgr, true);
    Ok(res)
}

fn local_state_disconnected(mgr: &AppManager) -> AppState {
    let mut st = mgr.get_state();
    st.capabilities.daemon_connected = false;
    st
}

#[tauri::command]
async fn vpn_component_versions(mgr: State<'_, Arc<AppManager>>, online: bool) -> Result<serde_json::Value,String> {
    zhub_core::components::versions(mgr.paths(), online).await
}

#[tauri::command]
async fn install_vpn_component(id: String) -> Result<(),String> {
    zhub_core::components::install(&id).await
}

#[tauri::command]
fn tunnel_octets() -> Option<(u64, u64)> {
    zhub_core::platform::tunnel_octets()
}

#[tauri::command(rename_all = "snake_case")]
#[cfg_attr(windows, allow(unused_variables))]
async fn reconnect_daemon(
    mgr: State<'_, Arc<AppManager>>,
    daemon: State<'_, Arc<LinuxDaemonClient>>,
) -> Result<AppState, String> {
    let connected = daemon.reconnect().await;
    #[cfg(unix)]
    if connected {
        if let Ok(state) = daemon_call_state(&daemon, &mgr, "get_state", serde_json::json!({})).await
        {
            return Ok(state);
        }
    }
    let _ = connected;
    Ok(local_state_disconnected(&mgr))
}

#[tauri::command(rename_all = "snake_case")]
#[cfg_attr(windows, allow(unused_variables))]
async fn get_state(
    mgr: State<'_, Arc<AppManager>>,
    daemon: State<'_, Arc<LinuxDaemonClient>>,
) -> Result<AppState, String> {
    #[cfg(unix)]
    if daemon.is_connected() {
        if let Ok(state) = daemon_call_state(&daemon, &mgr, "get_state", serde_json::json!({})).await
        {
            return Ok(state);
        }
    }
    Ok(local_state_disconnected(&mgr))
}

#[tauri::command(rename_all = "snake_case")]
#[cfg_attr(windows, allow(unused_variables))]
async fn set_mode(
    mgr: State<'_, Arc<AppManager>>,
    daemon: State<'_, Arc<LinuxDaemonClient>>,
    mode: String,
) -> Result<AppState, String> {
    #[cfg(unix)]
    if daemon.is_connected() {
        return daemon_call_state(&daemon, &mgr, "set_mode", serde_json::json!({"mode": mode}))
            .await;
    }
    let mut st = mgr.set_mode(mode).await.map_err(|e| e.to_string())?;
    st.capabilities.daemon_connected = false;
    Ok(st)
}

#[tauri::command(rename_all = "snake_case")]
#[cfg_attr(windows, allow(unused_variables))]
async fn update_settings(
    mgr: State<'_, Arc<AppManager>>,
    daemon: State<'_, Arc<LinuxDaemonClient>>,
    patch: SettingsPatch,
) -> Result<AppState, String> {
    #[cfg(unix)]
    if daemon.is_connected() {
        // Keep desktop autostart and window/tray prefs strictly in the unprivileged GUI process
        // so the root daemon never writes to /root/.config/autostart/zhub.desktop.
        if patch.autostart.is_some()
            || patch.start_minimized.is_some()
            || patch.close_to_tray.is_some()
            || patch.minimize_to_tray.is_some()
        {
            let local_patch = SettingsPatch {
                autostart: patch.autostart,
                start_minimized: patch.start_minimized,
                close_to_tray: patch.close_to_tray,
                minimize_to_tray: patch.minimize_to_tray,
                ..Default::default()
            };
            mgr.update_settings(local_patch)
                .map_err(|e| e.to_string())?;
        }
        let mut daemon_patch = patch;
        daemon_patch.autostart = None;
        daemon_patch.start_minimized = None;
        return daemon_call_state(
            &daemon,
            &mgr,
            "update_settings",
            serde_json::json!({"patch": daemon_patch}),
        )
        .await;
    }
    let mut st = mgr.update_settings(patch).map_err(|e| e.to_string())?;
    st.capabilities.daemon_connected = false;
    Ok(st)
}

#[tauri::command(rename_all = "snake_case")]
#[cfg_attr(windows, allow(unused_variables))]
async fn update_ui_prefs(
    app: AppHandle,
    mgr: State<'_, Arc<AppManager>>,
    daemon: State<'_, Arc<LinuxDaemonClient>>,
    patch: UiPrefsPatch,
) -> Result<AppState, String> {
    // Always resolve theme & persist UI prefs in the unprivileged user session first.
    let mut local = mgr
        .update_ui_prefs(patch.clone())
        .map_err(|e| e.to_string())?;
    if patch.language.is_some() {
        refresh_tray_labels(&app, &local.ui_prefs.language);
    }
    #[cfg(unix)]
    if daemon.is_connected() {
        if let Ok(state) = daemon_call_state(
            &daemon,
            &mgr,
            "update_ui_prefs",
            serde_json::json!({"patch": patch}),
        )
        .await
        {
            return Ok(state);
        }
    }
    local.capabilities.daemon_connected = false;
    Ok(local)
}

#[tauri::command(rename_all = "snake_case")]
#[cfg_attr(windows, allow(unused_variables))]
async fn refresh_system_theme(
    mgr: State<'_, Arc<AppManager>>,
    daemon: State<'_, Arc<LinuxDaemonClient>>,
) -> Result<AppState, String> {
    // Always detect desktop theme strictly in the unprivileged user GUI session.
    let mgr_clone = mgr.inner().clone();
    let mut local = tauri::async_runtime::spawn_blocking(move || {
        mgr_clone.refresh_system_theme().map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| e.to_string())??;

    #[cfg(unix)]
    if daemon.is_connected() {
        if let Ok(state) = daemon_call_state(&daemon, &mgr, "get_state", serde_json::json!({})).await
        {
            return Ok(state);
        }
    }
    local.capabilities.daemon_connected = false;
    Ok(local)
}

#[tauri::command(rename_all = "snake_case")]
#[cfg_attr(windows, allow(unused_variables))]
async fn run_check(
    mgr: State<'_, Arc<AppManager>>,
    daemon: State<'_, Arc<LinuxDaemonClient>>,
    services: Option<Vec<String>>,
    failed_only: bool,
) -> Result<AppState, String> {
    #[cfg(unix)]
    if daemon.is_connected() {
        return daemon_call_state(
            &daemon,
            &mgr,
            "run_check",
            serde_json::json!({"services": services, "failed_only": failed_only}),
        )
        .await;
    }
    let mut st = mgr
        .run_check(services, failed_only)
        .await
        .map_err(|e| e.to_string())?;
    st.capabilities.daemon_connected = false;
    Ok(st)
}

#[tauri::command(rename_all = "snake_case")]
#[cfg_attr(windows, allow(unused_variables))]
async fn run_failover(
    mgr: State<'_, Arc<AppManager>>,
    daemon: State<'_, Arc<LinuxDaemonClient>>,
    strategy_id: Option<String>,
    force: bool,
    quick: bool,
) -> Result<AppState, String> {
    #[cfg(unix)]
    if daemon.is_connected() {
        return daemon_call_state(
            &daemon,
            &mgr,
            "run_failover",
            serde_json::json!({"strategy_id": strategy_id, "force": force, "quick": quick}),
        )
        .await;
    }
    let mut st = mgr
        .run_failover(strategy_id, force, quick)
        .await
        .map_err(|e| e.to_string())?;
    st.capabilities.daemon_connected = false;
    Ok(st)
}

#[tauri::command(rename_all = "snake_case")]
#[cfg_attr(windows, allow(unused_variables))]
async fn cancel_scan(
    mgr: State<'_, Arc<AppManager>>,
    daemon: State<'_, Arc<LinuxDaemonClient>>,
) -> Result<AppState, String> {
    #[cfg(unix)]
    if daemon.is_connected() {
        return daemon_call_state(&daemon, &mgr, "cancel_scan", serde_json::json!({})).await;
    }
    let mut st = mgr.cancel_scan().await.map_err(|e| e.to_string())?;
    st.capabilities.daemon_connected = false;
    Ok(st)
}

#[tauri::command(rename_all = "snake_case")]
#[cfg_attr(windows, allow(unused_variables))]
async fn undo_strategy(
    mgr: State<'_, Arc<AppManager>>,
    daemon: State<'_, Arc<LinuxDaemonClient>>,
) -> Result<AppState, String> {
    #[cfg(unix)]
    if daemon.is_connected() {
        return daemon_call_state(&daemon, &mgr, "undo_strategy", serde_json::json!({})).await;
    }
    let mut st = mgr.undo_strategy().await.map_err(|e| e.to_string())?;
    st.capabilities.daemon_connected = false;
    Ok(st)
}

#[tauri::command(rename_all = "snake_case")]
#[cfg_attr(windows, allow(unused_variables))]
async fn get_zapret_config(
    mgr: State<'_, Arc<AppManager>>,
    daemon: State<'_, Arc<LinuxDaemonClient>>,
    strategy_id: Option<String>,
) -> Result<ZapretConfigPayload, String> {
    #[cfg(unix)]
    if daemon.is_connected() {
        return daemon
            .call(
                "get_zapret_config",
                serde_json::json!({"strategy_id": strategy_id}),
            )
            .await;
    }
    mgr.get_zapret_config(strategy_id)
        .map_err(|e| e.to_string())
}

#[tauri::command(rename_all = "snake_case")]
#[cfg_attr(windows, allow(unused_variables))]
async fn save_zapret_config(
    mgr: State<'_, Arc<AppManager>>,
    daemon: State<'_, Arc<LinuxDaemonClient>>,
    payload: SaveZapretConfigRequest,
) -> Result<AppState, String> {
    #[cfg(unix)]
    if daemon.is_connected() {
        return daemon_call_state(
            &daemon,
            &mgr,
            "save_zapret_config",
            serde_json::json!({"payload": payload}),
        )
        .await;
    }
    let mut st = mgr
        .save_zapret_config(payload)
        .await
        .map_err(|e| e.to_string())?;
    st.capabilities.daemon_connected = false;
    Ok(st)
}

#[tauri::command(rename_all = "snake_case")]
#[cfg_attr(windows, allow(unused_variables))]
async fn save_custom_strategy(
    mgr: State<'_, Arc<AppManager>>,
    daemon: State<'_, Arc<LinuxDaemonClient>>,
    name: String,
    config: ZapretConfig,
) -> Result<AppState, String> {
    #[cfg(unix)]
    if daemon.is_connected() {
        return daemon_call_state(
            &daemon,
            &mgr,
            "save_custom_strategy",
            serde_json::json!({"name": name, "config": config}),
        )
        .await;
    }
    let mut st = mgr
        .save_custom_strategy(name, config)
        .map_err(|e| e.to_string())?;
    st.capabilities.daemon_connected = false;
    Ok(st)
}

#[tauri::command(rename_all = "snake_case")]
#[cfg_attr(windows, allow(unused_variables))]
async fn delete_custom_strategy(
    mgr: State<'_, Arc<AppManager>>,
    daemon: State<'_, Arc<LinuxDaemonClient>>,
    id: String,
) -> Result<AppState, String> {
    #[cfg(unix)]
    if daemon.is_connected() {
        return daemon_call_state(
            &daemon,
            &mgr,
            "delete_custom_strategy",
            serde_json::json!({"id": id}),
        )
        .await;
    }
    let mut st = mgr.delete_custom_strategy(id).map_err(|e| e.to_string())?;
    st.capabilities.daemon_connected = false;
    Ok(st)
}

#[tauri::command(rename_all = "snake_case")]
#[cfg_attr(windows, allow(unused_variables))]
async fn import_strategy(
    manager: State<'_, Arc<AppManager>>,
    daemon: State<'_, Arc<LinuxDaemonClient>>,
    name: String,
    content: String,
    apply_now: bool,
) -> Result<AppState, String> {
    #[cfg(unix)]
    if daemon.is_connected() {
        return daemon_call_state(
            &daemon,
            &manager,
            "import_strategy",
            serde_json::json!({"name": name, "content": content, "apply_now": apply_now}),
        )
        .await;
    }
    let mut st = manager
        .import_strategy(name, content, apply_now)
        .await
        .map_err(|e| e.to_string())?;
    st.capabilities.daemon_connected = false;
    Ok(st)
}

#[tauri::command(rename_all = "snake_case")]
#[cfg_attr(windows, allow(unused_variables))]
async fn export_strategy_link(
    manager: State<'_, Arc<AppManager>>,
    daemon: State<'_, Arc<LinuxDaemonClient>>,
    strategy_id: String,
) -> Result<String, String> {
    #[cfg(unix)]
    if daemon.is_connected() {
        return daemon
            .call(
                "export_strategy_link",
                serde_json::json!({"strategy_id": strategy_id}),
            )
            .await;
    }
    manager
        .export_strategy_link(strategy_id)
        .map_err(|e| e.to_string())
}

#[tauri::command(rename_all = "snake_case")]
#[cfg_attr(windows, allow(unused_variables))]
async fn check_updates(
    mgr: State<'_, Arc<AppManager>>,
    daemon: State<'_, Arc<LinuxDaemonClient>>,
) -> Result<AppState, String> {
    #[cfg(unix)]
    if daemon.is_connected() {
        return daemon_call_state(&daemon, &mgr, "check_updates", serde_json::json!({})).await;
    }
    let mut st = mgr.check_updates().await.map_err(|e| e.to_string())?;
    st.capabilities.daemon_connected = false;
    Ok(st)
}

#[tauri::command(rename_all = "snake_case")]
#[cfg_attr(windows, allow(unused_variables))]
async fn install_official_zapret(
    mgr: State<'_, Arc<AppManager>>,
    daemon: State<'_, Arc<LinuxDaemonClient>>,
) -> Result<AppState, String> {
    #[cfg(unix)]
    if daemon.is_connected() {
        return daemon_call_state(
            &daemon,
            &mgr,
            "install_official_zapret",
            serde_json::json!({}),
        )
        .await;
    }
    let mut st = mgr
        .install_official_zapret()
        .await
        .map_err(|e| e.to_string())?;
    st.capabilities.daemon_connected = false;
    Ok(st)
}

#[tauri::command(rename_all = "snake_case")]
#[cfg_attr(windows, allow(unused_variables))]
async fn diagnose_installation(
    mgr: State<'_, Arc<AppManager>>,
    daemon: State<'_, Arc<LinuxDaemonClient>>,
) -> Result<DiagnosticReport, String> {
    #[cfg(unix)]
    if daemon.is_connected() {
        return daemon
            .call("diagnose_installation", serde_json::json!({}))
            .await;
    }
    mgr.diagnose_installation()
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command(rename_all = "snake_case")]
#[cfg_attr(windows, allow(unused_variables))]
async fn diagnose_network(
    mgr: State<'_, Arc<AppManager>>,
    daemon: State<'_, Arc<LinuxDaemonClient>>,
) -> Result<NetworkReport, String> {
    #[cfg(unix)]
    if daemon.is_connected() {
        return daemon.call("diagnose_network", serde_json::json!({})).await;
    }
    mgr.diagnose_network().await.map_err(|e| e.to_string())
}

#[tauri::command(rename_all = "snake_case")]
#[cfg_attr(windows, allow(unused_variables))]
async fn update_game_settings(
    mgr: State<'_, Arc<AppManager>>,
    daemon: State<'_, Arc<LinuxDaemonClient>>,
    patch: GameSettingsPatch,
) -> Result<AppState, String> {
    #[cfg(unix)]
    if daemon.is_connected() {
        return daemon_call_state(
            &daemon,
            &mgr,
            "update_game_settings",
            serde_json::json!({"patch": patch}),
        )
        .await;
    }
    let mut st = mgr
        .update_game_settings(patch)
        .await
        .map_err(|e| e.to_string())?;
    st.capabilities.daemon_connected = false;
    Ok(st)
}

#[tauri::command(rename_all = "snake_case")]
#[cfg_attr(windows, allow(unused_variables))]
async fn apply_game_fix(
    mgr: State<'_, Arc<AppManager>>,
    daemon: State<'_, Arc<LinuxDaemonClient>>,
    fix_id: String,
    enabled: bool,
    apply_recommended: bool,
) -> Result<AppState, String> {
    #[cfg(unix)]
    if daemon.is_connected() {
        return daemon_call_state(
            &daemon,
            &mgr,
            "apply_game_fix",
            serde_json::json!({
                "fix_id": fix_id,
                "enabled": enabled,
                "apply_recommended": apply_recommended,
            }),
        )
        .await;
    }
    let mut st = mgr
        .apply_game_fix(fix_id, enabled, apply_recommended)
        .await
        .map_err(|e| e.to_string())?;
    st.capabilities.daemon_connected = false;
    Ok(st)
}

#[tauri::command(rename_all = "snake_case")]
#[cfg_attr(windows, allow(unused_variables))]
async fn update_flowseal_ipset(
    mgr: State<'_, Arc<AppManager>>,
    daemon: State<'_, Arc<LinuxDaemonClient>>,
) -> Result<AppState, String> {
    #[cfg(unix)]
    if daemon.is_connected() {
        return daemon_call_state(
            &daemon,
            &mgr,
            "update_flowseal_ipset",
            serde_json::json!({}),
        )
        .await;
    }
    let mut st = mgr
        .update_flowseal_ipset()
        .await
        .map_err(|e| e.to_string())?;
    st.capabilities.daemon_connected = false;
    Ok(st)
}

#[tauri::command(rename_all = "snake_case")]
#[cfg_attr(windows, allow(unused_variables))]
async fn test_game_fixes(
    mgr: State<'_, Arc<AppManager>>,
    daemon: State<'_, Arc<LinuxDaemonClient>>,
) -> Result<GameTestReport, String> {
    #[cfg(unix)]
    if daemon.is_connected() {
        return daemon.call("test_game_fixes", serde_json::json!({})).await;
    }
    mgr.test_game_fixes().await.map_err(|e| e.to_string())
}

#[tauri::command(rename_all = "snake_case")]
#[cfg_attr(windows, allow(unused_variables))]
async fn probe_custom_game_server(
    mgr: State<'_, Arc<AppManager>>,
    daemon: State<'_, Arc<LinuxDaemonClient>>,
    address: String,
) -> Result<CustomServerProbeResult, String> {
    #[cfg(unix)]
    if daemon.is_connected() {
        return daemon
            .call(
                "probe_custom_game_server",
                serde_json::json!({"address": address}),
            )
            .await;
    }
    mgr.probe_custom_game_server(address)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command(rename_all = "snake_case")]
#[cfg_attr(windows, allow(unused_variables))]
async fn probe_custom_endpoint(
    mgr: State<'_, Arc<AppManager>>,
    daemon: State<'_, Arc<LinuxDaemonClient>>,
    address: String,
    port: Option<u16>,
) -> Result<CustomEndpointProbeResult, String> {
    #[cfg(unix)]
    if daemon.is_connected() {
        return daemon
            .call(
                "probe_custom_endpoint",
                serde_json::json!({"address": address, "port": port}),
            )
            .await;
    }
    mgr.probe_custom_endpoint(address, port)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command(rename_all = "snake_case")]
#[cfg_attr(windows, allow(unused_variables))]
async fn add_custom_game_ip(
    mgr: State<'_, Arc<AppManager>>,
    daemon: State<'_, Arc<LinuxDaemonClient>>,
    address: String,
    mode: String,
) -> Result<AppState, String> {
    #[cfg(unix)]
    if daemon.is_connected() {
        return daemon_call_state(
            &daemon,
            &mgr,
            "add_custom_game_ip",
            serde_json::json!({"address": address, "mode": mode}),
        )
        .await;
    }
    let mut st = mgr
        .add_custom_game_ip(address, mode)
        .await
        .map_err(|e| e.to_string())?;
    st.capabilities.daemon_connected = false;
    Ok(st)
}

#[tauri::command(rename_all = "snake_case")]
#[cfg_attr(windows, allow(unused_variables))]
async fn remove_custom_game_ip(
    mgr: State<'_, Arc<AppManager>>,
    daemon: State<'_, Arc<LinuxDaemonClient>>,
    cidr: String,
    mode: String,
) -> Result<AppState, String> {
    #[cfg(unix)]
    if daemon.is_connected() {
        return daemon_call_state(
            &daemon,
            &mgr,
            "remove_custom_game_ip",
            serde_json::json!({"cidr": cidr, "mode": mode}),
        )
        .await;
    }
    let mut st = mgr
        .remove_custom_game_ip(cidr, mode)
        .await
        .map_err(|e| e.to_string())?;
    st.capabilities.daemon_connected = false;
    Ok(st)
}

#[tauri::command(rename_all = "snake_case")]
#[cfg_attr(windows, allow(unused_variables))]
async fn apply_game_scenario(
    mgr: State<'_, Arc<AppManager>>,
    daemon: State<'_, Arc<LinuxDaemonClient>>,
    scenario: String,
) -> Result<AppState, String> {
    #[cfg(unix)]
    if daemon.is_connected() {
        return daemon_call_state(
            &daemon,
            &mgr,
            "apply_game_scenario",
            serde_json::json!({"scenario": scenario}),
        )
        .await;
    }
    let mut st = mgr
        .apply_game_scenario(scenario)
        .await
        .map_err(|e| e.to_string())?;
    st.capabilities.daemon_connected = false;
    Ok(st)
}

#[tauri::command(rename_all = "snake_case")]
#[cfg_attr(windows, allow(unused_variables))]
async fn toggle_tg_proxy(
    mgr: State<'_, Arc<AppManager>>,
    daemon: State<'_, Arc<LinuxDaemonClient>>,
    enabled: bool,
) -> Result<AppState, String> {
    #[cfg(unix)]
    if daemon.is_connected() {
        return daemon_call_state(
            &daemon,
            &mgr,
            "toggle_tg_proxy",
            serde_json::json!({"enabled": enabled}),
        )
        .await;
    }
    let mut st = mgr
        .toggle_tg_proxy(enabled)
        .await
        .map_err(|e| e.to_string())?;
    st.capabilities.daemon_connected = false;
    Ok(st)
}

#[tauri::command(rename_all = "snake_case")]
#[cfg_attr(windows, allow(unused_variables))]
async fn update_tg_proxy_settings(
    mgr: State<'_, Arc<AppManager>>,
    daemon: State<'_, Arc<LinuxDaemonClient>>,
    patch: TgProxySettingsPatch,
) -> Result<AppState, String> {
    #[cfg(unix)]
    if daemon.is_connected() {
        return daemon_call_state(
            &daemon,
            &mgr,
            "update_tg_proxy_settings",
            serde_json::json!({"patch": patch}),
        )
        .await;
    }
    let mut st = mgr
        .update_tg_proxy_settings(patch)
        .await
        .map_err(|e| e.to_string())?;
    st.capabilities.daemon_connected = false;
    Ok(st)
}

#[tauri::command(rename_all = "snake_case")]
#[cfg_attr(windows, allow(unused_variables))]
async fn regenerate_tg_proxy_secret(
    mgr: State<'_, Arc<AppManager>>,
    daemon: State<'_, Arc<LinuxDaemonClient>>,
) -> Result<AppState, String> {
    #[cfg(unix)]
    if daemon.is_connected() {
        return daemon_call_state(
            &daemon,
            &mgr,
            "regenerate_tg_proxy_secret",
            serde_json::json!({}),
        )
        .await;
    }
    let mut st = mgr
        .regenerate_tg_proxy_secret()
        .await
        .map_err(|e| e.to_string())?;
    st.capabilities.daemon_connected = false;
    Ok(st)
}

#[tauri::command(rename_all = "snake_case")]
#[cfg_attr(windows, allow(unused_variables))]
async fn test_tg_proxy(
    mgr: State<'_, Arc<AppManager>>,
    daemon: State<'_, Arc<LinuxDaemonClient>>,
) -> Result<TgProxyTestReport, String> {
    #[cfg(unix)]
    if daemon.is_connected() {
        return daemon.call("test_tg_proxy", serde_json::json!({})).await;
    }
    mgr.test_tg_proxy().await.map_err(|e| e.to_string())
}

#[tauri::command(rename_all = "snake_case")]
async fn list_installed_apps(mgr: State<'_, Arc<AppManager>>) -> Result<Vec<InstalledApp>, String> {
    // Always enumerate desktop applications in the unprivileged user session on Linux.
    let mgr = mgr.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        mgr.list_installed_apps().map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command(rename_all = "snake_case")]
#[cfg_attr(windows, allow(unused_variables))]
async fn save_app_rules(
    mgr: State<'_, Arc<AppManager>>,
    daemon: State<'_, Arc<LinuxDaemonClient>>,
    rules: Vec<AppRouteRule>,
    default_route: String,
) -> Result<AppState, String> {
    #[cfg(unix)]
    if daemon.is_connected() {
        return daemon_call_state(
            &daemon,
            &mgr,
            "save_app_rules",
            serde_json::json!({"rules": rules, "default_route": default_route}),
        )
        .await;
    }
    let mut st = mgr
        .save_app_rules(rules, default_route)
        .map_err(|e| e.to_string())?;
    st.capabilities.daemon_connected = false;
    Ok(st)
}

#[tauri::command(rename_all = "snake_case")]
#[cfg_attr(windows, allow(unused_variables))]
async fn save_combined_rules(
    mgr: State<'_, Arc<AppManager>>,
    daemon: State<'_, Arc<LinuxDaemonClient>>,
    rules: Vec<AppRouteRule>,
    default_route: String,
) -> Result<AppState, String> {
    #[cfg(unix)]
    if daemon.is_connected() {
        return daemon_call_state(
            &daemon,
            &mgr,
            "save_combined_rules",
            serde_json::json!({"rules": rules, "default_route": default_route}),
        )
        .await;
    }
    let mut st = mgr
        .save_combined_rules(rules, default_route).await
        .map_err(|e| e.to_string())?;
    st.capabilities.daemon_connected = false;
    Ok(st)
}

#[tauri::command(rename_all = "snake_case")]
#[cfg_attr(windows, allow(unused_variables))]
async fn import_vpn_profiles(
    mgr: State<'_, Arc<AppManager>>,
    daemon: State<'_, Arc<LinuxDaemonClient>>,
    text: String,
    name: Option<String>,
) -> Result<ImportVpnResult, String> {
    #[cfg(unix)]
    if daemon.is_connected() {
        return daemon_call_import_vpn(
            &daemon,
            &mgr,
            "import_vpn_profiles",
            serde_json::json!({"text": text, "name": name}),
        )
        .await;
    }
    let mut res = mgr
        .import_vpn_profiles(text, name)
        .map_err(|e| e.to_string())?;
    res.state.capabilities.daemon_connected = false;
    Ok(res)
}

#[tauri::command(rename_all = "snake_case")]
#[cfg_attr(windows, allow(unused_variables))]
async fn import_vpn_smart(
    mgr: State<'_, Arc<AppManager>>,
    daemon: State<'_, Arc<LinuxDaemonClient>>,
    text: String,
    name: Option<String>,
) -> Result<ImportVpnResult, String> {
    #[cfg(unix)]
    if daemon.is_connected() {
        return daemon_call_import_vpn(
            &daemon,
            &mgr,
            "import_vpn_smart",
            serde_json::json!({"text": text, "name": name}),
        )
        .await;
    }
    let mut res = mgr
        .import_vpn_smart(text, name)
        .await
        .map_err(|e| e.to_string())?;
    res.state.capabilities.daemon_connected = false;
    Ok(res)
}

#[tauri::command(rename_all = "snake_case")]
#[cfg_attr(windows, allow(unused_variables))]
async fn fetch_vpn_subscription(
    mgr: State<'_, Arc<AppManager>>,
    daemon: State<'_, Arc<LinuxDaemonClient>>,
    url: String,
) -> Result<ImportVpnResult, String> {
    #[cfg(unix)]
    if daemon.is_connected() {
        return daemon_call_import_vpn(
            &daemon,
            &mgr,
            "fetch_vpn_subscription",
            serde_json::json!({"url": url}),
        )
        .await;
    }
    let mut res = mgr
        .fetch_vpn_subscription(url)
        .await
        .map_err(|e| e.to_string())?;
    res.state.capabilities.daemon_connected = false;
    Ok(res)
}

#[tauri::command(rename_all = "snake_case")]
#[cfg_attr(windows, allow(unused_variables))]
async fn refresh_vpn_subscription(
    mgr: State<'_, Arc<AppManager>>,
    daemon: State<'_, Arc<LinuxDaemonClient>>,
    subscription_id: String,
) -> Result<ImportVpnResult, String> {
    #[cfg(unix)]
    if daemon.is_connected() {
        return daemon_call_import_vpn(
            &daemon,
            &mgr,
            "refresh_vpn_subscription",
            serde_json::json!({"subscription_id": subscription_id}),
        )
        .await;
    }
    let mut res = mgr
        .refresh_vpn_subscription(subscription_id)
        .await
        .map_err(|e| e.to_string())?;
    res.state.capabilities.daemon_connected = false;
    Ok(res)
}

#[tauri::command(rename_all = "snake_case")]
#[cfg_attr(windows, allow(unused_variables))]
async fn delete_vpn_group(
    mgr: State<'_, Arc<AppManager>>,
    daemon: State<'_, Arc<LinuxDaemonClient>>,
    group_key: String,
) -> Result<AppState, String> {
    #[cfg(unix)]
    if daemon.is_connected() {
        return daemon_call_state(
            &daemon,
            &mgr,
            "delete_vpn_group",
            serde_json::json!({"group_key": group_key}),
        )
        .await;
    }
    let mut st = mgr
        .delete_vpn_group(group_key)
        .await
        .map_err(|e| e.to_string())?;
    st.capabilities.daemon_connected = false;
    Ok(st)
}

#[tauri::command(rename_all = "snake_case")]
#[cfg_attr(windows, allow(unused_variables))]
async fn install_singbox(
    mgr: State<'_, Arc<AppManager>>,
    daemon: State<'_, Arc<LinuxDaemonClient>>,
) -> Result<AppState, String> {
    #[cfg(unix)]
    if daemon.is_connected() {
        return daemon_call_state(&daemon, &mgr, "install_singbox", serde_json::json!({})).await;
    }
    let mut st = mgr.install_singbox().await.map_err(|e| e.to_string())?;
    st.capabilities.daemon_connected = false;
    Ok(st)
}

#[tauri::command(rename_all = "snake_case")]
#[cfg_attr(windows, allow(unused_variables))]
async fn connect_vpn(
    mgr: State<'_, Arc<AppManager>>,
    daemon: State<'_, Arc<LinuxDaemonClient>>,
    id: String,
) -> Result<AppState, String> {
    #[cfg(unix)]
    if daemon.is_connected() {
        return daemon_call_state(&daemon, &mgr, "connect_vpn", serde_json::json!({"id": id}))
            .await;
    }
    let mut st = mgr.connect_vpn(id).await.map_err(|e| e.to_string())?;
    st.capabilities.daemon_connected = false;
    Ok(st)
}

#[tauri::command(rename_all = "snake_case")]
#[cfg_attr(windows, allow(unused_variables))]
async fn connect_combined(
    mgr: State<'_, Arc<AppManager>>,
    daemon: State<'_, Arc<LinuxDaemonClient>>,
    id: String,
) -> Result<AppState, String> {
    #[cfg(unix)]
    if daemon.is_connected() {
        return daemon_call_state(&daemon, &mgr, "connect_combined", serde_json::json!({"id": id}))
            .await;
    }
    let mut st = mgr.connect_combined(id).await.map_err(|e| e.to_string())?;
    st.capabilities.daemon_connected = false;
    Ok(st)
}

#[tauri::command(rename_all = "snake_case")]
#[cfg_attr(windows, allow(unused_variables))]
async fn ping_vpn(
    mgr: State<'_, Arc<AppManager>>,
    daemon: State<'_, Arc<LinuxDaemonClient>>,
    id: String,
) -> Result<AppState, String> {
    #[cfg(unix)]
    if daemon.is_connected() {
        return daemon_call_state(&daemon, &mgr, "ping_vpn", serde_json::json!({"id": id})).await;
    }
    let mut st = mgr.ping_vpn(id).await.map_err(|e| e.to_string())?;
    st.capabilities.daemon_connected = false;
    Ok(st)
}

#[tauri::command(rename_all = "snake_case")]
#[cfg_attr(windows, allow(unused_variables))]
async fn delete_vpn(
    mgr: State<'_, Arc<AppManager>>,
    daemon: State<'_, Arc<LinuxDaemonClient>>,
    id: String,
) -> Result<AppState, String> {
    #[cfg(unix)]
    if daemon.is_connected() {
        return daemon_call_state(&daemon, &mgr, "delete_vpn", serde_json::json!({"id": id})).await;
    }
    let mut st = mgr.delete_vpn(id).await.map_err(|e| e.to_string())?;
    st.capabilities.daemon_connected = false;
    Ok(st)
}

#[tauri::command(rename_all = "snake_case")]
#[cfg_attr(windows, allow(unused_variables))]
async fn export_encrypted_backup(
    mgr: State<'_, Arc<AppManager>>,
    daemon: State<'_, Arc<LinuxDaemonClient>>,
    passphrase: String,
) -> Result<String, String> {
    #[cfg(unix)]
    if daemon.is_connected() {
        return daemon
            .call(
                "export_encrypted_backup",
                serde_json::json!({"passphrase": passphrase}),
            )
            .await;
    }
    let mgr = mgr.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        mgr.export_encrypted_backup(passphrase)
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command(rename_all = "snake_case")]
#[cfg_attr(windows, allow(unused_variables))]
async fn import_encrypted_backup(
    app: AppHandle,
    mgr: State<'_, Arc<AppManager>>,
    daemon: State<'_, Arc<LinuxDaemonClient>>,
    base64_blob: String,
    passphrase: String,
) -> Result<AppState, String> {
    #[cfg(unix)]
    if daemon.is_connected() {
        return daemon_call_state(
            &daemon,
            &mgr,
            "import_encrypted_backup",
            serde_json::json!({"base64_blob": base64_blob, "passphrase": passphrase}),
        )
        .await;
    }
    let mgr = mgr.inner().clone();
    let mut st = tauri::async_runtime::spawn_blocking(move || {
        mgr.import_encrypted_backup(base64_blob, passphrase)
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| e.to_string())??;
    st.capabilities.daemon_connected = false;
    refresh_tray_labels(&app, &st.ui_prefs.language);
    Ok(st)
}

pub fn run() {
    zhub_core::init_crypto_provider();

    let env_filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(env_filter)
        .try_init();

    #[cfg(windows)]
    let (_instance_guard, activation) = match windows_instance::claim() {
        Ok(windows_instance::Launch::Primary(guard, event)) => (Some(guard), Some(event)),
        Ok(windows_instance::Launch::Forwarded) => return,
        Ok(windows_instance::Launch::Legacy) => (None, None),
        Err(err) => {
            window_log(&format!("instance check failed: {err}"));
            return;
        }
    };
    #[cfg(windows)]
    let use_plugin = activation.is_none();
    #[cfg(not(windows))]
    let use_plugin = true;
    let mut builder = tauri::Builder::default();
    if use_plugin {
        builder = builder.plugin(tauri_plugin_single_instance::init(|app, args, _cwd| {
            if args.iter().any(|arg| arg == "--minimized") {
                return;
            }
            // Return from the native activation message before focusing WebView2.
            let handle = app.clone();
            tauri::async_runtime::spawn(async move {
                for _ in 0..100 {
                    if handle.try_state::<WindowLifecycle>().is_some() {
                        request_open_main_window(handle);
                        return;
                    }
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
            });
        }));
    }
    let app = builder
        .plugin(tauri_plugin_opener::init())
        .setup(move |app| {
            let manager = AppManager::new(AppPaths::discover());
            let daemon = LinuxDaemonClient::new();
            let shutdown_flag = Arc::new(AtomicBool::new(false));
            let lifecycle = Arc::new(Mutex::new(WindowLifecycleState::default()));
            #[cfg(windows)]
            {
                window_log("startup");
                lifecycle.lock().unwrap().fallback = std::env::args_os().any(|a| a == "--safe-window");
            }

            app.manage(manager.clone());
            app.manage(daemon.clone());
            app.manage(ShutdownFlag(shutdown_flag.clone()));
            app.manage(WindowLifecycle(lifecycle.clone()));
            #[cfg(windows)]
            if let Some(event) = activation {
                windows_instance::listen(event, app.handle().clone());
            }

            // On Linux, probe zhub-daemon immediately so the first get_state sees
            // live daemon state and we avoid starting a duplicate local scheduler/TG proxy.
            let daemon_connected_at_boot = if cfg!(unix) {
                tauri::async_runtime::block_on(daemon.reconnect())
            } else {
                false
            };

            let rx = manager.subscribe();
            spawn_event_bridge(
                app.handle().clone(),
                manager.clone(),
                daemon.clone(),
                rx,
            );
            daemon.spawn_event_subscriber(app.handle().clone(), manager.clone());

            if !daemon_connected_at_boot {
                let mgr_sched = manager.clone();
                tauri::async_runtime::spawn(async move {
                    mgr_sched.start_scheduler();
                });
            }

            setup_tray(app, manager.clone(), daemon.clone(), shutdown_flag)?;

            let start_minimized_arg = std::env::args().any(|a| a == "--minimized");
            if start_minimized_arg {
                // Keep 0 WebView processes on --minimized launch and trim initial working set.
                let lc_trim = lifecycle.clone();
                let handle_trim = app.handle().clone();
                tauri::async_runtime::spawn(async move {
                    tokio::time::sleep(Duration::from_millis(1500)).await;
                    let is_absent = lc_trim
                        .lock()
                        .map(|g| g.phase == MainWindowPhase::Absent)
                        .unwrap_or(false);
                    if is_absent && handle_trim.webview_windows().is_empty() {
                        zhub_core::platform::trim_working_set();
                    }
                });
            } else {
                let theme_mode = manager.window_prefs().2;
                {
                    let mut lc = lifecycle.lock().expect("window lifecycle lock");
                    if lc.phase != MainWindowPhase::Absent {
                        // A second launch has already requested the first window.
                        return Ok(());
                    }
                    lc.phase = MainWindowPhase::Creating;
                }
                match build_main_window(app.handle(), None, &theme_mode) {
                    Ok(win) => {
                        if let Ok(mut lc) = lifecycle.lock() {
                            lc.phase = MainWindowPhase::Alive;
                            lc.minimized = false;
                        }
                        reveal_main_window(&win);
                    }
                    Err(err) => {
                        tracing::error!("failed to create initial main window: {err}");
                        let mut lc = lifecycle.lock().expect("window lifecycle lock");
                        lc.phase = MainWindowPhase::Absent;
                        #[cfg(windows)]
                        if !lc.fallback {
                            lc.fallback = true;
                            drop(lc);
                            request_open_main_window(app.handle().clone());
                        }
                    }
                }
            }

            Ok(())
        })
        .on_window_event(|window, event| {
            if window.label() != MAIN_WINDOW_LABEL {
                return;
            }
            let app_handle = window.app_handle();
            let lifecycle = app_handle.state::<WindowLifecycle>().0.clone();

            match event {
                #[cfg(windows)]
                WindowEvent::Moved(_) => {
                    snapshot_window_bounds(window, &lifecycle);
                }
                WindowEvent::Resized(size) => {
                    #[cfg(windows)]
                    {
                        let is_minimized = size.width == 0
                            && size.height == 0
                            && window.is_minimized().unwrap_or(false);
                        if is_minimized {
                            let became_minimized = {
                                let mut lc = lifecycle.lock().expect("window lifecycle lock");
                                if lc.phase == MainWindowPhase::Alive && !lc.minimized {
                                    lc.minimized = true;
                                    true
                                } else {
                                    false
                                }
                            };
                            if became_minimized {
                                let minimize_to_tray = app_handle
                                    .state::<Arc<AppManager>>()
                                    .window_prefs()
                                    .1;
                                if minimize_to_tray {
                                    request_destroy_main_window(app_handle.clone());
                                } else {
                                    let _ = window.emit(EVENT_WINDOW_PAUSED, true);
                                }
                            }
                            return;
                        }
                    }
                    if size.width > 0 && size.height > 0 {
                        let resumed = {
                            let mut lc = lifecycle.lock().expect("window lifecycle lock");
                            if lc.minimized {
                                lc.minimized = false;
                                true
                            } else {
                                false
                            }
                        };
                        if resumed {
                            let _ = window.emit(EVENT_WINDOW_PAUSED, false);
                            let daemon = app_handle.state::<Arc<LinuxDaemonClient>>();
                            if !daemon.is_connected() {
                                let latest =
                                    local_state_disconnected(&app_handle.state::<Arc<AppManager>>());
                                let _ = window.emit(EVENT_STATE_CHANGED, &latest);
                            }
                        }
                        snapshot_window_bounds(window, &lifecycle);
                    }
                }
                WindowEvent::CloseRequested { api, .. } => {
                    #[cfg(windows)]
                    window_log("close requested");
                    let flag = app_handle.state::<ShutdownFlag>().0.clone();
                    if flag.load(Ordering::SeqCst) {
                        return;
                    }
                    let close_to_tray = app_handle
                        .state::<Arc<AppManager>>()
                        .window_prefs()
                        .0;
                    if close_to_tray {
                        // Snapshot normal bounds and let Tauri natively close & destroy "main"
                        // so the WebView unloads cleanly without re-entrancy.
                        snapshot_window_bounds(window, &lifecycle);
                        if let Ok(mut lc) = lifecycle.lock() {
                            if !matches!(lc.phase, MainWindowPhase::Destroying { .. }) {
                                lc.phase = MainWindowPhase::Destroying {
                                    reopen_requested: false,
                                };
                            }
                        }
                    } else if !flag.swap(true, Ordering::SeqCst) {
                        api.prevent_close();
                        let app_handle = app_handle.clone();
                        let mgr = app_handle.state::<Arc<AppManager>>().inner().clone();
                        let daemon = app_handle.state::<Arc<LinuxDaemonClient>>().inner().clone();
                        tauri::async_runtime::spawn(async move {
                            stop_managed_services(&mgr, &daemon).await;
                            app_handle.exit(0);
                        });
                    }
                }
                WindowEvent::Destroyed => {
                    #[cfg(windows)]
                    window_log("window destroyed");
                    let app_handle = app_handle.clone();
                    let flag = app_handle.state::<ShutdownFlag>().0.clone();
                    tauri::async_runtime::spawn(async move {
                        // Wait past the current event-loop turn so tauri-runtime-wry drops
                        // InnerWebView cleanly.
                        tokio::time::sleep(Duration::from_millis(350)).await;
                        #[cfg(windows)]
                        let missing = app_handle.get_webview_window(MAIN_WINDOW_LABEL).is_none();
                        let reopen = {
                            let mut lc = lifecycle.lock().expect("window lifecycle lock");
                            match lc.phase {
                                MainWindowPhase::Destroying { reopen_requested } => {
                                    lc.phase = MainWindowPhase::Absent;
                                    lc.minimized = false;
                                    reopen_requested
                                }
                                #[cfg(windows)]
                                MainWindowPhase::Alive if missing => {
                                    lc.recover_unexpected_loss()
                                }
                                _ => return,
                            }
                        };

                        if reopen && !flag.load(Ordering::SeqCst) {
                            request_open_main_window(app_handle);
                            return;
                        }

                        // Let WebView child processes finish exiting, then trim working set.
                        tokio::time::sleep(Duration::from_millis(1400)).await;
                        let still_absent = lifecycle
                            .lock()
                            .map(|g| g.phase == MainWindowPhase::Absent)
                            .unwrap_or(false);
                        if still_absent
                            && app_handle.webview_windows().is_empty()
                            && !flag.load(Ordering::SeqCst)
                        {
                            zhub_core::platform::trim_working_set();
                        }
                    });
                }
                _ => {}
            }
        })
        .invoke_handler(tauri::generate_handler![
            take_tray_target,
            reconnect_daemon,
            get_state,
            tunnel_octets,
            vpn_component_versions,
            install_vpn_component,
            set_mode,
            update_settings,
            update_ui_prefs,
            refresh_system_theme,
            run_check,
            run_failover,
            cancel_scan,
            undo_strategy,
            get_zapret_config,
            save_zapret_config,
            save_custom_strategy,
            delete_custom_strategy,
            import_strategy,
            export_strategy_link,
            check_updates,
            install_official_zapret,
            diagnose_installation,
            diagnose_network,
            update_game_settings,
            apply_game_fix,
            update_flowseal_ipset,
            test_game_fixes,
            probe_custom_game_server,
            probe_custom_endpoint,
            add_custom_game_ip,
            remove_custom_game_ip,
            apply_game_scenario,
            toggle_tg_proxy,
            update_tg_proxy_settings,
            regenerate_tg_proxy_secret,
            test_tg_proxy,
            list_installed_apps,
            save_app_rules,
            save_combined_rules,
            import_vpn_profiles,
            import_vpn_smart,
            fetch_vpn_subscription,
            refresh_vpn_subscription,
            delete_vpn_group,
            install_singbox,
            connect_vpn,
            connect_combined,
            ping_vpn,
            delete_vpn,
            export_encrypted_backup,
            import_encrypted_backup,
        ])
        .build(tauri::generate_context!())
        .expect("error while building zhub");

    app.run(|app_handle, event| match event {
        RunEvent::ExitRequested { api, code, .. } => {
            if code.is_none() && !app_handle.state::<ShutdownFlag>().0.load(Ordering::SeqCst) {
                api.prevent_exit();
            }
        }
        RunEvent::Exit => {
            // Synchronously stop locally-managed services on OS shutdown/logoff.
            // On Linux with an active root daemon, stop_managed_services is a no-op so
            // closing the GUI never tears down system-wide Zapret/VPN/TG proxy.
            let flag = app_handle.state::<ShutdownFlag>().0.clone();
            if !flag.swap(true, Ordering::SeqCst) {
                let mgr = app_handle.state::<Arc<AppManager>>().inner().clone();
                let daemon = app_handle.state::<Arc<LinuxDaemonClient>>().inner().clone();
                tauri::async_runtime::block_on(stop_managed_services(&mgr, &daemon));
            }
        }
        _ => {}
    });
}
