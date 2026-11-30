use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::hash::{Hash, Hasher};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tauri::{
    tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent},
    Emitter, Manager, State,
};
use tokio::sync::{Mutex, Semaphore};

mod baseline;
mod dnsbl;
mod extract;
mod http;
mod judge;
mod judge_sig;
mod judge_trust;
use baseline::*;
use judge::*;
mod netguard;
mod transport;
use http::*;
mod proxy;
mod tls;
use proxy::*;

mod commands;
use commands::app::{
    app_version, check_app_update, hide_to_tray, install_app_update, install_kind,
};
use commands::auto::{auto_scheduler_loop, run_auto_now, set_auto_config};
use commands::check::{cancel_check, check_busy, check_direct, check_proxies, CheckState};
use commands::dispatch::{
    get_dispatch_pool, load_pool, local_proxy_status, set_dispatch_options, set_dispatch_pool,
    start_local_proxy, start_proxy_inner, stop_local_proxy, stop_proxy_inner, DispatchState,
};
use commands::export::export_text_file;
use commands::history::{clear_history, history_size, load_history, proxy_history, HistoryState};
use commands::import::{fetch_url_text, parse_proxy_text};
use commands::pool_api::{
    pool_api_status, start_pool_api, start_saved_pool_api, stop_pool_api, PoolApiState,
};
use commands::pools::{
    create_pool, delete_pool, list_pools, load_pools, rename_pool, restore_pools, PoolsState,
};
use commands::prefs::{
    autostart_enabled, close_to_tray, get_app_prefs, load_prefs, notify, set_app_prefs,
    set_autostart, start_hidden, start_saved_dispatcher, PrefsState, MINIMIZED_ARG,
};
use commands::speed::speed_test;
use commands::tray::{refresh_tray_menu, update_tray_status, TrayState};
use commands::webhook::send_webhooks;
use judge_trust::{inspect_judge_key, pin_judge_key, rotate_judge_key, JudgeTrustState};

// ================= results =================

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JudgeStatus {
    Verified,
    Unverified,
    Invalid,
    Busy,
    Unavailable,
    NotConfigured,
    #[default]
    NotChecked,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(into = "ProxyResultWire", from = "ProxyResultWire")]
pub struct ProxyResult {
    pub proxy: String,
    /// Normalized URL actually used for the check (keeps the real scheme).
    pub url: String,
    pub proto: String,
    pub transport_reachable: Option<bool>,
    pub target_response_valid: Option<bool>,
    pub target_confirmed: Option<bool>,
    pub judge_status: JudgeStatus,
    /// Original `alive` from a pre-evidence export. Its presence marks the
    /// whole result as unverified legacy; it never becomes target evidence.
    pub legacy_alive: Option<bool>,
    pub latency_ms: Option<u64>,
    pub jitter_ms: Option<u64>,
    pub success_rate: f32,
    pub attempts: u32,
    pub ip: Option<String>,
    pub country: Option<String>,
    pub country_code: Option<String>,
    pub city: Option<String>,
    pub isp: Option<String>,
    pub org: Option<String>,
    pub asn: Option<String>,
    pub ip_type: Option<String>,
    pub anonymity: Option<String>,
    pub tamper: Option<String>,
    pub tls: Option<String>,
    pub tls_info: Option<String>,
    pub error: Option<String>,
    /// Deep checks skipped because their concurrency limit or the geo API
    /// cooldown was hit ("geo", "anon", "tamper", "tls"): run again for them.
    pub skipped: Vec<String>,
    /// Reachability of the sites chosen for the check, through this proxy.
    pub sites: Vec<SiteProbe>,
    /// Exit IP in DNS blocklists; None when not checked.
    pub dnsbl: Option<dnsbl::DnsblResult>,
}

impl ProxyResult {
    /// A target confirmed by the active mode, with no authentication failure.
    /// This is the only result eligible for automatic generic use.
    pub fn target_usable(&self) -> bool {
        self.legacy_alive.is_none()
            && self.target_confirmed == Some(true)
            && self.judge_status != JudgeStatus::Invalid
    }

    /// A definitive negative result, as opposed to busy, timeout or no check.
    pub fn confirmed_failure(&self) -> bool {
        self.legacy_alive.is_none()
            && !self.target_usable()
            && (self.target_confirmed == Some(false) || self.transport_reachable == Some(false))
    }

    /// Whether result fields may update geo data. Judge mode clears untrusted
    /// HTTP fields before a result can become usable; HTTPS evidence is separate.
    pub fn geo_evidence_allowed(&self) -> bool {
        self.target_usable()
    }

    /// Deprecated wire compatibility, never an input to application decisions.
    pub fn compatibility_alive(&self) -> bool {
        self.target_usable()
    }
}

/// JSON/IPC representation. Keeping `alive` here, rather than in `ProxyResult`,
/// makes it impossible for a serialized legacy flag to diverge from evidence.
#[derive(Serialize, Deserialize)]
struct ProxyResultWire {
    proxy: String,
    url: String,
    proto: String,
    #[serde(default)]
    alive: Option<bool>,
    latency_ms: Option<u64>,
    jitter_ms: Option<u64>,
    success_rate: f32,
    attempts: u32,
    ip: Option<String>,
    country: Option<String>,
    country_code: Option<String>,
    city: Option<String>,
    isp: Option<String>,
    org: Option<String>,
    asn: Option<String>,
    ip_type: Option<String>,
    anonymity: Option<String>,
    tamper: Option<String>,
    tls: Option<String>,
    tls_info: Option<String>,
    error: Option<String>,
    #[serde(default)]
    skipped: Vec<String>,
    #[serde(default)]
    sites: Vec<SiteProbe>,
    #[serde(default)]
    dnsbl: Option<dnsbl::DnsblResult>,
    #[serde(default)]
    transport_reachable: Option<bool>,
    #[serde(default)]
    target_response_valid: Option<bool>,
    #[serde(default)]
    target_confirmed: Option<bool>,
    #[serde(default)]
    judge_status: Option<JudgeStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    legacy_alive: Option<bool>,
}

impl From<ProxyResult> for ProxyResultWire {
    fn from(r: ProxyResult) -> Self {
        let alive = r.compatibility_alive();
        Self {
            proxy: r.proxy,
            url: r.url,
            proto: r.proto,
            alive: Some(alive),
            latency_ms: r.latency_ms,
            jitter_ms: r.jitter_ms,
            success_rate: r.success_rate,
            attempts: r.attempts,
            ip: r.ip,
            country: r.country,
            country_code: r.country_code,
            city: r.city,
            isp: r.isp,
            org: r.org,
            asn: r.asn,
            ip_type: r.ip_type,
            anonymity: r.anonymity,
            tamper: r.tamper,
            tls: r.tls,
            tls_info: r.tls_info,
            error: r.error,
            skipped: r.skipped,
            sites: r.sites,
            dnsbl: r.dnsbl,
            transport_reachable: r.transport_reachable,
            target_response_valid: r.target_response_valid,
            target_confirmed: r.target_confirmed,
            judge_status: Some(r.judge_status),
            legacy_alive: r.legacy_alive,
        }
    }
}

impl From<ProxyResultWire> for ProxyResult {
    fn from(w: ProxyResultWire) -> Self {
        let legacy = w.legacy_alive.is_none()
            && w.alive.is_some()
            && w.transport_reachable.is_none()
            && w.target_response_valid.is_none()
            && w.target_confirmed.is_none()
            && w.judge_status.is_none();
        let judge_status = w.judge_status.unwrap_or_default();
        let target_confirmed = if judge_status == JudgeStatus::Invalid {
            Some(false)
        } else {
            w.target_confirmed
        };
        Self {
            proxy: w.proxy,
            url: w.url,
            proto: w.proto,
            transport_reachable: (!legacy).then_some(w.transport_reachable).flatten(),
            target_response_valid: (!legacy).then_some(w.target_response_valid).flatten(),
            target_confirmed: (!legacy).then_some(target_confirmed).flatten(),
            judge_status,
            legacy_alive: w.legacy_alive.or(if legacy { w.alive } else { None }),
            latency_ms: w.latency_ms,
            jitter_ms: w.jitter_ms,
            success_rate: w.success_rate,
            attempts: w.attempts,
            ip: w.ip,
            country: w.country,
            country_code: w.country_code,
            city: w.city,
            isp: w.isp,
            org: w.org,
            asn: w.asn,
            ip_type: w.ip_type,
            anonymity: w.anonymity,
            tamper: w.tamper,
            tls: w.tls,
            tls_info: w.tls_info,
            error: w.error,
            skipped: w.skipped,
            sites: w.sites,
            dnsbl: w.dnsbl,
        }
    }
}

/// One site requested through a proxy: any HTTP answer means reachable.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SiteProbe {
    pub url: String,
    pub ok: bool,
    pub ms: Option<u64>,
    pub status: Option<u16>,
    pub error: Option<String>,
}

#[derive(Debug, Deserialize)]
struct IpApi {
    status: Option<String>,
    query: Option<String>,
    country: Option<String>,
    #[serde(rename = "countryCode")]
    country_code: Option<String>,
    city: Option<String>,
    isp: Option<String>,
    org: Option<String>,
    #[serde(rename = "as")]
    asn: Option<String>,
    mobile: Option<bool>,
    proxy: Option<bool>,
    hosting: Option<bool>,
}

#[derive(Debug, Deserialize)]
struct HttpbinIp {
    origin: Option<String>,
}

#[derive(Debug, Deserialize)]
struct HttpbinHeaders {
    headers: Option<HashMap<String, String>>,
}

#[derive(Debug, Clone, Deserialize)]
struct GeoCacheEntry {
    proxy: String,
    ip: Option<String>,
    country: Option<String>,
    country_code: Option<String>,
    city: Option<String>,
    isp: Option<String>,
    org: Option<String>,
    asn: Option<String>,
    ip_type: Option<String>,
}

/// The free ip-api tier is heavily rate-limited. Cap concurrent geo lookups
/// instead of firing one request per checked proxy at 500-way concurrency.
const GEO_CONCURRENCY: usize = 8;
const GEO_COOLDOWN: Duration = Duration::from_secs(60);
static GEO_SEM: std::sync::OnceLock<Semaphore> = std::sync::OnceLock::new();
static GEO_COOLDOWN_UNTIL: Mutex<Option<Instant>> = Mutex::const_new(None);

/// Deep checks open one extra connection per stage. Without a cap, a
/// 500-way check can spawn ~2500 sockets at once. These limits are per stage
/// and skip (rather than queue) when saturated, so the per-proxy budget is
/// not consumed by waiting.
const DEEP_CONCURRENCY: usize = 64;
static ANON_SEM: std::sync::OnceLock<Semaphore> = std::sync::OnceLock::new();
static TAMPER_SEM: std::sync::OnceLock<Semaphore> = std::sync::OnceLock::new();
static TLS_SEM: std::sync::OnceLock<Semaphore> = std::sync::OnceLock::new();
static SITES_SEM: std::sync::OnceLock<Semaphore> = std::sync::OnceLock::new();
static DNSBL_SEM: std::sync::OnceLock<Semaphore> = std::sync::OnceLock::new();

fn geo_semaphore() -> &'static Semaphore {
    GEO_SEM.get_or_init(|| Semaphore::new(GEO_CONCURRENCY))
}

fn deep_semaphore(slot: &'static std::sync::OnceLock<Semaphore>) -> &'static Semaphore {
    slot.get_or_init(|| Semaphore::new(DEEP_CONCURRENCY))
}

fn body_hash(s: &str) -> u64 {
    let mut h = std::collections::hash_map::DefaultHasher::new();
    s.hash(&mut h);
    h.finish()
}

#[derive(Debug, Clone, Serialize)]
struct WebhookResult {
    index: usize,
    ok: bool,
    message: String,
}

fn epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        // Keep a single instance: two processes would share localStorage and
        // could send duplicate webhooks / run duplicate auto-checks.
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
            if let Some(w) = app.get_webview_window("main") {
                let _ = w.show();
                let _ = w.set_focus();
            }
        }))
        .plugin(tauri_plugin_opener::init())
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_updater::Builder::new().build())
        .plugin(tauri_plugin_autostart::init(
            tauri_plugin_autostart::MacosLauncher::LaunchAgent,
            Some(vec![MINIMIZED_ARG]),
        ))
        .plugin(tauri_plugin_notification::init())
        .manage(DispatchState::default())
        .manage(CheckState::default())
        .manage(TrayState::default())
        .manage(PrefsState::default())
        .manage(HistoryState::default())
        .manage(PoolsState::default())
        .manage(PoolApiState::default())
        .invoke_handler(tauri::generate_handler![
            check_proxies,
            check_busy,
            cancel_check,
            check_direct,
            export_text_file,
            install_kind,
            fetch_url_text,
            parse_proxy_text,
            set_dispatch_pool,
            get_dispatch_pool,
            start_local_proxy,
            stop_local_proxy,
            local_proxy_status,
            send_webhooks,
            set_auto_config,
            run_auto_now,
            hide_to_tray,
            app_version,
            check_app_update,
            install_app_update,
            update_tray_status,
            get_app_prefs,
            set_app_prefs,
            autostart_enabled,
            set_autostart,
            notify,
            speed_test,
            proxy_history,
            set_dispatch_options,
            list_pools,
            create_pool,
            rename_pool,
            delete_pool,
            restore_pools,
            start_pool_api,
            stop_pool_api,
            pool_api_status,
            history_size,
            clear_history,
            inspect_judge_key,
            pin_judge_key,
            rotate_judge_key
        ])
        .on_window_event(|window, event| {
            if let tauri::WindowEvent::CloseRequested { api, .. } = event {
                if window.label() == "main" && close_to_tray(window.app_handle()) {
                    api.prevent_close();
                    let _ = window.hide();
                    // The UI tells the user once that the app keeps running.
                    let _ = window.emit("app://hidden-to-tray", ());
                }
            }
        })
        .setup(|app| {
            app.manage(std::sync::Arc::new(JudgeTrustState::load(app.handle())));
            if let Some(icon) = app.default_window_icon().cloned() {
                TrayIconBuilder::with_id("main")
                    .icon(icon)
                    .tooltip("ProxPulse")
                    .show_menu_on_left_click(false)
                    .on_menu_event(|app, event| match event.id.as_ref() {
                        "show" => {
                            if let Some(w) = app.get_webview_window("main") {
                                let _ = w.show();
                                let _ = w.set_focus();
                            }
                        }
                        "hide" => {
                            if let Some(w) = app.get_webview_window("main") {
                                let _ = w.hide();
                            }
                        }
                        "dispatch_toggle" => {
                            let ah = app.clone();
                            tauri::async_runtime::spawn(async move {
                                let disp: State<DispatchState> = ah.state();
                                if disp.inner.running.load(Ordering::SeqCst) {
                                    stop_proxy_inner(&disp.inner).await;
                                } else {
                                    let port = *disp.inner.port.lock().await;
                                    let mode = disp.inner.mode.lock().await.clone();
                                    let listener = disp.inner.listener.lock().await.clone();
                                    if start_proxy_inner(&disp.inner, port, mode, listener)
                                        .await
                                        .is_err()
                                    {
                                        *disp.inner.last_error.lock().await = Some(
                                            "toggle failed: pool empty or ports busy".to_string(),
                                        );
                                    }
                                }
                                refresh_tray_menu(&ah).await;
                            });
                        }
                        "quit" => app.exit(0),
                        _ => {}
                    })
                    .on_tray_icon_event(|tray, event| {
                        if let TrayIconEvent::Click {
                            button: MouseButton::Left,
                            button_state: MouseButtonState::Up,
                            ..
                        } = event
                        {
                            let app = tray.app_handle();
                            if let Some(w) = app.get_webview_window("main") {
                                if w.is_visible().unwrap_or(true) {
                                    let _ = w.hide();
                                } else {
                                    let _ = w.show();
                                    let _ = w.set_focus();
                                }
                            }
                        }
                    })
                    .build(app)?;
                // The menu is built from the same localized code as later
                // refreshes instead of hardcoding English labels here.
                tauri::async_runtime::block_on(refresh_tray_menu(app.handle()));
            }
            // Restore the pool before the webview asks for it and before the
            // scheduler runs, so scheduled checks survive a restart.
            let prefs = load_prefs(app.handle());
            tauri::async_runtime::block_on(load_history(app.handle()));
            {
                let disp: State<DispatchState> = app.state();
                tauri::async_runtime::block_on(load_pool(app.handle(), &disp.inner));
                tauri::async_runtime::block_on(commands::auto::load_schedule(
                    app.handle(),
                    commands::dispatch::MAIN_POOL,
                ));
            }
            tauri::async_runtime::block_on(load_pools(app.handle()));
            // The window is created hidden; an autostart launch may keep it so.
            if !start_hidden(app.handle(), &prefs) {
                if let Some(w) = app.get_webview_window("main") {
                    let _ = w.show();
                }
            }
            tauri::async_runtime::spawn(start_saved_dispatcher(app.handle().clone()));
            tauri::async_runtime::spawn(start_saved_pool_api(app.handle().clone()));
            // Scheduling and webhooks run in Rust, so hiding the window or
            // a throttled WebView does not stop scheduled checks.
            let auto_handle = app.handle().clone();
            tauri::async_runtime::spawn(async move {
                auto_scheduler_loop(auto_handle).await;
            });
            let tray_handle = app.handle().clone();
            tauri::async_runtime::spawn(async move {
                loop {
                    tokio::time::sleep(Duration::from_secs(10)).await;
                    refresh_tray_menu(&tray_handle).await;
                }
            });
            Ok(())
        })
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}

#[cfg(test)]
mod tests;
