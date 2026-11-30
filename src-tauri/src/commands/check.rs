use crate::netguard::{build_guarded_client, validate_public_url};
use crate::tls::tls_via_proxy;
use crate::*;
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tauri::ipc::Channel;
use tauri::State;
use tokio::net::TcpStream;

#[derive(Debug, Default)]
pub(crate) struct CheckState {
    pub(crate) cancel: Arc<AtomicBool>,
    /// Prevents a manual check and an auto check (or two manual checks)
    /// from running at the same time.
    pub(crate) busy: Arc<AtomicBool>,
}

pub(crate) struct BusyGuard(pub(crate) Arc<AtomicBool>);

impl Drop for BusyGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

const CHECK_BUSY: &str = "another check is running";

/// Limits shared by manual checks, scheduled checks and the UI inputs
/// (`index.html`, `readCheckSettings`).
pub(crate) const TIMEOUT_MS: (u64, u64) = (1_000, 30_000);
pub(crate) const PRECHECK_TIMEOUT_MS: (u64, u64) = (300, 10_000);
pub(crate) const MAX_CONCURRENCY: usize = 500;
pub(crate) const MAX_REPEATS: usize = 5;
/// Most sites one check requests through each proxy.
pub(crate) const MAX_SITES: usize = 8;

/// Check parameters, one definition for a manual check and a scheduled pool
/// check. Mirrors `CheckSettings` in `src/check-client.ts`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub(crate) struct CheckConfig {
    pub(crate) test_url: String,
    pub(crate) timeout_ms: u64,
    pub(crate) concurrency: usize,
    pub(crate) repeats: usize,
    pub(crate) default_proto: String,
    pub(crate) with_geo: bool,
    pub(crate) with_anonymity: bool,
    pub(crate) with_tamper: bool,
    pub(crate) with_tls: bool,
    pub(crate) precheck: bool,
    pub(crate) precheck_timeout_ms: u64,
    pub(crate) judge_mode: bool,
    pub(crate) ipapi_key: Option<String>,
    /// Sites requested through every alive proxy.
    pub(crate) sites: Vec<String>,
    /// Judge mode over HTTPS: the plain-HTTP `/judge` URL asked through every
    /// alive proxy for anonymity and integrity.
    pub(crate) judge_http_url: Option<String>,
    /// Look the exit IP up in DNS blocklists.
    pub(crate) with_dnsbl: bool,
}

impl Default for CheckConfig {
    fn default() -> Self {
        Self {
            test_url: "https://www.google.com/generate_204".to_string(),
            timeout_ms: 5000,
            concurrency: 50,
            repeats: 1,
            default_proto: "http".to_string(),
            with_geo: true,
            with_anonymity: true,
            with_tamper: true,
            with_tls: true,
            precheck: true,
            precheck_timeout_ms: 1500,
            judge_mode: false,
            ipapi_key: None,
            sites: Vec::new(),
            judge_http_url: None,
            with_dnsbl: false,
        }
    }
}

impl CheckConfig {
    pub(crate) fn sanitized(mut self) -> Self {
        self.test_url = self.test_url.trim().to_string();
        self.timeout_ms = self.timeout_ms.clamp(TIMEOUT_MS.0, TIMEOUT_MS.1);
        self.concurrency = self.concurrency.clamp(1, MAX_CONCURRENCY);
        self.repeats = self.repeats.clamp(1, MAX_REPEATS);
        self.precheck_timeout_ms = self
            .precheck_timeout_ms
            .clamp(PRECHECK_TIMEOUT_MS.0, PRECHECK_TIMEOUT_MS.1);
        self.ipapi_key = self
            .ipapi_key
            .map(|k| k.trim().to_string())
            .filter(|k| !k.is_empty());
        let mut sites: Vec<String> = Vec::new();
        for s in self.sites.iter().map(|s| s.trim()) {
            if is_http_url(s) && !sites.iter().any(|x| x == s) && sites.len() < MAX_SITES {
                sites.push(s.to_string());
            }
        }
        self.sites = sites;
        self.judge_http_url = self
            .judge_http_url
            .map(|u| u.trim().to_string())
            .filter(|u| {
                self.judge_mode
                    && u.get(..7)
                        .is_some_and(|p| p.eq_ignore_ascii_case("http://"))
                    && reqwest::Url::parse(u).is_ok_and(|url| validate_public_url(&url).is_ok())
            });
        self
    }

    pub(crate) fn timeout(&self) -> Duration {
        Duration::from_millis(self.timeout_ms)
    }

    pub(crate) fn flags(&self) -> CheckFlags {
        CheckFlags {
            geo: self.with_geo,
            anon: self.with_anonymity,
            tamper: self.with_tamper,
            tls: self.with_tls,
            precheck: self.precheck,
            precheck_timeout: Duration::from_millis(self.precheck_timeout_ms),
            judge: self.judge_mode,
            ipapi_key: self.ipapi_key.as_deref().map(Arc::from),
            sites: self.sites.iter().cloned().collect(),
            judge_http: self.judge_http_url.as_deref().map(Arc::from),
            dnsbl: self.with_dnsbl,
        }
    }
}

#[derive(Clone)]
pub(crate) struct CheckFlags {
    pub(crate) geo: bool,
    pub(crate) anon: bool,
    pub(crate) tamper: bool,
    pub(crate) tls: bool,
    pub(crate) precheck: bool,
    pub(crate) precheck_timeout: Duration,
    pub(crate) judge: bool,
    /// Optional ip-api Pro key. Used only for the separate geo lookup; the
    /// main test URL is built by the frontend. The key is visible to the
    /// checked proxy because the request originates from it; see README.
    pub(crate) ipapi_key: Option<Arc<str>>,
    pub(crate) sites: Arc<[String]>,
    pub(crate) judge_http: Option<Arc<str>>,
    pub(crate) dnsbl: bool,
}

// ================= checker =================

pub(crate) fn dead_result(raw: String, proto: String, attempts: u32, err: String) -> ProxyResult {
    ProxyResult {
        url: raw.clone(),
        proxy: raw,
        proto,
        transport_reachable: None,
        target_response_valid: None,
        target_confirmed: None,
        judge_status: JudgeStatus::NotChecked,
        legacy_alive: None,
        latency_ms: None,
        jitter_ms: None,
        success_rate: 0.0,
        attempts,
        ip: None,
        country: None,
        country_code: None,
        city: None,
        isp: None,
        org: None,
        asn: None,
        ip_type: None,
        anonymity: None,
        tamper: None,
        tls: None,
        tls_info: None,
        error: Some(err),
        skipped: Vec::new(),
        sites: Vec::new(),
        dnsbl: None,
    }
}

/// Messages on the check channel: one per finished proxy, then `done` once
/// the channel is drained (the command does not return the list again).
#[derive(Clone, Serialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub(crate) enum CheckEvent {
    Result(Box<ProxyResult>),
    /// The judge's key came over plain HTTP, sent at most once per run.
    KeyOverHttp,
    /// `/key` offered a key different from this origin's saved fingerprint.
    KeyUntrusted,
    /// No proxy was alive and the check server did not answer directly
    /// either: the run says nothing about the proxies. Sent before `Done`.
    Unreachable,
    Done,
}

/// Outcome of one deep check: `Ran(None)` = not requested or failed.
pub(crate) enum Deep<T> {
    Ran(Option<T>),
    Skipped,
}

impl<T> Deep<T> {
    /// The value, recording `name` when the stage was skipped.
    pub(crate) fn value(self, name: &str, skipped: &mut Vec<String>) -> Option<T> {
        match self {
            Deep::Ran(v) => v,
            Deep::Skipped => {
                skipped.push(name.to_string());
                None
            }
        }
    }
}

/// A deep stage, skipped (as at a concurrency limit) when the proxy's time
/// budget runs out before it ends.
async fn within<T>(
    deadline: tokio::time::Instant,
    stage: impl std::future::Future<Output = Deep<T>>,
) -> Deep<T> {
    tokio::time::timeout_at(deadline, stage)
        .await
        .unwrap_or(Deep::Skipped)
}

/// A deep stage: not run when not wanted, skipped when its concurrency
/// limit is reached (waiting would eat the proxy's budget).
async fn gated<T>(
    want: bool,
    limit: &'static std::sync::OnceLock<Semaphore>,
    stage: impl std::future::Future<Output = Option<T>>,
) -> Deep<T> {
    if !want {
        return Deep::Ran(None);
    }
    let Ok(_permit) = deep_semaphore(limit).try_acquire() else {
        return Deep::Skipped;
    };
    Deep::Ran(stage.await)
}

/// Resolves once Stop is pressed, so a long phase can be abandoned at once.
pub(crate) async fn wait_cancelled(flag: &AtomicBool) {
    while !flag.load(Ordering::Relaxed) {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[tauri::command]
pub(crate) fn cancel_check(state: State<'_, CheckState>) -> Result<(), String> {
    state.cancel.store(true, Ordering::SeqCst);
    Ok(())
}

/// `https://` targets are reached through a CONNECT tunnel (or SOCKS), which
/// hides the request from the proxy: header and content checks see nothing.
pub(crate) fn is_tls_target(url: &str) -> bool {
    url.trim()
        .get(..8)
        .is_some_and(|p| p.eq_ignore_ascii_case("https://"))
}

/// What a check URL must answer for the proxy to count as working. A known
/// address has a known answer: a captive portal, a login page or any web
/// server that answers 200 to everything is not a working proxy. A custom
/// address is taken on any 2xx.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Expect {
    AnySuccess,
    /// `/generate_204`: exactly 204.
    NoContent,
    /// A judge: its JSON answer.
    Judge,
    /// ip-api, httpbin and similar: a JSON object with one of these keys.
    JsonWith(&'static [&'static str]),
    /// api.ipify.org: the bare address.
    Address,
    /// example.com: its page.
    ExamplePage,
}

impl Expect {
    pub(crate) fn for_url(test_url: &str, judge: bool) -> Self {
        let lower = test_url.to_ascii_lowercase();
        let rest = lower.split_once("://").map_or(lower.as_str(), |(_, r)| r);
        let (host, path) = rest.split_once('/').unwrap_or((rest, ""));
        let host = host.rsplit('@').next().unwrap_or(host);
        let host = host.split(':').next().unwrap_or(host);
        let path = path
            .split(['?', '#'])
            .next()
            .unwrap_or("")
            .trim_end_matches('/');
        if path.rsplit('/').next() == Some("generate_204") {
            Self::NoContent
        } else if judge {
            Self::Judge
        } else if host == "ip-api.com" || host == "pro.ip-api.com" {
            Self::JsonWith(&["status", "query"])
        } else if host == "httpbin.org" && path == "ip" {
            Self::JsonWith(&["origin"])
        } else if host == "api.ipify.org" && path.is_empty() {
            Self::Address
        } else if host == "example.com" || host == "www.example.com" {
            Self::ExamplePage
        } else {
            Self::AnySuccess
        }
    }

    pub(crate) fn status_ok(self, status: u16) -> bool {
        match self {
            Self::NoContent => status == 204,
            _ => (200..300).contains(&status),
        }
    }

    /// Whether the body must be read and checked: a read error then fails.
    pub(crate) fn checks_body(self) -> bool {
        !matches!(self, Self::AnySuccess | Self::NoContent)
    }

    pub(crate) fn body_ok(self, body: &str) -> bool {
        let json = || serde_json::from_str::<serde_json::Value>(body).ok();
        match self {
            Self::AnySuccess | Self::NoContent => true,
            Self::Judge => judge_body_ok(body),
            Self::JsonWith(keys) => json().is_some_and(|v| keys.iter().any(|k| v.get(k).is_some())),
            Self::Address => looks_like_ip(body.trim()),
            Self::ExamplePage => body.contains("Example Domain"),
        }
    }
}

/// Classify a judge's own "busy" error (429 rate limited, 503 busy, 504
/// timeout). Delivering an error page does not prove the target works.
pub(crate) fn judge_busy(status: u16, body: &str) -> bool {
    matches!(status, 429 | 503 | 504)
        && serde_json::from_str::<serde_json::Value>(body)
            .is_ok_and(|v| v.get("error").is_some_and(|e| e.is_string()))
}

pub(crate) fn candidate_budget(timeout: Duration, repeats: usize, flags: &CheckFlags) -> Duration {
    // Main attempts: repeats × timeout. Deep stages run concurrently; the
    // slowest is TLS via an HTTPS proxy: TCP + CONNECT + handshake = 3×.
    // A local DNS lookup for socks4/socks5 adds one more timeout.
    // Without TLS, one timeout is enough for the whole deep group.
    let deep = if flags.judge {
        Duration::ZERO
    } else if flags.tls {
        timeout * 4
    } else {
        timeout
    };
    // Sites, and the judge's HTTP request, follow the main attempts.
    let sites = if flags.sites.is_empty() {
        Duration::ZERO
    } else {
        timeout
    };
    let judge_http = if flags.judge_http.is_some() {
        timeout
    } else {
        Duration::ZERO
    };
    // A check may wait for the run's second `/key` request: HTTPS, then HTTP.
    let judge_key = if flags.judge {
        timeout * 2
    } else {
        Duration::ZERO
    };
    // DNS lookups of all lists run together, four seconds at most.
    let dnsbl = if flags.dnsbl {
        Duration::from_secs(5)
    } else {
        Duration::ZERO
    };
    flags.precheck_timeout
        + timeout * (repeats as u32 + 1)
        + deep
        + sites
        + judge_http
        + judge_key
        + dnsbl
        + Duration::from_secs(5)
}

/// What every check of one run shares.
struct Run {
    test_url: String,
    timeout: Duration,
    repeats: usize,
    flags: CheckFlags,
    baseline: Arc<Baseline>,
    geo_cache: HashMap<String, GeoCacheEntry>,
    cancel: Arc<AtomicBool>,
}

async fn check_candidate(
    run: &Run,
    raw: String,
    url: String,
    proto: String,
    public_only: bool,
) -> ProxyResult {
    // The budget bounds the deep stages from inside (they are skipped when it
    // runs out), so a proxy with a confirmed target stays confirmed. The outer
    // ceiling is only a safety net for a step that ignores its own timeout.
    let budget = candidate_budget(run.timeout, run.repeats, &run.flags);
    let deadline = tokio::time::Instant::now() + budget;
    let raw_fb = raw.clone();
    let proto_fb = proto.clone();
    let url_fb = url.clone();
    let mut r = match tokio::time::timeout(
        budget + run.timeout,
        check_candidate_inner(run, raw, url, proto, deadline, public_only),
    )
    .await
    {
        Ok(r) => r,
        Err(_) => {
            let mut r = dead_result(raw_fb, proto_fb, 0, "timeout".to_string());
            r.judge_status = if run.flags.judge {
                JudgeStatus::Unavailable
            } else {
                JudgeStatus::NotConfigured
            };
            r
        }
    };
    // Unconfirmed results keep the normalized URL as well: the history keys a
    // proxy by it, so all outcomes must land on one entry.
    r.url = url_fb;
    r
}

async fn check_candidate_inner(
    run: &Run,
    raw: String,
    url: String,
    proto: String,
    deadline: tokio::time::Instant,
    public_only: bool,
) -> ProxyResult {
    let Run {
        test_url,
        timeout,
        repeats,
        flags,
        baseline,
        geo_cache,
        cancel,
    } = run;
    let (test_url, timeout, repeats) = (test_url.as_str(), *timeout, *repeats);
    let pinned_proxy = if public_only {
        let proxy_url = reqwest_proxy_url(&url)
            .ok()
            .and_then(|u| reqwest::Url::parse(&u).ok());
        let Some((host, port)) = proxy_url
            .as_ref()
            .and_then(|u| u.host_str().zip(u.port_or_known_default()))
        else {
            return dead_result(raw, proto, 0, "invalid proxy URL".into());
        };
        let host = host.trim_matches(['[', ']']).to_string();
        let resolve = crate::netguard::resolve_public_addresses(&host, port);
        match tokio::time::timeout(timeout, resolve).await {
            Ok(Ok(addrs)) => Some((host, addrs)),
            Ok(Err(e)) => return dead_result(raw, proto, 0, e),
            Err(_) => return dead_result(raw, proto, 0, "proxy DNS timeout".into()),
        }
    } else {
        None
    };
    let mut transport_reachable = None;
    // stage 1: fast tcp precheck
    if flags.precheck {
        if let Some((h, p)) = host_port_of_url(&url) {
            let connect = async {
                if let Some((_, addrs)) = &pinned_proxy {
                    TcpStream::connect(addrs.as_slice()).await
                } else {
                    TcpStream::connect((h.as_str(), p)).await
                }
            };
            let r = tokio::time::timeout(flags.precheck_timeout, connect).await;
            match r {
                Ok(Ok(_)) => transport_reachable = Some(true),
                Ok(Err(e)) => {
                    let mut out = dead_result(raw, proto, 0, io_error(&e));
                    out.transport_reachable = Some(false);
                    out.judge_status = if flags.judge {
                        JudgeStatus::NotChecked
                    } else {
                        JudgeStatus::NotConfigured
                    };
                    return out;
                }
                Err(_) => {
                    let mut out = dead_result(raw, proto, 0, "timeout".to_string());
                    out.judge_status = if flags.judge {
                        JudgeStatus::NotChecked
                    } else {
                        JudgeStatus::NotConfigured
                    };
                    return out;
                }
            }
        }
    }

    let proxy_addresses = pinned_proxy
        .as_ref()
        .map(|(host, addrs)| (host.as_str(), addrs.as_slice()));
    let client = match build_check_client(Some(&url), timeout, true, flags.judge, proxy_addresses) {
        Ok(c) => c,
        Err(e) => return dead_result(raw, proto, 0, e),
    };

    // HTTP judge: pass our direct IP so the judge can detect leaks, and a
    // nonce the judge signs. An HTTPS judge cannot see proxy headers, so it
    // gets no reason to learn our IP.
    let expect = Expect::for_url(test_url, flags.judge);
    let signed_http = expect == Expect::Judge && !is_tls_target(test_url);
    // A plaintext 204 can show reachability, but only HTTPS can authenticate
    // the Fast endpoint: its empty response has no Judge signature.
    let http_fast = flags.judge && expect == Expect::NoContent && !is_tls_target(test_url);
    let unsigned_judge_url =
        (flags.judge && !signed_http).then(|| judge_sig::judge_query(test_url, None, None));
    let unsigned_url = unsigned_judge_url.as_deref().unwrap_or(test_url);
    let direct_ip = baseline.direct_ip.as_deref().unwrap_or("");

    let mut latencies: Vec<u64> = Vec::new();
    let mut first_body: Option<String> = None;
    let mut unverified_sample = None;
    let mut last_err: Option<String> = None;
    let mut target_response_valid = None;
    let mut target_confirmed = None;
    let mut judge_status = if flags.judge {
        JudgeStatus::NotChecked
    } else {
        JudgeStatus::NotConfigured
    };
    for _ in 0..repeats {
        if cancel.load(Ordering::Relaxed) {
            last_err = Some("cancelled".to_string());
            break;
        }
        let signed_request = signed_http.then(|| {
            let nonce = judge_sig::new_nonce();
            let url = judge_sig::judge_query(test_url, Some(direct_ip), Some(&nonce));
            (nonce, url)
        });
        let request_url = signed_request
            .as_ref()
            .map_or(unsigned_url, |(_, url)| url.as_str());
        let start = Instant::now();
        match client.get(request_url).send().await {
            Ok(r) => {
                let status = r.status().as_u16();
                let ms = start.elapsed().as_millis() as u64;
                transport_reachable = Some(true);
                if flags.judge && matches!(status, 429 | 503 | 504) {
                    let body = read_body_capped(r, BODY_LIMIT_SMALL)
                        .await
                        .unwrap_or_default();
                    if judge_busy(status, &body) {
                        last_err = Some(format!("judge busy (http {status})"));
                        if latencies.is_empty() {
                            judge_status = JudgeStatus::Busy;
                        }
                    } else {
                        last_err = Some(format!("http {status}"));
                        if latencies.is_empty() {
                            target_response_valid = Some(false);
                            target_confirmed = Some(false);
                            judge_status = JudgeStatus::Unavailable;
                        }
                    }
                    continue;
                }
                if status == 407 {
                    last_err = Some("http 407".to_string());
                    if latencies.is_empty() && flags.judge {
                        judge_status = JudgeStatus::Unavailable;
                    }
                    continue;
                }
                if !(200..300).contains(&status) || !expect.status_ok(status) {
                    last_err = Some(if (200..300).contains(&status) {
                        format!("unexpected answer (http {status})")
                    } else {
                        format!("http {status}")
                    });
                    if latencies.is_empty() {
                        target_response_valid = Some(false);
                        target_confirmed = Some(false);
                        if flags.judge {
                            judge_status = JudgeStatus::Unavailable;
                        }
                    }
                    continue;
                }
                let signature = if signed_http {
                    signature_header(&r)
                } else {
                    None
                };
                let body = if expect.checks_body()
                    || (expect != Expect::NoContent && first_body.is_none())
                {
                    match read_body_capped(r, BODY_LIMIT_PAGE).await {
                        Ok(b) if expect.body_ok(&b) => Some(b),
                        Ok(_) => {
                            last_err = Some("unexpected answer".to_string());
                            if latencies.is_empty() {
                                target_response_valid = Some(false);
                                target_confirmed = Some(false);
                                if flags.judge {
                                    judge_status = JudgeStatus::Invalid;
                                }
                            }
                            continue;
                        }
                        Err(e) if expect.checks_body() => {
                            let timed_out = e == "timeout";
                            last_err = Some(e);
                            if latencies.is_empty() {
                                if !timed_out {
                                    target_response_valid = Some(false);
                                    target_confirmed = Some(false);
                                }
                                if flags.judge {
                                    judge_status = if timed_out {
                                        JudgeStatus::Unavailable
                                    } else {
                                        JudgeStatus::Invalid
                                    };
                                }
                            }
                            continue;
                        }
                        Err(_) => None,
                    }
                } else {
                    None
                };
                if let Some(body) = body {
                    if let Some((nonce, _)) = &signed_request {
                        use judge_sig::SignatureCheck;
                        let check = check_answer_signature(
                            baseline,
                            nonce,
                            direct_ip,
                            body.as_bytes(),
                            signature.as_deref(),
                        )
                        .await;
                        if check != SignatureCheck::Valid {
                            if unverified_sample.is_none() || check == SignatureCheck::Invalid {
                                unverified_sample = Some((body, check, ms));
                            }
                            continue;
                        }
                    }
                    first_body.get_or_insert(body);
                }
                target_response_valid = Some(true);
                target_confirmed = (!http_fast).then_some(true);
                if flags.judge {
                    judge_status = if signed_http {
                        JudgeStatus::Verified
                    } else if http_fast {
                        JudgeStatus::Unverified
                    } else {
                        JudgeStatus::NotChecked
                    };
                }
                latencies.push(ms);
                last_err = None;
            }
            Err(e) => {
                if !e.is_timeout() && e.is_connect() && transport_reachable != Some(true) {
                    transport_reachable = Some(false);
                }
                last_err = Some(request_error(&e));
                if latencies.is_empty()
                    && flags.judge
                    && matches!(judge_status, JudgeStatus::NotChecked)
                {
                    judge_status = JudgeStatus::Unavailable;
                }
            }
        }
    }

    let attempts = repeats as u32;
    let successes = latencies.len() as u32;
    if successes == 0 {
        let mut out = dead_result(
            raw,
            proto,
            attempts,
            last_err.unwrap_or_else(|| "failed".to_string()),
        );
        out.transport_reachable = transport_reachable;
        out.target_response_valid = target_response_valid;
        out.target_confirmed = target_confirmed;
        out.judge_status = judge_status;
        if let Some((body, check, latency)) = unverified_sample {
            let invalid = check == judge_sig::SignatureCheck::Invalid;
            out.target_response_valid = Some(true);
            out.target_confirmed = invalid.then_some(false);
            out.judge_status = if invalid {
                JudgeStatus::Invalid
            } else {
                JudgeStatus::Unverified
            };
            out.latency_ms = Some(latency);
            out.error = None;
            let proxy_sha = try_parse_judge_body(&mut out, &body);
            apply_judge_integrity(&mut out, baseline, check, proxy_sha.as_deref());
            forget_judge_answer(&mut out);
        }
        return out;
    }

    let avg = latencies.iter().sum::<u64>() / latencies.len() as u64;
    let jitter = if latencies.len() > 1 {
        Some(latencies.iter().max().unwrap() - latencies.iter().min().unwrap())
    } else {
        Some(0)
    };
    let success_rate = successes as f32 / attempts as f32;

    let mut res = ProxyResult {
        proxy: raw.clone(),
        url: url.clone(),
        proto,
        transport_reachable,
        target_response_valid,
        target_confirmed,
        judge_status,
        legacy_alive: None,
        latency_ms: Some(avg),
        jitter_ms: jitter,
        success_rate: if http_fast { 0.0 } else { success_rate },
        attempts,
        ip: None,
        country: None,
        country_code: None,
        city: None,
        isp: None,
        org: None,
        asn: None,
        ip_type: None,
        anonymity: None,
        tamper: None,
        tls: None,
        tls_info: None,
        error: None,
        skipped: Vec::new(),
        sites: Vec::new(),
        dnsbl: None,
    };

    if http_fast {
        return res;
    }
    if let Some(b) = first_body {
        if flags.judge {
            let proxy_sha = try_parse_judge_body(&mut res, &b);
            if signed_http {
                apply_judge_integrity(
                    &mut res,
                    baseline,
                    judge_sig::SignatureCheck::Valid,
                    proxy_sha.as_deref(),
                );
            } else {
                // Inside a TLS tunnel the proxy can neither add headers nor
                // change the body: "elite" would be a guess, not a result.
                res.anonymity = None;
            }
        } else {
            try_parse_test_body(&mut res, test_url, &b);
        }
    }
    // Reuse previously seen geo. When the test URL does not reveal the exit
    // IP, the frontend-provided cache (TTL-filtered) is the only way to skip
    // a geo lookup for the default generate_204 URL.
    // Keyed by the normalized URL without credentials: raw column formats
    // (`host:port:user:pass`) would put the password into the key.
    if let Some(entry) = geo_cache.get(&geo_key(&url)) {
        apply_cached_geo(&mut res, entry);
    }
    // deep stages run concurrently: worst case ~1 timeout instead of 4 in a row
    if !flags.judge && !cancel.load(Ordering::Relaxed) {
        // The pool's cache knows only the country code; that is enough.
        let need_geo = flags.geo
            && res.country.is_none()
            && res.country_code.is_none()
            && res.ip_type.is_none();
        let want_anon = flags.anon;
        let want_tamper = flags.tamper;
        let want_tls = flags.tls;
        let direct_ip = baseline.direct_ip.clone();
        let (ex_len, ex_hash) = (baseline.example_len, baseline.example_hash);
        let cert_fp = baseline.example_cert_fp.clone();
        let url_c = url.clone();
        // Stages are skipped instead of queued when their limit is reached:
        // waiting would eat the per-proxy budget and turn live proxies into
        // timeouts. A skip is reported, so an empty column is explained.
        let (geo_r, anon_r, tamper_r, tls_r) = tokio::join!(
            within(deadline, async {
                if !need_geo {
                    return Deep::Ran(None);
                }
                if geo_cooling_down().await {
                    return Deep::Skipped;
                }
                let Ok(_permit) = geo_semaphore().try_acquire() else {
                    return Deep::Skipped;
                };
                Deep::Ran(fetch_geo(&client, flags.ipapi_key.as_deref()).await)
            }),
            within(
                deadline,
                gated(
                    want_anon,
                    &ANON_SEM,
                    detect_anonymity(&client, direct_ip.as_deref())
                )
            ),
            within(
                deadline,
                gated(
                    want_tamper,
                    &TAMPER_SEM,
                    detect_tamper(&client, ex_len, ex_hash)
                )
            ),
            within(
                deadline,
                gated(want_tls, &TLS_SEM, async {
                    Some(tls_via_proxy(&url_c, timeout, cert_fp.as_deref(), public_only).await)
                })
            ),
        );
        let mut skipped = Vec::new();
        if let Some(g) = geo_r.value("geo", &mut skipped) {
            apply_ipapi(&mut res, &g);
        }
        if let Some(anon) = anon_r.value("anon", &mut skipped) {
            res.anonymity = Some(anon);
        }
        if let Some(tamper) = tamper_r.value("tamper", &mut skipped) {
            res.tamper = Some(tamper);
        }
        if let Some((v, info)) = tls_r.value("tls", &mut skipped) {
            res.tls = v;
            res.tls_info = info;
        }
        res.skipped = skipped;
    }
    if let Some(http_url) = flags.judge_http.as_deref() {
        if is_tls_target(test_url) && !cancel.load(Ordering::Relaxed) {
            res.judge_status = JudgeStatus::Unavailable;
            let nonce = judge_sig::new_nonce();
            let asked = judge_over_http(&client, http_url, &nonce, direct_ip, baseline, &mut res);
            if tokio::time::timeout_at(deadline, asked).await.is_err() {
                res.skipped.push("anon".to_string());
            }
        }
    }
    if !flags.sites.is_empty() && !cancel.load(Ordering::Relaxed) {
        match deep_semaphore(&SITES_SEM).try_acquire() {
            Ok(_permit) => {
                match tokio::time::timeout_at(deadline, probe_sites(&client, &flags.sites)).await {
                    Ok(sites) => res.sites = sites,
                    Err(_) => res.skipped.push("sites".to_string()),
                }
            }
            Err(_) => res.skipped.push("sites".to_string()),
        }
    }
    if flags.dnsbl && !cancel.load(Ordering::Relaxed) {
        if let Some(ip) = res.ip.clone() {
            match deep_semaphore(&DNSBL_SEM).try_acquire() {
                Ok(_permit) => {
                    match tokio::time::timeout_at(deadline, crate::dnsbl::check_ip(&ip)).await {
                        Ok(found) => res.dnsbl = found,
                        Err(_) => res.skipped.push("dnsbl".to_string()),
                    }
                }
                Err(_) => res.skipped.push("dnsbl".to_string()),
            }
        }
    }
    res
}

/// Request every site through the proxy at once. Any HTTP answer, even an
/// error page, shows the site is reachable through it.
pub(crate) async fn probe_sites(client: &reqwest::Client, sites: &[String]) -> Vec<SiteProbe> {
    let mut set = tokio::task::JoinSet::new();
    for (i, site) in sites.iter().cloned().enumerate() {
        let client = client.clone();
        set.spawn(async move {
            let start = Instant::now();
            let probe = match client.get(&site).send().await {
                // A 403 or 451 is the site, or the proxy, refusing: only a
                // normal answer (2xx, or a redirect) means it opens.
                Ok(r) if r.status().as_u16() < 400 => SiteProbe {
                    url: site,
                    ok: true,
                    ms: Some(start.elapsed().as_millis() as u64),
                    status: Some(r.status().as_u16()),
                    error: None,
                },
                Ok(r) => SiteProbe {
                    url: site,
                    ok: false,
                    ms: Some(start.elapsed().as_millis() as u64),
                    status: Some(r.status().as_u16()),
                    error: Some(format!("http {}", r.status().as_u16())),
                },
                Err(e) => SiteProbe {
                    url: site,
                    ok: false,
                    ms: None,
                    status: None,
                    error: Some(request_error(&e)),
                },
            };
            (i, probe)
        });
    }
    let mut out: Vec<(usize, SiteProbe)> = Vec::new();
    while let Some(Ok(v)) = set.join_next().await {
        out.push(v);
    }
    out.sort_by_key(|(i, _)| *i);
    out.into_iter().map(|(_, p)| p).collect()
}

/// The result when no candidate is usable: the only one tried as it is, or
/// both errors of the http+socks5 mode in one ("http: … / socks5: …").
fn none_worked(raw: String, mut dead: Vec<ProxyResult>) -> ProxyResult {
    if dead.len() < 2 {
        return dead
            .pop()
            .unwrap_or_else(|| dead_result(raw, "BAD".to_string(), 0, "bad format".to_string()));
    }
    let error = |r: &ProxyResult| r.error.clone().unwrap_or_default();
    let mut combined = format!("http: {} / socks5: {}", error(&dead[0]), error(&dead[1]));
    truncate_utf8(&mut combined, 120);
    let evidence = |field: fn(&ProxyResult) -> Option<bool>| {
        let values: Vec<Option<bool>> = dead.iter().map(field).collect();
        if values.contains(&Some(true)) {
            Some(true)
        } else if values.iter().all(|v| *v == Some(false)) {
            Some(false)
        } else {
            None
        }
    };
    let transport_reachable = evidence(|r| r.transport_reachable);
    let target_response_valid = evidence(|r| r.target_response_valid);
    let invalid = dead.iter().any(|r| r.judge_status == JudgeStatus::Invalid);
    let target_confirmed = if invalid {
        Some(false)
    } else {
        evidence(|r| r.target_confirmed)
    };
    let judge_status = if invalid {
        JudgeStatus::Invalid
    } else {
        [
            JudgeStatus::Unverified,
            JudgeStatus::Busy,
            JudgeStatus::Unavailable,
            JudgeStatus::NotChecked,
            JudgeStatus::NotConfigured,
            JudgeStatus::Verified,
        ]
        .into_iter()
        .find(|status| dead.iter().any(|r| r.judge_status == *status))
        .unwrap_or_default()
    };
    let first = dead.swap_remove(0);
    let mut out = dead_result(raw, "HTTP/SOCKS5".to_string(), first.attempts, combined);
    out.url = first.url;
    out.transport_reachable = transport_reachable;
    out.target_response_valid = target_response_valid;
    out.target_confirmed = target_confirmed;
    out.judge_status = judge_status;
    out
}

#[cfg(test)]
pub(crate) async fn run_checks(
    proxies: Vec<String>,
    cfg: CheckConfig,
    geo_cache: Vec<GeoCacheEntry>,
    cancel: Arc<AtomicBool>,
    on_result: Option<&Channel<CheckEvent>>,
) -> Result<Vec<ProxyResult>, String> {
    run_checks_reporting(
        proxies.into_iter().map(CheckInput::from).collect(),
        cfg,
        geo_cache,
        cancel,
        on_result,
        None,
        Arc::new(crate::judge_trust::JudgeTrustState::default()),
    )
    .await
}

/// Called with (done, total) after every finished proxy.
pub(crate) type Progress<'a> = &'a (dyn Fn(usize, usize) + Sync);

pub(crate) struct CheckInput {
    pub(crate) raw: String,
    pub(crate) public_only: bool,
}

impl From<String> for CheckInput {
    fn from(raw: String) -> Self {
        Self {
            raw,
            public_only: false,
        }
    }
}

/// [`run_checks`] that also reports progress: a scheduled check has no
/// result channel to count on.
pub(crate) async fn run_checks_reporting(
    proxies: Vec<CheckInput>,
    cfg: CheckConfig,
    geo_cache: Vec<GeoCacheEntry>,
    cancel: Arc<AtomicBool>,
    on_result: Option<&Channel<CheckEvent>>,
    on_progress: Option<Progress<'_>>,
    key_trust: Arc<crate::judge_trust::JudgeTrustState>,
) -> Result<Vec<ProxyResult>, String> {
    let cfg = cfg.sanitized();
    let flags = cfg.flags();
    let timeout = cfg.timeout();
    let (conc, repeats) = (cfg.concurrency, cfg.repeats);
    let default_proto = cfg.default_proto.as_str();
    let test_url = cfg.test_url.clone();
    if test_url.is_empty() {
        return Err("empty test url".to_string());
    }
    if !is_http_url(&test_url) {
        return Err("test url must start with http(s)://".to_string());
    }
    let test_target = reqwest::Url::parse(&test_url).map_err(|_| "bad test url".to_string())?;
    validate_public_url(&test_target)?;

    let mut jobs = Vec::new();
    let mut seen = HashSet::new();
    let mut seen_urls = HashSet::new();
    for CheckInput { raw, public_only } in proxies {
        let t = raw.trim().to_string();
        if t.is_empty() || !seen.insert(t.clone()) {
            continue;
        }
        let mut cands = normalize_candidates(&t, default_proto);
        let was_valid = !cands.is_empty();
        // `1.2.3.4:8080` and `http://1.2.3.4:8080` are the same proxy.
        cands.retain(|(url, _)| seen_urls.insert(url.clone()));
        if was_valid && cands.is_empty() {
            continue;
        }
        jobs.push((t, cands, public_only));
        if jobs.len() >= 20_000 {
            break;
        }
    }

    let geo_map: HashMap<String, GeoCacheEntry> = geo_cache
        .into_iter()
        .map(|e| (e.proxy.clone(), e))
        .collect();

    let judge_url = judge_baseline_url(flags.judge, flags.judge_http.as_deref(), &test_url);
    let baseline_phase = async {
        tokio::join!(
            tokio::time::timeout(
                Duration::from_secs(20),
                fetch_baseline(
                    flags.clone(),
                    wants_direct_ip(&flags, &test_url),
                    judge_url.as_deref().and_then(judge_ip_url),
                )
            ),
            async {
                match &judge_url {
                    Some(u) => tokio::join!(
                        fetch_direct_judge_sha(u, timeout),
                        crate::judge_trust::fetch_trusted_key(&key_trust, u, timeout, false)
                    ),
                    None => (None, judge_sig::KeyLookup::NotSigned),
                }
            }
        )
    };
    // The baseline can take up to 20 s; Stop must not wait for it.
    let (baseline_res, (judge_sha, judge_key)) = tokio::select! {
        r = baseline_phase => r,
        _ = wait_cancelled(&cancel) => return Ok(Vec::new()),
    };
    let mut baseline_inner = baseline_res.unwrap_or_default();
    baseline_inner.judge_content_sha = judge_sha;
    baseline_inner.judge_key = judge_key;
    baseline_inner.judge_key_source = judge_url.map(|u| (u, timeout));
    baseline_inner.judge_key_trust = Some(key_trust);
    let baseline = Arc::new(baseline_inner);
    let warned_key_over_http = judge_sig::key_over_http(&baseline.judge_key);
    if warned_key_over_http {
        if let Some(ch) = on_result {
            let _ = ch.send(CheckEvent::KeyOverHttp);
        }
    }
    let warned_key_untrusted =
        crate::judge_trust::JudgeTrustState::is_untrusted(&baseline.judge_key);
    if warned_key_untrusted {
        if let Some(ch) = on_result {
            let _ = ch.send(CheckEvent::KeyUntrusted);
        } else {
            return Err(
                "Judge signing key is untrusted; confirm the key before checking the pool".into(),
            );
        }
    }
    if on_result.is_none()
        && baseline.judge_key_source.is_some()
        && !matches!(baseline.judge_key, judge_sig::KeyLookup::Key(_))
    {
        return Err("Judge did not provide a usable signing key; the pool was not changed".into());
    }

    let run = Arc::new(Run {
        test_url: test_url.clone(),
        timeout,
        repeats,
        flags: flags.clone(),
        baseline: baseline.clone(),
        geo_cache: geo_map,
        cancel: cancel.clone(),
    });
    let sem = Arc::new(Semaphore::new(conc));
    let mut set = tokio::task::JoinSet::new();
    let mut task_raw: HashMap<tokio::task::Id, String> = HashMap::new();
    let total = jobs.len();

    for (raw, cands, public_only) in jobs {
        if cands.is_empty() {
            let raw_key = raw.clone();
            let r = dead_result(raw, "BAD".to_string(), 0, "bad format".to_string());
            let handle = set.spawn(async move { r });
            task_raw.insert(handle.id(), raw_key);
            continue;
        }
        let sem_c = sem.clone();
        let run = run.clone();
        let raw_key = raw.clone();
        let handle = set.spawn(async move {
            let _p = sem_c.acquire_owned().await.unwrap();
            // The http+socks5 mode gives two candidates: the first with a
            // confirmed target and no authentication failure is the result.
            let mut dead = Vec::new();
            for (url, proto) in &cands {
                if !dead.is_empty() && run.cancel.load(Ordering::Relaxed) {
                    break;
                }
                let r = check_candidate(&run, raw.clone(), url.clone(), proto.clone(), public_only)
                    .await;
                if r.target_usable() {
                    return r;
                }
                dead.push(r);
            }
            none_worked(raw, dead)
        });
        task_raw.insert(handle.id(), raw_key);
    }

    let mut out = Vec::new();
    // Stop must abort in-flight requests at once instead of waiting for them
    // to time out. One wait for it serves the whole loop and is polled first:
    // a fresh 50 ms timer per pass fired only when no task finished for 50 ms,
    // so in a fast run of hundreds of threads Stop went unnoticed while queued
    // tasks kept checking.
    let stopped = wait_cancelled(&cancel);
    tokio::pin!(stopped);
    loop {
        tokio::select! {
            biased;
            _ = &mut stopped => {
                set.abort_all();
                break;
            }
            maybe = set.join_next_with_id() => {
                let r = match maybe {
                    Some(Ok((id, v))) => {
                        task_raw.remove(&id);
                        v
                    }
                    Some(Err(e)) => {
                        let raw = task_raw.remove(&e.id()).unwrap_or_else(|| "?".to_string());
                        if e.is_cancelled() {
                            continue;
                        }
                        dead_result(raw, "?".to_string(), 0, short_error(&e.to_string()))
                    }
                    None => break,
                };
                if let Some(ch) = on_result {
                    let _ = ch.send(CheckEvent::Result(Box::new(r.clone())));
                }
                out.push(r);
                if let Some(report) = on_progress {
                    report(out.len(), total);
                }
            }
        }
    }
    if cancel.load(Ordering::Relaxed) {
        set.abort_all();
    }
    // The run's second `/key` request may have come back over plain HTTP.
    let late_key_over_http = baseline
        .judge_key_retry
        .get()
        .is_some_and(judge_sig::key_over_http);
    if late_key_over_http && !warned_key_over_http {
        if let Some(ch) = on_result {
            let _ = ch.send(CheckEvent::KeyOverHttp);
        }
    }
    let late_key_untrusted = baseline
        .judge_key_retry
        .get()
        .is_some_and(crate::judge_trust::JudgeTrustState::is_untrusted);
    if late_key_untrusted && !warned_key_untrusted {
        if let Some(ch) = on_result {
            let _ = ch.send(CheckEvent::KeyUntrusted);
        } else {
            return Err(
                "Judge signing key is untrusted; confirm the key before checking the pool".into(),
            );
        }
    }
    if on_result.is_none()
        && baseline
            .judge_key_retry
            .get()
            .is_some_and(|key| !matches!(key, judge_sig::KeyLookup::Key(_)))
    {
        return Err("Judge did not provide a usable signing key; the pool was not changed".into());
    }
    out.sort_by(|a, b| {
        b.target_usable().cmp(&a.target_usable()).then(
            a.latency_ms
                .unwrap_or(u64::MAX)
                .cmp(&b.latency_ms.unwrap_or(u64::MAX)),
        )
    });
    Ok(out)
}

#[tauri::command]
pub(crate) async fn check_proxies(
    app: tauri::AppHandle,
    proxies: Vec<String>,
    config: CheckConfig,
    geo_cache: Option<Vec<GeoCacheEntry>>,
    state: State<'_, CheckState>,
    on_result: Channel<CheckEvent>,
) -> Result<(), String> {
    let busy = state.busy.clone();
    if busy.swap(true, Ordering::SeqCst) {
        return Err(CHECK_BUSY.to_string());
    }
    let _guard = BusyGuard(busy);
    state.cancel.store(false, Ordering::SeqCst);
    let probe = config.clone().sanitized();

    let results = run_checks_reporting(
        proxies.into_iter().map(CheckInput::from).collect(),
        config,
        geo_cache.unwrap_or_default(),
        state.cancel.clone(),
        Some(&on_result),
        None,
        app.state::<Arc<crate::judge_trust::JudgeTrustState>>()
            .inner()
            .clone(),
    )
    .await?;
    // Every proxy dead is more often this machine being offline, or the check
    // server being down, than the whole list dying. Then the results are not
    // history: they would mark every proxy down in Uptime.
    let stopped = state.cancel.load(Ordering::SeqCst);
    if !stopped
        && !results.is_empty()
        && !results.iter().any(|r| r.target_usable())
        && !direct_reachable(&probe.test_url, probe.timeout(), probe.judge_mode).await
    {
        let _ = on_result.send(CheckEvent::Unreachable);
    } else {
        // Recorded before `Done`, so the UI reads the updated history.
        crate::commands::history::record_results(&app, &results).await;
    }
    // The channel carries the authoritative result list; `Done` tells the UI
    // that it is drained. Returning the Vec as well duplicated the whole
    // payload over IPC.
    let _ = on_result.send(CheckEvent::Done);
    Ok(())
}

#[tauri::command]
pub(crate) fn check_busy(state: State<'_, CheckState>) -> bool {
    state.busy.load(Ordering::SeqCst)
}

/// Whether the check server gives its expected answer without a proxy.
/// Tells "every proxy is dead" apart from "this machine or target is offline".
pub(crate) async fn direct_reachable(test_url: &str, timeout: Duration, judge: bool) -> bool {
    let Ok(url) = reqwest::Url::parse(test_url.trim()) else {
        return false;
    };
    let Ok(client) = build_guarded_client(&url, timeout).await else {
        return false;
    };
    direct_reachable_with_client(&client, url, judge).await
}

async fn direct_reachable_with_client(
    client: &reqwest::Client,
    url: reqwest::Url,
    judge: bool,
) -> bool {
    let expect = Expect::for_url(url.as_str(), judge);
    let Ok(r) = client.get(url).send().await else {
        return false;
    };
    if !expect.status_ok(r.status().as_u16()) {
        return false;
    }
    if !expect.checks_body() {
        return true;
    }
    read_body_capped(r, BODY_LIMIT_PAGE)
        .await
        .is_ok_and(|body| expect.body_ok(&body))
}

#[tauri::command]
pub(crate) async fn check_direct(test_url: String, timeout_ms: u64) -> Result<u64, String> {
    let test_url = test_url.trim().to_string();
    if !is_http_url(&test_url) {
        return Err("test url must start with http(s)://".to_string());
    }
    let url = reqwest::Url::parse(&test_url).map_err(|_| "bad test url".to_string())?;
    let timeout = Duration::from_millis(timeout_ms.clamp(TIMEOUT_MS.0, TIMEOUT_MS.1));
    let client = build_guarded_client(&url, timeout).await?;
    let start = Instant::now();
    let r = client
        .get(url)
        .send()
        .await
        .map_err(|e| request_error(&e))?;
    if !r.status().is_success() {
        return Err(format!("http {}", r.status().as_u16()));
    }
    Ok(start.elapsed().as_millis() as u64)
}

#[cfg(test)]
mod hostile_proxy_tests {
    use super::*;
    use crate::baseline::Baseline;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const HASH: &str = "1a0525d8797ca470e7b4a7c47622a89b011760f9db2d587ce7a5e06e99c1bcb9";
    const FULL_JUDGE: &str = concat!(
        r#"{"ip":"198.51.100.8","headers":{},"xff_chain":[],"anonymity":"elite","#,
        r#""geo":{"ip":"198.51.100.8","aso":"Forged","asn":64500},"#,
        r#""ip_type":"residential","content_version":1,"#,
        r#""content_sha256":"1a0525d8797ca470e7b4a7c47622a89b011760f9db2d587ce7a5e06e99c1bcb9"}"#
    );

    async fn mock(
        status: &'static str,
        body: &'static str,
    ) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            let mut buf = [0u8; 1024];
            loop {
                let n = stream.read(&mut buf).await.unwrap();
                if n == 0 {
                    return;
                }
                request.extend_from_slice(&buf[..n]);
                if request.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            let answer = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(answer.as_bytes()).await.unwrap();
        });
        (addr, server)
    }

    async fn through_mock(status: &'static str, body: &'static str, cached: bool) -> ProxyResult {
        through_mock_with_key(status, body, cached, judge_sig::KeyLookup::NotSigned).await
    }

    async fn through_mock_with_key(
        status: &'static str,
        body: &'static str,
        cached: bool,
        key: judge_sig::KeyLookup,
    ) -> ProxyResult {
        let (addr, server) = mock(status, body).await;
        let cfg = CheckConfig {
            test_url: "http://judge.invalid/judge".to_string(),
            timeout_ms: 2000,
            precheck: false,
            with_geo: false,
            with_anonymity: false,
            with_tamper: false,
            with_tls: false,
            judge_mode: true,
            ..CheckConfig::default()
        }
        .sanitized();
        let url = format!("http://{addr}");
        let mut geo_cache = HashMap::new();
        if cached {
            geo_cache.insert(
                geo_key(&url),
                GeoCacheEntry {
                    proxy: url.clone(),
                    ip: Some("198.51.100.8".to_string()),
                    country: Some("Cacheland".to_string()),
                    country_code: Some("CL".to_string()),
                    city: Some("Cached City".to_string()),
                    isp: None,
                    org: None,
                    asn: None,
                    ip_type: Some("datacenter".to_string()),
                },
            );
        }
        let run = Run {
            test_url: cfg.test_url.clone(),
            timeout: cfg.timeout(),
            repeats: cfg.repeats,
            flags: cfg.flags(),
            baseline: Arc::new(Baseline {
                direct_ip: Some("203.0.113.7".to_string()),
                judge_content_sha: Some(HASH.to_string()),
                judge_key: key,
                ..Baseline::default()
            }),
            geo_cache,
            cancel: Arc::new(AtomicBool::new(false)),
        };
        let result = check_candidate(&run, addr.to_string(), url, "HTTP".to_string(), false).await;
        server.await.unwrap();
        result
    }

    #[tokio::test]
    async fn busy_and_partial_judge_answers_are_not_successful() {
        let busy = through_mock("503 Service Unavailable", r#"{"error":"busy"}"#, false).await;
        assert!(!busy.target_usable());
        assert_eq!(busy.transport_reachable, Some(true));
        assert_eq!(busy.target_response_valid, None);
        assert_eq!(busy.target_confirmed, None);
        assert_eq!(busy.judge_status, JudgeStatus::Busy);
        assert_eq!(busy.latency_ms, None);
        assert_eq!(busy.error.as_deref(), Some("judge busy (http 503)"));

        let partial = through_mock("200 OK", r#"{"ip":"198.51.100.8"}"#, false).await;
        assert!(!partial.target_usable());
        assert_eq!(partial.transport_reachable, Some(true));
        assert_eq!(partial.target_response_valid, Some(false));
        assert_eq!(partial.target_confirmed, Some(false));
        assert_eq!(partial.judge_status, JudgeStatus::Invalid);
        assert_eq!(partial.latency_ms, None);
        assert_eq!(partial.error.as_deref(), Some("unexpected answer"));
    }

    #[tokio::test]
    async fn unsigned_judge_fields_and_cached_geo_are_not_trusted() {
        let result = through_mock("200 OK", FULL_JUDGE, true).await;
        assert!(!result.target_usable());
        assert!(!result.compatibility_alive());
        assert_eq!(result.transport_reachable, Some(true));
        assert_eq!(result.target_response_valid, Some(true));
        assert_eq!(result.target_confirmed, None);
        assert_eq!(result.judge_status, JudgeStatus::Unverified);
        assert!(result.latency_ms.is_some());
        assert_eq!(result.tamper.as_deref(), Some("unverified"));
        assert_eq!(result.ip, None);
        assert_eq!(result.anonymity, None);
        assert_eq!(result.ip_type, None);
        assert_eq!(result.country, None);
        assert_eq!(result.country_code, None);
        assert_eq!(result.city, None);
        assert_eq!(result.asn, None);
        assert_eq!(result.org, None);
    }

    #[tokio::test]
    async fn a_changed_judge_key_is_not_a_confirmed_proxy_failure() {
        let result =
            through_mock_with_key("200 OK", FULL_JUDGE, true, judge_sig::KeyLookup::Untrusted)
                .await;
        assert_eq!(result.judge_status, JudgeStatus::Unverified);
        assert_eq!(result.target_confirmed, None);
        assert_eq!(result.success_rate, 0.0);
        assert_eq!(result.ip, None);
        assert!(!result.confirmed_failure());
    }

    #[tokio::test]
    async fn invalid_signature_is_a_negative_target_result() {
        let key = judge_sig::JudgeKey {
            id: "test".to_string(),
            public: vec![7; 32],
            over_tls: false,
        };
        let result =
            through_mock_with_key("200 OK", FULL_JUDGE, true, judge_sig::KeyLookup::Key(key)).await;
        assert_eq!(result.transport_reachable, Some(true));
        assert_eq!(result.target_response_valid, Some(true));
        assert_eq!(result.target_confirmed, Some(false));
        assert_eq!(result.judge_status, JudgeStatus::Invalid);
        assert!(!result.compatibility_alive());
        assert_eq!(result.tamper.as_deref(), Some("modified"));
        assert_eq!(result.ip, None);
        assert_eq!(result.country, None);
        assert_eq!(result.anonymity, None);
    }

    async fn optional_http_result(
        status: &'static str,
        body: &'static str,
        key: judge_sig::KeyLookup,
    ) -> ProxyResult {
        let (addr, server) = mock(status, body).await;
        let client = crate::http::build_client_no_redirects(Duration::from_secs(2)).unwrap();
        let baseline = Baseline {
            direct_ip: Some("203.0.113.7".to_string()),
            judge_content_sha: Some(HASH.to_string()),
            judge_key: key,
            ..Baseline::default()
        };
        let mut result = dead_result("http://1.2.3.4:80".into(), "HTTP".into(), 1, String::new());
        result.transport_reachable = Some(true);
        result.target_response_valid = Some(true);
        result.target_confirmed = Some(true);
        judge_over_http(
            &client,
            &format!("http://{addr}/judge"),
            "0123456789abcdef01234567",
            "203.0.113.7",
            &baseline,
            &mut result,
        )
        .await;
        server.await.unwrap();
        result
    }

    #[tokio::test]
    async fn optional_http_preserves_https_evidence_unless_authentication_fails() {
        for (status, body, expected) in [
            (
                "503 Service Unavailable",
                r#"{"error":"busy"}"#,
                JudgeStatus::Busy,
            ),
            ("500 Internal Server Error", "no", JudgeStatus::Unavailable),
            ("200 OK", FULL_JUDGE, JudgeStatus::Unverified),
        ] {
            let result = optional_http_result(status, body, judge_sig::KeyLookup::NotSigned).await;
            assert_eq!(result.judge_status, expected);
            assert_eq!(result.target_confirmed, Some(true));
            assert_eq!(result.target_response_valid, Some(true));
            assert!(result.target_usable());
        }

        let key = judge_sig::JudgeKey {
            id: "test".to_string(),
            public: vec![7; 32],
            over_tls: false,
        };
        let invalid =
            optional_http_result("200 OK", FULL_JUDGE, judge_sig::KeyLookup::Key(key)).await;
        assert_eq!(invalid.judge_status, JudgeStatus::Invalid);
        assert_eq!(invalid.target_confirmed, Some(false));
        assert_eq!(invalid.target_response_valid, Some(true));
        assert!(!invalid.target_usable());

        let malformed = optional_http_result(
            "200 OK",
            r#"{"ip":"198.51.100.8"}"#,
            judge_sig::KeyLookup::NotSigned,
        )
        .await;
        assert_eq!(malformed.judge_status, JudgeStatus::Invalid);
        assert_eq!(malformed.target_confirmed, Some(false));
        assert_eq!(malformed.target_response_valid, Some(false));
        assert!(!malformed.target_usable());
    }

    #[tokio::test]
    async fn direct_probe_requires_the_expected_judge_body() {
        for (body, expected) in [
            ("<html>Please log in</html>", false),
            (r#"{"ip":"198.51.100.8"}"#, false),
            (FULL_JUDGE, true),
        ] {
            let (addr, server) = mock("200 OK", body).await;
            let url = reqwest::Url::parse(&format!("http://{addr}/judge")).unwrap();
            let client = crate::http::build_client_no_redirects(Duration::from_secs(2)).unwrap();
            let reachable = direct_reachable_with_client(&client, url, true).await;
            server.await.unwrap();
            assert_eq!(reachable, expected, "{body}");
        }
    }

    #[tokio::test]
    async fn judge_timeout_leaves_target_unknown() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((stream, _)) = listener.accept().await {
                held.push(stream);
            }
        });
        let cfg = CheckConfig {
            test_url: "http://judge.invalid/judge".to_string(),
            timeout_ms: 1000,
            repeats: 1,
            precheck: false,
            with_geo: false,
            with_anonymity: false,
            with_tamper: false,
            with_tls: false,
            judge_mode: true,
            ..CheckConfig::default()
        }
        .sanitized();
        let run = Run {
            test_url: cfg.test_url.clone(),
            timeout: cfg.timeout(),
            repeats: cfg.repeats,
            flags: cfg.flags(),
            baseline: Arc::new(Baseline::default()),
            geo_cache: HashMap::new(),
            cancel: Arc::new(AtomicBool::new(false)),
        };
        let result = check_candidate(
            &run,
            addr.to_string(),
            format!("http://{addr}"),
            "HTTP".to_string(),
            false,
        )
        .await;
        server.abort();
        assert_eq!(result.error.as_deref(), Some("timeout"));
        assert_eq!(result.transport_reachable, None);
        assert_eq!(result.target_response_valid, None);
        assert_eq!(result.target_confirmed, None);
        assert_eq!(result.judge_status, JudgeStatus::Unavailable);
        assert!(!result.confirmed_failure());
        assert!(!result.compatibility_alive());
    }

    #[tokio::test]
    async fn private_direct_requests_are_blocked() {
        let (addr, server) = mock("200 OK", FULL_JUDGE).await;
        let url = format!("http://{addr}/judge");
        assert!(!direct_reachable(&url, Duration::from_secs(2), true).await);
        assert_eq!(
            check_direct(url, 1000).await.unwrap_err(),
            "private address"
        );
        server.abort();
    }
}
