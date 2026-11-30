//! Persistent trust in Judge signing keys. TLS authenticates a connection;
//! a pinned Ed25519 fingerprint also detects a changed key on later runs.

use crate::commands::dispatch::write_private_file;
use crate::judge_sig::{self, JudgeKey, KeyLookup};
use crate::netguard::validate_public_url;
use ring::digest::{digest, SHA256};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;
use tauri::{AppHandle, Manager, State};

const TRUST_FILE: &str = "judge-keys.json";
const TRUST_FILE_MAX: u64 = 64 * 1024;
const MAX_PINS: usize = 128;

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct TrustFile {
    version: u32,
    pins: BTreeMap<String, String>,
}

#[derive(Default)]
struct TrustInner {
    pins: BTreeMap<String, String>,
    storage_error: Option<String>,
}

/// One managed store is shared by manual checks and the scheduler. The path is
/// absent only in isolated checker tests; those still enforce trust within a run.
pub(crate) struct JudgeTrustState {
    path: Option<PathBuf>,
    inner: Mutex<TrustInner>,
}

impl Default for JudgeTrustState {
    fn default() -> Self {
        Self {
            path: None,
            inner: Mutex::new(TrustInner::default()),
        }
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

/// Canonical scheme/host/effective-port identity; paths and key ids are not
/// identities. Url also canonicalizes case and IPv6 brackets for us.
pub(crate) fn judge_origin(url: &str) -> Result<String, String> {
    let parsed = reqwest::Url::parse(url.trim()).map_err(|_| "invalid Judge URL".to_string())?;
    if !matches!(parsed.scheme(), "http" | "https")
        || parsed.host_str().is_none()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
    {
        return Err("invalid Judge origin".to_string());
    }
    validate_public_url(&parsed)?;
    Ok(parsed.origin().ascii_serialization())
}

fn delivered_origin(judge_url: &str, over_tls: bool) -> Result<String, String> {
    let origin = judge_origin(judge_url)?;
    if let Some(authority) = origin.strip_prefix("http://").filter(|_| over_tls) {
        judge_origin(&format!("https://{authority}"))
    } else {
        Ok(origin)
    }
}

pub(crate) fn key_fingerprint(key: &JudgeKey) -> String {
    digest(&SHA256, &key.public)
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn normalize_fingerprint(value: &str) -> Result<String, String> {
    let compact: String = value
        .chars()
        .filter(|c| !c.is_whitespace() && *c != ':' && *c != '-')
        .collect();
    if compact.len() != 64 || !compact.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("fingerprint must be the key's 64-character SHA-256 hex digest".to_string());
    }
    Ok(compact.to_ascii_lowercase())
}

fn read_file(path: &Path) -> Result<BTreeMap<String, String>, String> {
    let metadata = match std::fs::metadata(path) {
        Ok(metadata) => metadata,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Err(e) => return Err(e.to_string()),
    };
    if metadata.len() > TRUST_FILE_MAX {
        return Err("Judge key store is too large".to_string());
    }
    let bytes = std::fs::read(path).map_err(|e| e.to_string())?;
    let saved: TrustFile = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
    if saved.version != 1 || saved.pins.len() > MAX_PINS {
        return Err("unsupported Judge key store".to_string());
    }
    for (origin, fingerprint) in &saved.pins {
        if judge_origin(origin).as_deref() != Ok(origin)
            || normalize_fingerprint(fingerprint).as_ref() != Ok(fingerprint)
        {
            return Err("invalid entry in Judge key store".to_string());
        }
    }
    Ok(saved.pins)
}

impl JudgeTrustState {
    pub(crate) fn requires_https(&self, judge_url: &str) -> bool {
        delivered_origin(judge_url, true)
            .is_ok_and(|origin| lock(&self.inner).pins.contains_key(&origin))
    }

    pub(crate) fn load(app: &AppHandle) -> Self {
        let path = match app.path().app_data_dir() {
            Ok(dir) => dir.join(TRUST_FILE),
            Err(error) => {
                return Self {
                    path: None,
                    inner: Mutex::new(TrustInner {
                        pins: BTreeMap::new(),
                        storage_error: Some(error.to_string()),
                    }),
                }
            }
        };
        Self::load_path(path)
    }

    pub(crate) fn load_path(path: PathBuf) -> Self {
        match read_file(&path) {
            Ok(pins) => Self {
                path: Some(path),
                inner: Mutex::new(TrustInner {
                    pins,
                    storage_error: None,
                }),
            },
            Err(error) => Self {
                path: Some(path),
                inner: Mutex::new(TrustInner {
                    pins: BTreeMap::new(),
                    storage_error: Some(error),
                }),
            },
        }
    }

    fn write(&self, pins: &BTreeMap<String, String>) -> Result<(), String> {
        let Some(path) = &self.path else {
            return Ok(());
        };
        let json = serde_json::to_vec_pretty(&TrustFile {
            version: 1,
            pins: pins.clone(),
        })
        .map_err(|e| e.to_string())?;
        write_private_file(path, &json).map_err(|e| e.to_string())
    }

    fn set_pin(
        &self,
        origin: &str,
        fingerprint: String,
        rotate_from: Option<&str>,
    ) -> Result<String, String> {
        let origin = judge_origin(origin)?;
        let tls_origin = delivered_origin(&origin, true)?;
        let mut inner = lock(&self.inner);
        if let Some(error) = &inner.storage_error {
            return Err(format!("Judge key store unavailable: {error}"));
        }
        if origin != tls_origin && inner.pins.contains_key(&tls_origin) {
            return Err("this Judge already has an HTTPS signing key pin".into());
        }
        let mut updated = inner.pins.clone();
        if let Some(previous_origin) = rotate_from {
            if updated
                .remove(previous_origin)
                .is_none_or(|previous| previous == fingerprint)
            {
                return Err("no changed key is pinned for this Judge origin".to_string());
            }
        }
        updated.insert(origin.clone(), fingerprint);
        if updated.len() > MAX_PINS {
            return Err("Judge key pin limit reached".to_string());
        }
        self.write(&updated)?;
        inner.pins = updated;
        Ok(origin)
    }

    /// A first valid key is pinned before it can authenticate an answer. Any
    /// different later key is explicitly untrusted, including key retries.
    pub(crate) fn authorize(&self, judge_url: &str, lookup: KeyLookup) -> KeyLookup {
        let KeyLookup::Key(key) = &lookup else {
            return lookup;
        };
        let Ok(origin) = delivered_origin(judge_url, key.over_tls) else {
            return KeyLookup::Untrusted;
        };
        let Ok(tls_origin) = delivered_origin(judge_url, true) else {
            return KeyLookup::Untrusted;
        };
        let Ok(configured_origin) = judge_origin(judge_url) else {
            return KeyLookup::Untrusted;
        };
        let fingerprint = key_fingerprint(key);
        let mut inner = lock(&self.inner);
        if inner.storage_error.is_some()
            || (!key.over_tls
                && (configured_origin.starts_with("https://")
                    || inner.pins.contains_key(&tls_origin)))
        {
            return KeyLookup::Untrusted;
        }
        match inner.pins.get(&origin) {
            Some(expected) if expected == &fingerprint => lookup,
            Some(_) => KeyLookup::Untrusted,
            None => {
                if inner
                    .pins
                    .get(&configured_origin)
                    .is_some_and(|pin| pin != &fingerprint)
                {
                    return KeyLookup::Untrusted;
                }
                let mut updated = inner.pins.clone();
                if key.over_tls {
                    updated.remove(&configured_origin);
                }
                updated.insert(origin, fingerprint);
                if updated.len() > MAX_PINS || self.write(&updated).is_err() {
                    return KeyLookup::Untrusted;
                }
                inner.pins = updated;
                lookup
            }
        }
    }

    pub(crate) fn inspect(&self, judge_url: &str, key: &JudgeKey) -> Result<JudgeKeyInfo, String> {
        let origin = delivered_origin(judge_url, key.over_tls)?;
        let tls_origin = delivered_origin(judge_url, true)?;
        let fingerprint = key_fingerprint(key);
        let inner = lock(&self.inner);
        if !key.over_tls && inner.pins.contains_key(&tls_origin) {
            return Err("this Judge already has an HTTPS signing key pin".into());
        }
        let configured_origin = judge_origin(judge_url)?;
        let pinned_fingerprint = inner
            .pins
            .get(&origin)
            .or_else(|| inner.pins.get(&configured_origin))
            .cloned();
        Ok(JudgeKeyInfo {
            origin,
            key_id: key.id.clone(),
            trusted: pinned_fingerprint.as_deref() == Some(fingerprint.as_str()),
            pinned_fingerprint,
            fingerprint,
            over_tls: key.over_tls,
            storage_error: inner.storage_error.clone(),
        })
    }

    pub(crate) fn is_untrusted(lookup: &KeyLookup) -> bool {
        matches!(lookup, KeyLookup::Untrusted)
    }

    pub(crate) fn pre_pin(&self, judge_url: &str, fingerprint: &str) -> Result<String, String> {
        self.set_pin(judge_url, normalize_fingerprint(fingerprint)?, None)
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct JudgeKeyInfo {
    pub(crate) origin: String,
    /// Informational only: this response header/body value is not an identity.
    pub(crate) key_id: String,
    pub(crate) fingerprint: String,
    pub(crate) pinned_fingerprint: Option<String>,
    pub(crate) trusted: bool,
    pub(crate) over_tls: bool,
    pub(crate) storage_error: Option<String>,
}

/// Fetch and authorize a key for a checking run. Redirects and private/local
/// targets remain blocked by the underlying guarded lookup.
pub(crate) async fn fetch_trusted_key(
    trust: &JudgeTrustState,
    judge_url: &str,
    timeout: Duration,
    https_only: bool,
) -> KeyLookup {
    let lookup = judge_sig::fetch_key(
        judge_url,
        timeout,
        https_only || trust.requires_https(judge_url),
    )
    .await;
    if matches!(lookup, KeyLookup::NotSigned | KeyLookup::NotSignedOverHttp)
        && trust.requires_https(judge_url)
    {
        return KeyLookup::Untrusted;
    }
    trust.authorize(judge_url, lookup)
}

#[tauri::command]
pub(crate) async fn inspect_judge_key(
    judge_url: String,
    state: State<'_, std::sync::Arc<JudgeTrustState>>,
) -> Result<JudgeKeyInfo, String> {
    judge_origin(&judge_url)?;
    let key = judge_sig::fetch_key(
        &judge_url,
        Duration::from_secs(8),
        state.requires_https(&judge_url),
    )
    .await;
    match key {
        KeyLookup::Key(key) => state.inspect(&judge_url, &key),
        KeyLookup::NotSigned | KeyLookup::NotSignedOverHttp => {
            Err("this Judge does not provide a signing key".to_string())
        }
        KeyLookup::Untrusted | KeyLookup::Unavailable => {
            Err("Judge signing key is unavailable".to_string())
        }
    }
}

/// Pre-pin an expected fingerprint without making a network request. An
/// existing pin is changed only by this explicit user-invoked command.
#[tauri::command]
pub(crate) fn pin_judge_key(
    judge_url: String,
    fingerprint: String,
    state: State<'_, std::sync::Arc<JudgeTrustState>>,
) -> Result<String, String> {
    state.pre_pin(&judge_url, &fingerprint)
}

/// Approve only the key just observed by the user, not whichever key a later
/// request might return. The UI shows both old and new fingerprints first.
#[tauri::command]
pub(crate) async fn rotate_judge_key(
    judge_url: String,
    fingerprint: String,
    state: State<'_, std::sync::Arc<JudgeTrustState>>,
) -> Result<JudgeKeyInfo, String> {
    let fingerprint = normalize_fingerprint(&fingerprint)?;
    judge_origin(&judge_url)?;
    let key = match judge_sig::fetch_key(
        &judge_url,
        Duration::from_secs(8),
        state.requires_https(&judge_url),
    )
    .await
    {
        KeyLookup::Key(key) => key,
        _ => return Err("Judge signing key is unavailable".to_string()),
    };
    let info = state.inspect(&judge_url, &key)?;
    if info.fingerprint != fingerprint || info.pinned_fingerprint.is_none() {
        return Err("the fetched key no longer matches the approved rotation".to_string());
    }
    let configured = judge_origin(&judge_url)?;
    let rotating_origin = if lock(&state.inner).pins.contains_key(&info.origin) {
        &info.origin
    } else {
        &configured
    };
    state.set_pin(&info.origin, fingerprint, Some(rotating_origin))?;
    state.inspect(&judge_url, &key)
}
