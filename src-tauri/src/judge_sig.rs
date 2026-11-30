//! Signed answers from ProxPulse Judge. Over plain HTTP the checked proxy
//! sees the judge request (the anonymity test needs that) and could rewrite
//! the answer; the judge signs the body together with our nonce and
//! direct IP, so a rewritten or replayed answer is caught here.

use crate::http::{read_body_capped, BODY_LIMIT_SMALL};
use crate::netguard::build_guarded_client;
use base64::Engine;
use ring::rand::SecureRandom;
use ring::signature::{UnparsedPublicKey, ED25519};
use std::time::Duration;

/// Prefix of the signed message; matches the judge's `SIGNATURE_CONTEXT`.
const SIGNATURE_CONTEXT: &[u8] = b"proxpulse-judge-v1\n";
pub(crate) const SIGNATURE_HEADER: &str = "x-judge-signature";

#[derive(Debug, Clone, PartialEq)]
pub(crate) struct JudgeKey {
    pub(crate) id: String,
    pub(crate) public: Vec<u8>,
    /// Delivered over HTTPS, so TLS vouches for it.
    pub(crate) over_tls: bool,
}

/// What a direct `/key` request found.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum KeyLookup {
    /// The judge signs with this key.
    Key(JudgeKey),
    /// A clear answer that there is no key: an older or third-party judge.
    NotSigned,
    /// The same answer over plain HTTP. Anyone on the direct path could have
    /// given it to switch signatures off, so the user is told, as for a key
    /// that came over HTTP.
    NotSignedOverHttp,
    /// No clear answer (network error, 429, 5xx): the judge may well sign.
    Unavailable,
    /// A fetched key does not match this origin's persistent trust pin.
    Untrusted,
}

/// What the signature says about a judge answer.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) enum SignatureCheck {
    Valid,
    /// Rewritten or replayed on the way.
    Invalid,
    /// The judge does not sign.
    NotSigned,
    /// The judge may sign, but its key could not be fetched.
    Unchecked,
    /// The configured Judge's signing key is no longer trusted.
    KeyUntrusted,
}

/// The `/key` answer: `{"alg": "ed25519", "key_id": .., "public_key": base64}`.
pub(crate) fn parse_key(body: &str) -> Option<JudgeKey> {
    let v: serde_json::Value = serde_json::from_str(body).ok()?;
    if v.get("alg")?.as_str()? != "ed25519" {
        return None;
    }
    let public = base64::engine::general_purpose::STANDARD
        .decode(v.get("public_key")?.as_str()?)
        .ok()
        .filter(|k| k.len() == 32)?;
    Some(JudgeKey {
        id: v
            .get("key_id")
            .and_then(|k| k.as_str())
            .unwrap_or("")
            .to_string(),
        public,
        over_tls: false,
    })
}

/// The signed message. `challenge` is our `nonce` query value: data bound into
/// the message to stop replays, not a cipher nonce (Ed25519 derives its own).
pub(crate) fn message(challenge: &str, direct_ip: &str, body: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(
        SIGNATURE_CONTEXT.len() + challenge.len() + direct_ip.len() + body.len() + 2,
    );
    m.extend_from_slice(SIGNATURE_CONTEXT);
    m.extend_from_slice(challenge.as_bytes());
    m.push(b'\n');
    m.extend_from_slice(direct_ip.as_bytes());
    m.push(b'\n');
    m.extend_from_slice(body);
    m
}

/// Whether `signature` (base64, from the response header) signs this answer.
pub(crate) fn verify(
    key: &JudgeKey,
    challenge: &str,
    direct_ip: &str,
    body: &[u8],
    signature: Option<&str>,
) -> bool {
    let Some(sig) = signature.and_then(|s| {
        base64::engine::general_purpose::STANDARD
            .decode(s.trim())
            .ok()
    }) else {
        return false;
    };
    UnparsedPublicKey::new(&ED25519, &key.public)
        .verify(&message(challenge, direct_ip, body), &sig)
        .is_ok()
}

/// A fresh random nonce (24 hex characters) for one judge request.
pub(crate) fn new_nonce() -> String {
    let mut bytes = [0u8; 12];
    if ring::rand::SystemRandom::new().fill(&mut bytes).is_err() {
        // Without randomness a replayed answer cannot be told apart; the
        // time still makes the nonce unique per request.
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or_default();
        bytes.copy_from_slice(&nanos.to_le_bytes()[..12]);
    }
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Replace the checker's reserved fields; unsigned requests carry neither.
pub(crate) fn judge_query(url: &str, direct_ip: Option<&str>, challenge: Option<&str>) -> String {
    let Ok(mut parsed) = reqwest::Url::parse(url) else {
        return url.to_string();
    };
    let direct_ip = direct_ip.filter(|ip| !ip.is_empty());
    let mut reserved = false;
    let mut retained: Vec<(String, String)> = parsed
        .query_pairs()
        .filter_map(|(key, value)| {
            if matches!(key.as_ref(), "direct_ip" | "nonce") {
                reserved = true;
                None
            } else {
                Some((key.into_owned(), value.into_owned()))
            }
        })
        .collect();
    if !reserved && direct_ip.is_none() && challenge.is_none() {
        return url.to_string();
    }
    if let Some(ip) = direct_ip {
        retained.push(("direct_ip".into(), ip.into()));
    }
    if let Some(nonce) = challenge {
        retained.push(("nonce".into(), nonce.into()));
    }
    parsed.set_query(None);
    if !retained.is_empty() {
        parsed.query_pairs_mut().extend_pairs(retained);
    }
    parsed.to_string()
}

/// `/key` next to a `/judge` endpoint (custom paths keep their prefix).
pub(crate) fn key_url(judge_url: &str) -> Option<String> {
    let base = reqwest::Url::parse(judge_url).ok()?;
    if !matches!(base.scheme(), "http" | "https")
        || !base.username().is_empty()
        || base.password().is_some()
    {
        return None;
    }
    let base = base
        .as_str()
        .split(['?', '#'])
        .next()?
        .trim_end_matches('/');
    let base = base.strip_suffix("/judge").unwrap_or(base);
    Some(format!("{base}/key"))
}

/// Fetch the judge's public key directly (never through a checked proxy),
/// over HTTPS when the judge serves it. Plain HTTP stays as a fallback for
/// judges without TLS, unless `https_only`; such a key is only as trustworthy
/// as the direct path.
pub(crate) async fn fetch_key(judge_url: &str, timeout: Duration, https_only: bool) -> KeyLookup {
    fetch_key_with(judge_url, https_only, move |url| async move {
        build_guarded_client(&url, timeout).await
    })
    .await
}

/// Key lookup with a caller-supplied client factory. Production callers must
/// use `build_guarded_client`; loopback clients are confined to HTTP stub tests.
pub(crate) async fn fetch_key_with<Fut>(
    judge_url: &str,
    https_only: bool,
    client_for: impl Fn(reqwest::Url) -> Fut,
) -> KeyLookup
where
    Fut: std::future::Future<Output = Result<reqwest::Client, String>>,
{
    let Some(url) = key_url(judge_url) else {
        return KeyLookup::NotSigned;
    };
    let mut tries = Vec::new();
    if let Some(rest) = url.strip_prefix("http://") {
        tries.push(format!("https://{rest}"));
    }
    if !https_only || url.starts_with("https://") {
        tries.push(url);
    }
    let mut found = KeyLookup::Unavailable;
    for u in tries {
        let over_tls = u.starts_with("https://");
        let Ok(url) = reqwest::Url::parse(&u) else {
            continue;
        };
        let Ok(client) = client_for(url.clone()).await else {
            continue;
        };
        let Ok(r) = client.get(url).send().await else {
            continue;
        };
        let status = r.status();
        let no_key = if status.is_success() {
            let Ok(body) = read_body_capped(r, BODY_LIMIT_SMALL).await else {
                continue;
            };
            match parse_key(&body) {
                Some(key) => return KeyLookup::Key(JudgeKey { over_tls, ..key }),
                None => true,
            }
        } else {
            status == reqwest::StatusCode::NOT_FOUND
        };
        // "No key" over TLS outweighs the same answer over plain HTTP.
        if no_key && found != KeyLookup::NotSigned {
            found = if over_tls {
                KeyLookup::NotSigned
            } else {
                KeyLookup::NotSignedOverHttp
            };
        }
    }
    found
}

/// Whether this lookup's answer, a key or "no key", came over plain HTTP.
pub(crate) fn key_over_http(lookup: &KeyLookup) -> bool {
    match lookup {
        KeyLookup::Key(key) => !key.over_tls,
        KeyLookup::NotSignedOverHttp => true,
        KeyLookup::NotSigned | KeyLookup::Unavailable | KeyLookup::Untrusted => false,
    }
}

/// Check an answer's signature with the key from the start of the run. When
/// that fails, or there was no key yet, `refetch` asks the judge once more: it
/// may have restarted with a new key. `X-Judge-Key-Id` plays no part in this,
/// as it is not signed and the proxy controls it.
pub(crate) async fn check_signature<'a>(
    first: &'a KeyLookup,
    refetch: impl std::future::Future<Output = &'a KeyLookup>,
    challenge: &str,
    direct_ip: &str,
    body: &[u8],
    signature: Option<&str>,
) -> SignatureCheck {
    let holds = |key: &JudgeKey| verify(key, challenge, direct_ip, body, signature);
    match first {
        KeyLookup::NotSigned | KeyLookup::NotSignedOverHttp => return SignatureCheck::NotSigned,
        KeyLookup::Untrusted => return SignatureCheck::KeyUntrusted,
        KeyLookup::Key(key) if holds(key) => return SignatureCheck::Valid,
        _ => {}
    }
    match (first, refetch.await) {
        (_, KeyLookup::Key(key)) if holds(key) => SignatureCheck::Valid,
        (_, KeyLookup::Untrusted) => SignatureCheck::KeyUntrusted,
        // This judge had a key, and the answer does not match it.
        (_, KeyLookup::Key(_)) | (KeyLookup::Key(_), _) => SignatureCheck::Invalid,
        (_, KeyLookup::NotSigned | KeyLookup::NotSignedOverHttp) => SignatureCheck::NotSigned,
        (_, KeyLookup::Unavailable) => SignatureCheck::Unchecked,
    }
}

/// Integrity of a judge answer: only a valid signature proves it intact.
/// Without one, a mismatched content hash still proves modification.
pub(crate) fn judge_tamper(
    check: SignatureCheck,
    base_sha: Option<&str>,
    proxy_sha: Option<&str>,
) -> Option<String> {
    let same_hash = base_sha.zip(proxy_sha).map(|(a, b)| a == b);
    let verdict = match check {
        SignatureCheck::Valid => "ok",
        SignatureCheck::Invalid => "modified",
        SignatureCheck::KeyUntrusted => "unverified",
        // The direct answer had a hash and this one has none: something else
        // answered in the judge's place.
        SignatureCheck::NotSigned if base_sha.is_some() && proxy_sha.is_none() => "modified",
        SignatureCheck::NotSigned if same_hash == Some(false) => "modified",
        SignatureCheck::NotSigned if proxy_sha.is_some() => "unverified",
        SignatureCheck::NotSigned => return None,
        // A proxy can keep the hash and rewrite the verdict, so here a matching
        // hash proves nothing: only a mismatch is a result.
        SignatureCheck::Unchecked => {
            if same_hash == Some(false) {
                "modified"
            } else {
                "unverified"
            }
        }
    };
    Some(verdict.to_string())
}
