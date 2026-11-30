//! A ProxPulse Judge's answers: where to ask it directly, how to read its
//! body, and whether an answer that came through a proxy can be believed.

use crate::baseline::Baseline;
use crate::commands::check::{is_tls_target, Expect};
use crate::http::{looks_like_ip, read_body_capped, BODY_LIMIT_PAGE};
use crate::netguard::build_guarded_client;
use crate::{judge_sig, JudgeStatus, ProxyResult};
use serde::Deserialize;
use std::time::Duration;

#[derive(Debug, Deserialize)]
struct JudgeGeo {
    ip: String,
    country: Option<String>,
    country_code: Option<String>,
    city: Option<String>,
    asn: Option<u64>,
    aso: Option<String>,
}

#[derive(Debug, Deserialize)]
struct JudgeBody {
    ip: String,
    headers: std::collections::HashMap<String, String>,
    xff_chain: Vec<String>,
    anonymity: String,
    ip_type: String,
    geo: JudgeGeo,
    content_version: u8,
    content_sha256: String,
}

fn parse_judge_body(body: &str) -> Option<JudgeBody> {
    let mut jb: JudgeBody = serde_json::from_str(body).ok()?;
    jb.ip = jb.ip.trim().to_string();
    let valid = looks_like_ip(&jb.ip)
        && looks_like_ip(&jb.geo.ip)
        && matches!(jb.anonymity.as_str(), "elite" | "anonymous" | "transparent")
        && matches!(
            jb.ip_type.as_str(),
            "datacenter" | "mobile" | "business" | "residential" | "unknown"
        )
        && jb.content_version == 1
        && jb.content_sha256.len() == 64
        && jb.content_sha256.bytes().all(|b| b.is_ascii_hexdigit());
    if !valid {
        return None;
    }
    jb.content_sha256.make_ascii_lowercase();
    // Text from a judge is a label, not a paragraph: cap it before it reaches
    // rows, history, exports and the pool.
    jb.geo.country = cap_text(jb.geo.country, 64);
    jb.geo.country_code = cap_text(jb.geo.country_code, 8);
    jb.geo.city = cap_text(jb.geo.city, 64);
    jb.geo.aso = cap_text(jb.geo.aso, 128);
    Some(jb)
}

fn cap_text(value: Option<String>, max: usize) -> Option<String> {
    value.map(|v| v.chars().take(max).collect())
}

pub(crate) fn judge_body_ok(body: &str) -> bool {
    parse_judge_body(body).is_some()
}

pub(crate) fn try_parse_judge_body(res: &mut ProxyResult, body: &str) -> Option<String> {
    let jb = parse_judge_body(body)?;
    res.ip = Some(jb.ip);
    res.anonymity = Some(jb.anonymity);
    res.ip_type = Some(jb.ip_type);
    res.country = jb.geo.country;
    res.country_code = jb.geo.country_code;
    res.city = jb.geo.city;
    res.asn = jb.geo.asn.map(|n| n.to_string());
    res.org = jb.geo.aso;
    let _ = (jb.headers, jb.xff_chain);
    Some(jb.content_sha256)
}

/// Direct judge endpoint used for the content hash baseline. For a custom
/// path (e.g. `https://host/svc`) the URL is used as-is: the same endpoint
/// is what the checked proxy requests.
pub(crate) fn judge_direct_url(test_url: &str) -> Option<String> {
    let t = test_url.trim_end_matches('/');
    if t.is_empty() {
        return None;
    }
    if t.ends_with("/judge") {
        return Some(t.to_string());
    }
    if let Some(base) = t.strip_suffix("/generate_204") {
        if !base.is_empty() {
            return Some(format!("{base}/judge"));
        }
    }
    Some(t.to_string())
}

pub(crate) async fn fetch_direct_judge_sha(judge_url: &str, timeout: Duration) -> Option<String> {
    let url = reqwest::Url::parse(judge_url).ok()?;
    let client = build_guarded_client(&url, timeout).await.ok()?;
    let r = client.get(url).send().await.ok()?;
    if !r.status().is_success() {
        return None;
    }
    let body = read_body_capped(r, BODY_LIMIT_PAGE).await.ok()?;
    parse_judge_body(&body).map(|jb| jb.content_sha256)
}

pub(crate) fn signature_header(r: &reqwest::Response) -> Option<String> {
    r.headers()
        .get(judge_sig::SIGNATURE_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string)
}

/// Where the run takes the judge's content hash and key from: the judge
/// answer that goes over plain HTTP needs both. That is the HTTP judge
/// whenever there is one, whatever the main address (an HTTPS /generate_204
/// included), else a plain-HTTP main /judge. An HTTPS body cannot be modified
/// by the proxy and /generate_204 is empty, so those need neither.
pub(crate) fn judge_baseline_url(
    judge: bool,
    judge_http: Option<&str>,
    test_url: &str,
) -> Option<String> {
    if !judge {
        return None;
    }
    if let Some(http) = judge_http {
        return judge_direct_url(http);
    }
    if is_tls_target(test_url) || Expect::for_url(test_url, true) != Expect::Judge {
        return None;
    }
    judge_direct_url(test_url)
}

/// Drop everything an unverified judge answer said: its exit IP and geo would
/// otherwise reach the pool's countries, the dispatcher's country filter,
/// DNSBL and the geo cache.
pub(crate) fn forget_judge_answer(res: &mut ProxyResult) {
    res.ip = None;
    res.country = None;
    res.country_code = None;
    res.city = None;
    res.asn = None;
    res.org = None;
    res.ip_type = None;
    res.anonymity = None;
}

/// Anonymity and integrity from a judge answer reached over HTTP. Only a
/// valid signature proves both; a missing or unavailable key cannot.
pub(crate) fn apply_judge_integrity(
    res: &mut ProxyResult,
    baseline: &Baseline,
    check: judge_sig::SignatureCheck,
    proxy_sha: Option<&str>,
) {
    res.tamper = judge_sig::judge_tamper(check, baseline.judge_content_sha.as_deref(), proxy_sha);
    // Without our direct IP the judge cannot see a leak: its "elite" or
    // "anonymous" may hide "transparent", so there is no verdict, as without
    // a judge.
    if check != judge_sig::SignatureCheck::Valid || baseline.direct_ip.is_none() {
        res.anonymity = None;
    }
}

/// The signature check of a judge answer. All checks of a run share one more
/// `/key` request, which a failed check starts. A key that came over HTTPS is
/// only replaced over HTTPS: anyone on the direct path could force plain HTTP.
pub(crate) async fn check_answer_signature(
    baseline: &Baseline,
    challenge: &str,
    direct_ip: &str,
    body: &[u8],
    signature: Option<&str>,
) -> judge_sig::SignatureCheck {
    let https_only = matches!(&baseline.judge_key, judge_sig::KeyLookup::Key(key) if key.over_tls);
    let refetch = baseline.judge_key_retry.get_or_init(|| async {
        match (&baseline.judge_key_trust, &baseline.judge_key_source) {
            (Some(trust), Some((url, timeout))) => {
                crate::judge_trust::fetch_trusted_key(trust, url, *timeout, https_only).await
            }
            (None, Some((url, timeout))) => judge_sig::fetch_key(url, *timeout, https_only).await,
            (_, None) => judge_sig::KeyLookup::NotSigned,
        }
    });
    judge_sig::check_signature(
        &baseline.judge_key,
        refetch,
        challenge,
        direct_ip,
        body,
        signature,
    )
    .await
}

/// With both schemes on, the HTTPS answer independently confirms the target;
/// this plain-HTTP request adds anonymity and integrity evidence. Its transient
/// failure does not undo HTTPS, but an authentication failure dominates.
pub(crate) async fn judge_over_http(
    client: &reqwest::Client,
    http_url: &str,
    nonce: &str,
    direct_ip: &str,
    baseline: &Baseline,
    res: &mut ProxyResult,
) {
    let url = judge_sig::judge_query(http_url, Some(direct_ip), Some(nonce));
    let r = match client.get(&url).send().await {
        Ok(r) => r,
        Err(_) => {
            res.judge_status = JudgeStatus::Unavailable;
            return;
        }
    };
    res.transport_reachable = Some(true);
    let status = r.status().as_u16();
    if !r.status().is_success() || is_tls_target(r.url().as_str()) {
        if matches!(status, 429 | 503 | 504) {
            let body = read_body_capped(r, crate::http::BODY_LIMIT_SMALL)
                .await
                .unwrap_or_default();
            res.judge_status = if crate::commands::check::judge_busy(status, &body) {
                JudgeStatus::Busy
            } else {
                JudgeStatus::Unavailable
            };
        } else {
            res.judge_status = JudgeStatus::Unavailable;
        }
        return;
    }
    let sig = signature_header(&r);
    let body = match read_body_capped(r, BODY_LIMIT_PAGE).await {
        Ok(body) => body,
        Err(e) => {
            res.judge_status = if e == "timeout" {
                JudgeStatus::Unavailable
            } else {
                res.target_response_valid = Some(false);
                res.target_confirmed = Some(false);
                JudgeStatus::Invalid
            };
            return;
        }
    };
    let Some(jb) = parse_judge_body(&body) else {
        res.judge_status = JudgeStatus::Invalid;
        res.target_response_valid = Some(false);
        res.target_confirmed = Some(false);
        return;
    };
    res.anonymity = Some(jb.anonymity);
    let check =
        check_answer_signature(baseline, nonce, direct_ip, body.as_bytes(), sig.as_deref()).await;
    res.judge_status = match check {
        judge_sig::SignatureCheck::Valid => JudgeStatus::Verified,
        judge_sig::SignatureCheck::Invalid => JudgeStatus::Invalid,
        judge_sig::SignatureCheck::NotSigned
        | judge_sig::SignatureCheck::Unchecked
        | judge_sig::SignatureCheck::KeyUntrusted => JudgeStatus::Unverified,
    };
    if check == judge_sig::SignatureCheck::Invalid {
        res.target_confirmed = Some(false);
    }
    apply_judge_integrity(res, baseline, check, Some(&jb.content_sha256));
}

/// `https://host/ip` next to a judge address: the judge tells a direct client
/// its address too. HTTPS only, since a wrong address would hide leaks.
pub(crate) fn judge_ip_url(judge_url: &str) -> Option<String> {
    let key = judge_sig::key_url(judge_url)?;
    let base = key.strip_suffix("/key")?;
    let rest = base
        .strip_prefix("https://")
        .or_else(|| base.strip_prefix("http://"))?;
    Some(format!("https://{rest}/ip"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn judge_geo_text_is_capped() {
        let long = "x".repeat(1000);
        let body = format!(
            r#"{{"ip":"1.1.1.1","headers":{{}},"xff_chain":[],"anonymity":"elite","ip_type":"datacenter","geo":{{"ip":"1.1.1.1","country":"{long}","country_code":"{long}","city":"{long}","asn":1,"aso":"{long}"}},"content_version":1,"content_sha256":"{}"}}"#,
            "a".repeat(64)
        );
        let jb = parse_judge_body(&body).expect("valid judge body");
        assert_eq!(jb.geo.country.unwrap().chars().count(), 64);
        assert_eq!(jb.geo.country_code.unwrap().chars().count(), 8);
        assert_eq!(jb.geo.city.unwrap().chars().count(), 64);
        assert_eq!(jb.geo.aso.unwrap().chars().count(), 128);
    }
}
