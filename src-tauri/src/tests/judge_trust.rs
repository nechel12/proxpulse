use crate::judge_sig::{check_signature, JudgeKey, KeyLookup};
use crate::judge_trust::{judge_origin, key_fingerprint, JudgeTrustState};
use std::path::PathBuf;

const PUBLIC: &str = "A6EHv/POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg=";
const SIG: &str =
    "bKJP4sGEk2X3TrUbVqV0thXJWq21c5/D/Dg+mP3Tv+BJ6mbj7nJ5r9oOUXwFITETF1oT8/78dJSUh32a964eAA==";
const NONCE: &str = "0123456789abcdef01234567";
const DIRECT_IP: &str = "203.0.113.7";
const BODY: &[u8] = b"{\"anonymity\":\"elite\"}";
const JUDGE: &str = "https://judge.example/judge";

fn key() -> JudgeKey {
    crate::judge_sig::parse_key(&format!(
        r#"{{"alg":"ed25519","key_id":"original","public_key":"{PUBLIC}"}}"#
    ))
    .unwrap()
}

fn malicious_key() -> JudgeKey {
    JudgeKey {
        id: key().id,
        public: vec![7; 32],
        over_tls: true,
    }
}

fn temporary_store(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "proxpulse-judge-trust-{}-{}-{name}/judge-keys.json",
        std::process::id(),
        crate::judge_sig::new_nonce()
    ))
}

#[test]
fn origin_identity_ignores_paths_and_key_ids_but_not_scheme_or_port() {
    assert_eq!(
        judge_origin("HTTPS://JUDGE.EXAMPLE:443/svc/judge?x=1").unwrap(),
        "https://judge.example"
    );
    assert_eq!(judge_origin(JUDGE).unwrap(), "https://judge.example");
    assert_ne!(
        judge_origin(JUDGE).unwrap(),
        judge_origin("http://judge.example/judge").unwrap()
    );
    assert_ne!(
        judge_origin(JUDGE).unwrap(),
        judge_origin("https://judge.example:444/judge").unwrap()
    );
    assert_eq!(
        judge_origin("http://[2001:4860:4860::8888]:80/judge").unwrap(),
        "http://[2001:4860:4860::8888]"
    );
    assert!(judge_origin("https://user:pass@judge.example/judge").is_err());
    assert!(judge_origin("http://127.0.0.1:8000/judge").is_err());
    assert!(judge_origin("http://[::1]:8000/judge").is_err());
}

#[test]
fn tofu_survives_restart_and_rejects_a_different_key_with_the_same_id() {
    let path = temporary_store("restart");
    let store = JudgeTrustState::load_path(path.clone());
    let original = KeyLookup::Key(JudgeKey {
        over_tls: true,
        ..key()
    });
    assert_eq!(store.authorize(JUDGE, original.clone()), original);

    let mut renamed = key();
    renamed.id = "attacker-controlled-id".into();
    renamed.over_tls = true;
    let renamed = KeyLookup::Key(renamed);
    assert_eq!(store.authorize(JUDGE, renamed.clone()), renamed);
    assert_eq!(
        store.authorize(JUDGE, KeyLookup::Key(malicious_key())),
        KeyLookup::Untrusted
    );

    let restarted = JudgeTrustState::load_path(path.clone());
    assert_eq!(restarted.authorize(JUDGE, original.clone()), original);
    let info = restarted.inspect(JUDGE, &malicious_key()).unwrap();
    assert!(!info.trusted);
    assert_eq!(
        info.pinned_fingerprint.as_deref(),
        Some(key_fingerprint(&key()).as_str())
    );
    assert_eq!(
        restarted.authorize(JUDGE, KeyLookup::Key(malicious_key())),
        KeyLookup::Untrusted
    );
    let _ = std::fs::remove_dir_all(path.parent().unwrap());
}

#[test]
fn a_manual_wrong_pin_does_not_turn_into_tofu() {
    let store = JudgeTrustState::default();
    let wrong = "ab".repeat(32);
    let origin = store.pre_pin(JUDGE, &wrong).unwrap();
    assert_eq!(origin, "https://judge.example");
    assert_eq!(
        store.authorize(
            JUDGE,
            KeyLookup::Key(JudgeKey {
                over_tls: true,
                ..key()
            })
        ),
        KeyLookup::Untrusted
    );
    assert!(store.pre_pin(JUDGE, "not-a-fingerprint").is_err());
}

#[test]
fn corrupt_storage_fails_closed_instead_of_replacing_trust() {
    let path = temporary_store("corrupt");
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(&path, b"{broken").unwrap();
    let store = JudgeTrustState::load_path(path.clone());
    assert_eq!(
        store.authorize(
            JUDGE,
            KeyLookup::Key(JudgeKey {
                over_tls: true,
                ..key()
            })
        ),
        KeyLookup::Untrusted
    );
    assert!(store.pre_pin(JUDGE, &"ab".repeat(32)).is_err());
    assert_eq!(std::fs::read(&path).unwrap(), b"{broken");
    let _ = std::fs::remove_dir_all(path.parent().unwrap());
}

#[tokio::test]
async fn a_malicious_refetched_key_cannot_bypass_the_pin() {
    let store = JudgeTrustState::default();
    let previous = JudgeKey {
        id: "old".into(),
        public: vec![7; 32],
        over_tls: true,
    };
    let first = store.authorize(JUDGE, KeyLookup::Key(previous));
    let replacement = store.authorize(
        JUDGE,
        KeyLookup::Key(JudgeKey {
            over_tls: true,
            ..key()
        }),
    );
    assert_eq!(replacement, KeyLookup::Untrusted);
    assert_eq!(
        check_signature(
            &first,
            async { &replacement },
            NONCE,
            DIRECT_IP,
            BODY,
            Some(SIG)
        )
        .await,
        crate::judge_sig::SignatureCheck::KeyUntrusted
    );
}

#[test]
fn reaching_the_key_over_https_permanently_disallows_http_fallback() {
    let path = temporary_store("https");
    let store = JudgeTrustState::load_path(path.clone());
    let http = "http://judge.example:80/judge";
    let original = KeyLookup::Key(JudgeKey {
        over_tls: true,
        ..key()
    });
    assert!(!store.requires_https(http));
    assert_eq!(store.authorize(http, original.clone()), original);

    let restarted = JudgeTrustState::load_path(path.clone());
    assert!(restarted.requires_https(http));
    assert!(!restarted.requires_https("http://judge.example:8080/judge"));
    assert_eq!(
        restarted.authorize(http, KeyLookup::Key(key())),
        KeyLookup::Untrusted
    );
    assert_eq!(restarted.authorize(http, original.clone()), original);
    let _ = std::fs::remove_dir_all(path.parent().unwrap());
}
