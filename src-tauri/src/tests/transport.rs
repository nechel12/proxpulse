use crate::transport::*;
use std::net::IpAddr;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::net::TcpStream;

#[test]
fn upstream_credentials_are_percent_decoded() {
    // reqwest decodes the login of the checked URL; the dispatcher, the speed
    // test and the TLS check must send the same one.
    let (_, host, port, user, pass) =
        parse_upstream_url("http://us%40er:p%3Ass%2F%zz@1.2.3.4:8080").unwrap();
    assert_eq!((host.as_str(), port), ("1.2.3.4", 8080));
    assert_eq!(user.as_deref(), Some("us@er"));
    assert_eq!(pass.as_deref(), Some("p:ss/%zz"));
    // Unescaped input keeps working: the last `@` ends the login.
    let (_, _, _, user, pass) = parse_upstream_url("socks5://plain:p@ss@h:1").unwrap();
    assert_eq!(
        (user.as_deref(), pass.as_deref()),
        (Some("plain"), Some("p@ss"))
    );
    assert_eq!(percent_decode("%+1%4"), "%+1%4");
}

#[test]
fn socks4_ipv6_policy() {
    assert!(build_socks4_request("2001:db8::1", 443, None, false).is_err());
    let req = build_socks4_request("2001:db8::1", 443, None, true).unwrap();
    assert_eq!(&req[..8], &[0x04, 0x01, 0x01, 0xbb, 0, 0, 0, 1]);
    assert!(req.ends_with(b"2001:db8::1\0"));

    let v4 = build_socks4_request("1.2.3.4", 8080, Some("u"), false).unwrap();
    assert_eq!(&v4[..9], &[0x04, 0x01, 0x1f, 0x90, 1, 2, 3, 4, b'u']);
    assert_eq!(v4.last(), Some(&0));
}

#[tokio::test]
async fn socks_local_dns_modes() {
    let timeout = Duration::from_secs(2);
    // socks4 has no hostname field, so it must resolve locally.
    let local = socks_target_host("socks4", "localhost", 80, timeout, false)
        .await
        .unwrap();
    // IPv4 even where the resolver lists ::1 first (Windows does).
    let local = local.parse::<IpAddr>().unwrap();
    assert!(local.is_loopback() && local.is_ipv4(), "{local}");

    // SOCKS5 always lets the proxy resolve: no local DNS leak.
    for scheme in ["socks5", "socks5h", "socks4a"] {
        let remote = socks_target_host(scheme, "localhost", 80, timeout, false)
            .await
            .unwrap();
        assert_eq!(remote, "localhost", "{scheme}");
    }

    assert_eq!(
        socks_target_host("socks4", "127.0.0.1", 80, timeout, false)
            .await
            .unwrap(),
        "127.0.0.1"
    );

    // A subscription entry may only resolve public destinations.
    for host in ["localhost", "127.0.0.1"] {
        assert!(
            socks_target_host("socks4", host, 80, timeout, true)
                .await
                .is_err(),
            "{host}"
        );
    }
    assert_eq!(
        socks_target_host("socks4", "1.1.1.1", 80, timeout, true)
            .await
            .unwrap(),
        "1.1.1.1"
    );
}

#[tokio::test]
async fn socks5_credentials_allow_server_to_choose_auth() {
    for method in [0x00, 0x02] {
        let (client, mut server) = tokio::io::duplex(64);
        let peer = tokio::spawn(async move {
            let mut greeting = [0u8; 4];
            server.read_exact(&mut greeting).await.unwrap();
            assert_eq!(greeting, [0x05, 0x02, 0x00, 0x02]);
            server.write_all(&[0x05, method]).await.unwrap();
            if method == 0x02 {
                let mut auth = [0u8; 5];
                server.read_exact(&mut auth).await.unwrap();
                assert_eq!(auth, [0x01, 1, b'u', 1, b'p']);
                server.write_all(&[0x01, 0x00]).await.unwrap();
            }
            let mut connect = [0u8; 5];
            server.read_exact(&mut connect).await.unwrap();
            assert_eq!(connect, [0x05, 0x01, 0x00, 0x03, 11]);
            let mut target = [0u8; 13];
            server.read_exact(&mut target).await.unwrap();
            assert_eq!(&target[..11], b"example.com");
            assert_eq!(&target[11..], &80u16.to_be_bytes());
            server
                .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 80])
                .await
                .unwrap();
        });
        socks5_connect(
            client,
            "example.com",
            80,
            Some("u".to_string()),
            Some("p".to_string()),
            Duration::from_secs(2),
        )
        .await
        .unwrap();
        peer.await.unwrap();
    }
}

#[test]
fn forward_request_adds_proxy_auth_once() {
    let up = Upstream {
        raw: "http://u:p@proxy:8080".into(),
        url: "http://u:p@proxy:8080".into(),
        scheme: "http".into(),
        host: "proxy".into(),
        port: 8080,
        user: Some("u".into()),
        pass: Some("p".into()),
        latency: None,
        country: None,
        public_only: false,
    };
    let body = b"GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\nBODY";
    let hdr_end = body
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|p| p + 4)
        .unwrap();
    let out = prepare_forward_request(body, hdr_end, &up);
    let text = String::from_utf8(out).unwrap();
    assert_eq!(text.matches("Proxy-Authorization: Basic ").count(), 1);
    assert!(text.contains("Basic dTpw"));
    assert!(text.ends_with("BODY"));

    let no_auth = Upstream {
        user: None,
        pass: None,
        ..up
    };
    assert_eq!(
        prepare_forward_request(body, hdr_end, &no_auth),
        body.to_vec()
    );
}

#[test]
fn forward_request_replaces_client_proxy_auth() {
    let up = Upstream {
        raw: "http://u:p@proxy:8080".into(),
        url: "http://u:p@proxy:8080".into(),
        scheme: "http".into(),
        host: "proxy".into(),
        port: 8080,
        user: Some("u".into()),
        pass: Some("p".into()),
        latency: None,
        country: None,
        public_only: false,
    };
    let body = b"GET http://example.com/ HTTP/1.1\r\nProxy-Authorization: Basic old\r\n\r\n";
    let hdr_end = body
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|p| p + 4)
        .unwrap();
    let text = String::from_utf8(prepare_forward_request(body, hdr_end, &up)).unwrap();
    assert_eq!(text.matches("Proxy-Authorization").count(), 1);
    assert!(text.contains("Basic dTpw"));
    assert!(!text.contains("Basic old"));
}

#[test]
fn forward_request_strips_client_auth_without_upstream_creds() {
    let up = Upstream {
        raw: "http://proxy:8080".into(),
        url: "http://proxy:8080".into(),
        scheme: "http".into(),
        host: "proxy".into(),
        port: 8080,
        user: None,
        pass: None,
        latency: None,
        country: None,
        public_only: false,
    };
    let body = b"GET http://example.com/ HTTP/1.1\r\nproxy-authorization: Basic old\r\nHost: example.com\r\n\r\nBODY";
    let hdr_end = body
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|p| p + 4)
        .unwrap();
    let out = strip_header(body, hdr_end, "proxy-authorization");
    let text = String::from_utf8(out.clone()).unwrap();
    assert!(!text.to_ascii_lowercase().contains("proxy-authorization"));
    assert!(text.ends_with("BODY"));
    assert_eq!(prepare_forward_request(body, hdr_end, &up), out);
}

#[test]
fn strip_header_keeps_other_headers_and_body() {
    let body = b"GET / HTTP/1.1\r\nX-Test: 1\r\nProxy-Authorization: x\r\n\r\nP";
    let end = find_header_end(body).unwrap();
    let stripped = strip_header(body, end, "Proxy-Authorization");
    let text = String::from_utf8(stripped).unwrap();
    assert!(text.contains("X-Test: 1"));
    assert!(!text.contains("Proxy-Authorization"));
    assert!(text.ends_with("P"));
}

#[test]
fn forward_request_strips_hop_by_hop_headers() {
    let up = Upstream {
        raw: "http://proxy:8080".into(),
        url: "http://proxy:8080".into(),
        scheme: "http".into(),
        host: "proxy".into(),
        port: 8080,
        user: None,
        pass: None,
        latency: None,
        country: None,
        public_only: false,
    };
    let body = b"GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\nProxy-Connection: keep-alive\r\nKeep-Alive: timeout=5\r\nConnection: Upgrade, X-Hop\r\nX-Hop: local\r\nX-End: kept\r\nTE: trailers\r\nTrailer: X-Checksum\r\nUpgrade: websocket\r\n\r\n";
    let hdr_end = find_header_end(body).unwrap();
    let text = String::from_utf8(prepare_forward_request(body, hdr_end, &up)).unwrap();
    let lower = text.to_ascii_lowercase();
    assert!(!lower.contains("proxy-connection"));
    assert!(!lower.contains("keep-alive"));
    assert!(!lower.contains("x-hop"));
    assert!(!lower.contains("\r\nte:"));
    assert!(!lower.contains("trailer:"));
    assert_eq!(text.matches("Connection: Upgrade").count(), 1);
    assert!(text.contains("Upgrade: websocket"));
    assert!(text.contains("X-End: kept"));
}

#[test]
fn forward_request_strips_connection_options_without_breaking_body_framing() {
    let up = Upstream {
        raw: "http://proxy:8080".into(),
        url: "http://proxy:8080".into(),
        scheme: "http".into(),
        host: "proxy".into(),
        port: 8080,
        user: None,
        pass: None,
        latency: None,
        country: None,
        public_only: false,
    };
    let body = b"POST http://example.com/upload HTTP/1.1\r\nHost: example.com\r\nConnection: keep-alive, X-Hop\r\nX-Hop: local\r\nX-End: kept\r\nTE: trailers\r\nTrailer: X-Checksum\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n";
    let stripped = prepare_forward_request(body, find_header_end(body).unwrap(), &up);
    let final_request = close_after_response(&stripped, find_header_end(&stripped).unwrap());
    let text = String::from_utf8(final_request).unwrap();
    let lower = text.to_ascii_lowercase();
    assert!(!lower.contains("x-hop"));
    assert!(!lower.contains("\r\nte:"));
    assert!(!lower.contains("trailer:"));
    assert!(text.contains("Transfer-Encoding: chunked"));
    assert!(text.contains("X-End: kept"));
    assert!(text.contains("Connection: close"));
    assert!(text.ends_with("0\r\n\r\n"));
}

#[test]
fn forwarded_request_asks_to_close() {
    let body = b"GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\nConnection: keep-alive\r\nContent-Length: 4\r\n\r\nBODY";
    let end = find_header_end(body).unwrap();
    let text = String::from_utf8(close_after_response(body, end)).unwrap();
    assert_eq!(text.to_ascii_lowercase().matches("connection:").count(), 1);
    assert!(text.contains("\r\nConnection: close\r\n\r\nBODY"));
    assert!(text.contains("Content-Length: 4"));

    let bare = b"GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n";
    let text =
        String::from_utf8(close_after_response(bare, find_header_end(bare).unwrap())).unwrap();
    assert!(text.ends_with("Host: example.com\r\nConnection: close\r\n\r\n"));

    // Upgrades (WebSocket) keep their Connection header.
    let upgrade =
        b"GET http://example.com/ws HTTP/1.1\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n";
    let end = find_header_end(upgrade).unwrap();
    assert_eq!(close_after_response(upgrade, end), upgrade.to_vec());
}

#[tokio::test]
async fn http_connect_preserves_tunnel_bytes() {
    let mock = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port = mock.local_addr().unwrap().port();
    tokio::spawn(async move {
        let (mut s, _) = mock.accept().await.unwrap();
        let mut buf = Vec::new();
        let mut tmp = [0u8; 256];
        loop {
            let n = s.read(&mut tmp).await.unwrap();
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&tmp[..n]);
            if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
        }
        let _ = s
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\nEXTRA")
            .await;
    });
    let client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let mut stream = http_connect(
        ProxyStream::Plain(client),
        "example.com",
        80,
        None,
        None,
        Duration::from_secs(2),
    )
    .await
    .unwrap();
    let mut extra = [0u8; 5];
    tokio::time::timeout(Duration::from_secs(2), stream.read_exact(&mut extra))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&extra, b"EXTRA");
}

#[tokio::test]
async fn http_connect_skips_informational_responses() {
    let mock = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port = mock.local_addr().unwrap().port();
    tokio::spawn(async move {
        let (mut s, _) = mock.accept().await.unwrap();
        let mut buf = Vec::new();
        let mut tmp = [0u8; 256];
        loop {
            let n = s.read(&mut tmp).await.unwrap();
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&tmp[..n]);
            if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
        }
        let _ = s
            .write_all(
                b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 Connection Established\r\n\r\nOK",
            )
            .await;
    });
    let client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let mut stream = http_connect(
        ProxyStream::Plain(client),
        "example.com",
        80,
        None,
        None,
        Duration::from_secs(2),
    )
    .await
    .unwrap();
    let mut extra = [0u8; 2];
    tokio::time::timeout(Duration::from_secs(2), stream.read_exact(&mut extra))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&extra, b"OK");
}
