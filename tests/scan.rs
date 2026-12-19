use cors_hunter::http::{parse_raw, Response, Url};
use cors_hunter::{render_json, render_markdown, scan_target, Severity};
use std::io::{Read, Write};
use std::net::TcpListener;

fn resp(status: u16, headers: &[(&str, &str)]) -> Response {
    Response {
        status,
        headers: headers
            .iter()
            .map(|(k, v)| (k.to_ascii_lowercase(), v.to_string()))
            .collect(),
        body: String::new(),
        error: String::new(),
    }
}
fn origin_of(headers: &[(String, String)]) -> String {
    headers
        .iter()
        .find(|(k, _)| k == "Origin")
        .map(|(_, v)| v.clone())
        .unwrap_or_default()
}

#[test]
fn reflection_with_credentials_is_critical() {
    let fetch = |_u: &str, _m: &str, h: &[(String, String)]| {
        let o = origin_of(h);
        resp(200, &[("Access-Control-Allow-Origin", &o), ("Access-Control-Allow-Credentials", "true"), ("Vary", "Origin")])
    };
    let f = scan_target("https://api.example.com/data", &fetch).unwrap();
    assert!(f.iter().any(|x| x.id == "arbitrary-origin-reflection" && x.severity == Severity::Critical));
    assert!(f.iter().any(|x| x.id == "null-origin-trusted"));
    assert!(f.iter().any(|x| x.id == "subdomain-trust"));
    assert!(f.iter().any(|x| x.id == "lookalike-domain-trust"));
    assert!(f.iter().any(|x| x.id == "preflight-origin-reflection"));
}

#[test]
fn reflection_without_vary_flags_cache_risk() {
    let fetch = |_u: &str, _m: &str, h: &[(String, String)]| {
        let o = origin_of(h);
        if o == cors_hunter::EVIL_ORIGIN {
            resp(200, &[("Access-Control-Allow-Origin", &o)])
        } else {
            resp(200, &[])
        }
    };
    let f = scan_target("https://api.example.com", &fetch).unwrap();
    assert!(f.iter().any(|x| x.id == "missing-vary-origin"));
    assert!(f.iter().any(|x| x.id == "arbitrary-origin-reflection" && x.severity == Severity::High));
}

#[test]
fn wildcard_with_credentials_escalates() {
    let fetch = |_u: &str, _m: &str, _h: &[(String, String)]| {
        resp(200, &[("Access-Control-Allow-Origin", "*"), ("Access-Control-Allow-Credentials", "true")])
    };
    let f = scan_target("https://api.example.com", &fetch).unwrap();
    assert!(f.iter().any(|x| x.id == "wildcard-origin" && x.severity == Severity::High));
}

#[test]
fn wildcard_alone_is_low() {
    let fetch = |_u: &str, _m: &str, _h: &[(String, String)]| {
        resp(200, &[("Access-Control-Allow-Origin", "*")])
    };
    let f = scan_target("https://api.example.com", &fetch).unwrap();
    assert!(f.iter().any(|x| x.id == "wildcard-origin" && x.severity == Severity::Low));
}

#[test]
fn strict_allowlist_is_clean() {
    let fetch = |_u: &str, _m: &str, _h: &[(String, String)]| {
        resp(200, &[("Access-Control-Allow-Origin", "https://app.example.com"), ("Vary", "Origin")])
    };
    let f = scan_target("https://api.example.com", &fetch).unwrap();
    assert!(f.is_empty(), "unexpected findings: {f:?}");
}

#[test]
fn preflight_header_reflection_detected() {
    let fetch = |_u: &str, m: &str, _h: &[(String, String)]| {
        if m == "OPTIONS" {
            resp(204, &[("Access-Control-Allow-Headers", "x-custom-probe, content-type")])
        } else {
            resp(200, &[])
        }
    };
    let f = scan_target("https://api.example.com", &fetch).unwrap();
    assert!(f.iter().any(|x| x.id == "preflight-header-reflection"));
}

#[test]
fn duplicate_acao_detected() {
    let fetch = |_u: &str, _m: &str, _h: &[(String, String)]| {
        resp(200, &[("Access-Control-Allow-Origin", "https://a.example"), ("Access-Control-Allow-Origin", "https://b.example")])
    };
    let f = scan_target("https://api.example.com", &fetch).unwrap();
    assert!(f.iter().any(|x| x.id == "duplicate-acao"));
}

#[test]
fn unreachable_target_is_info_not_crash() {
    let fetch = |_u: &str, _m: &str, _h: &[(String, String)]| Response {
        status: 0,
        error: "connection refused".into(),
        ..Default::default()
    };
    let f = scan_target("https://api.example.com", &fetch).unwrap();
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].severity, Severity::Info);
}

#[test]
fn non_http_schemes_refused() {
    assert!(Url::parse("file:///etc/passwd").is_err());
    assert!(Url::parse("ftp://example.com").is_err());
    assert!(Url::parse("example.com").is_err());
    assert!(Url::parse("https://user:pass@example.com").is_err());
    let fetch = |_u: &str, _m: &str, _h: &[(String, String)]| resp(200, &[]);
    assert!(scan_target("file:///etc/passwd", &fetch).is_err());
}

#[test]
fn url_parsing_ports_and_ipv6() {
    let u = Url::parse("http://127.0.0.1:8899/x?y=1").unwrap();
    assert_eq!(u.port, 8899);
    assert_eq!(u.path_query, "/x?y=1");
    let u = Url::parse("https://example.com").unwrap();
    assert_eq!(u.port, 443);
    let u = Url::parse("http://[::1]:8080/").unwrap();
    assert_eq!(u.host, "::1");
}

#[test]
fn parse_raw_headers_chunked_and_duplicates() {
    let raw = "HTTP/1.1 200 OK\r\nAccess-Control-Allow-Origin: https://a.example\r\nAccess-Control-Allow-Origin: https://b.example\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n";
    let r = parse_raw(raw);
    assert_eq!(r.status, 200);
    assert_eq!(r.header_all("access-control-allow-origin").len(), 2);
    assert_eq!(r.body, "hello");
}

#[test]
fn reports_render_and_escape() {
    let fetch = |_u: &str, _m: &str, h: &[(String, String)]| {
        let o = origin_of(h);
        resp(200, &[("Access-Control-Allow-Origin", &o), ("Vary", "Origin")])
    };
    let f = scan_target("https://api.example.com", &fetch).unwrap();
    let json = render_json(&f);
    assert!(json.contains("arbitrary-origin-reflection"));
    assert!(render_markdown(&f).contains("# cors-hunter report"));
}

#[test]
fn severity_parse() {
    assert_eq!(Severity::parse("CRITICAL"), Some(Severity::Critical));
    assert_eq!(Severity::parse("bogus"), None);
}

/// End-to-end over real HTTP against a loopback misconfigured server.
#[test]
fn live_loopback_scan_catches_reflection() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming().take(8) {
            let Ok(mut s) = stream else { break };
            let mut buf = [0u8; 4096];
            let n = s.read(&mut buf).unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]).into_owned();
            let origin = req
                .lines()
                .find(|l| l.to_ascii_lowercase().starts_with("origin:"))
                .map(|l| l.split_once(':').unwrap().1.trim().to_string())
                .unwrap_or_default();
            let _ = write!(
                s,
                "HTTP/1.1 200 OK\r\nAccess-Control-Allow-Origin: {origin}\r\nAccess-Control-Allow-Credentials: true\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
            );
        }
    });
    let fetch = cors_hunter::real_fetch(5);
    let f = scan_target(&format!("http://127.0.0.1:{port}/"), &fetch).unwrap();
    assert!(f.iter().any(|x| x.id == "arbitrary-origin-reflection" && x.severity == Severity::Critical), "{f:?}");
}
