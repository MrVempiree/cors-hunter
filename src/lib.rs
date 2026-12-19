//! cors-hunter (Rust edition) — CORS misconfiguration scanner.
//! Eight targeted checks, read-only GET/OPTIONS probes, zero cargo deps.

pub mod http;

use http::{fetch, json_escape, Response, Url};

pub const VERSION: &str = "0.1.0";
pub const USER_AGENT: &str = "cors-hunter-rust/0.1.0 (authorised security testing)";
pub const EVIL_ORIGIN: &str = "https://evil.attacker.example";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn rank(self) -> u8 {
        self as u8
    }
    pub fn name(self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        }
    }
    pub fn parse(s: &str) -> Option<Severity> {
        match s.trim().to_ascii_lowercase().as_str() {
            "info" => Some(Severity::Info),
            "low" => Some(Severity::Low),
            "medium" => Some(Severity::Medium),
            "high" => Some(Severity::High),
            "critical" => Some(Severity::Critical),
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct Finding {
    pub id: &'static str,
    pub title: String,
    pub severity: Severity,
    pub url: String,
    pub detail: String,
    pub evidence: Vec<(String, String)>,
    pub fix: String,
}

const FIX_ALLOWLIST: &str = "Replace dynamic Origin reflection with a strict server-side allowlist of trusted origins. Never combine a reflected/wildcard Access-Control-Allow-Origin with Access-Control-Allow-Credentials: true.";

fn acao(resp: &Response) -> Vec<String> {
    resp.header_all("access-control-allow-origin")
        .iter()
        .map(|v| v.trim().to_string())
        .collect()
}
fn credentials(resp: &Response) -> bool {
    resp.header("access-control-allow-credentials")
        .map(|v| v.trim().eq_ignore_ascii_case("true"))
        .unwrap_or(false)
}
fn reflects(resp: &Response, origin: &str) -> bool {
    acao(resp).iter().any(|v| v == origin)
}
fn evidence(origin: &str, resp: &Response) -> Vec<(String, String)> {
    vec![
        ("request_origin".into(), origin.into()),
        (
            "access_control_allow_origin".into(),
            acao(resp).join(", "),
        ),
        (
            "access_control_allow_credentials".into(),
            credentials(resp).to_string(),
        ),
    ]
}

/// Fetch closure type so tests can stub HTTP offline:
/// (url, method, headers) -> Response
pub type FetchFn<'a> = dyn Fn(&str, &str, &[(String, String)]) -> Response + 'a;

pub fn real_fetch(timeout_secs: u64) -> impl Fn(&str, &str, &[(String, String)]) -> Response {
    move |url, method, headers| fetch(url, method, headers, timeout_secs, USER_AGENT)
}

fn probe(fetch_fn: &FetchFn, url: &str, origin: &str) -> Response {
    fetch_fn(url, "GET", &[("Origin".into(), origin.into())])
}

/// Run all eight checks against one target. Err = invalid target URL.
pub fn scan_target(url: &str, fetch_fn: &FetchFn) -> Result<Vec<Finding>, String> {
    let parsed = Url::parse(url)?;
    let host = parsed.host.clone();
    let mut findings = Vec::new();
    let mut push = |f: Finding| findings.push(f);

    // 1. Arbitrary origin reflection (+ 3. wildcard, 8. Vary on same probe)
    let resp = probe(fetch_fn, url, EVIL_ORIGIN);
    if resp.status == 0 {
        return Ok(vec![Finding {
            id: "unreachable",
            title: "Target unreachable".into(),
            severity: Severity::Info,
            url: url.into(),
            detail: format!("Request failed: {}", resp.error),
            evidence: vec![],
            fix: "Check the URL and network reachability, then re-run.".into(),
        }]);
    }
    let creds = credentials(&resp);
    if reflects(&resp, EVIL_ORIGIN) {
        push(Finding {
            id: "arbitrary-origin-reflection",
            title: "Arbitrary Origin reflected".into(),
            severity: if creds { Severity::Critical } else { Severity::High },
            url: url.into(),
            detail: if creds {
                "The server reflects an arbitrary Origin header in Access-Control-Allow-Origin and allows credentials, so any website can read authenticated responses from a victim's browser.".into()
            } else {
                "The server reflects an arbitrary Origin header in Access-Control-Allow-Origin, so any website can read responses cross-origin.".into()
            },
            evidence: evidence(EVIL_ORIGIN, &resp),
            fix: FIX_ALLOWLIST.into(),
        });
        // 8. Dynamic ACAO without Vary: Origin
        let vary_ok = resp
            .header("vary")
            .map(|v| v.to_ascii_lowercase().contains("origin"))
            .unwrap_or(false);
        if !vary_ok {
            push(Finding {
                id: "missing-vary-origin",
                title: "Dynamic Access-Control-Allow-Origin without Vary: Origin".into(),
                severity: Severity::Low,
                url: url.into(),
                detail: "The response varies by Origin but does not send Vary: Origin, so a shared cache may serve one origin's CORS headers to another.".into(),
                evidence: evidence(EVIL_ORIGIN, &resp),
                fix: "Add 'Vary: Origin' whenever Access-Control-Allow-Origin is set dynamically.".into(),
            });
        }
    }
    // 3. Wildcard (escalated with credentials)
    if acao(&resp).iter().any(|v| v == "*") {
        push(Finding {
            id: "wildcard-origin",
            title: if creds {
                "Wildcard Access-Control-Allow-Origin with credentials".into()
            } else {
                "Wildcard Access-Control-Allow-Origin".into()
            },
            severity: if creds { Severity::High } else { Severity::Low },
            url: url.into(),
            detail: if creds {
                "Access-Control-Allow-Origin: * is combined with Access-Control-Allow-Credentials: true. Browsers block reading credentialed responses with a wildcard, but the combination signals a broken CORS policy and breaks legitimate credentialed clients.".into()
            } else {
                "Any website can read this response cross-origin. Fine for truly public data; dangerous if the endpoint ever returns user-specific data.".into()
            },
            evidence: evidence(EVIL_ORIGIN, &resp),
            fix: FIX_ALLOWLIST.into(),
        });
    }
    // Duplicate ACAO headers are themselves a misconfiguration signal.
    if acao(&resp).len() > 1 {
        push(Finding {
            id: "duplicate-acao",
            title: "Duplicate Access-Control-Allow-Origin headers".into(),
            severity: Severity::Low,
            url: url.into(),
            detail: "Multiple Access-Control-Allow-Origin headers were returned; browsers reject such responses and the duplication usually means two layers set CORS independently.".into(),
            evidence: evidence(EVIL_ORIGIN, &resp),
            fix: "Set CORS headers in exactly one layer (app or proxy, not both).".into(),
        });
    }

    // 2. Trusted null origin
    let resp = probe(fetch_fn, url, "null");
    if reflects(&resp, "null") {
        let creds = credentials(&resp);
        push(Finding {
            id: "null-origin-trusted",
            title: "Trusted null origin".into(),
            severity: if creds { Severity::High } else { Severity::Medium },
            url: url.into(),
            detail: "The server trusts Origin: null, which sandboxed iframes, redirects and local files can produce, letting attacker pages read responses cross-origin.".into(),
            evidence: evidence("null", &resp),
            fix: "Never allowlist the 'null' origin; use explicit trusted origins only.".into(),
        });
    }

    // 4. Whole-subdomain trust (suffix matching)
    if host.contains('.') && !host.chars().all(|c| c.is_ascii_digit() || c == '.') {
        let origin = format!("https://evil.{host}");
        let resp = probe(fetch_fn, url, &origin);
        if reflects(&resp, &origin) {
            let creds = credentials(&resp);
            push(Finding {
                id: "subdomain-trust",
                title: "Any subdomain trusted".into(),
                severity: if creds { Severity::High } else { Severity::Medium },
                url: url.into(),
                detail: format!("An arbitrary subdomain origin ({origin}) is trusted. One dangling or compromised subdomain is enough to read responses cross-origin."),
                evidence: evidence(&origin, &resp),
                fix: "Allowlist exact origins, not whole subdomain suffixes.".into(),
            });
        }
        // 5. Lookalike-domain trust (substring/prefix matching)
        for origin in [
            format!("https://{host}.evil.attacker.example"),
            format!("https://evil{host}"),
        ] {
            let resp = probe(fetch_fn, url, &origin);
            if reflects(&resp, &origin) {
                let creds = credentials(&resp);
                push(Finding {
                    id: "lookalike-domain-trust",
                    title: "Lookalike domain trusted".into(),
                    severity: if creds { Severity::High } else { Severity::Medium },
                    url: url.into(),
                    detail: format!("A lookalike origin ({origin}) is trusted, which usually means substring/prefix Origin matching instead of exact comparison."),
                    evidence: evidence(&origin, &resp),
                    fix: "Compare the full Origin value exactly against an allowlist; never use substring, prefix or suffix checks.".into(),
                });
                break;
            }
        }
    }

    // 6+7. Preflight reflection of arbitrary origin and headers
    let resp = fetch_fn(
        url,
        "OPTIONS",
        &[
            ("Origin".into(), EVIL_ORIGIN.into()),
            ("Access-Control-Request-Method".into(), "POST".into()),
            (
                "Access-Control-Request-Headers".into(),
                "x-custom-probe".into(),
            ),
        ],
    );
    if resp.status != 0 && reflects(&resp, EVIL_ORIGIN) {
        let creds = credentials(&resp);
        push(Finding {
            id: "preflight-origin-reflection",
            title: "Preflight reflects arbitrary Origin".into(),
            severity: if creds { Severity::High } else { Severity::Medium },
            url: url.into(),
            detail: "The OPTIONS preflight approves an arbitrary Origin, so browsers will allow cross-origin requests with custom headers/methods from any site.".into(),
            evidence: evidence(EVIL_ORIGIN, &resp),
            fix: FIX_ALLOWLIST.into(),
        });
    }
    if resp.status != 0 {
        let acah = resp
            .header("access-control-allow-headers")
            .unwrap_or("")
            .to_ascii_lowercase();
        if acah.contains("x-custom-probe") || acah.trim() == "*" {
            push(Finding {
                id: "preflight-header-reflection",
                title: "Preflight reflects arbitrary headers".into(),
                severity: Severity::Medium,
                url: url.into(),
                detail: "The preflight approves attacker-chosen request headers (reflected or wildcard Access-Control-Allow-Headers), weakening header-based protections.".into(),
                evidence: vec![
                    ("request_origin".into(), EVIL_ORIGIN.into()),
                    (
                        "access_control_allow_headers".into(),
                        resp.header("access-control-allow-headers")
                            .unwrap_or("")
                            .into(),
                    ),
                ],
                fix: "Allowlist exact request headers in preflight responses; never reflect Access-Control-Request-Headers.".into(),
            });
        }
    }

    findings.sort_by(|a, b| b.severity.rank().cmp(&a.severity.rank()));
    Ok(findings)
}

pub fn render_text(findings: &[Finding]) -> String {
    let mut out = String::new();
    for f in findings {
        out.push_str(&format!(
            "[{}] {}\n    URL:    {}\n    Detail: {}\n",
            f.severity.name().to_uppercase(),
            f.title,
            f.url,
            f.detail
        ));
        for (k, v) in &f.evidence {
            out.push_str(&format!("    {k}: {v}\n"));
        }
        out.push_str(&format!("    Fix:    {}\n\n", f.fix));
    }
    out.push_str(&format!("{} finding(s) total.\n", findings.len()));
    out
}

pub fn render_json(findings: &[Finding]) -> String {
    let items: Vec<String> = findings
        .iter()
        .map(|f| {
            let ev: Vec<String> = f
                .evidence
                .iter()
                .map(|(k, v)| format!("\"{}\":\"{}\"", json_escape(k), json_escape(v)))
                .collect();
            format!(
                "{{\"id\":\"{}\",\"title\":\"{}\",\"severity\":\"{}\",\"url\":\"{}\",\"detail\":\"{}\",\"evidence\":{{{}}},\"fix\":\"{}\"}}",
                f.id,
                json_escape(&f.title),
                f.severity.name(),
                json_escape(&f.url),
                json_escape(&f.detail),
                ev.join(","),
                json_escape(&f.fix)
            )
        })
        .collect();
    format!("{{\"findings\":[{}],\"count\":{}}}", items.join(","), findings.len())
}

pub fn render_markdown(findings: &[Finding]) -> String {
    let mut out = String::from("# cors-hunter report\n\n");
    if findings.is_empty() {
        out.push_str("No CORS misconfigurations found.\n");
    }
    for f in findings {
        out.push_str(&format!(
            "## [{}] {}\n\n- **URL:** {}\n- **Detail:** {}\n",
            f.severity.name().to_uppercase(),
            f.title,
            f.url,
            f.detail
        ));
        for (k, v) in &f.evidence {
            out.push_str(&format!("- **{k}:** `{v}`\n"));
        }
        out.push_str(&format!("- **Fix:** {}\n\n", f.fix));
    }
    out.push_str(&format!("{} finding(s) total.\n", findings.len()));
    out
}
