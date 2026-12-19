use cors_hunter::{real_fetch, render_json, render_markdown, render_text, scan_target, Severity, VERSION};
use std::process::exit;

fn usage() -> &'static str {
    "cors-hunter (Rust edition) — CORS misconfiguration scanner\n\
     Usage: cors-hunter <url> [url...] [--file targets.txt] [--format text|json|markdown]\n\
     \x20                  [-o report.md] [--fail-on info|low|medium|high|critical|none] [--timeout secs]\n\
     Only http/https targets you own or are authorised to test. Exit 1 when the --fail-on gate trips (default high), 2 on usage error."
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "--help" || a == "-h") {
        println!("{}", usage());
        return;
    }
    if args.iter().any(|a| a == "--version") {
        println!("cors-hunter {VERSION}");
        return;
    }
    let mut targets: Vec<String> = Vec::new();
    let mut format = "text".to_string();
    let mut output: Option<String> = None;
    let mut fail_on = "high".to_string();
    let mut timeout: u64 = 10;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--file" => {
                i += 1;
                let path = match args.get(i) {
                    Some(p) => p,
                    None => usage_error("--file needs a path"),
                };
                match std::fs::read_to_string(path) {
                    Ok(text) => {
                        for line in text.lines() {
                            let line = line.trim();
                            if !line.is_empty() && !line.starts_with('#') {
                                targets.push(line.to_string());
                            }
                        }
                    }
                    Err(e) => usage_error(&format!("cannot read targets file {path}: {e}")),
                }
            }
            "--format" => {
                i += 1;
                format = args.get(i).cloned().unwrap_or_else(|| usage_error("--format needs a value"));
            }
            "-o" | "--output" => {
                i += 1;
                output = Some(args.get(i).cloned().unwrap_or_else(|| usage_error("-o needs a path")));
            }
            "--fail-on" => {
                i += 1;
                fail_on = args.get(i).cloned().unwrap_or_else(|| usage_error("--fail-on needs a value"));
            }
            "--timeout" => {
                i += 1;
                timeout = args
                    .get(i)
                    .and_then(|v| v.parse().ok())
                    .unwrap_or_else(|| usage_error("--timeout needs seconds"));
            }
            other if other.starts_with("--") => usage_error(&format!("unknown option {other}")),
            other => targets.push(other.to_string()),
        }
        i += 1;
    }
    if targets.is_empty() {
        usage_error("no targets given");
    }
    if !matches!(format.as_str(), "text" | "json" | "markdown") {
        usage_error("--format must be text, json or markdown");
    }
    let threshold = if fail_on == "none" {
        None
    } else {
        match Severity::parse(&fail_on) {
            Some(s) => Some(s),
            None => usage_error("--fail-on must be info|low|medium|high|critical|none"),
        }
    };
    // Dedupe, keep order; validate schemes before any request.
    let mut seen = std::collections::HashSet::new();
    targets.retain(|t| seen.insert(t.clone()));
    for t in &targets {
        if let Err(e) = cors_hunter::http::Url::parse(t) {
            eprintln!("error: {e}");
            exit(2);
        }
    }
    let fetch_fn = real_fetch(timeout);
    let mut all = Vec::new();
    for t in &targets {
        match scan_target(t, &fetch_fn) {
            Ok(mut f) => all.append(&mut f),
            Err(e) => {
                eprintln!("error: {e}");
                exit(2);
            }
        }
    }
    let report = match format.as_str() {
        "json" => render_json(&all),
        "markdown" => render_markdown(&all),
        _ => render_text(&all),
    };
    match &output {
        Some(path) => {
            if let Err(e) = std::fs::write(path, &report) {
                eprintln!("error: cannot write {path}: {e}");
                exit(2);
            }
            println!("report written to {path} ({} finding(s))", all.len());
        }
        None => println!("{report}"),
    }
    if let Some(th) = threshold {
        if all.iter().any(|f| f.severity.rank() >= th.rank()) {
            exit(1);
        }
    }
}

fn usage_error(msg: &str) -> ! {
    eprintln!("error: {msg}\n{}", usage());
    exit(2);
}
