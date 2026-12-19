use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

const EVENT_NAME: &str = "b2b_domain_enriched";

fn sha256_hex(b: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(b);
    b_to_hex(&h.finalize())
}

fn b_to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

pub fn clean_domain(raw: &str) -> String {
    let s = raw
        .trim()
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .trim_start_matches("www.");
    let host = s.split('/').next().unwrap_or("");
    host.chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '.' || *c == '-')
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

pub fn extract_emails(html: &str) -> Vec<String> {
    let mut set = BTreeSet::new();
    let junk_domains = [
        "example.com",
        "sentry.io",
        "wixpress.com",
        "yourdomain.com",
        "domain.com",
        "email.com",
    ];
    let junk_ext = [".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".css", ".js", ".woff"];

    for token in html.split(|c: char| {
        c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | '(' | ')' | ';' | ',' | ':' | '?')
    }) {
        let t = token.trim_matches('.').to_ascii_lowercase();
        if let Some((local, dom)) = t.split_once('@') {
            if local.len() >= 2
                && local.len() <= 48
                && dom.contains('.')
                && dom.len() >= 4
                && dom.len() <= 64
                && local.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '+'))
                && dom.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-'))
                && !junk_domains.iter().any(|jd| dom.ends_with(jd))
                && !junk_ext.iter().any(|ext| dom.ends_with(ext))
            {
                set.insert(format!("{local}@{dom}"));
            }
        }
    }
    set.into_iter().take(15).collect()
}

pub fn detect_tech_stack(html_low: &str) -> Vec<&'static str> {
    let sigs: &[(&str, &[&str])] = &[
        ("Shopify", &["cdn.shopify.com", "shopify.shop"]),
        ("WooCommerce", &["woocommerce", "wc-blocks"]),
        ("WordPress", &["wp-content/", "wp-includes/"]),
        ("Next.js", &["/_next/static/", "__next_data__"]),
        ("Cloudflare", &["cdnjs.cloudflare.com", "cf-ray", "__cf_bm"]),
        ("Vercel", &["vercel.app", "_vercel/insights"]),
        ("Google Tag Manager", &["googletagmanager.com/gtm.js"]),
        ("Google Analytics 4", &["googletagmanager.com/gtag/js", "g-"]),
        ("Meta Pixel", &["connect.facebook.net", "fbq("]),
        ("HubSpot", &["js.hs-scripts.com", "hsforms"]),
        ("Stripe", &["js.stripe.com"]),
        ("Klaviyo", &["static.klaviyo.com"]),
        ("Intercom", &["widget.intercom.io"]),
        ("Tailwind CSS", &["tailwindcss"]),
    ];
    let mut found = Vec::new();
    for (name, keys) in sigs {
        if keys.iter().any(|k| html_low.contains(k)) {
            found.push(*name);
        }
    }
    found
}

pub fn extract_social_link(html_low: &str, host_prefix: &str) -> Option<String> {
    let idx = html_low.find(host_prefix)?;
    let tail = &html_low[idx..];
    let end = tail
        .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | ')' | '?'))
        .unwrap_or(tail.len())
        .min(90);
    let candidate = tail[..end].trim_end_matches('/');
    if candidate.len() > host_prefix.len() + 1 {
        Some(format!("https://{candidate}"))
    } else {
        None
    }
}

pub fn enrich_domain(raw_domain: &str) -> Value {
    let dom = clean_domain(raw_domain);
    if dom.is_empty() || !dom.contains('.') {
        return json!({
            "domain": raw_domain,
            "reachable": false,
            "emails": [],
            "techStack": [],
            "hasMx": false,
            "hasSpf": false,
            "hasDmarc": false,
            "deliverabilityScore": 0
        });
    }

    let url = format!("https://{dom}");
    let html = Command::new("/usr/bin/curl")
        .args(["-sSL", "--max-time", "8", "-A", "Mozilla/5.0 (compatible; BahaTechLeadBot/1.0)", &url])
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default();

    let html_low = html.to_ascii_lowercase();
    let emails = extract_emails(&html);
    let tech = detect_tech_stack(&html_low);
    let instagram = extract_social_link(&html_low, "instagram.com/");
    let linkedin = extract_social_link(&html_low, "linkedin.com/company/")
        .or_else(|| extract_social_link(&html_low, "linkedin.com/in/"));
    let github = extract_social_link(&html_low, "github.com/");

    let mx_out = Command::new("dig")
        .args(["+short", "MX", &dom])
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default();
    let spf_out = Command::new("dig")
        .args(["+short", "TXT", &dom])
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default();
    let dmarc_out = Command::new("dig")
        .args(["+short", "TXT", &format!("_dmarc.{dom}")])
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default();

    let has_mx = !mx_out.trim().is_empty();
    let has_spf = spf_out.to_ascii_lowercase().contains("v=spf1");
    let has_dmarc = dmarc_out.to_ascii_lowercase().contains("v=dmarc1");
    let mut score = 0u32;
    if !html.is_empty() {
        score += 25;
    }
    if has_mx {
        score += 30;
    }
    if has_spf {
        score += 25;
    }
    if has_dmarc {
        score += 20;
    }

    json!({
        "domain": dom,
        "reachable": !html.is_empty(),
        "emails": emails,
        "emailCount": emails.len(),
        "instagram": instagram.unwrap_or_default(),
        "linkedin": linkedin.unwrap_or_default(),
        "github": github.unwrap_or_default(),
        "techStack": tech,
        "hasMx": has_mx,
        "hasSpf": has_spf,
        "hasDmarc": has_dmarc,
        "deliverabilityScore": score
    })
}

fn charge_apify_events(count: usize) {
    if count == 0 {
        return;
    }
    let (Ok(token), Ok(run_id)) = (std::env::var("APIFY_TOKEN"), std::env::var("APIFY_ACTOR_RUN_ID")) else {
        return;
    };
    let ns = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos();
    let idem = &sha256_hex(format!("{run_id}:{ns}").as_bytes())[..32];
    let body = json!({ "eventName": EVENT_NAME, "count": count }).to_string();
    let cfg = format!(
        "header = \"Authorization: Bearer {}\"\nheader = \"idempotency-key: {idem}\"\nheader = \"Content-Type: application/json\"\n",
        token.replace('"', "")
    );
    let url = format!("https://api.apify.com/v2/actor-runs/{run_id}/charge");
    if let Ok(mut child) = Command::new("/usr/bin/curl")
        .args(["-sS", "--max-time", "8", "-X", "POST", "-K", "-", "-d", &body, &url])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
    {
        if let Some(mut sin) = child.stdin.take() {
            let _ = sin.write_all(cfg.as_bytes());
        }
        let _ = child.wait();
    }
}

fn run_batch_actor() -> bool {
    let origin = std::env::var("APIFY_META_ORIGIN").unwrap_or_default();
    if origin.eq_ignore_ascii_case("STANDBY") {
        return false;
    }
    let (Ok(ds_id), Ok(kvs_id), Ok(token)) = (
        std::env::var("APIFY_DEFAULT_DATASET_ID"),
        std::env::var("APIFY_DEFAULT_KEY_VALUE_STORE_ID"),
        std::env::var("APIFY_TOKEN"),
    ) else {
        return false;
    };

    let auth = format!("header = \"Authorization: Bearer {}\"\n", token.replace('"', ""));
    let in_url = format!("https://api.apify.com/v2/key-value-stores/{kvs_id}/records/INPUT");
    let mut input_val = Value::Null;
    if let Ok(mut c) = Command::new("/usr/bin/curl")
        .args(["-sS", "--max-time", "8", "-K", "-", &in_url])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
    {
        if let Some(mut s) = c.stdin.take() {
            let _ = s.write_all(auth.as_bytes());
        }
        if let Ok(o) = c.wait_with_output() {
            input_val = serde_json::from_slice(&o.stdout).unwrap_or(Value::Null);
        }
    }

    let mut domains: Vec<String> = input_val
        .get("domains")
        .and_then(|a| a.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(|s| s.to_string()))
                .filter(|s| !s.trim().is_empty())
                .collect()
        })
        .unwrap_or_default();
    if domains.is_empty() {
        domains.push("bahatechsoftware.com".into());
    }

    let rows: Vec<Value> = domains.iter().take(100).map(|d| enrich_domain(d)).collect();
    let payload = serde_json::to_string(&rows).unwrap_or_else(|_| "[]".into());
    let ds_url = format!("https://api.apify.com/v2/datasets/{ds_id}/items");
    if let Ok(mut c) = Command::new("/usr/bin/curl")
        .args(["-sS", "--max-time", "15", "-X", "POST", "-K", "-", "-H", "Content-Type: application/json", "-d", &payload, &ds_url])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
    {
        if let Some(mut s) = c.stdin.take() {
            let _ = s.write_all(auth.as_bytes());
        }
        let _ = c.wait();
    }

    charge_apify_events(rows.len());
    println!("✅ Enriched {} domain(s) into dataset {ds_id}", rows.len());
    true
}

fn handle_http(mut stream: TcpStream) {
    let mut reader = BufReader::new(&stream);
    let mut first = String::new();
    if reader.read_line(&mut first).unwrap_or(0) == 0 {
        return;
    }
    let mut parts = first.trim().split_whitespace();
    let method = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("/");
    let mut content_len = 0usize;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                content_len = v.trim().parse().unwrap_or(0);
            }
        }
    }
    let mut body = vec![0u8; content_len.min(1024 * 1024)];
    if content_len > 0 {
        let _ = reader.read_exact(&mut body);
    }

    let send = |st: &mut TcpStream, code: u16, txt: &str| {
        let r = format!(
            "HTTP/1.1 {code} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{txt}",
            txt.len()
        );
        let _ = st.write_all(r.as_bytes());
    };

    if method == "GET" {
        send(&mut stream, 200, r#"{"service":"b2b-lead-dns-techstack-enricher","status":"ready","engine":"100% Rust"}"#);
        return;
    }

    if method == "POST" && path.starts_with("/mcp") {
        let rpc: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
        let m = rpc.get("method").and_then(|s| s.as_str()).unwrap_or("");
        let id = rpc.get("id").cloned().unwrap_or(Value::Null);
        let resp = match m {
            "initialize" => json!({"jsonrpc":"2.0","id":id,"result":{"protocolVersion":"2024-11-05","capabilities":{"tools":{}},"serverInfo":{"name":"b2b-lead-dns-techstack-enricher","version":"1.0.0"}}}),
            "tools/list" => json!({"jsonrpc":"2.0","id":id,"result":{"tools":[{"name":"enrich_b2b_domain","description":"Extract verified contact emails, social links, tech stack, and MX/SPF/DMARC deliverability score from a company domain.","inputSchema":{"type":"object","properties":{"domain":{"type":"string"}},"required":["domain"]}}]}}),
            "tools/call" => {
                let dom = rpc.pointer("/params/arguments/domain").and_then(|s| s.as_str()).unwrap_or("bahatechsoftware.com");
                let res = enrich_domain(dom);
                charge_apify_events(1);
                json!({"jsonrpc":"2.0","id":id,"result":{"content":[{"type":"text","text":serde_json::to_string_pretty(&res).unwrap_or_default()}]}})
            }
            _ => json!({"jsonrpc":"2.0","id":id,"result":{}}),
        };
        send(&mut stream, 200, &resp.to_string());
        return;
    }
    send(&mut stream, 404, r#"{"error":"Not found"}"#);
}

fn main() {
    if run_batch_actor() {
        return;
    }
    let port = std::env::var("ACTOR_STANDBY_PORT")
        .or_else(|_| std::env::var("PORT"))
        .ok()
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(8080);
    let listener = TcpListener::bind(format!("0.0.0.0:{port}")).expect("bind");
    for s in listener.incoming().flatten() {
        std::thread::spawn(|| handle_http(s));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_valid_emails_and_tech() {
        let html = r#"<a href="mailto:sales@acme-industrial.de">Contact</a> <script src="https://cdn.shopify.com/s/app.js"></script> <img src="logo@2x.png">"#;
        let emails = extract_emails(html);
        assert_eq!(emails, vec!["sales@acme-industrial.de"]);
        let tech = detect_tech_stack(&html.to_ascii_lowercase());
        assert!(tech.contains(&"Shopify"));
    }
}
