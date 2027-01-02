mod ctt;

use clap::{Parser, ValueEnum};
use rand::{rngs::OsRng, RngCore};
use reqwest::blocking::{Client, Response};
use reqwest::header::{CONTENT_TYPE, SERVER};
use serde::Serialize;
use std::{collections::BTreeSet, time::{Duration, Instant}};
use url::Url;

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum, Serialize)]
enum Method { Get, Post }

#[derive(Parser, Debug)]
#[command(name="tesseract", version, about="Tesseract: CTT-informed web security verification for explicitly authorized targets")]
struct Args {
    /// Full HTTP(S) target URL, including parameters to assess.
    #[arg(long)]
    url: String,
    #[arg(long, value_enum)]
    method: Option<Method>,
    /// Explicitly authorize the exact URL hostname. Required; must match.
    #[arg(long)]
    authorize_host: String,
    /// Parameter name to test. Repeat; defaults to URL query parameters.
    #[arg(long="param")]
    params: Vec<String>,
    /// Request timeout, seconds.
    #[arg(long, default_value_t=10)]
    timeout_seconds: u64,
    /// Maximum requests per second (global sequential rate limiter).
    #[arg(long, default_value_t=2.0)]
    rate: f64,
    /// Optional observed frequency value for CTT research; not measured by this scanner.
    #[arg(long)]
    observed_frequency_hz: Option<f64>,
    /// Write structured JSON findings to this path.
    #[arg(long)]
    json: Option<String>,
    /// Write a SARIF 2.1.0 report (for CI / code-scanning upload) to this path.
    #[arg(long)]
    sarif: Option<String>,
    /// Permit invalid TLS certificates (discouraged; use only in isolated labs).
    #[arg(long, default_value_t=false)]
    insecure_tls: bool,
}

#[derive(Debug, Clone)]
struct Sample {
    status: u16,
    body: String,
    elapsed: f64,
    server: String,
}
#[derive(Debug, Clone, Serialize)]
struct Finding {
    status: String,
    parameter: String,
    technique: String,
    confidence: f64,
    evidence: String,
    ctt_score: f64,
    /// Faithful numeric port of original C convergence equation for this evidence item.
    ctt_original_convergence: f64,
    /// Original C T-field amplification output, used only as prioritization metadata.
    ctt_amplified_latency: f64,
    ctt_t_field: f64,
}
#[derive(Debug, Serialize)]
struct Report {
    tool: &'static str,
    version: &'static str,
    target: String,
    method: Method,
    parameters_tested: Vec<String>,
    server_header: String,
    waf_indicators: Vec<String>,
    findings: Vec<Finding>,
    ctt_entropy_seed: u64,
    ctt_resonance_level: f64,
    ctt_convergence_score: f64,
    assessment_status: String,
    requests_sent: usize,
    note: &'static str,
}
struct Runner { client: Client, rate: f64, last_request: Option<Instant>, count: usize }

impl Runner {
    fn new(args: &Args) -> Result<Self, String> {
        if !args.rate.is_finite() || args.rate <= 0.0 || args.rate > 20.0 {
            return Err("--rate must be >0 and <=20 requests/second".into());
        }
        let mut builder = Client::builder()
            .timeout(Duration::from_secs(args.timeout_seconds.clamp(1, 60)))
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(concat!("Tesseract-CTT/", env!("CARGO_PKG_VERSION"), " (authorized security assessment)"));
        if args.insecure_tls { builder = builder.danger_accept_invalid_certs(true); }
        Ok(Self { client: builder.build().map_err(|e| format!("HTTP client: {e}"))?,
            rate: args.rate, last_request: None, count: 0 })
    }
    fn sample(&mut self, base: &Url, method: Method, params: &[(String,String)], changed: Option<(&str,&str)>) -> Result<Sample,String> {
        let mut url = base.clone();
        let mut pairs = params.to_vec();
        if let Some((key,value)) = changed {
            let item = pairs.iter_mut().find(|p| p.0 == key).ok_or_else(|| format!("parameter {key} absent"))?;
            item.1 = value.to_string();
        }
        url.set_query(None);
        if let Some(last) = self.last_request {
            let minimum = Duration::from_secs_f64(1.0 / self.rate);
            let elapsed = last.elapsed();
            if elapsed < minimum { std::thread::sleep(minimum - elapsed); }
        }
        let start = Instant::now();
        let response: Response = match method {
            Method::Get => {
                url.query_pairs_mut().extend_pairs(pairs.iter().map(|(k,v)|(k,v)));
                self.client.get(url).send()
            },
            Method::Post => self.client.post(url)
                .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                .form(&pairs).send(),
        }.map_err(|e| format!("request failed: {e}"))?;
        self.last_request = Some(Instant::now());
        self.count += 1;
        let status = response.status().as_u16();
        let server = response.headers().get(SERVER).and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
        let body = response.text().unwrap_or_default();
        Ok(Sample { status, body, elapsed: start.elapsed().as_secs_f64(), server })
    }
}

/// Canonicalize response text for differential analysis. Preserve meaningful body
/// content but suppress common request-independent volatility (timestamps, UUIDs,
/// CSRF/session tokens) that otherwise masks branch behavior. Exact probe reflection
/// is removed separately by `normalize_probe_response`.
fn normalize(body: &str) -> String {
    // Build a fresh output each pass so offsets cannot become stale after removal.
    let mut out = body.to_string();
    for (open, close) in [("<!--", "-->"), ("<script", "</script>"), ("<style", "</style>")] {
        let mut cursor = 0usize;
        loop {
            let lower = out.to_ascii_lowercase();
            if cursor >= lower.len() { break; }
            let Some(start_rel) = lower[cursor..].find(open) else { break; };
            let start = cursor + start_rel;
            let Some(end_rel) = lower[start..].find(close) else { break; };
            let end = start + end_rel + close.len();
            out.replace_range(start..end, " <VOLATILE> ");
            cursor = start + " <VOLATILE> ".len();
        }
    }
    out.split_whitespace().collect::<Vec<_>>().join(" ")
}
fn normalize_probe_response(body: &str, probe: &str) -> String {
    normalize(&body.replace(probe, "<PROBE>"))
}
/// Database-error fingerprints, most specific first: a body matching several
/// signatures is labelled by the earliest entry, so DBMS-specific phrases
/// precede generic ones ("sql syntax error", ODBC/JDBC wrappers). Signatures
/// are deliberately phrase-shaped (not bare product names) so documentation or
/// marketing pages that merely mention a database do not match; the lab
/// corpus tests measure this against benign pages. Matching is
/// case-insensitive. A match is diagnostic evidence only, never a finding by
/// itself: callers additionally require the baseline to be clean and the
/// signal to reproduce.
const SQL_ERROR_SIGNATURES: &[(&str, &str)] = &[
    // MySQL / MariaDB
    ("you have an error in your sql syntax", "MySQL syntax error"),
    ("check the manual that corresponds to your mysql server version", "MySQL syntax error"),
    ("check the manual that corresponds to your mariadb server version", "MariaDB syntax error"),
    ("mysqli_sql_exception", "MySQLi exception"),
    ("mysql_fetch", "MySQL fetch error"),
    ("mysqli_query", "MySQLi query error"),
    ("warning: mysql_", "MySQL PHP warning"),
    ("mysql_num_rows", "MySQL result error"),
    ("unknown column '", "MySQL unknown column"),
    // PostgreSQL
    ("syntax error at or near", "PostgreSQL syntax error"),
    ("unterminated quoted string at or near", "PostgreSQL unterminated string"),
    ("invalid input syntax for", "PostgreSQL invalid input syntax"),
    ("org.postgresql.util.psqlexception", "PostgreSQL JDBC exception"),
    ("npgsql.", "PostgreSQL Npgsql exception"),
    ("pg_query()", "PostgreSQL query error"),
    ("pg_exec", "PostgreSQL query error"),
    ("psql: error", "PostgreSQL psql error"),
    ("postgresql error:", "PostgreSQL error"),
    // SQLite
    ("sqlite_error", "SQLite SQLITE_ERROR database exception"),
    ("sqlite3::", "SQLite exception"),
    ("sqlite error:", "SQLite error"),
    ("unrecognized token:", "SQLite unrecognized token"),
    ("no such column:", "SQLite no such column"),
    ("no such table:", "SQLite no such table"),
    // Sybase (vendor wrapper precedes the generic syntax phrases below,
    // which Sybase ASE messages also contain)
    ("sybase message", "Sybase error"),
    ("adaptive server enterprise", "Sybase ASE error"),
    // Microsoft SQL Server / Access
    ("unclosed quotation mark", "SQL Server quotation error"),
    ("incorrect syntax near", "SQL Server syntax error"),
    ("conversion failed when converting", "SQL Server conversion error"),
    ("system.data.sqlclient.sqlexception", "SQL Server SqlClient exception"),
    ("microsoft ole db provider for sql server", "SQL Server OLE DB error"),
    ("odbc sql server driver", "SQL Server ODBC driver error"),
    ("sql server native client", "SQL Server native client error"),
    ("microsoft jet database engine", "MS Access Jet database error"),
    ("microsoft access driver", "MS Access driver error"),
    // Oracle (specific codes here; any other ORA-NNNNN via pattern below)
    ("ora-00933", "Oracle ORA-00933"),
    ("ora-01756", "Oracle ORA-01756"),
    ("ora-00942", "Oracle ORA-00942"),
    ("ora-00904", "Oracle ORA-00904"),
    ("ora-01722", "Oracle ORA-01722"),
    ("quoted string not properly terminated", "Oracle unterminated string"),
    // Other DBMS engines
    ("db2 sql error", "DB2 SQL error"),
    ("com.ibm.db2", "DB2 JDBC exception"),
    ("com.informix", "Informix JDBC exception"),
    ("informix odbc", "Informix ODBC error"),
    ("dynamic sql error", "Firebird dynamic SQL error"),
    ("isc error code", "Firebird ISC error"),
    ("org.h2.jdbc", "H2 JDBC exception"),
    ("org.apache.derby", "Derby JDBC exception"),
    ("org.hsqldb", "HSQLDB JDBC exception"),
    // Generic wrappers last: they say a database errored, not which one.
    ("java.sql.sqlexception", "JDBC SQLException"),
    ("pdoexception", "PDO database exception"),
    ("odbc sql", "ODBC SQL error"),
    ("sql syntax error", "SQL syntax error"),
];

fn sql_error(body: &str) -> Option<&'static str> {
    let b = body.to_ascii_lowercase();
    if let Some(label) = SQL_ERROR_SIGNATURES.iter()
        .find_map(|(sig, label)| b.contains(sig).then_some(*label)) {
        return Some(label);
    }
    // Pattern fingerprints a substring table cannot express: any Oracle
    // ORA-NNNNN code, and a well-formed SQLSTATE[XXXXX] class. Both require
    // the full code shape, so prose mentioning "ORA-" or "SQLSTATE" alone
    // does not match.
    if contains_code(&b, "ora-", 5, |c| c.is_ascii_digit()) {
        return Some("Oracle ORA error code");
    }
    let bytes = b.as_bytes();
    if b.match_indices("sqlstate[").any(|(i, _)| {
        let code = i + "sqlstate[".len();
        bytes.len() > code + 5
            && bytes[code..code + 5].iter().all(|c| c.is_ascii_alphanumeric())
            && bytes[code + 5] == b']'
    }) {
        return Some("SQLSTATE database exception");
    }
    None
}

/// True when `prefix` occurs followed by exactly `width` bytes all satisfying
/// `ok` (the byte after the code, if any, is not checked here).
fn contains_code(body: &str, prefix: &str, width: usize, ok: impl Fn(u8) -> bool) -> bool {
    let bytes = body.as_bytes();
    body.match_indices(prefix).any(|(i, _)| {
        let start = i + prefix.len();
        bytes.len() >= start + width && bytes[start..start + width].iter().all(|&c| ok(c))
    })
}
fn original_ctt_metrics(xi: f64, elapsed: f64) -> (f64, f64, f64) {
    let observation = ctt::OriginalObservation {
        xi,
        psi: (-xi * xi).exp(),
        response_seconds: elapsed.max(0.0),
        is_vulnerable: true,
    };
    let convergence = ctt::original_convergence(&[observation]);
    let (amplified_latency, t_field, _priority) = ctt::amplification(elapsed, observation.psi, true);
    (convergence, amplified_latency, t_field)
}

#[cfg(test)]
fn boolean_evidence(base: &Sample, yes: &Sample, no: &Sample) -> bool {
    if base.status != yes.status || base.status != no.status { return false; }
    let b = normalize(&base.body); let y = normalize(&yes.body); let n = normalize(&no.body);
    !b.is_empty() && y != n && (y == b || n == b)
}

/// Detect a same-status, reproducible branch split. Unlike `boolean_evidence`,
/// this accepts cases where neither branch resembles the baseline (for example,
/// a page whose baseline is an empty result and whose true/false branches are
/// both application-generated result pages). This remains candidate evidence.
#[cfg(test)]
fn branch_differential(base: &Sample, yes: &Sample, no: &Sample) -> bool {
    if base.status != yes.status || yes.status != no.status { return false; }
    let y = normalize(&yes.body);
    let n = normalize(&no.body);
    !y.is_empty() && !n.is_empty() && y != n
}

/// Require both true and false branches to reproduce exactly (normalized body
/// and HTTP status) before promoting a differential to a stable candidate.
#[cfg(test)]
fn stable_branch_differential(
    base: &Sample, yes: &Sample, no: &Sample, yes_repeat: &Sample, no_repeat: &Sample,
) -> bool {
    let same = |a: &Sample, b: &Sample| a.status == b.status && normalize(&a.body) == normalize(&b.body);
    base.status == yes.status
        && base.status == no.status
        && same(yes, yes_repeat)
        && same(no, no_repeat)
        && branch_differential(base, yes, no)
        && branch_differential(base, yes_repeat, no_repeat)
}

/// Differential analysis with reflected-input neutralization. Applications that echo a
/// submitted value can produce different bodies for true/false payloads without SQL
/// evaluation. Remove each exact probe string before comparing branch bodies.
fn branch_differential_inputs(base: &Sample, yes: &Sample, no: &Sample, yes_input: &str, no_input: &str) -> bool {
    if base.status != yes.status || yes.status != no.status { return false; }
    let y = normalize_probe_response(&yes.body, yes_input);
    let n = normalize_probe_response(&no.body, no_input);
    !y.is_empty() && !n.is_empty() && y != n
}

fn stable_branch_differential_inputs(
    base: &Sample, yes: &Sample, no: &Sample, yes_repeat: &Sample, no_repeat: &Sample,
    yes_input: &str, no_input: &str,
) -> bool {
    let same = |a: &Sample, b: &Sample| a.status == b.status && normalize(&a.body) == normalize(&b.body);
    base.status == yes.status && base.status == no.status
        && same(yes, yes_repeat) && same(no, no_repeat)
        && branch_differential_inputs(base, yes, no, yes_input, no_input)
        && branch_differential_inputs(base, yes_repeat, no_repeat, yes_input, no_input)
}
fn waf_indicators(sample: &Sample) -> Vec<String> {
    let body = sample.body.to_ascii_lowercase();
    let mut found = BTreeSet::new();
    for (sig,name) in [
        ("cloudflare", "Cloudflare indicator"), ("akamai", "Akamai indicator"),
        ("request blocked", "generic request-block page"), ("access denied", "generic access-denied page"),
        ("web application firewall", "WAF phrase"), ("mod_security", "ModSecurity indicator"),
        ("incident id", "incident-ID block page"), ("sucuri", "Sucuri indicator"),
    ] { if body.contains(sig) || sample.server.to_ascii_lowercase().contains(sig) { found.insert(name.to_string()); } }
    found.into_iter().collect()
}
fn run_parameter(runner: &mut Runner, url: &Url, method: Method, params: &[(String,String)], param: &str, nonce: u64, frequency: Option<f64>) -> Result<Vec<Finding>,String> {
    let baseline_a = runner.sample(url,method,params,None)?;
    let baseline_b = runner.sample(url,method,params,None)?;
    // Skip if baseline is unstable: the test would otherwise produce unreliable inference.
    if baseline_a.status != baseline_b.status || normalize(&baseline_a.body) != normalize(&baseline_b.body) {
        eprintln!("  baseline unstable for {param}; skipping inference");
        return Ok(vec![]);
    }
    let baseline = baseline_a;
    let mut observations = Vec::new();
    let mut findings = Vec::new();

    let quote = runner.sample(url,method,params,Some((param,"'")))?;
    let baseline_has_sql_error = sql_error(&baseline.body).is_some();
    // SQL error text alone is not a vulnerability verdict: frameworks can surface
    // parser errors for malformed input even when the input is not injectable.
    if let Some(label) = sql_error(&quote.body) {
        if !baseline_has_sql_error {
            // Error-based evidence is only elevated when a controlled quote probe
            // introduces a recognizable DB error and the same signal repeats.
            let quote_repeat = runner.sample(url, method, params, Some((param, "'")))?;
            let repeated_label = sql_error(&quote_repeat.body);
            let stable_error = quote.status == quote_repeat.status
                && repeated_label == Some(label)
                && normalize(&quote.body) == normalize(&quote_repeat.body);
            if stable_error {
                observations.push(ctt::Observation {
                    xi: 0.24,
                    response_seconds: (quote.elapsed + quote_repeat.elapsed) / 2.0,
                    evidence: 0.58,
                });
                let score = ctt::score(&observations, frequency).normalized_score;
                findings.push(Finding {
                    status: "candidate".into(),
                    parameter: param.into(),
                    technique: "error-based (repeatable DB error after quote probe)".into(),
                    confidence: 0.42,
                    evidence: format!("{label} appeared after a quote probe and reproduced on a second request; baseline had no matching DB error. Diagnostic candidate only; syntax errors alone do not prove exploitable SQL injection."),
                    ctt_score: score,
                    ctt_original_convergence: original_ctt_metrics(0.24, (quote.elapsed + quote_repeat.elapsed) / 2.0).0,
                    ctt_amplified_latency: original_ctt_metrics(0.24, (quote.elapsed + quote_repeat.elapsed) / 2.0).1,
                    ctt_t_field: original_ctt_metrics(0.24, (quote.elapsed + quote_repeat.elapsed) / 2.0).2,
                });
            } else {
                eprintln!("  unstable database-error signal on {param}: {label}; not counted");
            }
        }
    }

    // Benign UNION marker check: it does not request schema, rows, or secrets.
    // A candidate requires both a visible marker and repeatable response behavior.
    let union_value = "' UNION SELECT 741,852,963 -- ";
    let union_a = runner.sample(url, method, params, Some((param, union_value)))?;
    let marker = ["741", "852", "963"];
    let marker_present = marker.iter().all(|m| union_a.body.contains(m));
    if marker_present && union_a.status < 500 && normalize(&union_a.body) != normalize(&baseline.body) {
        let union_b = runner.sample(url, method, params, Some((param, union_value)))?;
        let repeated_marker = marker.iter().all(|m| union_b.body.contains(m));
        if union_a.status == union_b.status && repeated_marker
            && normalize(&union_a.body) == normalize(&union_b.body) {
            observations.push(ctt::Observation {
                xi: 0.66,
                response_seconds: (union_a.elapsed + union_b.elapsed) / 2.0,
                evidence: 0.72,
            });
            let score = ctt::score(&observations, frequency).normalized_score;
            findings.push(Finding {
                status: "candidate".into(), parameter: param.into(),
                technique: "union-based (benign constant marker reflection)".into(),
                confidence: 0.60,
                evidence: "three harmless numeric marker constants appeared in a changed, repeatable response; this is a candidate and requires manual confirmation".into(),
                ctt_score: score,
                ctt_original_convergence: original_ctt_metrics(0.66, (union_a.elapsed + union_b.elapsed) / 2.0).0,
                ctt_amplified_latency: original_ctt_metrics(0.66, (union_a.elapsed + union_b.elapsed) / 2.0).1,
                ctt_t_field: original_ctt_metrics(0.66, (union_a.elapsed + union_b.elapsed) / 2.0).2,
            });
        }
    }
    // Two benign Boolean probe contexts are evaluated. Each branch is sampled
    // twice and only repeatable, same-status true/false separation is reportable.
    let n = nonce & 0x7fff_ffff;
    let n_false = n.wrapping_add(1);
    let probe_families = [
        ("quoted-boolean", format!("' OR {n}={n} -- "), format!("' OR {n}={n_false} -- ")),
        ("numeric-boolean", format!("1 AND {n}={n}"), format!("1 AND {n}={n_false}")),
    ];
    for (family, yes_value, no_value) in probe_families {
        let yes = runner.sample(url,method,params,Some((param,&yes_value)))?;
        let no = runner.sample(url,method,params,Some((param,&no_value)))?;

        // SQL parser errors in one or both branches are signals, not verdicts.
        if !baseline_has_sql_error
            && (sql_error(&yes.body).is_some() || sql_error(&no.body).is_some())
            && !branch_differential_inputs(&baseline, &yes, &no, &yes_value, &no_value) {
            eprintln!("  {family} database-error signal on {param} (HTTP {} / {}), without branch split; not counted", yes.status, no.status);
        }

        if branch_differential_inputs(&baseline,&yes,&no,&yes_value,&no_value) {
            let yes_repeat = runner.sample(url,method,params,Some((param,&yes_value)))?;
            let no_repeat = runner.sample(url,method,params,Some((param,&no_value)))?;
            if stable_branch_differential_inputs(&baseline,&yes,&no,&yes_repeat,&no_repeat,&yes_value,&no_value) {
                observations.push(ctt::Observation {
                    xi: if family == "quoted-boolean" { 0.38 } else { 0.52 },
                    response_seconds:(yes.elapsed+no.elapsed+yes_repeat.elapsed+no_repeat.elapsed)/4.0,
                    evidence:0.86,
                });
                let score = ctt::score(&observations,frequency).normalized_score;
                findings.push(Finding {
                    status:"candidate".into(), parameter:param.into(),
                    technique:format!("boolean-based ({family}, stable differential)"), confidence:0.78,
                    evidence:"true/false branches separated with matching HTTP status and each branch reproduced on a repeat; candidate only, manual confirmation required".into(),
                    ctt_score:score,
                    ctt_original_convergence: original_ctt_metrics(if family == "quoted-boolean" { 0.38 } else { 0.52 }, (yes.elapsed+no.elapsed+yes_repeat.elapsed+no_repeat.elapsed)/4.0).0,
                    ctt_amplified_latency: original_ctt_metrics(if family == "quoted-boolean" { 0.38 } else { 0.52 }, (yes.elapsed+no.elapsed+yes_repeat.elapsed+no_repeat.elapsed)/4.0).1,
                    ctt_t_field: original_ctt_metrics(if family == "quoted-boolean" { 0.38 } else { 0.52 }, (yes.elapsed+no.elapsed+yes_repeat.elapsed+no_repeat.elapsed)/4.0).2,
                });
            }
        }
    }
    Ok(findings)
}

/// Small dependency-free HTML form reader: extracts the first form's action and
/// enabled input controls. It intentionally does not execute page scripts.
/// Parse a tag's attributes as (name, value) pairs; boolean attributes
/// (disabled, checked, selected, ...) get `None`. Quoted values may contain
/// `>` and whitespace, so callers must pass a quote-aware tag slice (see
/// `html_tag_end`) rather than everything up to the first `>`.
fn html_attrs(tag: &str) -> Vec<(String, Option<String>)> {
    let bytes = tag.as_bytes(); let mut i = 0usize; let mut attrs = Vec::new();
    // Skip `<`, an optional `/`, and the tag name itself.
    while i < bytes.len() && (bytes[i] == b'<' || bytes[i] == b'/') { i += 1; }
    while i < bytes.len() && !bytes[i].is_ascii_whitespace() && bytes[i] != b'>' && bytes[i] != b'/' { i += 1; }
    while i < bytes.len() {
        while i < bytes.len() && (bytes[i].is_ascii_whitespace() || bytes[i] == b'/' || bytes[i] == b'>') { i += 1; }
        let start = i;
        while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || matches!(bytes[i], b'-' | b'_' | b':' | b'.')) { i += 1; }
        if start == i { i += 1; continue; }
        let key = tag[start..i].to_ascii_lowercase();
        while i < bytes.len() && bytes[i].is_ascii_whitespace() { i += 1; }
        if i >= bytes.len() || bytes[i] != b'=' { attrs.push((key, None)); continue; }
        i += 1; while i < bytes.len() && bytes[i].is_ascii_whitespace() { i += 1; }
        if i >= bytes.len() { attrs.push((key, Some(String::new()))); break; }
        let value = if bytes[i] == b'\'' || bytes[i] == b'"' {
            let q = bytes[i]; i += 1; let startv = i;
            while i < bytes.len() && bytes[i] != q { i += 1; }
            let v = tag[startv..i].to_string(); if i < bytes.len() { i += 1; } v
        } else {
            let startv = i; while i < bytes.len() && !bytes[i].is_ascii_whitespace() && bytes[i] != b'>' { i += 1; }
            tag[startv..i].to_string()
        };
        attrs.push((key, Some(value)));
    }
    attrs
}
fn html_attr(tag: &str, wanted: &str) -> Option<String> {
    html_attrs(tag).into_iter().find(|(k, _)| k.eq_ignore_ascii_case(wanted)).and_then(|(_, v)| v)
}
/// True only when `wanted` is present as an attribute name. A word inside a
/// quoted value (`value="not disabled"`, `data-note="checked"`) must not
/// count, which a whitespace token scan would get wrong.
fn html_has_attr(tag: &str, wanted: &str) -> bool {
    html_attrs(tag).iter().any(|(k, _)| k.eq_ignore_ascii_case(wanted))
}
/// Index just past the `>` closing the tag at `start`, ignoring `>` inside
/// single- or double-quoted attribute values (`value="2 > 1"`).
fn html_tag_end(body: &str, start: usize) -> usize {
    let bytes = body.as_bytes(); let mut i = start; let mut quote: Option<u8> = None;
    while i < bytes.len() {
        match quote {
            Some(q) => { if bytes[i] == q { quote = None; } }
            None => match bytes[i] {
                b'\'' | b'"' => quote = Some(bytes[i]),
                b'>' => return i + 1,
                _ => {}
            },
        }
        i += 1;
    }
    body.len()
}
/// Find `<name` as a real tag: the byte after the name must end the tag
/// name (whitespace, `/`, or `>`), so `<formatting>` is not a `<form>`
/// and `<inputx>` is not an `<input>`. `lower` is the ASCII-lowercased
/// body, whose byte offsets match the original.
fn find_open_tag(lower: &str, name: &str, from: usize) -> Option<usize> {
    let needle = format!("<{name}"); let bytes = lower.as_bytes(); let mut pos = from;
    while let Some(rel) = lower[pos..].find(&needle) {
        let start = pos + rel; let after = start + needle.len();
        if after >= bytes.len() || bytes[after].is_ascii_whitespace() || bytes[after] == b'>' || bytes[after] == b'/' {
            return Some(start);
        }
        pos = start + 1;
    }
    None
}
/// Find `</name` allowing whitespace before `>` (`</form >` is valid HTML).
fn find_close_tag(lower: &str, name: &str, from: usize) -> Option<usize> {
    let needle = format!("</{name}"); let bytes = lower.as_bytes(); let mut pos = from;
    while let Some(rel) = lower[pos..].find(&needle) {
        let start = pos + rel; let after = start + needle.len();
        if after >= bytes.len() || bytes[after].is_ascii_whitespace() || bytes[after] == b'>' {
            return Some(start);
        }
        pos = start + 1;
    }
    None
}
/// Blank out regions that are not markup a browser would submit: HTML
/// comments, `<script>`/`<style>` element contents (form-shaped strings in
/// JS/CSS are data, not controls), and `<template>` contents (inert until
/// cloned by script, which discovery does not run). A commented-out or
/// script-embedded `<form>` must not be discovered ahead of the real one,
/// and commented-out inputs inside a real form must not be probed.
/// The result has the same byte length as the input (masked bytes become
/// spaces, newlines kept), so offsets still line up. Tag scanning is
/// quote-aware, so `<!--` inside a quoted attribute value masks nothing,
/// and `<textarea>`/`<title>` contents (RCDATA, where tags are literal
/// text) are left untouched so a textarea's value survives verbatim.
fn mask_non_markup(body: &str) -> String {
    let lower = body.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    let mut masked = body.as_bytes().to_vec();
    let mut pos = 0usize;
    while pos < bytes.len() {
        let Some(rel) = lower[pos..].find('<') else { break };
        let start = pos + rel;
        // Region to blank, if this `<` opens a non-markup region.
        let region_end = if lower[start..].starts_with("<!--") {
            Some(match lower[start + 4..].find("-->") {
                Some(end) => start + 4 + end + 3,
                None => bytes.len(),
            })
        } else if ["script", "style"].iter().any(|name| {
            find_open_tag(&lower, name, start) == Some(start)
        }) {
            let name = if find_open_tag(&lower, "script", start) == Some(start) { "script" } else { "style" };
            let content = html_tag_end(body, start);
            Some(match find_close_tag(&lower, name, content) {
                Some(close) => html_tag_end(body, close),
                None => bytes.len(),
            })
        } else if find_open_tag(&lower, "template", start) == Some(start) {
            // Templates nest; blank through the matching close tag.
            let mut depth = 1usize;
            let mut scan = html_tag_end(body, start);
            let mut end = bytes.len();
            while depth > 0 {
                let next_open = find_open_tag(&lower, "template", scan);
                let next_close = find_close_tag(&lower, "template", scan);
                match (next_open, next_close) {
                    (Some(open), Some(close)) if open < close => {
                        depth += 1;
                        scan = html_tag_end(body, open);
                    }
                    (_, Some(close)) => {
                        depth -= 1;
                        scan = html_tag_end(body, close);
                        if depth == 0 { end = scan; }
                    }
                    _ => break,
                }
            }
            Some(end)
        } else {
            None
        };
        if let Some(end) = region_end {
            for byte in &mut masked[start..end] {
                if *byte != b'\n' && *byte != b'\r' { *byte = b' '; }
            }
            pos = end;
            continue;
        }
        // RCDATA: tags inside textarea/title are literal text; skip the
        // whole element so its content is neither masked nor mistaken
        // for controls by this scan.
        if let Some(name) = ["textarea", "title"].iter()
            .find(|name| find_open_tag(&lower, name, start) == Some(start))
        {
            let content = html_tag_end(body, start);
            pos = match find_close_tag(&lower, name, content) {
                Some(close) => html_tag_end(body, close),
                None => bytes.len(),
            };
            continue;
        }
        // Ordinary tag (or stray `<` in text): skip it quote-aware so a
        // `<script>`/`<!--` inside a quoted attribute value is data.
        let next = bytes.get(start + 1).copied().unwrap_or(b' ');
        pos = if next.is_ascii_alphabetic() || matches!(next, b'/' | b'!' | b'?') {
            html_tag_end(body, start)
        } else {
            start + 1
        };
    }
    // Masked bytes are ASCII spaces; untouched bytes are the original
    // UTF-8, so the result is always valid UTF-8.
    String::from_utf8(masked).unwrap_or_else(|_| body.to_string())
}
fn html_form_method(body: &str) -> Option<Method> {
    let masked = mask_non_markup(body);
    let body = &masked;
    let lower = body.to_ascii_lowercase();
    let fs = find_open_tag(&lower, "form", 0)?;
    let fe = html_tag_end(body, fs);
    let value = html_attr(&body[fs..fe], "method").unwrap_or_else(|| "get".into());
    match value.trim().to_ascii_lowercase().as_str() {
        "post" => Some(Method::Post),
        "get" => Some(Method::Get),
        _ => None,
    }
}
fn decode_html_entities(value: &str) -> String {
    value.replace("&amp;", "&").replace("&quot;", "\"")
        .replace("&#39;", "'").replace("&lt;", "<").replace("&gt;", ">")
}
fn first_html_form(body: &str) -> Option<(String, Vec<(String,String)>)> {
    let masked = mask_non_markup(body);
    let body = &masked;
    let lower = body.to_ascii_lowercase();
    let fs = find_open_tag(&lower, "form", 0)?; let fe = html_tag_end(body, fs);
    let form_tag = &body[fs..fe];
    let action = decode_html_entities(&html_attr(form_tag, "action").unwrap_or_default());
    let form_end = find_close_tag(&lower, "form", fe).unwrap_or(body.len());
    let section = &body[fe..form_end]; let low_section = section.to_ascii_lowercase();
    // Textarea contents are literal text: an `<input>`/`<select>` spelled
    // inside a textarea's value is data, not a control.
    let mut textarea_ranges: Vec<(usize, usize)> = Vec::new();
    {
        let mut scan = 0usize;
        while let Some(start) = find_open_tag(&low_section, "textarea", scan) {
            let content = html_tag_end(section, start);
            let end = match find_close_tag(&low_section, "textarea", content) {
                Some(close) => html_tag_end(section, close),
                None => section.len(),
            };
            textarea_ranges.push((start, end));
            scan = end;
        }
    }
    let in_textarea = |at: usize| textarea_ranges.iter().any(|(a, b)| at >= *a && at < *b);
    let mut fields = Vec::new(); let mut pos = 0usize;
    while let Some(start) = find_open_tag(&low_section, "input", pos) {
        let end = html_tag_end(section, start);
        if in_textarea(start) { pos = end; continue; }
        let tag = &section[start..end]; pos = end;
        if html_has_attr(tag, "disabled") { continue; }
        let Some(name) = html_attr(tag,"name").map(|n| decode_html_entities(&n)) else { continue; };
        if name.is_empty() || name.len() > 256 { continue; }
        let typ = html_attr(tag,"type").unwrap_or_else(||"text".into()).to_ascii_lowercase();
        if typ == "submit" || typ == "button" || typ == "reset" || typ == "file" || typ == "image" { continue; }
        let has_checked = html_has_attr(tag, "checked");
        if (typ == "checkbox" || typ == "radio") && !has_checked { continue; }
        let raw_value = html_attr(tag,"value").unwrap_or_else(|| if typ == "checkbox" { "on".into() } else { String::new() });
        let value = decode_html_entities(&raw_value);
        fields.push((name,value));
    }
    // Textareas are successful controls and can carry user-provided values.
    pos = 0;
    while let Some(start) = find_open_tag(&low_section, "textarea", pos) {
        let tag_end = html_tag_end(section, start);
        let tag = &section[start..tag_end];
        pos = tag_end;
        let close = find_close_tag(&low_section, "textarea", pos).unwrap_or(section.len());
        let name = html_attr(tag, "name").map(|n| decode_html_entities(&n));
        if let Some(name) = name {
            if !html_has_attr(tag, "disabled") && !name.is_empty() && name.len() <= 256 {
                fields.push((name, decode_html_entities(section[pos..close].trim())));
            }
        }
        pos = html_tag_end(section, close);
    }
    // Selects: use selected option, or the first option when none is marked selected.
    pos = 0;
    while let Some(start) = find_open_tag(&low_section, "select", pos) {
        let tag_end = html_tag_end(section, start);
        if in_textarea(start) { pos = tag_end; continue; }
        let tag = &section[start..tag_end];
        pos = tag_end;
        let close = find_close_tag(&low_section, "select", pos).unwrap_or(section.len());
        let Some(name) = html_attr(tag, "name").map(|n| decode_html_entities(&n)) else { pos = html_tag_end(section, close); continue; };
        if !html_has_attr(tag, "disabled") && !name.is_empty() && name.len() <= 256 {
            let options = &section[pos..close];
            let lower_options = options.to_ascii_lowercase();
            let mut option_pos = 0usize;
            let is_multiple = html_has_attr(tag, "multiple");
            let mut first_value: Option<String> = None;
            let mut selected_values: Vec<String> = Vec::new();
            while let Some(option_start) = find_open_tag(&lower_options, "option", option_pos) {
                let option_tag_end = html_tag_end(options, option_start);
                let option_tag = &options[option_start..option_tag_end];
                let option_close = find_close_tag(&lower_options, "option", option_tag_end).unwrap_or(options.len());
                let option_text = options[option_tag_end..option_close].trim();
                let value = decode_html_entities(&html_attr(option_tag, "value").unwrap_or_else(|| option_text.to_string()));
                if first_value.is_none() { first_value = Some(value.clone()); }
                let selected = html_has_attr(option_tag, "selected");
                let disabled = html_has_attr(option_tag, "disabled");
                if selected && !disabled { selected_values.push(value); }
                option_pos = html_tag_end(options, option_close);
                if option_pos >= options.len() { break; }
            }
            if selected_values.is_empty() { if let Some(value) = first_value { fields.push((name, value)); } }
            else if is_multiple { for value in selected_values { fields.push((name.clone(), value)); } }
            else if let Some(value) = selected_values.into_iter().next() { fields.push((name, value)); }
        }
        pos = html_tag_end(section, close);
    }
    if fields.is_empty() { None } else { Some((action,fields)) }
}


/// Stable SARIF rule catalogue. Findings are candidates for manual
/// validation, so every result is level `warning` / kind `review` — never
/// an error-level verdict. The technique strings produced by
/// `run_parameter` map onto these ids by prefix; anything unrecognised
/// falls back to the generic candidate rule rather than being dropped.
const SARIF_RULES: &[(&str, &str, &str)] = &[
    ("tesseract/error-based-sqli-candidate", "ErrorBasedSqliCandidate",
     "Repeatable database error after a quote probe (candidate, manual validation required)"),
    ("tesseract/union-based-sqli-candidate", "UnionBasedSqliCandidate",
     "Benign constant UNION markers reflected in a repeatable changed response (candidate, manual validation required)"),
    ("tesseract/boolean-based-sqli-candidate", "BooleanBasedSqliCandidate",
     "Stable true/false Boolean branch differential (candidate, manual validation required)"),
    ("tesseract/sqli-candidate", "SqliCandidate",
     "SQL-injection verification candidate (manual validation required)"),
];

fn sarif_rule_index(technique: &str) -> usize {
    if technique.starts_with("error-based") { 0 }
    else if technique.starts_with("union-based") { 1 }
    else if technique.starts_with("boolean-based") { 2 }
    else { 3 }
}

/// FNV-1a fingerprint so code-scanning tools can deduplicate the same
/// candidate across runs. Keyed on target/method/parameter/technique only:
/// evidence wording and scores may change between versions without the
/// finding looking new, and no probe payload or response body is included.
fn sarif_fingerprint(report: &Report, finding: &Finding) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for part in [&report.target, &format!("{:?}", report.method), &finding.parameter, &finding.technique] {
        for byte in part.bytes().chain(std::iter::once(0u8)) {
            hash ^= u64::from(byte);
            hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        }
    }
    format!("{hash:016x}")
}

/// SARIF 2.1.0 rendering of the same report the JSON writer emits. The
/// target URI is the query-stripped URL already stored on the report, so
/// parameter values never leak into a code-scanning upload.
fn sarif_report(report: &Report) -> serde_json::Value {
    let rules: Vec<serde_json::Value> = SARIF_RULES.iter().map(|(id, name, text)| {
        serde_json::json!({
            "id": id,
            "name": name,
            "shortDescription": { "text": text },
            "fullDescription": { "text": format!("{text}. Tesseract CTT reports candidates only: a database error, marker reflection, or branch differential is evidence for manual validation, not proof of exploitable SQL injection.") },
            "defaultConfiguration": { "level": "warning" },
            "properties": { "tags": ["security", "sql-injection", "candidate"] }
        })
    }).collect();
    let results: Vec<serde_json::Value> = report.findings.iter().map(|finding| {
        let rule_index = sarif_rule_index(&finding.technique);
        serde_json::json!({
            "ruleId": SARIF_RULES[rule_index].0,
            "ruleIndex": rule_index,
            "level": "warning",
            "kind": "review",
            "message": { "text": format!(
                "Candidate SQL injection in parameter '{}' via {} (confidence {:.2}): {}",
                finding.parameter, finding.technique, finding.confidence, finding.evidence) },
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": { "uri": report.target }
                },
                "logicalLocations": [{ "name": finding.parameter, "kind": "parameter" }]
            }],
            "partialFingerprints": { "tesseract/v1": sarif_fingerprint(report, finding) },
            "properties": {
                "status": finding.status,
                "parameter": finding.parameter,
                "technique": finding.technique,
                "confidence": finding.confidence,
                "cttScore": finding.ctt_score,
                "cttOriginalConvergence": finding.ctt_original_convergence
            }
        })
    }).collect();
    serde_json::json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": { "driver": {
                "name": report.tool,
                "version": report.version,
                "semanticVersion": report.version,
                "informationUri": "https://github.com/SimoesCTT/Tesseract-CTT-Rust",
                "rules": rules
            } },
            "invocations": [{
                "executionSuccessful": true,
                "properties": {
                    "assessmentStatus": report.assessment_status,
                    "parametersTested": report.parameters_tested,
                    "requestsSent": report.requests_sent,
                    "wafIndicators": report.waf_indicators,
                    "note": report.note
                }
            }],
            "results": results
        }]
    })
}

fn run() -> Result<i32,String> {
    let args = Args::parse();
    let url = Url::parse(&args.url).map_err(|e| format!("invalid URL: {e}"))?;
    if !matches!(url.scheme(),"http"|"https") { return Err("only http/https targets accepted".into()); }
    let host = url.host_str().ok_or("URL missing hostname")?;
    if !host.eq_ignore_ascii_case(&args.authorize_host) {
        return Err(format!("scope authorization mismatch: target host '{host}' must exactly match --authorize-host"));
    }
    if !url.username().is_empty() || url.password().is_some() { return Err("credentials embedded in URL are not accepted".into()); }
    let mut target_url = url.clone();
    let mut discovered_form_method: Option<Method> = None;
    let mut params: Vec<(String,String)> = url.query_pairs().map(|(k,v)|(k.into_owned(),v.into_owned())).collect();
    // When the URL has no query parameters, fetch it once and discover controls
    // from its first HTML form, matching the original C program's form parsing.
    if params.is_empty() {
        let mut discovery_builder = Client::builder().timeout(Duration::from_secs(args.timeout_seconds.clamp(1,60)))
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(concat!("Tesseract-CTT/", env!("CARGO_PKG_VERSION"), " (authorized security assessment)"));
        if args.insecure_tls { discovery_builder = discovery_builder.danger_accept_invalid_certs(true); }
        let discovery = discovery_builder.build().map_err(|e|format!("HTTP client: {e}"))?;
        let response = discovery.get(url.clone()).send().map_err(|e|format!("form discovery request failed: {e}"))?;
        let body = response.text().unwrap_or_default();
        if let Some((action, discovered)) = first_html_form(&body) {
            discovered_form_method = html_form_method(&body);
            params = discovered;
            if !action.is_empty() { target_url = url.join(&action).map_err(|e|format!("invalid form action: {e}"))?; }
            let form_host = target_url.host_str().ok_or("form action has no host")?;
            if !form_host.eq_ignore_ascii_case(host) { return Err(format!("form action host '{form_host}' leaves authorized scope host '{host}'")); }
            println!("Discovered {} form field(s) from HTML form action {}",params.len(),target_url.path());
        }
    }
    if params.is_empty() { return Err("no URL query parameters or enabled input fields found in first HTML form; use a parameterized URL".into()); }
    let mut selected: Vec<String> = Vec::new();
    for name in if args.params.is_empty() { params.iter().map(|x|x.0.clone()).collect::<Vec<_>>() } else { args.params.clone() } {
        if !selected.contains(&name) { selected.push(name); }
    }
    for param in &selected {
        if !params.iter().any(|x| &x.0 == param) { return Err(format!("--param '{param}' not present among discovered query/form parameters")); }
    }
    let method = args.method.or(discovered_form_method).unwrap_or(Method::Get);
    let nonce = OsRng.next_u64();
    let mut runner = Runner::new(&args)?;
    println!("Tesseract CTT v{} | authorized scope host: {}", env!("CARGO_PKG_VERSION"), host);
    println!("Profile: non-destructive verification | sequential rate limit: {:.2} req/s",args.rate);
    let mut findings = Vec::new();
    for param in &selected {
        println!("Assessing parameter: {param}");
        findings.extend(run_parameter(&mut runner,&target_url,method,&params,param,nonce,args.observed_frequency_hz)?);
    }
    let baseline = runner.sample(&target_url,method,&params,None)?;
    let waf = waf_indicators(&baseline);
    let mut safe_target = target_url.clone();
    safe_target.set_query(None);
    let report = Report {
        tool:"Tesseract CTT", version:env!("CARGO_PKG_VERSION"), target:safe_target.to_string(), method,
        parameters_tested:selected, server_header:baseline.server, waf_indicators:waf,
        findings:findings.clone(), ctt_entropy_seed:nonce, ctt_resonance_level:0.5,
        ctt_convergence_score: if findings.is_empty() { 0.0 } else { findings.iter().map(|f|f.ctt_original_convergence).sum::<f64>() / findings.len() as f64 },
        assessment_status: if findings.is_empty() { "inconclusive".into() } else { "candidate".into() }, requests_sent:runner.count,
        note:"Authorized assessment only. SQL error strings alone are diagnostic, never findings. CTT score is computational evidence fusion, not a physical-resonance measurement. This release intentionally excludes destructive statements, time-delay payloads, schema/row extraction, and automated database enumeration.",
    };
    if let Some(path) = args.json {
        std::fs::write(&path,serde_json::to_vec_pretty(&report).map_err(|e|e.to_string())?)
            .map_err(|e|format!("cannot write JSON report {path}: {e}"))?;
        println!("JSON report written: {path}");
    }
    if let Some(path) = args.sarif {
        std::fs::write(&path,serde_json::to_vec_pretty(&sarif_report(&report)).map_err(|e|e.to_string())?)
            .map_err(|e|format!("cannot write SARIF report {path}: {e}"))?;
        println!("SARIF report written: {path}");
    }
    println!("Assessment status: {}", report.assessment_status);
    if report.findings.is_empty() { println!("No positive SQLi evidence from the enabled probes; assessment remains inconclusive."); }
    else {
        println!("{} candidate finding(s):",report.findings.len());
        for f in &report.findings { println!(" [{} {:.2}] parameter={} CTT={:.3} original-convergence={:.5} amplified-latency={:.5} T-field={:.5}: {}",f.technique,f.confidence,f.parameter,f.ctt_score,f.ctt_original_convergence,f.ctt_amplified_latency,f.ctt_t_field,f.evidence); }
    }
    println!("Requests: {} | Server: {} | WAF indicators: {}",report.requests_sent,report.server_header,report.waf_indicators.join(", "));
    println!("CTT resonance level: {:.2} | original convergence aggregate: {:.6} | entropy seed: {}", report.ctt_resonance_level, report.ctt_convergence_score, report.ctt_entropy_seed);
    println!("Probe profile excludes destructive actions, data extraction, and time-delay probes.");
    // Exit 1 when candidate findings exist so CI can gate on them; 0 = clean/inconclusive, 2 = error.
    Ok(if report.findings.is_empty() { 0 } else { 1 })
}
fn main() {
    match run() {
        Ok(code) => std::process::exit(code),
        Err(e) => { eprintln!("error: {e}"); std::process::exit(2); }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn sample(status:u16,body:&str)->Sample { Sample{status,body:body.into(),elapsed:0.02,server:"".into()} }
    #[test] fn discovers_form_action_and_fields() {
        let html = r#"<form action="/search" method="post"><input name="q" value="abc"><input type="hidden" name="csrf" value="token"><input type="submit" name="go" value="Go"></form>"#;
        let (action, fields) = first_html_form(html).unwrap();
        assert_eq!(action, "/search");
        assert_eq!(fields, vec![("q".to_string(),"abc".to_string()),("csrf".to_string(),"token".to_string())]);
    }
    #[test] fn form_discovery_skips_disabled_and_submit_controls() {
        let html = r#"<form><input name="active"><input name="disabled" disabled><input name="submit" type="submit"></form>"#;
        let (_, fields) = first_html_form(html).unwrap();
        assert_eq!(fields.len(), 1);
        assert_eq!(fields[0].0, "active");
    }
    #[test] fn form_discovery_ignores_tag_name_prefix_collisions() {
        // <formatting> is not a form and <inputx> is not an input control.
        let html = r#"<formatting><inputx name="fake"></formatting><form action="/real"><inputx name="also_fake"><input name="q" value="1"></form>"#;
        let (action, fields) = first_html_form(html).unwrap();
        assert_eq!(action, "/real");
        assert_eq!(fields, vec![("q".to_string(), "1".to_string())]);
        assert_eq!(html_form_method("<formatting method='post'></formatting>"), None);
    }
    #[test] fn form_discovery_handles_gt_inside_quoted_attribute_values() {
        let html = r#"<form title="2 > 1" action="/search?a=1&amp;b=2" method="post"><input name="q" value="a>b"><input name='r' value='x>y'><textarea name="note" data-hint="a>b">hi</textarea><select name="kind"><option value="a>b" selected>A</option></select></form>"#;
        let (action, fields) = first_html_form(html).unwrap();
        assert_eq!(action, "/search?a=1&b=2");
        assert_eq!(html_form_method(html), Some(Method::Post));
        assert!(fields.contains(&("q".to_string(), "a>b".to_string())));
        assert!(fields.contains(&("r".to_string(), "x>y".to_string())));
        assert!(fields.contains(&("note".to_string(), "hi".to_string())));
        assert!(fields.contains(&("kind".to_string(), "a>b".to_string())));
    }
    #[test] fn boolean_attribute_words_inside_values_do_not_count() {
        // "disabled"/"checked"/"selected" inside quoted values are data,
        // not attributes: the text field stays enabled, the checkbox stays
        // unchecked, and the select falls back to its first option.
        let html = r#"<form><input name="q" value="not disabled"><input type="checkbox" name="c" data-note="checked" value="yes"><select name="s" data-note="multiple"><option value="a" data-note="selected">A</option><option value="b">B</option></select></form>"#;
        let (_, fields) = first_html_form(html).unwrap();
        assert!(fields.contains(&("q".to_string(), "not disabled".to_string())));
        assert!(!fields.iter().any(|(n, _)| n == "c"));
        assert!(fields.contains(&("s".to_string(), "a".to_string())));
    }
    #[test] fn form_discovery_skips_disabled_textarea_and_select() {
        let html = r#"<form><textarea name="off" disabled>x</textarea><select name="also_off" disabled><option value="a">A</option></select><input name="q"></form>"#;
        let (_, fields) = first_html_form(html).unwrap();
        assert_eq!(fields, vec![("q".to_string(), String::new())]);
    }
    #[test] fn form_discovery_accepts_spaced_close_tags_and_stops_there() {
        let html = r#"<form action="/a"><input name="q" value="1"></form ><input name="outside" value="2">"#;
        let (_, fields) = first_html_form(html).unwrap();
        assert_eq!(fields, vec![("q".to_string(), "1".to_string())]);
    }
#[test] fn form_discovery_ignores_commented_out_forms_and_inputs() {
        let html = r#"<!-- <form action="/old" method="post"><input name="ghost"></form> --><form action="/real"><input name="q" value="1"><!-- <input name="also_ghost"> --></form>"#;
        let (action, fields) = first_html_form(html).unwrap();
        assert_eq!(action, "/real");
        assert_eq!(fields, vec![("q".to_string(), "1".to_string())]);
        assert_eq!(html_form_method(html), Some(Method::Get));
    }
    #[test] fn form_discovery_ignores_script_style_and_template_forms() {
        let html = r#"<script>var t = "<form action='/js'><input name='js_ghost'></form>";</script><style>/* <form action="/css"> */</style><template><form action="/tpl"><input name="tpl_ghost"></form></template><form action="/real" method="post"><script>var x = "<input name='inner_ghost'>";</script><input name="q" value="1"></form>"#;
        let (action, fields) = first_html_form(html).unwrap();
        assert_eq!(action, "/real");
        assert_eq!(fields, vec![("q".to_string(), "1".to_string())]);
        assert_eq!(html_form_method(html), Some(Method::Post));
    }
    #[test] fn form_discovery_unterminated_non_markup_swallows_the_rest() {
        // An unterminated comment/script makes everything after it
        // non-markup, exactly as a browser parses it.
        assert_eq!(first_html_form("<!-- <form action='/x'><input name='q'></form>"), None);
        assert_eq!(first_html_form("<script>var t = '<form><input name=q>';"), None);
        let html = "<form action='/real'><input name='q' value='1'></form><!-- trailing";
        let (action, fields) = first_html_form(html).unwrap();
        assert_eq!(action, "/real");
        assert_eq!(fields, vec![("q".to_string(), "1".to_string())]);
    }
    #[test] fn form_discovery_treats_textarea_content_as_literal_text() {
        // Tags spelled inside a textarea value are its value, not
        // controls, and comment/script spellings there are not masked.
        let html = r#"<form action="/real"><textarea name="note"><input name="fake"><!-- keep --></textarea><input name="q" value="1"></form>"#;
        let (_, fields) = first_html_form(html).unwrap();
        assert!(fields.contains(&("note".to_string(), r#"<input name="fake"><!-- keep -->"#.to_string())));
        assert!(fields.contains(&("q".to_string(), "1".to_string())));
        assert!(!fields.iter().any(|(n, _)| n == "fake"));
    }
    #[test] fn mask_non_markup_preserves_length_and_attribute_values() {
        let html = "<div title=\"<!-- not a comment -->\">caf\u{e9}</div><script>'<form>'</script><form action='/real'><input name='q'></form>";
        let masked = mask_non_markup(html);
        assert_eq!(masked.len(), html.len());
        assert!(masked.contains("<!-- not a comment -->"));
        let (action, _) = first_html_form(html).unwrap();
        assert_eq!(action, "/real");
    }
    #[test] fn detects_known_sql_signature(){assert_eq!(sql_error("SQL syntax error near"),Some("SQL syntax error"));}
    #[test] fn detects_juice_shop_sqlite_error_signature(){assert_eq!(sql_error("<h2>500 SequelizeDatabaseError: SQLITE_ERROR: near \"%\": syntax error</h2>"),Some("SQLite SQLITE_ERROR database exception"));}
    #[test] fn sqlite_error_signature_is_case_insensitive(){assert_eq!(sql_error("sqlite_error: incomplete input"),Some("SQLite SQLITE_ERROR database exception"));}
    #[test] fn detects_sqlite_error_in_http_500_boolean_probe(){let baseline=sample(200,"{\\\"status\\\":\\\"success\\\",\\\"data\\\":[]}");let yes=sample(500,"Error: SQLITE_ERROR: incomplete input");let no=sample(500,"Error: SQLITE_ERROR: incomplete input");assert_eq!(baseline.status,200);assert_eq!(sql_error(&yes.body),Some("SQLite SQLITE_ERROR database exception"));assert_eq!(sql_error(&no.body),Some("SQLite SQLITE_ERROR database exception"));assert!(!boolean_evidence(&baseline,&yes,&no));}
    #[test] fn excludes_generic_500(){assert_eq!(sql_error("Internal Server Error"),None);}
    #[test] fn baseline_stability_normalizes_whitespace(){assert_eq!(normalize("a\n b"),"a b");}
    #[test] fn true_false_branch_requires_baseline_match(){assert!(boolean_evidence(&sample(200,"base"),&sample(200,"base"),&sample(200,"different")));}
    #[test] fn both_nonbaseline_branches_not_enough(){assert!(!boolean_evidence(&sample(200,"base"),&sample(200,"a"),&sample(200,"b")));}
    #[test] fn status_divergence_not_boolean(){assert!(!boolean_evidence(&sample(200,"base"),&sample(500,"base"),&sample(200,"other")));}
    #[test] fn empty_baseline_not_boolean(){assert!(!boolean_evidence(&sample(200,""),&sample(200,""),&sample(200,"x")));}
    #[test] fn distinct_true_false_branches_are_differential_candidate(){assert!(branch_differential(&sample(200,"base"),&sample(200,"all rows"),&sample(200,"[]")));}
    #[test] fn differential_requires_repeatability(){let b=sample(200,"baseline");let y=sample(200,"all");let n=sample(200,"none");assert!(stable_branch_differential(&b,&y,&n,&sample(200,"all"),&sample(200,"none")));assert!(!stable_branch_differential(&b,&y,&n,&sample(200,"changed"),&sample(200,"none")));}
    #[test] fn differential_rejects_status_mismatch(){assert!(!branch_differential(&sample(200,"base"),&sample(200,"all"),&sample(500,"error")));}
    #[test] fn waf_detector_identifies_block_indicators(){assert!(waf_indicators(&sample(403,"Cloudflare access denied")).len()>=1);}
    #[test] fn equal_boolean_sql_errors_do_not_create_branch_differential(){
        let base=sample(200,"{\"data\":[]}");
        let yes=sample(500,"SequelizeDatabaseError: SQLITE_ERROR: incomplete input");
        let no=sample(500,"SequelizeDatabaseError: SQLITE_ERROR: incomplete input");
        assert!(!branch_differential(&base,&yes,&no));
        assert!(!boolean_evidence(&base,&yes,&no));
    }
    #[test] fn same_body_different_status_rejected(){
        assert!(!branch_differential(&sample(200,"same"),&sample(200,"same"),&sample(500,"same")));
    }
    #[test] fn normalized_repeat_is_stable(){
        assert!(stable_branch_differential(&sample(200,"base"),&sample(200,"yes\nrows"),&sample(200,"no"),&sample(200,"yes rows"),&sample(200,"no")));
    }
    #[test] fn reflected_payload_does_not_create_boolean_differential() {
        let base=sample(200,"search result");
        let yes_input="' OR 123=123 -- "; let no_input="' OR 123=124 -- ";
        let yes=sample(200,&format!("You searched: {yes_input}\nNo results"));
        let no=sample(200,&format!("You searched: {no_input}\nNo results"));
        assert!(!branch_differential_inputs(&base,&yes,&no,yes_input,no_input));
    }
    #[test] fn reflected_payload_plus_distinct_backend_content_can_split() {
        let base=sample(200,"search result");
        let yes_input="' OR 123=123 -- "; let no_input="' OR 123=124 -- ";
        let yes=sample(200,&format!("You searched: {yes_input}\nRows: 10"));
        let no=sample(200,&format!("You searched: {no_input}\nRows: 0"));
        assert!(branch_differential_inputs(&base,&yes,&no,yes_input,no_input));
    }
    #[test] fn normalization_suppresses_script_nonce_noise() {
        let a = normalize("<main>Rows: 3</main><script nonce='abc'>x</script>");
        let b = normalize("<main>Rows: 3</main><script nonce='xyz'>y</script>");
        assert_eq!(a, b);
    }
    #[test] fn probe_normalization_removes_exact_reflection() {
        let p1 = "' OR 991=991 -- ";
        let p2 = "' OR 991=992 -- ";
        let a = normalize_probe_response(&format!("Search {p1}; count=0"), p1);
        let b = normalize_probe_response(&format!("Search {p2}; count=0"), p2);
        assert_eq!(a, b);
    }
    #[test] fn true_false_backend_count_difference_survives_reflection_filter() {
        let p1 = "' OR 991=991 -- ";
        let p2 = "' OR 991=992 -- ";
        let a = normalize_probe_response(&format!("Search {p1}; count=12"), p1);
        let b = normalize_probe_response(&format!("Search {p2}; count=0"), p2);
        assert_ne!(a, b);
    }
    #[test] fn empty_and_whitespace_body_normalize_equally() {
        assert_eq!(normalize(" \n\t "), normalize(""));
    }

    #[test] fn detects_form_post_method() {
        assert_eq!(html_form_method("<form method='POST'><input name='x'></form>"), Some(Method::Post));
    }
    #[test] fn detects_form_get_default_method() {
        assert_eq!(html_form_method("<form><input name='x'></form>"), Some(Method::Get));
    }
    #[test] fn discovers_textarea_and_selected_select_values() {
        let html = r#"<form method="post"><textarea name="message">hello &amp; bye</textarea><select name="kind"><option value="a">A</option><option value="b" selected>B</option></select></form>"#;
        let (_, fields) = first_html_form(html).unwrap();
        assert!(fields.contains(&("message".to_string(), "hello & bye".to_string())));
        assert!(fields.contains(&("kind".to_string(), "b".to_string())));
    }

    #[test] fn form_parser_ignores_unchecked_checkbox_and_radio() {
        let html = r#"<form><input type="checkbox" name="off"><input type="checkbox" name="on" checked value="yes"><input type="radio" name="r" value="a" checked></form>"#;
        let (_, fields) = first_html_form(html).unwrap();
        assert!(!fields.iter().any(|(n,_)| n == "off"));
        assert!(fields.contains(&("on".to_string(), "yes".to_string())));
        assert!(fields.contains(&("r".to_string(), "a".to_string())));
    }
    #[test] fn form_parser_preserves_multiple_selected_options() {
        let html = r#"<form><select name="tags" multiple><option value="a" selected>A</option><option value="b" selected>B</option></select></form>"#;
        let (_, fields) = first_html_form(html).unwrap();
        assert_eq!(fields.iter().filter(|(n,_)| n == "tags").count(), 2);
    }

    /// Lab corpus of realistic leaked database errors (paraphrased from the
    /// standard message shapes each engine/driver emits). Every entry must be
    /// fingerprinted with the expected DBMS label.
    #[test] fn lab_corpus_database_errors_are_fingerprinted() {
        let corpus: &[(&str, &str)] = &[
            ("You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version for the right syntax to use near ''' at line 1", "MySQL syntax error"),
            ("check the manual that corresponds to your MariaDB server version for the right syntax to use", "MariaDB syntax error"),
            ("Warning: mysql_fetch_array() expects parameter 1 to be resource", "MySQL fetch error"),
            ("Fatal error: Uncaught mysqli_sql_exception: Table 'shop.orders' doesn't exist", "MySQLi exception"),
            ("Unknown column 'usrname' in 'where clause'", "MySQL unknown column"),
            ("ERROR: syntax error at or near \"'\" at character 42", "PostgreSQL syntax error"),
            ("ERROR: unterminated quoted string at or near \"'abc\"", "PostgreSQL unterminated string"),
            ("ERROR: invalid input syntax for type integer: \"1'\"", "PostgreSQL invalid input syntax"),
            ("org.postgresql.util.PSQLException: ERROR: relation \"users\" does not exist", "PostgreSQL JDBC exception"),
            ("Npgsql.PostgresException: 42601: syntax error", "PostgreSQL Npgsql exception"),
            ("Warning: pg_query(): Query failed: ERROR: column \"x\" does not exist", "PostgreSQL query error"),
            ("SequelizeDatabaseError: SQLITE_ERROR: near \"%\": syntax error", "SQLite SQLITE_ERROR database exception"),
            ("SQLite3::query(): Unable to prepare statement: 1, unrecognized token: \"'\"", "SQLite exception"),
            ("Error: unrecognized token: \"'\" in statement", "SQLite unrecognized token"),
            ("no such column: password_hash", "SQLite no such column"),
            ("Unclosed quotation mark after the character string ''.", "SQL Server quotation error"),
            ("Incorrect syntax near the keyword 'UNION'.", "SQL Server syntax error"),
            ("Conversion failed when converting the varchar value 'x' to data type int.", "SQL Server conversion error"),
            ("System.Data.SqlClient.SqlException: Invalid column name 'foo'.", "SQL Server SqlClient exception"),
            ("Microsoft OLE DB Provider for SQL Server error '80040e14'", "SQL Server OLE DB error"),
            ("ORA-00933: SQL command not properly ended", "Oracle ORA-00933"),
            ("ORA-01756: quoted string not properly terminated", "Oracle ORA-01756"),
            ("ORA-00942: table or view does not exist", "Oracle ORA-00942"),
            ("ORA-12899: value too large for column", "Oracle ORA error code"),
            ("DB2 SQL Error: SQLCODE=-104, SQLSTATE=42601", "DB2 SQL error"),
            ("com.ibm.db2.jcc.am.SqlSyntaxErrorException: Error opening socket", "DB2 JDBC exception"),
            ("Sybase message: Incorrect syntax near 'x'.", "Sybase error"),
            ("Dynamic SQL Error\nSQL error code = -104", "Firebird dynamic SQL error"),
            ("org.h2.jdbc.JdbcSQLSyntaxErrorException: Syntax error in SQL statement", "H2 JDBC exception"),
            ("java.sql.SQLException: ORA-00904: \"X\": invalid identifier", "Oracle ORA-00904"),
            ("PDOException: SQLSTATE[42000]: Syntax error or access violation: 1064", "PDO database exception"),
            ("SQLSTATE[42P01]: Undefined table: 7 ERROR: relation does not exist", "SQLSTATE database exception"),
            ("Microsoft Jet database engine cannot find the input table 'Users'.", "MS Access Jet database error"),
        ];
        for (body, expected) in corpus {
            assert_eq!(sql_error(body), Some(*expected), "corpus entry: {body}");
        }
    }

    /// Benign pages that mention databases, SQL, or errors must not be
    /// fingerprinted: this is the measured false-positive corpus (0 hits).
    #[test] fn benign_corpus_produces_no_database_fingerprint() {
        let benign = [
            "Internal Server Error",
            "Learn SQL syntax basics: SELECT, FROM, WHERE explained for beginners",
            "PostgreSQL error codes documentation and how to handle them",
            "SQLite error handling guide: best practices for your app",
            "Oracle database licensing and support pricing",
            "Our MySQL hosting plans include daily backups",
            "Syntax error in your JSON payload at line 3",
            "Access denied. You do not have permission to view this page.",
            "The SQLSTATE value is a five-character code defined by the SQL standard",
            "ORA- codes are documented in the Oracle error messages reference",
            "HSQLDB is an embedded Java database; download the latest release",
            "Search results for \"database error\" troubleshooting articles",
            "404 Not Found: the requested page does not exist",
            "Your cart is empty. Continue shopping for database books.",
        ];
        let hits: Vec<&&str> = benign.iter()
            .filter(|body| sql_error(body).is_some())
            .collect();
        assert!(hits.is_empty(), "false positives: {hits:?}");
    }

    #[test] fn signature_table_is_lowercase_unique_and_specific_first() {
        for (i, (sig, _)) in SQL_ERROR_SIGNATURES.iter().enumerate() {
            assert!(!sig.is_empty() && *sig == sig.to_ascii_lowercase(), "signature {sig:?}");
            assert_eq!(SQL_ERROR_SIGNATURES.iter().filter(|(s, _)| s == sig).count(), 1, "duplicate {sig:?}");
            // If an earlier signature contains a later one, the specific label
            // wins; the reverse order would shadow the specific entry.
            for (later, _) in &SQL_ERROR_SIGNATURES[i + 1..] {
                assert!(!(later.contains(sig) && later != sig),
                    "generic {sig:?} shadows specific {later:?}");
            }
        }
    }

    #[test] fn pattern_fingerprints_require_full_code_shape() {
        assert_eq!(sql_error("ORA-0093 short"), None);
        assert_eq!(sql_error("ORA-ABCDE letters"), None);
        assert_eq!(sql_error("SQLSTATE[42] short"), None);
        assert_eq!(sql_error("SQLSTATE[420000] long"), None);
        assert_eq!(sql_error("SQLSTATE[HY000] general error"), Some("SQLSTATE database exception"));
        // Specific substring beats the generic SQLSTATE pattern.
        assert_eq!(sql_error("SQLSTATE[42000]: You have an error in your SQL syntax"),
            Some("MySQL syntax error"));
    }

    fn test_finding(parameter: &str, technique: &str) -> Finding {
        Finding {
            status: "candidate".into(), parameter: parameter.into(),
            technique: technique.into(), confidence: 0.78,
            evidence: "branches separated and reproduced".into(),
            ctt_score: 0.5, ctt_original_convergence: 0.25,
            ctt_amplified_latency: 0.1, ctt_t_field: 0.2,
        }
    }
    fn test_report(findings: Vec<Finding>) -> Report {
        Report {
            tool: "Tesseract CTT", version: env!("CARGO_PKG_VERSION"),
            target: "http://127.0.0.1:3000/search".into(), method: Method::Get,
            parameters_tested: vec!["q".into()], server_header: String::new(),
            waf_indicators: vec![], findings, ctt_entropy_seed: 1,
            ctt_resonance_level: 0.5, ctt_convergence_score: 0.0,
            assessment_status: "candidate".into(), requests_sent: 9,
            note: "candidates only",
        }
    }

    #[test] fn sarif_envelope_and_empty_results() {
        let sarif = sarif_report(&test_report(vec![]));
        assert_eq!(sarif["version"], "2.1.0");
        assert!(sarif["$schema"].as_str().unwrap().contains("sarif-2.1.0"));
        let run = &sarif["runs"][0];
        assert_eq!(run["tool"]["driver"]["name"], "Tesseract CTT");
        assert_eq!(run["tool"]["driver"]["rules"].as_array().unwrap().len(), SARIF_RULES.len());
        assert_eq!(run["results"].as_array().unwrap().len(), 0);
        assert_eq!(run["invocations"][0]["executionSuccessful"], true);
    }

    #[test] fn sarif_finding_maps_to_rule_location_and_candidate_level() {
        let report = test_report(vec![test_finding(
            "q", "boolean-based (quoted-boolean, stable differential)")]);
        let sarif = sarif_report(&report);
        let result = &sarif["runs"][0]["results"][0];
        assert_eq!(result["ruleId"], "tesseract/boolean-based-sqli-candidate");
        let index = result["ruleIndex"].as_u64().unwrap() as usize;
        assert_eq!(sarif["runs"][0]["tool"]["driver"]["rules"][index]["id"], result["ruleId"]);
        // Candidates are review warnings, never error-level verdicts.
        assert_eq!(result["level"], "warning");
        assert_eq!(result["kind"], "review");
        assert_eq!(result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
            "http://127.0.0.1:3000/search");
        assert_eq!(result["locations"][0]["logicalLocations"][0]["name"], "q");
        assert!(result["message"]["text"].as_str().unwrap().contains("confidence 0.78"));
        assert_eq!(result["properties"]["confidence"], 0.78);
    }

    #[test] fn sarif_technique_prefixes_select_distinct_rules() {
        assert_eq!(SARIF_RULES[sarif_rule_index(
            "error-based (repeatable DB error after quote probe)")].0,
            "tesseract/error-based-sqli-candidate");
        assert_eq!(SARIF_RULES[sarif_rule_index(
            "union-based (benign constant marker reflection)")].0,
            "tesseract/union-based-sqli-candidate");
        assert_eq!(SARIF_RULES[sarif_rule_index("something-new")].0,
            "tesseract/sqli-candidate");
    }

    #[test] fn sarif_fingerprint_is_stable_and_parameter_specific() {
        let a = test_report(vec![test_finding("q", "boolean-based (quoted-boolean, stable differential)")]);
        let mut changed_evidence = test_finding("q", "boolean-based (quoted-boolean, stable differential)");
        changed_evidence.evidence = "different wording".into();
        changed_evidence.confidence = 0.1;
        let b = test_report(vec![changed_evidence]);
        let c = test_report(vec![test_finding("id", "boolean-based (quoted-boolean, stable differential)")]);
        let fp = |r: &Report| sarif_report(r)["runs"][0]["results"][0]
            ["partialFingerprints"]["tesseract/v1"].as_str().unwrap().to_string();
        assert_eq!(fp(&a), fp(&b), "evidence/score changes must not look like a new finding");
        assert_ne!(fp(&a), fp(&c));
        assert_eq!(fp(&a).len(), 16);
    }

    #[test] fn sarif_output_round_trips_through_json_with_escaping() {
        let report = test_report(vec![test_finding("q\"\\\n", "error-based (x)")]);
        let text = serde_json::to_string(&sarif_report(&report)).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(parsed["runs"][0]["results"][0]["properties"]["parameter"], "q\"\\\n");
    }
}
