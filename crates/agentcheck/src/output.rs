//! Human and JSON output.

use crate::evidence::EVIDENCE_FAILED;
use crate::exit;
use crate::report::Report;
use crate::request::RequestReport;
use agentcheck_core::{EvidenceRecord, EvidenceStatus, EvidenceType, Finding, Outcome, Severity};
use anstyle::{AnsiColor, Style};
use serde::Serialize;
use std::io::Write;

const RED: Style = AnsiColor::Red.on_default().bold();
const YELLOW: Style = AnsiColor::Yellow.on_default().bold();
const GREEN: Style = AnsiColor::Green.on_default().bold();
const DIM: Style = Style::new().dimmed();

/// A human-readable printer for one kind of report.
type Human<T> = fn(&mut anstream::Stdout, &T) -> std::io::Result<()>;

/// Print the report to stdout.
pub fn report(report: &Report, json: bool) {
    emit(report, json, human);
}

fn emit<T: Serialize>(value: &T, json: bool, human: Human<T>) {
    let mut out = anstream::stdout();
    let _ = if json {
        serde_json::to_writer_pretty(&mut out, value)
            .map_err(std::io::Error::other)
            .and_then(|()| writeln!(out))
    } else {
        human(&mut out, value)
    };
}

fn headline(out: &mut impl Write, outcome: Outcome, subject: &str) -> std::io::Result<()> {
    let (style, label) = match outcome {
        Outcome::Pass => (GREEN, "PASS"),
        Outcome::Warn => (YELLOW, "WARN"),
        Outcome::Fail => (RED, "FAIL"),
    };
    writeln!(out, "{style}{label}{style:#} {subject}")
}

/// Print a request report to stdout.
pub fn request(r: &RequestReport, json: bool) {
    emit(r, json, request_human);
}

fn request_human(out: &mut impl Write, r: &RequestReport) -> std::io::Result<()> {
    headline(out, r.outcome, &r.subject)?;
    let authority = r.authority.as_deref().unwrap_or("none");
    writeln!(out, "  {DIM}authority{DIM:#} {authority}")?;
    if let Some(keys) = &r.keys {
        writeln!(out, "  {DIM}keys{DIM:#}      {keys}")?;
    }
    r.evidence.iter().try_for_each(|e| evidence(out, e))
}

fn human(out: &mut impl Write, r: &Report) -> std::io::Result<()> {
    headline(out, r.card.outcome, &r.subject)?;
    if let Some(v) = r.card.schema_version {
        writeln!(out, "  {DIM}schema{DIM:#}  A2A {}", v.as_str())?;
    }
    if let Some(hash) = &r.card.card_sha256 {
        writeln!(out, "  {DIM}sha256{DIM:#}  {hash}")?;
    }
    if let Some(card) = &r.card.card {
        writeln!(out, "  {DIM}agent{DIM:#}   {} {}", card.name, card.version)?;
        let n = (card.interfaces.len(), card.skills.len(), card.signatures);
        writeln!(
            out,
            "  {DIM}declares{DIM:#} {} interfaces, {} skills, {} signatures",
            n.0, n.1, n.2
        )?;
    }
    // Failed evidence is printed below as evidence, not twice.
    let mut shown = r.card.findings.iter().filter(|f| f.code != EVIDENCE_FAILED);
    shown.try_for_each(|f| finding(out, f))?;
    if !r.claims.is_empty() {
        writeln!(out, "  {DIM}domains{DIM:#}  {}", r.claims.join(", "))?;
    }
    r.evidence.iter().try_for_each(|e| evidence(out, e))
}

fn evidence(out: &mut impl Write, e: &EvidenceRecord) -> std::io::Result<()> {
    let (style, tag) = match e.status {
        EvidenceStatus::Verified => (GREEN, "verified"),
        EvidenceStatus::Failed => (RED, "failed"),
        EvidenceStatus::Warning => (YELLOW, "warning"),
        EvidenceStatus::Expired => (RED, "expired"),
        EvidenceStatus::Info => (DIM, "info"),
        _ => (DIM, "not present"),
    };
    let what = match e.evidence_type {
        EvidenceType::CardOriginControl => "card origin",
        EvidenceType::EndpointOriginControl => "endpoint",
        EvidenceType::ContentFlag => "content",
        EvidenceType::CardSignature => "card signature",
        EvidenceType::KeyPossession => "request signature",
        _ => "evidence",
    };
    let host = e
        .host
        .as_deref()
        .map(|h| format!(" {h}"))
        .unwrap_or_default();
    let why = e.reason.as_deref().unwrap_or(&e.method);
    let detail = e
        .detail
        .as_deref()
        .map(|d| format!(": {d}"))
        .unwrap_or_default();
    writeln!(out, "  {style}{tag}{style:#} {what}{host} [{why}]{detail}")
}

fn finding(out: &mut impl Write, f: &Finding) -> std::io::Result<()> {
    let (style, tag) = match f.severity {
        Severity::Error => (RED, "error"),
        Severity::Warning => (YELLOW, "warning"),
        Severity::Info => (DIM, "info"),
    };
    let path = if f.path.is_empty() { "/" } else { &f.path };
    writeln!(
        out,
        "  {style}{tag}{style:#}[{}] {path}: {}",
        f.code, f.message
    )
}

/// Report a fetch or input error and return exit code 3.
pub fn input_error(subject: &str, message: &str, json: bool) -> u8 {
    if json {
        let body = serde_json::json!({ "subject": subject, "outcome": "error", "error": message });
        let _ = writeln!(anstream::stdout(), "{body:#}");
    } else {
        let _ = writeln!(anstream::stderr(), "{RED}error{RED:#} {subject}: {message}");
    }
    exit::INPUT
}

/// Report an error with no subject and return exit code 3.
pub fn fatal(message: &str) -> u8 {
    let _ = writeln!(anstream::stderr(), "{RED}error{RED:#} {message}");
    exit::INPUT
}
