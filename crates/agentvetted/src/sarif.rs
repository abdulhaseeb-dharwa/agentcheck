//! SARIF 2.1.0 output, for code-scanning views such as GitHub's.

use crate::evidence::EVIDENCE_FAILED;
use crate::locate;
use crate::report::Report;
use agentvetted_core::{EvidenceRecord, EvidenceStatus, Finding, Severity};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::path::Path;

const SCHEMA: &str = "https://json.schemastore.org/sarif-2.1.0.json";
const HOME: &str = "https://github.com/abdulhaseeb-dharwa/agentcheck";

/// One SARIF result before it is placed: rule, level, text and JSON Pointer.
struct Hit {
    rule: String,
    level: &'static str,
    text: String,
    pointer: String,
}

/// Write the report as a SARIF log to `path`. `card` is the card's text,
/// used to point each result at a line.
pub fn write(path: &Path, report: &Report, card: &[u8]) -> Result<(), String> {
    let log = log(report, card);
    let text = serde_json::to_string_pretty(&log).map_err(|e| e.to_string())?;
    std::fs::write(path, text + "\n").map_err(|e| format!("{}: {e}", path.display()))
}

/// The SARIF log for one card report.
pub fn log(report: &Report, card: &[u8]) -> Value {
    let hits: Vec<Hit> = findings(&report.card.findings)
        .chain(report.evidence.iter().filter_map(evidence))
        .collect();
    let ids: BTreeSet<&str> = hits.iter().map(|h| h.rule.as_str()).collect();
    let rules: Vec<Value> = ids.into_iter().map(rule).collect();
    let uri = report.subject.replace('\\', "/");
    let results: Vec<Value> = hits.iter().map(|h| result(h, &uri, card)).collect();
    json!({
        "$schema": SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": { "driver": {
                "name": "agentvetted",
                "version": env!("CARGO_PKG_VERSION"),
                "informationUri": HOME,
                "rules": rules,
            }},
            "results": results,
        }],
    })
}

/// Schema and card findings. Failed evidence is reported from the evidence
/// itself, not from the summary finding added for it.
fn findings(all: &[Finding]) -> impl Iterator<Item = Hit> + '_ {
    all.iter()
        .filter(|f| f.code != EVIDENCE_FAILED)
        .map(|f| Hit {
            rule: f.code.clone(),
            level: match f.severity {
                Severity::Error => "error",
                Severity::Warning => "warning",
                Severity::Info => "note",
            },
            text: f.message.clone(),
            pointer: f.path.clone(),
        })
}

/// Evidence that failed or warns; verified, info and absent evidence is not a result.
fn evidence(e: &EvidenceRecord) -> Option<Hit> {
    let level = match e.status {
        EvidenceStatus::Failed | EvidenceStatus::Expired | EvidenceStatus::Revoked => "error",
        EvidenceStatus::Warning | EvidenceStatus::Pending => "warning",
        _ => return None,
    };
    let kind = serde_json::to_value(e.evidence_type).ok()?;
    let why = e.reason.as_deref().unwrap_or(&e.method);
    let host = e
        .host
        .as_deref()
        .map(|h| format!(" {h}"))
        .unwrap_or_default();
    let detail = e
        .detail
        .as_deref()
        .map(|d| format!(": {d}"))
        .unwrap_or_default();
    // Content flags start their detail with the JSON Pointer they are about.
    let pointer = e
        .detail
        .as_deref()
        .and_then(|d| d.split_once(": "))
        .map(|p| p.0);
    let pointer = pointer.filter(|p| p.starts_with('/') && *p != "/");
    Some(Hit {
        rule: format!("{}/{why}", kind.as_str()?),
        level,
        text: format!("{}{host} [{why}]{detail}", kind.as_str()?),
        pointer: pointer.unwrap_or_default().to_owned(),
    })
}

fn rule(id: &str) -> Value {
    json!({ "id": id, "shortDescription": { "text": id.replace(['_', '/'], " ") } })
}

fn result(hit: &Hit, uri: &str, card: &[u8]) -> Value {
    let mut place = json!({
        "physicalLocation": {
            "artifactLocation": { "uri": uri },
            "region": { "startLine": locate::line(card, &hit.pointer) },
        },
    });
    if !hit.pointer.is_empty() {
        place["logicalLocations"] = json!([{ "fullyQualifiedName": hit.pointer }]);
    }
    json!({
        "ruleId": hit.rule,
        "level": hit.level,
        "message": { "text": hit.text },
        "locations": [place],
    })
}
