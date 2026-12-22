//! Request and claim reports, with their rating.

use super::{DIM, emit, evidence, headline};
use crate::claim::ClaimReport;
use crate::request::RequestReport;
use agentcheck_core::Rating;
use std::io::Write;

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
    writeln!(out, "  {DIM}rating{DIM:#}    {}", rating(r.rating))?;
    r.evidence.iter().try_for_each(|e| evidence(out, e))
}

/// Print a claim report to stdout.
pub fn claim(r: &ClaimReport, json: bool) {
    emit(r, json, claim_human);
}

fn claim_human(out: &mut impl Write, r: &ClaimReport) -> std::io::Result<()> {
    headline(out, r.outcome, &r.subject)?;
    writeln!(out, "  {DIM}peer{DIM:#}   {}", r.peer)?;
    writeln!(out, "  {DIM}rating{DIM:#} {}", rating(r.rating))?;
    r.evidence.iter().try_for_each(|e| evidence(out, e))
}

fn rating(r: Rating) -> &'static str {
    match r {
        Rating::Verified => "verified (signed)",
        Rating::ClaimedMatched => "claimed and matched",
        Rating::ClaimedWrong => "claimed but wrong",
        Rating::Unknown => "unknown",
    }
}
