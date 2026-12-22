//! Check the target agent's card and decide by policy whether to call it.

use agentvetted_core::{EvidenceRecord, EvidenceStatus, EvidenceType, Outcome};
use agentvetted_inspect::card::{CARD_PATH, inspect_url};
use agentvetted_origin::HostName;
use agentvetted_policy::{Policy, Verdict};
use http::Uri;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use url::Url;

const KEEP: Duration = Duration::from_mins(10);
const CAPACITY: usize = 256;

/// Fetches each target origin's agent card (through the safe fetcher),
/// gathers its evidence and applies a [`Policy`]. Verdicts are cached per
/// origin for ten minutes, so share one checker across requests.
pub struct CardChecker {
    policy: Policy,
    cache: Mutex<HashMap<String, (Instant, Arc<Verdict>)>>,
}

impl CardChecker {
    /// A checker that judges every target by `policy`.
    #[must_use]
    pub fn new(policy: Policy) -> Self {
        let cache = Mutex::new(HashMap::new());
        Self { policy, cache }
    }

    /// The verdict on the agent at `target`'s origin. The operator is the
    /// target host when the target is `https` (proved by TLS); a missing
    /// card is `not_present` evidence, left to the policy.
    pub async fn check(&self, target: &Uri) -> Arc<Verdict> {
        let Some(origin) = https_origin(target) else {
            let why = "only https targets have their card checked";
            return Arc::new(self.policy.judge(None, None, vec![missing(why)]));
        };
        if let Some(hit) = self.cached(&origin) {
            return hit;
        }
        let operator = target.host().and_then(|h| HostName::parse(h).ok());
        let verdict = Arc::new(self.policy.judge(None, operator, evidence(&origin).await));
        self.store(origin, Arc::clone(&verdict));
        verdict
    }

    fn cached(&self, origin: &str) -> Option<Arc<Verdict>> {
        let cache = self.cache.lock().ok()?;
        let (at, verdict) = cache.get(origin)?;
        (at.elapsed() < KEEP).then(|| Arc::clone(verdict))
    }

    fn store(&self, origin: String, verdict: Arc<Verdict>) {
        let Ok(mut cache) = self.cache.lock() else {
            return;
        };
        if cache.len() >= CAPACITY {
            cache.retain(|_, (at, _)| at.elapsed() < KEEP);
        }
        if cache.len() < CAPACITY {
            cache.insert(origin, (Instant::now(), verdict));
        }
    }
}

fn https_origin(target: &Uri) -> Option<String> {
    let authority = target.authority()?;
    (target.scheme_str() == Some("https")).then(|| format!("https://{authority}"))
}

async fn evidence(origin: &str) -> Vec<EvidenceRecord> {
    let Ok(url) = Url::parse(&format!("{origin}{CARD_PATH}")) else {
        return vec![missing("the card URL could not be built")];
    };
    match inspect_url(&url).await {
        Err(why) => vec![missing(&format!("no card: {why}"))],
        Ok(found) if found.report.outcome == Outcome::Fail && found.evidence.is_empty() => {
            let bad = EvidenceRecord::new(
                EvidenceType::ContentFlag,
                "card_schema",
                EvidenceStatus::Failed,
            );
            vec![
                bad.with_host(found.url.as_str())
                    .with_reason("the card failed the schema check"),
            ]
        }
        Ok(found) => found.evidence,
    }
}

fn missing(why: &str) -> EvidenceRecord {
    let kind = EvidenceType::CardOriginControl;
    EvidenceRecord::new(kind, "card_fetch", EvidenceStatus::NotPresent).with_reason(why)
}
