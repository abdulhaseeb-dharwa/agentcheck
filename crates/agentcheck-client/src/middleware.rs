//! The client as a `reqwest-middleware` layer.

use crate::{CardChecker, ClientError, Signer, sign};
use async_trait::async_trait;
use http::Extensions;
use reqwest_middleware::{Error, Middleware, Next, Result};
use std::sync::Arc;

/// Signs every request it sends, unless built with
/// [`AgentMiddleware::unsigned`]. With a checker, it first checks the
/// target's card and refuses targets the policy denies; the verdict is put
/// in the response's extensions as `Arc<Verdict>`.
#[derive(Clone)]
pub struct AgentMiddleware {
    signer: Option<Arc<Signer>>,
    checker: Option<Arc<CardChecker>>,
}

impl AgentMiddleware {
    /// A middleware that signs every request with `signer`.
    #[must_use]
    pub fn new(signer: Signer) -> Self {
        Self {
            signer: Some(Arc::new(signer)),
            checker: None,
        }
    }

    /// A middleware that signs nothing. Servers can't tell who an unsigned
    /// agent is, so use this only where signing is not wanted.
    #[must_use]
    pub fn unsigned() -> Self {
        Self {
            signer: None,
            checker: None,
        }
    }

    /// Check every target with `checker` before sending.
    #[must_use]
    pub fn checking(mut self, checker: CardChecker) -> Self {
        self.checker = Some(Arc::new(checker));
        self
    }
}

#[async_trait]
impl Middleware for AgentMiddleware {
    async fn handle(
        &self,
        mut req: reqwest::Request,
        extensions: &mut Extensions,
        next: Next<'_>,
    ) -> Result<reqwest::Response> {
        let target: http::Uri = req.url().as_str().parse().map_err(Error::middleware)?;
        let verdict = match &self.checker {
            Some(checker) => Some(checker.check(&target).await),
            None => None,
        };
        if let Some(denied) = verdict.as_ref().filter(|v| !v.proceeds()) {
            let target = target.to_string();
            return Err(Error::middleware(ClientError::Blocked {
                target,
                reason: denied.reason,
            }));
        }
        if let Some(signer) = &self.signer {
            sign_reqwest(&mut req, signer, target).map_err(Error::middleware)?;
        }
        let mut res = next.run(req, extensions).await?;
        if let Some(verdict) = verdict {
            res.extensions_mut().insert(verdict);
        }
        Ok(res)
    }
}

fn sign_reqwest(
    req: &mut reqwest::Request,
    signer: &Signer,
    target: http::Uri,
) -> std::result::Result<(), ClientError> {
    let mut head = http::Request::new(());
    *head.method_mut() = req.method().clone();
    *head.uri_mut() = target;
    head.headers_mut().clone_from(req.headers());
    sign(&mut head, signer)?;
    for name in ["signature-agent", "signature-input", "signature"] {
        if let Some(value) = head.headers().get(name) {
            req.headers_mut().insert(name, value.clone());
        }
    }
    Ok(())
}
