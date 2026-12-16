//! The layer and the service it wraps around a handler.

use agentcheck_inspect::request::{RequestVerifier, head_of};
use agentcheck_policy::{Policy, Verdict};
use http::{Request, Response, StatusCode};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use time::OffsetDateTime;
use tower_layer::Layer;
use tower_service::Service;

/// What the layer shares across requests: the verifier (key cache, nonce
/// store) and the policy.
struct Gate {
    verifier: RequestVerifier,
    policy: Policy,
}

impl Gate {
    async fn judge(&self, head: Request<()>) -> Verdict {
        let found = self.verifier.verify(&head, OffsetDateTime::now_utc()).await;
        self.policy
            .judge(found.keyid, found.operator, vec![found.evidence])
    }
}

/// Wraps a service so every request is verified and judged first.
#[derive(Clone)]
pub struct AgentCheckLayer {
    gate: Arc<Gate>,
}

impl AgentCheckLayer {
    /// Verify with `verifier` and decide with `policy`.
    #[must_use]
    pub fn new(verifier: RequestVerifier, policy: Policy) -> Self {
        Self {
            gate: Arc::new(Gate { verifier, policy }),
        }
    }
}

impl<S> Layer<S> for AgentCheckLayer {
    type Service = AgentCheck<S>;

    fn layer(&self, inner: S) -> Self::Service {
        AgentCheck {
            inner,
            gate: Arc::clone(&self.gate),
        }
    }
}

/// The service made by [`AgentCheckLayer`].
#[derive(Clone)]
pub struct AgentCheck<S> {
    inner: S,
    gate: Arc<Gate>,
}

type Boxed<T, E> = Pin<Box<dyn Future<Output = Result<T, E>> + Send>>;

impl<S, B, R> Service<Request<B>> for AgentCheck<S>
where
    S: Service<Request<B>, Response = Response<R>> + Clone + Send + 'static,
    S::Future: Send,
    B: Send + 'static,
    R: Default,
{
    type Response = Response<R>;
    type Error = S::Error;
    type Future = Boxed<Response<R>, S::Error>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, mut req: Request<B>) -> Self::Future {
        let ready = self.inner.clone();
        let mut inner = std::mem::replace(&mut self.inner, ready);
        let gate = Arc::clone(&self.gate);
        let head = head_of(&req);
        Box::pin(async move {
            let verdict = gate.judge(head).await;
            if !verdict.proceeds() {
                return Ok(forbidden());
            }
            req.extensions_mut().insert(verdict);
            inner.call(req).await
        })
    }
}

fn forbidden<R: Default>() -> Response<R> {
    let mut res = Response::new(R::default());
    *res.status_mut() = StatusCode::FORBIDDEN;
    res
}
