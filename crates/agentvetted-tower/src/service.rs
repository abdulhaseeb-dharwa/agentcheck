//! The layer and the service it wraps around a handler.

use crate::gate::{Gate, PeerAddr};
use agentvetted_inspect::claim::ClaimChecker;
use agentvetted_inspect::request::{RequestVerifier, head_of};
use agentvetted_policy::Policy;
use http::{Extensions, HeaderMap, Request, Response, StatusCode};
use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use tower_layer::Layer;
use tower_service::Service;

/// Wraps a service so every request is verified and judged first.
#[derive(Clone)]
pub struct AgentVettedLayer {
    gate: Gate,
}

impl AgentVettedLayer {
    /// Verify with `verifier` and decide with `policy`. Without
    /// [`Self::with_claims`], unsigned requests are rated `unknown`.
    #[must_use]
    pub fn new(verifier: RequestVerifier, policy: Policy) -> Self {
        Self {
            gate: Gate::new(verifier, policy),
        }
    }

    /// Also check unsigned requests' `User-Agent` claims with `checker`,
    /// against the address `peer` finds. In axum, serve with
    /// `into_make_service_with_connect_info::<SocketAddr>()` and pass
    /// `|ext, _| ext.get::<ConnectInfo<SocketAddr>>().map(|c| c.0.ip())`.
    /// Behind a proxy, read the address it sets, from a proxy you trust.
    #[must_use]
    pub fn with_claims<F>(mut self, checker: ClaimChecker, peer: F) -> Self
    where
        F: Fn(&Extensions, &HeaderMap) -> Option<IpAddr> + Send + Sync + 'static,
    {
        let peer: PeerAddr = Arc::new(peer);
        self.gate = self.gate.with_claims(checker, peer);
        self
    }
}

impl<S> Layer<S> for AgentVettedLayer {
    type Service = AgentVetted<S>;

    fn layer(&self, inner: S) -> Self::Service {
        AgentVetted {
            inner,
            gate: self.gate.clone(),
        }
    }
}

/// The service made by [`AgentVettedLayer`].
#[derive(Clone)]
pub struct AgentVetted<S> {
    inner: S,
    gate: Gate,
}

type Boxed<T, E> = Pin<Box<dyn Future<Output = Result<T, E>> + Send>>;

impl<S, B, R> Service<Request<B>> for AgentVetted<S>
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
        let gate = self.gate.clone();
        let head = head_of(&req);
        let peer = gate.peer_of(&req);
        Box::pin(async move {
            let verdict = gate.judge(head, peer).await;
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
