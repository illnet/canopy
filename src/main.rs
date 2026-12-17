mod keys;
mod protocol;
mod router;

use std::convert::Infallible;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::{Body, Frame, Incoming};
use hyper::header::{AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE};
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto;
use serde::Serialize;
use tokio::net::TcpListener;
use tokio::sync::mpsc;

use crate::keys::{KeySource, spawn_key_refresher};
use crate::protocol::{
    Digest32, OfferPayload, ct_eq_32, parse_agent_bearer, sha256, validate_offer,
};
use crate::router::{OfferRouter, PublishOutcome, SubscriptionGuard, now_millis};

const API_VERSION: u32 = 1;
const MAX_OFFER_BODY_BYTES: usize = 4096;
const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(10);
const PRUNE_INTERVAL: Duration = Duration::from_secs(5);

static SSE_CONNECTED: Bytes = Bytes::from_static(b": connected\n\n");
static SSE_KEEPALIVE: Bytes = Bytes::from_static(b": keepalive\n\n");

struct AppState {
    router: Arc<OfferRouter>,
    machine_token_sha256: Digest32,
}

enum ResponseBody {
    Full(Full<Bytes>),
    Sse(SseBody),
}

impl Body for ResponseBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match self.get_mut() {
            ResponseBody::Full(body) => Pin::new(body).poll_frame(cx),
            ResponseBody::Sse(body) => Pin::new(body).poll_frame(cx),
        }
    }

    fn is_end_stream(&self) -> bool {
        match self {
            ResponseBody::Full(body) => body.is_end_stream(),
            ResponseBody::Sse(_) => false,
        }
    }
}

struct SseBody {
    initial: Option<Bytes>,
    rx: mpsc::Receiver<Bytes>,
    heartbeat: tokio::time::Interval,
    _guard: SubscriptionGuard,
}

impl SseBody {
    fn new(rx: mpsc::Receiver<Bytes>, guard: SubscriptionGuard) -> Self {
        let mut heartbeat = tokio::time::interval(HEARTBEAT_INTERVAL);
        heartbeat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        Self {
            initial: Some(SSE_CONNECTED.clone()),
            rx,
            heartbeat,
            _guard: guard,
        }
    }
}

impl Body for SseBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        if let Some(first) = self.initial.take() {
            // Prime the first heartbeat tick so the next tick fires after HEARTBEAT_INTERVAL.
            let _ = self.heartbeat.poll_tick(cx);
            return Poll::Ready(Some(Ok(Frame::data(first))));
        }

        match self.rx.poll_recv(cx) {
            Poll::Ready(Some(frame)) => return Poll::Ready(Some(Ok(Frame::data(frame)))),
            Poll::Ready(None) => return Poll::Ready(None),
            Poll::Pending => {}
        }

        if self.heartbeat.poll_tick(cx).is_ready() {
            return Poll::Ready(Some(Ok(Frame::data(SSE_KEEPALIVE.clone()))));
        }

        Poll::Pending
    }
}

fn json_response<T: Serialize>(status: StatusCode, body: &T) -> Response<ResponseBody> {
    let bytes = serde_json::to_vec(body).unwrap_or_else(|_| b"{}".to_vec());
    Response::builder()
        .status(status)
        .header(CONTENT_TYPE, "application/json")
        .header(CACHE_CONTROL, "no-store")
        .body(ResponseBody::Full(Full::new(Bytes::from(bytes))))
        .expect("valid JSON response")
}

fn error_response(status: StatusCode, code: &'static str) -> Response<ResponseBody> {
    #[derive(Serialize)]
    struct ErrBody {
        error: &'static str,
    }
    json_response(status, &ErrBody { error: code })
}

#[inline]
fn extract_bearer(req: &Request<Incoming>) -> Option<&str> {
    req.headers()
        .get(AUTHORIZATION)?
        .to_str()
        .ok()?
        .strip_prefix("Bearer ")
}

#[inline]
fn is_machine_authorized(req: &Request<Incoming>, expected_sha256: &Digest32) -> bool {
    let Some(token) = extract_bearer(req) else {
        return false;
    };
    let supplied = sha256(token.as_bytes());
    ct_eq_32(&supplied, expected_sha256)
}

async fn handle_request(
    req: Request<Incoming>,
    state: Arc<AppState>,
) -> Result<Response<ResponseBody>, Infallible> {
    let response = match (req.method(), req.uri().path()) {
        (&Method::GET, "/health") => {
            #[derive(Serialize)]
            struct HealthBody {
                ready: bool,
                version: &'static str,
                api_version: u32,
            }
            let ready = state.router.is_ready();
            let status = if ready {
                StatusCode::OK
            } else {
                StatusCode::SERVICE_UNAVAILABLE
            };
            json_response(
                status,
                &HealthBody {
                    ready,
                    version: env!("CARGO_PKG_VERSION"),
                    api_version: API_VERSION,
                },
            )
        }
        (&Method::GET, "/v1/offers") => handle_subscribe(&req, &state),
        (&Method::POST, "/v1/offers") => handle_publish(req, &state).await,
        (&Method::GET, "/v1/agents") => {
            if !is_machine_authorized(&req, &state.machine_token_sha256) {
                error_response(StatusCode::UNAUTHORIZED, "unauthorized")
            } else {
                #[derive(Serialize)]
                struct AgentsBody {
                    agents: Vec<crate::router::AgentPresence>,
                }
                let agents = state.router.list_agents(now_millis());
                json_response(StatusCode::OK, &AgentsBody { agents })
            }
        }
        _ => error_response(StatusCode::NOT_FOUND, "not_found"),
    };
    Ok(response)
}

fn handle_subscribe(req: &Request<Incoming>, state: &AppState) -> Response<ResponseBody> {
    let Some(token) = extract_bearer(req) else {
        return error_response(StatusCode::UNAUTHORIZED, "unauthorized");
    };
    let Some((key_id, secret_sha256)) = parse_agent_bearer(token) else {
        return error_response(StatusCode::UNAUTHORIZED, "unauthorized");
    };
    match state.router.authenticate_agent(key_id, &secret_sha256) {
        Err(()) => {
            return error_response(StatusCode::SERVICE_UNAVAILABLE, "configuration_unavailable");
        }
        Ok(false) => return error_response(StatusCode::UNAUTHORIZED, "unauthorized"),
        Ok(true) => {}
    }

    let (rx, guard) = state.router.subscribe(key_id);
    Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "text/event-stream")
        .header(CACHE_CONTROL, "no-store, no-transform")
        .header("x-accel-buffering", "no")
        .body(ResponseBody::Sse(SseBody::new(rx, guard)))
        .expect("valid SSE response")
}

async fn handle_publish(req: Request<Incoming>, state: &AppState) -> Response<ResponseBody> {
    if !is_machine_authorized(&req, &state.machine_token_sha256) {
        return error_response(StatusCode::UNAUTHORIZED, "unauthorized");
    }

    let collected = match Limited::new(req.into_body(), MAX_OFFER_BODY_BYTES)
        .collect()
        .await
    {
        Ok(c) => c.to_bytes(),
        Err(_) => return error_response(StatusCode::BAD_REQUEST, "invalid_offer"),
    };

    let payload: OfferPayload = match serde_json::from_slice(&collected) {
        Ok(p) => p,
        Err(_) => return error_response(StatusCode::BAD_REQUEST, "invalid_offer"),
    };

    let now_ms = now_millis();
    let Some(offer) = validate_offer(payload, now_ms) else {
        return error_response(StatusCode::BAD_REQUEST, "invalid_offer");
    };

    #[derive(Serialize)]
    struct AcceptedBody {
        accepted: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        duplicate: Option<bool>,
    }

    match state.router.publish(offer, now_ms) {
        PublishOutcome::Accepted => json_response(
            StatusCode::ACCEPTED,
            &AcceptedBody {
                accepted: true,
                duplicate: None,
            },
        ),
        PublishOutcome::Duplicate => json_response(
            StatusCode::ACCEPTED,
            &AcceptedBody {
                accepted: true,
                duplicate: Some(true),
            },
        ),
        PublishOutcome::ConfigUnavailable => {
            error_response(StatusCode::SERVICE_UNAVAILABLE, "configuration_unavailable")
        }
        PublishOutcome::UnknownKey => error_response(StatusCode::NOT_FOUND, "unknown_key"),
        PublishOutcome::Conflict => error_response(StatusCode::CONFLICT, "offer_id_conflict"),
        PublishOutcome::AgentUnavailable => {
            error_response(StatusCode::SERVICE_UNAVAILABLE, "agent_unavailable")
        }
        PublishOutcome::QueueFull => {
            error_response(StatusCode::TOO_MANY_REQUESTS, "offer_queue_full")
        }
    }
}

fn env_either(primary: &str, fallback: &str) -> Option<String> {
    std::env::var(primary)
        .ok()
        .or_else(|| std::env::var(fallback).ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn load_key_source() -> KeySource {
    if let Some(path) = env_either("CANOPY_KEYS_FILE", "TUNMASTER_KEYS_FILE") {
        return KeySource::File(PathBuf::from(path));
    }
    let url = env_either("CANOPY_CONFIG_URL", "LURU_TUNMASTER_CONFIG_URL")
        .expect("LURU_TUNMASTER_CONFIG_URL (or CANOPY_KEYS_FILE) is required");
    let token = env_either("CANOPY_CONFIG_TOKEN", "LURU_TUNMASTER_TOKEN")
        .expect("LURU_TUNMASTER_TOKEN (or CANOPY_CONFIG_TOKEN) is required");
    KeySource::Http { url, token }
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}

#[tokio::main]
async fn main() {
    let host = env_either("CANOPY_HOST", "TUNMASTER_HOST").unwrap_or_else(|| "127.0.0.1".into());
    let port: u16 = env_either("CANOPY_PORT", "TUNMASTER_PORT")
        .and_then(|v| v.parse().ok())
        .unwrap_or(3002);
    let api_token = env_either("CANOPY_API_TOKEN", "TUNMASTER_API_TOKEN")
        .expect("TUNMASTER_API_TOKEN (or CANOPY_API_TOKEN) is required");
    let key_source = load_key_source();

    let router = OfferRouter::new();
    spawn_key_refresher(key_source, Arc::clone(&router));

    // Periodic background sweeper for expired offer TTL entries.
    {
        let router = Arc::clone(&router);
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(PRUNE_INTERVAL);
            loop {
                interval.tick().await;
                router.prune_expired_offers(now_millis());
            }
        });
    }

    let state = Arc::new(AppState {
        router: Arc::clone(&router),
        machine_token_sha256: sha256(api_token.as_bytes()),
    });

    let addr: SocketAddr = format!("{host}:{port}")
        .parse()
        .expect("invalid CANOPY_HOST/CANOPY_PORT socket address");
    let listener = TcpListener::bind(addr)
        .await
        .expect("failed to bind canopy TCP listener");
    eprintln!(
        "canopy v{} (api v{}) listening on {addr}",
        env!("CARGO_PKG_VERSION"),
        API_VERSION
    );

    let shutdown = shutdown_signal();
    tokio::pin!(shutdown);

    loop {
        tokio::select! {
            _ = &mut shutdown => {
                eprintln!("canopy: shutting down, closing active SSE streams");
                router.close_all();
                break;
            }
            accepted = listener.accept() => {
                let Ok((stream, _)) = accepted else {
                    continue;
                };
                let _ = stream.set_nodelay(true);
                let state = Arc::clone(&state);
                tokio::spawn(async move {
                    let io = TokioIo::new(stream);
                    let mut builder = auto::Builder::new(TokioExecutor::new());
                    builder
                        .http1()
                        .timer(TokioTimer::new())
                        .keep_alive(true)
                        .header_read_timeout(Duration::from_secs(10));
                    builder
                        .http2()
                        .timer(TokioTimer::new())
                        .max_concurrent_streams(1024)
                        .initial_stream_window_size(16 * 1024)
                        .initial_connection_window_size(2 * 1024 * 1024)
                        .keep_alive_interval(Some(Duration::from_secs(20)))
                        .keep_alive_timeout(Duration::from_secs(10));

                    let service = service_fn(move |req| {
                        let state = Arc::clone(&state);
                        handle_request(req, state)
                    });

                    let _ = builder.serve_connection(io, service).await;
                });
            }
        }
    }
}
