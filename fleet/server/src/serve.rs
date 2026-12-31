//! Minimal TLS accept loop around an Axum router. Uses rustls directly so the verified client
//! certificate identity is available to handlers on the agent listener.
use crate::tls::peer_identity;
use axum::body::Body;
use axum::Router;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::ServerConfig;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

/// Verified client certificate identity, inserted into request extensions on the agent listener.
#[derive(Debug, Clone)]
pub struct ClientIdentity {
    pub common_name: String,
    pub fingerprint: String,
}

pub async fn serve_tls(listener: TcpListener, tls: Arc<ServerConfig>, app: Router, capture_client_identity: bool) {
    let acceptor = TlsAcceptor::from(tls);
    loop {
        let (tcp, peer) = match listener.accept().await {
            Ok(v) => v,
            Err(e) => {
                eprintln!("fleet: accept error: {e}");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let _ = tcp.set_nodelay(true);
        let acceptor = acceptor.clone();
        let app = app.clone();
        tokio::spawn(async move {
            let tls_stream = match tokio::time::timeout(Duration::from_secs(15), acceptor.accept(tcp)).await {
                Ok(Ok(s)) => s,
                _ => return,
            };
            let identity = if capture_client_identity { peer_identity(tls_stream.get_ref().1.peer_certificates()) } else { None };
            let service = service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
                let app = app.clone();
                let identity = identity.clone();
                async move {
                    let mut req = req.map(Body::new);
                    if let Some((cn, fp)) = identity {
                        req.extensions_mut().insert(ClientIdentity { common_name: cn, fingerprint: fp });
                    }
                    let response = match tower::ServiceExt::oneshot(app, req).await {
                        Ok(r) => r,
                        Err(e) => match e {},
                    };
                    Ok::<_, std::convert::Infallible>(response)
                }
            });
            let mut builder = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new());
            builder.http1().keep_alive(true);
            let conn = builder.serve_connection_with_upgrades(TokioIo::new(tls_stream), service);
            if let Err(e) = tokio::time::timeout(Duration::from_secs(120), conn).await {
                let _ = e;
            }
            let _ = peer;
        });
    }
}
