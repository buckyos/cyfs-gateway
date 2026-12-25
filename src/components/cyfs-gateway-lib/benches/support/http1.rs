//! Drive the actual HTTP/1.1 entry point over one persistent client connection.
//! The optional TCP cases bind only ephemeral loopback ports.
use super::{report, requests};
use buckyos_kit::AsyncStream;
use cyfs_gateway_lib::{ProcessChainHttpServer, ServerError, ServerManager, hyper_serve_http};
use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper_util::rt::TokioIo;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;
use tokio::net::{TcpListener, TcpStream};

enum Expected<'a> {
    Redirect(&'a str),
    Forward(&'a AtomicUsize),
}

async fn run(
    name: &str,
    server: Arc<ProcessChainHttpServer>,
    runs: usize,
    tcp: bool,
    expected: Expected<'_>,
) {
    let (client, stream): (Box<dyn AsyncStream>, Box<dyn AsyncStream>) = if tcp {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (stream, _) = listener.accept().await.unwrap();
        client.set_nodelay(true).unwrap();
        stream.set_nodelay(true).unwrap();
        (Box::new(client), Box::new(stream))
    } else {
        let (client, stream) = tokio::io::duplex(16 * 1024);
        (Box::new(client), Box::new(stream))
    };
    let gateway = tokio::spawn(hyper_serve_http(stream, server, requests::info()));
    let (mut sender, conn) = hyper::client::conn::http1::Builder::new()
        .handshake(TokioIo::new(client))
        .await
        .unwrap();
    let client = tokio::spawn(conn);
    let mut get = async || {
        let response = sender.send_request(requests::request()).await.unwrap();
        match expected {
            Expected::Forward(_) => {
                assert_eq!(response.status(), 200);
                assert_eq!(
                    response.into_body().collect().await.unwrap().to_bytes(),
                    &b"ok"[..]
                );
            }
            Expected::Redirect(location) => {
                assert_eq!(response.status(), 302);
                assert_eq!(response.headers()["location"], location);
                assert!(
                    response
                        .into_body()
                        .collect()
                        .await
                        .unwrap()
                        .to_bytes()
                        .is_empty()
                );
            }
        }
    };
    for _ in 0..20 {
        get().await;
    }
    let accepts = || match expected {
        Expected::Forward(n) => n.load(Ordering::Relaxed),
        Expected::Redirect(_) => 0,
    };
    let before = accepts();
    let mut samples = Vec::with_capacity(runs);
    let begin = Instant::now();
    for _ in 0..runs {
        let now = Instant::now();
        get().await;
        samples.push(now.elapsed().as_nanos() as u64);
    }
    report(name, 1, samples, begin.elapsed());
    if matches!(expected, Expected::Forward(_)) {
        eprintln!("{name} upstream_accepts={}", accepts() - before);
    }
    drop(sender);
    client.await.unwrap().unwrap();
    gateway.await.unwrap().unwrap();
}

// Isolate persistent HTTP/1 connections from the preceding worker tests.
// At 64k samples the top 0.1% spans 64 requests instead of eight.
pub async fn measure_duplex(runs: usize) {
    let manager = Arc::new(ServerManager::new());
    for (name, script, location) in [
        ("duplex_route", requests::ROUTE, requests::LOCATION),
        (
            "duplex_root_route",
            requests::ROOT_ROUTE,
            requests::HOST_LOCATION,
        ),
        (
            "duplex_dot_route",
            requests::DOT_ROUTE,
            requests::HOST_LOCATION,
        ),
    ] {
        let server = requests::server(&manager, script, false).await;
        run(name, server, runs, false, Expected::Redirect(location)).await;
    }
}

pub async fn measure(smoke: bool, tcp: bool) {
    let manager = Arc::new(ServerManager::new());
    let runs = if smoke {
        8
    } else if tcp {
        300
    } else {
        8_000
    };
    let cases = if tcp {
        [
            ("tcp_return", requests::FIXED),
            ("tcp_route", requests::ROUTE),
        ]
        .as_slice()
    } else {
        [("duplex_route", requests::ROUTE)].as_slice()
    };
    for &(name, script) in cases {
        let server = requests::server(&manager, script, false).await;
        run(
            name,
            server,
            runs,
            tcp,
            Expected::Redirect(requests::LOCATION),
        )
        .await;
    }
    if !tcp {
        return;
    }

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = listener.local_addr().unwrap();
    let accepts = Arc::new(AtomicUsize::new(0));
    let count = accepts.clone();
    let upstream = tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            stream.set_nodelay(true).unwrap();
            count.fetch_add(1, Ordering::Relaxed);
            tokio::spawn(async move {
                let service = hyper::service::service_fn(
                    async |req: hyper::Request<hyper::body::Incoming>| {
                        assert_eq!(req.uri().path(), "/api/node1/admin/dir/file");
                        req.into_body().collect().await.unwrap();
                        Ok::<_, ServerError>(http::Response::new(Full::new(Bytes::from_static(
                            b"ok",
                        ))))
                    },
                );
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });
    let fixed = format!(r#"forward "http://{target}";"#);
    let route = requests::ROUTE.replace(requests::FIXED, &fixed);
    for (name, script) in [("tcp_forward", fixed), ("tcp_route_forward", route)] {
        let server = requests::server(&manager, &script, false).await;
        run(name, server, runs, true, Expected::Forward(&accepts)).await;
    }
    upstream.abort();
}
