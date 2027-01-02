//! Persistent loopback clients and the gateway use independent Tokio runtimes.
#[path = "placement.rs"]
pub mod placement;
use super::{backlog::Schedule, requests};
use cyfs_gateway_lib::{
    HttpServer, ServerError, ServerManager, ServerResult, StreamInfo, hyper_serve_http,
};
use futures::{FutureExt, StreamExt, stream::FuturesUnordered};
use http::{Response, Version, header};
use http_body_util::{BodyExt, combinators::BoxBody};
use hyper::{
    body::Bytes,
    client::conn::{http1, http2},
};
use hyper_util::rt::{TokioExecutor, TokioIo};
use placement::{Placement, Pools, Snapshot, Workers, bind, delta, read_schedstat, schedstat_path};
use std::{
    hint::spin_loop,
    sync::{Arc, OnceLock},
    thread::ThreadId,
    time::{Duration, Instant},
};
use tokio::{
    net::{TcpListener, TcpStream},
    runtime::Handle,
    sync::{mpsc, oneshot},
    task::JoinSet,
};

type Body = BoxBody<Bytes, ServerError>;
pub const WARMUP: usize = 16;
const INDEX: &str = "x-bench-id";

#[derive(Clone, Copy)]
pub struct Config {
    pub case: &'static str,
    pub h2: bool,
    pub handler_timing: bool,
    pub connections: usize,
    pub streams: usize,
    pub workers: usize,
    pub clients: usize,
    pub schedule: Schedule,
}

impl Config {
    pub fn limit(self) -> usize {
        if self.h2 { self.streams } else { 1 }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Handler {
    pub start: Instant,
    pub end: Instant,
    pub worker: ThreadId,
}

struct Timed {
    inner: Arc<dyn HttpServer>,
    stamps: Vec<OnceLock<Handler>>,
}

#[async_trait::async_trait]
impl HttpServer for Timed {
    fn id(&self) -> String {
        self.inner.id()
    }
    fn http_version(&self) -> Version {
        self.inner.http_version()
    }
    fn http3_port(&self) -> Option<u16> {
        None
    }

    async fn serve_request(
        &self,
        mut req: requests::Request,
        info: StreamInfo,
    ) -> ServerResult<Response<Body>> {
        assert_eq!(req.version(), self.http_version());
        let Some(id) = req.headers_mut().remove(INDEX) else {
            return self.inner.serve_request(req, info).await;
        };
        let id: usize = id.to_str().unwrap().parse().unwrap();
        let worker = std::thread::current().id();
        let start = Instant::now();
        let response = self.inner.serve_request(req, info).await;
        self.stamps[id]
            .set(Handler {
                start,
                end: Instant::now(),
                worker,
            })
            .expect("duplicate request");
        response
    }
}

#[derive(Debug)]
pub struct Sample {
    pub id: usize,
    pub due: Instant,
    pub queued: Instant,
    pub sent: Instant,
    pub handler: Option<Handler>,
    pub end: Instant,
}

/// Select by submission-to-completion latency, including ties. The requests
/// with the largest total latency can instead be dominated by client queuing.
/// Return time-weighted shares only if every selected sample has timestamps.
pub fn roundtrip_tail(samples: &[Sample], threshold: Duration) -> (usize, Option<[f64; 3]>) {
    let mut count = 0;
    let mut complete = true;
    let mut times = [0u128; 3];
    for s in samples {
        if s.end - s.sent < threshold {
            continue;
        }
        count += 1;
        if let Some(h) = s.handler {
            times[0] += (h.start - s.sent).as_nanos();
            times[1] += (h.end - h.start).as_nanos();
            times[2] += (s.end - h.end).as_nanos();
        } else {
            complete = false;
        }
    }
    let total: u128 = times.iter().sum();
    let shares = (complete && total > 0).then(|| times.map(|t| 100.0 * t as f64 / total as f64));
    (count, shares)
}

pub struct Run {
    pub start: Instant,
    pub samples: Vec<Sample>,
    pub max_inflight: usize,
    pub gateway: Snapshot,
    pub client: Snapshot,
    pub producer: Option<[u64; 2]>,
}

enum Client {
    H1(http1::SendRequest<Body>),
    H2(http2::SendRequest<Body>),
}

impl Client {
    async fn ready(&mut self) {
        match self {
            Self::H1(tx) => tx.ready().await.unwrap(),
            Self::H2(tx) => tx.ready().await.unwrap(),
        }
    }

    fn send(
        &mut self,
        req: requests::Request,
        location: &'static str,
        post: Option<u16>,
    ) -> impl Future<Output = Instant> + use<> {
        let version = req.version();
        let response = match self {
            Self::H1(tx) => tx.send_request(req).left_future(),
            Self::H2(tx) => tx.send_request(req).right_future(),
        };
        async move {
            let response = response.await.unwrap();
            assert_eq!(response.version(), version);
            assert_eq!(response.status(), 302);
            assert_eq!(response.headers()["location"], location);
            if let Some(port) = post {
                assert_eq!(
                    response.headers()["x-target"]
                        .to_str()
                        .unwrap()
                        .parse::<u16>()
                        .unwrap(),
                    port
                );
            }
            assert!(
                response
                    .into_body()
                    .collect()
                    .await
                    .unwrap()
                    .to_bytes()
                    .is_empty()
            );
            Instant::now()
        }
    }
}

fn request(h2: bool, id: Option<usize>) -> requests::Request {
    let mut req = requests::request();
    if h2 {
        *req.version_mut() = Version::HTTP_2;
        req.headers_mut().remove(header::HOST);
        *req.uri_mut() = "http://api-prod.Example.com/api/node1/admin/dir/file"
            .parse()
            .unwrap();
    }
    if let Some(i) = id {
        req.headers_mut()
            .insert(INDEX, header::HeaderValue::from(i as u64));
    }
    req
}

struct Job {
    id: usize,
    due: Instant,
    queued: Instant,
}

async fn drive(
    mut client: Client,
    mut queue: mpsc::UnboundedReceiver<Job>,
    config: Config,
    location: &'static str,
    post: Option<u16>,
    ready: oneshot::Sender<()>,
    timed: Option<Arc<Timed>>,
) -> (Vec<Sample>, usize) {
    let mut results = Vec::with_capacity(config.schedule.runs.div_ceil(config.connections));
    for _ in 0..WARMUP {
        client.ready().await;
        client.send(request(config.h2, None), location, post).await;
    }
    ready.send(()).unwrap();
    let mut pending = FuturesUnordered::new();
    let mut peak = 0;
    let mut open = true;
    while open || !pending.is_empty() {
        tokio::select! {
            biased;
            Some((job, sent, end)) = pending.next(), if !pending.is_empty() => {
                let job: Job = job;
                assert!(job.due <= job.queued && job.queued <= sent && sent <= end);
                let handler = timed.as_ref().map(|server| {
                    let stamp = *server.stamps[job.id].get().expect("missing handler timestamp");
                    assert!(sent <= stamp.start && stamp.start <= stamp.end && stamp.end <= end);
                    stamp
                });
                results.push(Sample {
                    id: job.id,
                    due: job.due,
                    queued: job.queued,
                    sent,
                    handler,
                    end,
                });
            }
            next = queue.recv(), if open && pending.len() < config.limit() => {
                let Some(job) = next else {
                    open = false;
                    continue;
                };
                let req = request(config.h2, config.handler_timing.then_some(job.id));
                client.ready().await;
                let sent = Instant::now();
                let response = client.send(req, location, post);
                pending.push(async move { (job, sent, response.await) });
                peak = peak.max(pending.len());
            }
        }
    }
    (results, peak)
}

pub async fn run_connections(
    config: Config,
    gateway: Handle,
    pools: &Pools,
    inner: Arc<dyn HttpServer>,
    location: &'static str,
    post: bool,
) -> Run {
    let total = config.schedule.runs;
    // Keep the uninstrumented control free of the extra header, handler
    // wrapper, timestamp storage and per-request server clock reads.
    let mut timed = None;
    let server: Arc<dyn HttpServer> = if config.handler_timing {
        let wrapper = Arc::new(Timed {
            inner,
            stamps: (0..total).map(|_| OnceLock::new()).collect(),
        });
        timed = Some(wrapper.clone());
        wrapper
    } else {
        inner
    };
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();
    let serving = gateway.spawn(async move {
        let listener = TcpListener::from_std(listener).unwrap();
        let mut tasks = JoinSet::new();
        for _ in 0..config.connections {
            let (socket, peer) = listener.accept().await.unwrap();
            socket.set_nodelay(true).unwrap();
            let info = StreamInfo {
                src_addr: Some(peer.to_string()),
                dst_addr: Some(addr.to_string()),
                ..Default::default()
            };
            tasks.spawn(hyper_serve_http(Box::new(socket), server.clone(), info));
        }
        while let Some(r) = tasks.join_next().await {
            r.unwrap().unwrap();
        }
    });
    let mut drivers = JoinSet::new();
    let mut clients = JoinSet::new();
    let mut queues = Vec::new();
    let mut ready = Vec::new();
    for _ in 0..config.connections {
        let socket = TcpStream::connect(addr).await.unwrap();
        socket.set_nodelay(true).unwrap();
        let io = TokioIo::new(socket);
        let sender = if config.h2 {
            let (tx, conn) = http2::handshake(TokioExecutor::new(), io).await.unwrap();
            drivers.spawn(conn);
            Client::H2(tx)
        } else {
            let (tx, conn) = http1::handshake(io).await.unwrap();
            drivers.spawn(conn);
            Client::H1(tx)
        };
        let (tx, rx) = mpsc::unbounded_channel();
        let (signal, wait) = oneshot::channel();
        queues.push(tx);
        ready.push(wait);
        clients.spawn(drive(
            sender,
            rx,
            config,
            location,
            post.then_some(addr.port()),
            signal,
            timed.clone(),
        ));
    }
    for signal in ready {
        signal.await.unwrap();
    }
    // One dedicated producer. Never stop the clock when a client has no
    // free stream. All jobs are bounded by the requested sample count.
    let client = Handle::current();
    let gateway_before = pools.gateway.snapshot(&gateway);
    let client_before = pools.client.snapshot(&client);
    let producer = pools.producer.clone();
    let (start, producer) = tokio::task::spawn_blocking(move || {
        bind(&producer).expect("producer CPU placement failed");
        let path = schedstat_path();
        let before = path.as_deref().and_then(read_schedstat);
        let start = Instant::now() + Duration::from_millis(3);
        for id in 0..total {
            let due = start + config.schedule.due(id);
            while Instant::now() < due {
                spin_loop();
            }
            queues[id % config.connections]
                .send(Job {
                    id,
                    due,
                    queued: Instant::now(),
                })
                .unwrap();
        }
        let after = path.as_deref().and_then(read_schedstat);
        (start, delta(before, after))
    })
    .await
    .unwrap();
    let mut samples = Vec::with_capacity(total);
    let mut max_inflight = 0;
    while let Some(result) = clients.join_next().await {
        let (mut part, peak) = result.unwrap();
        max_inflight = max_inflight.max(peak);
        samples.append(&mut part);
    }
    let gateway = pools.gateway.snapshot(&gateway).since(gateway_before);
    let client = pools.client.snapshot(&client).since(client_before);
    while let Some(result) = drivers.join_next().await {
        result.unwrap().unwrap();
    }
    serving.await.unwrap();
    samples.sort_unstable_by_key(|s| s.id);
    assert_eq!(samples.len(), total);
    assert!(samples.iter().enumerate().all(|(i, s)| s.id == i));
    Run {
        start,
        samples,
        max_inflight,
        gateway,
        client,
        producer,
    }
}

pub fn measure(config: Config, placement: &Placement, intervals: [Option<u32>; 2]) -> Run {
    let (gateway, server_threads) =
        Workers::start("pc-gateway", 0, config.workers, placement, intervals[0]);
    let (clients, client_threads) = Workers::start(
        "pc-client",
        config.workers,
        config.clients,
        placement,
        intervals[1],
    );
    let pools = Pools {
        gateway: server_threads,
        client: client_threads,
        producer: placement.producer().to_vec(),
    };
    let manager = Arc::new(ServerManager::new());
    let (_, script, post, location) = *requests::HANDLERS
        .iter()
        .find(|h| h.0 == config.case)
        .unwrap();
    let version = if config.h2 { "HTTP/2" } else { "HTTP/1.1" };
    let server = gateway.block_on(requests::server_version(&manager, script, post, version));
    clients.block_on(async {
        tokio::time::timeout(
            config.schedule.due(config.schedule.runs) + Duration::from_secs(60),
            run_connections(
                config,
                gateway.handle().clone(),
                &pools,
                server,
                location,
                post,
            ),
        )
        .await
        .expect("loopback benchmark timed out")
    })
}
