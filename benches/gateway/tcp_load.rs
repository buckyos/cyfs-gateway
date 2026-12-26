//! Loopback only. Build with rustc --edition=2021 -O tcp_load.rs.
//! Each connection keeps one frame outstanding. When late, retain the original
//! schedule so that waiting behind earlier frames remains visible.
use std::io::{self, BufWriter, Read, Write};
use std::net::{Ipv4Addr, Shutdown, TcpListener, TcpStream};
use std::sync::{Arc, Barrier, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

const SIZE: usize = 512;
const WARM: usize = 32;

fn echo(port: u16) {
    for incoming in TcpListener::bind((Ipv4Addr::LOCALHOST, port))
        .unwrap()
        .incoming()
    {
        let mut stream = incoming.unwrap();
        stream.set_nodelay(true).unwrap();
        thread::spawn(move || {
            let mut buf = [0; SIZE];
            while let Ok(n @ 1..) = stream.read(&mut buf) {
                if stream.write_all(&buf[..n]).is_err() {
                    break;
                }
            }
        });
    }
}

fn connect(port: u16) -> TcpStream {
    let timeout = Duration::from_secs(10);
    let stream = TcpStream::connect_timeout(&(Ipv4Addr::LOCALHOST, port).into(), timeout).unwrap();
    stream.set_nodelay(true).unwrap();
    stream.set_read_timeout(Some(timeout)).unwrap();
    stream.set_write_timeout(Some(timeout)).unwrap();
    stream
}

fn offset(index: usize, rate: usize) -> u64 {
    index as u64 * 1_000_000_000 / rate as u64
}

fn load(port: u16, clients: usize, count: usize, normal: usize, burst: usize) {
    assert!(clients > 0 && count >= clients && count % clients == 0 && normal > 0 && burst > 0);
    let gate = Arc::new(Barrier::new(clients + 1));
    let start = Arc::new(OnceLock::<Instant>::new());
    let mut tasks = Vec::new();
    for id in 0..clients {
        // Connect and warm before the barrier. A bad endpoint fails before timing.
        let mut socket = connect(port);
        let mut frame = [id as u8; SIZE];
        frame[..8].copy_from_slice(&(id as u64).to_be_bytes());
        let mut response = [0; SIZE];
        for i in 0..WARM {
            frame[8..16].copy_from_slice(&(!(i as u64)).to_be_bytes());
            socket.write_all(&frame).unwrap();
            socket.read_exact(&mut response).unwrap();
            assert_eq!(frame, response);
        }
        let gate = gate.clone();
        let start = start.clone();
        tasks.push(thread::spawn(move || {
            let mut rows = Vec::with_capacity(3 * count / clients);
            gate.wait();
            let origin = *start.get().unwrap();
            let mut phase_start = 0;
            for (phase, rate) in [normal, burst, normal].into_iter().enumerate() {
                for seq in (id..count).step_by(clients) {
                    let index = phase * count + seq;
                    frame[8..16].copy_from_slice(&(index as u64).to_be_bytes());
                    let due = phase_start + offset(seq, rate);
                    let deadline = origin + Duration::from_nanos(due);
                    while let Some(wait) = deadline.checked_duration_since(Instant::now()) {
                        if wait.is_zero() {
                            break;
                        }
                        thread::sleep(wait);
                    }
                    let sent = origin.elapsed().as_nanos() as u64;
                    socket.write_all(&frame).unwrap();
                    socket.read_exact(&mut response).unwrap();
                    let done = origin.elapsed().as_nanos() as u64;
                    assert!(
                        frame == response,
                        "wrong reply on client {id}, frame {index}"
                    );
                    rows.push((index, due, sent, done));
                }
                phase_start += offset(count, rate);
            }
            socket.shutdown(Shutdown::Write).unwrap();
            assert_eq!(socket.read(&mut response).unwrap(), 0, "trailing data");
            rows
        }));
    }
    start
        .set(Instant::now() + Duration::from_millis(20))
        .unwrap();
    gate.wait();
    let results: Vec<_> = tasks.into_iter().map(|job| job.join().unwrap()).collect();
    let mut out = BufWriter::new(io::stdout().lock());
    writeln!(out, "client,index,due_ns,sent_ns,done_ns").unwrap();
    for (id, rows) in results.into_iter().enumerate() {
        for (index, due, sent, done) in rows {
            writeln!(out, "{id},{index},{due},{sent},{done}").unwrap();
        }
    }
    out.flush().unwrap();
}

fn main() {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let port = args[1].parse().unwrap();
    match args[0].as_str() {
        "echo" => echo(port),
        "load" => {
            let n = |i: usize| args[i].parse::<usize>().unwrap();
            load(port, n(2), n(3), n(4), n(5));
        }
        _ => panic!("expected echo PORT or load PORT CLIENTS COUNT NORMAL_RPS BURST_RPS"),
    }
}
