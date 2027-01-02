use cyfs_process_chain::{ProbeStatus, read_probe};
use tokio::io::AsyncReadExt;

#[tokio::test(start_paused = true)]
async fn partial_probe_deadline_must_not_slide_on_each_byte() {
    use tokio::{
        io::AsyncWriteExt,
        time::{Duration, Instant, sleep},
    };
    let (mut client, server) = tokio::io::duplex(16);
    let mut stream: Box<dyn buckyos_kit::AsyncStream> = Box::new(server);
    let send = async {
        client.write_all(b"a").await.unwrap();
        sleep(Duration::from_secs(7)).await;
        client.write_all(b"b").await.unwrap();
        sleep(Duration::from_secs(6)).await;
        client.write_all(b"c").await.unwrap();
    };
    let receive = async {
        let start = Instant::now();
        let (bytes, result) = read_probe(&mut stream, |_: &[u8]| ProbeStatus::<()>::Partial)
            .await
            .unwrap();
        assert_eq!(start.elapsed(), Duration::from_secs(10));
        assert_eq!(bytes, b"ab");
        assert!(result.is_none());
        assert_eq!(stream.read_u8().await.unwrap(), b'c');
    };
    tokio::join!(send, receive);
}
