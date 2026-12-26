use super::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn options() -> Config {
    let mut cfg = Config::new(zeroize::Zeroizing::new([7; 32]));
    cfg.conn_window = 256 << 10;
    cfg.send_buffer = 64 << 10;
    cfg
}

#[tokio::test]
async fn dropped_final_writer_delivers_accepted_bytes() {
    tokio::time::timeout(Duration::from_secs(6), async {
        let cfg = options();
        let mut listener = listen("127.0.0.1:0".parse().unwrap(), cfg.clone())
            .await
            .unwrap();
        let client = connect(listener.local_addr(), cfg).await.unwrap();
        let mut tx = client.open("upload.test:443".into(), false).await.unwrap();
        let mut rx = listener.accept().await.unwrap().stream;
        tx.write_all(b"before drop").await.unwrap();
        drop(client);
        drop(tx);
        let mut got = vec![];
        rx.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"before drop");
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn last_owner_preserves_the_pending_fin_and_data() {
    tokio::time::timeout(Duration::from_secs(6), async {
        let cfg = options();
        let mut listener = listen("127.0.0.1:0".parse().unwrap(), cfg.clone())
            .await
            .unwrap();
        let client = connect(listener.local_addr(), cfg).await.unwrap();
        let mut tx = client.open("upload.test:443".into(), false).await.unwrap();
        let mut rx = listener.accept().await.unwrap().stream;
        drop(client);
        let body = vec![42u8; 60 << 10];
        tx.write_all(&body).await.unwrap();
        tx.shutdown().await.unwrap();
        drop(tx);
        let mut got = vec![];
        rx.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, body);
        rx.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn udp_carrier_streams_flow_control_half_close_and_datagrams() {
    tokio::time::timeout(Duration::from_secs(10), async {
        let cfg = options();
        let mut listener = listen("127.0.0.1:0".parse().unwrap(), cfg.clone())
            .await
            .unwrap();
        let client = connect(listener.local_addr(), cfg).await.unwrap();
        let mut a = client.open("example.test:80".into(), false).await.unwrap();
        let mut b = listener.accept().await.unwrap();
        assert_eq!(b.target, "example.test:80");
        let task = tokio::spawn(async move {
            let mut data = vec![];
            b.stream.read_to_end(&mut data).await.unwrap();
            assert_eq!(data.len(), 800_000);
            b.stream.write_all(&data).await.unwrap();
            b.stream.shutdown().await.unwrap();
        });
        let source: Vec<_> = (0..800_000).map(|n| (n % 223) as u8).collect();
        a.write_all(&source).await.unwrap();
        a.shutdown().await.unwrap();
        let mut answer = vec![];
        a.read_to_end(&mut answer).await.unwrap();
        assert_eq!(answer, source);
        task.await.unwrap();
        let mut udp = client.open("[::1]:12345".into(), true).await.unwrap();
        udp.send_datagram(b"hello").await.unwrap();
        let b = listener.accept().await.unwrap();
        assert_eq!(b.target, "[::1]:12345");
        assert!(b.stream.is_udp());
        assert_eq!(b.stream.recv_datagram().await.unwrap(), &b"hello"[..]);
        b.stream.send_datagram(b"world").await.unwrap();
        assert_eq!(udp.recv_datagram().await.unwrap(), &b"world"[..]);
        assert_eq!(udp.max_datagram_size(), client.max_datagram_size());
        assert!(udp.max_datagram_size() >= 1280);
        let large = vec![3u8; udp.max_datagram_size()];
        udp.send_datagram(&large).await.unwrap();
        assert_eq!(
            b.stream.recv_datagram().await.unwrap().as_ref(),
            large.as_slice()
        );
        assert!(udp.send_datagram(&vec![0; large.len() + 1]).await.is_err());
        udp.shutdown().await.unwrap();
        assert_eq!(
            b.stream.recv_datagram().await.unwrap_err().kind(),
            io::ErrorKind::UnexpectedEof
        );
        b.stream.send_datagram(b"reply after FIN").await.unwrap();
        assert_eq!(&udp.recv_datagram().await.unwrap()[..], b"reply after FIN");
        client.shutdown();
    })
    .await
    .expect("stream stalled");
}

#[tokio::test]
async fn early_drop_releases_an_inflight_stream() {
    tokio::time::timeout(Duration::from_secs(4), async {
        let cfg = options();
        let mut listener = listen("127.0.0.1:0".parse().unwrap(), cfg.clone())
            .await
            .unwrap();
        let client = connect(listener.local_addr(), cfg).await.unwrap();
        let a = client.open("test:80".into(), false).await.unwrap();
        let mut b = listener.accept().await.unwrap().stream;
        drop(a);
        assert!(b.read_u8().await.is_err());
        let mut c = client.open("test:81".into(), false).await.unwrap();
        c.write_u8(17).await.unwrap();
        let mut d = listener.accept().await.unwrap().stream;
        assert_eq!(d.read_u8().await.unwrap(), 17);
    })
    .await
    .unwrap();
}
