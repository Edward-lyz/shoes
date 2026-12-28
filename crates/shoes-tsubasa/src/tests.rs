use super::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn options() -> Config {
    let mut cfg = Config::new(zeroize::Zeroizing::new([7; 32]));
    cfg.conn_window = 256 << 10;
    cfg.send_buffer = 64 << 10;
    cfg
}

#[tokio::test]
async fn both_handshakes_start_but_only_one_application_stream_is_opened() {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    tokio::time::timeout(Duration::from_secs(5), async {
        let mut cfg = options();
        cfg.udp_copies = 4;
        let mut listener = listen("127.0.0.1:0".parse().unwrap(), cfg.clone())
            .await
            .unwrap();
        cfg.handshake_paths = 2;
        let started = Arc::new(AtomicUsize::new(0));
        let barrier = Arc::new(tokio::sync::Barrier::new(2));
        let future = connect_udp_with(listener.local_addr(), cfg, || async {
            let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
            started.fetch_add(1, Ordering::SeqCst);
            barrier.wait().await;
            Ok(socket)
        });
        fn assert_send<T: Send>(_: &T) {}
        assert_send(&future);
        let client = future.await.unwrap();
        assert_eq!(started.load(Ordering::SeqCst), 2);
        let app = client.open("dns.example:53".into(), true).await.unwrap();
        let server = listener.accept().await.unwrap().stream;
        // Two identical application messages are distinct. All their wire
        // copies retain their respective inner packet numbers.
        for _ in 0..2 {
            app.send_datagram(b"same").await.unwrap();
        }
        for _ in 0..2 {
            assert_eq!(server.recv_datagram().await.unwrap(), &b"same"[..]);
        }
        server.send_datagram(b"response").await.unwrap();
        assert_eq!(app.recv_datagram().await.unwrap(), &b"response"[..]);
        tokio::select! {
            _=listener.accept()=>panic!("both candidates reached the application"),
            _=server.recv_datagram()=>panic!("duplicate request"),
            _=app.recv_datagram()=>panic!("duplicate reply"),
            _=tokio::time::sleep(Duration::from_millis(90))=>{}
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn failed_first_bind_does_not_prevent_the_second_path() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let mut cfg = options();
    let mut listener = listen("127.0.0.1:0".parse().unwrap(), cfg.clone())
        .await
        .unwrap();
    cfg.handshake_paths = 2;
    let calls = AtomicUsize::new(0);
    let client = connect_udp_with(listener.local_addr(), cfg, || async {
        if calls.fetch_add(1, Ordering::Relaxed) == 0 {
            return Err(io::ErrorKind::AddrInUse.into());
        }
        tokio::net::UdpSocket::bind("127.0.0.1:0").await
    })
    .await
    .unwrap();
    let mut s = client.open("example.test:80".into(), false).await.unwrap();
    s.write_all(b"x").await.unwrap();
    assert_eq!(
        listener
            .accept()
            .await
            .unwrap()
            .stream
            .read_u8()
            .await
            .unwrap(),
        b'x'
    );
    assert_eq!(calls.load(Ordering::Relaxed), 2);
}

#[test]
fn redundant_packets_survive_a_burst_without_duplicate_delivery() {
    use crate::{
        packet::{DGRAM, Reader},
        stripes::{Receive, Transmit},
    };
    use std::time::Instant;
    let now = Instant::now();
    let expires = now + crate::stream::DATAGRAM_AGE;
    let mut tx = Transmit::new(1 << 20, false, 0);
    let mut rx = Receive::new(1 << 20);
    let frame = [DGRAM, 1, 1, b'a'];
    tx.disposable(&frame, Some((expires, 4)));
    let (original, meta) = tx.out.pop_front().unwrap();
    tx.sent_packet(Some(meta.unwrap()), &original, now);
    tx.disposable(&[DGRAM, 1, 1, b'b'], Some((expires, 1)));
    let (later, _) = tx.out.pop_front().unwrap();
    let mut read = |data: &[u8]| {
        let mut r = Reader(data);
        let n = r.uv().unwrap();
        let back = r.uv().unwrap();
        rx.record_packet(n, back, now, r.0).unwrap()
    };
    assert!(read(&later));
    assert!(!tx.ready_copy(now));
    for ms in [4, 10, 20] {
        let t = now + Duration::from_millis(ms);
        assert!(tx.ready_copy(t));
        let (copy, meta) = tx.out.pop_front().unwrap();
        tx.sent_packet(Some(meta.unwrap()), &copy, t);
        assert_eq!(copy, original);
        // Drop the first three transmissions and accept only the last.
        if ms == 20 {
            // A reliable packet sent after the last copy can overtake
            // that copy on the wire. The original number is still valid.
            tx.stripe(&[bytes::Bytes::from_static(&[crate::packet::PING])], t);
            let (overtaking, _) = tx.out.pop_front().unwrap();
            assert!(read(&overtaking));
            assert!(read(&copy));
            assert!(!read(&original));
        }
    }
    assert!(tx.copy_deadline().is_none());
    tx.disposable(&frame, Some((expires, 4)));
    let (packet, d) = tx.out.pop_front().unwrap();
    tx.sent_packet(Some(d.unwrap()), &packet, now);
    assert!(!tx.ready_copy(expires));
    assert!(tx.copy_deadline().is_none());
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
