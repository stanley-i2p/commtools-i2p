use super::*;
use tokio::net::TcpListener;

fn parse_args(args: &str) -> Result<Option<Config>, String> {
    Config::parse(args.split_whitespace().map(str::to_owned))
}

#[test]
fn tunnel_defaults_and_overrides() {
    let config = parse_args("").unwrap().unwrap();
    assert_eq!(
        config.tunnels.sam_options(),
        "inbound.length=2 outbound.length=2 inbound.quantity=3 outbound.quantity=3"
    );
    let config = parse_args("--drops=2 --inbound-length 1 --outbound-length=8 --inbound-quantity=16 --outbound-quantity 4").unwrap().unwrap();
    assert_eq!(config.drop_count, 2);
    assert_eq!(
        config.tunnels.sam_options(),
        "inbound.length=1 outbound.length=8 inbound.quantity=16 outbound.quantity=4"
    );
}

#[test]
fn rejects_invalid_tunnel_arguments() {
    for args in [
        "--inbound-length 0",
        "--outbound-length=9",
        "--inbound-quantity 17",
        "--outbound-quantity=0",
        "--inbound-length",
        "--outbound-quantity=bad",
        "--inbound-quantity=3 --inbound-quantity 2",
    ] {
        assert!(parse_args(args).is_err(), "{args}");
    }
}

async fn command(socket: &mut SamSocket) -> String {
    read_line_from_half(&mut socket.0).await.unwrap().unwrap()
}

async fn hello(listener: &TcpListener) -> SamSocket {
    let (read, write) = listener.accept().await.unwrap().0.into_split();
    let mut socket = (BufReader::new(read), write);
    assert!(command(&mut socket).await.starts_with("HELLO VERSION "));
    socket
        .1
        .write_all(b"HELLO REPLY RESULT=OK VERSION=3.2\n")
        .await
        .unwrap();
    socket
}

async fn incoming_peer(listener: &TcpListener) -> SamSocket {
    let mut peer = hello(listener).await;
    assert_eq!(command(&mut peer).await, "STREAM ACCEPT ID=drop_0\n");
    peer.1
        .write_all(b"STREAM STATUS RESULT=OK\ntest-peer\n")
        .await
        .unwrap();
    peer
}

#[tokio::test]
async fn accepts_bursts_and_rejects_excess_without_spawning() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = listener.local_addr().unwrap().to_string();
    let state = ServerState::new(1);
    let slots = state.semaphore("drop_0").unwrap();
    let _reserved = slots
        .acquire_many((MAX_ACTIVE_CLIENTS_PER_DROP - 2) as u32)
        .await
        .unwrap();
    let mut clients = JoinSet::new();
    let peers = async {
        let first = incoming_peer(&listener).await;
        let second = incoming_peer(&listener).await;
        let mut excess = incoming_peer(&listener).await;
        assert_eq!(command(&mut excess).await, "ERR\n");
        assert_eq!(slots.available_permits(), 0);
        (first, second)
    };
    let active = tokio::select! {
        result = accept_loop("drop_0", &state, &endpoint, &mut clients) => panic!("{result:?}"),
        result = timeout(Duration::from_millis(1500), peers) => result.unwrap(),
    };
    assert_eq!(clients.len(), 2);
    drop(active);
    timeout(Duration::from_secs(2), async {
        while let Some(result) = clients.join_next().await {
            result.unwrap();
        }
    })
    .await
    .unwrap();
    assert_eq!(slots.available_permits(), 2);
}

#[tokio::test]
async fn failed_accept_still_backs_off() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = listener.local_addr().unwrap().to_string();
    let state = ServerState::new(1);
    let mut clients = JoinSet::new();
    let router = async {
        let mut socket = hello(&listener).await;
        assert_eq!(command(&mut socket).await, "STREAM ACCEPT ID=drop_0\n");
        socket
            .1
            .write_all(b"STREAM STATUS RESULT=I2P_ERROR\n")
            .await
            .unwrap();
        assert!(
            timeout(Duration::from_millis(500), listener.accept())
                .await
                .is_err()
        );
        let _next = hello(&listener).await;
    };
    tokio::select! {
        result = accept_loop("drop_0", &state, &endpoint, &mut clients) => panic!("{result:?}"),
        result = timeout(Duration::from_secs(4), router) => result.unwrap(),
    }
}

#[tokio::test]
async fn reconnects_with_saved_identity_and_closes_pending_accept() {
    timeout(Duration::from_secs(10), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dir = std::env::temp_dir().join(format!(
            "deaddrop-test-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&dir).await.unwrap();
        let keyfile = dir.join("drop_0.dat");
        let shutdown = Shutdown::new();
        let worker = tokio::spawn(supervise_drop(
            "drop_0".into(),
            keyfile.clone(),
            listener.local_addr().unwrap().to_string(),
            parse_args("--inbound-quantity 5 --outbound-length=3")
                .unwrap()
                .unwrap()
                .tunnels,
            ServerState::new(1),
            shutdown.clone(),
            &[0; 5],
        ));
        let mut failed = hello(&listener).await;
        assert!(
            command(&mut failed)
                .await
                .contains("DESTINATION=TRANSIENT ")
        );
        failed
            .1
            .write_all(b"SESSION STATUS RESULT=I2P_ERROR\n")
            .await
            .unwrap();
        drop(failed);
        for (round, expected) in ["TRANSIENT", "saved-test-key", "saved-test-key"]
            .into_iter()
            .enumerate()
        {
            let mut control = hello(&listener).await;
            let create = command(&mut control).await;
            assert!(create.contains(&format!("DESTINATION={expected} ")));
            assert!(create.ends_with(
                "inbound.length=2 outbound.length=3 inbound.quantity=5 outbound.quantity=3\n"
            ));
            control
                .1
                .write_all(b"SESSION STATUS RESULT=OK DESTINATION=saved-test-key\n")
                .await
                .unwrap();
            let mut accept = hello(&listener).await;
            assert_eq!(command(&mut accept).await, "STREAM ACCEPT ID=drop_0\n");
            assert_eq!(
                fs::read_to_string(&keyfile).await.unwrap(),
                "saved-test-key"
            );
            if round == 0 {
                accept
                    .1
                    .write_all(b"STREAM STATUS RESULT=OK\n")
                    .await
                    .unwrap();
                drop(control);
                assert!(matches!(
                    accept.0.read_u8().await.unwrap_err().kind(),
                    io::ErrorKind::UnexpectedEof | io::ErrorKind::ConnectionReset
                ));
            } else if round == 1 {
                accept
                    .1
                    .write_all(b"STREAM STATUS RESULT=INVALID_ID\n")
                    .await
                    .unwrap();
                assert_eq!(
                    control.0.read_u8().await.unwrap_err().kind(),
                    io::ErrorKind::UnexpectedEof
                );
            } else {
                shutdown.trigger();
                assert_eq!(
                    control.0.read_u8().await.unwrap_err().kind(),
                    io::ErrorKind::UnexpectedEof
                );
            }
        }
        worker.await.unwrap().unwrap();
        assert!(save_new_identity(&keyfile, "replacement").await.is_err());
        assert_eq!(
            fs::read_to_string(&keyfile).await.unwrap(),
            "saved-test-key"
        );
        fs::remove_file(keyfile).await.unwrap();
        fs::remove_dir(dir).await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn probe_accepts_healthy_reply_then_detects_stall() {
    timeout(Duration::from_secs(5), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (read, write) = listener.accept().await.unwrap().0.into_split();
        let mut router = (BufReader::new(read), write);
        let (read, write) = client.into_split();
        let monitor = tokio::spawn(monitor_session(
            (BufReader::new(read), write),
            Duration::from_millis(5),
            Duration::from_millis(500),
        ));
        assert_eq!(command(&mut router).await, "NAMING LOOKUP NAME=ME\n");
        router
            .1
            .write_all(b"NAMING REPLY RESULT=OK NAME=ME VALUE=test\n")
            .await
            .unwrap();
        assert_eq!(command(&mut router).await, "NAMING LOOKUP NAME=ME\n");
        assert_eq!(
            monitor.await.unwrap().unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn shutdown_interrupts_pending_handshake() {
    timeout(Duration::from_secs(5), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let shutdown = Shutdown::new();
        let worker = tokio::spawn(supervise_drop(
            "drop_0".into(),
            std::env::temp_dir().join(format!("unused-drop-{}.dat", std::process::id())),
            listener.local_addr().unwrap().to_string(),
            TunnelOptions::default(),
            ServerState::new(1),
            shutdown.clone(),
            &RETRY_SECONDS,
        ));
        let (mut stream, _) = listener.accept().await.unwrap();
        assert_eq!(stream.read_u8().await.unwrap(), b'H');
        shutdown.trigger();
        worker.await.unwrap().unwrap();
    })
    .await
    .unwrap();
}
