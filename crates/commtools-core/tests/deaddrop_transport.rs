use commtools_core::config::SamEndpoint;
use commtools_core::deaddrop::{
    DeaddropClient, DeaddropConfig, GetReplicaStatus, PutReplicaStatus, PutStatus,
    find_pow_counter, verify_pow,
};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::{Duration, timeout};

const DROP_SERVER: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.b32.i2p";

#[test]
fn proof_of_work_matches_the_deaddrop_server_material() {
    let counter = find_pow_counter(8, "drop_key", b"offline").expect("proof of work");
    assert_eq!(counter, 411);
    assert!(verify_pow(8, "drop_key", b"offline", counter));
    assert!(!verify_pow(8, "drop_key", b"changed", counter));
    assert!(find_pow_counter(0, "drop_key", b"offline").is_err());
}

#[test]
fn deaddrop_configuration_validates_and_deduplicates_servers() {
    let endpoint = SamEndpoint::default();
    let config = DeaddropConfig::with_pow_bits(
        endpoint.clone(),
        "offline-session",
        [DROP_SERVER.to_string(), DROP_SERVER.to_ascii_uppercase()],
        8,
    )
    .expect("valid config");
    assert_eq!(config.servers(), &[DROP_SERVER.to_string()]);
    assert!(DeaddropConfig::new(endpoint.clone(), "offline-session", Vec::new()).is_err());
    assert!(
        DeaddropConfig::new(endpoint.clone(), "offline-session", ["not-i2p".to_string()]).is_err()
    );
    assert!(
        DeaddropConfig::with_pow_bits(endpoint, "offline-session", [DROP_SERVER.to_string()], 0,)
            .is_err()
    );
}

#[tokio::test]
async fn invalid_operations_are_rejected_before_sam_is_touched() {
    let config = DeaddropConfig::with_pow_bits(
        SamEndpoint::default(),
        "offline-session",
        [DROP_SERVER.to_string()],
        8,
    )
    .expect("config");
    let client = DeaddropClient::new(config);

    assert!(client.put("bad key", b"blob").await.is_err());
    assert!(client.get("bad key").await.is_err());
    assert!(
        client
            .put("valid_key", &vec![0; 256 * 1024 + 1])
            .await
            .is_err()
    );
    assert!(!client.is_started());
}

#[tokio::test]
async fn learned_servers_are_shared_by_existing_handles_and_validated_atomically() {
    let config =
        DeaddropConfig::new(SamEndpoint::default(), "merge", [DROP_SERVER.to_string()]).unwrap();
    let client = DeaddropClient::new(config);
    let existing = client.clone();
    let added = format!("{}.b32.i2p", "b".repeat(52));
    assert!(
        client
            .extend_servers(&[added.clone(), "invalid".into()])
            .is_err()
    );
    assert_eq!(existing.config().servers(), &[DROP_SERVER.to_string()]);
    client
        .extend_servers(&[added.to_uppercase(), added.clone()])
        .unwrap();
    assert_eq!(
        existing.config().servers(),
        &[DROP_SERVER.to_string(), added.clone()]
    );
    let too_many = (0..commtools_core::MAX_DEADDROP_SERVERS)
        .map(|index| {
            format!(
                "{}{}{}.b32.i2p",
                "c".repeat(50),
                char::from(b'a' + (index / 26) as u8),
                char::from(b'a' + (index % 26) as u8)
            )
        })
        .collect::<Vec<_>>();
    assert!(client.extend_servers(&too_many).is_err());
    assert_eq!(existing.config().servers().len(), 2);
    client.shutdown().await.unwrap();
    assert!(matches!(
        existing.get_from_servers("key", &[added]).await,
        Err(commtools_core::DeaddropError::Closed)
    ));
}

#[tokio::test]
async fn retry_after_get_creation_failure_reuses_the_put_session() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (put, _) = listener.accept().await.unwrap();
        let (read, mut write) = put.into_split();
        let mut put_reader = BufReader::new(read);
        complete_transient_session(&mut put_reader, &mut write, "retry_put", "put-private").await;
        let (failed, _) = listener.accept().await.unwrap();
        drop(failed);
        let (get, _) = listener.accept().await.unwrap();
        let (read, mut write) = get.into_split();
        let mut get_reader = BufReader::new(read);
        complete_transient_session(&mut get_reader, &mut write, "retry_get", "get-private").await;
        let (mut probe, _writer) =
            accept_connected_stream(&listener, "retry_put", DROP_SERVER).await;
        assert_stream_closed(&mut probe).await;
        assert_stream_closed(&mut put_reader).await;
        assert_stream_closed(&mut get_reader).await;
    });
    let endpoint = SamEndpoint::new(address.ip().to_string(), address.port()).unwrap();
    let client = DeaddropClient::new(
        DeaddropConfig::new(endpoint, "retry", [DROP_SERVER.to_string()]).unwrap(),
    );
    assert!(client.start().await.is_err());
    assert!(!client.is_closed());
    assert!(!client.is_started());
    timeout(Duration::from_secs(5), client.start())
        .await
        .unwrap()
        .unwrap();
    client.shutdown().await.unwrap();
    server.await.unwrap();
}

#[tokio::test]
async fn put_replacements_reuse_the_request_and_respect_revocation() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let endpoint = SamEndpoint::new(address.ip().to_string(), address.port()).unwrap();
    let servers = (b'a'..=b'g')
        .map(|letter| format!("{}.b32.i2p", char::from(letter).to_string().repeat(52)))
        .collect::<Vec<_>>();
    let config = DeaddropConfig::with_pow_bits(endpoint, "replace", servers.clone(), 8).unwrap();
    let client = DeaddropClient::new(config);
    let expected = servers.clone();
    let server = tokio::spawn(async move {
        let (put, _) = listener.accept().await.unwrap();
        let (read, mut put_write) = put.into_split();
        let mut put_reader = BufReader::new(read);
        complete_transient_session(
            &mut put_reader,
            &mut put_write,
            "replace_put",
            "put-private",
        )
        .await;
        let (get, _) = listener.accept().await.unwrap();
        let (read, mut get_write) = get.into_split();
        let mut get_reader = BufReader::new(read);
        complete_transient_session(
            &mut get_reader,
            &mut get_write,
            "replace_get",
            "get-private",
        )
        .await;
        let (mut probe, _writer) =
            accept_connected_stream(&listener, "replace_put", DROP_SERVER).await;
        assert_stream_closed(&mut probe).await;

        for round in [0..4, 4..6, 4..6, 0..1, 0..1] {
            let mut seen = Vec::new();
            for _ in round.clone() {
                let (socket, _) = listener.accept().await.unwrap();
                let (read, mut write) = socket.into_split();
                let mut reader = BufReader::new(read);
                assert_eq!(
                    read_line(&mut reader).await,
                    "HELLO VERSION MIN=3.0 MAX=3.2"
                );
                write
                    .write_all(b"HELLO REPLY RESULT=OK VERSION=3.2\n")
                    .await
                    .unwrap();
                let command = read_line(&mut reader).await;
                let destination = command
                    .strip_prefix("STREAM CONNECT ID=replace_put DESTINATION=")
                    .unwrap();
                let index = expected
                    .iter()
                    .position(|server| server == destination)
                    .unwrap();
                assert!(round.contains(&index));
                assert!(!seen.contains(&index));
                seen.push(index);
                write.write_all(b"STREAM STATUS RESULT=OK\n").await.unwrap();
                assert_eq!(read_line(&mut reader).await, "PUT drop_key 7 411");
                let mut body = [0; 7];
                reader.read_exact(&mut body).await.unwrap();
                assert_eq!(&body, b"offline");
                let response = match index {
                    4 => "EXISTS\n",
                    5 => "OK\n",
                    _ => "ERR\n",
                };
                write.write_all(response.as_bytes()).await.unwrap();
                assert_stream_closed(&mut reader).await;
            }
        }
        assert_stream_closed(&mut put_reader).await;
        assert_stream_closed(&mut get_reader).await;
    });
    timeout(Duration::from_secs(8), async {
        let result = client
            .put_with_replacements("drop_key", b"offline", &servers[..4], &servers, || true)
            .await
            .unwrap();
        assert_eq!(result.status, PutStatus::Stored);
        assert_eq!(result.replicas.len(), 6);
        assert_eq!(result.successful_servers, servers[4..6]);
        let partial = client
            .put_with_replacements("drop_key", b"offline", &servers[4..6], &servers, || true)
            .await
            .unwrap();
        assert_eq!(partial.status, PutStatus::Stored);
        assert_eq!(partial.successful_servers, servers[4..6]);
        assert_eq!(partial.replicas.len(), 3);
        assert_eq!(partial.replicas[0].status, PutReplicaStatus::Rejected);
        let result = client
            .put_with_replacements("drop_key", b"offline", &servers[..1], &servers, || false)
            .await
            .unwrap();
        assert_eq!(result.status, PutStatus::Failed);
        assert_eq!(result.replicas.len(), 1);
        client.shutdown().await.unwrap();
        server.await.unwrap();
    })
    .await
    .expect("unexpected extra PUT or blocked stream");
}

#[tokio::test]
async fn stalled_replicas_close_without_losing_healthy_results_or_sessions() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let healthy = format!("{}.b32.i2p", "b".repeat(52));
    let endpoint = SamEndpoint::new(address.ip().to_string(), address.port()).unwrap();
    let config = DeaddropConfig::new(
        endpoint,
        "bounded",
        [DROP_SERVER.to_string(), healthy.clone()],
    )
    .unwrap();
    assert!(config.clone().with_server_timeout(Duration::ZERO).is_err());
    let client = DeaddropClient::new(
        config
            .with_server_timeout(Duration::from_millis(500))
            .unwrap(),
    );
    let server = tokio::spawn(async move {
        let (put, _) = listener.accept().await.unwrap();
        let (read, mut put_write) = put.into_split();
        let mut put_reader = BufReader::new(read);
        complete_transient_session(
            &mut put_reader,
            &mut put_write,
            "bounded_put",
            "put-private",
        )
        .await;
        let (get, _) = listener.accept().await.unwrap();
        let (read, mut get_write) = get.into_split();
        let mut get_reader = BufReader::new(read);
        complete_transient_session(
            &mut get_reader,
            &mut get_write,
            "bounded_get",
            "get-private",
        )
        .await;

        let (probe, _) = listener.accept().await.unwrap();
        let (read, mut write) = probe.into_split();
        let mut reader = BufReader::new(read);
        assert_eq!(
            read_line(&mut reader).await,
            "HELLO VERSION MIN=3.0 MAX=3.2"
        );
        write
            .write_all(b"HELLO REPLY RESULT=OK VERSION=3.2\n")
            .await
            .unwrap();
        assert_eq!(
            read_line(&mut reader).await,
            format!("STREAM CONNECT ID=bounded_put DESTINATION={DROP_SERVER}")
        );
        tokio::time::sleep(Duration::from_millis(750)).await;
        write.write_all(b"STREAM STATUS RESULT=OK\n").await.unwrap();
        assert_stream_closed(&mut reader).await;
        let (mut probe, _writer) =
            accept_connected_stream(&listener, "bounded_put", &healthy).await;
        assert_stream_closed(&mut probe).await;

        for action in ["put", "get"] {
            let mut workers = tokio::task::JoinSet::new();
            for _ in 0..2 {
                let (socket, _) = listener.accept().await.unwrap();
                let good = healthy.clone();
                workers.spawn(async move {
                    let (read, mut write) = socket.into_split();
                    let mut reader = BufReader::new(read);
                    assert_eq!(
                        read_line(&mut reader).await,
                        "HELLO VERSION MIN=3.0 MAX=3.2"
                    );
                    write
                        .write_all(b"HELLO REPLY RESULT=OK VERSION=3.2\n")
                        .await
                        .unwrap();
                    let command = read_line(&mut reader).await;
                    let prefix = format!("STREAM CONNECT ID=bounded_{action} DESTINATION=");
                    let destination = command.strip_prefix(prefix.as_str()).unwrap();
                    assert!(destination == DROP_SERVER || destination == good);
                    write.write_all(b"STREAM STATUS RESULT=OK\n").await.unwrap();
                    if action == "put" {
                        assert_eq!(read_line(&mut reader).await, "PUT key 3 42");
                        let mut body = [0; 3];
                        reader.read_exact(&mut body).await.unwrap();
                        assert_eq!(&body, b"abc");
                        if destination == good {
                            write.write_all(b"OK\n").await.unwrap();
                        }
                    } else {
                        assert_eq!(read_line(&mut reader).await, "GET key");
                        write.write_all(b"OK 3\na").await.unwrap();
                        if destination == good {
                            write.write_all(b"bc").await.unwrap();
                        }
                    }
                    assert_stream_closed(&mut reader).await;
                });
            }
            while let Some(result) = workers.join_next().await {
                result.unwrap();
            }
        }
        let (mut reader, mut writer) =
            accept_connected_stream(&listener, "bounded_get", DROP_SERVER).await;
        assert_eq!(read_line(&mut reader).await, "GET next");
        writer.write_all(b"MISS\n").await.unwrap();
        assert_stream_closed(&mut reader).await;
        assert_stream_closed(&mut put_reader).await;
        assert_stream_closed(&mut get_reader).await;
    });

    timeout(Duration::from_secs(8), async {
        client.start().await.unwrap();
        let put = client.put_with_counter("key", b"abc", 42).await.unwrap();
        assert_eq!(put.status, PutStatus::Stored);
        assert_eq!(put.replicas[0].server, DROP_SERVER);
        assert_eq!(put.replicas[0].status, PutReplicaStatus::Failed);
        assert!(put.replicas[0].detail.contains("timed out"));
        assert_eq!(put.replicas[1].status, PutReplicaStatus::Stored);
        let get = client.get("key").await.unwrap();
        assert_eq!(get.replicas[0].server, DROP_SERVER);
        assert_eq!(get.replicas[0].status, GetReplicaStatus::Failed);
        assert!(get.replicas[0].detail.contains("timed out"));
        assert_eq!(get.replicas[1].blob.as_deref(), Some(b"abc".as_slice()));
        let retry = client
            .get_from_servers("next", &[DROP_SERVER.to_string()])
            .await
            .unwrap();
        assert_eq!(retry.replicas[0].status, GetReplicaStatus::Miss);
        client.shutdown().await.unwrap();
        server.await.unwrap();
    })
    .await
    .expect("stalled replica blocked completion");
}

#[tokio::test]
async fn managed_client_puts_and_gets_through_separate_transient_sessions() {
    let learned = format!("{}.b32.i2p", "b".repeat(52));
    let expected_server = learned.clone();
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("address");
    let server = tokio::spawn(async move {
        let (put_control, _) = listener.accept().await.expect("put control");
        let (put_read, mut put_write) = put_control.into_split();
        let mut put_reader = BufReader::new(put_read);
        complete_transient_session(
            &mut put_reader,
            &mut put_write,
            "drop-test_put",
            "put-private",
        )
        .await;

        let (get_control, _) = listener.accept().await.expect("get control");
        let (get_read, mut get_write) = get_control.into_split();
        let mut get_reader = BufReader::new(get_read);
        complete_transient_session(
            &mut get_reader,
            &mut get_write,
            "drop-test_get",
            "get-private",
        )
        .await;

        let (mut probe_reader, mut probe_writer) =
            accept_connected_stream(&listener, "drop-test_put", DROP_SERVER).await;
        assert_stream_closed(&mut probe_reader).await;
        probe_writer.shutdown().await.expect("probe shutdown");

        let (mut put_stream_reader, mut put_stream_writer) =
            accept_connected_stream(&listener, "drop-test_put", DROP_SERVER).await;
        let put_header = read_line(&mut put_stream_reader).await;
        let fields = put_header.split_whitespace().collect::<Vec<_>>();
        assert_eq!(fields.len(), 4);
        assert_eq!(fields[0], "PUT");
        assert_eq!(fields[1], "drop_key");
        let blob_size = fields[2].parse::<usize>().expect("blob size");
        let counter = fields[3].parse::<u64>().expect("counter");
        let mut blob = vec![0u8; blob_size];
        put_stream_reader
            .read_exact(&mut blob)
            .await
            .expect("put blob");
        assert_eq!(blob, b"offline");
        assert!(verify_pow(8, "drop_key", &blob, counter));
        put_stream_writer
            .write_all(b"OK\n")
            .await
            .expect("put response");
        put_stream_writer.flush().await.expect("put flush");
        assert_stream_closed(&mut put_stream_reader).await;
        put_stream_writer.shutdown().await.expect("put shutdown");

        let (mut get_stream_reader, mut get_stream_writer) =
            accept_connected_stream(&listener, "drop-test_get", DROP_SERVER).await;
        assert_eq!(read_line(&mut get_stream_reader).await, "GET drop_key");
        get_stream_writer
            .write_all(b"OK 7\noffline")
            .await
            .expect("get response");
        get_stream_writer.flush().await.expect("get flush");
        assert_stream_closed(&mut get_stream_reader).await;
        get_stream_writer.shutdown().await.expect("get shutdown");

        let (mut reader, mut writer) =
            accept_connected_stream(&listener, "drop-test_get", &expected_server).await;
        assert_eq!(read_line(&mut reader).await, "GET learned_key");
        writer.write_all(b"OK 7\noffline").await.unwrap();
        assert_stream_closed(&mut reader).await;

        assert_stream_closed(&mut put_reader).await;
        assert_stream_closed(&mut get_reader).await;
    });

    let endpoint = SamEndpoint::new(address.ip().to_string(), address.port()).expect("endpoint");
    let config = DeaddropConfig::with_pow_bits(endpoint, "drop-test", [DROP_SERVER.to_string()], 8)
        .expect("config");
    let client = DeaddropClient::new(config);
    client.start().await.expect("start");

    let put = client.put("drop_key", b"offline").await.expect("put");
    assert_eq!(put.status, PutStatus::Stored);
    assert_eq!(put.successful_servers, [DROP_SERVER.to_string()]);
    assert_eq!(put.replicas.len(), 1);
    assert_eq!(put.replicas[0].status, PutReplicaStatus::Stored);

    let get = client.get("drop_key").await.expect("get");
    assert_eq!(get.replicas.len(), 1);
    assert_eq!(get.replicas[0].status, GetReplicaStatus::Hit);
    assert_eq!(get.replicas[0].blob.as_deref(), Some(b"offline".as_slice()));
    assert_eq!(
        get.hits().collect::<Vec<_>>(),
        [(DROP_SERVER, b"offline".as_slice())]
    );

    client
        .extend_servers(std::slice::from_ref(&learned))
        .unwrap();
    let result = client
        .get_from_servers("learned_key", std::slice::from_ref(&learned))
        .await
        .unwrap();
    assert_eq!(result.replicas[0].server, learned);
    assert_eq!(result.replicas[0].status, GetReplicaStatus::Hit);

    client.shutdown().await.expect("shutdown");
    assert!(client.is_closed());
    server.await.expect("server task");
}

async fn complete_transient_session<R, W>(
    reader: &mut R,
    writer: &mut W,
    session_id: &str,
    private_destination: &str,
) where
    R: tokio::io::AsyncBufRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    assert_eq!(read_line(reader).await, "HELLO VERSION MIN=3.0 MAX=3.2");
    writer
        .write_all(b"HELLO REPLY RESULT=OK VERSION=3.2\n")
        .await
        .expect("hello reply");
    assert_eq!(read_line(reader).await, "DEST GENERATE SIGNATURE_TYPE=7");
    writer
        .write_all(format!("DEST REPLY PUB=YWJj PRIV={private_destination}\n").as_bytes())
        .await
        .expect("destination reply");
    assert_eq!(
        read_line(reader).await,
        format!(
            "SESSION CREATE STYLE=STREAM ID={session_id} DESTINATION={private_destination} SIGNATURE_TYPE=7 OPTION inbound.length=2 outbound.length=2 inbound.quantity=2 outbound.quantity=2"
        )
    );
    writer
        .write_all(b"SESSION STATUS RESULT=OK\n")
        .await
        .expect("session reply");
    assert_eq!(read_line(reader).await, "NAMING LOOKUP NAME=ME");
    writer
        .write_all(b"NAMING REPLY RESULT=OK NAME=ME VALUE=YWJj\n")
        .await
        .expect("lookup reply");
    writer.flush().await.expect("control flush");
}

async fn accept_connected_stream(
    listener: &TcpListener,
    session_id: &str,
    destination: &str,
) -> (
    BufReader<tokio::net::tcp::OwnedReadHalf>,
    tokio::net::tcp::OwnedWriteHalf,
) {
    let (stream, _) = listener.accept().await.expect("stream accept");
    complete_stream_connect(stream, session_id, destination).await
}

async fn complete_stream_connect(
    stream: TcpStream,
    session_id: &str,
    destination: &str,
) -> (
    BufReader<tokio::net::tcp::OwnedReadHalf>,
    tokio::net::tcp::OwnedWriteHalf,
) {
    let (read_half, mut writer) = stream.into_split();
    let mut reader = BufReader::new(read_half);
    assert_eq!(
        read_line(&mut reader).await,
        "HELLO VERSION MIN=3.0 MAX=3.2"
    );
    writer
        .write_all(b"HELLO REPLY RESULT=OK VERSION=3.2\n")
        .await
        .expect("stream hello");
    assert_eq!(
        read_line(&mut reader).await,
        format!("STREAM CONNECT ID={session_id} DESTINATION={destination}")
    );
    writer
        .write_all(b"STREAM STATUS RESULT=OK\n")
        .await
        .expect("connect response");
    writer.flush().await.expect("connect flush");
    (reader, writer)
}

async fn read_line<R>(reader: &mut R) -> String
where
    R: tokio::io::AsyncBufRead + Unpin,
{
    let mut line = String::new();
    let count = reader.read_line(&mut line).await.expect("read line");
    assert_ne!(count, 0, "unexpected EOF");
    line.trim_end().to_string()
}

async fn assert_stream_closed<R>(reader: &mut R)
where
    R: tokio::io::AsyncRead + Unpin,
{
    let mut remainder = Vec::new();
    timeout(Duration::from_secs(1), reader.read_to_end(&mut remainder))
        .await
        .expect("close timeout")
        .expect("stream EOF");
    assert!(remainder.is_empty());
}
