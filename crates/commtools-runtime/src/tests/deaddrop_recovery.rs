use super::*;
use commtools_core::offline::OfflineDirection;
use commtools_core::{OfflineCoordinatorEvent as Event, OfflineState, PersistedOfflineState};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;

type Socket = BufReader<TcpStream>;

async fn line(socket: &mut Socket) -> String {
    let mut text = String::new();
    assert_ne!(socket.read_line(&mut text).await.unwrap(), 0);
    text.trim_end().to_owned()
}

async fn eof(socket: &mut Socket) {
    assert_eq!(socket.read(&mut [0; 1]).await.unwrap(), 0);
}

async fn hello(listener: &TcpListener) -> Socket {
    let mut socket = BufReader::new(listener.accept().await.unwrap().0);
    assert_eq!(line(&mut socket).await, "HELLO VERSION MIN=3.0 MAX=3.2");
    socket
        .write_all(b"HELLO REPLY RESULT=OK VERSION=3.2\n")
        .await
        .unwrap();
    socket
}

async fn control(listener: &TcpListener, id: &str) -> Socket {
    let mut socket = hello(listener).await;
    assert_eq!(line(&mut socket).await, "DEST GENERATE SIGNATURE_TYPE=7");
    socket
        .write_all(b"DEST REPLY PUB=YWJj PRIV=test-private\n")
        .await
        .unwrap();
    assert!(
        line(&mut socket)
            .await
            .starts_with(&format!("SESSION CREATE STYLE=STREAM ID={id} "))
    );
    socket
        .write_all(b"SESSION STATUS RESULT=OK\n")
        .await
        .unwrap();
    assert_eq!(line(&mut socket).await, "NAMING LOOKUP NAME=ME");
    socket
        .write_all(b"NAMING REPLY RESULT=OK NAME=ME VALUE=YWJj\n")
        .await
        .unwrap();
    socket
}

async fn pending_connect(listener: &TcpListener, id: &str) -> (String, Socket) {
    let mut socket = hello(listener).await;
    let prefix = format!("STREAM CONNECT ID={id} DESTINATION=");
    let address = line(&mut socket)
        .await
        .strip_prefix(&prefix)
        .unwrap()
        .to_owned();
    (address, socket)
}

async fn connect(listener: &TcpListener, id: &str) -> (String, Socket) {
    let (address, mut socket) = pending_connect(listener, id).await;
    socket
        .write_all(b"STREAM STATUS RESULT=OK\n")
        .await
        .unwrap();
    (address, socket)
}

struct Peer {
    driver: ApplicationDriver,
    id: SessionId,
    listener: TcpListener,
    controls: [Socket; 2],
    repository: VaultRepository,
    _temp: TestDirectory,
}

impl Peer {
    async fn open(local: &str, remote: &str, servers: &[String]) -> Self {
        Self::open_with_pool(local, remote, servers, servers, 8).await
    }

    async fn open_with_pool(
        local: &str,
        remote: &str,
        initial: &[String],
        servers: &[String],
        window: u32,
    ) -> Self {
        let temp = TestDirectory::new("offline-recovery");
        let repository = test_vault_repository(&temp.path().join("vault"));
        let mut vault = repository.create(b"test passphrase").unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint =
            SamEndpoint::new("127.0.0.1", listener.local_addr().unwrap().port()).unwrap();
        let contact_id = ContactId::new("test-peer").unwrap();
        let mut contact = ContactRecord::new(contact_id.clone(), "Peer").unwrap();
        contact.identity =
            Some(PersistentIdentity::new(local, destination_to_b32(local).unwrap()).unwrap());
        contact.tofu_peer =
            Some(TofuPeerPin::new(destination_to_b32(remote).unwrap(), remote).unwrap());
        contact.offline =
            Some(PersistedOfflineState::new([7; 32], &OfflineState::new(window).unwrap()).unwrap());
        contact.deaddrop_servers = initial.to_vec();
        contact
            .deaddrop_stats
            .entry(initial[0].clone())
            .or_default()
            .get_ok = 10;
        vault
            .update(|snapshot| {
                snapshot.contacts.insert(contact_id.clone(), contact);
                Ok(())
            })
            .unwrap();
        let mut driver = ApplicationDriver::new(vault);
        for address in initial.iter().filter(|address| !servers.contains(address)) {
            driver
                .remove_contact_deaddrop_server(&contact_id, address)
                .unwrap();
        }
        for address in servers.iter().filter(|address| !initial.contains(address)) {
            driver
                .add_contact_deaddrop_server(&contact_id, address)
                .unwrap();
        }
        let contact = &driver.vault().unwrap().snapshot().contacts[&contact_id];
        let plan = build_contact_bootstrap_plan(contact, endpoint.clone()).unwrap();
        let configured = contact.deaddrop_servers.clone();
        assert_eq!(
            configured.iter().collect::<BTreeSet<_>>(),
            servers.iter().collect::<BTreeSet<_>>()
        );
        let probe_address = configured[0].clone();
        let config = DeaddropConfig::with_pow_bits(endpoint, "test", configured, 8).unwrap();
        let id = driver
            .open_contact(
                contact_id,
                OneToOneSession::new(OneToOneConfig::new(local, plan.pinned_peer).unwrap()),
                plan.offline,
                test_transport(local),
                Some(DeaddropClient::new(config)),
            )
            .unwrap();
        let controls = [
            control(&listener, "test_put").await,
            control(&listener, "test_get").await,
        ];
        let (address, mut probe) = connect(&listener, "test_put").await;
        assert_eq!(address, probe_address);
        eof(&mut probe).await;
        driver.enter_contact_offline(id).unwrap();
        driver.resource_mut(id).unwrap().deaddrop_operation_sequence = 1;
        Self {
            driver,
            id,
            listener,
            controls,
            repository,
            _temp: temp,
        }
    }

    fn poll(&mut self) {
        let output = self
            .driver
            .coordinator
            .tick(now_epoch_millis() + 60_000)
            .unwrap();
        self.driver.process_output(output).unwrap();
    }

    async fn offline_event(&mut self) -> Event {
        loop {
            match self.driver.next_event().await.unwrap() {
                ApplicationEvent::Offline { event, .. } => return event,
                ApplicationEvent::OperationFailed { reason, .. } => panic!("{reason}"),
                _ => {}
            }
        }
    }

    async fn close(mut self) -> OfflineState {
        self.driver.close_session(self.id).unwrap();
        while self.driver.has_resources(self.id) {
            if let ApplicationEvent::OperationFailed { reason, .. } =
                self.driver.next_event().await.unwrap()
            {
                panic!("{reason}");
            }
        }
        for control in &mut self.controls {
            eof(control).await;
        }
        self.driver.vault.take().unwrap().lock().unwrap();
        let mut reopened = self.repository.unlock(b"test passphrase").unwrap();
        let state = reopened
            .snapshot()
            .contacts
            .values()
            .next()
            .unwrap()
            .offline
            .as_ref()
            .unwrap()
            .restore()
            .unwrap();
        reopened.lock().unwrap();
        state
    }
}

fn addresses() -> Vec<String> {
    (b'a'..=b'k')
        .map(|letter| format!("{}.b32.i2p", char::from(letter).to_string().repeat(52)))
        .collect()
}

async fn put_request(listener: &TcpListener) -> (String, Socket, String, Vec<u8>) {
    let (server, mut socket) = connect(listener, "test_put").await;
    let header = line(&mut socket).await;
    let fields = header.split_whitespace().collect::<Vec<_>>();
    assert_eq!(fields[0], "PUT");
    let mut body = vec![0; fields[2].parse().unwrap()];
    socket.read_exact(&mut body).await.unwrap();
    assert!(commtools_core::deaddrop::verify_pow(
        8,
        fields[1],
        &body,
        fields[3].parse().unwrap()
    ));
    (server, socket, fields[1].to_owned(), body)
}

#[tokio::test]
async fn replacement_deposit_survives_changed_pool_corruption_and_vault_reopen() {
    timeout(Duration::from_secs(20), async {
        let alice = destination_to_b32(ALICE_DESTINATION).unwrap();
        let bob = destination_to_b32(BOB_DESTINATION).unwrap();
        let context = commtools_core::OfflineContext::new([7; 32], &alice, &bob).unwrap();
        let key = context.directional_key(OfflineDirection::Send, 0);
        let pool = addresses();
        let selection = select_message_replicas(&key, &pool, &Default::default(), 1);
        let standby = |turn| selection.rotating_get_server(&key, &pool, turn).unwrap();
        let shared = standby(1);
        let mut sending = selection.active.clone();
        sending.extend([standby(2), shared.clone(), standby(3)]);
        let mut sender = Peer::open(ALICE_DESTINATION, BOB_DESTINATION, &sending).await;
        let frame = Frame::new(MessageType::U, 91, b"replacement recovery");
        sender
            .driver
            .send_contact_offline_frame(sender.id, frame.clone())
            .unwrap();
        let mut stored = BTreeMap::new();
        let mut attempted = BTreeSet::new();
        for _ in 0..3 {
            let (address, mut socket) = pending_connect(&sender.listener, "test_put").await;
            assert!(selection.active.contains(&address));
            assert!(attempted.insert(address));
            socket
                .write_all(b"STREAM STATUS RESULT=CANT_REACH_PEER\n")
                .await
                .unwrap();
            eof(&mut socket).await;
        }
        for _ in 0..3 {
            let (address, mut socket, lookup, blob) = put_request(&sender.listener).await;
            assert_eq!(lookup, key);
            assert!(attempted.insert(address.clone()));
            assert!(!selection.active.contains(&address));
            stored.insert(address, blob);
            socket.write_all(b"OK\n").await.unwrap();
            eof(&mut socket).await;
        }
        loop {
            match sender.offline_event().await {
                Event::SendConfirmed {
                    index,
                    successful_servers,
                    ..
                } => {
                    assert_eq!(index, 0);
                    assert_eq!(
                        successful_servers,
                        stored.keys().cloned().collect::<Vec<_>>()
                    );
                    break;
                }
                Event::SendFailed { reason, .. } => panic!("{reason}"),
                _ => {}
            }
        }
        assert_eq!(sender.close().await.send_index(), 1);

        let mut receiving = selection.active.clone();
        receiving.extend([standby(0), shared.clone()]);
        receiving.reverse();
        let mut previous = sending.clone();
        previous.reverse();
        previous.rotate_left(1);
        assert_eq!(previous[0], shared);
        let mut receiver =
            Peer::open_with_pool(BOB_DESTINATION, ALICE_DESTINATION, &previous, &receiving, 1)
                .await;
        let mut deliveries = 0;
        let mut rejected = 0;
        for turn in 0..2 {
            receiver.poll();
            let mut queried = BTreeSet::new();
            for _ in 0..4 {
                let (server, mut socket) = connect(&receiver.listener, "test_get").await;
                assert_eq!(line(&mut socket).await, format!("GET {key}"));
                assert!(receiving.contains(&server));
                assert!(queried.insert(server.clone()));
                if let Some(blob) = stored.get(&server) {
                    socket
                        .write_all(format!("OK {}\n", blob.len()).as_bytes())
                        .await
                        .unwrap();
                    socket.write_all(blob).await.unwrap();
                } else if server == selection.active[0] {
                    let mut corrupt = stored[&shared].clone();
                    *corrupt.last_mut().unwrap() ^= 1;
                    socket
                        .write_all(format!("OK {}\n", corrupt.len()).as_bytes())
                        .await
                        .unwrap();
                    socket.write_all(&corrupt).await.unwrap();
                } else {
                    socket.write_all(b"MISS\n").await.unwrap();
                }
                eof(&mut socket).await;
            }
            assert!(queried.contains(&standby(turn)));
            loop {
                match receiver.offline_event().await {
                    Event::FrameReceived {
                        frame: actual,
                        index,
                        ..
                    } => {
                        assert_eq!(actual, frame);
                        assert_eq!(index, 0);
                        deliveries += 1;
                    }
                    Event::BlobRejected { .. } => rejected += 1,
                    Event::PollSweepCompleted { .. } => break,
                    _ => {}
                }
            }
            assert_eq!(deliveries, turn);
        }
        assert_eq!(rejected, 2);
        let mut restored = receiver.close().await;
        assert_eq!(restored.receive_base(), 1);
        let receiving_context = commtools_core::OfflineContext::new([7; 32], &bob, &alice).unwrap();
        let next = restored.poll_targets(&receiving_context, 0).remove(0);
        assert_eq!(next.index, 1);
        let replay = commtools_core::GetReplicaResult {
            server: shared.clone(),
            status: commtools_core::GetReplicaStatus::Hit,
            blob: Some(stored[&shared].clone()),
            latency_ms: 1,
            detail: "OK".into(),
        };
        let result = restored.classify_get_result(
            &receiving_context,
            &next,
            &GetResult {
                replicas: vec![replay.clone(), replay],
            },
        );
        assert!(result.frames.is_empty());
        assert_eq!(
            result.observation.outcome,
            commtools_core::offline::OfflinePollOutcome::Indeterminate
        );
        assert_eq!(restored.receive_base(), 1);
    })
    .await
    .expect("replacement delivery stalled");
}

async fn pending_put(peer: &mut Peer) -> Vec<Socket> {
    peer.driver
        .send_contact_offline_frame(peer.id, Frame::new(MessageType::U, 92, b"pending"))
        .unwrap();
    let mut streams = Vec::new();
    for _ in 0..3 {
        let (_, socket, _, _) = put_request(&peer.listener).await;
        streams.push(socket);
    }
    streams
}

async fn reject(streams: Vec<Socket>) {
    for mut socket in streams {
        socket.write_all(b"ERR\n").await.unwrap();
        eof(&mut socket).await;
    }
}

async fn pending_get(peer: &mut Peer) -> Vec<Socket> {
    peer.poll();
    let mut streams = Vec::new();
    let mut queried = BTreeSet::new();
    for _ in 0..4 {
        let (server, mut socket) = connect(&peer.listener, "test_get").await;
        assert!(queried.insert(server));
        assert!(line(&mut socket).await.starts_with("GET "));
        streams.push(socket);
    }
    streams
}

#[tokio::test]
async fn returning_online_revokes_unscheduled_replacements_but_finishes_running_round() {
    timeout(Duration::from_secs(15), async {
        let mut peer = Peer::open(ALICE_DESTINATION, BOB_DESTINATION, &addresses()).await;
        let first = pending_put(&mut peer).await;
        peer.driver.leave_contact_offline(peer.id).unwrap();
        peer.driver.enter_contact_offline(peer.id).unwrap();
        reject(first).await;
        loop {
            tokio::select! {
                unexpected = peer.listener.accept() => panic!("unexpected replacement: {unexpected:?}"),
                event = peer.driver.next_event() => match event.unwrap() {
                    ApplicationEvent::Offline { event: Event::SendFailed { index: 0, .. }, .. } => break,
                    ApplicationEvent::OperationFailed { reason, .. } => panic!("{reason}"),
                    _ => {}
                }
            }
        }

        reject(pending_put(&mut peer).await).await;
        let mut replacements = Vec::new();
        for _ in 0..3 {
            let (_, stream, _, _) = put_request(&peer.listener).await;
            replacements.push(stream);
        }
        peer.driver.leave_contact_offline(peer.id).unwrap();
        for mut stream in replacements {
            stream.write_all(b"OK\n").await.unwrap();
            eof(&mut stream).await;
        }
        loop {
            match peer.offline_event().await {
                Event::SendConfirmed { index, successful_servers, .. } => {
                    assert_eq!(index, 0);
                    assert_eq!(successful_servers.len(), 3);
                    break;
                }
                Event::SendFailed { reason, .. } => panic!("{reason}"),
                _ => {}
            }
        }
        assert_eq!(peer.close().await.send_index(), 1);
    }).await.expect("return to standby stalled");
}

#[tokio::test]
async fn returning_online_finishes_outstanding_get_without_more_polling() {
    timeout(Duration::from_secs(15), async {
        let mut peer = Peer::open(ALICE_DESTINATION, BOB_DESTINATION, &addresses()).await;
        let streams = pending_get(&mut peer).await;
        peer.driver.leave_contact_offline(peer.id).unwrap();
        for mut stream in streams {
            stream.write_all(b"MISS\n").await.unwrap();
            eof(&mut stream).await;
        }
        loop {
            if let Event::PollSweepCompleted { observations, .. } = peer.offline_event().await {
                assert_eq!(observations.len(), 1);
                break;
            }
        }
        peer.poll();
        let offline = peer
            .driver
            .coordinator
            .offline_coordinator(peer.id)
            .unwrap();
        assert_eq!(offline.mode(), OfflineCoordinatorMode::Standby);
        assert!(!offline.has_poll_in_flight());
        assert_eq!(peer.close().await.receive_base(), 0);
    })
    .await
    .expect("GET did not finish after leaving offline");
}

#[tokio::test]
async fn closing_session_drains_outstanding_get_and_replacement_put_streams() {
    timeout(Duration::from_secs(15), async {
        let mut peer = Peer::open(ALICE_DESTINATION, BOB_DESTINATION, &addresses()).await;
        let mut streams = pending_get(&mut peer).await;
        reject(pending_put(&mut peer).await).await;
        for _ in 0..3 {
            let (_, socket, _, _) = put_request(&peer.listener).await;
            streams.push(socket);
        }
        let state = peer.close().await;
        for mut socket in streams {
            eof(&mut socket).await;
        }
        assert_eq!(state.send_index(), 0);
        assert_eq!(state.receive_base(), 0);
    })
    .await
    .expect("shutdown waited for the replica deadline");
}
