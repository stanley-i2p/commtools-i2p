use sha2::{Digest, Sha256};
use std::collections::{HashMap, VecDeque};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicU64, Ordering},
};
use std::time::{Duration, Instant, SystemTime};
use tokio::fs;
use tokio::fs::OpenOptions;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{
    TcpStream,
    tcp::{OwnedReadHalf, OwnedWriteHalf},
};
use tokio::sync::{Mutex, Notify, Semaphore};
use tokio::task::JoinSet;
use tokio::time::{sleep, timeout};

#[cfg(test)]
mod recovery_tests;

const DEFAULT_SAM_ENDPOINT: &str = "127.0.0.1:7656";
const DEFAULT_DROP_COUNT: usize = 1;
const MAX_DROP_COUNT: usize = 16;

const BLOB_TTL_SECONDS: u64 = 14 * 24 * 60 * 60; // 14 days
const GC_INTERVAL_SECONDS: u64 = 60 * 60; // 1 hour
const MAX_BLOB_SIZE: usize = 256 * 1024;
const MAX_KEY_LEN: usize = 128;
const CLIENT_READ_TIMEOUT: Duration = Duration::from_secs(15);
const CLIENT_WRITE_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_ACTIVE_CLIENTS_PER_DROP: usize = 32;
const PUT_RATE_WINDOW_SECONDS: u64 = 60;
const MAX_PUTS_PER_WINDOW_PER_DROP: usize = 500;
const POW_PREFIX: &[u8] = b"POWv1";
const POW_ZERO_BITS: usize = 20;

const DEFAULT_LENGTH: u8 = 2;
const DEFAULT_QUANTITY: u8 = 3;
const MAX_LENGTH: u8 = 8;
const MAX_QUANTITY: u8 = 16;

#[derive(Clone, Copy, Default)]
struct TunnelOptions {
    inbound_length: Option<u8>,
    outbound_length: Option<u8>,
    inbound_quantity: Option<u8>,
    outbound_quantity: Option<u8>,
}

impl TunnelOptions {
    fn sam_options(self) -> String {
        format!(
            "inbound.length={} outbound.length={} inbound.quantity={} outbound.quantity={}",
            self.inbound_length.unwrap_or(DEFAULT_LENGTH),
            self.outbound_length.unwrap_or(DEFAULT_LENGTH),
            self.inbound_quantity.unwrap_or(DEFAULT_QUANTITY),
            self.outbound_quantity.unwrap_or(DEFAULT_QUANTITY),
        )
    }
}

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

struct Config {
    sam_endpoint: String,
    drop_count: usize,
    tunnels: TunnelOptions,
}

impl Config {
    fn from_args() -> Result<Option<Self>, String> {
        Self::parse(std::env::args().skip(1))
    }

    fn parse(mut args: impl Iterator<Item = String>) -> Result<Option<Self>, String> {
        let mut sam_endpoint = DEFAULT_SAM_ENDPOINT.to_string();
        let mut drop_count = DEFAULT_DROP_COUNT;
        let mut sam_seen = false;
        let mut drops_seen = false;
        let mut tunnels = TunnelOptions::default();

        while let Some(arg) = args.next() {
            match arg.as_str() {
                "-h" | "--help" => {
                    print_help();
                    return Ok(None);
                }
                "-V" | "--version" => {
                    println!("deaddrop-server {}", env!("CARGO_PKG_VERSION"));
                    return Ok(None);
                }
                "--sam" => {
                    if sam_seen {
                        return Err("--sam may only be specified once".to_string());
                    }
                    let value = args
                        .next()
                        .ok_or_else(|| "--sam requires a HOST:PORT value".to_string())?;
                    sam_endpoint = parse_sam_endpoint(&value)?;
                    sam_seen = true;
                }
                "--drops" => {
                    if drops_seen {
                        return Err("--drops may only be specified once".to_string());
                    }
                    let value = args
                        .next()
                        .ok_or_else(|| "--drops requires a numeric value".to_string())?;
                    drop_count = parse_drop_count(&value)?;
                    drops_seen = true;
                }
                _ => {
                    if let Some(value) = arg.strip_prefix("--sam=") {
                        if sam_seen {
                            return Err("--sam may only be specified once".to_string());
                        }
                        sam_endpoint = parse_sam_endpoint(value)?;
                        sam_seen = true;
                    } else if let Some(value) = arg.strip_prefix("--drops=") {
                        if drops_seen {
                            return Err("--drops may only be specified once".to_string());
                        }
                        drop_count = parse_drop_count(value)?;
                        drops_seen = true;
                    } else {
                        let (flag, inline) = match arg.split_once('=') {
                            Some((flag, value)) => (flag, Some(value)),
                            None => (arg.as_str(), None),
                        };
                        let (slot, max) = match flag {
                            "--inbound-length" => (&mut tunnels.inbound_length, MAX_LENGTH),
                            "--outbound-length" => (&mut tunnels.outbound_length, MAX_LENGTH),
                            "--inbound-quantity" => (&mut tunnels.inbound_quantity, MAX_QUANTITY),
                            "--outbound-quantity" => (&mut tunnels.outbound_quantity, MAX_QUANTITY),
                            _ => return Err(format!("unknown option: {arg}")),
                        };
                        if slot.is_some() {
                            return Err(format!("{flag} may only be specified once"));
                        }
                        let value = inline
                            .map(str::to_owned)
                            .or_else(|| args.next())
                            .and_then(|v| v.parse::<u8>().ok())
                            .filter(|v| (1..=max).contains(v))
                            .ok_or_else(|| format!("{flag} must be an integer from 1 to {max}"))?;
                        *slot = Some(value);
                    }
                }
            }
        }

        Ok(Some(Self {
            sam_endpoint,
            drop_count,
            tunnels,
        }))
    }
}

fn parse_sam_endpoint(value: &str) -> Result<String, String> {
    let (host, port) = if let Some(bracketed) = value.strip_prefix('[') {
        let (host, suffix) = bracketed
            .split_once(']')
            .ok_or_else(|| "--sam has an invalid bracketed IPv6 address".to_string())?;
        let port = suffix
            .strip_prefix(':')
            .ok_or_else(|| "--sam must use the format [IPv6]:PORT".to_string())?;
        (host, port)
    } else {
        let (host, port) = value
            .rsplit_once(':')
            .ok_or_else(|| "--sam must use the format HOST:PORT".to_string())?;
        if host.contains(':') {
            return Err("IPv6 SAM addresses must use the format [IPv6]:PORT".to_string());
        }
        (host, port)
    };

    if host.is_empty() {
        return Err("--sam host must not be empty".to_string());
    }

    let port = port
        .parse::<u16>()
        .map_err(|_| "--sam port must be an integer from 1 to 65535".to_string())?;
    if port == 0 {
        return Err("--sam port must be an integer from 1 to 65535".to_string());
    }

    Ok(value.to_string())
}

fn parse_drop_count(value: &str) -> Result<usize, String> {
    let count = value
        .parse::<usize>()
        .map_err(|_| format!("--drops must be an integer from 1 to {MAX_DROP_COUNT}"))?;
    if !(1..=MAX_DROP_COUNT).contains(&count) {
        return Err(format!(
            "--drops must be an integer from 1 to {MAX_DROP_COUNT}"
        ));
    }
    Ok(count)
}

fn print_help() {
    println!(
        "deaddrop-server {version}\n\
         CommTools-I2P DeadDrop Server\n\n\
         Usage: deaddrop-server [OPTIONS]\n\n\
         Options:\n\
           --sam <HOST:PORT>  SAM endpoint [default: {sam}]\n\
           --drops <COUNT>    Persistent drop identities to host [default: {drops}; max: {max}]\n\
           --inbound-length <HOPS>      Inbound hops [default: {DEFAULT_LENGTH}; range: 1..={MAX_LENGTH}]\n\
           --outbound-length <HOPS>     Outbound hops [default: {DEFAULT_LENGTH}; range: 1..={MAX_LENGTH}]\n\
           --inbound-quantity <COUNT>   Inbound tunnels per drop [default: {DEFAULT_QUANTITY}; range: 1..={MAX_QUANTITY}]\n\
           --outbound-quantity <COUNT>  Outbound tunnels per drop [default: {DEFAULT_QUANTITY}; range: 1..={MAX_QUANTITY}]\n\
           -h, --help         Show this help\n\
           -V, --version      Show version",
        version = env!("CARGO_PKG_VERSION"),
        sam = DEFAULT_SAM_ENDPOINT,
        drops = DEFAULT_DROP_COUNT,
        max = MAX_DROP_COUNT,
    );
}

#[derive(Clone)]
struct ServerState {
    drop_semaphores: Arc<HashMap<String, Arc<Semaphore>>>,
    drop_put_times: Arc<Mutex<HashMap<String, VecDeque<Instant>>>>,
}

impl ServerState {
    fn new(drop_count: usize) -> Self {
        let mut drop_semaphores = HashMap::new();
        let mut drop_put_times = HashMap::new();

        for i in 0..drop_count {
            let drop_name = format!("drop_{}", i);
            drop_semaphores.insert(
                drop_name.clone(),
                Arc::new(Semaphore::new(MAX_ACTIVE_CLIENTS_PER_DROP)),
            );
            drop_put_times.insert(drop_name, VecDeque::new());
        }

        Self {
            drop_semaphores: Arc::new(drop_semaphores),
            drop_put_times: Arc::new(Mutex::new(drop_put_times)),
        }
    }

    fn semaphore(&self, drop_name: &str) -> Option<Arc<Semaphore>> {
        self.drop_semaphores.get(drop_name).cloned()
    }

    async fn allow_put(&self, drop_name: &str) -> bool {
        let now = Instant::now();
        let cutoff = now - Duration::from_secs(PUT_RATE_WINDOW_SECONDS);
        let mut all_times = self.drop_put_times.lock().await;
        let Some(times) = all_times.get_mut(drop_name) else {
            return false;
        };

        while times.front().is_some_and(|t| *t < cutoff) {
            times.pop_front();
        }

        if times.len() >= MAX_PUTS_PER_WINDOW_PER_DROP {
            return false;
        }

        times.push_back(now);
        true
    }
}

#[derive(Clone)]
struct Shutdown {
    flag: Arc<AtomicBool>,
    notify: Arc<Notify>,
}

impl Shutdown {
    fn new() -> Self {
        Self {
            flag: Arc::new(AtomicBool::new(false)),
            notify: Arc::new(Notify::new()),
        }
    }

    fn trigger(&self) {
        self.flag.store(true, Ordering::SeqCst);
        self.notify.notify_waiters();
    }

    fn is_set(&self) -> bool {
        self.flag.load(Ordering::SeqCst)
    }

    async fn wait(&self) {
        let notified = self.notify.notified();
        if self.is_set() {
            return;
        }
        notified.await;
    }
}

fn base_dir() -> PathBuf {
    if let Ok(home) = std::env::var("HOME") {
        Path::new(&home).join(".deaddrop-server")
    } else if let Ok(profile) = std::env::var("USERPROFILE") {
        Path::new(&profile).join(".deaddrop-server")
    } else {
        PathBuf::from(".deaddrop-server")
    }
}

fn identity_dir() -> PathBuf {
    base_dir().join("identities")
}

fn storage_dir() -> PathBuf {
    base_dir().join("storage")
}

fn drop_storage_dir(drop_name: &str) -> PathBuf {
    storage_dir().join(drop_name)
}

async fn ensure_dirs(drop_count: usize) -> io::Result<()> {
    fs::create_dir_all(identity_dir()).await?;
    fs::create_dir_all(storage_dir()).await?;

    for i in 0..drop_count {
        let drop_name = format!("drop_{}", i);
        fs::create_dir_all(drop_storage_dir(&drop_name)).await?;
    }

    Ok(())
}

fn blob_path(drop_name: &str, key: &str) -> PathBuf {
    let mut hasher = Sha256::new();
    hasher.update(key.as_bytes());
    let h = hex::encode(hasher.finalize());
    let sub = drop_storage_dir(drop_name).join(&h[..2]);
    sub.join(h)
}

fn is_valid_key(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= MAX_KEY_LEN
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn pow_material(key: &str, size: usize, blob: &[u8], pow_counter: u64) -> Vec<u8> {
    let mut material = Vec::with_capacity(POW_PREFIX.len() + key.len() + blob.len() + 32);
    material.extend_from_slice(POW_PREFIX);
    material.push(b'|');
    material.extend_from_slice(key.as_bytes());
    material.push(b'|');
    material.extend_from_slice(size.to_string().as_bytes());
    material.push(b'|');
    material.extend_from_slice(blob);
    material.push(b'|');
    material.extend_from_slice(pow_counter.to_string().as_bytes());
    material
}

fn pow_ok(digest: &[u8]) -> bool {
    let zero_bytes = POW_ZERO_BITS / 8;
    let rem_bits = POW_ZERO_BITS % 8;

    if digest.len() <= zero_bytes {
        return false;
    }

    if digest[..zero_bytes].iter().any(|b| *b != 0) {
        return false;
    }

    if rem_bits == 0 {
        return true;
    }

    let mask = 0xffu8 << (8 - rem_bits);
    (digest[zero_bytes] & mask) == 0
}

fn verify_put_pow(key: &str, size: usize, blob: &[u8], pow_counter: u64) -> bool {
    let material = pow_material(key, size, blob, pow_counter);
    let digest = Sha256::digest(&material);
    pow_ok(&digest)
}

async fn ensure_blob_parent_dir(path: &Path) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).await?;
    }
    Ok(())
}

async fn atomic_write_blob(path: &Path, data: &[u8]) -> io::Result<()> {
    ensure_blob_parent_dir(path).await?;

    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let file_name = path.file_name().and_then(|v| v.to_str()).unwrap_or("blob");
    let tmp_name = format!(
        ".{}.tmp.{}.{}",
        file_name,
        std::process::id(),
        TEMP_COUNTER.fetch_add(1, Ordering::Relaxed)
    );
    let tmp_path = parent.join(tmp_name);

    let write_result: io::Result<()> = async {
        let mut tmp = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
            .await?;
        tmp.write_all(data).await?;
        tmp.flush().await?;
        tmp.sync_all().await?;
        drop(tmp);
        fs::rename(&tmp_path, path).await?;
        Ok(())
    }
    .await;

    if write_result.is_err() {
        let _ = fs::remove_file(&tmp_path).await;
    }

    write_result
}

async fn write_all_with_timeout(writer: &mut OwnedWriteHalf, data: &[u8]) -> io::Result<()> {
    timeout(CLIENT_WRITE_TIMEOUT, writer.write_all(data))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "client write timeout"))??;
    Ok(())
}

async fn flush_with_timeout(writer: &mut OwnedWriteHalf) -> io::Result<()> {
    timeout(CLIENT_WRITE_TIMEOUT, writer.flush())
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "client write timeout"))??;
    Ok(())
}

async fn gc_loop(drop_count: usize, shutdown: Shutdown) {
    while !shutdown.is_set() {
        let mut deleted = 0usize;

        for i in 0..drop_count {
            let drop_name = format!("drop_{}", i);
            let root = drop_storage_dir(&drop_name);

            match walk_and_gc_dir(&root).await {
                Ok(count) => {
                    deleted += count;
                }
                Err(e) => {
                    eprintln!("[GC] loop error in {}: {}", drop_name, e);
                }
            }
        }

        if deleted > 0 {
            println!("[GC] removed {deleted} expired blobs");
        }

        tokio::select! {
            _ = shutdown.wait() => break,
            _ = sleep(Duration::from_secs(GC_INTERVAL_SECONDS)) => {}
        }
    }
}

async fn walk_and_gc_dir(root: &Path) -> io::Result<usize> {
    let mut deleted = 0usize;

    let mut dirs = vec![root.to_path_buf()];

    while let Some(dir) = dirs.pop() {
        let mut rd = match fs::read_dir(&dir).await {
            Ok(v) => v,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
        };

        while let Some(entry) = rd.next_entry().await? {
            let path = entry.path();
            let ty = entry.file_type().await?;

            if ty.is_dir() {
                dirs.push(path);
                continue;
            }

            if !ty.is_file() {
                continue;
            }

            match entry.metadata().await {
                Ok(meta) => {
                    if let Ok(modified) = meta.modified() {
                        if is_older_than_ttl(modified) {
                            match fs::remove_file(&path).await {
                                Ok(_) => deleted += 1,
                                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                                Err(e) => {
                                    eprintln!("[GC] failed to remove {}: {}", path.display(), e)
                                }
                            }
                        }
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => eprintln!("[GC] failed to stat {}: {}", path.display(), e),
            }
        }
    }

    Ok(deleted)
}

fn is_older_than_ttl(modified: SystemTime) -> bool {
    match SystemTime::now().duration_since(modified) {
        Ok(age) => age.as_secs() > BLOB_TTL_SECONDS,
        Err(_) => false,
    }
}

async fn read_line_from_half(reader: &mut BufReader<OwnedReadHalf>) -> io::Result<Option<String>> {
    let mut line = String::new();
    let n = reader.read_line(&mut line).await?;
    if n == 0 {
        return Ok(None);
    }
    Ok(Some(line))
}

async fn handle_client(
    drop_name: &str,
    state: ServerState,
    mut reader: BufReader<OwnedReadHalf>,
    mut writer: OwnedWriteHalf,
) {
    let result: io::Result<()> = async {
        let line = match timeout(CLIENT_READ_TIMEOUT, read_line_from_half(&mut reader))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "client read timeout"))??
        {
            Some(v) => v,
            None => return Ok(()),
        };

        //println!("[SERVER] raw line: {}", line.trim_end()); Debug messages

        if line.len() > 512 {
            write_all_with_timeout(&mut writer, b"ERR\n").await?;
            flush_with_timeout(&mut writer).await?;
            println!("[{}] rejected oversized command line", drop_name);
            return Ok(());
        }

        let parts: Vec<String> = line
            .trim()
            .split_whitespace()
            .map(|s| s.to_string())
            .collect();

        //println!("[SERVER] parsed: {:?}", parts); Debug messages

        if parts.is_empty() {
            return Ok(());
        }

        let cmd = parts[0].as_str();

        if cmd == "PUT" && parts.len() >= 4 {
            let key = &parts[1];

            if !is_valid_key(key) {
                write_all_with_timeout(&mut writer, b"ERR\n").await?;
                flush_with_timeout(&mut writer).await?;
                println!("[{}] PUT invalid key", drop_name);
                return Ok(());
            }

            let size: usize = match parts[2].parse() {
                Ok(v) => v,
                Err(_) => {
                    write_all_with_timeout(&mut writer, b"ERR\n").await?;
                    flush_with_timeout(&mut writer).await?;
                    println!("[{}] PUT invalid size", drop_name);
                    return Ok(());
                }
            };

            let pow_counter: u64 = match parts[3].parse() {
                Ok(v) => v,
                Err(_) => {
                    write_all_with_timeout(&mut writer, b"ERR\n").await?;
                    flush_with_timeout(&mut writer).await?;
                    println!(
                        "[{}] PUT key={} size={} result=REJECT_POW_COUNTER",
                        drop_name, key, size
                    );
                    return Ok(());
                }
            };

            if size > MAX_BLOB_SIZE {
                write_all_with_timeout(&mut writer, b"ERR\n").await?;
                flush_with_timeout(&mut writer).await?;
                println!(
                    "[{}] PUT key={} size={} result=REJECT_SIZE",
                    drop_name, key, size
                );
                return Ok(());
            }

            if !state.allow_put(drop_name).await {
                write_all_with_timeout(&mut writer, b"ERR\n").await?;
                flush_with_timeout(&mut writer).await?;
                println!(
                    "[{}] PUT key={} size={} result=RATE_LIMIT",
                    drop_name, key, size
                );
                return Ok(());
            }

            //println!("[SERVER] PUT key={} size={}", key, size); Debug messages

            let mut data = vec![0u8; size];
            timeout(CLIENT_READ_TIMEOUT, reader.read_exact(&mut data))
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "client read timeout"))??;

            if !verify_put_pow(key, size, &data, pow_counter) {
                write_all_with_timeout(&mut writer, b"ERR\n").await?;
                flush_with_timeout(&mut writer).await?;
                println!(
                    "[{}] PUT key={} size={} result=REJECT_POW",
                    drop_name, key, size
                );
                return Ok(());
            }

            let path = blob_path(drop_name, key);

            if fs::metadata(&path).await.is_ok() {
                write_all_with_timeout(&mut writer, b"EXISTS\n").await?;
                println!(
                    "[{}] PUT key={} size={} result=EXISTS",
                    drop_name, key, size
                );
            } else {
                atomic_write_blob(&path, &data).await?;
                write_all_with_timeout(&mut writer, b"OK\n").await?;
                println!("[{}] PUT key={} size={} result=OK", drop_name, key, size);
            }
        } else if cmd == "GET" && parts.len() >= 2 {
            let key = &parts[1];

            if !is_valid_key(key) {
                write_all_with_timeout(&mut writer, b"ERR\n").await?;
                flush_with_timeout(&mut writer).await?;
                println!("[{}] GET invalid key", drop_name);
                return Ok(());
            }

            let path = blob_path(drop_name, key);

            match fs::metadata(&path).await {
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    write_all_with_timeout(&mut writer, b"MISS\n").await?;
                    println!("[{}] GET key={} result=MISS", drop_name, key);
                }
                Err(e) => return Err(e),
                Ok(meta) => {
                    let expired = meta.modified().map(is_older_than_ttl).unwrap_or(false);

                    if expired {
                        match fs::remove_file(&path).await {
                            Ok(_) => {}
                            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                            Err(e) => eprintln!(
                                "[{}] GET expired remove failed key={}: {}",
                                drop_name, key, e
                            ),
                        }
                        write_all_with_timeout(&mut writer, b"MISS\n").await?;
                        println!("[{}] GET key={} result=MISS_EXPIRED", drop_name, key);
                    } else {
                        let data = fs::read(&path).await?;
                        let hdr = format!("OK {}\n", data.len());
                        write_all_with_timeout(&mut writer, hdr.as_bytes()).await?;
                        write_all_with_timeout(&mut writer, &data).await?;
                        println!(
                            "[{}] GET key={} size={} result=OK",
                            drop_name,
                            key,
                            data.len()
                        );
                    }
                }
            }
        } else {
            write_all_with_timeout(&mut writer, b"ERR\n").await?;
        }

        flush_with_timeout(&mut writer).await?;
        Ok(())
    }
    .await;

    if let Err(e) = result {
        if e.kind() == io::ErrorKind::TimedOut {
            println!("[{}] client timeout", drop_name);
        } else {
            eprintln!("[ERROR] client handling: {e}");
        }
    }

    let _ = writer.shutdown().await;
}

type SamSocket = (BufReader<OwnedReadHalf>, OwnedWriteHalf);

const SAM_TIMEOUT: Duration = Duration::from_secs(15);
const SESSION_TIMEOUT: Duration = Duration::from_secs(120);
const PROBE_INTERVAL: Duration = Duration::from_secs(30);
const RETRY_SECONDS: [u64; 5] = [5, 10, 20, 30, 60];

async fn sam_request(socket: &mut SamSocket, command: &str, expected: &str) -> io::Result<String> {
    socket.1.write_all(command.as_bytes()).await?;
    let mut line = String::new();
    (&mut socket.0).take(16384).read_line(&mut line).await?;
    if !line.ends_with('\n') || !line.starts_with(expected) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "missing or invalid SAM reply",
        ));
    }
    let result = line
        .split_ascii_whitespace()
        .find_map(|v| v.strip_prefix("RESULT="));
    match result {
        Some("OK") => Ok(line),
        Some("INVALID_ID") => Err(io::Error::new(io::ErrorKind::NotFound, "SAM session lost")),
        Some("DUPLICATED_ID" | "DUPLICATED_DEST") => Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "SAM identity still in use",
        )),
        _ => Err(io::Error::other(format!(
            "SAM rejected {}",
            expected.trim()
        ))),
    }
}

async fn sam_connect(endpoint: &str) -> io::Result<SamSocket> {
    let (reader, writer) = TcpStream::connect(endpoint).await?.into_split();
    let mut socket = (BufReader::new(reader), writer);
    sam_request(
        &mut socket,
        "HELLO VERSION MIN=3.0 MAX=3.2\n",
        "HELLO REPLY ",
    )
    .await?;
    Ok(socket)
}

async fn create_session(
    name: &str,
    dest: &str,
    endpoint: &str,
    options: &str,
) -> io::Result<(SamSocket, String)> {
    let mut socket = timeout(SAM_TIMEOUT, sam_connect(endpoint)).await??;
    let command = format!(
        "SESSION CREATE STYLE=STREAM ID={name} DESTINATION={dest} SIGNATURE_TYPE=7 OPTION {options}\n"
    );
    let reply = timeout(
        SESSION_TIMEOUT,
        sam_request(&mut socket, &command, "SESSION STATUS "),
    )
    .await??;
    let identity = if dest == "TRANSIENT" {
        reply
            .split_ascii_whitespace()
            .find_map(|v| v.strip_prefix("DESTINATION="))
            .filter(|v| !v.is_empty() && *v != "TRANSIENT")
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing SAM identity"))?
    } else {
        dest
    };
    Ok((socket, identity.to_owned()))
}

async fn save_new_identity(path: &Path, identity: &str) -> io::Result<()> {
    let tmp = path.with_extension(format!(
        "tmp.{}.{}",
        std::process::id(),
        TEMP_COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    options.mode(0o600);
    let mut file = options.open(&tmp).await?;
    let result = async {
        file.write_all(identity.as_bytes()).await?;
        file.sync_all().await?;
        drop(file);
        fs::hard_link(&tmp, path).await
    }
    .await;
    let _ = fs::remove_file(tmp).await;
    result
}

async fn monitor_session(
    mut socket: SamSocket,
    interval: Duration,
    deadline: Duration,
) -> io::Result<()> {
    loop {
        let mut byte = [0u8; 1];
        tokio::select! {
            res = socket.0.read(&mut byte) => {
                res?;
                return Err(io::Error::new(io::ErrorKind::ConnectionAborted, "SAM control connection closed or unexpected data"));
            }
            _ = sleep(interval) => {}
        }
        let reply = timeout(
            deadline,
            sam_request(&mut socket, "NAMING LOOKUP NAME=ME\n", "NAMING REPLY "),
        )
        .await??;
        if !reply
            .split_ascii_whitespace()
            .any(|v| v.starts_with("VALUE=") && v.len() > 6)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "missing SAM lookup value",
            ));
        }
    }
}

async fn accept_loop(
    name: &str,
    state: &ServerState,
    endpoint: &str,
    clients: &mut JoinSet<()>,
) -> io::Result<()> {
    let slots = state
        .semaphore(name)
        .ok_or_else(|| io::Error::other("missing drop semaphore"))?;
    let mut failures = 0;
    loop {
        while clients.try_join_next().is_some() {}
        let accept = async {
            let mut socket = sam_connect(endpoint).await?;
            let cmd = format!("STREAM ACCEPT ID={name}\n");
            sam_request(&mut socket, &cmd, "STREAM STATUS ").await?;
            Ok::<_, io::Error>(socket)
        };
        let result = timeout(SAM_TIMEOUT, accept).await?;
        let (mut reader, mut writer) = match result {
            Ok(socket) => socket,
            Err(e) if e.kind() == io::ErrorKind::NotFound || failures >= 2 => return Err(e),
            Err(e) => {
                failures += 1;
                eprintln!("[{name}] SAM accept error: {e}");
                sleep(Duration::from_secs(1)).await;
                continue;
            }
        };
        let incoming = {
            let peer = read_line_from_half(&mut reader);
            tokio::pin!(peer);
            loop {
                tokio::select! {
                    line = &mut peer => break line,
                    _ = clients.join_next(), if !clients.is_empty() => {}
                }
            }
        };
        match incoming {
            Ok(Some(_)) => {
                failures = 0;
                let Ok(permit) = slots.clone().try_acquire_owned() else {
                    let _ = timeout(Duration::from_millis(250), writer.write_all(b"ERR\n")).await;
                    continue;
                };
                let drop_name = name.to_owned();
                let client_state = state.clone();
                clients.spawn(async move {
                    let _permit = permit;
                    handle_client(&drop_name, client_state, reader, writer).await;
                });
            }
            _ if failures >= 2 => {
                return Err(io::Error::other("SAM repeatedly closed accept stream"));
            }
            _ => {
                failures += 1;
                sleep(Duration::from_secs(1)).await;
            }
        }
    }
}

async fn supervise_drop(
    name: String,
    keyfile: PathBuf,
    endpoint: String,
    tunnels: TunnelOptions,
    state: ServerState,
    shutdown: Shutdown,
    delays: &[u64; 5],
) -> io::Result<()> {
    let mut identity = match fs::read_to_string(&keyfile).await {
        Ok(value) => {
            let dest = value.trim();
            if dest.is_empty() || dest == "TRANSIENT" || dest.contains(char::is_whitespace) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("[{name}] invalid identity file"),
                ));
            }
            dest.to_owned()
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => "TRANSIENT".to_owned(),
        Err(e) => return Err(e),
    };
    let options = tunnels.sam_options();
    let mut attempt = 0;
    loop {
        let session = tokio::select! {
            biased;
            _ = shutdown.wait() => return Ok(()),
            result = create_session(&name, &identity, &endpoint, &options) => result,
        };
        let error = match session {
            Err(e) => e,
            Ok((socket, dest)) => {
                if identity == "TRANSIENT" {
                    save_new_identity(&keyfile, &dest).await?;
                    identity = dest;
                }
                println!("[{name}] SAM session established");
                let started = Instant::now();
                let mut clients = JoinSet::new();
                let result = tokio::select! {
                    biased;
                    _ = shutdown.wait() => Ok(()),
                    result = monitor_session(socket, PROBE_INTERVAL, SAM_TIMEOUT) => result,
                    result = accept_loop(&name, &state, &endpoint, &mut clients) => result,
                };
                if started.elapsed() >= PROBE_INTERVAL {
                    attempt = 0;
                }
                if timeout(Duration::from_secs(5), async {
                    while clients.join_next().await.is_some() {}
                })
                .await
                .is_err()
                {
                    clients.shutdown().await;
                }
                match result {
                    Ok(()) => return Ok(()),
                    Err(e) => e,
                }
            }
        };
        let delay = delays[attempt];
        attempt = (attempt + 1).min(delays.len() - 1);
        eprintln!("[{name}] {error}; retrying SAM in {delay}s");
        tokio::select! {
            _ = shutdown.wait() => return Ok(()),
            _ = sleep(Duration::from_secs(delay)) => {}
        }
    }
}

async fn signal_task(shutdown: Shutdown) {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};

        let mut sigint = signal(SignalKind::interrupt()).ok();
        let mut sigterm = signal(SignalKind::terminate()).ok();

        tokio::select! {
            _ = async {
                if let Some(s) = sigint.as_mut() {
                    s.recv().await;
                }
            } => {
                println!("\n[INFO] Shutdown signal received");
                shutdown.trigger();
            }
            _ = async {
                if let Some(s) = sigterm.as_mut() {
                    s.recv().await;
                }
            } => {
                println!("\n[INFO] Shutdown signal received");
                shutdown.trigger();
            }
            _ = shutdown.wait() => {}
        }
    }

    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
        println!("\n[INFO] Shutdown signal received");
        shutdown.trigger();
    }
}

#[tokio::main]
async fn main() -> io::Result<()> {
    let config = match Config::from_args() {
        Ok(Some(config)) => config,
        Ok(None) => return Ok(()),
        Err(message) => {
            eprintln!("error: {message}\n\nUse --help to list available options.");
            std::process::exit(2);
        }
    };

    ensure_dirs(config.drop_count).await?;

    let shutdown = Shutdown::new();
    let state = ServerState::new(config.drop_count);

    let signal_shutdown = shutdown.clone();
    tokio::spawn(async move {
        signal_task(signal_shutdown).await;
    });

    println!("[INFO] SAM endpoint: {}", config.sam_endpoint);
    println!("[INFO] Tunnels per drop: {}", config.tunnels.sam_options());
    let mut workers = JoinSet::new();
    for i in 0..config.drop_count {
        let name = format!("drop_{i}");
        let keyfile = identity_dir().join(format!("{name}.dat"));
        workers.spawn(supervise_drop(
            name,
            keyfile,
            config.sam_endpoint.clone(),
            config.tunnels,
            state.clone(),
            shutdown.clone(),
            &RETRY_SECONDS,
        ));
    }

    let gc = tokio::spawn(gc_loop(config.drop_count, shutdown.clone()));
    let mut result = Ok(());
    while let Some(worker) = workers.join_next().await {
        if let Err(e) = worker.map_err(io::Error::other).and_then(|r| r) {
            shutdown.trigger();
            result = Err(e);
        }
    }
    gc.abort();
    let _ = gc.await;
    println!("[INFO] Shutdown complete");
    result
}
