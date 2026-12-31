//! The per-job log collector (spec remote-runner §6 Logs).
//!
//! The run step's stdout/stderr are streamed live as `JobLog` frames and also
//! accumulated here: a bounded in-memory ring (default 4 MiB — the
//! attach/resume machinery, chunk 4) plus a running BLAKE3 of the **full** log,
//! which the attestation records as `log_blake3`.
//!
//! The ring is **chunk-structured** (each `push` is one `LogChunk` tagged with
//! its monotonic `seq`), so `JobAttach{from_seq}` can resume from a chunk
//! sequence number. Live forwarding is a broadcast: the wire drain thread and
//! any attach connection each subscribe for their own copy.
//!
//! A `LogSink` can also be file-backed (`with_file`): the transient unit's
//! `--run-job` payload writes the run step's output, framed, to a file the
//! runner reads back after the unit completes (unit-mode log capture).
//!
//! On the tablet, prefer in-memory to disk (spec §6 Logs): this ring is RAM,
//! and nothing is written to a file unless a caller asks.

use std::collections::VecDeque;
use std::io::{Read, Seek, Write};
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::sync::{Arc, Mutex};

/// Per-chunk framing overhead: one stream byte + four length bytes (u32 LE).
const FRAMED_OVERHEAD: usize = 5;

/// The live-forward channel's capacity in chunks: a bounded buffer so a job
/// spewing output can never grow runnerd's memory without bound. A full
/// subscriber applies backpressure — the producer blocks instead of dropping a
/// chunk, so live forwarding is lossless (spec §6 Logs).
const LIVE_CHANNEL_CAP: usize = 256;

/// The default per-job log-ring bound (spec §6 Logs).
pub const DEFAULT_LOG_RING_BYTES: usize = 4 * 1024 * 1024;

/// One live log chunk: a write of `bytes` to `stream` (0=stdout, 1=stderr,
/// 2=system), tagged with its monotonic sequence number.
#[derive(Debug, Clone)]
pub struct LogChunk {
    pub seq: u64,
    pub stream: u8,
    pub bytes: Vec<u8>,
}

/// The collector's shared inner state.
struct Inner {
    /// The bounded tail of the log, chunk-structured (oldest chunks evicted
    /// past the byte cap; at least one chunk is always retained).
    ring: VecDeque<LogChunk>,
    /// Total bytes currently in the ring.
    ring_bytes: usize,
    /// The ring bound in bytes.
    ring_cap: usize,
    /// Total chunks pushed (the live-stream sequence number).
    seq: u64,
    /// Running BLAKE3 of the full log.
    hasher: blake3::Hasher,
    /// Live-forward subscribers (the wire drain and any attach connections).
    subscribers: Vec<SyncSender<LogChunk>>,
}

impl Default for Inner {
    fn default() -> Self {
        Self {
            ring: VecDeque::new(),
            ring_bytes: 0,
            ring_cap: DEFAULT_LOG_RING_BYTES,
            seq: 0,
            hasher: blake3::Hasher::new(),
            subscribers: Vec::new(),
        }
    }
}

/// A cloneable handle that appends log bytes (one per reader thread).
#[derive(Clone)]
pub struct LogSink {
    inner: Arc<Mutex<Inner>>,
    /// Optional framed file the payload writes (unit mode), so the runner can
    /// stream the transient unit's output back after it completes. Bounded to
    /// ~2× the ring size: past that the file is rewritten from the ring's tail.
    file: Option<Arc<Mutex<FileTail>>>,
}

/// A bounded, framed on-disk spool of the run step's output (unit mode). Kept
/// at ~2× the ring cap: once the file passes the bound it is rewritten from the
/// ring's tail, so it always holds the newest bytes and never grows without
/// bound on the runner's disk (spec §6 Logs).
struct FileTail {
    file: std::fs::File,
    bytes: usize,
    cap: usize,
}

impl LogSink {
    /// A sink that additionally writes every chunk, framed, to `file` (unit
    /// mode's `--run-job` payload). The spool is bounded to the ring's size.
    pub fn with_file(&self, file: std::fs::File) -> Self {
        let cap = self.inner.lock().unwrap().ring_cap;
        Self {
            inner: Arc::clone(&self.inner),
            file: Some(Arc::new(Mutex::new(FileTail {
                file,
                bytes: 0,
                cap,
            }))),
        }
    }

    /// Append `bytes` to `stream`: hash them, ring them, write them to the file
    /// (when present, bounded), and forward a live chunk to every subscriber.
    /// Forwarding is **lossless** (spec §6 Logs): a full subscriber blocks the
    /// producer (backpressure) rather than dropping the chunk, so the requester
    /// never sees a silent gap in the middle of a long job.
    pub fn push(&self, stream: u8, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        let mut inner = self.inner.lock().unwrap();
        inner.hasher.update(bytes);
        let seq = inner.seq;
        inner.seq += 1;
        let chunk = LogChunk {
            seq,
            stream,
            bytes: bytes.to_vec(),
        };
        inner.ring.push_back(chunk.clone());
        inner.ring_bytes += bytes.len();
        while inner.ring_bytes > inner.ring_cap && inner.ring.len() > 1 {
            if let Some(front) = inner.ring.pop_front() {
                inner.ring_bytes -= front.bytes.len();
            } else {
                break;
            }
        }
        if let Some(ft) = &self.file {
            let mut spool = ft.lock().unwrap();
            // Best-effort: a file-capture failure never fails the run.
            if write_framed_chunk(&mut spool.file, stream, bytes).is_ok() {
                spool.bytes += FRAMED_OVERHEAD + bytes.len();
            }
            // Bound the spool: once past 2× the ring cap, rewrite it from the
            // ring's tail (which is itself capped), keeping the newest bytes.
            if spool.bytes > 2 * spool.cap {
                let tail: Vec<LogChunk> = inner.ring.iter().cloned().collect();
                let _ = spool.file.set_len(0);
                let _ = spool.file.seek(std::io::SeekFrom::Start(0));
                spool.bytes = 0;
                for c in &tail {
                    if write_framed_chunk(&mut spool.file, c.stream, &c.bytes).is_ok() {
                        spool.bytes += FRAMED_OVERHEAD + c.bytes.len();
                    }
                }
            }
        }
        inner.subscribers.retain(|tx| match tx.send(chunk.clone()) {
            Ok(()) => true,
            Err(mpsc::SendError(_)) => false,
        });
    }
}

/// The job's log collector. Cloneable and cheap (`Arc`-shared); the wire owns
/// one, hands `LogSink` clones to each producer, and hands subscriber receivers
/// to the drain thread and any attach connections.
#[derive(Clone)]
pub struct JobLogs {
    inner: Arc<Mutex<Inner>>,
}

impl JobLogs {
    /// Create a collector with the default ring bound.
    pub fn new() -> Self {
        Self::with_capacity(DEFAULT_LOG_RING_BYTES)
    }

    /// Create a collector with an explicit ring bound.
    pub fn with_capacity(ring_bytes: usize) -> Self {
        Self {
            inner: Arc::new(Mutex::new(Inner {
                ring_cap: ring_bytes,
                ..Inner::default()
            })),
        }
    }

    /// A cloneable producer handle.
    pub fn sink(&self) -> LogSink {
        LogSink {
            inner: Arc::clone(&self.inner),
            file: None,
        }
    }

    /// Register a live subscriber and return its receiver.
    pub fn subscribe(&self) -> Receiver<LogChunk> {
        let (tx, rx) = mpsc::sync_channel(LIVE_CHANNEL_CAP);
        self.inner.lock().unwrap().subscribers.push(tx);
        rx
    }

    /// Subscribe AND replay the retained chunks with `seq >= from_seq`, in one
    /// atomic step, so nothing pushed between the replay snapshot and the
    /// subscription is missed or duplicated.
    pub fn subscribe_and_replay(&self, from_seq: u64) -> (Receiver<LogChunk>, Vec<LogChunk>) {
        let mut inner = self.inner.lock().unwrap();
        let replay: Vec<LogChunk> = inner
            .ring
            .iter()
            .filter(|c| c.seq >= from_seq)
            .cloned()
            .collect();
        let (tx, rx) = mpsc::sync_channel(LIVE_CHANNEL_CAP);
        inner.subscribers.push(tx);
        (rx, replay)
    }

    /// `BLAKE3` of the full log (the attestation's `log_blake3`).
    pub fn log_blake3(&self) -> [u8; 32] {
        let inner = self.inner.lock().unwrap();
        let hasher = inner.hasher.clone();
        *hasher.finalize().as_bytes()
    }

    /// The retained chunks with `seq >= from_seq` (the attach resume tail).
    pub fn tail_from(&self, from_seq: u64) -> Vec<LogChunk> {
        self.inner
            .lock()
            .unwrap()
            .ring
            .iter()
            .filter(|c| c.seq >= from_seq)
            .cloned()
            .collect()
    }

    /// The bounded ring's current contents as flat bytes (the log tail,
    /// oldest-first) — for callers that want the raw tail, not the chunks.
    pub fn tail(&self) -> Vec<u8> {
        self.inner
            .lock()
            .unwrap()
            .ring
            .iter()
            .flat_map(|c| c.bytes.iter().copied())
            .collect()
    }
}

impl Default for JobLogs {
    fn default() -> Self {
        Self::new()
    }
}

/// Append one framed chunk (`stream` byte + u32-LE length + bytes) to `w`.
pub fn write_framed_chunk(w: &mut impl Write, stream: u8, bytes: &[u8]) -> std::io::Result<()> {
    w.write_all(&[stream])?;
    w.write_all(&(bytes.len() as u32).to_le_bytes())?;
    w.write_all(bytes)?;
    Ok(())
}

/// Read framed chunks from `r` until EOF, tolerating a truncated final chunk (a
/// payload killed mid-write). Returns `(stream, bytes)` pairs.
pub fn read_framed_chunks(r: &mut impl Read) -> std::io::Result<Vec<(u8, Vec<u8>)>> {
    let mut out = Vec::new();
    for_each_framed_chunk(r, |stream, bytes| out.push((stream, bytes)))?;
    Ok(out)
}

/// Stream framed chunks from `r` one at a time, calling `f(stream, bytes)` for
/// each, until EOF — never reading the whole spool into memory at once (spec
/// §6 Logs). Tolerates a truncated final chunk (a payload killed mid-write) and
/// a corrupt length (bounded, 16 MiB per chunk).
pub fn for_each_framed_chunk(
    r: &mut impl Read,
    mut f: impl FnMut(u8, Vec<u8>),
) -> std::io::Result<()> {
    loop {
        let mut head = [0u8; 5];
        let n = read_full(r, &mut head)?;
        if n == 0 {
            return Ok(());
        }
        if n < 5 {
            return Ok(());
        }
        let stream = head[0];
        let len = u32::from_le_bytes([head[1], head[2], head[3], head[4]]) as usize;
        // A corrupt/truncated length must not allocate unbounded memory.
        if len > 16 * 1024 * 1024 {
            return Ok(());
        }
        let mut bytes = vec![0u8; len];
        if read_full(r, &mut bytes)? < len {
            return Ok(());
        }
        f(stream, bytes);
    }
}

fn read_full(r: &mut impl Read, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut filled = 0;
    while filled < buf.len() {
        match r.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(filled)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn log_blake3_is_over_the_full_log() {
        let logs = JobLogs::new();
        let sink = logs.sink();
        sink.push(0, b"hello ");
        sink.push(1, b"world");
        assert_eq!(logs.log_blake3(), *blake3::hash(b"hello world").as_bytes());
    }

    #[test]
    fn ring_is_bounded_to_the_tail_and_resumes_from_seq() {
        let logs = JobLogs::with_capacity(4);
        let sink = logs.sink();
        // Three 2-byte chunks; the 4-byte cap keeps only the last two chunks.
        sink.push(0, b"ab");
        sink.push(0, b"cd");
        sink.push(0, b"ef");
        assert_eq!(logs.tail(), b"cdef");
        let from1: Vec<u8> = logs
            .tail_from(1)
            .into_iter()
            .flat_map(|c| c.bytes)
            .collect();
        assert_eq!(from1, b"cdef");
        let from2: Vec<u8> = logs
            .tail_from(2)
            .into_iter()
            .flat_map(|c| c.bytes)
            .collect();
        assert_eq!(from2, b"ef");
        // The full-log hash still covers all three chunks.
        assert_eq!(logs.log_blake3(), *blake3::hash(b"abcdef").as_bytes());
    }

    #[test]
    fn chunks_stream_in_order_with_seq() {
        let logs = JobLogs::new();
        let rx = logs.subscribe();
        let sink = logs.sink();
        sink.push(0, b"a");
        sink.push(1, b"b");
        drop(sink);

        let mut got = Vec::new();
        while let Ok(c) = rx.try_recv() {
            got.push((c.seq, c.stream, c.bytes));
        }
        assert_eq!(got, vec![(0, 0, b"a".to_vec()), (1, 1, b"b".to_vec())]);
    }

    #[test]
    fn subscribe_and_replay_resumes_from_seq_atomically() {
        let logs = JobLogs::new();
        let sink = logs.sink();
        sink.push(0, b"a");
        sink.push(0, b"b");
        sink.push(0, b"c");
        let (rx, replay) = logs.subscribe_and_replay(1);
        let replay_bytes: Vec<u8> = replay.into_iter().flat_map(|c| c.bytes).collect();
        assert_eq!(replay_bytes, b"bc");

        // A push after subscribing arrives on rx (not replayed).
        sink.push(0, b"d");
        let mut live = Vec::new();
        while let Ok(c) = rx.try_recv() {
            live.extend_from_slice(&c.bytes);
        }
        assert_eq!(live, b"d");
    }

    #[test]
    fn framed_file_round_trips_stream_and_bytes() {
        let mut buf = Vec::new();
        write_framed_chunk(&mut buf, 0, b"out\n").unwrap();
        write_framed_chunk(&mut buf, 1, b"err\n").unwrap();
        let chunks = read_framed_chunks(&mut &buf[..]).unwrap();
        assert_eq!(chunks, vec![(0, b"out\n".to_vec()), (1, b"err\n".to_vec())]);
    }

    #[test]
    fn framed_file_tolerates_a_truncated_final_chunk() {
        let mut buf = Vec::new();
        write_framed_chunk(&mut buf, 0, b"hello").unwrap();
        // Truncate the trailing 3 bytes of the 5-byte body.
        buf.truncate(buf.len() - 3);
        let chunks = read_framed_chunks(&mut &buf[..]).unwrap();
        assert!(
            chunks.is_empty(),
            "a truncated chunk is dropped, not returned"
        );
    }

    #[test]
    fn for_each_framed_chunk_streams_each_chunk() {
        let mut buf = Vec::new();
        write_framed_chunk(&mut buf, 0, b"one").unwrap();
        write_framed_chunk(&mut buf, 1, b"two").unwrap();
        let mut got = Vec::new();
        for_each_framed_chunk(&mut &buf[..], |s, b| got.push((s, b))).unwrap();
        assert_eq!(got, vec![(0, b"one".to_vec()), (1, b"two".to_vec())]);
    }

    #[test]
    fn live_forwarding_is_lossless_under_a_slow_reader() {
        let logs = JobLogs::new();
        let rx = logs.subscribe();
        let sink = logs.sink();
        // Push 4× the channel cap without the reader keeping up. A lossy push
        // (try_send) would silently drop chunks past the 256-slot buffer; the
        // lossless push blocks instead, so every chunk arrives in order.
        let producer = std::thread::spawn(move || {
            for i in 0..(4 * LIVE_CHANNEL_CAP) as u64 {
                sink.push(0, &i.to_le_bytes());
            }
        });
        let mut seqs = Vec::new();
        while let Ok(c) = rx.recv_timeout(std::time::Duration::from_secs(20)) {
            seqs.push(c.seq);
            if seqs.len() == 4 * LIVE_CHANNEL_CAP {
                break;
            }
        }
        producer.join().unwrap();
        assert_eq!(seqs.len(), 4 * LIVE_CHANNEL_CAP, "a chunk was dropped");
        for w in seqs.windows(2) {
            assert_eq!(w[1], w[0] + 1, "seq gap: forwarding was lossy");
        }
    }

    #[test]
    fn file_spool_is_bounded_and_keeps_the_tail() {
        let logs = JobLogs::with_capacity(64);
        let tmp = tempfile::NamedTempFile::new().unwrap();
        let sink = logs.sink().with_file(tmp.reopen().unwrap());
        // ~1 KiB total, well past the 64-byte cap.
        for i in 0..100u32 {
            sink.push(0, format!("chunk-{i:02} ").as_bytes());
        }
        let mut f = tmp.reopen().unwrap();
        let chunks = read_framed_chunks(&mut f).unwrap();
        let total: usize = chunks.iter().map(|(_, b)| b.len()).sum();
        assert!(total < 2 * 64, "spool grew past the cap: {total} bytes");
        let last = String::from_utf8_lossy(&chunks.last().unwrap().1).into_owned();
        assert_eq!(
            last.trim(),
            "chunk-99",
            "spool keeps the head, not the tail"
        );
    }

    #[test]
    fn ring_and_spool_stay_bounded_when_a_job_prints_past_the_cap() {
        let cap = 64 * 1024;
        let logs = JobLogs::with_capacity(cap);
        let tmp = tempfile::NamedTempFile::new().unwrap();
        let sink = logs.sink().with_file(tmp.reopen().unwrap());
        // 256 KiB in 8 KiB writes (the executor's pump chunk size).
        let line = [b'x'; 8192];
        for _ in 0..32 {
            sink.push(0, &line);
        }
        // The in-memory ring is bounded to the cap.
        assert!(logs.tail().len() <= cap, "ring grew past the cap");
        // The on-disk spool is bounded too, and keeps the tail.
        let mut f = tmp.reopen().unwrap();
        let spool: usize = read_framed_chunks(&mut f)
            .unwrap()
            .iter()
            .map(|(_, b)| b.len())
            .sum();
        assert!(spool <= 2 * cap, "spool grew past the cap: {spool} bytes");
        // The full-log hash still covers every pushed byte (lossless).
        let mut expected = blake3::Hasher::new();
        for _ in 0..32 {
            expected.update(&line);
        }
        assert_eq!(logs.log_blake3(), *expected.finalize().as_bytes());
    }
}
