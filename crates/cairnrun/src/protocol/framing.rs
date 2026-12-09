use crate::config::{MAX_FRAME_BYTES, WORKER_IPC_MAX_FRAME_BYTES};
use crate::error::{CairnError, Result};
use std::io::{Read, Write};
use std::time::{Duration, Instant};

/// Read a 4-byte unsigned big-endian length-framed payload on the external control socket (cap <= 1 MiB).
pub fn read_frame<R: Read>(reader: &mut R, max_frame_bytes: usize) -> Result<Option<Vec<u8>>> {
    read_frame_bounded(reader, max_frame_bytes.min(MAX_FRAME_BYTES), None)
}

/// Read a 4-byte framed payload with a cumulative total-frame deadline (Slowloris defense) and explicit ceiling.
pub fn read_frame_bounded<R: Read>(
    reader: &mut R,
    max_frame_bytes: usize,
    total_deadline: Option<Duration>,
) -> Result<Option<Vec<u8>>> {
    let cap = max_frame_bytes.min(WORKER_IPC_MAX_FRAME_BYTES);
    let started = Instant::now();
    let mut header = [0u8; 4];
    let mut read_so_far = 0usize;
    while read_so_far < 4 {
        if let Some(dl) = total_deadline
            && read_so_far > 0
            && started.elapsed() >= dl
        {
            return Err(CairnError::deadline(
                "cumulative frame header deadline exceeded",
            ));
        }
        match reader.read(&mut header[read_so_far..]) {
            Ok(0) => {
                if read_so_far == 0 {
                    return Ok(None);
                }
                return Err(CairnError::invalid("truncated frame length header"));
            }
            Ok(n) => read_so_far += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                return Err(CairnError::deadline("frame header read timed out"));
            }
            Err(_) => return Err(CairnError::invalid("frame header read error")),
        }
    }

    let len = u32::from_be_bytes(header) as usize;
    if len == 0 {
        return Err(CairnError::invalid("empty frame not allowed"));
    }
    if len > cap {
        return Err(CairnError::limit("frame exceeds maximum allowed size"));
    }

    let mut buf = vec![0u8; len];
    let mut filled = 0usize;
    while filled < len {
        if let Some(dl) = total_deadline
            && started.elapsed() >= dl
        {
            return Err(CairnError::deadline(
                "cumulative frame payload deadline exceeded",
            ));
        }
        match reader.read(&mut buf[filled..]) {
            Ok(0) => return Err(CairnError::invalid("truncated frame payload")),
            Ok(n) => filled += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                return Err(CairnError::deadline("frame payload read timed out"));
            }
            Err(_) => return Err(CairnError::invalid("frame payload read error")),
        }
    }
    Ok(Some(buf))
}

/// Write a 4-byte framed payload on the external control socket (cap <= 1 MiB).
pub fn write_frame<W: Write>(writer: &mut W, payload: &[u8], max_frame_bytes: usize) -> Result<()> {
    write_frame_bounded(writer, payload, max_frame_bytes.min(MAX_FRAME_BYTES))
}

/// Write a 4-byte unsigned big-endian length-framed payload with explicit ceiling (up to `WORKER_IPC_MAX_FRAME_BYTES`).
pub fn write_frame_bounded<W: Write>(
    writer: &mut W,
    payload: &[u8],
    max_frame_bytes: usize,
) -> Result<()> {
    let cap = max_frame_bytes.min(WORKER_IPC_MAX_FRAME_BYTES);
    if payload.is_empty() {
        return Err(CairnError::invalid("cannot write empty frame"));
    }
    if payload.len() > cap {
        return Err(CairnError::limit(
            "outgoing frame exceeds maximum allowed size",
        ));
    }
    let len_u32 = u32::try_from(payload.len())
        .map_err(|_| CairnError::limit("outgoing frame length overflow"))?;
    let header = len_u32.to_be_bytes();
    writer
        .write_all(&header)
        .map_err(|_| CairnError::storage("failed to write frame header"))?;
    writer
        .write_all(payload)
        .map_err(|_| CairnError::storage("failed to write frame payload"))?;
    writer
        .flush()
        .map_err(|_| CairnError::storage("failed to flush frame"))?;
    Ok(())
}
