// Copyright (c) 2026 The Stratum Local Authors
// SPDX-License-Identifier: BSD-2-Clause OR CC0-1.0

//! Async `tokio::io` frame reader and writer for self-framing single-segment
//! Cap'n Proto Stratum Local transports (Direct Framed TCP / Unix domain
//! sockets).

use std::io;
use std::vec::Vec;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::wire::{MAX_FRAME_SIZE, parse_frame_len};

/// Read one self-framing single-segment Cap'n Proto frame (starting with the
/// 8-byte Word 0 stream header) from `reader` into `buf`.
///
/// Returns `Ok(false)` on a clean EOF before any header bytes are read,
/// `Ok(true)` when a complete frame was read into `buf`, or an `io::Error`
/// on transport failure, mid-frame EOF, or invalid stream header.
///
/// # Errors
///
/// Returns `io::ErrorKind::InvalidData` if the 8-byte Word 0 header fails
/// [`parse_frame_len`] or exceeds `max_frame_size`, or propagates underlying
/// `AsyncRead` errors.
pub async fn read_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    max_frame_size: usize,
) -> io::Result<bool> {
    let mut hdr = [0u8; 8];
    let first = reader.read(&mut hdr[..1]).await?;
    if first == 0 {
        return Ok(false);
    }
    reader.read_exact(&mut hdr[1..]).await?;

    let cap = max_frame_size.min(MAX_FRAME_SIZE);
    let total_len = parse_frame_len(&hdr, cap).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "stratum-local: invalid Cap'n Proto stream header",
        )
    })?;

    buf.resize(total_len, 0);
    buf[..8].copy_from_slice(&hdr);
    if total_len > 8 {
        reader.read_exact(&mut buf[8..]).await?;
    }
    Ok(true)
}

/// Write a complete encoded Cap'n Proto frame (as produced by
/// [`crate::encode_frame`]) to `writer` and flush.
///
/// # Errors
///
/// Propagates underlying `AsyncWrite` errors.
pub async fn write_frame<W: AsyncWrite + Unpin>(writer: &mut W, frame: &[u8]) -> io::Result<()> {
    writer.write_all(frame).await?;
    writer.flush().await
}
