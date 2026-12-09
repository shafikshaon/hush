//! Length-prefixed CBOR frames.

use std::io::{Read, Write};

use serde::Serialize;
use serde::de::DeserializeOwned;

/// Largest frame accepted, in bytes. Rule snapshots with large blocklists are
/// sent in parts, see [`crate::ext::DaemonToExt::RuleSetChunk`].
pub const MAX_FRAME: usize = 16 * 1024 * 1024;

/// Framing and decoding errors.
#[derive(Debug, thiserror::Error)]
pub enum IpcError {
    /// Socket error, including the peer closing the connection.
    #[error("i/o: {0}")]
    Io(#[from] std::io::Error),
    /// A frame larger than [`MAX_FRAME`].
    #[error("frame of {0} bytes exceeds the limit")]
    TooLarge(usize),
    /// Malformed CBOR or an unexpected message.
    #[error("decode: {0}")]
    Decode(String),
    /// A value that could not be encoded.
    #[error("encode: {0}")]
    Encode(String),
    /// The peer refused the handshake.
    #[error("refused: {0}")]
    Refused(String),
}

impl IpcError {
    /// True if the peer simply went away.
    pub fn is_disconnect(&self) -> bool {
        matches!(self, IpcError::Io(e) if matches!(e.kind(), std::io::ErrorKind::UnexpectedEof | std::io::ErrorKind::BrokenPipe | std::io::ErrorKind::ConnectionReset))
    }
}

/// Encodes a value as a frame (length prefix included).
pub fn encode<T: Serialize>(value: &T) -> Result<Vec<u8>, IpcError> {
    let mut buf = vec![0u8; 4];
    ciborium::into_writer(value, &mut buf).map_err(|e| IpcError::Encode(e.to_string()))?;
    let len = buf.len() - 4;
    if len > MAX_FRAME {
        return Err(IpcError::TooLarge(len));
    }
    let len32 = u32::try_from(len).map_err(|_| IpcError::TooLarge(len))?;
    buf[..4].copy_from_slice(&len32.to_be_bytes());
    Ok(buf)
}

/// Decodes a frame body (without the length prefix).
pub fn decode<T: DeserializeOwned>(body: &[u8]) -> Result<T, IpcError> {
    ciborium::from_reader(body).map_err(|e| IpcError::Decode(e.to_string()))
}

fn check_len(header: [u8; 4]) -> Result<usize, IpcError> {
    let len = u32::from_be_bytes(header) as usize;
    if len > MAX_FRAME {
        Err(IpcError::TooLarge(len))
    } else {
        Ok(len)
    }
}

/// Writes one frame.
pub fn write_frame<W: Write, T: Serialize>(w: &mut W, value: &T) -> Result<(), IpcError> {
    w.write_all(&encode(value)?)?;
    w.flush()?;
    Ok(())
}

/// Reads one frame body.
pub fn read_raw<R: Read>(r: &mut R) -> Result<Vec<u8>, IpcError> {
    let mut header = [0u8; 4];
    r.read_exact(&mut header)?;
    let mut body = vec![0u8; check_len(header)?];
    r.read_exact(&mut body)?;
    Ok(body)
}

/// Reads and decodes one frame.
pub fn read_frame<R: Read, T: DeserializeOwned>(r: &mut R) -> Result<T, IpcError> {
    decode(&read_raw(r)?)
}

/// Async variants for tokio streams.
#[cfg(feature = "async")]
pub mod nonblocking {
    use serde::Serialize;
    use serde::de::DeserializeOwned;
    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

    use super::{IpcError, check_len, decode, encode};

    /// Writes one frame.
    pub async fn write_frame<W: AsyncWrite + Unpin, T: Serialize>(
        w: &mut W,
        value: &T,
    ) -> Result<(), IpcError> {
        w.write_all(&encode(value)?).await?;
        w.flush().await?;
        Ok(())
    }

    /// Writes an already encoded frame.
    pub async fn write_encoded<W: AsyncWrite + Unpin>(
        w: &mut W,
        frame: &[u8],
    ) -> Result<(), IpcError> {
        w.write_all(frame).await?;
        w.flush().await?;
        Ok(())
    }

    /// Reads one frame body.
    pub async fn read_raw<R: AsyncRead + Unpin>(r: &mut R) -> Result<Vec<u8>, IpcError> {
        let mut header = [0u8; 4];
        r.read_exact(&mut header).await?;
        let mut body = vec![0u8; check_len(header)?];
        r.read_exact(&mut body).await?;
        Ok(body)
    }

    /// Reads and decodes one frame.
    pub async fn read_frame<R: AsyncRead + Unpin, T: DeserializeOwned>(
        r: &mut R,
    ) -> Result<T, IpcError> {
        decode(&read_raw(r).await?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips() {
        let mut buf = Vec::new();
        write_frame(&mut buf, &("hello", 42u32)).unwrap();
        let back: (String, u32) = read_frame(&mut buf.as_slice()).unwrap();
        assert_eq!(back, ("hello".to_owned(), 42));
    }

    #[test]
    fn rejects_oversized_header() {
        let mut bad = (u32::MAX).to_be_bytes().to_vec();
        bad.extend_from_slice(&[0; 8]);
        assert!(matches!(
            read_raw(&mut bad.as_slice()),
            Err(IpcError::TooLarge(_))
        ));
    }

    #[test]
    fn truncated_frame_is_a_disconnect() {
        let mut buf = Vec::new();
        write_frame(&mut buf, &"hello").unwrap();
        buf.truncate(buf.len() - 1);
        let err = read_raw(&mut buf.as_slice()).unwrap_err();
        assert!(err.is_disconnect());
    }
}
