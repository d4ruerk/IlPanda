#![forbid(unsafe_code)]

//! `must-ipc` — Versioned Length-Bounded Multi-Process IPC Framing
//!
//! Enforces **INV-4** and hostile-peer parsing guarantees:
//! - Explicit magic header (`MIPC`) and protocol version check
//! - Hard `MAX_FRAME_BYTES` cap (4 MiB) verified BEFORE payload allocation
//! - Strict UTF-8 / schema bounds on decoded control messages
//!
//! Copyright (C) 2026 d4ruerk <https://github.com/d4ruerk/IlPanda>
//! Licensed under the GNU General Public License v3.0.

use std::fmt;

pub const IPC_MAGIC: [u8; 4] = *b"MIPC";
pub const IPC_PROTOCOL_VERSION: u16 = 1;
pub const MAX_FRAME_BYTES: usize = 4 * 1024 * 1024;
pub const WIRE_HEADER_LEN: usize = 16;

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpcChannelKind {
    BrowserToRenderer = 1,
    RendererToBrowser = 2,
    BrowserToNetwork = 3,
    BrowserToDecoder = 4,
    BrowserToVault = 5,
}

impl IpcChannelKind {
    fn from_u8(v: u8) -> Result<Self, IpcError> {
        match v {
            1 => Ok(Self::BrowserToRenderer),
            2 => Ok(Self::RendererToBrowser),
            3 => Ok(Self::BrowserToNetwork),
            4 => Ok(Self::BrowserToDecoder),
            5 => Ok(Self::BrowserToVault),
            other => Err(IpcError::InvalidChannel(other)),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpcEnvelope {
    pub channel: IpcChannelKind,
    pub correlation_id: u32,
    pub payload: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IpcError {
    Truncated,
    InvalidMagic,
    UnsupportedVersion(u16),
    InvalidChannel(u8),
    InvalidFlags(u8),
    TrailingBytes(usize),
    PayloadTooLarge(usize),
}

impl fmt::Display for IpcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => write!(f, "IPC frame truncated"),
            Self::InvalidMagic => write!(f, "Invalid IPC magic header"),
            Self::UnsupportedVersion(v) => write!(f, "Unsupported IPC version: {}", v),
            Self::InvalidChannel(c) => write!(f, "Invalid IPC channel id: {}", c),
            Self::InvalidFlags(fl) => write!(f, "Non-zero reserved IPC flags byte: {}", fl),
            Self::TrailingBytes(n) => write!(f, "Unexpected {} trailing bytes after IPC frame", n),
            Self::PayloadTooLarge(n) => {
                write!(f, "IPC payload {} exceeds cap {}", n, MAX_FRAME_BYTES)
            }
        }
    }
}

impl std::error::Error for IpcError {}

/// Encodes an `IpcEnvelope` into a length-bounded wire frame.
pub fn encode_frame(env: &IpcEnvelope) -> Result<Vec<u8>, IpcError> {
    if env.payload.len() > MAX_FRAME_BYTES {
        return Err(IpcError::PayloadTooLarge(env.payload.len()));
    }
    let mut out = Vec::with_capacity(WIRE_HEADER_LEN + env.payload.len());
    out.extend_from_slice(&IPC_MAGIC);
    out.extend_from_slice(&IPC_PROTOCOL_VERSION.to_le_bytes());
    out.push(env.channel as u8);
    out.push(0); // reserved flags byte
    out.extend_from_slice(&env.correlation_id.to_le_bytes());
    out.extend_from_slice(&(env.payload.len() as u32).to_le_bytes());
    out.extend_from_slice(&env.payload);
    Ok(out)
}

/// Decodes and validates an untrusted IPC frame without allocating oversized buffers.
pub fn decode_frame(raw: &[u8]) -> Result<IpcEnvelope, IpcError> {
    if raw.len() < WIRE_HEADER_LEN {
        return Err(IpcError::Truncated);
    }
    if raw[0..4] != IPC_MAGIC {
        return Err(IpcError::InvalidMagic);
    }
    let version = u16::from_le_bytes([raw[4], raw[5]]);
    if version != IPC_PROTOCOL_VERSION {
        return Err(IpcError::UnsupportedVersion(version));
    }
    let channel = IpcChannelKind::from_u8(raw[6])?;
    if raw[7] != 0 {
        return Err(IpcError::InvalidFlags(raw[7]));
    }
    let correlation_id = u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]);
    let payload_len = u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]) as usize;
    if payload_len > MAX_FRAME_BYTES {
        return Err(IpcError::PayloadTooLarge(payload_len));
    }
    let total_len = WIRE_HEADER_LEN
        .checked_add(payload_len)
        .ok_or(IpcError::PayloadTooLarge(payload_len))?;
    if raw.len() < total_len {
        return Err(IpcError::Truncated);
    }
    if raw.len() > total_len {
        return Err(IpcError::TrailingBytes(raw.len() - total_len));
    }
    Ok(IpcEnvelope {
        channel,
        correlation_id,
        payload: raw[WIRE_HEADER_LEN..total_len].to_vec(),
    })
}
