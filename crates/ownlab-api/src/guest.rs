//! The contract between the daemon and the guest init.
//!
//! The daemon writes a [`GuestConfig`] onto a small raw block device (serial
//! [`CONFIG_DISK_SERIAL`]): an 8-byte little-endian length followed by JSON.
//! Once booted, the guest agent listens on vsock port [`AGENT_PORT`] for
//! [`AgentRequest`]s.

use std::net::{Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};

pub const ROOT_DISK_SERIAL: &str = "ownlab-root";
pub const SCRATCH_DISK_SERIAL: &str = "ownlab-scratch";
pub const CONFIG_DISK_SERIAL: &str = "ownlab-config";
/// vsock port the guest agent listens on.
pub const AGENT_PORT: u32 = 1024;
/// Line the init prints on the serial console when the workload exits.
pub const EXIT_MARKER: &str = "OWNLAB_EXIT_CODE=";
/// Exit code the guest init reports when it fails itself (rather than the
/// workload), after logging `fatal: <reason>` on the serial console.
pub const INIT_FAILED: i32 = 125;

/// Everything the guest init needs to start a container.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuestConfig {
    pub project: String,
    pub workload: String,
    pub instance: String,
    pub hostname: String,
    /// Fully resolved argv (entrypoint + cmd, after overrides).
    pub argv: Vec<String>,
    /// `KEY=value` pairs (image env, then workload env, then `OWNLAB_*`).
    pub env: Vec<String>,
    pub workdir: String,
    /// `uid[:gid]` or `name[:group]`, resolved inside the rootfs.
    pub user: String,
    pub interfaces: Vec<GuestInterface>,
    pub nameservers: Vec<Ipv4Addr>,
    pub search: Vec<String>,
    /// Extra `/etc/hosts` entries.
    pub hosts: Vec<(Ipv4Addr, String)>,
    pub mounts: Vec<GuestMount>,
    /// Grace period between SIGTERM and SIGKILL on stop.
    pub stop_timeout_secs: u64,
    /// Load the kernel modules nested container engines need.
    #[serde(default)]
    pub nested_containers: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuestInterface {
    pub mac: String,
    pub address: Ipv4Addr,
    pub prefix_len: u8,
    pub gateway: Ipv4Addr,
    /// The instance's IPv6 address (a /128), routed through `fe80::1`.
    #[serde(default)]
    pub address6: Option<Ipv6Addr>,
    /// Install the default route through this interface.
    pub default_route: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuestMount {
    /// virtio-blk serial of the volume disk.
    pub serial: String,
    pub path: String,
    pub read_only: bool,
}

/// Who a guest is on the network. A guest resumed from a snapshot has the one
/// it was saved with until it is given its own.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Identity {
    pub hostname: String,
    pub interfaces: Vec<GuestInterface>,
    pub nameservers: Vec<Ipv4Addr>,
}

impl GuestConfig {
    pub fn identity(&self) -> Identity {
        Identity {
            hostname: self.hostname.clone(),
            interfaces: self.interfaces.clone(),
            nameservers: self.nameservers.clone(),
        }
    }
}

/// First line (JSON) sent by the daemon on a new agent connection.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "lowercase")]
pub enum AgentRequest {
    /// Run a process. The connection then carries [`frame`]s both ways.
    Exec {
        argv: Vec<String>,
        #[serde(default)]
        env: Vec<String>,
        #[serde(default)]
        tty: bool,
    },
    /// Gracefully stop the workload and power off.
    Stop,
    /// Connect to a Unix socket in the guest. The connection then carries
    /// the socket's bytes both ways.
    Forward { path: String },
    /// Take a new identity, after being resumed from a snapshot. Answered
    /// with `ok`, or a line with what went wrong. Snapshots keep the agent
    /// they were taken with, so this must stay readable by older ones.
    Adopt {
        identity: Identity,
        /// Nanoseconds since 1970: the clock may have stood still.
        time: u64,
        /// Random bytes, hex: guests resumed from one snapshot would
        /// otherwise come up with the same random numbers.
        entropy: String,
    },
    /// The disk of a volume was made larger while it is mounted: grow its
    /// filesystem. Answered like `Adopt`; a guest resumed from an old
    /// snapshot may not know this request and hang up instead.
    Grow {
        /// virtio-blk serial of the volume disk.
        serial: String,
        /// The disk's new size in bytes, which the guest's kernel may take a
        /// moment to notice.
        size: u64,
    },
}

/// Framing for exec streams: `[kind: u8][len: u32 BE][payload]`.
pub mod frame {
    pub const STDIN: u8 = 0;
    pub const STDOUT: u8 = 1;
    pub const STDERR: u8 = 2;
    /// Payload: exit code as i32 BE. Last frame from the guest.
    pub const EXIT: u8 = 3;
    pub const STDIN_EOF: u8 = 4;
    /// Payload: rows u16 BE, cols u16 BE.
    pub const RESIZE: u8 = 5;
    /// Payload: UTF-8 error message (e.g. command not found).
    pub const ERROR: u8 = 6;

    /// The largest payload accepted. The length comes from the other side,
    /// which in one direction is a guest nobody trusts.
    pub const MAX_PAYLOAD: usize = 4 << 20;

    fn parse_header(h: [u8; 5]) -> std::io::Result<(u8, usize)> {
        let len = u32::from_be_bytes([h[1], h[2], h[3], h[4]]) as usize;
        if len > MAX_PAYLOAD {
            return Err(too_large(len));
        }
        Ok((h[0], len))
    }

    fn too_large(len: usize) -> std::io::Error {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("a frame of {len} bytes"),
        )
    }

    /// Read one frame: its kind and payload.
    pub fn read(r: &mut impl std::io::Read) -> std::io::Result<(u8, Vec<u8>)> {
        let mut header = [0; 5];
        r.read_exact(&mut header)?;
        let (kind, len) = parse_header(header)?;
        let mut payload = vec![0; len];
        r.read_exact(&mut payload)?;
        Ok((kind, payload))
    }

    /// [`read`] from an async stream.
    #[cfg(feature = "async")]
    pub async fn read_async(
        r: &mut (impl tokio::io::AsyncRead + Unpin),
    ) -> std::io::Result<(u8, Vec<u8>)> {
        use tokio::io::AsyncReadExt as _;
        let mut header = [0; 5];
        r.read_exact(&mut header).await?;
        let (kind, len) = parse_header(header)?;
        let mut payload = vec![0; len];
        r.read_exact(&mut payload).await?;
        Ok((kind, payload))
    }

    /// The exit code in the payload of an [`EXIT`] frame (-1 if malformed).
    pub fn exit_code(payload: &[u8]) -> i32 {
        payload.try_into().map_or(-1, i32::from_be_bytes)
    }

    /// Encode one frame.
    pub fn encode(kind: u8, payload: &[u8]) -> Vec<u8> {
        let len = u32::try_from(payload.len()).expect("frame payload under 4 GiB");
        let mut out = Vec::with_capacity(5 + payload.len());
        out.push(kind);
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(payload);
        out
    }

    /// Proofs about the code itself, by Kani (see `proofs/README.md`).
    #[cfg(kani)]
    mod verified {
        use super::*;

        /// Of every header, the length is accepted only up to the limit, which
        /// is what is made room for.
        #[kani::proof]
        #[kani::stub(too_large, some_error)]
        fn headers_are_limited() {
            let header: [u8; 5] = kani::any();
            let stated = u32::from_be_bytes([header[1], header[2], header[3], header[4]]) as usize;
            match parse_header(header) {
                Ok((kind, len)) => {
                    assert!(kind == header[0] && len == stated && len <= MAX_PAYLOAD)
                }
                Err(_) => assert!(stated > MAX_PAYLOAD),
            }
        }

        /// Every frame with a payload of up to four bytes is read as written.
        #[kani::proof]
        #[kani::unwind(6)]
        #[kani::stub(too_large, some_error)]
        fn frames_round_trip() {
            let payload: [u8; 4] = kani::any();
            let len: usize = kani::any();
            kani::assume(len <= payload.len());
            let kind: u8 = kani::any();
            let bytes = encode(kind, &payload[..len]);
            let Ok((k, p)) = read(&mut &bytes[..]) else {
                unreachable!()
            };
            assert!(k == kind && p == payload[..len]);
        }

        /// Of every exit code, the other side reads the same.
        #[kani::proof]
        fn exit_codes_round_trip() {
            let code: i32 = kani::any();
            assert!(exit_code(&code.to_be_bytes()) == code);
        }

        fn some_error(_: usize) -> std::io::Error {
            std::io::ErrorKind::InvalidData.into()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::frame;

    /// The model is `proofs/Ownlab/Clients.lean`.
    #[test]
    fn frames_are_read_as_the_model_says() {
        let largest = frame::encode(0, &vec![0; frame::MAX_PAYLOAD]);
        assert!(frame::read(&mut &largest[..]).is_ok());
        let bytes = |hex: &str| -> Vec<u8> {
            let hex = if hex == "-" { "" } else { hex };
            let byte = |i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap();
            (0..hex.len()).step_by(2).map(byte).collect()
        };
        for line in include_str!("../testdata/frames.txt").lines().skip(2) {
            let l: Vec<&str> = line.split(' ').collect();
            if l[0] == "send" {
                let got = frame::encode(l[1].parse().unwrap(), &bytes(l[2]));
                assert_eq!(got, bytes(l[3]), "{line}");
                continue;
            }
            let sent = bytes(l[1]);
            let mut rest = &sent[..];
            let got = frame::read(&mut rest);
            if l[2] == "none" {
                assert!(got.is_err(), "{line}");
            } else {
                let expected = (l[2].parse().unwrap(), bytes(l[3]));
                assert_eq!(got.unwrap(), expected, "{line}");
                assert_eq!(rest.len().to_string(), l[4], "{line}");
            }
        }
    }

    #[test]
    fn frames_round_trip_and_are_limited() {
        let mut stream = frame::encode(frame::STDOUT, b"hi");
        stream.extend(frame::encode(frame::EXIT, &7i32.to_be_bytes()));
        let mut r = stream.as_slice();
        assert_eq!(
            frame::read(&mut r).unwrap(),
            (frame::STDOUT, b"hi".to_vec())
        );
        let (kind, payload) = frame::read(&mut r).unwrap();
        assert_eq!((kind, frame::exit_code(&payload)), (frame::EXIT, 7));
        let huge = [frame::STDOUT, 0xff, 0xff, 0xff, 0xff];
        let e = frame::read(&mut huge.as_slice()).unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::InvalidData);
    }
}
