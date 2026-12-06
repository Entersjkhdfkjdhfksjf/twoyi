/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */

use std::collections::VecDeque;
use std::fs;
use std::io::{self, Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::thread;

#[derive(Debug, Clone, Copy)]
pub struct DisplayConfig {
    pub width: u32,
    pub height: u32,
    pub dpi: u32,
    pub fps: u32,
}

impl Default for DisplayConfig {
    fn default() -> Self {
        Self {
            width: 480,
            height: 800,
            dpi: 200,
            fps: 60,
        }
    }
}

fn read_u32_le<R: Read>(r: &mut R) -> io::Result<u32> {
    let mut b = [0u8; 4];
    r.read_exact(&mut b)?;
    Ok(u32::from_le_bytes(b))
}

fn build_packet(opcode: u32, payload: &[u8]) -> Vec<u8> {
    let total_len = (8 + payload.len()) as u32;
    let mut pkt = Vec::with_capacity(total_len as usize);
    pkt.extend_from_slice(&opcode.to_le_bytes());
    pkt.extend_from_slice(&total_len.to_le_bytes());
    pkt.extend_from_slice(payload);
    pkt
}

pub fn perform_gfx_handshake(guest: &mut UnixStream) -> io::Result<u32> {
    let mut req = [0u8; 112];
    guest.read_exact(&mut req)?;
    if &req[0..8] != b"TWYIGFXQ" {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid TWYIGFXQ handshake magic",
        ));
    }

    let mut resp = [0u8; 96];
    resp[0..8].copy_from_slice(b"TWYIGFXA");
    resp[8..10].copy_from_slice(&1u16.to_le_bytes()); // version
    resp[10..12].copy_from_slice(&1u16.to_le_bytes()); // status
    resp[12..14].copy_from_slice(&0x60u16.to_le_bytes()); // size
    resp[0x0e] = 1;
    resp[0x0f] = 0;
    resp[0x10..0x14].copy_from_slice(&0x0040_0000u32.to_le_bytes()); // chunk_size (4MB)
    resp[0x18..0x1c].copy_from_slice(&1u32.to_le_bytes()); // features
    guest.write_all(&resp)?;
    guest.flush()?;

    read_u32_le(guest)
}

pub fn bridge_stream(
    mut guest_rx: UnixStream,
    mut host_tx: UnixStream,
    cfg: DisplayConfig,
) -> io::Result<()> {
    let client_flags = perform_gfx_handshake(&mut guest_rx)?;
    host_tx.write_all(&client_flags.to_le_bytes())?;
    host_tx.flush()?;

    let guest_tx = Arc::new(Mutex::new(guest_rx.try_clone()?));
    let mut host_rx = host_tx.try_clone()?;
    let pending_swallow: Arc<Mutex<VecDeque<usize>>> = Arc::new(Mutex::new(VecDeque::new()));

    let guest_tx_pump = Arc::clone(&guest_tx);
    let swallow_pump = Arc::clone(&pending_swallow);
    let pump_handle = thread::Builder::new()
        .name("gfx-host-pump".to_string())
        .spawn(move || -> io::Result<()> {
            let mut buf = vec![0u8; 64 * 1024];
            loop {
                let n = host_rx.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                let mut offset = 0usize;
                while offset < n {
                    let discard = {
                        let mut q = swallow_pump.lock().unwrap();
                        if let Some(front) = q.front_mut() {
                            let take = (*front).min(n - offset);
                            *front -= take;
                            if *front == 0 {
                                q.pop_front();
                            }
                            take
                        } else {
                            0
                        }
                    };
                    if discard > 0 {
                        offset += discard;
                        continue;
                    }
                    let mut g = guest_tx_pump.lock().unwrap();
                    g.write_all(&buf[offset..n])?;
                    g.flush()?;
                    break;
                }
            }
            Ok(())
        })?;

    let mut payload = Vec::new();
    loop {
        let mut hdr = [0u8; 8];
        if let Err(e) = guest_rx.read_exact(&mut hdr) {
            if e.kind() == io::ErrorKind::UnexpectedEof {
                break;
            }
            return Err(e);
        }
        let op = u32::from_le_bytes(hdr[0..4].try_into().unwrap());
        let pkt_len = u32::from_le_bytes(hdr[4..8].try_into().unwrap()) as usize;
        if pkt_len < 8 || pkt_len > 32 * 1024 * 1024 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid emugl pkt_len {} for op {}", pkt_len, op),
            ));
        }
        let body_len = pkt_len - 8;
        payload.resize(body_len, 0);
        if body_len > 0 {
            guest_rx.read_exact(&mut payload)?;
        }

        match op {
            // rcGetColorBufferDisplay -> [u32 displayId=0, i32 ret=0]
            10042 => {
                let mut g = guest_tx.lock().unwrap();
                g.write_all(&[0u8; 8])?;
                g.flush()?;
            }
            // rcGetDisplayPose -> [x=0, y=0, w, h, rot=0, ret=0]
            10043 => {
                let mut out = [0u8; 24];
                out[8..12].copy_from_slice(&cfg.width.to_le_bytes());
                out[12..16].copy_from_slice(&cfg.height.to_le_bytes());
                let mut g = guest_tx.lock().unwrap();
                g.write_all(&out)?;
                g.flush()?;
            }
            // rcSetDisplayPose, rcSetColorBufferVulkanMode, rcSetColorBufferVulkanMode2,
            // rcCreateDisplayById, rcSetDisplayPoseDpi, rcGetFBDisplayActiveConfig -> i32 0
            10044 | 10045 | 10051 | 10062 | 10063 | 10067 => {
                let mut g = guest_tx.lock().unwrap();
                g.write_all(&0i32.to_le_bytes())?;
                g.flush()?;
            }
            // rcIsSyncSignaled, rcGetFBDisplayConfigsCount -> i32 1
            10047 | 10065 => {
                let mut g = guest_tx.lock().unwrap();
                g.write_all(&1i32.to_le_bytes())?;
                g.flush()?;
            }
            // rcFlushWindowColorBufferAsyncWithFrameNumber -> rcFlushWindowColorBufferAsync (10031)
            10055 => {
                if payload.len() >= 8 {
                    let pkt = build_packet(10031, &payload[0..8]);
                    host_tx.write_all(&pkt)?;
                    host_tx.flush()?;
                }
            }
            // rcSetTracingForPuid / rcComposeAsyncWithoutPost -> drop
            10056 | 10061 => {}
            // rcMakeCurrentAsync -> rcMakeCurrent (10017), swallow 4B reply
            10057 => {
                pending_swallow.lock().unwrap().push_back(4);
                let pkt = build_packet(10017, &payload);
                host_tx.write_all(&pkt)?;
                host_tx.flush()?;
            }
            // rcComposeAsync -> rcCompose (10037), swallow 4B reply
            10058 => {
                pending_swallow.lock().unwrap().push_back(4);
                let pkt = build_packet(10037, &payload);
                host_tx.write_all(&pkt)?;
                host_tx.flush()?;
            }
            // rcDestroySyncKHRAsync -> rcDestroySyncKHR (10032), swallow 4B reply
            10059 => {
                pending_swallow.lock().unwrap().push_back(4);
                let pkt = build_packet(10032, &payload);
                host_tx.write_all(&pkt)?;
                host_tx.flush()?;
            }
            // rcComposeWithoutPost -> rcCompose (10037), forward 4B reply
            10060 => {
                let pkt = build_packet(10037, &payload);
                host_tx.write_all(&pkt)?;
                host_tx.flush()?;
            }
            // rcGetFBDisplayConfigsParam(configId, param) -> rcGetFBParam(param) (10019)
            10066 => {
                let param_slice = if payload.len() >= 8 {
                    &payload[4..8]
                } else {
                    &payload[..]
                };
                let pkt = build_packet(10019, param_slice);
                host_tx.write_all(&pkt)?;
                host_tx.flush()?;
            }
            // All other renderControl (10000..10041) & GLESv1/GLESv2 opcodes
            _ => {
                host_tx.write_all(&hdr)?;
                if !payload.is_empty() {
                    host_tx.write_all(&payload)?;
                }
                host_tx.flush()?;
            }
        }
    }

    let _ = host_tx.shutdown(std::net::Shutdown::Both);
    let _ = pump_handle.join();
    Ok(())
}

pub fn start_gfx_bridge(
    guest_sock_path: PathBuf,
    host_opengles_path: PathBuf,
    cfg: DisplayConfig,
) -> io::Result<()> {
    if Path::new(&guest_sock_path).exists() {
        let _ = fs::remove_file(&guest_sock_path);
    }
    let listener = UnixListener::bind(&guest_sock_path)?;
    thread::Builder::new()
        .name("twoyi-gfx-bridge".to_string())
        .spawn(move || {
            for conn in listener.incoming() {
                match conn {
                    Ok(guest) => {
                        let host_path = host_opengles_path.clone();
                        let _ = thread::Builder::new()
                            .name("twoyi-gfx-cli".to_string())
                            .spawn(move || {
                                match UnixStream::connect(&host_path) {
                                    Ok(host) => {
                                        if let Err(_e) = bridge_stream(guest, host, cfg) {
                                            #[cfg(not(test))]
                                            log::debug!("gfx bridge session ended: {}", _e);
                                        }
                                    }
                                    Err(_e) => {
                                        #[cfg(not(test))]
                                        log::error!(
                                            "failed to connect host opengles {}: {}",
                                            host_path.display(),
                                            _e
                                        );
                                    }
                                }
                            });
                    }
                    Err(_e) => {
                        #[cfg(not(test))]
                        log::warn!("gfxstream accept error: {}", _e);
                    }
                }
            }
        })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_handshake_and_extended_rc_translation() {
        let (mut guest, guest_srv) = UnixStream::pair().unwrap();
        let (host_cli, mut host) = UnixStream::pair().unwrap();

        let cfg = DisplayConfig {
            width: 720,
            height: 1280,
            dpi: 320,
            fps: 60,
        };
        let t_bridge = thread::spawn(move || bridge_stream(guest_srv, host_cli, cfg));

        let mut req = [0u8; 112];
        req[0..8].copy_from_slice(b"TWYIGFXQ");
        guest.write_all(&req).unwrap();

        let mut resp = [0u8; 96];
        guest.read_exact(&mut resp).unwrap();
        assert_eq!(&resp[0..8], b"TWYIGFXA");
        assert_eq!(u16::from_le_bytes(resp[12..14].try_into().unwrap()), 0x60);

        // Send clientFlags
        guest.write_all(&0u32.to_le_bytes()).unwrap();
        assert_eq!(read_u32_le(&mut host).unwrap(), 0);

        // 1. Local opcode 10065 rcGetFBDisplayConfigsCount -> 1
        guest.write_all(&build_packet(10065, &[])).unwrap();
        assert_eq!(read_u32_le(&mut guest).unwrap(), 1);

        // 2. Local opcode 10043 rcGetDisplayPose -> w=720, h=1280
        guest.write_all(&build_packet(10043, &[0u8; 4])).unwrap();
        let mut pose = [0u8; 24];
        guest.read_exact(&mut pose).unwrap();
        assert_eq!(u32::from_le_bytes(pose[8..12].try_into().unwrap()), 720);
        assert_eq!(u32::from_le_bytes(pose[12..16].try_into().unwrap()), 1280);

        // 3. Translated async opcode 10058 -> 10037 (swallows host's 4B reply)
        guest.write_all(&build_packet(10058, &[1, 2, 3, 4])).unwrap();
        let mut hdr = [0u8; 8];
        host.read_exact(&mut hdr).unwrap();
        assert_eq!(u32::from_le_bytes(hdr[0..4].try_into().unwrap()), 10037);
        let mut body = [0u8; 4];
        host.read_exact(&mut body).unwrap();
        host.write_all(&0xDEAD_BEEFu32.to_le_bytes()).unwrap();

        // 4. Translated sync opcode 10066(0, 2) -> 10019(2)
        let mut p10066 = [0u8; 8];
        p10066[4..8].copy_from_slice(&2u32.to_le_bytes());
        guest.write_all(&build_packet(10066, &p10066)).unwrap();
        host.read_exact(&mut hdr).unwrap();
        assert_eq!(u32::from_le_bytes(hdr[0..4].try_into().unwrap()), 10019);
        assert_eq!(read_u32_le(&mut host).unwrap(), 2);
        host.write_all(&320u32.to_le_bytes()).unwrap();
        assert_eq!(read_u32_le(&mut guest).unwrap(), 320);

        drop(guest);
        let _ = t_bridge.join();
    }
}
