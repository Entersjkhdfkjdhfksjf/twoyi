/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */

use std::io::{self, Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::thread;

#[cfg(target_os = "android")]
use std::os::android::net::SocketAddrExt;
#[cfg(target_os = "linux")]
use std::os::linux::net::SocketAddrExt;
use std::os::unix::net::SocketAddr;

const HAL_TYPE_VIBRATOR: u32 = 3;
const HAL_TYPE_CAMERA_5: u32 = 5;
const HAL_TYPE_CAMERA_6: u32 = 6;
const HAL_TYPE_GNSS: u32 = 8;
const HAL_TYPE_AUDIO: u32 = 10;
const HAL_TYPE_SENSORS: u32 = 15;
const HAL_TYPE_HEALTH: u32 = 18;

fn read_u32_le<R: Read>(r: &mut R) -> io::Result<u32> {
    let mut b = [0u8; 4];
    r.read_exact(&mut b)?;
    Ok(u32::from_le_bytes(b))
}

fn write_u32_le<W: Write>(w: &mut W, v: u32) -> io::Result<()> {
    w.write_all(&v.to_le_bytes())
}

pub fn handle_hal_client(mut stream: UnixStream) -> io::Result<()> {
    let hal_type = read_u32_le(&mut stream)?;
    write_u32_le(&mut stream, hal_type)?;

    match hal_type {
        HAL_TYPE_VIBRATOR => {
            while let Ok(_duration_ms) = read_u32_le(&mut stream) {}
        }
        HAL_TYPE_GNSS => {
            while let Ok(cmd) = read_u32_le(&mut stream) {
                if cmd == 2 {
                    write_u32_le(&mut stream, cmd)?;
                }
            }
        }
        HAL_TYPE_SENSORS => {
            while let Ok(cmd) = read_u32_le(&mut stream) {
                match cmd {
                    1 => {
                        // Sensor count = 0
                        write_u32_le(&mut stream, 0)?;
                    }
                    2 => {
                        // enable: handle, en, period_ms (12 bytes)
                        let mut rest = [0u8; 12];
                        stream.read_exact(&mut rest)?;
                    }
                    3 => {
                        // flush: handle (4 bytes)
                        let _ = read_u32_le(&mut stream)?;
                    }
                    _ => break,
                }
            }
        }
        HAL_TYPE_HEALTH => {
            // 40-byte battery/health payload:
            // [version=1, present=1, status=5(FULL), health=2(GOOD), level=100, voltage_mv=4200, ...]
            let mut info = [0u32; 10];
            info[0] = 1;
            info[1] = 1;
            info[2] = 5;
            info[3] = 2;
            info[4] = 100;
            info[5] = 4200;
            let mut bytes = [0u8; 40];
            for (i, v) in info.iter().enumerate() {
                bytes[i * 4..(i + 1) * 4].copy_from_slice(&v.to_le_bytes());
            }
            stream.write_all(&bytes)?;
            let mut sink = [0u8; 64];
            while stream.read(&mut sink)? > 0 {}
        }
        HAL_TYPE_CAMERA_5 | HAL_TYPE_CAMERA_6 | HAL_TYPE_AUDIO => {
            let mut sink = [0u8; 256];
            while stream.read(&mut sink)? > 0 {}
        }
        _ => {
            let mut sink = [0u8; 256];
            while stream.read(&mut sink)? > 0 {}
        }
    }
    Ok(())
}

pub fn start_hal_server() -> io::Result<()> {
    let addr = SocketAddr::from_abstract_name(b"twoyi_hal")?;
    let listener = UnixListener::bind_addr(&addr)?;
    thread::Builder::new()
        .name("twoyi-hal-srv".to_string())
        .spawn(move || {
            for conn in listener.incoming() {
                match conn {
                    Ok(stream) => {
                        let _ = thread::Builder::new()
                            .name("twoyi-hal-cli".to_string())
                            .spawn(move || {
                                let _ = handle_hal_client(stream);
                            });
                    }
                    Err(_e) => {
                        #[cfg(not(test))]
                        log::warn!("twoyi_hal accept error: {}", _e);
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
    fn test_hal_sensors_and_health() {
        // Test health (18)
        let (mut cli, srv) = UnixStream::pair().unwrap();
        let h = thread::spawn(move || handle_hal_client(srv));
        write_u32_le(&mut cli, HAL_TYPE_HEALTH).unwrap();
        assert_eq!(read_u32_le(&mut cli).unwrap(), HAL_TYPE_HEALTH);
        let mut payload = [0u8; 40];
        cli.read_exact(&mut payload).unwrap();
        assert_eq!(u32::from_le_bytes(payload[0..4].try_into().unwrap()), 1);
        assert_eq!(u32::from_le_bytes(payload[16..20].try_into().unwrap()), 100);
        drop(cli);
        let _ = h.join();

        // Test sensors (15)
        let (mut cli, srv) = UnixStream::pair().unwrap();
        let h = thread::spawn(move || handle_hal_client(srv));
        write_u32_le(&mut cli, HAL_TYPE_SENSORS).unwrap();
        assert_eq!(read_u32_le(&mut cli).unwrap(), HAL_TYPE_SENSORS);
        write_u32_le(&mut cli, 1).unwrap();
        assert_eq!(read_u32_le(&mut cli).unwrap(), 0);
        drop(cli);
        let _ = h.join();
    }
}
