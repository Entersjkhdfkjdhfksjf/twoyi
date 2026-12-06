/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */

use std::collections::HashMap;
use std::ffi::CString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};

const EROFS_SUPER_OFFSET: u64 = 1024;
const EROFS_SUPER_MAGIC_V1: u32 = 0xE0F5_E1E2;

const EROFS_INODE_LAYOUT_COMPACT: u16 = 0;
const EROFS_INODE_LAYOUT_EXTENDED: u16 = 1;

const EROFS_INODE_FLAT_PLAIN: u16 = 0;
const EROFS_INODE_FLAT_INLINE: u16 = 2;

const S_IFMT: u16 = 0o170000;
const S_IFDIR: u16 = 0o040000;
const S_IFREG: u16 = 0o100000;
const S_IFLNK: u16 = 0o120000;

#[link(name = "z")]
extern "C" {
    fn gzopen(path: *const std::os::raw::c_char, mode: *const std::os::raw::c_char) -> *mut std::os::raw::c_void;
    fn gzread(file: *mut std::os::raw::c_void, buf: *mut std::os::raw::c_void, len: std::os::raw::c_uint) -> std::os::raw::c_int;
    fn gzclose(file: *mut std::os::raw::c_void) -> std::os::raw::c_int;
}

#[derive(Debug, Clone, Copy)]
struct ErofsSuper {
    blksz: u64,
    root_nid: u16,
    meta_blkaddr: u32,
}

#[derive(Debug, Clone, Copy)]
struct ErofsInode {
    nid: u64,
    inode_size: u64,
    xattr_size: u64,
    datalayout: u16,
    mode: u16,
    size: u64,
    raw_blkaddr: u32,
}

#[derive(Debug, Clone, Copy)]
struct ErofsDirent {
    nid: u64,
    nameoff: u16,
    file_type: u8,
}

#[inline]
fn le_u16(b: &[u8]) -> u16 {
    u16::from_le_bytes([b[0], b[1]])
}

#[inline]
fn le_u32(b: &[u8]) -> u32 {
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

#[inline]
fn le_u64(b: &[u8]) -> u64 {
    u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
}

fn read_at<R: Read + Seek>(f: &mut R, offset: u64, buf: &mut [u8]) -> io::Result<()> {
    f.seek(SeekFrom::Start(offset))?;
    f.read_exact(buf)
}

fn parse_super<R: Read + Seek>(f: &mut R) -> io::Result<ErofsSuper> {
    let mut sb = [0u8; 64];
    read_at(f, EROFS_SUPER_OFFSET, &mut sb)?;
    let magic = le_u32(&sb[0..4]);
    if magic != EROFS_SUPER_MAGIC_V1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid EROFS magic: 0x{:08x}", magic),
        ));
    }
    let blkszbits = sb[12];
    if blkszbits < 9 || blkszbits > 16 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unsupported EROFS blkszbits: {}", blkszbits),
        ));
    }
    let root_nid = le_u16(&sb[14..16]);
    let meta_blkaddr = le_u32(&sb[40..44]);
    Ok(ErofsSuper {
        blksz: 1u64 << blkszbits,
        root_nid,
        meta_blkaddr,
    })
}

fn inode_offset(sb: &ErofsSuper, nid: u64) -> u64 {
    (sb.meta_blkaddr as u64) * sb.blksz + nid * 32
}

fn parse_inode<R: Read + Seek>(f: &mut R, sb: &ErofsSuper, nid: u64) -> io::Result<ErofsInode> {
    let off = inode_offset(sb, nid);
    let mut head = [0u8; 32];
    read_at(f, off, &mut head)?;
    let i_format = le_u16(&head[0..2]);
    let version = i_format & 1;
    let datalayout = (i_format >> 1) & 0x7;
    if datalayout != EROFS_INODE_FLAT_PLAIN && datalayout != EROFS_INODE_FLAT_INLINE {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!("unsupported EROFS datalayout {} on nid {}", datalayout, nid),
        ));
    }
    let xattr_icount = le_u16(&head[2..4]);
    let xattr_size = if xattr_icount == 0 {
        0
    } else {
        ((xattr_icount as u64 - 1) * 4) + 12
    };

    if version == EROFS_INODE_LAYOUT_COMPACT {
        let mode = le_u16(&head[4..6]);
        let size = le_u32(&head[8..12]) as u64;
        let raw_blkaddr = le_u32(&head[16..20]);
        Ok(ErofsInode {
            nid,
            inode_size: 32,
            xattr_size,
            datalayout,
            mode,
            size,
            raw_blkaddr,
        })
    } else if version == EROFS_INODE_LAYOUT_EXTENDED {
        let mut ext = [0u8; 64];
        ext[..32].copy_from_slice(&head);
        read_at(f, off + 32, &mut ext[32..64])?;
        let mode = le_u16(&ext[4..6]);
        let size = le_u64(&ext[8..16]);
        let raw_blkaddr = le_u32(&ext[16..20]);
        Ok(ErofsInode {
            nid,
            inode_size: 64,
            xattr_size,
            datalayout,
            mode,
            size,
            raw_blkaddr,
        })
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unknown EROFS inode version {}", version),
        ))
    }
}

fn read_inode_data<R: Read + Seek, F: FnMut(&[u8]) -> io::Result<()>>(
    f: &mut R,
    sb: &ErofsSuper,
    inode: &ErofsInode,
    mut sink: F,
) -> io::Result<()> {
    if inode.size == 0 {
        return Ok(());
    }
    let blksz = sb.blksz as usize;
    let mut buf = vec![0u8; blksz];
    let full_blocks = if inode.datalayout == EROFS_INODE_FLAT_INLINE {
        inode.size / sb.blksz
    } else {
        (inode.size + sb.blksz - 1) / sb.blksz
    };

    let mut remaining = inode.size;
    let base_off = (inode.raw_blkaddr as u64) * sb.blksz;
    for b in 0..full_blocks {
        let to_read = remaining.min(sb.blksz) as usize;
        read_at(f, base_off + b * sb.blksz, &mut buf[..to_read])?;
        sink(&buf[..to_read])?;
        remaining -= to_read as u64;
    }

    if inode.datalayout == EROFS_INODE_FLAT_INLINE && remaining > 0 {
        let tail_off = inode_offset(sb, inode.nid) + inode.inode_size + inode.xattr_size;
        let to_read = remaining as usize;
        read_at(f, tail_off, &mut buf[..to_read])?;
        sink(&buf[..to_read])?;
    }
    Ok(())
}

fn parse_dirents_block(block: &[u8]) -> io::Result<Vec<(ErofsDirent, String)>> {
    if block.len() < 12 {
        return Ok(Vec::new());
    }
    let first_nameoff = le_u16(&block[8..10]) as usize;
    if first_nameoff < 12 || first_nameoff > block.len() || first_nameoff % 12 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid EROFS dirent nameoff: {}", first_nameoff),
        ));
    }
    let count = first_nameoff / 12;
    let mut entries = Vec::with_capacity(count);
    let mut raw_dirents = Vec::with_capacity(count);
    for i in 0..count {
        let base = i * 12;
        raw_dirents.push(ErofsDirent {
            nid: le_u64(&block[base..base + 8]),
            nameoff: le_u16(&block[base + 8..base + 10]),
            file_type: block[base + 10],
        });
    }
    for i in 0..count {
        let start = raw_dirents[i].nameoff as usize;
        let end = if i + 1 < count {
            raw_dirents[i + 1].nameoff as usize
        } else {
            block.len()
        };
        if start > end || end > block.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "corrupt EROFS dirent name bounds",
            ));
        }
        let slice = &block[start..end];
        let nul_pos = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
        let name = String::from_utf8_lossy(&slice[..nul_pos]).into_owned();
        entries.push((raw_dirents[i], name));
    }
    Ok(entries)
}

fn extract_node<R: Read + Seek>(
    f: &mut R,
    sb: &ErofsSuper,
    nid: u64,
    dest: &Path,
    seen_files: &mut HashMap<u64, PathBuf>,
) -> io::Result<()> {
    let inode = parse_inode(f, sb, nid)?;
    let ftype = inode.mode & S_IFMT;

    match ftype {
        S_IFDIR => {
            fs::create_dir_all(dest)?;
            let mut dir_bytes = Vec::with_capacity(inode.size as usize);
            read_inode_data(f, sb, &inode, |chunk| {
                dir_bytes.extend_from_slice(chunk);
                Ok(())
            })?;

            let blksz = sb.blksz as usize;
            for block in dir_bytes.chunks(blksz) {
                for (dirent, name) in parse_dirents_block(block)? {
                    if name == "." || name == ".." || name.is_empty() {
                        continue;
                    }
                    let child_dest = dest.join(&name);
                    let _ = dirent.file_type;
                    extract_node(f, sb, dirent.nid, &child_dest, seen_files)?;
                }
            }
            let perm = ((inode.mode & 0o777) | 0o755) as u32;
            let _ = fs::set_permissions(dest, fs::Permissions::from_mode(perm));
        }
        S_IFREG => {
            if let Some(parent) = dest.parent() {
                fs::create_dir_all(parent)?;
            }
            if dest.exists() {
                let _ = fs::remove_file(dest);
            }
            if let Some(existing) = seen_files.get(&nid) {
                if fs::hard_link(existing, dest).is_ok() {
                    return Ok(());
                }
            }
            let mut out = OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(dest)?;
            read_inode_data(f, sb, &inode, |chunk| out.write_all(chunk))?;
            drop(out);
            let exec_bits = (inode.mode & 0o111) as u32;
            let perm = 0o644 | exec_bits | ((inode.mode & 0o700) as u32);
            let _ = fs::set_permissions(dest, fs::Permissions::from_mode(perm));
            seen_files.insert(nid, dest.to_path_buf());
        }
        S_IFLNK => {
            if let Some(parent) = dest.parent() {
                fs::create_dir_all(parent)?;
            }
            if fs::symlink_metadata(dest).is_ok() {
                let _ = fs::remove_file(dest);
            }
            let mut target_bytes = Vec::with_capacity(inode.size as usize);
            read_inode_data(f, sb, &inode, |chunk| {
                target_bytes.extend_from_slice(chunk);
                Ok(())
            })?;
            let target = String::from_utf8_lossy(&target_bytes).into_owned();
            symlink(&target, dest)?;
        }
        _ => {
            // Skip special device nodes; container creates virtual devices as needed.
        }
    }
    Ok(())
}

pub fn extract_erofs_reader<R: Read + Seek>(mut reader: R, dest_dir: &Path) -> io::Result<()> {
    let sb = parse_super(&mut reader)?;
    fs::create_dir_all(dest_dir)?;
    let mut seen_files = HashMap::new();
    extract_node(&mut reader, &sb, sb.root_nid as u64, dest_dir, &mut seen_files)
}

fn decompress_gzip_to_file(gz_path: &Path, out_path: &Path) -> io::Result<()> {
    let c_in = CString::new(gz_path.to_string_lossy().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid gz path"))?;
    let c_mode = CString::new("rb").unwrap();

    let gz = unsafe { gzopen(c_in.as_ptr(), c_mode.as_ptr()) };
    if gz.is_null() {
        return Err(io::Error::new(
            io::ErrorKind::Other,
            format!("gzopen failed for {}", gz_path.display()),
        ));
    }

    let mut out = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(out_path)?;

    let mut buf = vec![0u8; 256 * 1024];
    let res = loop {
        let n = unsafe { gzread(gz, buf.as_mut_ptr() as *mut std::os::raw::c_void, buf.len() as u32) };
        if n > 0 {
            if let Err(e) = out.write_all(&buf[..n as usize]) {
                break Err(e);
            }
        } else if n == 0 {
            break Ok(());
        } else {
            break Err(io::Error::new(io::ErrorKind::InvalidData, "gzread failed"));
        }
    };
    unsafe { gzclose(gz) };
    res
}

pub fn extract_erofs_file(image_path: &Path, dest_dir: &Path) -> io::Result<()> {
    let mut f = File::open(image_path)?;
    let mut magic = [0u8; 2];
    f.read_exact(&mut magic)?;
    drop(f);

    if magic == [0x1f, 0x8b] {
        fs::create_dir_all(dest_dir)?;
        let tmp_path = dest_dir.with_extension("tmp.erofs");
        let res = (|| -> io::Result<()> {
            decompress_gzip_to_file(image_path, &tmp_path)?;
            let erofs_f = File::open(&tmp_path)?;
            extract_erofs_reader(erofs_f, dest_dir)
        })();
        let _ = fs::remove_file(&tmp_path);
        res
    } else {
        let erofs_f = File::open(image_path)?;
        extract_erofs_reader(erofs_f, dest_dir)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn build_synthetic_erofs() -> Vec<u8> {
        let blksz = 4096usize;
        let mut img = vec![0u8; blksz * 3];
        // Superblock at 1024
        let sb = &mut img[1024..1024 + 64];
        sb[0..4].copy_from_slice(&EROFS_SUPER_MAGIC_V1.to_le_bytes());
        sb[12] = 12; // 4096 bytes
        sb[14..16].copy_from_slice(&36u16.to_le_bytes()); // root_nid = 36 (offset 36*32 = 1152)
        sb[40..44].copy_from_slice(&0u32.to_le_bytes()); // meta_blkaddr = 0

        // Root dir inode at nid 36 (offset 1152, compact 32B, FLAT_PLAIN in block 1)
        let root_off = 36 * 32;
        img[root_off..root_off + 2].copy_from_slice(&0u16.to_le_bytes()); // compact, FLAT_PLAIN
        img[root_off + 4..root_off + 6].copy_from_slice(&(S_IFDIR | 0o755).to_le_bytes());
        img[root_off + 8..root_off + 12].copy_from_slice(&(48u32).to_le_bytes());
        img[root_off + 16..root_off + 20].copy_from_slice(&1u32.to_le_bytes()); // block 1

        // File inode at nid 40 (offset 1280, compact 32B, FLAT_INLINE)
        let file_nid = 40u64;
        let file_off = (file_nid as usize) * 32;
        let file_fmt = (EROFS_INODE_FLAT_INLINE << 1) | EROFS_INODE_LAYOUT_COMPACT;
        img[file_off..file_off + 2].copy_from_slice(&file_fmt.to_le_bytes());
        img[file_off + 4..file_off + 6].copy_from_slice(&(S_IFREG | 0o755).to_le_bytes());
        let payload = b"#!/system/bin/sh\necho ok\n";
        img[file_off + 8..file_off + 12].copy_from_slice(&(payload.len() as u32).to_le_bytes());
        img[file_off + 32..file_off + 32 + payload.len()].copy_from_slice(payload);

        // Symlink inode at nid 44 (offset 1408, extended 64B, FLAT_INLINE)
        let link_nid = 44u64;
        let link_off = (link_nid as usize) * 32;
        let link_fmt = (EROFS_INODE_FLAT_INLINE << 1) | EROFS_INODE_LAYOUT_EXTENDED;
        img[link_off..link_off + 2].copy_from_slice(&link_fmt.to_le_bytes());
        img[link_off + 4..link_off + 6].copy_from_slice(&(S_IFLNK | 0o777).to_le_bytes());
        let target = b"/system/bin/init";
        img[link_off + 8..link_off + 16].copy_from_slice(&(target.len() as u64).to_le_bytes());
        img[link_off + 64..link_off + 64 + target.len()].copy_from_slice(target);

        // Directory block 1 at offset 4096: 2 entries ("hello.sh", "init")
        let d = &mut img[blksz..blksz + 48];
        // dirent 0: hello.sh at nameoff=24..32
        d[0..8].copy_from_slice(&file_nid.to_le_bytes());
        d[8..10].copy_from_slice(&24u16.to_le_bytes());
        d[10] = 1;
        // dirent 1: init at nameoff=32..36
        d[12..20].copy_from_slice(&link_nid.to_le_bytes());
        d[20..22].copy_from_slice(&32u16.to_le_bytes());
        d[22] = 7;
        d[24..32].copy_from_slice(b"hello.sh");
        d[32..36].copy_from_slice(b"init");
        img
    }

    #[test]
    fn test_extract_synthetic_erofs() {
        let img = build_synthetic_erofs();
        let out = std::env::temp_dir().join("twoyi_erofs_unit_test");
        let _ = fs::remove_dir_all(&out);
        extract_erofs_reader(Cursor::new(img), &out).expect("extract synthetic erofs");
        let data = fs::read_to_string(out.join("hello.sh")).expect("read hello.sh");
        assert_eq!(data, "#!/system/bin/sh\necho ok\n");
        let link = fs::read_link(out.join("init")).expect("read symlink");
        assert_eq!(link, PathBuf::from("/system/bin/init"));
        let _ = fs::remove_dir_all(&out);
    }
}
