//! Just enough of the PE format to read a loaded module's exports and entry
//! point from process memory. Only PE32+ (64-bit) images are understood.

use crate::Read;

/// Upper bounds that keep a corrupt or hostile header from making us read
/// gigabytes.
const MAX_EXPORTS: usize = 1 << 16;
const MAX_NAME: usize = 512;
const MAX_DIRECTORY: usize = 16 << 20;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Export {
    pub name: String,
    /// Relative to the module base.
    pub rva: u32,
}

/// The parts of the headers we use.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Headers {
    pub entry_point: u32,
    pub size_of_image: u32,
    export_rva: u32,
    export_size: u32,
    import_rva: u32,
    delay_import_rva: u32,
}

fn u16_at(b: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(off..off + 2)?.try_into().ok()?))
}

fn u32_at(b: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(off..off + 4)?.try_into().ok()?))
}

fn read_vec(read: Read, addr: u64, len: usize) -> Option<Vec<u8>> {
    let mut b = vec![0; len];
    (read(addr, &mut b) == len).then_some(b)
}

/// Reads the DOS and NT headers of the image at `base`.
pub fn headers(read: Read, base: u64) -> Option<Headers> {
    let dos = read_vec(read, base, 0x40)?;
    if &dos[..2] != b"MZ" {
        return None;
    }
    let nt = u32_at(&dos, 0x3C)? as u64;
    if nt > 0x1000 {
        return None;
    }
    // Signature (4) + file header (20) + PE32+ optional header up to the end
    // of the delay-import directory entry (224).
    let h = read_vec(read, base + nt, 4 + 20 + 224)?;
    if &h[..4] != b"PE\0\0" {
        return None;
    }
    let opt = &h[24..];
    if u16_at(opt, 0)? != 0x20B {
        return None;
    }
    // The data directories start at 112, eight bytes each; only the ones the
    // header says it has count.
    let dirs = u32_at(opt, 108)?;
    let dir = |i: u32| if dirs > i { u32_at(opt, 112 + 8 * i as usize) } else { Some(0) };
    let has_exports = dirs >= 1;
    Some(Headers {
        entry_point: u32_at(opt, 16)?,
        size_of_image: u32_at(opt, 56)?,
        export_rva: dir(0)?,
        export_size: if has_exports { u32_at(opt, 116)? } else { 0 },
        import_rva: dir(1)?,
        delay_import_rva: dir(13)?,
    })
}

/// The named exports of the image at `base`, sorted by RVA. Forwarded exports
/// (which point to another module) are left out.
pub fn exports(read: Read, base: u64) -> Vec<Export> {
    headers(read, base).and_then(|h| exports_of(read, base, &h)).unwrap_or_default()
}

fn exports_of(read: Read, base: u64, h: &Headers) -> Option<Vec<Export>> {
    if h.export_rva == 0 || h.export_size < 40 || h.export_size as usize > MAX_DIRECTORY {
        return None;
    }
    // The directory, its tables and the names normally all lie inside the
    // export data, so one read gets everything; anything outside is read on its own.
    let data = read_vec(read, base + h.export_rva as u64, h.export_size as usize)?;
    let local = |rva: u32, len: usize| -> Option<Vec<u8>> {
        let off = rva.checked_sub(h.export_rva)? as usize;
        data.get(off..off.checked_add(len)?).map(<[u8]>::to_vec)
    };
    let get = |rva: u32, len: usize| local(rva, len).or_else(|| read_vec(read, base + rva as u64, len));

    let functions = (u32_at(&data, 20)? as usize).min(MAX_EXPORTS);
    let names = (u32_at(&data, 24)? as usize).min(MAX_EXPORTS);
    let function_table = get(u32_at(&data, 28)?, functions * 4)?;
    let name_table = get(u32_at(&data, 32)?, names * 4)?;
    let ordinal_table = get(u32_at(&data, 36)?, names * 2)?;

    let forwarded = |rva: u32| rva >= h.export_rva && rva < h.export_rva + h.export_size;
    let mut out = Vec::with_capacity(names);
    for i in 0..names {
        let ordinal = u16_at(&ordinal_table, i * 2)? as usize;
        let Some(rva) = u32_at(&function_table, ordinal * 4) else { continue };
        if rva == 0 || forwarded(rva) {
            continue;
        }
        let name_rva = u32_at(&name_table, i * 4)?;
        let Some(name) = read_name(read, base, name_rva, &data, h.export_rva) else { continue };
        out.push(Export { name, rva });
    }
    out.sort_by_key(|e| e.rva);
    Some(out)
}

/// Most import descriptors and slots per descriptor that [`import_slots`]
/// follows, against corrupt tables.
const MAX_DESCRIPTORS: usize = 1024;
const MAX_SLOTS: usize = 1 << 14;

/// The addresses of the import address table slots of the image at `base`:
/// the pointers the loader filled in with the imported functions, which the
/// image calls through. Covers the normal imports and the delay-loaded ones
/// (whose slots hold the real function only once it was first called).
pub fn import_slots(read: Read, base: u64) -> Vec<u64> {
    let Some(h) = headers(read, base) else { return Vec::new() };
    let mut out = Vec::new();
    // Normal imports: 20-byte descriptors, FirstThunk at 16, ending in a zero one.
    // Delay imports: 32-byte descriptors, the address table at 12.
    for (rva, size, iat) in [(h.import_rva, 20, 16), (h.delay_import_rva, 32, 12)] {
        if rva == 0 {
            continue;
        }
        for i in 0..MAX_DESCRIPTORS {
            let Some(d) = read_vec(read, base + rva as u64 + (i * size) as u64, size) else { break };
            if d.iter().all(|&b| b == 0) {
                break;
            }
            let Some(first) = u32_at(&d, iat).filter(|&r| r != 0) else { continue };
            let table = base + first as u64;
            // Read the table in pages until its zero terminator.
            let mut n = 0;
            'table: while n < MAX_SLOTS {
                let mut chunk = [0u8; 64 * 8];
                let got = read(table + n as u64 * 8, &mut chunk) / 8 * 8;
                if got == 0 {
                    break;
                }
                for word in chunk[..got].chunks_exact(8) {
                    if word.iter().all(|&b| b == 0) {
                        break 'table;
                    }
                    out.push(table + n as u64 * 8);
                    n += 1;
                }
            }
        }
    }
    out
}

/// A NUL-terminated name, from the export data if it's in there.
fn read_name(read: Read, base: u64, rva: u32, data: &[u8], data_rva: u32) -> Option<String> {
    let inside = rva.checked_sub(data_rva).map(|off| off as usize).filter(|&off| off < data.len());
    let owned;
    let bytes = match inside {
        Some(off) => &data[off..data.len().min(off + MAX_NAME)],
        None => {
            let mut b = vec![0; MAX_NAME];
            let n = read(base + rva as u64, &mut b);
            b.truncate(n);
            owned = b;
            &owned
        }
    };
    let end = bytes.iter().position(|&c| c == 0)?;
    String::from_utf8(bytes[..end].to_vec()).ok().filter(|s| !s.is_empty())
}
