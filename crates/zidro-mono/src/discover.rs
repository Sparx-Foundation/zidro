//! Works out where Mono keeps things, by checking candidate offsets
//! against what must hold there.

use std::collections::HashMap;

use zidro_core::Module;

use crate::mem::{Mem, is_name};
use crate::{Assembly, Error};

// These have been the same in every Mono version Unity used.
/// `MonoClassField`: type, name, parent class, offset.
pub const FIELD_TYPE: u64 = 0;
pub const FIELD_NAME: u64 = 8;
pub const FIELD_PARENT: u64 = 16;
pub const FIELD_OFFSET: u64 = 24;
pub const FIELD_SIZE: u64 = 32;
/// `MonoMethod`: flags and token, then the class.
pub const METHOD_CLASS: u64 = 8;
/// `MonoVTable`: class, GC descriptor, domain.
pub const VTABLE_DOMAIN: u64 = 16;

/// Offsets into Mono's structures, as found in this process.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Layout {
    /// `MonoDomain.domain_assemblies`: a `GSList` of assemblies.
    pub domain_assemblies: u64,
    /// `MonoAssembly.aname.name`
    pub assembly_name: u64,
    pub assembly_image: u64,
    /// `MonoImage.class_cache`: a `MonoInternalHashTable` of classes.
    pub image_class_cache: u64,
    /// `MonoClass.image`; the name, namespace, parent and so on are next to it.
    pub class_image: u64,
    /// `MonoClassDef.next_class_cache`: the chain in the class cache.
    pub class_next: u64,
    pub class_instance_size: Option<u64>,
    pub class_fields: Option<u64>,
    pub class_methods: Option<u64>,
    pub method_name: Option<u64>,
    pub class_runtime_info: Option<u64>,
    /// Bytes of `MonoVTable` before its method slots.
    pub vtable_slots: Option<u64>,
    /// `MonoImage.heap_strings.data`: the metadata's string heap.
    pub image_strings: Option<u64>,
    /// `MonoImage.tables`: one `MonoTableInfo` (base, rows and row size, column sizes) per metadata table.
    pub image_tables: Option<u64>,
}

impl Layout {
    pub fn class_parent(&self) -> u64 {
        self.class_image - 16
    }
    pub fn class_nested_in(&self) -> u64 {
        self.class_image - 8
    }
    pub fn class_name(&self) -> u64 {
        self.class_image + 8
    }
    pub fn class_namespace(&self) -> u64 {
        self.class_image + 16
    }
    /// After the namespace comes the type token (4 bytes), then the vtable size.
    pub fn class_vtable_size(&self) -> u64 {
        self.class_image + 28
    }
}

/// As many 8-byte words at `addr` as are readable, up to `count`.
fn words(mem: &Mem, addr: u64, count: usize) -> Vec<u64> {
    let mut b = vec![0u8; count * 8];
    let n = mem.handle.read(addr, &mut b).unwrap_or(0);
    b[..n - n % 8].chunks_exact(8).map(|c| u64::from_le_bytes(c.try_into().expect("8 bytes"))).collect()
}

/// The offset in `a` of a pointer to an image that points back to `a`.
fn assembly_image(mem: &Mem, a: u64) -> Option<u64> {
    words(mem, a, 32)
        .into_iter()
        .enumerate()
        .find_map(|(i, img)| (mem.is_ptr(img) && words(mem, img, 256).contains(&a)).then_some(i as u64 * 8))
}

/// The offset in `a` of the assembly's name (its base directory, a path, comes first).
fn assembly_name(mem: &Mem, a: u64) -> Option<u64> {
    (8..0x40).step_by(8).find(|&o| mem.cstr_at(a + o).is_some_and(|s| is_name(&s)))
}

pub fn assemblies(mem: &Mem, l: &Layout, domain: u64) -> Vec<Assembly> {
    let mut out = Vec::new();
    let mut node = mem.ptr(domain + l.domain_assemblies);
    while let Some(n) = node.filter(|_| out.len() < 4096) {
        if let Some(a) = mem.ptr(n)
            && let Some(image) = mem.ptr(a + l.assembly_image)
            && let Some(name) = mem.cstr_at(a + l.assembly_name)
        {
            out.push(Assembly { addr: a, image, name });
        }
        node = mem.ptr(n + 8);
    }
    out
}

/// The classes in an image's class cache.
pub fn class_cache(mem: &Mem, l: &Layout, image: u64) -> Vec<u64> {
    let t = image + l.image_class_cache;
    let (Some(size), Some(table)) = (mem.u32(t + 24), mem.ptr(t + 32)) else { return Vec::new() };
    let mut out = Vec::new();
    for head in words(mem, table, size.min(1 << 22) as usize) {
        let mut k = Some(head).filter(|&k| mem.is_ptr(k));
        while let Some(c) = k.filter(|_| out.len() < 1 << 20) {
            out.push(c);
            k = mem.ptr(c + l.class_next);
        }
    }
    out
}

/// The offset that most of `items` agree on.
fn vote(items: impl IntoIterator<Item = Option<u64>>) -> Option<u64> {
    let mut count: HashMap<u64, usize> = HashMap::new();
    for o in items.into_iter().flatten() {
        *count.entry(o).or_default() += 1;
    }
    count.into_iter().max_by_key(|&(o, n)| (n, std::cmp::Reverse(o))).map(|(o, _)| o)
}

pub fn layout(mem: &Mem, domain: u64, module: Option<&Module>) -> Result<(Layout, Vec<Assembly>), Error> {
    let mut l = Layout::default();

    // The assembly list: a GSList whose entries have images that point back.
    let found = (0..0x400).step_by(8).find_map(|o| {
        let list = mem.ptr(domain + o)?;
        let a = mem.ptr(list)?;
        let image = assembly_image(mem, a)?;
        let name = assembly_name(mem, a)?;
        let l = Layout { domain_assemblies: o, assembly_image: image, assembly_name: name, ..Layout::default() };
        let list = assemblies(mem, &l, domain);
        (list.len() >= 2).then_some((l, list))
    });
    let (base, list) = found.ok_or(Error::Layout("assembly list"))?;
    l.domain_assemblies = base.domain_assemblies;
    l.assembly_image = base.assembly_image;
    l.assembly_name = base.assembly_name;

    let corlib = list
        .iter()
        .find(|a| a.name == "mscorlib" || a.name == "System.Private.CoreLib")
        .ok_or(Error::Layout("core library"))?
        .image;

    // The class cache: hash, key and next functions in Mono's code, then
    // size, entry count and table.
    let in_code = |v: u64| module.map_or(mem.readable(v), |m| m.contains(v));
    let w = words(mem, corlib, 0x200);
    let cache = (0..w.len().saturating_sub(5)).find(|&i| {
        let (size, num) = (w[i + 3] as u32, (w[i + 3] >> 32) as u32);
        in_code(w[i])
            && in_code(w[i + 1])
            && in_code(w[i + 2])
            && (1..1 << 24).contains(&size)
            && (1..=size.saturating_mul(8)).contains(&num)
            && mem.is_ptr(w[i + 4])
    });
    let cache = cache.ok_or(Error::Layout("class cache"))? as u64 * 8;
    l.image_class_cache = cache;
    let size = mem.u32(corlib + cache + 24).unwrap_or(0);
    let entries = mem.u32(corlib + cache + 28).unwrap_or(0) as usize;
    let buckets = mem.ptr(corlib + cache + 32).ok_or(Error::Layout("class cache"))?;
    let heads: Vec<u64> = words(mem, buckets, size as usize).into_iter().filter(|&k| mem.is_ptr(k)).collect();

    // In a class: the image, then its name and namespace.
    l.class_image = vote(heads.iter().take(64).map(|&k| {
        (16..0x80).step_by(8).find(|&o| {
            mem.u64(k + o) == Some(corlib)
                && mem.cstr_at(k + o + 8).is_some_and(|s| is_name(&s))
                && mem.u64(k + o + 16).and_then(|p| mem.text(p)).is_some()
        })
    }))
    .ok_or(Error::Layout("class names"))?;

    // The chain through the cache: the offset with which all entries are found.
    l.class_next = (l.class_image + 32..0x300)
        .step_by(8)
        .find(|&o| {
            let mut n = 0;
            for &h in &heads {
                let mut k = Some(h);
                while let Some(c) = k {
                    if mem.u64(c + l.class_image) != Some(corlib) || n > entries {
                        return false;
                    }
                    n += 1;
                    k = mem.u64(c + o).filter(|&v| v != 0);
                }
            }
            n == entries
        })
        .ok_or(Error::Layout("class cache chain"))?;

    let classes = class_cache(mem, &l, corlib);
    let (name_at, namespace_at, ci) = (l.class_name(), l.class_namespace(), l.class_image);
    let named = |ns: &str, name: &str| {
        classes.iter().copied().find(|&k| {
            mem.cstr_at(k + name_at).as_deref() == Some(name) && mem.cstr_at(k + namespace_at).as_deref() == Some(ns)
        })
    };

    // An object is a header of two pointers; boxed ints add their size.
    if let (Some(obj), Some(i32_), Some(i64_)) =
        (named("System", "Object"), named("System", "Int32"), named("System", "Int64"))
    {
        l.class_instance_size = (16..ci)
            .step_by(4)
            .find(|&o| mem.i32(obj + o) == Some(16) && mem.i32(i32_ + o) == Some(20) && mem.i32(i64_ + o) == Some(24));
    }

    let sample: Vec<u64> = classes.iter().copied().take(2000).collect();
    let range = || (ci + 32..0x200).step_by(8);
    // Fields: an array whose entries name their class.
    l.class_fields = vote(sample.iter().map(|&k| {
        range().find(|&o| {
            mem.ptr(k + o).is_some_and(|f| {
                mem.u64(f + FIELD_PARENT) == Some(k) && mem.cstr_at(f + FIELD_NAME).is_some_and(|s| is_name(&s))
            })
        })
    }));
    // Methods: an array of pointers to methods that name their class.
    l.class_methods = vote(sample.iter().map(|&k| {
        range().find(|&o| {
            // `this_arg` points to the class itself, whose cast class is itself too.
            mem.ptr(k + o)
                .filter(|&p| p != k)
                .and_then(|p| mem.ptr(p))
                .is_some_and(|m| m != k && mem.u64(m + METHOD_CLASS) == Some(k))
        })
    }));
    if let Some(mo) = l.class_methods {
        l.method_name = vote(
            sample
                .iter()
                .filter_map(|&k| mem.ptr(k + mo).and_then(|p| mem.ptr(p)))
                .map(|m| (16..0x40).step_by(8).find(|&o| mem.cstr_at(m + o).is_some_and(|s| is_name(&s)))),
        );
    }
    // Runtime info: a count, then one vtable per domain.
    let vtable_in = |k: u64, o: u64| -> Option<u64> {
        let info = mem.ptr(k + o)?;
        let max = mem.u16(info)? as u64;
        if max > 64 {
            return None;
        }
        (0..=max)
            .filter_map(|i| mem.ptr(info + 8 + i * 8))
            .find(|&v| mem.u64(v) == Some(k) && mem.u64(v + VTABLE_DOMAIN) == Some(domain))
    };
    l.class_runtime_info = vote(sample.iter().map(|&k| range().find(|&o| vtable_in(k, o).is_some())));

    // Static data sits after the vtable's method slots: find the slot
    // holding String's, where String.Empty is an empty string.
    if let (Some(ri), Some(string)) = (l.class_runtime_info, named("System", "String")) {
        l.vtable_slots = static_slots(mem, &l, string, vtable_in(string, ri));
    }
    // Metadata: the heaps as (data, size) pairs, strings, user strings and
    // blobs first, each starting with an empty entry.
    let w = words(mem, corlib, 0x200);
    let heap = |i: usize| w.get(i).is_some_and(|&d| mem.readable(d) && mem.u8(d) == Some(0));
    l.image_strings = (0..w.len().saturating_sub(4))
        .find(|&i| heap(i) && heap(i + 2) && heap(i + 4) && mem.cstr(w[i] + 1).is_some_and(|s| is_name(&s)))
        .map(|i| i as u64 * 8);
    if let Some(strings) = l.image_strings {
        // The tables follow: Module has one row, TypeDef and MethodDef many.
        l.image_tables = (strings + 16..strings + 0x400).step_by(8).find(|&o| {
            let t = corlib + o;
            table(mem, t, 0).is_some_and(|m| m.rows == 1)
                && table(mem, t, 2).is_some_and(|m| m.rows > 100)
                && table(mem, t, 6).is_some_and(|m| m.rows > 1000)
        });
    }
    Ok((l, list))
}

/// One metadata table of an image.
#[derive(Clone, Copy, Debug)]
pub struct Table {
    pub base: u64,
    pub rows: u32,
    pub row_size: u32,
    /// Two bits per column: its size minus one.
    pub sizes: u32,
}

impl Table {
    /// Offset and size of column `col` in a row.
    pub fn column(&self, col: u32) -> (u64, u32) {
        let size = |c: u32| ((self.sizes >> (c * 2)) & 3) + 1;
        ((0..col).map(|c| size(c) as u64).sum(), size(col))
    }

    pub fn read(&self, mem: &Mem, row: u32, col: u32) -> Option<u32> {
        let (off, size) = self.column(col);
        let at = self.base + (row as u64 - 1) * self.row_size as u64 + off;
        match size {
            1 => mem.u8(at).map(u32::from),
            2 => mem.u16(at).map(u32::from),
            _ => mem.u32(at),
        }
    }
}

/// Table `index` of the tables at `at` (`MonoImage.tables`).
pub fn table(mem: &Mem, at: u64, index: u64) -> Option<Table> {
    let e = at + index * 16;
    let base = mem.u64(e)?;
    let packed = mem.u32(e + 8)?;
    let sizes = mem.u32(e + 12)?;
    let (rows, row_size) = (packed & 0xff_ffff, packed >> 24);
    (mem.readable(base) && row_size > 0).then_some(Table { base, rows, row_size, sizes })
}

fn static_slots(mem: &Mem, l: &Layout, string: u64, vtable: Option<u64>) -> Option<u64> {
    let vt = vtable?;
    let fields = mem.ptr(string + l.class_fields?)?;
    let empty = (0..64u64)
        .map(|i| fields + i * FIELD_SIZE)
        .take_while(|&f| mem.u64(f + FIELD_PARENT) == Some(string))
        .find(|&f| mem.cstr_at(f + FIELD_NAME).as_deref() == Some("Empty"))?;
    let offset = mem.i32(empty + FIELD_OFFSET)? as u64;
    let slots = mem.i32(string + l.class_vtable_size())? as u64;
    (4..1024u64).find_map(|j| {
        let data = mem.ptr(vt + j * 8)?;
        let s = mem.ptr(data + offset)?;
        let header = (j * 8).checked_sub(slots * 8)?;
        (mem.u64(s) == Some(vt) && mem.i32(s + 16) == Some(0) && (32..=160).contains(&header)).then_some(header)
    })
}
