//! Reads the Mono runtime of a process from outside, without injecting
//! anything: the loaded assemblies, their classes, the fields and methods of
//! a class, and where its static fields live.
//!
//! Mono's structures change between versions (and Unity ships its own
//! fork), so no layout is hard-coded. [`Mono::attach`] finds each offset
//! by looking for what must be there: an assembly whose image points back
//! to it, a class that names its image followed by two strings, a field
//! that names its class. Classes of the core library calibrate the rest
//! (`System.Object` is 16 bytes, `String.Empty` is an empty string).
//!
//! Games built with IL2CPP have no Mono runtime; [`Error::Il2Cpp`] says so.

mod discover;
mod mem;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use zidro_core::{Module, ProcessHandle};
use zidro_disasm::Symbols;

pub use discover::Layout;
use mem::Mem;

#[derive(Debug, thiserror::Error, Clone, PartialEq, Eq)]
pub enum Error {
    #[error("no Mono runtime found in the process")]
    NoMono,
    #[error("the game uses IL2CPP, which has no Mono runtime")]
    Il2Cpp,
    #[error("Mono hasn't created its root domain yet")]
    NoDomain,
    #[error("couldn't work out Mono's layout: {0}")]
    Layout(&'static str),
}

/// A loaded assembly and its image.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Assembly {
    pub addr: u64,
    pub image: u64,
    pub name: String,
}

/// A class as listed: where it is and what it's called.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClassRef {
    pub addr: u64,
    pub namespace: String,
    /// With the classes it is nested in: `Outer/Inner`.
    pub name: String,
}

impl ClassRef {
    pub fn full_name(&self) -> String {
        if self.namespace.is_empty() { self.name.clone() } else { format!("{}.{}", self.namespace, self.name) }
    }
}

/// What a field holds, from Mono's type codes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Bool,
    Char,
    I8,
    U8,
    I16,
    U16,
    I32,
    U32,
    I64,
    U64,
    F32,
    F64,
    /// `IntPtr`, `UIntPtr`, pointers.
    Pointer,
    String,
    /// A reference to an object or array.
    Object,
    /// A struct stored inline.
    ValueType,
    Other,
}

impl Kind {
    fn from_code(code: u8) -> Kind {
        match code {
            0x02 => Kind::Bool,
            0x03 => Kind::Char,
            0x04 => Kind::I8,
            0x05 => Kind::U8,
            0x06 => Kind::I16,
            0x07 => Kind::U16,
            0x08 => Kind::I32,
            0x09 => Kind::U32,
            0x0a => Kind::I64,
            0x0b => Kind::U64,
            0x0c => Kind::F32,
            0x0d => Kind::F64,
            0x0e => Kind::String,
            0x0f | 0x18 | 0x19 | 0x1b => Kind::Pointer,
            0x11 => Kind::ValueType,
            0x12 | 0x14 | 0x15 | 0x1c | 0x1d | 0x13 | 0x1e => Kind::Object,
            _ => Kind::Other,
        }
    }

    /// Bytes the value takes in an object, if known.
    pub fn size(self) -> Option<usize> {
        Some(match self {
            Kind::Bool | Kind::I8 | Kind::U8 => 1,
            Kind::Char | Kind::I16 | Kind::U16 => 2,
            Kind::I32 | Kind::U32 | Kind::F32 => 4,
            Kind::I64 | Kind::U64 | Kind::F64 | Kind::Pointer | Kind::String | Kind::Object => 8,
            Kind::ValueType | Kind::Other => return None,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Field {
    pub name: String,
    /// From the start of the object (header included) for instance fields,
    /// from the start of the class's static data for static ones.
    pub offset: i32,
    pub kind: Kind,
    /// The C# type: `int`, `string`, `Demo.Weapon`, `float[]` …
    pub type_name: String,
    pub is_static: bool,
    /// A `const`: it has no storage.
    pub is_const: bool,
    /// The class that declares it, for inherited fields.
    pub declared_in: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Method {
    /// The `MonoMethod`, if the runtime has set the class's methods up.
    pub addr: Option<u64>,
    pub name: String,
    pub token: u32,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Class {
    pub addr: u64,
    pub namespace: String,
    pub name: String,
    pub parent: Option<ClassRef>,
    /// Bytes of an instance, header included.
    pub instance_size: Option<i32>,
    /// Instance fields of the class and its parents, then its static fields.
    pub fields: Vec<Field>,
    pub methods: Vec<Method>,
    /// The class's vtable in the domain: the first 8 bytes of every instance.
    pub vtable: Option<u64>,
    /// Where the static fields are, once the class is initialized.
    pub static_data: Option<u64>,
}

impl Class {
    pub fn full_name(&self) -> String {
        if self.namespace.is_empty() { self.name.clone() } else { format!("{}.{}", self.namespace, self.name) }
    }
}

/// The Mono runtime of an attached process.
pub struct Mono {
    mem: Mem,
    pub layout: Layout,
    pub domain: u64,
    /// The module Mono is in.
    pub module: String,
    assemblies: Vec<Assembly>,
}

/// Names of the runtime's own modules in IL2CPP games.
const IL2CPP_MODULES: [&str; 3] = ["gameassembly.dll", "libil2cpp.so", "unityframework"];

impl Mono {
    /// Finds Mono in the process and works out its layout.
    pub fn attach(handle: Arc<dyn ProcessHandle>, modules: &[Module], symbols: &Symbols) -> Result<Mono, Error> {
        let Some(getter) = symbols.iter().find(|s| s.name == "mono_get_root_domain") else {
            let il2cpp = modules.iter().any(|m| IL2CPP_MODULES.iter().any(|n| m.name.to_lowercase().starts_with(n)));
            return Err(if il2cpp { Error::Il2Cpp } else { Error::NoMono });
        };
        let module = symbols.modules.get(getter.module).cloned().unwrap_or_default();
        let mono_module = modules.get(getter.module).cloned();
        let mem = Mem::new(handle);
        let domain = root_domain(&mem, getter.addr).ok_or(Error::NoDomain)?;
        let (layout, assemblies) = discover::layout(&mem, domain, mono_module.as_ref())?;
        Ok(Mono { mem, layout, domain, module, assemblies })
    }

    pub fn assemblies(&self) -> &[Assembly] {
        &self.assemblies
    }

    /// Re-reads the memory map and the assemblies; Unity loads more as scenes need them.
    pub fn refresh(&mut self) {
        self.mem.refresh();
        self.assemblies = discover::assemblies(&self.mem, &self.layout, self.domain);
    }

    /// The classes of an image that the runtime has loaded, sorted by name.
    pub fn classes(&self, image: u64) -> Vec<ClassRef> {
        let mut list: Vec<ClassRef> = discover::class_cache(&self.mem, &self.layout, image)
            .into_iter()
            .filter_map(|k| self.class_ref(k))
            .collect();
        list.sort_by(|a, b| (&a.namespace, &a.name).cmp(&(&b.namespace, &b.name)));
        list
    }

    /// The class `Namespace.Name` (or `Outer/Inner`) in any assembly.
    pub fn find_class(&self, full_name: &str) -> Option<ClassRef> {
        self.assemblies.iter().flat_map(|a| self.classes(a.image)).find(|c| c.full_name() == full_name)
    }

    pub fn class_ref(&self, k: u64) -> Option<ClassRef> {
        let l = &self.layout;
        let mut name = self.mem.cstr_at(k + l.class_name())?;
        let mut namespace = self.mem.u64(k + l.class_namespace()).and_then(|p| self.mem.text(p))?;
        // Nested classes take the namespace of the outermost one.
        let mut outer = self.mem.ptr(k + l.class_nested_in());
        let mut depth = 0;
        while let Some(o) = outer.filter(|_| depth < 8) {
            let Some(n) = self.mem.cstr_at(o + l.class_name()) else { break };
            name = format!("{n}/{name}");
            namespace = self.mem.u64(o + l.class_namespace()).and_then(|p| self.mem.text(p)).unwrap_or_default();
            outer = self.mem.ptr(o + l.class_nested_in());
            depth += 1;
        }
        Some(ClassRef { addr: k, namespace, name })
    }

    /// Everything about a class: fields (with inherited ones), methods,
    /// vtable and static data.
    pub fn class(&self, k: u64) -> Option<Class> {
        let me = self.class_ref(k)?;
        let l = &self.layout;
        let parent = self.mem.ptr(k + l.class_parent()).and_then(|p| self.class_ref(p));
        let mut fields = Vec::new();
        // Parents first, so fields come in the order they are in memory.
        let mut chain = vec![k];
        let mut p = parent.as_ref().map(|p| p.addr);
        while let Some(a) = p.filter(|_| chain.len() < 32) {
            chain.push(a);
            p = self.mem.ptr(a + l.class_parent());
        }
        for &c in chain.iter().rev() {
            let owner = self.class_ref(c).map(|r| r.full_name()).unwrap_or_default();
            fields.extend(self.fields(c).into_iter().filter(|f| c == k || !f.is_static).map(|mut f| {
                f.declared_in = owner.clone();
                f
            }));
        }
        fields.sort_by_key(|f| (f.is_static || f.is_const, f.is_const, f.offset));
        let vtable = self.vtable(k);
        let static_data = vtable.and_then(|v| self.static_data(k, v));
        Some(Class {
            addr: k,
            namespace: me.namespace,
            name: me.name,
            parent,
            instance_size: l.class_instance_size.and_then(|o| self.mem.i32(k + o)),
            fields,
            methods: self.methods(k),
            vtable,
            static_data,
        })
    }

    /// The fields a class declares itself.
    fn fields(&self, k: u64) -> Vec<Field> {
        let l = &self.layout;
        let Some(off) = l.class_fields else { return Vec::new() };
        let Some(mut f) = self.mem.ptr(k + off) else { return Vec::new() };
        let mut out = Vec::new();
        while out.len() < 4096 && self.mem.u64(f + discover::FIELD_PARENT) == Some(k) {
            let Some(name) = self.mem.cstr_at(f + discover::FIELD_NAME) else { break };
            let ty = self.mem.u64(f + discover::FIELD_TYPE).unwrap_or(0);
            let attrs = self.mem.u16(ty + 8).unwrap_or(0);
            let code = self.mem.u8(ty + 10).unwrap_or(0);
            out.push(Field {
                name,
                offset: self.mem.i32(f + discover::FIELD_OFFSET).unwrap_or(0),
                kind: Kind::from_code(code),
                type_name: self.type_name(ty, 0),
                // FIELD_ATTRIBUTE_STATIC, FIELD_ATTRIBUTE_LITERAL
                is_static: attrs & 0x10 != 0,
                is_const: attrs & 0x40 != 0,
                declared_in: String::new(),
            });
            f += discover::FIELD_SIZE;
        }
        out
    }

    /// The C# name of a `MonoType`.
    fn type_name(&self, ty: u64, depth: usize) -> String {
        let code = self.mem.u8(ty + 10).unwrap_or(0);
        let data = self.mem.u64(ty).unwrap_or(0);
        let class_name = |k: u64| self.class_ref(k).map(|c| c.full_name()).unwrap_or_else(|| "?".into());
        match code {
            0x01 => "void".into(),
            0x02 => "bool".into(),
            0x03 => "char".into(),
            0x04 => "sbyte".into(),
            0x05 => "byte".into(),
            0x06 => "short".into(),
            0x07 => "ushort".into(),
            0x08 => "int".into(),
            0x09 => "uint".into(),
            0x0a => "long".into(),
            0x0b => "ulong".into(),
            0x0c => "float".into(),
            0x0d => "double".into(),
            0x0e => "string".into(),
            0x18 => "IntPtr".into(),
            0x19 => "UIntPtr".into(),
            0x1c => "object".into(),
            0x0f => "pointer".into(),
            0x11 | 0x12 => class_name(data),
            // SZARRAY: the element class.
            0x1d => format!("{}[]", class_name(data)),
            // ARRAY: MonoArrayType starts with the element class.
            0x14 => format!("{}[,]", self.mem.ptr(data).map(class_name).unwrap_or_else(|| "?".into())),
            // GENERICINST: MonoGenericClass starts with the generic class.
            0x15 if depth < 4 => {
                self.mem.ptr(data).and_then(|g| self.class_ref(g)).map(|c| c.full_name()).unwrap_or_else(|| "?".into())
            }
            0x13 | 0x1e => "T".into(),
            _ => format!("type 0x{code:02x}"),
        }
    }

    /// The methods the runtime set up, else those the metadata lists.
    fn methods(&self, k: u64) -> Vec<Method> {
        self.loaded_methods(k).filter(|m| !m.is_empty()).or_else(|| self.metadata_methods(k)).unwrap_or_default()
    }

    /// Names of the class's methods from the image's metadata: the TypeDef
    /// row's method list, up to the next row's.
    fn metadata_methods(&self, k: u64) -> Option<Vec<Method>> {
        let l = &self.layout;
        let image = self.mem.ptr(k + l.class_image)?;
        let strings = self.mem.ptr(image + l.image_strings?)?;
        let tables = image + l.image_tables?;
        let (types, methods) = (discover::table(&self.mem, tables, 2)?, discover::table(&self.mem, tables, 6)?);
        let token = self.mem.u32(k + l.class_image + 24)?;
        if token >> 24 != 2 {
            return None;
        }
        let row = token & 0xff_ffff;
        if row == 0 || row > types.rows {
            return None;
        }
        // TypeDef: flags, name, namespace, extends, field list, method list.
        let first = types.read(&self.mem, row, 5)?;
        let end = if row < types.rows { types.read(&self.mem, row + 1, 5)? } else { methods.rows + 1 };
        // MethodDef: RVA, impl flags, flags, name, …
        Some(
            (first..end.min(first + 8192))
                .filter(|&r| r >= 1 && r <= methods.rows)
                .filter_map(|r| {
                    let name = self.mem.cstr(strings + methods.read(&self.mem, r, 3)? as u64)?;
                    Some(Method { addr: None, name, token: 0x0600_0000 | r })
                })
                .collect(),
        )
    }

    fn loaded_methods(&self, k: u64) -> Option<Vec<Method>> {
        let l = &self.layout;
        let list = self.mem.ptr(k + l.class_methods?)?;
        let name_off = l.method_name?;
        let mut out = Vec::new();
        for i in 0..8192u64 {
            let Some(m) = self.mem.ptr(list + i * 8) else { break };
            if self.mem.u64(m + discover::METHOD_CLASS) != Some(k) {
                break;
            }
            let Some(name) = self.mem.cstr_at(m + name_off) else { break };
            out.push(Method { addr: Some(m), name, token: self.mem.u32(m + 4).unwrap_or(0) });
        }
        Some(out)
    }

    /// The class's vtable in our domain, once the runtime made one.
    pub fn vtable(&self, k: u64) -> Option<u64> {
        let info = self.mem.ptr(k + self.layout.class_runtime_info?)?;
        let max = self.mem.u16(info)?.min(256) as u64;
        (0..=max)
            .filter_map(|i| self.mem.ptr(info + 8 + i * 8))
            .find(|&v| self.mem.u64(v) == Some(k) && self.mem.u64(v + discover::VTABLE_DOMAIN) == Some(self.domain))
    }

    fn static_data(&self, k: u64, vtable: u64) -> Option<u64> {
        let header = self.layout.vtable_slots?;
        let size = self.mem.i32(k + self.layout.class_vtable_size())?;
        if !(0..100_000).contains(&size) {
            return None;
        }
        self.mem.ptr(vtable + header + size as u64 * 8)
    }

    /// The text of a `System.String` object.
    pub fn read_string(&self, obj: u64) -> Option<String> {
        let len = self.mem.i32(obj + 16)?;
        if !(0..=1 << 20).contains(&len) {
            return None;
        }
        let mut b = vec![0u8; len as usize * 2];
        self.mem.handle.read_exact(obj + 20, &mut b).ok()?;
        let units: Vec<u16> = b.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
        Some(String::from_utf16_lossy(&units))
    }

    /// The class of an object, from its vtable.
    pub fn class_of(&self, obj: u64) -> Option<ClassRef> {
        let vt = self.mem.ptr(obj)?;
        let k = self.mem.ptr(vt)?;
        (self.vtable(k) == Some(vt)).then_some(())?;
        self.class_ref(k)
    }

    /// Objects of `class`: places in writable memory that start with its
    /// vtable and whose reference fields hold objects (or null). Stops at
    /// `limit` or when `cancel` is set.
    pub fn instances(&self, class: &Class, limit: usize, cancel: &AtomicBool) -> Vec<u64> {
        let Some(vtable) = class.vtable else { return Vec::new() };
        let refs: Vec<u64> = class
            .fields
            .iter()
            .filter(|f| !f.is_static && !f.is_const && matches!(f.kind, Kind::String | Kind::Object) && f.offset >= 16)
            .map(|f| f.offset as u64)
            .collect();
        let is_object = |obj: u64| {
            refs.iter().all(|&o| match self.mem.u64(obj + o) {
                Some(0) => true,
                // An object's vtable belongs to the domain.
                Some(v) => {
                    self.mem.ptr(v).and_then(|vt| self.mem.u64(vt + discover::VTABLE_DOMAIN)) == Some(self.domain)
                }
                None => false,
            })
        };
        let needle = vtable.to_le_bytes();
        let mut out = Vec::new();
        let regions = self.mem.handle.regions().unwrap_or_default();
        let mut buf = vec![0u8; 1 << 20];
        for r in regions.iter().filter(|r| r.protection.read && r.protection.write && !r.protection.execute) {
            let mut at = r.base;
            while at < r.end() {
                if cancel.load(Ordering::Relaxed) || out.len() >= limit {
                    return out;
                }
                let n = ((r.end() - at) as usize).min(buf.len());
                let got = self.mem.handle.read(at, &mut buf[..n]).unwrap_or(0);
                if got < 8 {
                    break;
                }
                for (i, w) in buf[..got - got % 8].chunks_exact(8).enumerate() {
                    let obj = at + i as u64 * 8;
                    if w == needle && is_object(obj) {
                        out.push(obj);
                    }
                }
                at += got as u64;
            }
        }
        out.truncate(limit);
        out
    }
}

/// Reads the root domain through `mono_get_root_domain`, which loads a
/// global: `mov rax, [rip+x]` (and on some builds a second load through the GOT).
fn root_domain(mem: &Mem, getter: u64) -> Option<u64> {
    let mut code = [0u8; 32];
    let n = mem.handle.read(getter, &mut code).ok()?;
    let insns = zidro_disasm::decode(&code[..n], getter, 6);
    let i = insns.iter().position(|i| i.mnemonic == "mov" && i.operands.starts_with("rax, [") && i.target.is_some())?;
    let mut v = mem.u64(insns[i].target?)?;
    if insns.get(i + 1).is_some_and(|n| n.text() == "mov rax, [rax]") {
        v = mem.u64(v)?;
    }
    mem.is_ptr(v).then_some(v)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kinds_from_type_codes() {
        assert_eq!(Kind::from_code(0x08), Kind::I32);
        assert_eq!(Kind::from_code(0x0c), Kind::F32);
        assert_eq!(Kind::from_code(0x0e), Kind::String);
        assert_eq!(Kind::from_code(0x12), Kind::Object);
        assert_eq!(Kind::from_code(0x1d), Kind::Object);
        assert_eq!(Kind::from_code(0x11), Kind::ValueType);
        assert_eq!(Kind::I64.size(), Some(8));
        assert_eq!(Kind::ValueType.size(), None);
    }

    #[test]
    fn metadata_columns() {
        // MethodDef with 2-byte heap indexes: RVA 4, flags 2 and 2, name 2.
        let sizes = 3 | (1 << 2) | (1 << 4) | (1 << 6);
        let t = discover::Table { base: 0, rows: 1, row_size: 14, sizes };
        assert_eq!(t.column(3), (8, 2));
        assert_eq!(t.column(0), (0, 4));
    }

    #[test]
    fn full_names() {
        let c = ClassRef { addr: 1, namespace: String::new(), name: "Outer/Inner".into() };
        assert_eq!(c.full_name(), "Outer/Inner");
        let c = ClassRef { addr: 1, namespace: "Demo".into(), name: "Player".into() };
        assert_eq!(c.full_name(), "Demo.Player");
    }
}
