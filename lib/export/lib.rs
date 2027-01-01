//! Build-time parser and Rust code generator for NK's kernel export DSL
//! (`kernel/export/defs/*.exp`).
//!
//! Each `.exp` file describes one subsystem's driver-facing exports in a compact,
//! declarative, line-oriented grammar:
//!
//! - `use <rust_path>;` — imports scoped to this subsystem's generated thunk module.
//! - `[arch(x86_64|aarch64)] <state> [leaf] [<=PASSIVE|<=APC|<=DISPATCH] <safe|safe_key|unsafe> [system] <Name>(<T1>, ...) [-> <Ret>] => <target>`
//!   — typed function export. An optional leading `arch(...)` restricts the
//!   export to one target architecture (`x86_64` or `aarch64`); it is also
//!   accepted on `svc`, `entry`, `var`, and `trap` declarations. Default SMAP
//!   disposition is `armed`; `leaf` preserves
//!   the caller's `AC`/`PAN` bit for byte/string routines drivers legally call on
//!   user pointers inside `__try`. `safe` rejects top-level raw pointer parameters
//!   (`*const` / `*mut`) at build time unless marked `unsafe` or explicit `safe_key`.
//! - `<state> svc <Name> => <target>` — system service export already wrapped by
//!   `kernel/syscall`'s `register_services!` SMAP-armed thunks.
//! - `<state> [leaf] entry <Name> => <target>` — raw assembly or variadic stub.
//! - `<state> var <Name> => <target>` — exported global variable (`export::Variable<T>`).
//! - `trap <Name>` — unimplemented routine that bugchecks naming itself if called.
//!
//! `generate_code` validates uniqueness across all `.exp` files, sorts the
//! resulting `Export` slice at compile time by symbol name, and emits private
//! typed thunks whose exact signatures are statically checked by `rustc` against
//! every target function.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fmt::{self, Write as _};
use std::path::{Path, PathBuf};

/// Honest implementation state reported to the boot log and compatibility ledger.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Implemented,
    Partial,
    Traps,
}

impl State {
    fn as_rust(self) -> &'static str {
        match self {
            Self::Implemented => "State::Implemented",
            Self::Partial => "State::Partial",
            Self::Traps => "State::Traps",
        }
    }
}

/// Hardware SMAP/PAN policy for an exported symbol.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SmapMode {
    /// Entry arms SMAP/PAN (`clac` / `msr pan, #1`) and exit restores according
    /// to exit IRQL (`< DISPATCH_LEVEL` restores driver access; `>= DISPATCH_LEVEL`
    /// keeps SMAP/PAN armed).
    Armed,
    /// Preserves caller `AC`/`PAN` (byte/string routines & variadic/stack stubs
    /// that drivers may invoke on user pointers inside `__try`).
    Leaf,
    /// Data symbol (exported variable, not callable code).
    Data,
    /// Unimplemented trap stub (bugchecks immediately).
    Trap,
}

impl SmapMode {
    fn as_rust(self) -> &'static str {
        match self {
            Self::Armed => "SmapMode::Armed",
            Self::Leaf => "SmapMode::Leaf",
            Self::Data => "SmapMode::Data",
            Self::Trap => "SmapMode::Trap",
        }
    }
}

/// Optional WDK maximum-IRQL contract checked under `#[cfg(feature = "selftest")]`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MaxIrql {
    Passive,
    Apc,
    Dispatch,
}

impl MaxIrql {
    fn as_u8(self) -> u8 {
        match self {
            Self::Passive => 0,
            Self::Apc => 1,
            Self::Dispatch => 2,
        }
    }
}

/// Rust safety classification of a function export.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Safety {
    /// Safe function with zero top-level raw pointer parameters.
    Safe,
    /// Safe function taking raw pointer parameter(s) strictly as opaque keys or
    /// ignored stub arguments (never dereferenced).
    SafeKey,
    /// Unsafe function with WDK pointer/ABI preconditions.
    Unsafe,
}

/// Calling convention ABI.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Abi {
    C,
    System,
}

impl Abi {
    fn as_rust(self) -> &'static str {
        match self {
            Self::C => "C",
            Self::System => "system",
        }
    }
}

/// Optional target-architecture restriction on a `.exp` declaration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Arch {
    X86_64,
    Aarch64,
}

impl Arch {
    fn matches(self, target_arch: &str) -> bool {
        match self {
            Self::X86_64 => target_arch == "x86_64",
            Self::Aarch64 => target_arch == "aarch64",
        }
    }
}

/// One parsed declaration from a `.exp` file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Decl {
    pub line: usize,
    pub arch: Option<Arch>,
    pub kind: DeclKind,
}

/// Payload of a parsed `.exp` declaration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DeclKind {
    Fn {
        state: State,
        smap: SmapMode,
        max_irql: Option<MaxIrql>,
        safety: Safety,
        abi: Abi,
        name: String,
        params: Vec<String>,
        ret: Option<String>,
        target: String,
    },
    Svc {
        state: State,
        name: String,
        target: String,
    },
    Entry {
        state: State,
        smap: SmapMode,
        name: String,
        target: String,
    },
    Var {
        state: State,
        name: String,
        target: String,
    },
    Trap {
        name: String,
    },
}

impl DeclKind {
    /// Exported symbol name visible to drivers.
    pub fn name(&self) -> &str {
        match self {
            Self::Fn { name, .. }
            | Self::Svc { name, .. }
            | Self::Entry { name, .. }
            | Self::Var { name, .. }
            | Self::Trap { name } => name,
        }
    }
}

/// Parsed contents of one subsystem `.exp` file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileSpec {
    pub file_name: String,
    pub module_name: String,
    pub uses: Vec<String>,
    pub decls: Vec<Decl>,
}

/// Parse or validation error with exact `file:line` location.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Error {
    pub file: String,
    pub line: usize,
    pub message: String,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}: {}", self.file, self.line, self.message)
    }
}

impl std::error::Error for Error {}

fn err(file: &str, line: usize, msg: impl Into<String>) -> Error {
    Error {
        file: file.to_owned(),
        line,
        message: msg.into(),
    }
}

/// Whether `ty` is a top-level raw pointer (`*const ...` or `*mut ...`).
pub fn is_raw_pointer_type(ty: &str) -> bool {
    let t = ty.trim();
    t.starts_with("*const ")
        || t.starts_with("*mut ")
        || t.starts_with("*const\t")
        || t.starts_with("*mut\t")
}

/// Split a comma-separated parameter list respecting nested `()`, `[]`, and `<>`.
fn split_params(raw: &str, file: &str, line: usize) -> Result<Vec<String>, Error> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    let mut depth_paren = 0usize;
    let mut depth_bracket = 0usize;
    let mut depth_angle = 0usize;
    let mut start = 0usize;
    let bytes = trimmed.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'(' => depth_paren += 1,
            b')' => {
                if depth_paren == 0 {
                    return Err(err(file, line, "unbalanced `)` in parameter list"));
                }
                depth_paren -= 1;
            }
            b'[' => depth_bracket += 1,
            b']' => {
                if depth_bracket == 0 {
                    return Err(err(file, line, "unbalanced `]` in parameter list"));
                }
                depth_bracket -= 1;
            }
            b'<' => depth_angle += 1,
            b'>' => {
                // Ignore `->` arrows inside nested `fn(...) -> R` parameter types.
                if i > 0 && bytes[i - 1] == b'-' {
                    i += 1;
                    continue;
                }
                if depth_angle == 0 {
                    return Err(err(file, line, "unbalanced `>` in parameter list"));
                }
                depth_angle -= 1;
            }
            b',' if depth_paren == 0 && depth_bracket == 0 && depth_angle == 0 => {
                let seg = trimmed[start..i].trim();
                if seg.is_empty() {
                    return Err(err(file, line, "empty parameter type before `,`"));
                }
                out.push(seg.to_owned());
                start = i + 1;
            }
            _ => {}
        }
        i += 1;
    }
    if depth_paren != 0 || depth_bracket != 0 || depth_angle != 0 {
        return Err(err(file, line, "unclosed delimiter in parameter list"));
    }
    let tail = trimmed[start..].trim();
    if !tail.is_empty() {
        out.push(tail.to_owned());
    }
    Ok(out)
}

/// Find the matching `)` for the `(` at `open_idx` in `s`.
fn find_matching_paren(s: &str, open_idx: usize) -> Option<usize> {
    let mut depth = 0usize;
    for (offset, b) in s[open_idx..].bytes().enumerate() {
        match b {
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 {
                    return Some(open_idx + offset);
                }
            }
            _ => {}
        }
    }
    None
}

/// Strip surrounding quotes if present (allows `entry "__chkstk"` or `entry __chkstk`).
fn unquote_name(raw: &str) -> &str {
    raw.strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .unwrap_or(raw)
}

fn validate_export_name(name: &str, file: &str, line: usize) -> Result<(), Error> {
    if name.is_empty()
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'@')
    {
        return Err(err(file, line, format!("invalid export name {name:?}")));
    }
    Ok(())
}

/// Parse one `.exp` file into a [`FileSpec`].
pub fn parse_file(file_name: &str, module_name: &str, content: &str) -> Result<FileSpec, Error> {
    let mut uses = Vec::new();
    let mut decls = Vec::new();

    for (idx, raw_line) in content.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(rest) = line.strip_prefix("use ") {
            let mut stmt = rest.trim().to_owned();
            if !stmt.ends_with(';') {
                stmt.push(';');
            }
            uses.push(format!("use {stmt}"));
            continue;
        }
        // Optional leading `arch(x86_64|aarch64)` qualifier.
        let (arch, line) = if let Some(after) = line.strip_prefix("arch(") {
            let Some((arch_name, rest)) = after.split_once(')') else {
                return Err(err(file_name, line_no, "unclosed `arch(...)` qualifier"));
            };
            let parsed_arch = match arch_name.trim() {
                "x86_64" => Arch::X86_64,
                "aarch64" => Arch::Aarch64,
                other => {
                    return Err(err(
                        file_name,
                        line_no,
                        format!("unknown target arch {other:?} (expected `x86_64` or `aarch64`)"),
                    ));
                }
            };
            let rest = rest.trim_start();
            if rest.is_empty() {
                return Err(err(
                    file_name,
                    line_no,
                    "expected declaration after `arch(...)`",
                ));
            }
            (Some(parsed_arch), rest)
        } else {
            (None, line)
        };

        if let Some(rest) = line.strip_prefix("trap ") {
            let name = unquote_name(rest.trim());
            validate_export_name(name, file_name, line_no)?;
            decls.push(Decl {
                line: line_no,
                arch,
                kind: DeclKind::Trap {
                    name: name.to_owned(),
                },
            });
            continue;
        }

        // Everything else splits cleanly on `=>` into LHS and target Rust path.
        let Some((lhs_raw, rhs_raw)) = line.rsplit_once("=>") else {
            return Err(err(file_name, line_no, "expected `=> <target_path>`"));
        };
        let lhs = lhs_raw.trim();
        let target = rhs_raw.trim();
        if target.is_empty() {
            return Err(err(file_name, line_no, "empty target path after `=>`"));
        }

        // Parse leading `<state>` keyword.
        let (state, mut rest) = if let Some(r) = lhs.strip_prefix("impl ") {
            (State::Implemented, r.trim_start())
        } else if let Some(r) = lhs.strip_prefix("partial ") {
            (State::Partial, r.trim_start())
        } else {
            return Err(err(
                file_name,
                line_no,
                "expected `impl`, `partial`, `trap`, or `use`",
            ));
        };

        // Optional `leaf` modifier.
        let mut smap = SmapMode::Armed;
        if let Some(r) = rest.strip_prefix("leaf ") {
            smap = SmapMode::Leaf;
            rest = r.trim_start();
        }

        // Non-function forms: `var`, `svc`, `entry`.
        if let Some(r) = rest.strip_prefix("var ") {
            if smap == SmapMode::Leaf {
                return Err(err(file_name, line_no, "`leaf` is not valid on `var`"));
            }
            let name = unquote_name(r.trim());
            validate_export_name(name, file_name, line_no)?;
            decls.push(Decl {
                line: line_no,
                arch,
                kind: DeclKind::Var {
                    state,
                    name: name.to_owned(),
                    target: target.to_owned(),
                },
            });
            continue;
        }
        if let Some(r) = rest.strip_prefix("svc ") {
            if smap == SmapMode::Leaf {
                return Err(err(file_name, line_no, "`leaf` is not valid on `svc`"));
            }
            let name = unquote_name(r.trim());
            validate_export_name(name, file_name, line_no)?;
            decls.push(Decl {
                line: line_no,
                arch,
                kind: DeclKind::Svc {
                    state,
                    name: name.to_owned(),
                    target: target.to_owned(),
                },
            });
            continue;
        }
        if let Some(r) = rest.strip_prefix("entry ") {
            let name = unquote_name(r.trim());
            validate_export_name(name, file_name, line_no)?;
            decls.push(Decl {
                line: line_no,
                arch,
                kind: DeclKind::Entry {
                    state,
                    smap,
                    name: name.to_owned(),
                    target: target.to_owned(),
                },
            });
            continue;
        }

        // Optional max-IRQL contract (`<=PASSIVE`, `<=APC`, `<=DISPATCH`).
        let mut max_irql = None;
        if let Some(r) = rest.strip_prefix("<=PASSIVE ") {
            max_irql = Some(MaxIrql::Passive);
            rest = r.trim_start();
        } else if let Some(r) = rest.strip_prefix("<=APC ") {
            max_irql = Some(MaxIrql::Apc);
            rest = r.trim_start();
        } else if let Some(r) = rest.strip_prefix("<=DISPATCH ") {
            max_irql = Some(MaxIrql::Dispatch);
            rest = r.trim_start();
        } else if rest.starts_with("<=") {
            return Err(err(
                file_name,
                line_no,
                "unknown IRQL contract (expected `<=PASSIVE`, `<=APC`, or `<=DISPATCH`)",
            ));
        }

        // Required safety modifier: `unsafe`, `safe`, or `safe_key`.
        let safety = if let Some(r) = rest.strip_prefix("unsafe ") {
            rest = r.trim_start();
            Safety::Unsafe
        } else if let Some(r) = rest.strip_prefix("safe_key ") {
            rest = r.trim_start();
            Safety::SafeKey
        } else if let Some(r) = rest.strip_prefix("safe ") {
            rest = r.trim_start();
            Safety::Safe
        } else {
            return Err(err(
                file_name,
                line_no,
                "expected `unsafe`, `safe`, or `safe_key` before function signature",
            ));
        };

        // Optional `system` ABI modifier (default is `C`).
        let abi = if let Some(r) = rest.strip_prefix("system ") {
            rest = r.trim_start();
            Abi::System
        } else {
            Abi::C
        };

        // Parse `Name(params) [-> Ret]`.
        let Some(open_paren) = rest.find('(') else {
            return Err(err(
                file_name,
                line_no,
                "expected `(` in function signature",
            ));
        };
        let name = rest[..open_paren].trim();
        validate_export_name(name, file_name, line_no)?;
        let Some(close_paren) = find_matching_paren(rest, open_paren) else {
            return Err(err(
                file_name,
                line_no,
                "unclosed `(` in function signature",
            ));
        };
        let params_raw = &rest[open_paren + 1..close_paren];
        let params = split_params(params_raw, file_name, line_no)?;

        let after_paren = rest[close_paren + 1..].trim();
        let ret = if after_paren.is_empty() {
            None
        } else if let Some(r) = after_paren.strip_prefix("->") {
            let r = r.trim();
            if r.is_empty() {
                return Err(err(file_name, line_no, "empty return type after `->`"));
            }
            Some(r.to_owned())
        } else {
            return Err(err(
                file_name,
                line_no,
                format!("unexpected trailing tokens after `)`: {after_paren:?}"),
            ));
        };

        // Compile-time Rule 1 enforcement: safe exports cannot take raw pointer
        // parameters unless explicitly marked `safe_key` (never dereferenced).
        let has_raw_ptr = params.iter().any(|p| is_raw_pointer_type(p));
        match safety {
            Safety::Safe if has_raw_ptr => {
                return Err(err(
                    file_name,
                    line_no,
                    format!(
                        "`safe` export `{name}` takes raw pointer parameter(s); mark the implementation `unsafe`, or use explicit `safe_key` if pointer arguments are never dereferenced"
                    ),
                ));
            }
            Safety::SafeKey if !has_raw_ptr => {
                return Err(err(
                    file_name,
                    line_no,
                    format!("`safe_key` export `{name}` has no raw pointer parameters; use `safe`"),
                ));
            }
            _ => {}
        }

        decls.push(Decl {
            line: line_no,
            arch,
            kind: DeclKind::Fn {
                state,
                smap,
                max_irql,
                safety,
                abi,
                name: name.to_owned(),
                params,
                ret,
                target: target.to_owned(),
            },
        });
    }

    Ok(FileSpec {
        file_name: file_name.to_owned(),
        module_name: module_name.to_owned(),
        uses,
        decls,
    })
}

/// Validate uniqueness across `files`, sort all exports by name, and emit Rust
/// source for `include!` into `kernel/export/mod.rs`.
pub fn generate_code(files: &[FileSpec]) -> Result<String, Error> {
    generate_code_for_arch(files, None)
}

/// Like [`generate_code`], filtering `arch(...)`-qualified declarations to
/// `target_arch` when `Some`.
pub fn generate_code_for_arch(
    files: &[FileSpec],
    target_arch: Option<&str>,
) -> Result<String, Error> {
    let decl_active = |decl: &Decl| match (decl.arch, target_arch) {
        (Some(arch), Some(target)) => arch.matches(target),
        _ => true,
    };

    // 1. Validate uniqueness across all files (disjoint `arch(...)` declarations
    //    for the same symbol name are allowed).
    struct SeenDecl<'a> {
        arch: Option<Arch>,
        file: &'a str,
        line: usize,
    }
    let mut seen: BTreeMap<String, Vec<SeenDecl<'_>>> = BTreeMap::new();
    for file in files {
        for decl in &file.decls {
            let name = decl.kind.name();
            let list = seen.entry(name.to_owned()).or_default();
            if let Some(prev) = list
                .iter()
                .find(|prev| prev.arch.is_none() || decl.arch.is_none() || prev.arch == decl.arch)
            {
                return Err(err(
                    &file.file_name,
                    decl.line,
                    format!(
                        "duplicate export `{name}` (previously declared at {}:{})",
                        prev.file, prev.line
                    ),
                ));
            }
            list.push(SeenDecl {
                arch: decl.arch,
                file: &file.file_name,
                line: decl.line,
            });
        }
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "host-only build-time code generator"
    )]
    let mut code = String::with_capacity(256 * 1024);
    writeln!(
        code,
        "// Generated by kernel/build.rs from kernel/export/defs/*.exp via nk-export. Do not edit."
    )
    .unwrap();

    // 2. Emit per-subsystem private thunk modules and collect table entries.
    struct Entry {
        name: String,
        addr_expr: String,
        state: State,
        smap: SmapMode,
    }
    let mut entries: Vec<Entry> = Vec::new();
    let mut trap_names: Vec<String> = Vec::new();

    for file in files {
        let has_fns = file
            .decls
            .iter()
            .any(|d| decl_active(d) && matches!(d.kind, DeclKind::Fn { .. }));
        if has_fns {
            writeln!(
                code,
                "#[allow(deprecated, non_snake_case, unused_imports, clippy::too_many_arguments)]"
            )
            .unwrap();
            writeln!(code, "mod thunks_{} {{", file.module_name).unwrap();
            for u in &file.uses {
                writeln!(code, "    {u}").unwrap();
            }
            for decl in &file.decls {
                if !decl_active(decl) {
                    continue;
                }
                let DeclKind::Fn {
                    state,
                    smap,
                    max_irql,
                    safety,
                    abi,
                    name,
                    params,
                    ret,
                    target,
                } = &decl.kind
                else {
                    continue;
                };

                let is_unsafe = *safety == Safety::Unsafe;
                let unsafe_kw = if is_unsafe { "unsafe " } else { "" };
                let abi_str = abi.as_rust();
                let params_named: Vec<String> = params
                    .iter()
                    .enumerate()
                    .map(|(i, ty)| format!("a{i}: {ty}"))
                    .collect();
                let params_types = params.join(", ");
                let arg_names: Vec<String> = (0..params.len()).map(|i| format!("a{i}")).collect();
                let ret_sig = match ret {
                    Some(r) => format!(" -> {r}"),
                    None => String::new(),
                };
                let diverges = ret.as_deref() == Some("!");

                if is_unsafe {
                    writeln!(code, "    /// # Safety").unwrap();
                    writeln!(code, "    /// Per the WDK driver contract for `{name}`.").unwrap();
                }
                writeln!(
                    code,
                    "    pub(super) {unsafe_kw}extern \"{abi_str}\" fn {name}({}){ret_sig} {{",
                    params_named.join(", ")
                )
                .unwrap();
                writeln!(
                    code,
                    "        let target: {unsafe_kw}extern \"{abi_str}\" fn({params_types}){ret_sig} = crate::{target};"
                )
                .unwrap();
                writeln!(code, "        #[cfg(feature = \"unwind_audit\")]").unwrap();
                writeln!(code, "        let target = core::hint::black_box(target);").unwrap();
                if *smap == SmapMode::Armed {
                    if diverges {
                        writeln!(code, "        let _ = crate::arch::smap_enter();").unwrap();
                    } else {
                        writeln!(code, "        let smap = crate::arch::smap_enter();").unwrap();
                    }
                }
                if let Some(irql) = max_irql {
                    writeln!(code, "        #[cfg(feature = \"selftest\")]").unwrap();
                    writeln!(
                        code,
                        "        super::check_irql({name:?}, {});",
                        irql.as_u8()
                    )
                    .unwrap();
                }
                let call_expr = if is_unsafe {
                    format!(
                        "// SAFETY: per the WDK driver contract for `{name}`.\n        unsafe {{ target({}) }}",
                        arg_names.join(", ")
                    )
                } else {
                    format!("target({})", arg_names.join(", "))
                };
                if diverges {
                    writeln!(code, "        {call_expr}").unwrap();
                } else if *smap == SmapMode::Armed {
                    if ret.is_some() {
                        writeln!(code, "        let ret = {call_expr};").unwrap();
                        writeln!(code, "        crate::arch::smap_exit(smap);").unwrap();
                        writeln!(code, "        ret").unwrap();
                    } else {
                        writeln!(code, "        {call_expr};").unwrap();
                        writeln!(code, "        crate::arch::smap_exit(smap);").unwrap();
                    }
                } else {
                    writeln!(code, "        {call_expr}").unwrap();
                }
                writeln!(code, "    }}").unwrap();

                entries.push(Entry {
                    name: name.clone(),
                    addr_expr: format!("thunks_{}::{name} as *const ()", file.module_name),
                    state: *state,
                    smap: *smap,
                });
            }
            writeln!(code, "}}").unwrap();
        }

        for decl in &file.decls {
            if !decl_active(decl) {
                continue;
            }
            match &decl.kind {
                DeclKind::Fn { .. } => {}
                DeclKind::Svc {
                    state,
                    name,
                    target,
                } => {
                    entries.push(Entry {
                        name: name.clone(),
                        addr_expr: format!("crate::{target}"),
                        state: *state,
                        smap: SmapMode::Armed,
                    });
                }
                DeclKind::Entry {
                    state,
                    smap,
                    name,
                    target,
                } => {
                    entries.push(Entry {
                        name: name.clone(),
                        addr_expr: format!("crate::{target} as *const ()"),
                        state: *state,
                        smap: *smap,
                    });
                }
                DeclKind::Var {
                    state,
                    name,
                    target,
                } => {
                    entries.push(Entry {
                        name: name.clone(),
                        addr_expr: format!("crate::{target}.address()"),
                        state: *state,
                        smap: SmapMode::Data,
                    });
                }
                DeclKind::Trap { name } => {
                    trap_names.push(name.clone());
                    entries.push(Entry {
                        name: name.clone(),
                        addr_expr: format!("traps::{name} as *const ()"),
                        state: State::Traps,
                        smap: SmapMode::Trap,
                    });
                }
            }
        }
    }

    // 3. Emit trap stubs if any.
    if !trap_names.is_empty() {
        writeln!(code, "#[allow(non_snake_case)]").unwrap();
        writeln!(code, "mod traps {{").unwrap();
        for name in &trap_names {
            writeln!(
                code,
                "    pub(super) extern \"C\" fn {name}(a: usize, b: usize, c: usize, d: usize) -> ! {{"
            )
            .unwrap();
            writeln!(
                code,
                "        crate::debug::bugcheck(format_args!(\"{name}: NK does not implement this routine (called with {{a:#x}}, {{b:#x}}, {{c:#x}}, {{d:#x}})\"))"
            )
            .unwrap();
            writeln!(code, "    }}").unwrap();
        }
        writeln!(code, "}}").unwrap();
    }

    // 4. Sort exports at compile time by symbol name bytes for O(log N) lookup.
    entries.sort_unstable_by(|a, b| a.name.as_bytes().cmp(b.name.as_bytes()));

    writeln!(code, "pub(super) static GENERATED_EXPORTS: &[Export] = &[").unwrap();
    for e in &entries {
        writeln!(
            code,
            "    Export {{ module: NT, name: {:?}, addr: {}, state: {}, smap: {} }},",
            e.name,
            e.addr_expr,
            e.state.as_rust(),
            e.smap.as_rust(),
        )
        .unwrap();
    }
    writeln!(code, "];").unwrap();

    Ok(code)
}

/// Read all `*.exp` files from `defs_dir`, parse and validate them, write the
/// generated Rust source to `out_file`, and return the sorted list of input
/// `.exp` file paths (for `cargo:rerun-if-changed`).
pub fn generate_from_dir(defs_dir: &Path, out_file: &Path) -> Result<Vec<PathBuf>, String> {
    generate_from_dir_for_arch(defs_dir, out_file, None)
}

/// Like [`generate_from_dir`], filtering `arch(...)`-qualified declarations to
/// `target_arch` when `Some`.
pub fn generate_from_dir_for_arch(
    defs_dir: &Path,
    out_file: &Path,
    target_arch: Option<&str>,
) -> Result<Vec<PathBuf>, String> {
    let mut paths: Vec<PathBuf> = Vec::new();
    if defs_dir.exists() {
        let dir_entries = std::fs::read_dir(defs_dir)
            .map_err(|e| format!("failed to read {}: {e}", defs_dir.display()))?;
        for entry in dir_entries {
            let entry = entry.map_err(|e| format!("read_dir entry failed: {e}"))?;
            let path = entry.path();
            if path.extension().and_then(|s| s.to_str()) == Some("exp") {
                paths.push(path);
            }
        }
    }
    paths.sort();

    #[expect(
        clippy::disallowed_methods,
        reason = "host-only build-time code generator"
    )]
    let mut specs = Vec::with_capacity(paths.len());
    for path in &paths {
        let file_name = path
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or_else(|| format!("non-UTF-8 filename: {}", path.display()))?;
        let module_name = path
            .file_stem()
            .and_then(|s| s.to_str())
            .ok_or_else(|| format!("non-UTF-8 file stem: {}", path.display()))?;
        let content = std::fs::read_to_string(path)
            .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
        let spec = parse_file(file_name, module_name, &content).map_err(|e| e.to_string())?;
        specs.push(spec);
    }

    let generated = generate_code_for_arch(&specs, target_arch).map_err(|e| e.to_string())?;
    std::fs::write(out_file, generated)
        .map_err(|e| format!("failed to write {}: {e}", out_file.display()))?;
    Ok(paths)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_and_generate_all_forms() {
        let src = r#"
# Core test exports
use core::ffi::c_void;
use nk_ntabi::ke::{KEVENT, KIRQL};

impl <=DISPATCH unsafe KeSetEvent(*mut KEVENT, i32, u8) -> i32 => ke::wait::KeSetEvent
impl safe KeGetCurrentIrql() -> KIRQL => ke::kspin::KeGetCurrentIrql
impl safe_key MmIsAddressValid(*const c_void) -> u8 => ex::sysinfo::MmIsAddressValid
impl leaf unsafe RtlCopyMemory(*mut u8, *const u8, usize) => rtl::RtlCopyMemory
partial <=PASSIVE unsafe system RtlCheckPortableOperatingSystem(*mut u8) -> i32 => rtl::RtlCheckPortableOperatingSystem
impl safe KeBugCheckEx(u32, usize, usize, usize, usize) -> ! => ke::bugcheck::KeBugCheckEx
impl svc ZwCreateFile => svc::zw_export::ZwCreateFile
impl entry CcMapData => arch::seh::nk_entry_CcMapData
impl leaf entry "__chkstk" => arch::nk_chkstk
impl var KeNumberProcessors => ke::smp::KeNumberProcessors
trap IoAssignResources
"#;
        let spec = parse_file("test.exp", "test", src).expect("parse should succeed");
        assert_eq!(spec.uses.len(), 2);
        assert_eq!(spec.decls.len(), 11);

        let code = generate_code(&[spec]).expect("codegen should succeed");
        // Verify compile-time sorting: CcMapData before IoAssignResources before KeBugCheckEx...
        let idx_cc = code.find("name: \"CcMapData\"").unwrap();
        let idx_io = code.find("name: \"IoAssignResources\"").unwrap();
        let idx_ke = code.find("name: \"KeBugCheckEx\"").unwrap();
        let idx_zw = code.find("name: \"ZwCreateFile\"").unwrap();
        let idx_chk = code.find("name: \"__chkstk\"").unwrap();
        assert!(idx_cc < idx_io && idx_io < idx_ke && idx_ke < idx_zw && idx_zw < idx_chk);

        // Armed thunk has smap_enter + smap_exit; leaf does not; diverging omits smap_exit.
        assert!(code.contains("super::check_irql(\"KeSetEvent\", 2);"));
        assert!(code.contains("super::check_irql(\"RtlCheckPortableOperatingSystem\", 0);"));
        assert!(code.contains("extern \"system\" fn RtlCheckPortableOperatingSystem"));
        assert!(code.contains("let smap = crate::arch::smap_enter();"));
        assert!(code.contains("crate::arch::smap_exit(smap);"));
        assert!(code.contains("SmapMode::Leaf"));
        assert!(code.contains("SmapMode::Data"));
        assert!(code.contains("SmapMode::Trap"));
    }

    #[test]
    fn rejects_safe_with_raw_pointer() {
        let src = "impl safe BadExport(*mut u8) -> u32 => foo::BadExport\n";
        let err = parse_file("bad.exp", "bad", src).unwrap_err();
        assert_eq!(err.line, 1);
        assert!(err.message.contains("raw pointer"));
    }

    #[test]
    fn rejects_safe_key_without_raw_pointer() {
        let src = "impl safe_key NoPtr(u32) -> u32 => foo::NoPtr\n";
        let err = parse_file("bad.exp", "bad", src).unwrap_err();
        assert_eq!(err.line, 1);
        assert!(err.message.contains("no raw pointer"));
    }

    #[test]
    fn allows_complex_nested_parameter_types() {
        let src = r#"
impl unsafe HviGetHypervisorFeatures(*mut [u32; 4]) => ex::absent::HviGetHypervisorFeatures
impl unsafe IoRegisterCallback(Option<unsafe extern "C" fn(*mut c_void, u32) -> i32>, *mut c_void) -> i32 => io::IoRegisterCallback
"#;
        let spec = parse_file("nested.exp", "nested", src).expect("nested types should parse");
        if let DeclKind::Fn { params, .. } = &spec.decls[0].kind {
            assert_eq!(params, &["*mut [u32; 4]"]);
        }
        assert!(matches!(&spec.decls[0].kind, DeclKind::Fn { .. }));
        if let DeclKind::Fn { params, .. } = &spec.decls[1].kind {
            assert_eq!(
                params,
                &[
                    "Option<unsafe extern \"C\" fn(*mut c_void, u32) -> i32>",
                    "*mut c_void"
                ]
            );
        }
        assert!(matches!(&spec.decls[1].kind, DeclKind::Fn { .. }));
    }

    #[test]
    fn rejects_duplicate_exports_across_files() {
        let a = parse_file("a.exp", "a", "impl safe Foo() -> u32 => a::Foo\n").unwrap();
        let b = parse_file("b.exp", "b", "impl safe Foo() -> u32 => b::Foo\n").unwrap();
        let err = generate_code(&[a, b]).unwrap_err();
        assert_eq!(err.file, "b.exp");
        assert!(err.message.contains("duplicate export `Foo`"));
        assert!(err.message.contains("a.exp:1"));
        assert_eq!(
            err.to_string(),
            "b.exp:1: duplicate export `Foo` (previously declared at a.exp:1)"
        );
    }

    #[test]
    fn rejects_invalid_irql_and_leaf_on_var() {
        assert!(
            parse_file("x.exp", "x", "impl <=HIGH safe Foo() => x::Foo\n").is_err(),
            "unknown IRQL should fail"
        );
        assert!(
            parse_file("x.exp", "x", "impl leaf var Foo => x::Foo\n").is_err(),
            "leaf on var should fail"
        );
        assert!(
            parse_file("x.exp", "x", "impl leaf svc ZwFoo => x::ZwFoo\n").is_err(),
            "leaf on svc should fail"
        );
    }

    #[test]
    fn parse_file_rejects_malformed_lines_and_handles_edge_forms() {
        // `use` without trailing semicolon, `<=APC`, armed void fn, leaf fn with return,
        // no-trap codegen.
        let src = r#"
use core::ffi::c_void
impl <=APC safe VoidArmed(u32) => m::VoidArmed
impl leaf safe LeafRet(u32) -> u32 => m::LeafRet
"#;
        let spec = parse_file("edge.exp", "edge", src).unwrap();
        assert_eq!(spec.uses, vec!["use core::ffi::c_void;"]);
        let code = generate_code(&[spec]).unwrap();
        assert!(code.contains("super::check_irql(\"VoidArmed\", 1);"));
        assert!(code.contains("crate::arch::smap_exit(smap);"));
        assert!(!code.contains("mod traps"));

        // Every parse error path.
        let bad_cases = [
            "impl safe NoArrow()",
            "impl safe EmptyTarget() =>   ",
            "bogus safe BadState() => a::b",
            "impl Foo() => a::b",
            "impl safe NoParen => a::b",
            "impl safe Bad-Name() => a::b",
            "impl safe Unclosed(u32 => a::b",
            "impl safe EmptyRet() ->   => a::b",
            "impl safe Trailing() extra => a::b",
            "impl safe ExtraClose(u32)) => a::b",
            "impl safe ExtraBracket(u32]) => a::b",
            "impl safe ExtraAngle(u32>) => a::b",
            "impl safe EmptyParam(, u32) => a::b",
            "impl safe UnclosedBracket([u32; 4) => a::b",
        ];
        for case in bad_cases {
            let err = parse_file("bad.exp", "bad", case).unwrap_err();
            assert!(
                !err.to_string().is_empty(),
                "case `{case}` should format error"
            );
        }
    }

    #[test]
    fn generate_from_dir_reads_sorted_exp_files_and_writes_output() {
        let base = std::env::temp_dir().join(format!("nk_export_test_{}", std::process::id()));
        let defs = base.join("defs");
        std::fs::remove_dir_all(&base).ok();
        std::fs::create_dir_all(&defs).unwrap();
        std::fs::write(defs.join("b.exp"), "impl safe Beta() -> u32 => b::Beta\n").unwrap();
        std::fs::write(defs.join("a.exp"), "impl safe Alpha() => a::Alpha\n").unwrap();
        std::fs::write(defs.join("ignore.txt"), "not an exp file\n").unwrap();

        let out = base.join("generated.rs");
        let paths = generate_from_dir(&defs, &out).unwrap();
        assert_eq!(paths.len(), 2);
        assert!(paths[0].ends_with("a.exp"));
        assert!(paths[1].ends_with("b.exp"));
        let written = std::fs::read_to_string(&out).unwrap();
        assert!(written.contains("name: \"Alpha\""));
        assert!(written.contains("name: \"Beta\""));

        // Non-existent dir produces an empty export table cleanly.
        let empty_out = base.join("empty.rs");
        let empty_paths = generate_from_dir(&base.join("missing"), &empty_out).unwrap();
        assert!(empty_paths.is_empty());

        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn arch_qualified_exports_filter_by_target_and_validate() {
        let src = r#"
arch(aarch64) impl safe KfLowerIrql(u8) => kcore::exports::KeLowerIrql
arch(x86_64) impl safe ArchOnly() -> u32 => arch::x86_only
arch(aarch64) impl safe ArchOnly() -> u32 => arch::arm_only
arch(x86_64) trap X86Trap
impl safe Common() => common::Common
"#;
        let spec = parse_file("arch.exp", "arch", src).unwrap();
        assert_eq!(spec.decls.len(), 5);
        assert_eq!(spec.decls[0].arch, Some(Arch::Aarch64));
        assert_eq!(spec.decls[1].arch, Some(Arch::X86_64));
        assert_eq!(spec.decls[4].arch, None);

        let x64 = generate_code_for_arch(std::slice::from_ref(&spec), Some("x86_64")).unwrap();
        assert!(!x64.contains("KfLowerIrql"));
        assert!(x64.contains("crate::arch::x86_only"));
        assert!(!x64.contains("crate::arch::arm_only"));
        assert!(x64.contains("name: \"X86Trap\""));
        assert!(x64.contains("name: \"Common\""));

        let arm = generate_code_for_arch(std::slice::from_ref(&spec), Some("aarch64")).unwrap();
        assert!(arm.contains("name: \"KfLowerIrql\""));
        assert!(arm.contains("crate::arch::arm_only"));
        assert!(!arm.contains("crate::arch::x86_only"));
        assert!(!arm.contains("X86Trap"));
        assert!(arm.contains("name: \"Common\""));

        // Overlapping arch + arch-neutral duplicate is rejected.
        let dup = parse_file(
            "dup.exp",
            "dup",
            "arch(aarch64) impl safe Foo() => a::Foo\nimpl safe Foo() => b::Foo\n",
        )
        .unwrap();
        assert!(generate_code_for_arch(&[dup], Some("x86_64")).is_err());

        // Malformed arch qualifiers fail clearly.
        for bad in [
            "arch(aarch64 impl safe Foo() => a::Foo",
            "arch(riscv64) impl safe Foo() => a::Foo",
            "arch(aarch64)   ",
        ] {
            assert!(
                parse_file("bad.exp", "bad", bad).is_err(),
                "expected err: {bad}"
            );
        }
    }
}
