# Unsafe code rules

1. **Wrapper first.** Put the `unsafe` in one small function with a safe
   signature, and call that. A safe function that can cause undefined
   behaviour is a bug. So a safe function takes a raw pointer only as a
   key (compared, stored, looked up) or after checking it against what
   the kernel holds (a table of its own objects); one that would
   dereference a pointer it cannot check is `unsafe fn`, and a function
   that turns a raw pointer into a reference (`&'a T`) always is. A
   type whose only constructor is `unsafe` may have safe methods over
   the pointer it holds: the constructor's contract covers them.
   - **Keep types intact.** Do not erase kernel object types to `*mut u8`
     or `*mut c_void` when the concrete type is known, including across
     `extern "C"` export signatures (typed pointers and `#[repr(transparent)]`
     `Handle` are ABI-identical to `*mut c_void`). Use `ObRef<T>` with
     `TypedBody` for type identity on all OB objects, and `SafeBody`
     (`Deref<Target = T>`) only after auditing `T` for `Sync`.
   - **RAII guards & lint ratchet.** Prefer scoped guards (`KSpinLockGuard`,
     `ResourceGuard`, `CriticalRegionGuard`, `FastMutex*Guard`,
     `RundownGuard`, `SdRef`, `with_attached_process_ptr`) over paired manual
     acquire/release calls, and lock zero-unsafe leaf modules with
     `#![deny(unsafe_code)]`.
2. **Say why.** Every `unsafe` block carries a `// SAFETY:` comment, every
   `unsafe fn` a `# Safety` section. Both are enforced by clippy.
3. **No `static mut`.** Use atomics, a lock, or per-CPU state.
4. **Driver memory is foreign memory.** Objects a driver can see
   (`DEVICE_OBJECT`, `IRP`, `FILE_OBJECT`, `KEVENT`, ...) are reached
   through raw pointers and read or written field by field. Never form
   `&` or `&mut` to them: the driver may write at any time, which a Rust
   reference forbids.
   - **Embedded Windows prefixes and fields (`Opaque`).** Kernel objects
     that embed a driver-visible Windows prefix (`Process` / `EPROCESS`,
     `Thread` / `ETHREAD`) or driver-visible dispatcher/resource fields
     (`Opaque<KEVENT>`, `Opaque<ERESOURCE>`, `Opaque<WORK_QUEUE_ITEM>`,
     `Opaque<KTIMER2>`, ...) inside a `SafeBody` NK-private struct wrap
     those bytes in `ob::object::Opaque<T>` (`UnsafeCell`) so `&Body` is
     sound for the `Sync`-audited NK fields while the embedded Windows
     storage remains strictly raw-pointer-only via `Opaque::as_ptr`. Pure
     driver-visible bodies never implement `SafeBody`.
5. **Device and firmware memory** is read and written with volatile
   accesses through raw pointers, never through references.
6. **Pure crates stay safe.** `lib/` crates avoid `unsafe`; where one
   needs it, the crate says so at the top.
