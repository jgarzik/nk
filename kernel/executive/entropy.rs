//! Boot entropy: the block of entropy the loader gathered
//! (`BOOT_ENTROPY_LDR_RESULT`, `doc/BOOT.md`), given out once, as
//! Windows gives it out.
//!
//! `SystemBootEntropyInformation` (class `0x75`, consumed by `cng.sys`'s
//! `GetBootEntropy`; driver-observed contract, see `doc/BUGS.md`) initializes
//! once (`RtlRunOnceExecuteOnce`): it copies the head of the loader's block
//! (the source records and the seed for `cng.sys`) into the caller's buffer
//! and then wipes that head so the seed is handed out only once.
//! in the loader's block. Every later call finds the run done and fails
//! with `STATUS_UNSUCCESSFUL`. The first caller is `cng.sys`, through
//! `ZwQuerySystemInformation(SystemBootEntropyInformation)`; once the
//! boot and system drivers have started, Windows calls it itself with no
//! buffer, which only wipes, so that nothing started later can have the
//! seed ([`wipe`]).

use crate::kcore::{Rank, SpinLock};
use crate::lib::bootinfo::BootInfo;
use core::sync::atomic::{AtomicPtr, Ordering};
use nk_ntabi::status::*;
use nk_ntabi::sysinfo::{BOOT_ENTROPY_LDR_RESULT, SYSTEM_BOOT_ENTROPY_INFORMATION_SIZE};

/// The loader's block in the direct map, until its head has been given
/// out or wiped; then null.
// ATOMIC(protocol(Lock-Free Publication and Claims)): loader boot entropy pointer consumed and wiped once
static BLOCK: AtomicPtr<BOOT_ENTROPY_LDR_RESULT> = AtomicPtr::new(core::ptr::null_mut());

/// RFC 8439 ChaCha20 CSPRNG state seeded early from `BootInfo.entropy`,
/// boot time, and hardware cycle counters.
struct Csprng {
    key: [u32; 8],
    nonce: [u32; 3],
    counter: u32,
}

impl Csprng {
    const fn new() -> Self {
        Self {
            key: [
                0x6170_7865,
                0x3320_646e,
                0x7962_2d32,
                0x6b20_6574,
                0x9E37_79B9,
                0x7F4A_7C15,
                0xBF58_476D,
                0x1CE4_E5B9,
            ],
            nonce: [0x243F_6A88, 0x85A3_08D3, 0x1319_8A2E],
            counter: 1,
        }
    }

    #[inline]
    fn qr(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
        s[a] = s[a].wrapping_add(s[b]);
        s[d] ^= s[a];
        s[d] = s[d].rotate_left(16);
        s[c] = s[c].wrapping_add(s[d]);
        s[b] ^= s[c];
        s[b] = s[b].rotate_left(12);
        s[a] = s[a].wrapping_add(s[b]);
        s[d] ^= s[a];
        s[d] = s[d].rotate_left(8);
        s[c] = s[c].wrapping_add(s[d]);
        s[b] ^= s[c];
        s[b] = s[b].rotate_left(7);
    }

    fn block(&mut self) -> [u32; 16] {
        let initial = [
            0x6170_7865,
            0x3320_646e,
            0x7962_2d32,
            0x6b20_6574,
            self.key[0],
            self.key[1],
            self.key[2],
            self.key[3],
            self.key[4],
            self.key[5],
            self.key[6],
            self.key[7],
            self.counter,
            self.nonce[0],
            self.nonce[1],
            self.nonce[2],
        ];
        self.counter = self.counter.wrapping_add(1);
        if self.counter == 0 {
            self.nonce[0] = self.nonce[0].wrapping_add(1);
            if self.nonce[0] == 0 {
                self.nonce[1] = self.nonce[1].wrapping_add(1);
            }
        }
        let mut x = initial;
        for _ in 0..10 {
            Self::qr(&mut x, 0, 4, 8, 12);
            Self::qr(&mut x, 1, 5, 9, 13);
            Self::qr(&mut x, 2, 6, 10, 14);
            Self::qr(&mut x, 3, 7, 11, 15);
            Self::qr(&mut x, 0, 5, 10, 15);
            Self::qr(&mut x, 1, 6, 11, 12);
            Self::qr(&mut x, 2, 7, 8, 13);
            Self::qr(&mut x, 3, 4, 9, 14);
        }
        for i in 0..16 {
            x[i] = x[i].wrapping_add(initial[i]);
        }
        x
    }

    fn mix(&mut self, bytes: &[u8]) {
        for chunk in bytes.chunks(32) {
            let mut words = [0u32; 8];
            for (i, word_bytes) in chunk.chunks(4).enumerate() {
                let mut tmp = [0u8; 4];
                tmp[..word_bytes.len()].copy_from_slice(word_bytes);
                words[i] = u32::from_le_bytes(tmp);
            }
            for (k, &w) in self.key.iter_mut().zip(&words) {
                *k ^= w;
            }
            let out = self.block();
            self.key.copy_from_slice(&out[0..8]);
            self.nonce.copy_from_slice(&out[8..11]);
        }
    }

    fn fill(&mut self, dst: &mut [u8]) {
        // Stir the hardware counter into the nonce before generating output,
        // then rekey from the final half-block for backtracking resistance.
        let c = crate::arch::counter();
        #[expect(
            clippy::cast_possible_truncation,
            reason = "folding 64-bit counter into 32-bit nonce word"
        )]
        let fold = (c as u32) ^ ((c >> 32) as u32);
        self.nonce[2] ^= fold;
        let mut off = 0usize;
        while off < dst.len() {
            let out = self.block();
            for word in &out[..8] {
                if off >= dst.len() {
                    break;
                }
                let bytes = word.to_le_bytes();
                let take = (dst.len() - off).min(4);
                dst[off..off + take].copy_from_slice(&bytes[..take]);
                off += take;
            }
            // Fast-key-erasure rekeying on every block.
            self.key.copy_from_slice(&out[8..16]);
        }
    }
}

static CSPRNG: SpinLock<Csprng> = SpinLock::new(Rank::Entropy, Csprng::new());

/// Seed the kernel CSPRNG early in boot directly from `BootInfo.entropy`
/// (read-only, without consuming or wiping the loader's `BOOT_ENTROPY_LDR_RESULT`
/// so `cng.sys` still observes it intact once) plus boot time and CPU counter.
pub(crate) fn seed_csprng(info: &BootInfo) {
    let mut rng = CSPRNG.lock();
    let mut header_mix = [0u8; 24];
    header_mix[0..8].copy_from_slice(&info.boot_time.to_le_bytes());
    header_mix[8..16].copy_from_slice(&crate::arch::counter().to_le_bytes());
    header_mix[16..24].copy_from_slice(&info.entropy.to_le_bytes());
    rng.mix(&header_mix);
    if info.entropy != 0 {
        let head = crate::memory::phys_to_virt(crate::memory::Pa::new(info.entropy)).cast::<u8>();
        // SAFETY: `info.entropy` is the loader-allocated `BOOT_ENTROPY_LDR_RESULT`
        // page in the direct map, read-only here prior to `ex::entropy::query`/`wipe`.
        if let Some(view) = unsafe {
            crate::foreign::ForeignSlice::from_raw(head, SYSTEM_BOOT_ENTROPY_INFORMATION_SIZE)
        } {
            let mut chunk = [0u8; 64];
            let mut off = 0usize;
            while off < view.len() {
                let take = (view.len() - off).min(chunk.len());
                let _ = view.copy_elements_at(off, &mut chunk[..take]);
                rng.mix(&chunk[..take]);
                off += take;
            }
        }
    }
}

/// Fill `dst` with cryptographically strong pseudo-random bytes from the kernel CSPRNG.
pub(crate) fn random_bytes(dst: &mut [u8]) {
    CSPRNG.lock().fill(dst);
}

/// Draw a 32-bit random value from the kernel CSPRNG.
pub(crate) fn random_u32() -> u32 {
    let mut buf = [0u8; 4];
    random_bytes(&mut buf);
    u32::from_le_bytes(buf)
}

/// Draw a 64-bit random value from the kernel CSPRNG.
pub(crate) fn random_u64() -> u64 {
    let mut buf = [0u8; 8];
    random_bytes(&mut buf);
    u64::from_le_bytes(buf)
}

/// Take the loader's block. A loader that gathered nothing hands none,
/// and every query then fails as a second one does.
pub(crate) fn init(info: &BootInfo) {
    if info.entropy != 0 {
        let block = crate::memory::phys_to_virt(crate::memory::Pa::new(info.entropy))
            .cast::<BOOT_ENTROPY_LDR_RESULT>();
        BLOCK.store(block, Ordering::Release);
    }
}

/// `ExQueryBootEntropyInformation`: the first call copies the head of
/// the loader's block into `buffer` (when provided) and wipes it;
/// any other call is `STATUS_UNSUCCESSFUL`.
pub(crate) fn query(buffer: Option<&mut [u8; SYSTEM_BOOT_ENTROPY_INFORMATION_SIZE]>) -> NTSTATUS {
    let block = BLOCK.swap(core::ptr::null_mut(), Ordering::AcqRel);
    if block.is_null() {
        return STATUS_UNSUCCESSFUL;
    }
    let head = block.cast::<u8>();
    if let Some(dst) = buffer {
        // SAFETY: the loader's block lies in pages it allocated for it, which
        // the kernel keeps and nothing else reaches; the swap made this the
        // only call that ever touches it. `dst` is writable for exactly
        // `SYSTEM_BOOT_ENTROPY_INFORMATION_SIZE` bytes.
        unsafe {
            core::ptr::copy_nonoverlapping(
                head,
                dst.as_mut_ptr(),
                SYSTEM_BOOT_ENTROPY_INFORMATION_SIZE,
            );
        }
    }
    for i in 0..SYSTEM_BOOT_ENTROPY_INFORMATION_SIZE {
        let byte = head.wrapping_add(i);
        // SAFETY: `head` points to the loader-allocated `BOOT_ENTROPY_LDR_RESULT`
        // block which this call exclusively owns; volatile write prevents
        // dead-store elimination.
        unsafe { byte.write_volatile(0) };
    }
    let pages = size_of::<BOOT_ENTROPY_LDR_RESULT>().div_ceil(crate::memory::PAGE_SIZE);
    crate::memory::map::set_direct_writable_range(
        crate::memory::direct_to_phys(head.addr()),
        pages,
        false,
    )
    .ok();
    STATUS_SUCCESS
}

/// Wipe the head of the loader's block if no one has asked for it:
/// what Windows does once its boot and system drivers have started.
pub(crate) fn wipe() {
    let _ = query(None);
}
