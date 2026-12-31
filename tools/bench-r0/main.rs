//! Host-side microbenchmarks for pure Ring 0 library and boot logic.
//!
//! Emits one `NK-BENCH-R0` line per benchmark with p50, p95, and mean cycles
//! and nanoseconds per operation (fixed-point tenths of a nanosecond, zero
//! floating-point math). Driven by `tools/bench_r0.py` via `make bench-r0`.

use core::hint::black_box;
use nk_boot_logic::logic::firmware::RamMap;
use nk_boot_logic::logic::wim::lzx;
use nk_lib::bootinfo::{EFI_BOOT_DATA, EFI_CONVENTIONAL, EFI_MMIO, EFI_RESERVED};
use nk_lib::kcore::{Held, IrqlStack, TicketLock, counter_to_time};
use nk_lib::memory::frames::{FrameBitmap, Layout, Within};
use nk_lib::memory::{Pa, PageCount, Pfn};
use nk_lib::unwind::{arm64, x64};
use std::time::Instant;

const SAMPLES: usize = 64;
const WARMUP: usize = 6;

#[inline(always)]
fn read_tsc() -> u64 {
    #[cfg(target_arch = "x86_64")]
    {
        // SAFETY: `_rdtsc` is always available on x86-64.
        unsafe { core::arch::x86_64::_rdtsc() }
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        0
    }
}

fn run_bench(name: &str, iters: usize, mut body: impl FnMut()) {
    for _ in 0..WARMUP {
        for _ in 0..iters {
            body();
        }
    }

    let mut cyc_samples = [0u64; SAMPLES];
    let mut ns_x10_samples = [0u64; SAMPLES];

    for sample in 0..SAMPLES {
        let t0 = Instant::now();
        let c0 = read_tsc();
        for _ in 0..iters {
            body();
        }
        let c1 = read_tsc();
        let dt_ns = t0.elapsed().as_nanos();
        let cyc_x10 = (u128::from(c1.wrapping_sub(c0)) * 10) / (iters as u128);
        let ns_x10 = (dt_ns * 10) / (iters as u128);
        cyc_samples[sample] = u64::try_from(cyc_x10).unwrap_or(u64::MAX);
        ns_x10_samples[sample] = u64::try_from(ns_x10).unwrap_or(u64::MAX);
    }

    let mean_cyc_x10 = cyc_samples.iter().map(|&v| u128::from(v)).sum::<u128>() / (SAMPLES as u128);
    let mean_ns_x10 =
        ns_x10_samples.iter().map(|&v| u128::from(v)).sum::<u128>() / (SAMPLES as u128);
    cyc_samples.sort_unstable();
    ns_x10_samples.sort_unstable();
    let p50_cyc = cyc_samples[SAMPLES / 2];
    let p95_cyc = cyc_samples[(SAMPLES * 95) / 100];
    let p50_ns = ns_x10_samples[SAMPLES / 2];
    let p95_ns = ns_x10_samples[(SAMPLES * 95) / 100];

    println!(
        "NK-BENCH-R0 {name} iters={iters} p50_cyc={}.{} p95_cyc={}.{} mean_cyc={}.{} p50_ns={}.{} p95_ns={}.{} mean_ns={}.{}",
        p50_cyc / 10,
        p50_cyc % 10,
        p95_cyc / 10,
        p95_cyc % 10,
        mean_cyc_x10 / 10,
        mean_cyc_x10 % 10,
        p50_ns / 10,
        p50_ns % 10,
        p95_ns / 10,
        p95_ns % 10,
        mean_ns_x10 / 10,
        mean_ns_x10 % 10,
    );
}

fn make_desc(kind: u32, phys: u64, pages: u64) -> [u8; 48] {
    let mut d = [0u8; 48];
    d[0..4].copy_from_slice(&kind.to_le_bytes());
    d[8..16].copy_from_slice(&phys.to_le_bytes());
    d[24..32].copy_from_slice(&pages.to_le_bytes());
    d
}

/// Build a synthetic 32 KiB uncompressed LZX chunk (block type 3 = uncompressed)
/// or repeated-match verbatim stream for reproducible CI-independent LZX timing.
fn build_synthetic_lzx_chunk() -> Vec<u8> {
    struct BitWriter {
        buf: Vec<u8>,
        acc: u64,
        bits: u32,
    }
    impl BitWriter {
        fn new() -> Self {
            Self {
                buf: Vec::new(),
                acc: 0,
                bits: 0,
            }
        }
        fn write(&mut self, val: u32, n: u32) {
            self.acc = (self.acc << n) | u64::from(val & ((1u32 << n) - 1));
            self.bits += n;
            while self.bits >= 16 {
                self.bits -= 16;
                let w = ((self.acc >> self.bits) & 0xFFFF) as u16;
                self.buf.extend_from_slice(&w.to_le_bytes());
            }
        }
        fn finish(mut self) -> Vec<u8> {
            if self.bits > 0 {
                let w = ((self.acc << (16 - self.bits)) & 0xFFFF) as u16;
                self.buf.extend_from_slice(&w.to_le_bytes());
            }
            self.buf
        }
    }

    fn write_tree(bw: &mut BitWriter, lens: &[u8]) {
        // Pre-tree: 0:2 (00), 15:2 (01, delta 15 -> len 2 from 0),
        // 17:2 (10), 18:3 (110), 19:3 (111).
        let mut pre = [0u8; 20];
        pre[0] = 2;
        pre[15] = 2;
        pre[17] = 2;
        pre[18] = 3;
        pre[19] = 3;
        for &l in &pre {
            bw.write(u32::from(l), 4);
        }
        let mut i = 0;
        while i < lens.len() {
            let v = lens[i];
            let mut run = 1;
            while i + run < lens.len() && lens[i + run] == v {
                run += 1;
            }
            if v == 0 {
                while run >= 20 {
                    let take = run.min(51);
                    bw.write(0b110, 3); // sym 18
                    bw.write((take - 20) as u32, 5);
                    run -= take;
                }
                while run >= 4 {
                    let take = run.min(19);
                    bw.write(0b10, 2); // sym 17
                    bw.write((take - 4) as u32, 4);
                    run -= take;
                }
                while run > 0 {
                    bw.write(0b00, 2); // sym 0
                    run -= 1;
                }
            } else {
                // v == 2
                for _ in 0..run {
                    bw.write(0b01, 2); // sym 2 (delta 2 -> len 2)
                }
            }
            i += lens[i..].iter().take_while(|&&x| x == v).count();
        }
    }

    // 4 main symbols of len 2:
    //   sym 65 ('A') -> 00
    //   sym 66 ('B') -> 01
    //   sym 256 + (pos_slot=0)*8 + 7 (R0=1, secondary length header!) -> wait,
    //   simpler: sym 256 + 0*8 + 6 = 262 (R0=1, match_len=8) -> 10
    //   sym 256 + 4*8 + 6 = 294 (pos_slot=4, extra=1 bit, match_len=8) -> 11
    let mut main = [0u8; 256 + 30 * 8];
    main[65] = 2;
    main[66] = 2;
    main[262] = 2;
    main[294] = 2;
    let len_tbl = [0u8; 249];

    let mut bw = BitWriter::new();
    bw.write(1, 3); // block_type = 1 (verbatim)
    bw.write(1, 1); // default_size = 1 -> 32768 bytes
    write_tree(&mut bw, &main[..256]);
    write_tree(&mut bw, &main[256..]);
    write_tree(&mut bw, &len_tbl);

    // Emit 'A', 'B', 'A', 'B' (4 bytes), then repeat 8-byte R0/pos_slot-4 matches
    // until 32,768 bytes are produced: 4 + 4095 * 8 + 4 literals = 32,768 bytes.
    bw.write(0b00, 2); // 'A'
    bw.write(0b01, 2); // 'B'
    bw.write(0b00, 2); // 'A'
    bw.write(0b01, 2); // 'B'
    for step in 0..4095 {
        if step % 2 == 0 {
            // pos_slot 4 (base 4, extra 1 -> footer 0 -> off = 2), len 8
            bw.write(0b11, 2);
            bw.write(0, 1);
        } else {
            // R0 (off = 2), len 8
            bw.write(0b10, 2);
        }
    }
    bw.write(0b00, 2);
    bw.write(0b01, 2);
    bw.write(0b00, 2);
    bw.write(0b01, 2);
    bw.finish()
}

fn bench_kcore() {
    let mut stack = IrqlStack::<16>::new();
    run_bench("host.kcore.irql_stack_push_pop", 10_000, || {
        let tok = stack.push(black_box(0)).expect("push");
        let old = stack.pop(tok).expect("pop");
        black_box(old);
    });

    let mut held = Held::new();
    run_bench("host.kcore.held_acquire_release_4", 4_000, || {
        held.acquire(0x1000, 1).expect("acq1");
        held.acquire(0x2000, 3).expect("acq2");
        held.acquire(0x3000, 7).expect("acq3");
        held.acquire(0x4000, 12).expect("acq4");
        held.release(0x4000).expect("rel4");
        held.release(0x3000).expect("rel3");
        held.release(0x2000).expect("rel2");
        held.release(0x1000).expect("rel1");
        black_box(held.depth());
    });

    let lock = TicketLock::new();
    run_bench("host.kcore.ticket_lock_uncontended", 10_000, || {
        lock.lock();
        black_box(&lock);
        lock.unlock();
    });

    let mut count = 123_456_789_012u64;
    let freq = 3_686_400_000u64;
    run_bench("host.kcore.counter_to_time", 10_000, || {
        count = count.wrapping_add(1337);
        black_box(counter_to_time(black_box(count), black_box(freq)));
    });
}

fn bench_unwind() {
    // Realistic x64 function with prolog pushing rbx, rbp, rsi and sub rsp, 0x28.
    let mut img = vec![0u8; 0x2000];
    // UNWIND_INFO at RVA 0x1000: version=1, flags=0, prolog=10, codes=4, frame_reg=0
    img[0x1000] = 1;
    img[0x1001] = 10;
    img[0x1002] = 4;
    img[0x1003] = 0;
    // Code 0: offset 10, UWOP_ALLOC_SMALL (2), info=4 -> 40 bytes (0x28)
    img[0x1004] = 10;
    img[0x1005] = (4 << 4) | 2;
    // Code 1: offset 6, UWOP_PUSH_NONVOL (0), reg=6 (rsi)
    img[0x1006] = 6;
    img[0x1007] = 6 << 4;
    // Code 2: offset 4, UWOP_PUSH_NONVOL (0), reg=5 (rbp)
    img[0x1008] = 4;
    img[0x1009] = 5 << 4;
    // Code 3: offset 2, UWOP_PUSH_NONVOL (0), reg=3 (rbx)
    img[0x100A] = 2;
    img[0x100B] = 3 << 4;

    let func = x64::RuntimeFunction {
        begin: 0x0100,
        end: 0x0200,
        unwind: 0x1000,
    };
    let mut regs = x64::Regs {
        gpr: [0; 16],
        rip: 0x0001_4000_0140,
        xmm: [0; 10],
    };
    regs.gpr[x64::RSP] = 0x1000;
    let stack = [0xDEAD_BEEF_0000_1234u64; 32];
    run_bench("host.unwind.x64_step", 4_000, || {
        let mut read = |addr: u64| {
            let idx = ((addr.wrapping_sub(0x1000)) / 8) as usize;
            stack.get(idx).copied()
        };
        let u = x64::virtual_unwind(&img, &func, black_box(0x0140), &regs, &mut read)
            .expect("x64 unwind");
        black_box(u.regs.rip);
    });

    // ARM64 packed unwind entry: flag=1 (packed), len=32 insns (128B), reg_f=0,
    // reg_i=2 (x19,x20), h=0, cr=3 (chained fp/lr), frame_size=4 (64B).
    let packed: u32 = 1 | (32 << 2) | (2 << 16) | (3 << 21) | (4 << 23);
    let arm_func = arm64::FunctionEntry {
        begin: 0x0100,
        len: 128,
        unwind: arm64::UnwindData::Packed(packed),
    };
    let aregs = arm64::Regs {
        x: [0x1000; 12],
        sp: 0x1000,
        pc: 0x0001_4000_0140,
        d: [0; 8],
    };
    run_bench("host.unwind.arm64_packed_step", 4_000, || {
        let mut read = |addr: u64| {
            let idx = ((addr.wrapping_sub(0x1000)) / 8) as usize;
            stack.get(idx).copied()
        };
        let u = arm64::virtual_unwind(&[], &arm_func, black_box(0x0140), &aregs, &mut read)
            .expect("arm64 unwind");
        black_box(u.regs.pc);
    });
}

fn bench_frames() {
    // 16,384 frames = 64 MiB bitmap (256 u64 words).
    let mut bits = vec![0u64; 256];
    let mut fb = FrameBitmap::new(&mut bits, PageCount::new(16_384));
    run_bench("host.frames.release_reserve_64m", 200, || {
        fb.release(Pfn::new(256), PageCount::new(16_000));
        fb.reserve(Pfn::new(256), PageCount::new(16_000));
        black_box(fb.free_frames());
    });

    // Multi-frame + DMA-constrained allocation over 4,096 frames with busy islands.
    let mut bits2 = vec![0u64; 64];
    let mut fb2 = FrameBitmap::new(&mut bits2, PageCount::new(4096));
    fb2.release(Pfn::new(256), PageCount::new(3840));
    // Reserve every 37th frame in high half to force non-64-aligned scanning.
    for p in (2048..4096).step_by(37) {
        fb2.reserve(Pfn::new(p), PageCount::ONE);
    }
    let within = Within {
        lowest: Pfn::new(256),
        highest: Pfn::new(2047),
        align: PageCount::new(4),
        boundary: PageCount::new(64),
    };
    run_bench("host.frames.alloc_multi_within", 1_000, || {
        let a = fb2.alloc(PageCount::new(16)).expect("alloc16");
        let b = fb2
            .alloc_within(PageCount::new(8), &within)
            .expect("within8");
        assert!(fb2.dealloc(a, PageCount::new(16)));
        assert!(fb2.dealloc(b, PageCount::new(8)));
        black_box((a, b));
    });

    // 128 usable + 128 excluded descriptors (models large UEFI memory map).
    let mut usable = Vec::new();
    let mut excluded = Vec::new();
    for i in 0..128u64 {
        let base = (2 + i * 4) << 20;
        usable.push((Pa::new(base), PageCount::new(512)));
        excluded.push((Pa::new(base + 0x1000 * (i % 7)), PageCount::new(4)));
    }
    let layout =
        Layout::of_excluding(usable.iter().copied(), || excluded.iter().copied()).expect("layout");
    let mut bits3 = vec![0u64; layout.words];
    run_bench("host.frames.layout_excluding_256", 200, || {
        let l = Layout::of_excluding(usable.iter().copied(), || excluded.iter().copied())
            .expect("layout");
        let bm = l.build_excluding(&mut bits3, usable.iter().copied(), || {
            excluded.iter().copied()
        });
        black_box(bm.free_frames());
    });
}

fn bench_boot_logic() {
    // Realistic 160-descriptor UEFI memory map spanning 2 GiB with mixed regions.
    let mut map = Vec::new();
    for i in 0..128u64 {
        let base = i * (16 << 20);
        map.extend_from_slice(&make_desc(EFI_CONVENTIONAL, base, 4000));
        map.extend_from_slice(&make_desc(EFI_BOOT_DATA, base + 4000 * 4096, 64));
        if i % 4 == 0 {
            let kind = if i % 8 == 0 { EFI_RESERVED } else { EFI_MMIO };
            map.extend_from_slice(&make_desc(kind, base + 4064 * 4096, 32));
        }
    }
    run_bench("host.boot.mmap_block_and_page_kind", 20, || {
        let ram_map = RamMap::from_uefi(&map, 48);
        let mut acc = 0usize;
        for blk in 0..1024u64 {
            let kind = ram_map.block_ram_kind(blk << 21, 1 << 21);
            acc += kind as usize;
        }
        // Mixed block at 0x00F0_0000..0x0110_0000 (straddles conventional + BS + reserved).
        for pg in 0..512u64 {
            let kind = ram_map.page_ram_kind((7 << 21) + (pg << 12));
            acc += kind as usize;
        }
        black_box(acc);
    });

    let compressed = build_synthetic_lzx_chunk();
    let mut out = vec![0u8; 32_768];
    lzx::decompress_chunk(&compressed, &mut out).expect("synthetic LZX chunk valid");
    run_bench("host.boot.lzx_decompress_32k", 200, || {
        lzx::decompress_chunk(black_box(&compressed), &mut out).expect("lzx");
        black_box(out[0] ^ out[32_767]);
    });
}

fn main() {
    bench_kcore();
    bench_unwind();
    bench_frames();
    bench_boot_logic();
}
