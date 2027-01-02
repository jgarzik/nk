# What Windows 10 19045.2006 does for NtQueryTimerResolution,
# NtSetTimerResolution (clamping, per-process release, STATUS_TIMER_RESOLUTION_NOT_SET
# output writes, null/read-only CurrentResolution rollback), and
# NtQuerySystemInformation(SystemProcessorPerformanceInformation = 8) buffer
# length validation. timer.txt holds the lines Windows 10 19045.2006 printed.
#
#   powershell -ExecutionPolicy Bypass -File timer.ps1

Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;

public static class TimerOracle {
  [DllImport("ntdll.dll")]
  static extern uint NtQueryTimerResolution(out uint maxRes, out uint minRes, out uint curRes);
  [DllImport("ntdll.dll", EntryPoint="NtQueryTimerResolution")]
  static extern uint NtQueryTimerResolutionRaw(IntPtr maxRes, IntPtr minRes, IntPtr curRes);
  [DllImport("ntdll.dll")]
  static extern uint NtSetTimerResolution(uint desired, byte setRes, out uint curRes);
  [DllImport("ntdll.dll", EntryPoint="NtSetTimerResolution")]
  static extern uint NtSetTimerResolutionRaw(uint desired, byte setRes, IntPtr curRes);
  [DllImport("ntdll.dll")]
  static extern uint NtQuerySystemInformation(uint cls, IntPtr buf, uint len, out uint retLen);
  [DllImport("kernel32.dll")]
  static extern IntPtr VirtualAlloc(IntPtr addr, UIntPtr size, uint type, uint prot);
  [DllImport("kernel32.dll")]
  static extern bool VirtualFree(IntPtr addr, UIntPtr size, uint type);

  public static void Run() {
    uint mx = 0, mn = 0, cur = 0;
    uint st = NtQueryTimerResolution(out mx, out mn, out cur);
    Console.WriteLine("query_init: st=0x{0:x8} max={1} min={2} cur={3}", st, mx, mn, cur);

    IntPtr g = Marshal.AllocHGlobal(16);
    Console.WriteLine("query_null_max: 0x{0:x8}", NtQueryTimerResolutionRaw(IntPtr.Zero, g, g));
    Console.WriteLine("query_null_min: 0x{0:x8}", NtQueryTimerResolutionRaw(g, IntPtr.Zero, g));
    Console.WriteLine("query_null_cur: 0x{0:x8}", NtQueryTimerResolutionRaw(g, g, IntPtr.Zero));

    uint outv = 0xDEADBEEF;
    st = NtSetTimerResolution(10000, 0, out outv);
    Console.WriteLine("release_unset: st=0x{0:x8} out={1}", st, outv);

    Console.WriteLine("set_null_ptr_disable: 0x{0:x8}", NtSetTimerResolutionRaw(10000, 0, IntPtr.Zero));
    Console.WriteLine("set_null_ptr_enable: 0x{0:x8}", NtSetTimerResolutionRaw(5000, 1, IntPtr.Zero));
    NtQueryTimerResolution(out mx, out mn, out cur);
    Console.WriteLine("after_null_enable: cur={0}", cur);

    IntPtr ro = VirtualAlloc(IntPtr.Zero, (UIntPtr)4096, 0x3000, 0x02);
    Console.WriteLine("set_ro_ptr_enable: 0x{0:x8}", NtSetTimerResolutionRaw(5000, 1, ro));
    NtQueryTimerResolution(out mx, out mn, out cur);
    Console.WriteLine("after_ro_enable: cur={0}", cur);

    // Replace and release into read-only pointer preserve prior 10000 request.
    st = NtSetTimerResolution(10000, 1, out outv);
    Console.WriteLine("set_10000: st=0x{0:x8} out={1}", st, outv);
    Console.WriteLine("replace_5000_ro: 0x{0:x8}", NtSetTimerResolutionRaw(5000, 1, ro));
    NtQueryTimerResolution(out mx, out mn, out cur);
    Console.WriteLine("after_replace_ro: cur={0}", cur);
    Console.WriteLine("release_ro: 0x{0:x8}", NtSetTimerResolutionRaw(0, 0, ro));
    NtQueryTimerResolution(out mx, out mn, out cur);
    Console.WriteLine("after_release_ro: cur={0}", cur);
    VirtualFree(ro, UIntPtr.Zero, 0x8000);

    foreach (uint d in new uint[] { 0, 1000, 5000, 10000, 500000 }) {
      outv = 0;
      st = NtSetTimerResolution(d, 1, out outv);
      Console.WriteLine("set({0},1): st=0x{1:x8} out={2}", d, st, outv);
    }
    outv = 0;
    st = NtSetTimerResolution(0, 0, out outv);
    Console.WriteLine("release_after_sets(0,0): st=0x{0:x8} out={1}", st, outv);
    outv = 0xDEADBEEF;
    st = NtSetTimerResolution(0, 0, out outv);
    Console.WriteLine("release_twice(0,0): st=0x{0:x8} out={1}", st, outv);

    IntPtr buf = Marshal.AllocHGlobal(4096);
    foreach (uint len in new uint[] { 0, 47, 48, 49, 96, 144, 192, 193, 240, 241, 4080, 4096 }) {
      uint rl = 0;
      st = NtQuerySystemInformation(8, buf, len, out rl);
      Console.WriteLine("sysinfo8(len={0}): st=0x{1:x8} ret={2}", len, st, rl);
    }
    Marshal.FreeHGlobal(buf);
    Marshal.FreeHGlobal(g);
  }
}
"@
[TimerOracle]::Run()
