# What Windows' ntdll.dll answers for run-time library routines that
# kernel drivers import and Microsoft documents in part or not at all.
# Each output line is a call and its answer; rtl-more.txt holds the lines
# Windows 10 19045.2006 printed, and lib/rtl/oracle_more_tests.rs makes
# the same calls of NK's routines.
#
#   powershell -ExecutionPolicy Bypass -File rtl-more.ps1
#
# Numbers are in hex. A bitmap is its ULONG64s, a text its UTF-16 units,
# other memory its bytes.

Add-Type -TypeDefinition @"
using System; using System.Linq; using System.Runtime.InteropServices;
public static class More {
  const string N = "ntdll.dll";
  [StructLayout(LayoutKind.Sequential)] struct BM { public ulong Size; public IntPtr Buffer; }
  [StructLayout(LayoutKind.Sequential)] struct STR { public ushort Length, Max; public IntPtr Buffer; }
  [DllImport(N)] static extern ulong RtlFindSetBitsEx(ref BM m, ulong count, ulong hint);
  [DllImport(N)] static extern ulong RtlFindClearBitsEx(ref BM m, ulong count, ulong hint);
  [DllImport(N)] static extern void RtlSetBitsEx(ref BM m, ulong start, ulong count);
  [DllImport(N)] static extern void RtlClearBitsEx(ref BM m, ulong start, ulong count);
  [DllImport(N)] static extern void RtlSetAllBitsEx(ref BM m);
  [DllImport(N)] static extern void RtlClearAllBitsEx(ref BM m);
  [DllImport(N)] static extern ulong RtlNumberOfSetBitsEx(ref BM m);
  [DllImport(N)] static extern uint RtlCrc32(byte[] data, UIntPtr length, uint initial);
  [DllImport(N)] static extern ulong RtlCrc64(byte[] data, UIntPtr length, ulong initial);
  [DllImport(N)] static extern byte RtlTimeToSecondsSince1980(ref long time, ref uint seconds);
  [DllImport(N)] static extern IntPtr RtlIpv4AddressToStringA(byte[] a, IntPtr s);
  [DllImport(N)] static extern IntPtr RtlIpv6AddressToStringA(byte[] a, IntPtr s);
  [DllImport(N)] static extern uint RtlIpv6StringToAddressA(IntPtr s, ref IntPtr end, byte[] a);
  [DllImport(N)] static extern IntPtr RtlIpv4AddressToStringW(byte[] a, IntPtr s);
  [DllImport(N)] static extern uint RtlIpv4StringToAddressW(IntPtr s, byte strict, ref IntPtr end, byte[] a);
  [DllImport(N)] static extern uint RtlIpv6StringToAddressW(IntPtr s, ref IntPtr end, byte[] a);
  [DllImport(N)] static extern uint RtlValidateUnicodeString(uint flags, IntPtr s);
  [DllImport(N)] static extern IntPtr RtlFindUnicodeSubstring(ref STR full, ref STR search, byte insensitive);
  [DllImport(N)] static extern uint RtlImageNtHeaderEx(uint flags, IntPtr b, ulong size, out IntPtr h);
  [DllImport(N)] static extern IntPtr RtlImageNtHeader(IntPtr b);
  [DllImport(N)] static extern uint RtlInitializeCorrelationVector(byte[] v, int version, byte[] guid);
  [DllImport(N)] static extern uint RtlIncrementCorrelationVector(byte[] v);
  [DllImport(N)] static extern uint RtlExtendCorrelationVector(byte[] v);
  [DllImport(N)] static extern uint RtlSidHashInitialize(IntPtr sids, uint count, IntPtr hash);
  [DllImport(N)] static extern uint RtlCopySidAndAttributesArray(uint count, IntPtr src, uint size, IntPtr dst, IntPtr area, out IntPtr rest, out uint left);
  [DllImport(N)] static extern void RtlCopyLuidAndAttributesArray(uint count, byte[] src, byte[] dst);
  [DllImport(N, CallingConvention=CallingConvention.Cdecl)] static extern int _ultow_s(uint v, byte[] b, UIntPtr size, int radix);
  [DllImport(N, CallingConvention=CallingConvention.Cdecl)] static extern int _i64tow_s(long v, byte[] b, UIntPtr size, int radix);
  [DllImport(N, CallingConvention=CallingConvention.Cdecl)] static extern int isdigit(int c);

  [DllImport(N)] static extern void RtlSetBitEx(ref BM m, ulong bit);
  [DllImport(N)] static extern void RtlClearBitEx(ref BM m, ulong bit);
  [DllImport(N)] static extern IntPtr RtlImageDirectoryEntryToData(IntPtr b, byte mapped, ushort entry, ref uint size);
  [DllImport(N)] static extern uint NtQueryInformationToken(IntPtr token, int kind, IntPtr buffer, uint length, out uint needed);
  [DllImport(N)] static extern uint NtQuerySystemInformation(int kind, byte[] buffer, uint length, out uint needed);
  [DllImport("kernel32.dll")] static extern IntPtr VirtualAlloc(IntPtr at, UIntPtr size, uint type, uint protect);
  [DllImport("kernel32.dll")] static extern bool VirtualProtect(IntPtr at, UIntPtr size, uint protect, out uint old);
  [DllImport("advapi32.dll", SetLastError=true)] static extern bool CreateRestrictedToken(IntPtr token, uint flags, uint n, IntPtr disable, uint m, IntPtr privileges, uint k, IntPtr restrict, out IntPtr made);

  static void Out(string f, params object[] a) { Console.WriteLine(String.Format(f, a)); }
  static string Hex(ulong[] w) { return String.Join(",", w.Select(x => x.ToString("x")).ToArray()); }
  static string Bytes(byte[] b) { return b.Length == 0 ? "-" : BitConverter.ToString(b).Replace("-", "").ToLower(); }
  static byte[] Read(IntPtr p, int n) { byte[] b = new byte[n]; Marshal.Copy(p, b, 0, n); return b; }
  static string Units(string s) { return s.Length == 0 ? "-" : String.Join(",", s.Select(c => ((int)c).ToString("x")).ToArray()); }
  static BM Map(ulong[] words, ulong size) {
    IntPtr p = Marshal.AllocHGlobal(4096);
    for (int i = 0; i < 512; i++) Marshal.WriteInt64(p, i * 8, 0);
    for (int i = 0; i < words.Length; i++) Marshal.WriteInt64(p, i * 8, unchecked((long)words[i]));
    BM m = new BM(); m.Size = size; m.Buffer = p; return m;
  }
  static ulong[] Words(BM m, int n) {
    ulong[] w = new ulong[n];
    for (int i = 0; i < n; i++) w[i] = unchecked((ulong)Marshal.ReadInt64(m.Buffer, i * 8));
    return w;
  }
  static void Find(ulong[] w, ulong size, ulong count, ulong hint) {
    BM m = Map(w, size);
    Out("find_set {0} {1:x} {2:x} {3:x} = {4:x}", Hex(w), size, count, hint, RtlFindSetBitsEx(ref m, count, hint));
    Out("find_clear {0} {1:x} {2:x} {3:x} = {4:x}", Hex(w), size, count, hint, RtlFindClearBitsEx(ref m, count, hint));
  }
  public static void Bitmaps() {
    ulong[] w = { 0x0003ff00000700f0, 0 };
    foreach (var f in new ulong[][] {
      new ulong[]{80,1,0}, new ulong[]{80,2,5}, new ulong[]{80,3,5}, new ulong[]{80,4,5}, new ulong[]{80,3,17},
      new ulong[]{80,4,47}, new ulong[]{80,3,48}, new ulong[]{80,10,41}, new ulong[]{80,10,45}, new ulong[]{80,1,60},
      new ulong[]{80,11,45}, new ulong[]{80,3,80}, new ulong[]{80,3,0xffffffffffffffff}, new ulong[]{80,0,0}, new ulong[]{80,0,13},
      new ulong[]{80,0,79}, new ulong[]{80,0,80}, new ulong[]{80,81,0}, new ulong[]{80,0xffffffffffffffff,5}, new ulong[]{0,1,0},
      new ulong[]{0,0,0}, new ulong[]{45,6,0}, new ulong[]{45,5,0}, new ulong[]{80,8,20}, new ulong[]{80,21,1}, new ulong[]{80,30,60} })
      Find(w, f[0], f[1], f[2]);
    uint seed = 1;
    Func<ulong> next = () => { seed = unchecked(seed * 1664525 + 1013904223); ulong h = seed >> 8; seed = unchecked(seed * 1664525 + 1013904223); return h << 40 ^ h << 16 ^ (seed >> 8); };
    foreach (ulong size in new ulong[] { 1, 7, 63, 64, 65, 127, 128, 129, 180 })
      for (int i = 0; i < 12; i++) {
        ulong[] r = { next() & next() | next() << 8, next() ^ next() << 12, next() | next() << 9 };
        Find(r, size, next() % 12 + 1, next() % (size + 2));
        BM m = Map(r, size); Out("count_set {0} {1:x} = {2:x}", Hex(r), size, RtlNumberOfSetBitsEx(ref m));
        ulong start = next() % size, count = next() % (size - start + 1);
        m = Map(r, size); RtlSetBitsEx(ref m, start, count); Out("set {0} {1:x} {2:x} {3:x} = {4}", Hex(r), size, start, count, Hex(Words(m, 4)));
        m = Map(r, size); RtlClearBitsEx(ref m, start, count); Out("clear {0} {1:x} {2:x} {3:x} = {4}", Hex(r), size, start, count, Hex(Words(m, 4)));
      }
    foreach (ulong size in new ulong[] { 0, 1, 63, 64, 65, 128, 180 }) {
      ulong[] r = { 0x5555555555555555, 0xaaaaaaaaaaaaaaaa, 0x123456789abcdef0 };
      BM m = Map(r, size); RtlSetAllBitsEx(ref m); Out("set_all {0} {1:x} = {2}", Hex(r), size, Hex(Words(m, 4)));
      m = Map(r, size); RtlClearAllBitsEx(ref m); Out("clear_all {0} {1:x} = {2}", Hex(r), size, Hex(Words(m, 4)));
      m = Map(r, size); Out("count_set {0} {1:x} = {2:x}", Hex(r), size, RtlNumberOfSetBitsEx(ref m));
    }
  }
  public static void Numbers() {
    foreach (var s in new string[] { "", "\0", "123456789", "The quick brown fox jumps over the lazy dog" })
      foreach (uint p in new uint[] { 0, 0x12345678, 0xffffffff }) {
        byte[] d = System.Text.Encoding.ASCII.GetBytes(s);
        Out("crc32 {0} {1:x} = {2:x}", Bytes(d), p, RtlCrc32(d, (UIntPtr)d.Length, p));
        Out("crc64 {0} {1:x} = {2:x}", Bytes(d), p, RtlCrc64(d, (UIntPtr)d.Length, p));
      }
    const long e = 119600064000000000;
    foreach (long t in new long[] { 0, -1, e - 1, e, e + 9999999, e + 10000000, 125962544967890000, e + 0xffffffffL * 10000000, e + 0xffffffffL * 10000000 + 9999999, e + 0x100000000L * 10000000, Int64.MaxValue, Int64.MinValue }) {
      long v = t; uint s = 0xeeeeeeee; byte ok = RtlTimeToSecondsSince1980(ref v, ref s);
      Out("since1980 {0:x} = {1:x} {2:x}", t, ok, s);
    }
    var digits = new System.Collections.Generic.List<string>();
    for (int c = -1; c < 256; c++) { int r = isdigit(c); if (r != 0) digits.Add(String.Format("{0:x}:{1:x}", c, r)); }
    Out("isdigit_all = {0}", String.Join(",", digits.ToArray()));
    foreach (uint v in new uint[] { 0, 7, 255, 0x7fffffff, 0x80000000, 0xffffffff })
      foreach (int radix in new int[] { 2, 8, 10, 16, 36, 0, 1, 37, -1 })
        foreach (int size in new int[] { 40, 11, 10, 2, 1, 0 }) {
          byte[] b = Enumerable.Repeat((byte)0xee, 80).ToArray(); int r = _ultow_s(v, b, (UIntPtr)(uint)size, radix);
          Out("ultow {0:x} {1:x} {2:x} = {3:x} {4}", v, size, radix, r, Bytes(b.Take(size * 2 + 2).ToArray()));
          b = Enumerable.Repeat((byte)0xee, 80).ToArray(); long l = unchecked((long)(int)v); r = _i64tow_s(l, b, (UIntPtr)(uint)size, radix);
          if (radix != 2) Out("i64tow {0:x} {1:x} {2:x} = {3:x} {4}", l, size, radix, r, Bytes(b.Take(size * 2 + 2).ToArray()));
        }
  }
  public static void Addresses() {
    foreach (var a in new byte[][] { new byte[]{0,0,0,0}, new byte[]{255,255,255,255}, new byte[]{192,168,1,20} }) {
      IntPtr p = Marshal.AllocHGlobal(80); for (int i = 0; i < 80; i++) Marshal.WriteByte(p, i, 0xee);
      long n = RtlIpv4AddressToStringA(a, p).ToInt64() - p.ToInt64(); Out("ipv4_a {0} = {1:x} {2}", Bytes(a), n, Bytes(Read(p, 17)));
      for (int i = 0; i < 80; i++) Marshal.WriteByte(p, i, 0xee);
      n = RtlIpv4AddressToStringW(a, p).ToInt64() - p.ToInt64(); Out("ipv4_w {0} = {1:x} {2}", Bytes(a), n / 2, Bytes(Read(p, 34)));
    }
    foreach (byte strict in new byte[] { 0, 1 })
      foreach (var t in new string[] { "1.2.3.4", "01.2.3.4", "1.2.3.04", "1.2.3.010", "1.2.3.08", "0x1.2.3.4", "00.0.0.0", "0.0.0.0", "1.2.3.0004", "1.2.3.256", "1.2.3", "1.2.3.", "1.2.3.4.", "1.2.3.4.5", "1.2.3.4 ", "1.2.3.4x", "1.2.3.4:5", "1", "4294967295", "4294967296", "1.16777215", "1.16777216", "1.2.65535", "1.2.65536", "256.1", "", ".", "1..2", "x", "0x", "0xg", "1.2.3.0x", "09", "1.2.3.4a", "0X7f.1", new String('0', 130) + "1.2.3.4" }) {
        byte[] a = Enumerable.Repeat((byte)0xee, 4).ToArray(); IntPtr p = Marshal.StringToHGlobalUni(t), e = IntPtr.Zero;
        uint st = RtlIpv4StringToAddressW(p, strict, ref e, a);
        Out("ipv4_from_w {0} {1} = {2:x8} {3} {4}", strict, Units(t), st, e == IntPtr.Zero ? "-" : ((e.ToInt64() - p.ToInt64()) / 2).ToString("x"), st == 0 ? Bytes(a) : "-");
      }
    foreach (var t in new string[] { "00000000000000000200 5efe01020304", "fe800000000000000200 5efe01020304", "20010db8000000010000 5efe01020304", "20010db8000000010200 5efe01020304", "20010db8000000010300 5efe01020304", "20010db8000000010100 5efe01020304", "20010db8000000010000 5efe00000000",
        "0000000000000000ffff 000000000000", "0000000000000000ffff 000000000001", "0000000000000000ffff 000000010000", "00000000000000000000 ffff00000000", "00000000000000000000 ffff00000001", "00000000000000000000 000000000002", "00000000000000000000 000000010000", "00000000000000000000 00000000ffff", "00000000000000000000 000100000001", "00010000000000000000 5efe00000000",
        "0000000000000001ffff 000001020304", "00000000000000000000 5efe01020304" }) {
      byte[] a = Enumerable.Range(0, 16).Select(i => Convert.ToByte(t.Replace(" ", "").Substring(i * 2, 2), 16)).ToArray(); IntPtr p = Marshal.AllocHGlobal(80); for (int i = 0; i < 80; i++) Marshal.WriteByte(p, i, 0xee);
      long n = RtlIpv6AddressToStringA(a, p).ToInt64() - p.ToInt64(); Out("ipv6_a {0} = {1:x} {2}", Bytes(a), n, Bytes(Read(p, (int)n + 2)));
    }
    foreach (var t in new string[] { "::", "::1", "1::", "fe80::1", "2001:db8:0:0:1:0:0:1", "2001:db8:0:1:1:1:1:1", "1:2:3:4:5:6:7:8", "::ffff:1.2.3.4", "::1.2.3.4", "::ffff:0:1.2.3.4", "fe80::5efe:1.2.3.4",
        "1:0:0:2:0:0:0:3", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "", ":", ":::", "1", "1:2:3:4:5:6:7", "1:2:3:4:5:6:7:8:9", "12345::", "1::2::3", "::g", "::1%4", "::1/64", "[::1]", "::1 ", " ::1", "::1.2.3", "::1.2.3.256", "::1.2.3.4.5",
        "1:2:3:4:5:6:1.2.3.4", "1:2:3:4:5:6:7:1.2.3.4", "::1:", "1:", "ABCD::ef", "::00001", "::01.2.3.4", "::1.2.3.04", "\u00ff::", "::1\u00ff",
        "::1.2.3.010", "::1.2.3.08", "::1.2.3.0x4", "::0001.2.3.4", "::1.2.3.0004", "::1.2.3.00004", "::1234.2.3.4", "::1.2.3.4x", "::1.2.3.", "::1.2..4", "::1.2.3:4", "::.1", "1::2:", "1::2::", "1::2:g", "::1.2.3.4:5", "::1.2.3.4::", "::ffff:1.2", "::a.2.3.4", "::1.a.3.4", "::1a.2.3.4", "1.2.3.4",
        "1:2:3:4:5:6:7::", "::2:3:4:5:6:7:8", "1::3:4:5:6:7:8", "1:2:3:4:5:6:7:8::", "1:2:3:4:5:6:7::8", "::1:2:3:4:5:6:7:8", "1:2:3:4:5:6:7:8:", "1:2:3:4:5:6:7:8.", "1:2:3:4:5:6:7:8.1", "1:2:3:4:5::1.2.3.4", "1:2:3:4::6:1.2.3.4", "1:2:3:4:5:6::1.2.3.4", "1:2:3:4:5:1.2.3.4", "1:2:3:4:5:6:7:89abc", "::12345", "::1g", "1:g", "1:2:3:4:5:6:7:", "1::2.", "1:::2",
        "::1.256.3.4", "::256.2.3.4", "::1.2.0003.4", "::12a45.1", "::12345g", "::12345%", "::12345:1", "::1.2.3.256:", "::1.2.3.256.1", "::1.2.3.256x", "::1.256x", "::1.2.3.0004x", "1:2:3:4:5:6:7:12345:", "1:2:3:4:5:6:7:12345.", "::123456789:1", "::1.99999999999.3.4", "::" + new String('1', 130) + ":1", "::" + new String('1', 130), "::1." + new String('2', 130) + ".3.4" }) {
      byte[] a = Enumerable.Repeat((byte)0xee, 16).ToArray(), w = Enumerable.Repeat((byte)0xee, 16).ToArray(); IntPtr none = (IntPtr)1, e = none;
      byte[] raw = t.Select(c => (byte)c).Concat(new byte[]{0}).ToArray(); IntPtr p = Marshal.AllocHGlobal(raw.Length); Marshal.Copy(raw, 0, p, raw.Length);
      uint st = RtlIpv6StringToAddressA(p, ref e, a); if (st == 0) Out("ipv6_from_a {0} = {1:x8} {2:x} {3}", Units(t), st, e.ToInt64() - p.ToInt64(), Bytes(a)); else Out("ipv6_from_a {0} = {1:x8} {2}", Units(t), st, e == none ? "-" : (e.ToInt64() - p.ToInt64()).ToString("x"));
      p = Marshal.StringToHGlobalUni(t); e = none; uint sw = RtlIpv6StringToAddressW(p, ref e, w); if (sw == 0) Out("ipv6_from_w {0} = {1:x8} {2:x} {3}", Units(t), sw, (e.ToInt64() - p.ToInt64()) / 2, Bytes(w)); else Out("ipv6_from_w {0} = {1:x8} {2}", Units(t), sw, e == none ? "-" : ((e.ToInt64() - p.ToInt64()) / 2).ToString("x"));
      if (st == 0) { p = Marshal.AllocHGlobal(80); for (int i = 0; i < 80; i++) Marshal.WriteByte(p, i, 0xee);
        long n = RtlIpv6AddressToStringA(a, p).ToInt64() - p.ToInt64(); Out("ipv6_a {0} = {1:x} {2}", Bytes(a), n, Bytes(Read(p, (int)n + 2))); }
    }
  }
  public static void Strings() {
    // Flags, then Length, MaximumLength and whether there is a buffer.
    Action<uint, int, int, int> val = (flags, l, m, b) => {
      IntPtr p = IntPtr.Zero; if (l >= 0) { STR s = new STR(); s.Length = (ushort)l; s.Max = (ushort)m; s.Buffer = b == 0 ? IntPtr.Zero : Marshal.AllocHGlobal(0x10010); p = Marshal.AllocHGlobal(16); Marshal.StructureToPtr(s, p, false); }
      Out("validate {0:x} {1} = {2:x8}", flags, l < 0 ? "-" : String.Format("{0:x},{1:x},{2}", l, m, b), RtlValidateUnicodeString(flags, p)); };
    foreach (uint f in new uint[] { 0, 1, 0x100, 0x80000000 })
      foreach (var c in new int[][] { new int[]{-1,0,0}, new int[]{0,0,0}, new int[]{0,2,0}, new int[]{0,0,1}, new int[]{2,2,0}, new int[]{4,8,1}, new int[]{8,8,1}, new int[]{8,4,1}, new int[]{3,8,1}, new int[]{4,9,1}, new int[]{0xfffe,0xfffe,1}, new int[]{0xffff,0xffff,1} })
        val(f, c[0], c[1], c[2]);
    foreach (var t in new string[][] { new string[]{"hello world","o"}, new string[]{"hello world","WORLD"}, new string[]{"hello world","world"}, new string[]{"hello",""}, new string[]{"",""}, new string[]{"","a"}, new string[]{"abc","abcd"}, new string[]{"aaab","aab"}, new string[]{"abc","abc"}, new string[]{"\u00e9t\u00e9","\u00c9T"} })
      foreach (byte ci in new byte[] { 0, 1 }) {
        STR a = new STR(), b = new STR(); a.Length = a.Max = (ushort)(t[0].Length * 2); b.Length = b.Max = (ushort)(t[1].Length * 2); a.Buffer = Marshal.StringToHGlobalUni(t[0]); b.Buffer = Marshal.StringToHGlobalUni(t[1]);
        IntPtr r = RtlFindUnicodeSubstring(ref a, ref b, ci); Out("substring {0} {1} {2} = {3}", Units(t[0]), Units(t[1]), ci, r == IntPtr.Zero ? "-" : ((r.ToInt64() - a.Buffer.ToInt64()) / 2).ToString("x"));
      }
  }
  // An image: whether it starts with MZ, e_lfanew, whether PE is there.
  public static void Images() {
    IntPtr p = Marshal.AllocHGlobal(0x3000);
    foreach (uint flags in new uint[] { 0, 1, 2, 3, 4, 8, 0x80000000 }) foreach (int mz in new int[] { 1, 0 }) foreach (uint lfa in new uint[] { 0, 4, 0x3c, 0x40, 0x80, 0x81, 0xf00, 0x1000 }) foreach (int pe in new int[] { 1, 0 })
      foreach (ulong size in new ulong[] { 0, 0x3f, 0x40, 0x84, 0x98, 0x187, 0x188, 0x1000, 0x1018, 0x2000 }) {
        if ((mz == 0 || pe == 0) && size != 0x2000) continue;
        for (int i = 0; i < 0x3000; i += 8) Marshal.WriteInt64(p, i, 0);
        if (mz == 1) Marshal.WriteInt16(p, 0, 0x5a4d);
        Marshal.WriteInt32(p, 0x3c, (int)lfa); if (pe == 1) Marshal.WriteInt32(p, (int)lfa, 0x4550);
        if (Marshal.ReadInt32(p, 0x3c) != (int)lfa) continue;
        IntPtr h; uint st = RtlImageNtHeaderEx(flags, p, size, out h);
        Out("nt_header {0:x} {1} {2:x} {3} {4:x} = {5:x8} {6}", flags, mz, lfa, pe, size, st, h == IntPtr.Zero ? "-" : (h.ToInt64() - p.ToInt64()).ToString("x"));
        if (flags == 0 && size == 0x2000) { IntPtr o = RtlImageNtHeader(p); Out("nt_header_old {0} {1:x} {2} = {3}", mz, lfa, pe, o == IntPtr.Zero ? "-" : (o.ToInt64() - p.ToInt64()).ToString("x")); }
      }
    IntPtr q; uint sq;
    foreach (uint flags in new uint[] { 0, 1 }) foreach (long b in new long[] { 0, -1 }) { q = new IntPtr(1); sq = RtlImageNtHeaderEx(flags, new IntPtr(b), 0x2000, out q); Out("nt_header_at {0:x} {1:x} = {2:x8} {3:x}", flags, b, sq, q.ToInt64()); }
  }
  static string Vec(byte[] v) { int n = Array.IndexOf(v, (byte)0, 1); return String.Format("{0:x} {1}", v[0], n <= 1 ? "-" : System.Text.Encoding.ASCII.GetString(v, 1, n - 1)); }
  static byte[] Made(int version, string s) { byte[] v = new byte[130]; v[0] = (byte)version; System.Text.Encoding.ASCII.GetBytes(s).CopyTo(v, 1); return v; }
  public static void Vectors() {
    byte[][] guids = { new byte[16], Enumerable.Range(0, 16).Select(x => (byte)(x * 17)).ToArray(), Enumerable.Repeat((byte)0xff, 16).ToArray(), Enumerable.Range(1, 16).Select(x => (byte)x).ToArray() };
    foreach (int ver in new int[] { 0, 1, 2, 3, -1 }) {
      foreach (var g in guids) { byte[] v = Enumerable.Repeat((byte)0xee, 130).ToArray(); uint st = RtlInitializeCorrelationVector(v, ver, g); Out("cv_init {0:x} {1} = {2:x8} {3}", ver, Bytes(g), st, st == 0 ? Vec(v) : Bytes(v.Take(2).ToArray())); }
      byte[] n = new byte[130]; uint sn = RtlInitializeCorrelationVector(n, ver, null); Out("cv_init {0:x} - = {1:x8} {2:x} {3:x}", ver, sn, n[0], Math.Max(0, Array.IndexOf(n, (byte)0, 1) - 1));
    }
    string b1 = "ABCDEFGHIJKLMNOP", b2 = "ABCDEFGHIJKLMNOPQRSTUV";
    foreach (int ver in new int[] { 0, 1, 2, 3 })
      foreach (string b in new string[] { b1, b2 })
        foreach (string s in new string[] { "", ".", ".0", ".1", ".9", ".99", ".4294967294", ".4294967295", ".4294967296", ".0.0", ".1.9", ".x", ".1x", "..1", ".0!", ".01", ".-1", ".+1", ". 1", "." + String.Join(".", Enumerable.Repeat("9", 22).ToArray()) + "9", "." + String.Join(".", Enumerable.Repeat("9", 22).ToArray()) + "99",
            "." + String.Join(".", Enumerable.Repeat("8", 22).ToArray()) + "88",
            "." + String.Join(".", Enumerable.Repeat("1", 22).ToArray()), "." + String.Join(".", Enumerable.Repeat("9", 22).ToArray()), "." + String.Join(".", Enumerable.Repeat("9", 23).ToArray()), ".1" + String.Join("", Enumerable.Repeat(".9", 22).ToArray()),
            "." + String.Join(".", Enumerable.Repeat("9", 20).ToArray()), "." + String.Join(".", Enumerable.Repeat("9", 52).ToArray()), "." + String.Join(".", Enumerable.Repeat("9", 51).ToArray()), "." + String.Join(".", Enumerable.Repeat("99", 35).ToArray()), "." + String.Join(".", Enumerable.Repeat("1", 53).ToArray()) }) {
          if (b.Length + s.Length > 128) continue;
          byte[] v = Made(ver, b + s); uint st = RtlIncrementCorrelationVector(v); Out("cv_inc {0:x} {1} = {2:x8} {3}", ver, b + s, st, Vec(v));
          v = Made(ver, b + s); st = RtlExtendCorrelationVector(v); Out("cv_ext {0:x} {1} = {2:x8} {3}", ver, b + s, st, Vec(v));
        }
    foreach (string s in new string[] { "", "ABC.1", "ABCDEFGHIJKLMNO!.1", "ABCDEFGHIJKLMNO=.1" }) { byte[] v = Made(1, s); uint st = RtlIncrementCorrelationVector(v); Out("cv_inc 1 {0} = {1:x8} {2}", s == "" ? "-" : s, st, Vec(v)); v = Made(1, s); st = RtlExtendCorrelationVector(v); Out("cv_ext 1 {0} = {1:x8} {2}", s == "" ? "-" : s, st, Vec(v)); }
  }
  // Whether an operation writes past the first `k` bytes of a bitmap: the
  // rest of its first words can be read and not written.
  [System.Runtime.ExceptionServices.HandleProcessCorruptedStateExceptions, System.Security.SecurityCritical]
  static bool Faults(Action a) { try { a(); return false; } catch (AccessViolationException) { return true; } }
  delegate void BitmapCall(ref BM m);
  static void Width(string name, ulong size, int most, BitmapCall call) {
    string wrote = "";
    for (int k = 1; k <= most; k++) {
      IntPtr p = VirtualAlloc(IntPtr.Zero, (UIntPtr)0x2000u, 0x3000, 4); uint old;
      VirtualProtect(new IntPtr(p.ToInt64() + 0x1000), (UIntPtr)0x1000u, 2, out old);
      BM m = new BM(); m.Size = size; m.Buffer = new IntPtr(p.ToInt64() + 0x1000 - k);
      wrote += Faults(() => call(ref m)) ? "x" : "-";
    }
    Out("width {0} = {1}", name, wrote);
  }
  public static void Widths() {
    Width("set_0_8", 128, 9, (ref BM m) => RtlSetBitsEx(ref m, 0, 8));
    Width("set_1_3", 128, 9, (ref BM m) => RtlSetBitsEx(ref m, 1, 3));
    Width("set_4_8", 128, 9, (ref BM m) => RtlSetBitsEx(ref m, 4, 8));
    Width("set_0_32", 128, 9, (ref BM m) => RtlSetBitsEx(ref m, 0, 32));
    Width("set_0_40", 128, 9, (ref BM m) => RtlSetBitsEx(ref m, 0, 40));
    Width("clear_0_8", 128, 9, (ref BM m) => RtlClearBitsEx(ref m, 0, 8));
    Width("clear_1_3", 128, 9, (ref BM m) => RtlClearBitsEx(ref m, 1, 3));
    Width("clear_4_8", 128, 9, (ref BM m) => RtlClearBitsEx(ref m, 4, 8));
    Width("clear_0_40", 128, 9, (ref BM m) => RtlClearBitsEx(ref m, 0, 40));
    Width("set_bit_0", 128, 9, (ref BM m) => RtlSetBitEx(ref m, 0));
    Width("clear_bit_0", 128, 9, (ref BM m) => RtlClearBitEx(ref m, 0));
    Width("set_all_8", 8, 9, (ref BM m) => RtlSetAllBitsEx(ref m));
    Width("set_all_40", 40, 9, (ref BM m) => RtlSetAllBitsEx(ref m));
    Width("clear_all_8", 8, 9, (ref BM m) => RtlClearAllBitsEx(ref m));
  }
  public static void Directories() {
    // A PE32+ image whose headers start at `at`, as `kind` says: whole,
    // without its signature, or its directory 1 (0x30 bytes at 0x300)
    // empty or past the directories it says it has, or with an optional
    // header of fewer bytes than its fields take.
    foreach (string kind in new string[] { "whole", "unsigned", "empty", "few", "no_mz", "optional_0", "optional_70", "optional_78", "optional_80" })
      foreach (int at in new int[] { 4, 0x20, 0x40, 0x80 })
        foreach (byte mapped in new byte[] { 0, 1 }) {
          IntPtr p = VirtualAlloc(IntPtr.Zero, (UIntPtr)0x2000u, 0x3000, 4); int o = at + 24;
          Marshal.WriteInt16(p, at + 4, unchecked((short)0x8664)); Marshal.WriteInt16(p, at + 20, kind.StartsWith("optional_") ? Convert.ToInt16(kind.Substring(9), 16) : (short)240); Marshal.WriteInt16(p, o, 0x20b);
          Marshal.WriteInt32(p, o + 56, 0x2000); Marshal.WriteInt32(p, o + 60, 0x400); Marshal.WriteInt32(p, o + 108, kind == "few" ? 1 : 16);
          if (kind != "empty") { Marshal.WriteInt32(p, o + 120, 0x300); Marshal.WriteInt32(p, o + 124, 0x30); }
          if (kind != "no_mz") Marshal.WriteInt16(p, 0, 0x5a4d);
          Marshal.WriteInt32(p, 0x3c, at); if (kind != "unsigned") Marshal.WriteInt32(p, at, 0x4550);
          uint size = 0xeeeeeeee; long d = RtlImageDirectoryEntryToData(p, mapped, 1, ref size).ToInt64();
          Out("directory {0} {1:x} {2} = {3} {4:x}", kind, at, mapped, d == 0 ? "-" : (d - p.ToInt64()).ToString("x"), size);
        }
  }
  static void Hash(string which, IntPtr h) {
    uint n = unchecked((uint)Marshal.ReadInt32(h)); IntPtr sids = Marshal.ReadIntPtr(h, 8), made = Marshal.AllocHGlobal(0x110);
    RtlSidHashInitialize(sids, n, made);
    Out("token_hash {0} = {1} {2} {3}", which, n == 0 ? "none" : "some", sids == IntPtr.Zero ? "null" : "array", Bytes(Read(h, 0x110).Skip(16).ToArray()) == Bytes(Read(made, 0x110).Skip(16).ToArray()) ? "same" : "differs");
  }
  public static void Tokens() {
    IntPtr own = System.Security.Principal.WindowsIdentity.GetCurrent(System.Security.Principal.TokenAccessLevels.AllAccess).Token, tight, mem;
    IntPtr limit = Pairs(new string[] { "S-1-1-0", "S-1-5-32-545" }, out mem); Marshal.WriteInt64(limit, 8, 0); Marshal.WriteInt64(limit, 24, 0);
    if (!CreateRestrictedToken(own, 0, 0, IntPtr.Zero, 0, IntPtr.Zero, 2, limit, out tight)) { Out("token_restricted = {0:x}", Marshal.GetLastWin32Error()); return; }
    foreach (IntPtr t in new IntPtr[] { own, tight }) {
      IntPtr b = Marshal.AllocHGlobal(0x10000); uint needed; uint st = NtQueryInformationToken(t, 22, b, 0x10000, out needed); string name = t == own ? "own" : "restricted";
      Out("token_access {0} = {1:x8}", name, st);
      Hash(name + "_sids", Marshal.ReadIntPtr(b, 0)); Hash(name + "_restricted", Marshal.ReadIntPtr(b, 8));
      if (Marshal.ReadIntPtr(b, 64) == IntPtr.Zero) Out("token_hash {0}_capabilities = absent", name); else Hash(name + "_capabilities", Marshal.ReadIntPtr(b, 64));
    }
  }
  public static void TimeZone() {
    byte[] b = new byte[48]; uint needed; uint st = NtQuerySystemInformation(3, b, 48, out needed);
    IntPtr shared = new IntPtr(0x7ffe0000); long bias = BitConverter.ToInt64(b, 16);
    Out("time_of_day = {0:x8} {1} {2} {3}", st, bias == Marshal.ReadInt64(shared, 0x20) ? "shared bias" : "other bias", bias == 0 ? "zero" : "not zero", BitConverter.ToInt32(b, 24) == Marshal.ReadInt32(shared, 0x240) ? "shared id" : "other id");
  }
  static byte[] Sid(string s) { var x = new System.Security.Principal.SecurityIdentifier(s); byte[] b = new byte[x.BinaryLength]; x.GetBinaryForm(b, 0); return b; }
  static IntPtr Pairs(string[] sids, out IntPtr mem) {
    IntPtr p = Marshal.AllocHGlobal(16 * sids.Length + 16); mem = Marshal.AllocHGlobal(80 * sids.Length + 80);
    for (int i = 0; i < sids.Length; i++) { byte[] b = Sid(sids[i]); IntPtr at = new IntPtr(mem.ToInt64() + 80 * i); Marshal.Copy(b, 0, at, b.Length); Marshal.WriteIntPtr(p, 16 * i, at); Marshal.WriteInt64(p, 16 * i + 8, 0x1110 + i); }
    return p;
  }
  public static void Sids() {
    string[] few = { "S-1-1-0", "S-1-5-18", "S-1-5-32-544", "S-1-5-21-1-2-3-500", "S-1-5-21-1-2-3-1001", "S-1-0-0", "S-1-16-12288" };
    string[] many = Enumerable.Range(0, 70).Select(i => "S-1-5-21-7-8-9-" + (i * 37)).ToArray();
    foreach (var set in new string[][] { new string[0], few, many }) {
      IntPtr mem, p = Pairs(set, out mem), h = Marshal.AllocHGlobal(0x110); for (int i = 0; i < 0x110; i++) Marshal.WriteByte(h, i, 0xee);
      uint st = RtlSidHashInitialize(p, (uint)set.Length, h); ulong[] w = new ulong[32]; for (int i = 0; i < 32; i++) w[i] = unchecked((ulong)Marshal.ReadInt64(h, 16 + 8 * i));
      Out("sid_hash {0} = {1:x8} {2:x} {3} {4}", set.Length == 0 ? "-" : String.Join(",", set), st, Marshal.ReadInt32(h), Marshal.ReadIntPtr(h, 8) == p ? "same" : Marshal.ReadIntPtr(h, 8) == IntPtr.Zero ? "null" : "other", Hex(w));
    }
    IntPtr h0 = Marshal.AllocHGlobal(0x110); for (int i = 0; i < 0x110; i++) Marshal.WriteByte(h0, i, 0xee); IntPtr m0, p0 = Pairs(few, out m0);
    Out("sid_hash_null_sids = {0:x8} {1}", RtlSidHashInitialize(IntPtr.Zero, 0, h0), Bytes(Read(h0, 24)));
    Out("sid_hash_null_hash = {0:x8}", RtlSidHashInitialize(p0, 7, IntPtr.Zero));
    foreach (uint size in new uint[] { 200, 0x9c, 0x9b, 0x9a, 40, 13, 12, 11, 0 }) {
      IntPtr mem, p = Pairs(few, out mem), d = Marshal.AllocHGlobal(200), a = Marshal.AllocHGlobal(256), rest; uint left; for (int i = 0; i < 200; i++) Marshal.WriteByte(d, i, 0xee); for (int i = 0; i < 256; i++) Marshal.WriteByte(a, i, 0xee);
      uint st = RtlCopySidAndAttributesArray(7, p, size, d, a, out rest, out left);
      string at = String.Join(",", Enumerable.Range(0, 7).Select(i => { long x = Marshal.ReadInt64(d, 16 * i); return x == unchecked((long)0xeeeeeeeeeeeeeeee) ? "-" : String.Format("{0:x}:{1:x}", x - a.ToInt64(), Marshal.ReadInt32(d, 16 * i + 8)); }).ToArray());
      Out("copy_sids {0} {1:x} = {2:x8} {3} {4:x} {5} {6}", String.Join(",", few), size, st, st != 0 ? "-" : (rest.ToInt64() - a.ToInt64()).ToString("x"), st != 0 ? 0 : left, at, Bytes(Read(a, 208)));
    }
    byte[] src = Enumerable.Range(0, 48).Select(x => (byte)x).ToArray(), dst = Enumerable.Repeat((byte)0xee, 48).ToArray(); RtlCopyLuidAndAttributesArray(3, src, dst); Out("copy_luids 3 {0} = {1}", Bytes(src), Bytes(dst));
  }
}
"@
[More]::Bitmaps()
[More]::Numbers()
[More]::Addresses()
[More]::Strings()
[More]::Images()
[More]::Vectors()
[More]::Sids()
[More]::Widths()
[More]::Directories()
[More]::Tokens()
[More]::TimeZone()
