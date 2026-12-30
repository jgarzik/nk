# What Windows' ntdll.dll answers where Microsoft's documentation of a
# run-time library routine stops. Each output line is a call and its
# answer; rtl.txt holds the lines Windows 10 19045.2006 printed, and
# lib/rtl/oracle_tests.rs makes the same calls of NK's routines.
#
#   powershell -ExecutionPolicy Bypass -File rtl.ps1
#
# Numbers are in hex. A bitmap is its ULONGs, a text its UTF-16 units.

Add-Type -TypeDefinition @"
using System; using System.Linq; using System.Runtime.InteropServices;
public static class Rtl {
  const string N = "ntdll.dll";
  [StructLayout(LayoutKind.Sequential)] struct BM { public uint Size; public IntPtr Buffer; }
  [StructLayout(LayoutKind.Sequential)] struct STR { public ushort Length, Max; public IntPtr Buffer; }
  [DllImport(N)] static extern uint RtlFindSetBits(ref BM m, uint count, uint hint);
  [DllImport(N)] static extern uint RtlFindClearBits(ref BM m, uint count, uint hint);
  [DllImport(N)] static extern byte RtlAreBitsClear(ref BM m, uint start, uint length);
  [DllImport(N)] static extern uint RtlFindNextForwardRunClear(ref BM m, uint from, out uint start);
  [DllImport(N)] static extern uint RtlFindLastBackwardRunClear(ref BM m, uint from, out uint start);
  [DllImport(N)] static extern uint RtlFindLongestRunClear(ref BM m, out uint start);
  [DllImport(N)] static extern void RtlCopyBitMap(ref BM source, ref BM target, uint at);
  [DllImport(N)] static extern uint RtlUnicodeStringToInteger(ref STR s, uint b, out uint value);
  [DllImport(N)] static extern uint RtlGUIDFromString(ref STR s, byte[] guid);
  [DllImport(N)] static extern uint RtlComputeCrc32(uint partial, byte[] data, uint length);
  [DllImport(N)] static extern void RtlTimeToTimeFields(ref long time, short[] fields);
  [DllImport(N)] static extern void RtlInitString(out STR s, IntPtr text);
  [DllImport(N)] static extern uint RtlAppendUnicodeStringToString(ref STR to, ref STR from);
  [DllImport(N)] static extern void RtlCopyUnicodeString(ref STR to, ref STR from);
  [DllImport(N)] static extern uint RtlDuplicateUnicodeString(uint flags, IntPtr from, ref STR to);
  [DllImport(N)] static extern uint RtlIoEncodeMemIoResource(byte[] d, byte type, ulong length, ulong align, ulong min, ulong max);
  [DllImport(N)] static extern uint RtlCmEncodeMemIoResource(byte[] d, byte type, ulong length, ulong start);
  [DllImport(N)] static extern ulong RtlIoDecodeMemIoResource(byte[] d, out ulong align, out ulong min, out ulong max);
  [DllImport(N)] static extern ulong RtlCmDecodeMemIoResource(byte[] d, out ulong start);
  [DllImport(N)] static extern uint RtlFindClosestEncodableLength(ulong length, out ulong target);

  [DllImport(N)] static extern byte RtlIsNonEmptyDirectoryReparsePointAllowed(uint tag);
  [DllImport(N)] static extern int iswspace(ushort c);
  [DllImport(N)] static extern int iswctype(ushort c, ushort mask);
  [StructLayout(LayoutKind.Sequential)] struct GEN83 {
    public short Checksum;
    public byte ChecksumInserted;
    public byte NameLength;
    [MarshalAs(UnmanagedType.ByValArray, SizeConst=8)] public ushort[] NameBuffer;
    public uint ExtensionLength;
    [MarshalAs(UnmanagedType.ByValArray, SizeConst=4)] public ushort[] ExtensionBuffer;
    public uint LastIndexValue;
  }
  [DllImport(N)] static extern uint RtlGenerate8dot3Name(ref STR name, byte extended, ref GEN83 ctx, ref STR outName);

  static void Out(string f, params object[] a) { Console.WriteLine(String.Format(f, a)); }
  static string Hex(uint[] w) { return String.Join(",", w.Select(x => x.ToString("x")).ToArray()); }
  static BM Map(uint[] words, uint size) {
    // Room beyond the bitmap: a routine that runs past it hurts nobody.
    IntPtr p = Marshal.AllocHGlobal(4096);
    for (int i = 0; i < 1024; i++) Marshal.WriteInt32(p, i * 4, 0);
    for (int i = 0; i < words.Length; i++) Marshal.WriteInt32(p, i * 4, unchecked((int)words[i]));
    BM m = new BM(); m.Size = size; m.Buffer = p; return m;
  }
  static uint[] Words(BM m, int n) {
    uint[] w = new uint[n];
    for (int i = 0; i < n; i++) w[i] = unchecked((uint)Marshal.ReadInt32(m.Buffer, i * 4));
    return w;
  }
  static STR Text(string s, int bytes) {
    STR u = new STR(); u.Length = (ushort)bytes; u.Max = (ushort)bytes; u.Buffer = Marshal.StringToHGlobalUni(s); return u;
  }
  static string Units(string s) { return s.Length == 0 ? "-" : String.Join(",", s.Select(c => ((int)c).ToString("x")).ToArray()); }

  public static void Bitmaps() {
    uint[] w = { 0x000700f0, 0x0003ff00, 0 };
    uint[][] finds = {
      new uint[]{80,1,0}, new uint[]{80,2,5}, new uint[]{80,3,5}, new uint[]{80,4,5}, new uint[]{80,3,17},
      new uint[]{80,4,47}, new uint[]{80,3,48}, new uint[]{80,10,41}, new uint[]{80,10,45}, new uint[]{80,1,60},
      new uint[]{80,11,45}, new uint[]{80,3,80}, new uint[]{80,3,0xffffffff}, new uint[]{80,0,0}, new uint[]{80,0,13},
      new uint[]{80,0,79}, new uint[]{80,0,80}, new uint[]{80,81,0}, new uint[]{80,0xffffffff,5}, new uint[]{0,1,0},
      new uint[]{0,0,0}, new uint[]{45,6,0}, new uint[]{45,5,0}, new uint[]{80,8,20}, new uint[]{80,21,1}, new uint[]{80,30,60} };
    foreach (var f in finds) {
      BM m = Map(w, f[0]);
      Out("find_set {0} {1:x} {2:x} {3:x} = {4:x}", Hex(w), f[0], f[1], f[2], RtlFindSetBits(ref m, f[1], f[2]));
      Out("find_clear {0} {1:x} {2:x} {3:x} = {4:x}", Hex(w), f[0], f[1], f[2], RtlFindClearBits(ref m, f[1], f[2]));
    }
    // Pseudo-random maps: a linear congruential sequence.
    uint seed = 1;
    Func<uint> next = () => { seed = unchecked(seed * 1664525 + 1013904223); return seed >> 8; };
    foreach (uint size in new uint[] { 1, 7, 31, 32, 33, 64, 65, 90 })
      for (int i = 0; i < 12; i++) {
        uint[] r = { next() & next() | next() << 8, next() ^ next() << 12, next() | next() << 9 };
        uint count = next() % 12 + 1, hint = next() % (size + 2);
        BM m = Map(r, size); uint s;
        Out("find_set {0} {1:x} {2:x} {3:x} = {4:x}", Hex(r), size, count, hint, RtlFindSetBits(ref m, count, hint));
        Out("find_clear {0} {1:x} {2:x} {3:x} = {4:x}", Hex(r), size, count, hint, RtlFindClearBits(ref m, count, hint));
        uint l = RtlFindNextForwardRunClear(ref m, hint, out s); Out("next {0} {1:x} {2:x} = {3:x} {4:x}", Hex(r), size, hint, s, l);
        l = RtlFindLastBackwardRunClear(ref m, hint, out s); Out("last {0} {1:x} {2:x} = {3:x} {4:x}", Hex(r), size, hint, s, l);
        l = RtlFindLongestRunClear(ref m, out s); Out("longest {0} {1:x} = {2:x} {3:x}", Hex(r), size, s, l);
      }
    uint[] c = { 0x100, 0, 0x80000000 };
    foreach (var f in new uint[][] { new uint[]{0,8}, new uint[]{0,9}, new uint[]{9,86}, new uint[]{8,1}, new uint[]{0,0}, new uint[]{95,1},
        new uint[]{95,0}, new uint[]{9,87}, new uint[]{9,0xffffffff}, new uint[]{0xffffffff,2}, new uint[]{94,1} }) {
      BM m = Map(c, 95); Out("are_clear {0} 5f {1:x} {2:x} = {3:x}", Hex(c), f[0], f[1], RtlAreBitsClear(ref m, f[0], f[1])); }
    uint[][] maps = { new uint[]{0,0}, new uint[]{0xffffffff,0xffffffff}, new uint[]{0xffcfe3e3,0xffffffff}, new uint[]{0xffcfc3e3,0xffffffff} };
    foreach (var r in maps) {
      uint s, l;
      foreach (uint size in new uint[] { 0, 40 }) {
        BM m = Map(r, size);
        l = RtlFindLongestRunClear(ref m, out s); Out("longest {0} {1:x} = {2:x} {3:x}", Hex(r), size, s, l);
        foreach (uint from in new uint[] { 0, 3, 39, 40, 99, 0xffffffff }) {
          s = 0xeeeeeeee; l = RtlFindNextForwardRunClear(ref m, from, out s); Out("next {0} {1:x} {2:x} = {3:x} {4:x}", Hex(r), size, from, s, l);
          s = 0xeeeeeeee; l = RtlFindLastBackwardRunClear(ref m, from, out s); Out("last {0} {1:x} {2:x} = {3:x} {4:x}", Hex(r), size, from, s, l);
        }
      }
    }
    uint[] src = { 0xa5a5f00f, 0x3c }, dst = { 0xffff0000, 0x0000ffff, 0xffff0000 };
    foreach (var f in new uint[][] { new uint[]{10,40,0}, new uint[]{10,40,35}, new uint[]{10,40,40}, new uint[]{10,40,41}, new uint[]{38,90,7}, new uint[]{33,70,64}, new uint[]{0,40,3} }) {
      BM a = Map(src, f[0]), b = Map(dst, f[1]); RtlCopyBitMap(ref a, ref b, f[2]);
      Out("copy {0} {1:x} {2} {3:x} {4:x} = {5}", Hex(src), f[0], Hex(dst), f[1], f[2], Hex(Words(b, 3)));
    }
  }

  static void Int(string s, int bytes, uint b) {
    STR u = Text(s, bytes); uint v = 0xeeeeeeee; uint st = RtlUnicodeStringToInteger(ref u, b, out v);
    Out("integer {0} {1:x} {2:x} = {3:x8} {4:x}", Units(s), bytes, b, st, v);
  }
  public static void Conversions() {
    foreach (var s in new string[] { "123", "ff", "Ff", "777", "101", "4294967295", "129", "12a", "12 3", "102", "fg", "0x10", "0x1F", "0o17", "0b101",
        "0X1F", "0O17", "0B11", "017", "0", "0x", "00x10", "-0x10", "+0x10", "  \t\r\n42", "\u00017", "\u00a07", "+42", "-42", " -1", "--1", "+-1", "- 1", "   ", "-", "+", "x",
        "12\u000034", "\u000012", "4294967296", "4294967301", "123456789ab", "-4294967295" })
      foreach (uint b in new uint[] { 0, 2, 8, 10, 16 }) Int(s, s.Length * 2, b);
    foreach (uint b in new uint[] { 1, 3, 7, 9, 11, 15, 17, 36, 0xffffffff }) Int("1", 2, b);
    Int("1", 0, 10); Int("1", 1, 10); Int("12", 3, 10); Int("", 0, 3); Int("   ", 6, 3); Int("-", 2, 3);
    string g = "{01234567-89ab-cdef-0123-456789abcdef}";
    foreach (var s in new string[] { g, g.ToUpper(), g + "\\rest", g + "0", "", "{", g.Substring(1), g.Substring(0, 37), " " + g, g.Replace("f}", "}"), g.Replace("f}", "ff}"),
        g.Replace("{0", "{"), g.Replace("7-", "7 "), g.Replace("3-4", "34"), g.Replace("0123-4", "01-234"), g.Replace("7-", "g-"), g.Replace('{', '('), g.Replace('}', ')'),
        g.Replace("67-", "\uff16\uff17-"), g.Replace("{01", "{0x"), g.Replace("{01", "{ 1"), g.Replace("{01", "{+1"), g.Replace("{01", "{-1") }) {
      STR u = Text(s, s.Length * 2); byte[] o = new byte[16]; uint st = RtlGUIDFromString(ref u, o);
      Out("guid {0} = {1:x8} {2}", Units(s), st, st == 0 ? BitConverter.ToString(o).Replace("-", "").ToLower() : "-");
    }
    foreach (var s in new string[] { "", "\0", "123456789", "The quick brown fox jumps over the lazy dog" })
      foreach (uint p in new uint[] { 0, 0x12345678, 0xffffffff }) {
        byte[] d = System.Text.Encoding.ASCII.GetBytes(s);
        Out("crc {0:x} {1} = {2:x}", p, d.Length == 0 ? "-" : BitConverter.ToString(d).Replace("-", "").ToLower(), RtlComputeCrc32(p, d, (uint)d.Length));
      }
    foreach (ulong t in new ulong[] { 0, 9999, 10000, 863999999999, 864000000000, 116444736000000000, 125962544967890000, 0x01dcffffffffffff, 0x0100000000000000,
        0x4000000000000000, 0x7fff35f4f06c58f0, 0x7fffffffffffffff, 0xffffffffffffffff }) {
      long v = unchecked((long)t); short[] f = new short[8]; RtlTimeToTimeFields(ref v, f);
      Out("time {0:x} = {1}", t, String.Join(" ", f.Select(x => x.ToString("x")).ToArray()));
    }
  }

  public static void Strings() {
    foreach (int n in new int[] { 0, 5, 0xfffd, 0xfffe, 0xffff, 0x10000, 0x10001, 0x1fffe, 0x20003 }) {
      IntPtr p = Marshal.AllocHGlobal(n + 1); for (int i = 0; i < n; i++) Marshal.WriteByte(p, i, 0x61); Marshal.WriteByte(p, n, 0);
      STR s; RtlInitString(out s, p); Out("init {0:x} = {1:x} {2:x}", n, s.Length, s.Max);
    }
    // The text, then whether the two bytes after it became a terminator.
    foreach (var f in new int[][] { new int[]{4,20,6}, new int[]{4,13,6}, new int[]{4,12,6}, new int[]{4,11,6}, new int[]{4,10,6}, new int[]{4,9,6}, new int[]{0,0,2}, new int[]{0xfffe,0xfffe,2},
        new int[]{0x8000,0xffff,0x7ffe}, new int[]{4,20,0}, new int[]{30,20,0} }) {
      STR d = new STR(), s = new STR(); d.Buffer = Marshal.AllocHGlobal(0x20010); s.Buffer = Marshal.AllocHGlobal(0x10010);
      for (int i = 0; i < 0x20000; i += 2) Marshal.WriteInt16(d.Buffer, i, 0x1111); for (int i = 0; i < 0x10000; i += 2) Marshal.WriteInt16(s.Buffer, i, 0x2222);
      d.Length = (ushort)f[0]; d.Max = (ushort)f[1]; s.Length = s.Max = (ushort)f[2];
      uint st = RtlAppendUnicodeStringToString(ref d, ref s);
      Out("append {0:x} {1:x} {2:x} = {3:x8} {4:x} {5}", f[0], f[1], f[2], st, d.Length, Marshal.ReadInt16(d.Buffer, d.Length) == 0 ? 1 : 0);
    }
    foreach (var f in new int[][] { new int[]{6,20}, new int[]{6,9}, new int[]{6,8}, new int[]{6,7}, new int[]{6,6}, new int[]{6,4}, new int[]{6,0}, new int[]{0,0}, new int[]{0,1}, new int[]{0,2}, new int[]{0xfffe,0xffff} }) {
      STR d = new STR(), s = new STR(); d.Buffer = Marshal.AllocHGlobal(0x20010); s.Buffer = Marshal.AllocHGlobal(0x10010);
      for (int i = 0; i < 0x20000; i += 2) Marshal.WriteInt16(d.Buffer, i, 0x1111); for (int i = 0; i < 0x10000; i += 2) Marshal.WriteInt16(s.Buffer, i, 0x2222);
      d.Length = 2; d.Max = (ushort)f[1]; s.Length = s.Max = (ushort)f[0]; RtlCopyUnicodeString(ref d, ref s);
      Out("copy_string {0:x} {1:x} = {2:x} {3}", f[0], f[1], d.Length, Marshal.ReadInt16(d.Buffer, d.Length) == 0 ? 1 : 0);
    }
    // Flags, then Length, MaximumLength and whether there is a buffer.
    Action<uint, int, int, int> dup = (flags, l, m, b) => {
      IntPtr p = IntPtr.Zero; if (l >= 0) { STR s = new STR(); s.Length = (ushort)l; s.Max = (ushort)m; s.Buffer = b == 0 ? IntPtr.Zero : Marshal.AllocHGlobal(0x10010); p = Marshal.AllocHGlobal(16); Marshal.StructureToPtr(s, p, false); }
      STR d = new STR(); uint st = RtlDuplicateUnicodeString(flags, p, ref d);
      Out("duplicate {0:x} {1} = {2:x8} {3}", flags, l < 0 ? "-" : String.Format("{0:x},{1:x},{2}", l, m, b), st, st == 0 ? String.Format("{0:x} {1:x} {2}", d.Length, d.Max, d.Buffer == IntPtr.Zero ? 0 : 1) : "-"); };
    foreach (uint f in new uint[] { 0, 1, 2, 3, 4, 5, 7, 8, 0x80000000 }) { dup(f, 6, 10, 1); dup(f, -1, 0, 0); dup(f, 0, 0, 0); dup(f, 0, 10, 1); dup(f, 5, 10, 1); }
    dup(0, 0xfffe, 0xfffe, 1); dup(1, 0xfffc, 0xfffe, 1); dup(1, 0xfffe, 0xfffe, 1); dup(0, 6, 9, 1); dup(0, 12, 10, 1); dup(0, 2, 2, 0); dup(0, 0, 2, 0); dup(1, 0, 2, 0);
  }

  public static void Resources() {
    ulong G = 1UL << 30; ulong[] all = ulongs(G);
    foreach (byte type in new byte[] { 0, 1, 2, 3, 4, 5, 6, 7, 8, 0x81, 0xff })
      foreach (ulong len in (type == 1 || type == 3 || type == 7) ? all : new ulong[] { 8 })
        foreach (ulong al in type == 3 ? new ulong[] { 0, 1, 0x80, 0x180, 0x300, 0x1000, 4 * G, 0xfffffffe80, 0x10000000000 } : new ulong[] { 0, 1, 4 * G }) {
          byte[] d = new byte[32]; d[4] = 7; d[5] = 0x0e;
          uint st = RtlIoEncodeMemIoResource(d, type, len, al, 0, 0);
          Out("encode {0:x} e07 {1:x} {2:x} = {3:x8} {4:x} {5:x} {6:x} {7:x}", type, len, al, st, d[1], BitConverter.ToUInt16(d, 4), BitConverter.ToUInt32(d, 8), BitConverter.ToUInt32(d, 12));
        }
    foreach (byte type in new byte[] { 0, 1, 2, 3, 7 }) foreach (ushort fl in new ushort[] { 0, 0x100, 0x200, 0x400, 0x800, 0xa00, 0xc00, 0xe00 }) {
      byte[] d = new byte[32]; d[1] = type; BitConverter.GetBytes(fl).CopyTo(d, 4); BitConverter.GetBytes(5u).CopyTo(d, 8); BitConverter.GetBytes(3u).CopyTo(d, 12);
      ulong a, lo, hi, l = RtlIoDecodeMemIoResource(d, out a, out lo, out hi); Out("io_decode {0:x} {1:x} 5 3 = {2:x} {3:x}", type, fl, l, a);
      d = new byte[20]; d[0] = type; BitConverter.GetBytes(fl).CopyTo(d, 2); BitConverter.GetBytes(5u).CopyTo(d, 12); l = RtlCmDecodeMemIoResource(d, out a); Out("cm_decode {0:x} {1:x} 5 = {2:x}", type, fl, l);
    }
    foreach (ulong len in all) { ulong t = 0xeeee; uint st = RtlFindClosestEncodableLength(len, out t); Out("closest {0:x} = {1:x8} {2:x}", len, st, t); }
  }
  // Whether a directory that is not empty may carry a reparse tag.
  public static void Tags() {
    foreach (uint t in new uint[] { 0, 1, 0x80000000, 0x10000000, 0x20000000, 0x40000000, 0x08000000, 0xffffffff, 0xefffffff, 0x80000005, 0x80000013, 0x80000014, 0x80000016,
        0x80000017, 0x80000018, 0x80000019, 0x8000001b, 0x8000001e, 0x9000001a, 0x9000101a, 0x9000001c, 0x90001018, 0xa0000003, 0xa000000c, 0xa000001d, 0xa0000027, 0xc0000004, 0x00000018, 0x00000017 })
      Out("reparse {0:x} = {1:x}", t, RtlIsNonEmptyDirectoryReparsePointAllowed(t));
  }
  public static void WideSpace() {
    var nonzero = new System.Collections.Generic.List<string>();
    for (int c = 0; c <= 0xffff; c++) {
      int r = iswspace((ushort)c);
      int r2 = iswctype((ushort)c, 8);
      if (r != r2) throw new Exception("iswspace != iswctype(8) at " + c);
      if (r != 0) nonzero.Add(String.Format("{0:x}:{1:x}", c, r));
    }
    Out("iswspace_all = {0}", String.Join(",", nonzero.ToArray()));
  }
  static string Gen83Call(string s, bool extended, ref GEN83 ctx, out uint st) {
    STR inp = Text(s, s.Length * 2);
    STR outS = new STR();
    outS.Length = 0; outS.Max = 24; outS.Buffer = Marshal.AllocHGlobal(24);
    st = RtlGenerate8dot3Name(ref inp, (byte)(extended ? 1 : 0), ref ctx, ref outS);
    char[] chars = new char[outS.Length / 2];
    for (int i = 0; i < chars.Length; i++) chars[i] = (char)Marshal.ReadInt16(outS.Buffer, i * 2);
    return Units(new string(chars));
  }
  public static void ShortNames() {
    // Probe every ASCII char 0x00..0x7f as "a<ch>bcdefg.txt" to pin FAT illegal table.
    for (int c = 1; c < 0x80; c++) {
      string s = "a" + (char)c + "bcdefg.txt";
      GEN83 ctx = new GEN83 { NameBuffer = new ushort[8], ExtensionBuffer = new ushort[4] };
      uint st; string got = Gen83Call(s, true, ref ctx, out st);
      Out("gen83 {0} 1 1 = {1:x8} {2}", Units(s), st, got);
    }
    // Sequences: 1..15 iterations for checksum transition & all-nines shortening,
    // plus short bases, dots, spaces, extended OEM chars, and non-extended mode.
    foreach (var tc in new Tuple<string, int, int>[] {
      Tuple.Create("Long File Name.txt", 1, 15),
      Tuple.Create("ab.document", 1, 2),
      Tuple.Create("index.html", 1, 1),
      Tuple.Create("a+b c[d].txt", 1, 1),
      Tuple.Create("my.long.name.c", 1, 1),
      Tuple.Create("...hidden", 1, 1),
      Tuple.Create("trailing.", 1, 1),
      Tuple.Create("caf\u00e9.txt", 1, 1),
      Tuple.Create("caf\u00e9.txt", 0, 1),
      Tuple.Create("price\u20aclist.txt", 1, 1),
    }) {
      GEN83 ctx = new GEN83 { NameBuffer = new ushort[8], ExtensionBuffer = new ushort[4] };
      for (int i = 1; i <= tc.Item3; i++) {
        uint st; string got = Gen83Call(tc.Item1, tc.Item2 != 0, ref ctx, out st);
        Out("gen83 {0} {1} {2:x} = {3:x8} {4}", Units(tc.Item1), tc.Item2, i, st, got);
      }
    }
  }
  static ulong[] ulongs(ulong G) {
    return new ulong[] { 0, 1, 0x1000, 0xffffffff, 4 * G, 4 * G + 1, 4 * G + 0x80, 4 * G + 0x100, 0xfffffffe01, 0xffffffff00, 0xffffffff01, 0x10000000000, 0x10000000001, 0x10000000100,
      0xffffffff0000, 0xffffffff0001, 0x1000000000000, 0x1000000000001, 0x1000000010000, 0xffffffff00000000, 0xffffffff00000001, 0xffffffffffffffff };
  }
}
"@
[Rtl]::Bitmaps()
[Rtl]::Conversions()
[Rtl]::Strings()
[Rtl]::Resources()
[Rtl]::Tags()
[Rtl]::WideSpace()
[Rtl]::ShortNames()
