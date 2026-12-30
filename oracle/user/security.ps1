# What Windows' ntdll.dll answers for process trust label and capability SID
# routines. security.txt holds the lines Windows 10 19045.2006 printed, and
# lib/security/oracle_tests.rs makes the same calls of NK's routines.
#
#   powershell -ExecutionPolicy Bypass -File security.ps1

Add-Type -TypeDefinition @"
using System;
using System.Linq;
using System.Runtime.InteropServices;

public static class SecOracle {
  const string N = "ntdll.dll";
  [StructLayout(LayoutKind.Sequential)] struct STR { public ushort Length, Max; public IntPtr Buffer; }
  [DllImport(N)] static extern byte RtlIsValidProcessTrustLabelSid(byte[] sid);
  [DllImport(N)] static extern uint RtlAddProcessTrustLabelAce(byte[] acl, uint rev, uint flags, byte[] sid, byte aceType, uint mask);
  [DllImport(N)] static extern uint RtlDeriveCapabilitySidsFromName(ref STR name, byte[] groupSid, byte[] capSid);

  static string Hex(byte[] b, int len) {
    return BitConverter.ToString(b, 0, len).Replace("-", "").ToLower();
  }
  static byte[] MakeSid(byte auth, params uint[] subs) {
    byte[] b = new byte[8 + 4 * subs.Length];
    b[0] = 1; b[1] = (byte)subs.Length; b[7] = auth;
    for (int i = 0; i < subs.Length; i++) BitConverter.GetBytes(subs[i]).CopyTo(b, 8 + 4 * i);
    return b;
  }
  static byte[] EmptyAcl(byte rev, ushort size) {
    byte[] b = new byte[size];
    b[0] = rev;
    BitConverter.GetBytes(size).CopyTo(b, 2);
    return b;
  }
  static int SidLen(byte[] s) { return 8 + 4 * s[1]; }

  public static void TrustLabel() {
    byte[][] sids = new byte[][] {
      MakeSid(19, 512, 4096),   // valid PPL Windows
      MakeSid(19, 0, 0),        // valid type=0, level=0
      MakeSid(19, 0, 4096),     // invalid: type=0, level!=0
      MakeSid(19, 512, 0),      // valid: type!=0, level=0
      MakeSid(19, 512),         // invalid: 1 subauth
      MakeSid(19, 512, 4096, 1),// invalid: 3 subauths
      MakeSid(5, 512, 4096),    // invalid: wrong authority
    };
    foreach (var s in sids) {
      Console.WriteLine("trust_sid {0} = {1:x}", Hex(s, s.Length), RtlIsValidProcessTrustLabelSid(s));
    }

    // Precedence tests for RtlAddProcessTrustLabelAce:
    byte[] goodSid = MakeSid(19, 512, 4096);
    byte[] badTrustSid = MakeSid(5, 18);
    byte[] badSid = new byte[] { 2, 1, 0, 0, 0, 0, 0, 19, 0, 0, 0, 0 }; // bad revision
    byte[] badAcl = new byte[] { 1, 0, 32, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 };

    Action<string, byte[], uint, uint, byte[], byte, uint> addCase = (label, acl, rev, flags, sid, ty, mask) => {
      byte[] copy = (byte[])acl.Clone();
      uint st = RtlAddProcessTrustLabelAce(copy, rev, flags, sid, ty, mask);
      Console.WriteLine("trust_ace {0} = {1:x8} {2}", label, st, st == 0 ? Hex(copy, copy.Length) : "-");
    };
    addCase("bad_acl_and_bad_type", badAcl, 5, 0x80, badSid, 0x00, 0x80000000);
    addCase("bad_type_and_bad_sid", EmptyAcl(2, 64), 5, 0x80, badSid, 0x00, 0x80000000);
    addCase("bad_sid_and_bad_rev", EmptyAcl(2, 64), 5, 0x80, badSid, 0x14, 0x80000000);
    addCase("non_trust_sid_and_bad_rev", EmptyAcl(2, 64), 5, 0x80, badTrustSid, 0x14, 0x80000000);
    addCase("bad_rev_and_bad_flags", EmptyAcl(2, 64), 5, 0x80, goodSid, 0x14, 0x80000000);
    addCase("bad_flags", EmptyAcl(2, 64), 4, 0x20, goodSid, 0x14, 0x00000001);
    addCase("generic_mask", EmptyAcl(2, 64), 4, 0x00, goodSid, 0x14, 0x80000000);
    addCase("reserved_mask", EmptyAcl(2, 64), 4, 0x00, goodSid, 0x14, 0x01000000);
    addCase("no_room", EmptyAcl(2, 16), 4, 0x00, goodSid, 0x14, 0x00000001);
    addCase("ok_rev2", EmptyAcl(2, 32), 2, 0x03, goodSid, 0x14, 0x00000003);
    addCase("ok_rev4", EmptyAcl(2, 32), 4, 0x00, goodSid, 0x14, 0x00000001);
  }

  public static void Capabilities() {
    string[] names = new string[] {
      "internetClient", "internetClientServer", "privateNetworkClientServer",
      "picturesLibrary", "videosLibrary", "musicLibrary", "documentsLibrary",
      "enterpriseAuthentication", "sharedUserCertificates", "removableStorage",
      "appointments", "contacts",
      "lpacChromeInstallFiles", "shellExperience", "customCapabilityTest"
    };
    foreach (var name in names) {
      STR u = new STR { Length = (ushort)(name.Length * 2), Max = (ushort)(name.Length * 2), Buffer = Marshal.StringToHGlobalUni(name) };
      byte[] grp = new byte[68];
      byte[] cap = new byte[68];
      uint st = RtlDeriveCapabilitySidsFromName(ref u, grp, cap);
      Console.WriteLine("cap {0} = {1:x8} {2} {3}", name, st,
        st == 0 ? Hex(grp, SidLen(grp)) : "-",
        st == 0 ? Hex(cap, SidLen(cap)) : "-");
    }
  }
}
"@
[SecOracle]::TrustLabel()
[SecOracle]::Capabilities()
