# What Windows' ntdll.dll answers for RtlReplaceSidInSd. replace-sid.txt
# holds the lines Windows 10 19045.2006 printed, and the boot self-test
# `se.replace-sid` makes the same calls of NK's routine. A line is a label,
# the descriptor, the SID to look for (`@N`: the one at byte N of the
# descriptor itself), the new SID, `=`, the status, the count and the
# descriptor afterwards. 0xEE follows each argument in memory.
#
#   powershell -ExecutionPolicy Bypass -File replace-sid.ps1

Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;

public static class ReplaceSid {
  [DllImport("ntdll.dll")] static extern uint RtlReplaceSidInSd(
    IntPtr sd, IntPtr oldSid, IntPtr newSid, out uint count);

  static string Hex(byte[] b) {
    return BitConverter.ToString(b).Replace("-", "").ToLower();
  }
  static byte[] Sid(params uint[] subs) {
    byte[] b = new byte[8 + 4 * subs.Length];
    b[0] = 1; b[1] = (byte)subs.Length; b[7] = 5;
    for (int i = 0; i < subs.Length; i++)
      BitConverter.GetBytes(subs[i]).CopyTo(b, 8 + 4 * i);
    return b;
  }
  static void Put(byte[] to, int at, int value, int size) {
    Array.Copy(BitConverter.GetBytes(value), 0, to, at, size);
  }
  static IntPtr Copy(byte[] b) {
    byte[] room = new byte[b.Length + 64];
    for (int i = 0; i < room.Length; i++) room[i] = 0xEE;
    b.CopyTo(room, 0);
    IntPtr p = Marshal.AllocHGlobal(room.Length);
    Marshal.Copy(room, 0, p, room.Length);
    return p;
  }

  static void Ask(string label, byte[] sd, byte[] oldSid, byte[] newSid) {
    Call(label, sd, Hex(oldSid), at => Copy(oldSid), newSid);
  }
  static void Inside(string label, byte[] sd, int offset, byte[] newSid) {
    Call(label, sd, "@" + offset, at => IntPtr.Add(at, offset), newSid);
  }
  static void Call(string label, byte[] sd, string old,
                   Func<IntPtr, IntPtr> oldSid, byte[] newSid) {
    IntPtr at = Copy(sd);
    uint count;
    uint status = RtlReplaceSidInSd(at, oldSid(at), Copy(newSid), out count);
    byte[] after = new byte[sd.Length];
    Marshal.Copy(at, after, 0, after.Length);
    Console.WriteLine("{0} {1} {2} {3} = {4:x8} {5} {6}", label, Hex(sd),
      old, Hex(newSid), status, count, Hex(after));
  }

  // An owner at 20, a group at 32 and a DACL at 44, which allows S-1-5-18,
  // S-1-5-19 and S-1-5-18 again.
  static byte[] Full() {
    byte[] b = new byte[44 + 8 + 3 * 20];
    b[0] = 1; Put(b, 2, 0x8004, 2);
    Put(b, 4, 20, 4); Put(b, 8, 32, 4); Put(b, 16, 44, 4);
    Sid(18).CopyTo(b, 20); Sid(18).CopyTo(b, 32);
    b[44] = 2; Put(b, 46, 68, 2); Put(b, 48, 3, 2);
    for (int i = 0; i < 3; i++) {
      int at = 52 + 20 * i;
      Put(b, at + 2, 20, 2); Put(b, at + 4, 0x1F, 4);
      Sid(i == 1 ? 19u : 18u).CopyTo(b, at + 8);
    }
    return b;
  }
  static byte[] OwnerOnly(byte[] sid) {
    byte[] b = new byte[20 + sid.Length];
    b[0] = 1; Put(b, 2, 0x8000, 2); Put(b, 4, 20, 4);
    sid.CopyTo(b, 20);
    return b;
  }
  // A DACL of one ACE of any type, its SID at `at`; `guids` are the flags
  // of an object ACE.
  static byte[] OneAce(int type, int at, int guids) {
    byte[] b = new byte[20 + 8 + at + 12];
    b[0] = 1; Put(b, 2, 0x8004, 2); Put(b, 16, 20, 4);
    b[20] = 4; Put(b, 22, 8 + at + 12, 2); Put(b, 24, 1, 2);
    b[28] = (byte)type; Put(b, 30, at + 12, 2); Put(b, 32, 0x1F, 4);
    if (at > 8) Put(b, 36, guids, 4);
    Sid(18).CopyTo(b, 28 + at);
    return b;
  }
  // A SACL and a DACL, which `control` may say are not there.
  static byte[] TwoAcls(int control) {
    byte[] b = new byte[20 + 2 * 28];
    b[0] = 1; Put(b, 2, 0x8000 | control, 2);
    Put(b, 12, 20, 4); Put(b, 16, 48, 4);
    for (int i = 0; i < 2; i++) {
      int at = 20 + 28 * i;
      b[at] = 2; Put(b, at + 2, 28, 2); Put(b, at + 4, 1, 2);
      b[at + 8] = (byte)(i == 0 ? 2 : 0); Put(b, at + 10, 20, 2);
      Sid(18).CopyTo(b, at + 16);
    }
    return b;
  }

  public static void Run() {
    Ask("apart", Full(), Sid(18), Sid(20));
    Ask("absent", Full(), Sid(21), Sid(20));
    Inside("its_owner", Full(), 20, Sid(20));
    Inside("its_group", Full(), 32, Sid(20));
    Inside("its_first_ace", Full(), 60, Sid(20));

    Ask("longer", Full(), Sid(18), Sid(32, 544));
    Ask("shorter", OwnerOnly(Sid(32, 544)), Sid(32, 544), Sid(18));
    Ask("empty", Full(), Sid(18), Sid());
    byte[] odd = Sid(20);
    odd[0] = 2; odd[2] = 1; odd[7] = 16;
    Ask("new_header", Full(), Sid(18), odd);
    odd = Sid(18); odd[0] = 2;
    Ask("old_revision", Full(), odd, Sid(20));

    for (int type = 0; type < 24; type++)
      Ask("ace_" + type.ToString("x"), OneAce(type, 8, 0), Sid(18), Sid(20));
    foreach (int type in new int[] { 5, 6, 11, 15 })
      for (int guids = 0; guids < 4; guids++) {
        int at = 12 + 16 * ((guids & 1) + (guids >> 1));
        Ask("object_ace_" + type.ToString("x") + "_" + guids,
          OneAce(type, at, guids), Sid(18), Sid(20));
      }
    foreach (int control in new int[] { 0, 4, 16, 20 })
      Ask("control_" + control.ToString("x"), TwoAcls(control), Sid(18), Sid(20));
  }
}
"@
[ReplaceSid]::Run()
