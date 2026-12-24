# Which Windows error code RtlNtStatusToDosErrorNoTeb of Windows' ntdll.dll
# makes of every status code. doserror.txt holds the lines Windows 10
# 19045.2006 printed; tools/doserror.py makes NK's table of them.
#
#   powershell -ExecutionPolicy Bypass -File doserror.ps1
#
# A line is a run: its first and last status code, the error code of the
# first, and "+" if the error code grows with the status code, "=" if it
# stays. Codes that no line covers give 317 (ERROR_MR_MID_NOT_FOUND), and
# those with bit 29 set, which are only counted, give themselves.
#
# A "security" line is what RtlMapSecurityErrorToNtStatus makes of a code:
# all those of facility 9 it does not give back as they are, of either sign.

Add-Type -TypeDefinition @"
using System; using System.Runtime.InteropServices;
public static class DosError {
  [DllImport("ntdll.dll")] static extern uint RtlNtStatusToDosErrorNoTeb(uint status);
  [DllImport("ntdll.dll")] static extern uint RtlMapSecurityErrorToNtStatus(uint error);
  static uint first, last, code; static char step; static bool open;
  static void Close() {
    if (open) Console.WriteLine("{0:x8} {1:x8} {2} {3}", first, last, code, first == last ? '=' : step);
    open = false;
  }
  public static void Run() {
    ulong other = 0;
    for (ulong at = 0; at < 1UL << 32; at++) {
      uint status = (uint)at, error = RtlNtStatusToDosErrorNoTeb(status);
      if ((status & 0x20000000) != 0) { if (error != status) other++; continue; }
      if (error == 317) { if (open) Close(); continue; }
      if (open && status == last + 1) {
        uint grown = code + (status - first);
        if (first == last && (error == code || error == grown)) { step = error == code ? '=' : '+'; last = status; continue; }
        if (first != last && error == (step == '=' ? code : grown)) { last = status; continue; }
      }
      Close();
      first = last = status; code = error; open = true;
    }
    Close();
    Console.WriteLine("customer codes that do not give themselves: {0}", other);
    foreach (uint high in new uint[] { 0x00090000, 0x80090000 })
      for (uint low = 0; low <= 0xffff; low++) {
        uint status = RtlMapSecurityErrorToNtStatus(high | low);
        if (status != (high | low)) Console.WriteLine("security {0:x8} {1:x8}", high | low, status);
      }
    foreach (uint error in new uint[] { 0, 1, 0x80070005, 0xc0000022, 0xd0000022 })
      Console.WriteLine("security {0:x8} {1:x8}", error, RtlMapSecurityErrorToNtStatus(error));
  }
}
"@
[DosError]::Run()
