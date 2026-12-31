# What Windows' ntdll.dll leaves in an atom table when RtlAddAtomToAtomTable's
# output Atom pointer cannot be written. atom.txt holds the lines Windows 10
# 19045.2006 printed: Windows adds the atom (or increments the existing
# reference count) before storing *Atom and does not roll it back on fault.
#
#   powershell -ExecutionPolicy Bypass -File atom.ps1

Add-Type -TypeDefinition @"
using System;
using System.Runtime.ExceptionServices;
using System.Runtime.InteropServices;

public static class AtomFaultOracle {
  [DllImport("kernel32.dll")]
  static extern IntPtr VirtualAlloc(IntPtr addr, UIntPtr size, uint type, uint prot);
  [DllImport("kernel32.dll")]
  static extern bool VirtualFree(IntPtr addr, UIntPtr size, uint type);

  [DllImport("ntdll.dll")]
  static extern uint RtlCreateAtomTable(uint buckets, out IntPtr table);
  [DllImport("ntdll.dll")]
  static extern uint RtlDestroyAtomTable(IntPtr table);
  [DllImport("ntdll.dll", CharSet = CharSet.Unicode)]
  static extern uint RtlAddAtomToAtomTable(IntPtr table, string name, IntPtr atom);
  [DllImport("ntdll.dll", CharSet = CharSet.Unicode)]
  static extern uint RtlLookupAtomInAtomTable(IntPtr table, string name, out ushort atom);
  [DllImport("ntdll.dll")]
  static extern uint RtlQueryAtomInAtomTable(
    IntPtr table, ushort atom, out uint refs, out uint pins, IntPtr name, ref uint nameLen);

  [HandleProcessCorruptedStateExceptions]
  static string Add(IntPtr table, string name, IntPtr outPtr) {
    try {
      return string.Format("0x{0:x8}", RtlAddAtomToAtomTable(table, name, outPtr));
    } catch (Exception ex) {
      return "exc:" + ex.GetType().Name;
    }
  }

  public static void Run() {
    IntPtr table;
    uint st = RtlCreateAtomTable(37, out table);
    Console.WriteLine("create = 0x{0:x8}", st);

    IntPtr noAccess = VirtualAlloc(IntPtr.Zero, (UIntPtr)4096, 0x3000, 0x01);
    IntPtr readOnly = VirtualAlloc(IntPtr.Zero, (UIntPtr)4096, 0x3000, 0x02);
    IntPtr goodOut = Marshal.AllocHGlobal(4);

    string r1 = Add(table, "FaultNewNoAccess", noAccess);
    ushort a1 = 0;
    uint l1 = RtlLookupAtomInAtomTable(table, "FaultNewNoAccess", out a1);
    Console.WriteLine("new_noaccess = {0} lookup=0x{1:x8} atom=0x{2:x4}", r1, l1, a1);

    string r2 = Add(table, "FaultNewReadOnly", readOnly);
    ushort a2 = 0;
    uint l2 = RtlLookupAtomInAtomTable(table, "FaultNewReadOnly", out a2);
    Console.WriteLine("new_readonly = {0} lookup=0x{1:x8} atom=0x{2:x4}", r2, l2, a2);

    uint st3 = RtlAddAtomToAtomTable(table, "FaultExisting", goodOut);
    ushort a3 = (ushort)Marshal.ReadInt16(goodOut);
    uint rc0 = 0, pc0 = 0, nl = 0;
    RtlQueryAtomInAtomTable(table, a3, out rc0, out pc0, IntPtr.Zero, ref nl);
    string r3 = Add(table, "FaultExisting", readOnly);
    uint rc1 = 0, pc1 = 0; nl = 0;
    RtlQueryAtomInAtomTable(table, a3, out rc1, out pc1, IntPtr.Zero, ref nl);
    Console.WriteLine("existing_readonly = 0x{0:x8} refs_before={1} fault={2} refs_after={3}",
      st3, rc0, r3, rc1);

    Marshal.FreeHGlobal(goodOut);
    VirtualFree(noAccess, UIntPtr.Zero, 0x8000);
    VirtualFree(readOnly, UIntPtr.Zero, 0x8000);
    RtlDestroyAtomTable(table);
  }
}
"@
[AtomFaultOracle]::Run()
