using System;
using System.Runtime.InteropServices;
using System.Text.RegularExpressions;

namespace Fixtures
{
    public class UnsafeMemory
    {
        public void Copy(Microsoft.AspNetCore.Http.HttpRequest Request, IntPtr src, byte[] dst)
        {
            Marshal.Copy(src, dst, 0, int.Parse(Request.Query["n"])); // expect-finding: cs.unsafe-memory covers: Marshal
        }

        public void Stack(Microsoft.AspNetCore.Http.HttpRequest Request)
        {
            Span<byte> buf = stackalloc byte[int.Parse(Request.Query["n"])]; // expect-finding: cs.unsafe-memory covers: stackalloc
        }

        public unsafe void Raw(Microsoft.AspNetCore.Http.HttpRequest Request, byte* src, byte* dst)
        {
            Buffer.MemoryCopy(src, dst, 64, long.Parse(Request.Query["n"])); // expect-finding: cs.unsafe-memory covers: Buffer.MemoryCopy
        }

        // Phase 5: System.Runtime.CompilerServices.Unsafe with a request-controlled size / offset.
        public unsafe void UnsafeBlock(Microsoft.AspNetCore.Http.HttpRequest Request, byte* src, byte* dst)
        {
            uint n = uint.Parse(Request.Query["n"]);
            Unsafe.CopyBlock(dst, src, n); // expect-finding: cs.unsafe-memory covers: System.Runtime.CompilerServices.Unsafe
            Unsafe.InitBlock(dst, 0, n); // expect-finding: cs.unsafe-memory covers: System.Runtime.CompilerServices.Unsafe
        }

        public byte UnsafeOffset(Microsoft.AspNetCore.Http.HttpRequest Request, byte[] data)
        {
            int i = int.Parse(Request.Query["i"]);
            ref byte first = ref data[0];
            return Unsafe.Add(ref first, i); // expect-finding: cs.unsafe-memory covers: System.Runtime.CompilerServices.Unsafe
        }

        // Hardened: constant size / offset.
        public unsafe byte UnsafeSafe(byte* src, byte* dst, byte[] data)
        {
            Unsafe.CopyBlock(dst, src, 64);
            Unsafe.InitBlock(dst, 0, 64);
            ref byte first = ref data[0];
            return Unsafe.Add(ref first, 1);
        }

        // Hardened: a constant length.
        public void CopySafe(IntPtr src, byte[] dst)
        {
            Marshal.Copy(src, dst, 0, 16);
        }
    }
}
