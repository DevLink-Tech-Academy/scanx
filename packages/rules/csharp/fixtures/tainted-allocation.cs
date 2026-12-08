namespace Fixtures
{
    public class Alloc
    {
        public byte[] Buf()
        {
            int n = int.Parse(Request.QueryString["n"]);
            return new byte[n]; // expect-finding: cs.tainted-allocation covers: array allocation
        }

        public object Repeat()
        {
            int n = int.Parse(Request.QueryString["n"]);
            return Enumerable.Repeat("x", n); // expect-finding: cs.tainted-allocation covers: Enumerable.Repeat
        }

        public string Pad()
        {
            int n = int.Parse(Request.QueryString["n"]);
            return new string(' ', n); // expect-finding: cs.tainted-allocation covers: new string(char, count)
        }

        // Sized by data already received (proportional, not amplified): WebGoat.NET WeakMessageDigest, Plan 14 live delta.
        public byte[] Proportional()
        {
            string[] tokens = Request.QueryString["msg"].Split(' ');
            return new byte[tokens.Length];
        }

        // Proportional inside arithmetic too (a real-world Utility.GetBytes helper).
        public byte[] ProportionalScaled()
        {
            string s = Request.QueryString["s"];
            return new byte[s.Length * sizeof(char)];
        }

        // Content, not a size: the string / copy constructors (final review I2).
        public object Content()
        {
            var sb = new StringBuilder(Request.QueryString["name"]);
            var ids = new List<string>(Request.QueryString["ids"].Split(','));
            return new { sb, ids };
        }

        // Phase 5: a pre-sized collection / buffer with a request-controlled capacity.
        public object Capacity()
        {
            int n = int.Parse(Request.QueryString["n"]);
            var list = new List<string>(n); // expect-finding: cs.tainted-allocation covers: collection capacity
            var sb = new StringBuilder(int.Parse(Request.QueryString["cap"])); // expect-finding: cs.tainted-allocation covers: collection capacity
            var ms = new MemoryStream(n); // expect-finding: cs.tainted-allocation covers: collection capacity
            var rented = ArrayPool<byte>.Shared.Rent(n); // expect-finding: cs.tainted-allocation covers: collection capacity
            return new { list, sb, ms, rented };
        }

        // Content, not a capacity: a tainted string / sequence / byte[] handed to the constructor.
        public object CapacityContent()
        {
            string csv = Request.QueryString["ids"];
            var ids = new List<string>(csv.Split(','));
            var text = new StringBuilder(csv);
            var body = new MemoryStream(Convert.FromBase64String(Request.QueryString["b"]));
            return new { ids, text, body };
        }

        // Hardened: the capacity is clamped / constant.
        public object CapacitySafe()
        {
            int n = int.Parse(Request.QueryString["n"]);
            var list = new List<string>(Math.Min(n, 1000));
            var rented = ArrayPool<byte>.Shared.Rent(4096);
            return new { list, rented };
        }

        // Hardened: clamped.
        public byte[] BufSafe()
        {
            int n = int.Parse(Request.QueryString["n"]);
            return new byte[Math.Min(n, 4096)];
        }
    }
}
