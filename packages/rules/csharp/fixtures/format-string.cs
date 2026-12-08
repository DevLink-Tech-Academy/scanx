using System;

namespace Fixtures
{
    public class FormatString
    {
        public string Fmt()
        {
            string f;
            f = Request.QueryString["f"];
            return String.Format(f, "x"); // expect-finding: cs.format-string covers: String.Format
        }

        public string Append(System.Text.StringBuilder sb)
        {
            string f = Request.QueryString["f"];
            sb.AppendFormat(f, "x", 1); // expect-finding: cs.format-string covers: StringBuilder.AppendFormat
            sb.AppendFormat(System.Globalization.CultureInfo.InvariantCulture, f, "x"); // expect-finding: cs.format-string covers: StringBuilder.AppendFormat
            return sb.ToString();
        }

        // Hardened: a constant AppendFormat format; the request value as an argument.
        public string AppendSafe(System.Text.StringBuilder sb)
        {
            string f = Request.QueryString["f"];
            sb.AppendFormat("{0}", f);
            sb.Append(f);
            return sb.ToString();
        }

        public void Writers(System.IO.TextWriter writer, System.IO.StreamWriter streamWriter)
        {
            string f = Request.Form["f"];
            Console.WriteLine(f, "x"); // expect-finding: cs.format-string covers: TextWriter format overloads
            Console.Write("[" + f + "]", 1); // expect-finding: cs.format-string covers: TextWriter format overloads
            writer.WriteLine(f, DateTime.Now); // expect-finding: cs.format-string covers: TextWriter format overloads
            streamWriter.Write(f, 1, 2); // expect-finding: cs.format-string covers: TextWriter format overloads
        }

        // Hardened: constant TextWriter formats; single-argument writes take no format; binary writes.
        public void WritersSafe(System.IO.TextWriter writer, System.IO.BinaryWriter binaryWriter, System.IO.Stream stream)
        {
            string f = Request.Form["f"];
            Console.WriteLine("{0}", f);
            Console.WriteLine(f);
            writer.Write(f);
            writer.WriteLine("{0} {1}", f, 1);
            byte[] data = System.Text.Encoding.UTF8.GetBytes(f);
            binaryWriter.Write(data, 0, data.Length);
            stream.Write(data, 0, data.Length);
        }

        // Hardened: the char[] buffer overload Write(buffer, index, count) takes no format.
        public void WriterBuffers(System.IO.StreamWriter sw, System.IO.TextWriter writer)
        {
            char[] charBuf = Request.Form["f"].ToString().ToCharArray();
            int i = 0, n = charBuf.Length;
            sw.Write(charBuf, i, n);
            writer.Write(buffer, i, n);
            writer.Write(Request.Form["f"].ToString().ToCharArray(), i, n);
        }

        // Hardened: constant format.
        public string FmtSafe()
        {
            string f;
            f = Request.QueryString["f"];
            return String.Format("{0}", f);
        }
    }
}
