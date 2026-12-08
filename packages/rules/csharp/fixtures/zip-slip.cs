using System.IO;
using System.IO.Compression;

public class ZipSlip
{
    public void Unzip(ZipArchive archive, string dest)
    {
        foreach (var entry in archive.Entries)
        {
            var target = Path.Combine(dest, entry.FullName); // expect-finding: cs.zip-slip covers: System.IO.Compression
            entry.ExtractToFile(target, true); // expect-finding: cs.zip-slip covers: System.IO.Compression
        }
    }

    // Hardened: containment check.
    public void UnzipSafe(ZipArchive archive, string dest)
    {
        foreach (var entry in archive.Entries)
        {
            var target = Path.GetFullPath(Path.Combine(dest, entry.FullName));
            if (!target.StartsWith(Path.GetFullPath(dest) + Path.DirectorySeparatorChar)) continue;
            entry.ExtractToFile(target, true);
        }
    }

    // Phase 3: SharpZipLib ZipInputStream entries.
    public void UnzipSharpZipLib(Stream input, string dest)
    {
        using (var zis = new ICSharpCode.SharpZipLib.Zip.ZipInputStream(input))
        {
            ZipEntry theEntry;
            while ((theEntry = zis.GetNextEntry()) != null)
            {
                string target = Path.Combine(dest, theEntry.Name); // expect-finding: cs.zip-slip covers: SharpZipLib
                using (var fs = File.Create(target)) { zis.CopyTo(fs); } // expect-finding: cs.zip-slip covers: SharpZipLib
            }
        }
    }

    // SharpZipLib: the entry name reduced to its basename stays under dest.
    public void UnzipSharpZipLibSafe(Stream input, string dest)
    {
        using (var zis = new ICSharpCode.SharpZipLib.Zip.ZipInputStream(input))
        {
            ZipEntry theEntry;
            while ((theEntry = zis.GetNextEntry()) != null)
            {
                string target = Path.Combine(dest, Path.GetFileName(theEntry.Name));
                using (var fs = File.Create(target)) { zis.CopyTo(fs); }
            }
        }
    }

    // Phase 3: SharpCompress archive entries.
    public void UnzipSharpCompress(string archivePath, string dest)
    {
        using (var archive = ArchiveFactory.Open(archivePath))
        {
            foreach (var entry in archive.Entries)
            {
                entry.WriteToFile(Path.Combine(dest, entry.Key)); // expect-finding: cs.zip-slip covers: SharpCompress
            }
        }
    }

    // SharpCompress with a containment check; a settings dictionary's Key in a non-archive method.
    public void UnzipSharpCompressSafe(string archivePath, string dest)
    {
        using (var archive = ArchiveFactory.Open(archivePath))
        {
            foreach (var entry in archive.Entries)
            {
                var target = Path.GetFullPath(Path.Combine(dest, entry.Key));
                if (!target.StartsWith(Path.GetFullPath(dest) + Path.DirectorySeparatorChar)) continue;
                entry.WriteToFile(target);
            }
        }
    }

    public void WriteSettings(System.Collections.Generic.Dictionary<string, string> settings, string dest)
    {
        foreach (var entry in settings)
        {
            File.WriteAllBytes(Path.Combine(dest, entry.Key), new byte[0]);
        }
    }

    // System.IO.Compression: ZipArchiveEntry.Name is already the last path segment.
    public void UnzipFlat(ZipArchive archive, string dest)
    {
        foreach (var entry in archive.Entries)
        {
            entry.ExtractToFile(Path.Combine(dest, entry.Name), true);
        }
    }

    // Not zip slip: a directory listing (no archive in the method).
    public void CopyAll(DirectoryInfo dir, string dest)
    {
        foreach (var e in dir.GetFiles())
        {
            File.Create(Path.Combine(dest, e.FullName));
        }
    }
}
