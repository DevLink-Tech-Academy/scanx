import fg from "fast-glob";

export async function discoverFiles(rootDir: string, exclude: string[]): Promise<string[]> {
  const files = await fg("**/*", {
    cwd: rootDir,
    dot: true,
    onlyFiles: true,
    ignore: exclude,
    followSymbolicLinks: false,
  });
  return files.map((f) => f.replace(/\\/g, "/")).sort();
}
