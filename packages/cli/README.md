# scanx

A static application security scanner you run from the command line or in CI.
It finds:

- **Vulnerabilities in your code (SAST)**: pattern and taint rules that follow
  user input to dangerous calls, across files, for JavaScript / TypeScript, Go,
  Java, PHP, C# (including Razor and Web Forms views), Kotlin, Python and Ruby.
- **Leaked secrets**: API keys, tokens, private keys and hardcoded credentials.
- **Insecure configuration**: Dockerfiles, YAML, JSON, TOML, XML and
  `.properties` files.
- **Vulnerable dependencies (SCA)**: lockfiles matched offline against the OSV
  advisory database.

scanx never executes the code it scans, and a plain scan makes no network
calls.

![scanx reporting a SQL injection, a command injection and a hard-coded secret](https://raw.githubusercontent.com/DevLink-Tech-Academy/scanx/main/docs/assets/scan-demo.svg)

## Use

Node 20 or later is required.

```sh
# scan the current project without installing anything
npx @scanx-sec/cli scan .

# or install the `scanx` command
npm install -g @scanx-sec/cli
scanx scan /path/to/your/project
```

The scan prints each finding with its file, line, rule and a suggested fix,
and exits `1` if anything is at or above the failure threshold (`high` by
default).

```sh
scanx scan . --format sarif --output scanx.sarif   # for code-scanning uploads
scanx scan . --format pdf --output report.pdf      # a report to share
scanx history list                                 # earlier scans of this project
scanx --help
```

## Documentation

- [README](https://github.com/DevLink-Tech-Academy/scanx#readme)
- [User guide](https://github.com/DevLink-Tech-Academy/scanx/blob/main/docs/user-guide.md)
- [Writing rules](https://github.com/DevLink-Tech-Academy/scanx/blob/main/docs/rule-authoring.md)
- [Issues](https://github.com/DevLink-Tech-Academy/scanx/issues)

## License

Apache-2.0
