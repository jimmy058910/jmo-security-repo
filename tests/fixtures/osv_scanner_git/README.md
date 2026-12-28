# osv-scanner on a dependency installed from git (#1985)

What osv-scanner 2.7.1 wrote on 2026-12-23, on Linux, for a `package-lock.json` with a
dependency installed from git. JMo has no database for those, so the scanner reports one
that is missing. `tests/unit/test_osv_scanner_wiring.py` reads these files.

| Folder | The other package | Exit code | The report |
|---|---|---|---|
| `a` | `is-odd`, with no advisory | 127 | one run with no result |
| `b` | `left-pad` 1.0.0, vulnerable in `tests/fixtures/osv-db` | 1 | `JMO-TEST-2026-0001` |

Each folder has the lockfile, all of stderr (`stderr.txt`, UTF-8) and the output file
(`osv-scanner.json`, which is SARIF). Nothing was on stdout.

The scanner ran in the lockfile's folder with the command line of a scan, offline, on the
databases of `tests/fixtures/osv-db`:

```text
osv-scanner scan source --format sarif --output-file <file> --offline-vulnerabilities
  --no-resolve --allow-no-lockfiles --no-call-analysis=all -L :package-lock.json
```

Two things were replaced: the lockfile's folder by `/work/app`, and the folder of the
databases by `/work/db`.
