# Temporary: lists of `jmo` commands with their expected results

These files belong to one trial run on GitHub's runners and are never merged.
`list-a.json` and `list-b.json` hold commands that were tried by hand on Linux, each
with the exit code and the output it must give; `list-u.json` holds the same for
results and a history database that v1.1.1 wrote. `runlist.py` runs a list and prints
pass, fail, blocked or skipped for each line (`runlist-u.py` also unpacks the carried
files of `list-u.json`). The workflow `zz-full-test-lists.yml` runs all three on
Windows and inside the Docker image built from this checkout.
