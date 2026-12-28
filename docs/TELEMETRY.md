# Telemetry

**Status: Removed (v1.0.6).**

JMo Security no longer collects any usage telemetry. Earlier releases shipped an
opt-out telemetry module that reported anonymous, bucketed usage events, but it
was retired in v1.0.6: the tool now phones home to nothing, and no usage data
of any kind leaves your machine.

There is nothing to enable, disable, or opt out of. The former
`JMO_TELEMETRY_*` environment variables and the `telemetry:` block in `jmo.yml`
are no longer read.

- **What the tool sends now:** no usage data. When a report takes CVE ids from the
  findings for the priority score, it sends those whose cached answer is missing or out
  of date to FIRST.org to get EPSS scores, and downloads CISA's KEV list when its cached
  copy is missing or out of date.
- **What is stored locally:** the scan results, the scan history, and JMo's own files in
  `~/.jmo`, such as settings, caches and tools. History is on by default, and
  `--no-store-history` turns it off. A scan in which no tool ran is not stored in it.
- **Privacy policy:** <https://jmotools.com/privacy>

Project adoption is tracked instead through public, external signals (PyPI
downloads, Docker Hub pulls, and GitHub stars/traffic) that require no
in-tool instrumentation.
