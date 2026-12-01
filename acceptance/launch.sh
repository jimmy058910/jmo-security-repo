#!/bin/sh
# Start one part of the gate, and give its caller exactly 0, 1 or 2.
#
# The part itself says 10 (every row passed) or 11 (at least one did not).
# Everything else becomes 2: a Python crash exits 1, and uv has exit codes of
# its own, so neither can be taken for a result.
here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd -P) || exit 2
for tool in uv git; do
  command -v "$tool" >/dev/null 2>&1 || {
    echo "gate: could not run: $tool is not on PATH" >&2
    exit 2
  }
done
unset PYTHONPATH PYTHONHOME PYTHONUTF8 VIRTUAL_ENV
# --isolated: with --no-project alone, uv adds the packages of a .venv it finds
# where the gate was called. In a checkout that is the editable install of JMo.
# -X utf8: for the gate's own output, which a Windows code page cannot all hold.
# No `jmo` gets it: a user's does not have it.
uv run --quiet --isolated --no-project --no-config --python 3.12 \
  --with-requirements "$here/requirements.txt" \
  -- python -I -B -X utf8 "$here/launch.py" "$@"
case $? in
10) exit 0 ;;
11) exit 1 ;;
*) exit 2 ;;
esac
