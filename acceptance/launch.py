"""Start one part of the gate. launch.sh runs this, isolated (`python -I`)."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))


def main() -> int:
    part, *args = sys.argv[1:]
    if part == "gate":
        from jmo_gate import gate

        return gate.main(args)
    if part == "gate-calibrate":
        from jmo_gate import calibrate

        return calibrate.main(args)
    if part == "journeys":
        from jmo_gate import hooks

        return hooks.run_journeys(*args)
    raise SystemExit(f"launch.py: no part is called {part!r}")


if __name__ == "__main__":
    sys.exit(main())
