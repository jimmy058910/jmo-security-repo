#!/usr/bin/env python3
"""Run a list of `jmo` lines and print pass, fail, blocked or skipped for each.

runlist.py LIST.json --work NEW_FOLDER --on linux|windows|image [--jmo PATH]
           [--tools] [--network] [--standins DIR] [--only ID ...]
Exit 0: nothing failed or was blocked. 1: something was. 2: it could not start.
"""
import argparse, base64, gzip, hashlib, json, os, re, shutil, subprocess, sys
from pathlib import Path

KEEP = ("SYSTEMROOT SYSTEMDRIVE WINDIR COMSPEC PATHEXT PROGRAMDATA NUMBER_OF_PROCESSORS "
        "PROCESSOR_ARCHITECTURE PROGRAMFILES PROGRAMW6432 COMMONPROGRAMFILES ALLUSERSPROFILE PUBLIC DOCKER_CONTAINER LD_LIBRARY_PATH SSL_CERT_FILE").split()


def fill(value, names):
    if isinstance(value, list):
        return [fill(item, names) for item in value]
    if isinstance(value, dict):
        return {key: fill(item, names) for key, item in value.items()}
    if isinstance(value, str):
        return re.sub(r"\{\{(\w+)\}\}", lambda m: str(names[m[1]]), value)
    return value


def at(data, path):
    for part in filter(None, path.split("/")):
        data = len(data) if part == "#" else data[int(part) if isinstance(data, list) else part]
    return data


def make_fixture(place, fixture, names, env):
    for number, files in enumerate(fixture.get("commits") or [fixture["files"]]):
        for name, text in files.items():
            path = place / name
            if text is None:
                path.unlink()
                continue
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(gzip.decompress(base64.b64decode(text["gzip64"])) if isinstance(text, dict)
                             else fill(text, names).encode())
        if fixture.get("commits"):
            who = {f"GIT_{r}_{k}": v for r in ("AUTHOR", "COMMITTER") for k, v in
                   (("NAME", "Test One"), ("EMAIL", "one@example.invalid"), ("DATE", f"2026-01-0{number + 1}T00:00:00Z"))}
            for args in ([["init", "-q", "-b", "main"]] if number == 0 else []) + [["add", "-A"], ["commit", "-qm", f"c{number}"]]:
                subprocess.run(["git", "-c", "commit.gpgsign=false", "-c", "core.autocrlf=false", *args], cwd=place,
                               env=env | who | {"GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}, check=True)


def wrong(check, done, folder):
    """What is wrong with the output, or None."""
    if not {"json", "text", "absent", "lines", "gone"} & set(check):
        return f"the check has no test in it: {sorted(check)}"
    try:
        if "gone" in check:
            return "is still there" if (folder / check["file"]).exists() else None
        if "file" in check:
            text = (folder / check["file"]).read_bytes().decode("utf-8", "replace")
        else:
            text = done[check.get("stream", "stdout")]
        if not text.strip() and "absent" not in check:
            return "empty"
        if "lines" in check and len(text.splitlines()) != check["lines"]:
            return f"has {len(text.splitlines())} lines, not {check['lines']}"
        if "text" in check and check["text"] not in text:
            return f"has no {check['text']!r}"
        if "absent" in check and check["absent"] in text:
            return f"has {check['absent']!r}"
        if "json" in check:
            got = at(json.loads(text), check["json"])
            if "equals" in check and got != check["equals"]:
                return f"{check['json']} is {got!r}, not {check['equals']!r}"
            if "equals" not in check and got in (None, "", [], {}):
                return f"{check['json']} has no value"
    except (OSError, ValueError, LookupError, TypeError) as exc:
        return f"{type(exc).__name__}: {exc}"
    return None


def main():
    ask = argparse.ArgumentParser()
    ask.add_argument("list")
    ask.add_argument("--work", required=True)
    ask.add_argument("--on", required=True, choices=["linux", "windows", "image"])
    ask.add_argument("--jmo", default="jmo")
    ask.add_argument("--standins")
    ask.add_argument("--tools", action="store_true")
    ask.add_argument("--network", action="store_true")
    ask.add_argument("--only", nargs="*")
    args = ask.parse_args()
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    jmo, work = shutil.which(args.jmo), Path(args.work).resolve()
    jmo = jmo and os.path.abspath(jmo)
    if jmo is None or work.exists():
        print(f"no jmo at {args.jmo}" if jmo is None else f"{work} exists already")
        return 2
    home, tmp = work / "home", work / "tmp"
    for folder in (home / "AppData" / "Roaming", home / "AppData" / "Local", home / "Documents", tmp):
        folder.mkdir(parents=True)
    path = os.pathsep.join(filter(None, [args.standins and str(Path(args.standins).resolve()), str(Path(jmo).parent), os.environ["PATH"]]))
    env = {k: os.environ[k] for k in KEEP if k in os.environ} | {
        "HOME": str(home), "USERPROFILE": str(home), "APPDATA": str(home / "AppData" / "Roaming"),
        "LOCALAPPDATA": str(home / "AppData" / "Local"), "TMPDIR": str(tmp), "TEMP": str(tmp), "TMP": str(tmp),
        "PATH": path, "LANG": "C.UTF-8", "TERM": "dumb"}
    whole = json.loads(Path(args.list).read_text(encoding="utf-8"))
    # Built here, so that no file holds a string that a secret scanner reports.
    names = {"work": work.as_posix(), "home": home.as_posix(),
             "token": "ghp" + "_" + hashlib.sha256(b"made up for the full test").hexdigest()[:36]}
    for name, fixture in whole["fixtures"].items():
        (work / name).mkdir(parents=True)
        make_fixture(work / name, fixture, names, env)
    state = {}
    for line in whole["lines"]:
        name = line["id"]
        if args.only and name not in args.only:
            continue
        why = (f"not for {args.on}: {line.get('reason')}" if args.on not in line["runs_on"] else
               "needs --tools" if line.get("tools") and not args.tools else
               "needs --network" if line.get("network") and not args.network else
               "needs --standins" if line.get("standin") and not args.standins else "")
        missing = [need for need in line.get("needs", []) if state.get(need) != "pass"]
        if missing and not why and all(state.get(need) == "skipped" for need in missing):
            why = "needs " + ", ".join(missing) + ", skipped here"
        if why or missing:
            state[name] = "skipped" if why else "blocked"
            print(f"{state[name]:8}{name}  {why or 'needs ' + ', '.join(missing)}", flush=True)
            continue
        folder = work / line.get("cwd", "cwd")
        folder.mkdir(parents=True, exist_ok=True)
        problems = []
        try:
            # Files, not pipes: a scanner that outlives a timeout would hold a pipe open.
            (work / ".stdin").write_bytes(line.get("stdin", "").encode())
            with open(work / ".stdin", "rb") as given, open(work / ".stdout", "wb") as out, open(work / ".stderr", "wb") as err:
                ran = subprocess.run([jmo, *fill(line["argv"], names)], cwd=folder, env=env | fill(line.get("env", {}), names),
                                     stdin=given, stdout=out, stderr=err, timeout=line.get("timeout", 300))
            done = {"stdout": (work / ".stdout").read_bytes().decode("utf-8", "replace"),
                    "stderr": (work / ".stderr").read_bytes().decode("utf-8", "replace")}
            if ran.returncode != line["exit"]:
                problems.append(f"exit {ran.returncode}, not {line['exit']}: {(done['stderr'] or done['stdout']).strip()[-300:]}")
            if "Traceback (most recent call last)" in done["stdout"] + done["stderr"]:
                problems.append("a traceback")
            for check in fill(line.get("checks", []), names):
                if said := wrong(check, done, work):
                    problems.append(f"{check.get('file') or check.get('stream', 'stdout')}: {said}")
            for key, where in line.get("save", {}).items():
                names[key] = at(json.loads(done["stdout"]), where)
        except (subprocess.TimeoutExpired, OSError, ValueError, LookupError, TypeError) as exc:
            problems.append(f"{type(exc).__name__}: {str(exc)[:300]}")
        state[name] = "fail" if problems else "pass"
        print(f"{state[name]:8}{name}  {' | '.join(problems)}", flush=True)
    count = {word: list(state.values()).count(word) for word in ("pass", "fail", "blocked", "skipped")}
    print(json.dumps(count))
    return 1 if count["fail"] or count["blocked"] else 0


if __name__ == "__main__":
    sys.exit(main())
