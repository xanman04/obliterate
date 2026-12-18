#!/usr/bin/env python3
"""scripts/install.sh against throwaway homes only. Run it like test_launcher.py."""
from harness import *

e = Env("i")
INST = str(ROOT / "scripts/install.sh")
ENGINE = os.environ.get("OBL_ENGINE") or str(ROOT / "upstream/packages/cli/dist/cli-linux-x64/bin/obl")
real = Path.home()
before = [os.path.lexists(real / x) for x in (".local/bin/obl", ".local/share/obl", ".config/obl")]


def inst(*a, engine=ENGINE):
    return subprocess.run([INST, "--prefix", str(e.home), *(["--engine", str(engine)] if engine else []), *a],
                          capture_output=True, text=True)


try:
    b = e.home / ".local/bin/obl"
    b.parent.mkdir(parents=True)
    b.write_text("#!/bin/sh\necho mine\n")
    r = inst()
    check("refuses to overwrite a foreign ~/.local/bin/obl", r.returncode == 1 and b.read_text().endswith("mine\n")
          and not (e.home / ".local/share/obl").exists(), r.stderr)
    r = inst("--uninstall", engine=None)
    check("uninstall refuses too", r.returncode == 1 and b.exists(), r.stderr)
    b.unlink()
    r = inst()
    check("installer succeeds", r.returncode == 0, r.stdout + r.stderr)
    v = e.home / ".local/share/obl/versions"
    cur = os.readlink(v / "current")
    check("installs a version with current and the command link", (v / cur).is_dir() and b.is_symlink(), r.stdout)
    check("installed code is read-only", not os.access(v / cur / "launcher/main.py", os.W_OK) and not os.access(v / cur, os.W_OK))

    def versions():
        return [x for x in v.iterdir() if x.is_dir() and not x.is_symlink()]
    check("reinstalling the same thing is a no-op", inst().returncode == 0 and len(versions()) == 1)
    r = subprocess.run([str(b), "--version"], cwd="/", capture_output=True, text=True, env={"PATH": "/usr/bin"})
    check("command works from / with a bare environment", r.returncode == 0 and r.stdout.startswith(json.loads((Path(__file__).resolve().parents[2] / "config" / "brand.json").read_text())["name"] + " "), r.stdout + r.stderr)

    e.base = [str(b), "--test-home", str(e.home)]
    e.env.pop("OBL_ENGINE", None)
    p = e.project("p")
    e.stub("echo")
    e.obl("key", "set", "--stdin", cwd=p, inp=KEY + "\n")
    r = e.obl("run", "--title", "t", "from the install", cwd=p)
    check("a turn works from the installed copy (no checkout, installed engine)",
          r.returncode == 0 and "Echo: from the install" in r.stdout, r.stdout + r.stderr)
    check("no leftovers", not e.leftovers(p), e.leftovers(p, 0))

    fake = e.home / "engine2"
    for i in range(4):
        fake.write_text(f"#!/bin/sh\necho {i}\n")
        fake.chmod(0o755)
        r = inst(engine=fake)
        time.sleep(0.05)
    check("keeps the 3 newest versions", len(versions()) == 3
          and (v / os.readlink(v / "current") / "engine/obl").read_text().endswith("3\n"), versions())
    data = [e.home / ".config/obl/keys", e.home / ".config/obl/config.toml", e.home / ".local/share/obl/projects",
            e.home / ".local/state/obl/ledger"]
    check("user data exists before uninstall", all(d.exists() for d in data))
    r = inst("--uninstall", engine=None)
    check("uninstall removes the code and keeps user data", r.returncode == 0 and not os.path.lexists(b) and not v.exists()
          and all(d.exists() for d in data), r.stdout + r.stderr)
    check("the real home is unchanged", before == [os.path.lexists(real / x) for x in (".local/bin/obl", ".local/share/obl", ".config/obl")])
finally:
    e.close()
finish()
