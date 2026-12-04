#!/usr/bin/env python3
"""Render a manifest template, substituting ${VAR} from the environment.

Lines tagged `#@policy` are kept only when CEDAR_POLICY is set. That lets the
same template produce (1) the spec the Cedar policy is generated from and
(2) the final spec carrying the policy annotation.
"""
import os
import re
import sys

VAR = re.compile(r"\$\{([A-Z0-9_]+)\}")


def main(path: str) -> None:
    with_policy = bool(os.environ.get("CEDAR_POLICY"))
    missing, out = set(), []
    for line in open(path):
        if line.lstrip().startswith("#"):
            continue  # template comments don't belong in rendered output
        if "#@policy" in line:
            if not with_policy:
                continue
            line = line.replace("  #@policy", "").replace(" #@policy", "")

        def sub(m: "re.Match[str]") -> str:
            name = m.group(1)
            if name not in os.environ:
                missing.add(name)
                return m.group(0)
            return os.environ[name]

        out.append(VAR.sub(sub, line))
    if missing:
        sys.exit(f"render.py: unset variables in {path}: {', '.join(sorted(missing))}")
    sys.stdout.write("".join(out))


if __name__ == "__main__":
    main(sys.argv[1])
