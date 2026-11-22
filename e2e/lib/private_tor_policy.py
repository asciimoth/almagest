"""Install the private Tor authority list and runtime library mappings."""

import json
import os
import pathlib
import re
import subprocess
import sys

arguments = []
for raw in pathlib.Path(sys.argv[1]).read_text(encoding="utf-8").splitlines():
    key, value = raw.split(maxsplit=1)
    arguments.extend(({"Literal": "--" + key}, {"Literal": value}))
argument_replacement = ",\n".join("\t\t\t\t\t" + json.dumps(item) for item in arguments)

libraries = []
output = subprocess.run(
    ["ldd", "/usr/bin/tor"], check=True, capture_output=True, text=True
).stdout
for raw in output.splitlines():
    match = re.match(r"\s*\S+\s+=>\s+(/\S+)", raw)
    if match is None:
        match = re.match(r"\s*(/\S+)\s+\(", raw)
    if match is None:
        continue
    target = match.group(1)
    libraries.append(
        {"Source": os.path.realpath(target), "Target": target, "Executable": True}
    )
library_replacement = ",\n".join("\t\t\t\t\t" + json.dumps(item) for item in libraries)

path = pathlib.Path(sys.argv[2])
text = path.read_text(encoding="utf-8")
replacements = {
    "\t\t\t\t\t// %E2E_TOR_ARGUMENTS%": argument_replacement,
    "\t\t\t\t\t// %E2E_TOR_READ_ONLY%": library_replacement,
}
for marker, replacement in replacements.items():
    if text.count(marker) != 1:
        raise SystemExit(
            f"Tor policy marker is missing or duplicated: {marker.strip()}"
        )
    text = text.replace(marker, replacement)
path.write_text(text, encoding="utf-8")
