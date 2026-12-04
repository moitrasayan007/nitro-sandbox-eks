#!/usr/bin/env python3
"""Extract the base64 Cedar policy and predicted PCR17 from genpolicy output.

eks-nitro-sandbox-genpolicy prints the base64 policy and the predicted PCR17.
The exact layout isn't specified in the docs, so this parser is tolerant:
  - PCR17: a 96-hex-char (SHA-384) value, preferring one on a line mentioning PCR17.
  - policy: the longest base64 token (>=64 chars) on stdout that decodes cleanly.

Usage: genpolicy_parse.py <stdout-file> <stderr-file> <out-prefix>
"""
import base64
import binascii
import re
import sys

HEX96 = re.compile(r"(?<![0-9a-fA-F])([0-9a-fA-F]{96})(?![0-9a-fA-F])")
B64 = re.compile(r"[A-Za-z0-9+/]{64,}={0,2}")


def main(out_path: str, err_path: str, prefix: str) -> None:
    out, err = open(out_path).read(), open(err_path).read()
    both = out + "\n" + err

    pcr17 = None
    for line in both.splitlines():
        if "pcr17" in line.lower() or "pcr 17" in line.lower():
            m = HEX96.search(line)
            if m:
                pcr17 = m.group(1)
                break
    if pcr17 is None:
        hexes = HEX96.findall(both)
        pcr17 = hexes[0] if len(hexes) == 1 else None

    policy = None
    for source in (out, both):
        for tok in sorted(B64.findall(source), key=len, reverse=True):
            if HEX96.fullmatch(tok):
                continue
            try:
                base64.b64decode(tok, validate=True)
            except binascii.Error:
                continue
            policy = tok
            break
        if policy:
            break

    if not pcr17 or not policy:
        sys.stderr.write("Could not parse genpolicy output. stdout:\n" + out[:4000] + "\nstderr:\n" + err[:4000] + "\n")
        sys.exit("genpolicy_parse.py: missing " + ", ".join(n for n, v in (("PCR17", pcr17), ("policy", policy)) if not v))

    open(prefix + ".policy.b64", "w").write(policy)
    open(prefix + ".pcr17", "w").write(pcr17.lower())
    decoded = base64.b64decode(policy)
    try:
        open(prefix + ".cedar", "w").write(decoded.decode("utf-8"))
    except UnicodeDecodeError:
        open(prefix + ".policy.bin", "wb").write(decoded)
    print(f"PCR17={pcr17.lower()}  policy={len(policy)} b64 chars -> {prefix}.policy.b64")


if __name__ == "__main__":
    main(*sys.argv[1:4])
