#!/usr/bin/env python3
"""Check a third-party MCAP decryption tool against test-vectors/mcap (spec/mcap-encryption.md).

Runs your tool once per case of test-vectors/mcap/manifest.json and checks what it did:

  expect "ok"     the tool exits 0 and writes a valid, fully decrypted MCAP whose content
                  (schemas, channels, messages, attachments, metadata) equals the plain twin;
                  with --byte-exact the output must also equal the plain twin byte for byte
  expect "error"  the tool exits non-zero and leaves no output file; the case's error_class
                  says which kind of refusal is expected (your error text is not compared)

Your tool is given as a command template; these placeholders are filled in per case:

  {key}        the test RSA private key (PKCS#8 PEM) that opens every fixture
  {src}        the encrypted input file
  {dst}        the output file to write (its directory exists, the file does not)
  {options}    the case's options, mapped to your flags with --flag (see below)
  {robocap_id} the fixtures' device id

    python mcap_conformance.py --cmd "mytool --key {key} {options} {src} {dst}"
    python mcap_conformance.py --cmd "java -jar dec.jar -k {key} -i {src} -o {dst} {options}" \\
        --flag skip_bad=--skip-damaged --flag allow_unauthenticated_tail=--accept-no-auth

Default flags: skip_bad=--skip-bad, allow_unauthenticated_tail=--allow-unauthenticated-tail.
--verification-in-stdout also requires the tool to print each ok case's verification level
("authenticated", "repaired", "tail_unauthenticated") on stdout.

Only the Python standard library is needed. The content check reads chunks with compression
"" (uncompressed); if your tool writes compressed chunks, use --byte-exact or write
uncompressed output for this check.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import shlex
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

MAGIC = b"\x89MCAP0\r\n"
OP_HEADER, OP_FOOTER, OP_SCHEMA, OP_CHANNEL, OP_MESSAGE, OP_CHUNK, OP_MESSAGE_INDEX = 1, 2, 3, 4, 5, 6, 7
OP_ATTACHMENT, OP_METADATA, OP_DATA_END = 9, 12, 15
ROBOCAP_RECORDS = ("robocap.encryption", "robocap.auth")
DEFAULT_FLAGS = {"skip_bad": "--skip-bad", "allow_unauthenticated_tail": "--allow-unauthenticated-tail"}
DEFAULT_VECTORS = Path(__file__).resolve().parents[2] / "test-vectors"


class Invalid(Exception):
    pass


def _string(d: bytes, p: int) -> tuple[str, int]:
    n = struct.unpack_from("<I", d, p)[0]
    return d[p + 4:p + 4 + n].decode("utf-8"), p + 4 + n


def _string_map(d: bytes, p: int) -> dict:
    n = struct.unpack_from("<I", d, p)[0]
    p, end, out = p + 4, p + 4 + n, {}
    while p < end:
        k, p = _string(d, p)
        v, p = _string(d, p)
        out[k] = v
    return out


def mcap_content(path: Path) -> dict:
    """What a decrypted file means, independent of its layout: the parts that must match."""
    data = path.read_bytes()
    if not data.startswith(MAGIC) or not data.endswith(MAGIC):
        raise Invalid("not an MCAP file (magic missing at start or end)")
    content = {"schemas": [], "channels": [], "messages": [], "attachments": [], "metadata": []}
    pos, footer = len(MAGIC), False
    while pos + 9 <= len(data) - len(MAGIC):
        opcode, length = struct.unpack_from("<BQ", data, pos)
        body = data[pos + 9:pos + 9 + length]
        if len(body) != length:
            raise Invalid(f"record at offset {pos} is cut off")
        if opcode == OP_FOOTER:
            footer = True
            break
        if opcode == OP_DATA_END:
            pass
        elif opcode == OP_SCHEMA:
            content["schemas"].append(body.hex())
        elif opcode == OP_CHANNEL:
            content["channels"].append(body.hex())
        elif opcode == OP_MESSAGE:
            content["messages"].append(body.hex())
        elif opcode == OP_CHUNK:
            compression, p = _string(body, 28)
            if compression:
                raise Invalid(f"chunk at offset {pos} has compression {compression!r}: still encrypted, or "
                              f"compressed (use --byte-exact or write uncompressed chunks)")
            size = struct.unpack_from("<Q", body, p)[0]
            records, q = body[p + 8:p + 8 + size], 0
            while q < len(records):
                op, n = struct.unpack_from("<BQ", records, q)
                if op == OP_MESSAGE:
                    content["messages"].append(records[q + 9:q + 9 + n].hex())
                q += 9 + n
        elif opcode == OP_ATTACHMENT:
            content["attachments"].append(body[:-4].hex())   # without its CRC
        elif opcode == OP_METADATA:
            name, p = _string(body, 0)
            if name in ROBOCAP_RECORDS:
                raise Invalid(f"output still carries the {name} record")
            content["metadata"].append([name, _string_map(body, p)])
        pos += 9 + length
    if not footer:
        raise Invalid("no footer")
    for key in ("schemas", "channels", "messages", "attachments"):
        content[key].sort()
    content["metadata"].sort(key=json.dumps)
    return content


def compare(out_path: Path, plain_path: Path) -> str | None:
    """None when the decrypted output means the same as the plain twin, else the first difference."""
    got, want = mcap_content(out_path), mcap_content(plain_path)
    for key in ("schemas", "channels", "messages", "attachments", "metadata"):
        if got[key] != want[key]:
            return f"{key} differ ({len(got[key])} in the output, {len(want[key])} expected)"
    return None


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--cmd", required=True, help="command template of your tool (see the placeholders above)")
    parser.add_argument("--vectors", type=Path, default=DEFAULT_VECTORS, help="the test-vectors directory")
    parser.add_argument("--flag", action="append", default=[], metavar="OPTION=FLAG",
                        help="your tool's flag for a manifest option (repeatable)")
    parser.add_argument("--byte-exact", action="store_true", help="also require byte-identical output")
    parser.add_argument("--verification-in-stdout", action="store_true",
                        help="also require the verification level of ok cases on stdout")
    parser.add_argument("--timeout", type=int, default=120, help="seconds per case")
    parser.add_argument("-v", "--verbose", action="store_true", help="show the tool's output of failed cases")
    args = parser.parse_args()

    flags = dict(DEFAULT_FLAGS)
    for item in args.flag:
        option, _, flag = item.partition("=")
        flags[option] = flag
    mcap_dir = args.vectors / "mcap"
    manifest = json.loads((mcap_dir / "manifest.json").read_text())
    key = args.vectors / manifest["private_key"]

    failures = 0
    with tempfile.TemporaryDirectory(prefix="mcap-conformance-") as tmp:
        for index, case in enumerate(manifest["cases"]):
            src = mcap_dir / case["file"]
            out_dir = Path(tmp) / f"case{index}"
            out_dir.mkdir()
            dst = out_dir / src.name
            options = " ".join(flags[o] for o, on in sorted(case["options"].items()) if on)
            command = args.cmd.format(key=shlex.quote(str(key)), src=shlex.quote(str(src)),
                                      dst=shlex.quote(str(dst)), options=options,
                                      robocap_id=shlex.quote(manifest["robocap_id"]))
            label = case["file"] + (f" [{options}]" if options else "")
            try:
                run = subprocess.run(shlex.split(command), capture_output=True, text=True, timeout=args.timeout)
                code, stdout, stderr = run.returncode, run.stdout, run.stderr
            except subprocess.TimeoutExpired:
                code, stdout, stderr = None, "", "timed out"
            except OSError as e:
                print(f"cannot run the tool: {e}", file=sys.stderr)
                return 2

            problem = None
            if code is None:
                problem = f"timed out after {args.timeout}s"
            elif case["expect"] == "ok":
                if code != 0:
                    problem = f"exit {code}, expected success"
                elif not dst.is_file():
                    problem = "no output file"
                else:
                    try:
                        problem = compare(dst, mcap_dir / case["plain"])
                    except Invalid as e:
                        problem = f"output is not a valid decrypted MCAP: {e}"
                    plain = (mcap_dir / case["plain"]).read_bytes()
                    if problem is None and args.byte_exact and dst.read_bytes() != plain:
                        problem = (f"output differs from {case['plain']} byte for byte (sha256 "
                                   f"{hashlib.sha256(dst.read_bytes()).hexdigest()[:16]}…)")
                    if problem is None and args.verification_in_stdout and case["verification"] not in stdout:
                        problem = f"stdout does not name the verification level {case['verification']!r}"
                expected = f"ok, {case['verification']}"
            else:
                if code == 0:
                    problem = f"exit 0, expected a refusal ({case['error_class']})"
                elif dst.exists():
                    problem = "refused, but left an output file"
                expected = f"refuse: {case['error_class']}"

            if problem:
                failures += 1
                print(f"FAIL  {label}\n      expected {expected}; {problem}")
                if args.verbose:
                    for line in (stdout + stderr).strip().splitlines()[-5:]:
                        print(f"      | {line}")
            else:
                print(f"pass  {label}  ({expected})")

    total = len(manifest["cases"])
    print(f"\n{total - failures}/{total} cases passed")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
