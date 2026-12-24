#!/usr/bin/env python3
"""Compares SignMedia with other C2PA validators and prints a matrix of the results.

    cargo build
    npm ci --prefix tests/conformance/js
    tests/conformance/run.py --c2patool c2patool --output target/conformance

Everything is made on the spot and nothing needs the network. Exits with 1 if any result
differs from what is expected. `sources.json` lists the versions of the other tools.
"""

import argparse
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
sys.path.insert(0, str(HERE))
import reference  # noqa: E402

SMED = ROOT / "tests/fixtures/legacy"
KEYS = ["--cert", "keys/signer.pem", "--key", "keys/signer.key"]
VIDEO = ("-f lavfi -i testsrc2=size=160x120:rate=30:duration=6 -f lavfi -i sine=duration=6 "
         "-c:v libx264 -g 30 -sc_threshold 0 -bf 2 -pix_fmt yuv420p -c:a aac").split()
PICTURE = "-f lavfi -i testsrc2=size=320x240 -frames:v 1".split()
OTHER_PICTURE = "-f lavfi -i mandelbrot=size=320x240 -frames:v 1".split()
C2PATOOL_STATES = {"Trusted": "valid", "Valid": "untrusted", "Invalid": "invalid"}


class Bench:
    def __init__(self, args, directory):
        self.args, self.dir = args, Path(directory)
        ttp = json.loads((SMED / "expected.json").read_text())["ttp_key"]
        self.env = os.environ | {"SMED_TTP_PUBLIC_KEY": ttp}

    def run(self, *command, check=True):
        result = subprocess.run([str(part) for part in command], cwd=self.dir, env=self.env,
                                capture_output=True, text=True, timeout=120)
        if check and result.returncode:
            sys.exit(f"{command} failed:\n{result.stderr}")
        return result

    def signmedia(self, *command, check=True):
        return self.run(self.args.signmedia, *command, check=check)

    def ffmpeg(self, *args):
        self.run("ffmpeg", "-v", "error", "-nostdin", "-y", *args)

    def change(self, source, target, edit):
        data = bytearray((self.dir / source).read_bytes())
        (self.dir / target).write_bytes(bytes(edit(data)))


def flip(at):
    def edit(data):
        data[at(data)] ^= 1
        return data
    return edit


def jpeg_manifest(data):
    """The APP11 segments of a JPEG, which hold the C2PA manifest store."""
    at, found = 2, b""
    while data[at + 1] != 0xDA:
        size = 2 + int.from_bytes(data[at + 2:at + 4], "big")
        if data[at + 1] == 0xEB:
            found += data[at:at + size]
        at += size
    return found


def write_trust(directory):
    """The same trust settings for both programs: one root for signers and people."""
    names = {"signer_anchors": ["root.pem"], "identity_anchors": ["root.pem"]}
    (directory / "trust.json").write_text(json.dumps(names))
    pem = (directory / "root.pem").read_text()
    anchors = [{"trust_anchors": pem, "trust_uri": f"conformance:{kind}", "trust_kind": kind}
               for kind in ("manifest", "cawg")]
    settings = {"trust": {"anchors": anchors}, "verify": {"remote_manifest_fetch": False}}
    (directory / "settings.json").write_text(json.dumps(settings))


def make_cases(bench):
    """Returns rows of (file, trust directory, what it shows, expected result)."""
    signmedia, ffmpeg, change = bench.signmedia, bench.ffmpeg, bench.change
    signmedia("dev-credentials", "--output-dir", "keys")
    signmedia("dev-credentials", "--output-dir", "stranger", "--name", "Stranger")
    for name in ("keys", "stranger"):
        write_trust(bench.dir / name)
    ffmpeg(*VIDEO, "raw.mp4")
    for kind in ("jpg", "png"):
        ffmpeg(*PICTURE, f"raw.{kind}")
    ffmpeg(*OTHER_PICTURE, "other.jpg")

    cases = []

    def case(name, expected, about, trust="keys"):
        cases.append((name, trust, about, expected))

    for kind in ("jpg", "png", "mp4"):
        signmedia("sign", "--input", f"raw.{kind}", "--output", f"signed.{kind}", *KEYS)
        case(f"signed.{kind}", "valid", f"Import of a {kind.upper()} file")
        case(f"raw.{kind}", "absent", f"{kind.upper()} file without credentials")
    ffmpeg("-i", "raw.mp4", "-c", "copy", "raw.mkv")
    signmedia("sign", "--input", "raw.mkv", "--output", "repackaged.mp4", *KEYS)
    case("repackaged.mp4", "valid", "Import of an MKV file, c2pa.repackaged action")
    signmedia("sign", "--input", "raw.jpg", "--output", "created.jpg", "--new-creation",
              "digitalCreation", *KEYS)
    case("created.jpg", "valid", "New work, c2pa.created action")
    signmedia("sign", "--input", "raw.mp4", "--output", "people.mp4", "--author", "Ana",
              "--editor", "Ed", "--identity-cert", "keys/signer.pem", "--identity-key",
              "keys/signer.key", "--fingerprint", *KEYS)
    case("people.mp4", "valid", "cawg.metadata, CAWG identity and a custom fingerprint")
    signmedia("clip", "--input", "signed.mp4", "--output", "clip.mp4", "--start-time", "1",
              "--end-time", "4", *KEYS)
    case("clip.mp4", "valid", "Clip with parent ingredient and custom chunk lineage")
    signmedia("clip", "--input", "clip.mp4", "--output", "clip2.mp4", "--start-time", "1",
              "--end-time", "2", *KEYS)
    case("clip2.mp4", "valid", "Clip of a clip, two ingredients deep")
    signmedia("convert", "--input", SMED / "nested-v2.smed", "--output", "converted.mp4", *KEYS)
    case("converted.mp4", "valid", "Legacy .smed file converted, old signatures inside")

    case("signed.jpg", "untrusted", "Signer outside the trust anchors", trust="stranger")
    case("clip.mp4", "untrusted", "Clip by a signer outside the anchors", trust="stranger")
    change("signed.jpg", "pixels.jpg", flip(lambda data: len(data) - 500))
    case("pixels.jpg", "invalid", "One bit of the picture changed")
    change("signed.mp4", "packets.mp4", flip(lambda data: data.rindex(b"mdat") + 2000))
    case("packets.mp4", "invalid", "One bit of the video changed")
    change("clip.mp4", "lineage.mp4", flip(lambda data: data.rindex(b"first_packet") + 12))
    case("lineage.mp4", "invalid", "Custom chunk lineage changed")
    change("clip.mp4", "claim.mp4", flip(lambda data: data.rindex(b"xmp.iid:") + 10))
    case("claim.mp4", "invalid", "Claim changed after signing")
    # Give the unsigned picture the credentials of the signed one.
    manifest = jpeg_manifest((bench.dir / "signed.jpg").read_bytes())
    change("other.jpg", "copied.jpg", lambda data: data[:2] + manifest + data[2:])
    case("copied.jpg", "invalid", "Credentials copied from another picture")
    change("signed.jpg", "cut.jpg", lambda data: data[:len(data) * 3 // 4])
    case("cut.jpg", "invalid", "File cut short")
    ffmpeg("-i", "signed.mp4", "-c", "copy", "-map_metadata", "-1", "stripped.mp4")
    case("stripped.mp4", "absent", "Copied by a tool that drops the credentials")
    return cases


def ask_signmedia(bench, name, trust):
    result = bench.signmedia("verify", "--json", "--input", name, "--trust",
                             f"{trust}/trust.json", check=False)
    outcome = json.loads(result.stdout)["outcome"]
    return "untrusted" if outcome == "policy-failed" else outcome


def ask_c2patool(bench, name, trust):
    result = bench.run(bench.args.c2patool, "--settings", f"{trust}/settings.json", name,
                       check=False)
    if result.returncode:
        return "absent" if "No claim found" in result.stderr else "invalid"
    return C2PATOOL_STATES[json.loads(result.stdout)["validation_state"]]


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--signmedia", default=ROOT / "target/debug/signmedia", type=Path)
    parser.add_argument("--c2patool", default="c2patool")
    parser.add_argument("--wasm", type=Path, help="directory that wasm-bindgen wrote to")
    parser.add_argument("--output", default=ROOT / "target/conformance", type=Path)
    args = parser.parse_args()
    args.signmedia = args.signmedia.resolve()
    sources = json.loads((HERE / "sources.json").read_text())
    version = {tool["name"]: tool["version"] for tool in sources["implementations"]}
    found = subprocess.run([args.c2patool, "--version"], capture_output=True, text=True).stdout
    if version["c2patool"] not in found:
        sys.exit(f"c2patool {version['c2patool']} is needed, found: {found}")
    installed = HERE / "js/node_modules/@trustnxt/c2pa-ts/package.json"
    if json.loads(installed.read_text())["version"] != version["@trustnxt/c2pa-ts"]:
        sys.exit("The installed c2pa-ts is not the pinned version")

    args.output.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as directory:
        bench = Bench(args, directory)
        cases = make_cases(bench)
        names = sorted({case[0] for case in cases})
        answer = bench.run("node", HERE / "js/validate.mjs", *names)
        independent = json.loads(answer.stdout)
        rows, problems = [], []
        for name, trust, about, expected in cases:
            intact = independent[name]["intact"]
            row = {
                "file": name, "about": about, "expected": expected,
                "signmedia": ask_signmedia(bench, name, trust),
                "c2patool": ask_c2patool(bench, name, trust),
                "c2pa-ts": {None: "absent", True: "intact", False: "invalid"}[intact],
                "c2pa-ts codes": independent[name]["codes"],
            }
            rows.append(row)
            is_intact = expected in ("valid", "untrusted")
            wanted = (expected, expected, "intact" if is_intact else expected)
            if (row["signmedia"], row["c2patool"], row["c2pa-ts"]) != wanted:
                problems.append(row)
        if args.wasm:
            check_wasm(bench, problems)

    # The checked-in vectors are what the separate Python reader says today.
    vectors = json.loads((ROOT / "tests/fixtures/merkle/vectors-v1.json").read_text())
    if reference.vectors() != vectors:
        problems.append("vectors-v1.json differs from reference.py")
    wanted = json.loads((SMED / "expected.json").read_text())
    for name, details in wanted["files"].items():
        data = (SMED / f"{name}.smed").read_bytes()
        if reference.read_smed(data, wanted["ttp_key"]) != details:
            problems.append(f"expected.json differs from reference.py for {name}")

    report = {"sources": sources, "commit": git_commit(), "cases": rows, "problems": problems}
    (args.output / "matrix.json").write_text(json.dumps(report, indent=1) + "\n")
    text = as_markdown(rows, version, args.wasm)
    (args.output / "matrix.md").write_text(text)
    print(text)
    for problem in problems:
        print("UNEXPECTED:", json.dumps(problem), file=sys.stderr)
    return 1 if problems else 0


def check_wasm(bench, problems):
    """The browser build and the program must agree about the same signed manifests."""
    names = []
    for path in sorted(SMED.glob("*.smed")):
        manifest = reference.read_manifest(path.read_bytes())
        broken = json.loads(json.dumps(manifest))
        broken["content"]["created_at"] = "2020-01-01T00:00:00Z"
        for name, content in ((path.stem, manifest), (path.stem + "-changed", broken)):
            names.append(f"{name}.json")
            (bench.dir / names[-1]).write_text(json.dumps(content))
    answer = bench.run("node", HERE / "js/wasm.cjs", bench.args.wasm.resolve(), *names)
    for name, report in json.loads(answer.stdout).items():
        expected = "invalid" if name.endswith("-changed.json") else "valid"
        if (report["outcome"], report["media_binding"]) != (expected, "not-checked"):
            problems.append({"wasm": name, "report": report})


def git_commit():
    result = subprocess.run(["git", "rev-parse", "HEAD"], cwd=ROOT, capture_output=True, text=True)
    return result.stdout.strip() or None


def as_markdown(rows, version, has_wasm):
    lines = [
        "# Conformance matrix", "",
        f"C2PA {json.loads((HERE / 'sources.json').read_text())['specification']['version']}, "
        f"c2pa crate {version['c2pa']}, c2patool {version['c2patool']}, "
        f"c2pa-ts {version['@trustnxt/c2pa-ts']}.", "",
        "c2patool shares its code with SignMedia's SDK. c2pa-ts is independent, and does not "
        "judge trust: `intact` means that signatures and hashes match.", "",
        "| Case | Expected | SignMedia | c2patool | c2pa-ts |", "| --- | --- | --- | --- | --- |",
    ]
    for row in rows:
        lines.append(f"| {row['about']} | {row['expected']} | {row['signmedia']} "
                     f"| {row['c2patool']} | {row['c2pa-ts']} |")
    lines += ["", "Browser build: " + ("agrees with the program on every legacy sample."
                                         if has_wasm else "not checked in this run."), ""]
    return "\n".join(lines)


if __name__ == "__main__":
    sys.exit(main())
