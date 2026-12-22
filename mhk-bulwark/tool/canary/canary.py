#!/usr/bin/env python3
"""Build and score an OWNED synthetic Flutter AOT canary (host tools only)."""
import argparse
import json
from pathlib import Path
import re
import shutil
import subprocess

ROOT = Path(__file__).resolve().parents[2]
FIXTURE = ROOT / "testdata" / "canary"
TRUTH = FIXTURE / "groundtruth.json"
FLUTTER = "3.47.8"
DART = "3.13.7"


def run(args, cwd=None):
    subprocess.run([str(x) for x in args], cwd=cwd, check=True)


def build(args):
    flutter = shutil.which("flutter")
    if not flutter:
        raise SystemExit("flutter 3.47.8 must be installed directly on PATH (fvm is not used)")
    metadata = json.loads(subprocess.check_output([flutter, "--version", "--machine"], text=True))
    dart_version = metadata.get("dartSdkVersion", "").split()[0]
    if metadata.get("frameworkVersion") != FLUTTER or dart_version != DART:
        raise SystemExit(f"required Flutter {FLUTTER}/Dart {DART}; found {metadata.get('frameworkVersion')}/{dart_version}")
    dest = Path(args.output).resolve()
    if dest.exists():
        raise SystemExit(f"refusing to overwrite existing output: {dest}")
    dest.mkdir(parents=True)
    project = dest / "project"
    run([flutter, "create", "--project-name", "mhk_canary", "--platforms=android,ios", "--org", "org.mhk.canary", project])
    (project / "lib" / "main.dart").write_bytes((FIXTURE / "main.dart").read_bytes())
    (project / "test").mkdir(exist_ok=True)
    (project / "test" / "main_test.dart").write_bytes((FIXTURE / "main_test.dart").read_bytes())
    # Exact pinned SDK constraints; flutter constraint is honored by pub as well as preflight.
    (project / "pubspec.yaml").write_text("""name: mhk_canary\ndescription: OWNED synthetic Bulwark AOT evaluation fixture.\npublish_to: none\nversion: 1.0.0+1\nenvironment:\n  sdk: '>=3.13.7 <3.14.0'\n  flutter: '>=3.47.8 <3.48.0'\ndependencies:\n  flutter:\n    sdk: flutter\ndev_dependencies:\n  flutter_test:\n    sdk: flutter\nflutter:\n  uses-material-design: true\n""")
    (project / ".fvmrc").write_text(json.dumps({"flutter": FLUTTER}, indent=2) + "\n")
    (project / ".canary-sdk.json").write_text(json.dumps({"flutter": FLUTTER, "dart": DART}, indent=2) + "\n")
    gradle = project / "android" / "app" / "build.gradle.kts"
    gradle.write_text(gradle.read_text().replace("minSdk = flutter.minSdkVersion", "minSdk = 24"))
    pbxproj = project / "ios" / "Runner.xcodeproj" / "project.pbxproj"
    pbxproj.write_text(re.sub(r"IPHONEOS_DEPLOYMENT_TARGET = [^;]+;", "IPHONEOS_DEPLOYMENT_TARGET = 15.0;", pbxproj.read_text()))
    run([flutter, "pub", "get"], cwd=project)
    for flavor, obfuscate in (("plain", False), ("obfuscated", True)):
        split = dest / "symbols" / flavor
        split.mkdir(parents=True)
        if args.platform in ("android", "all"):
            argv = [flutter, "build", "apk", "--release", "--target-platform", "android-arm64", "--split-per-abi", "--split-debug-info", split]
            if obfuscate:
                argv.append("--obfuscate")
            run(argv, cwd=project)
            apk = project / "build" / "app" / "outputs" / "flutter-apk" / "app-arm64-v8a-release.apk"
            if not apk.is_file():
                raise SystemExit(f"expected Android arm64 APK missing: {apk}")
            shutil.copy2(apk, dest / f"{flavor}-android-arm64.apk")
        if args.platform in ("ios", "all"):
            # Device-targeted release AOT app; no signing or device deployment is performed.
            argv = [flutter, "build", "ios", "--release", "--no-codesign", "--split-debug-info", split]
            if obfuscate:
                argv.append("--obfuscate")
            run(argv, cwd=project)
            app = project / "build" / "ios" / "iphoneos" / "Runner.app"
            if not app.is_dir():
                raise SystemExit(f"expected iOS arm64 device app missing: {app}")
            shutil.copytree(app, dest / f"{flavor}-ios-arm64-release.app")
    print(f"Built OWNED synthetic canary in {dest}; binaries/symbol maps remain in this disposable output.")


def read_json(path):
    if path.suffix == ".jsonl":
        return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]
    return json.loads(path.read_text())


def collect_category(data, category):
    """Extract identifiers only from category-specific structured record collections."""
    keys = {
        "classes": {"classes", "class", "class_name", "className"},
        "functions": {"functions", "function", "function_name", "functionName", "name"},
        "fields": {"fields", "field", "field_name", "fieldName"},
        "strings": {"strings", "string", "value", "text"},
    }
    collections = {"classes": {"classes", "class_records"}, "functions": {"functions", "function_records"},
                   "fields": {"fields", "field_records"}, "strings": {"strings", "string_refs", "string_references"}}
    candidates = []

    def walk(node, in_collection=False):
        if isinstance(node, list):
            for item in node:
                walk(item, in_collection)
        elif isinstance(node, dict):
            for key, value in node.items():
                normalized = key.replace("-", "_").lower()
                scoped = in_collection or normalized in collections[category]
                if scoped and normalized in keys[category] and isinstance(value, str):
                    candidates.append(value)
                elif scoped and normalized in keys[category] and isinstance(value, list):
                    candidates.extend(v for v in value if isinstance(v, str))
                else:
                    walk(value, scoped)
    walk(data)
    return set(candidates)


def require_success(status, run_id):
    if status != "succeeded":
        raise ValueError(f"backend run status {status!r} cannot be scored as success")
    if not run_id:
        raise ValueError("backend run id is required provenance for the completed run")


def evaluate(args):
    truth = json.loads(TRUTH.read_text())
    root = Path(args.output).resolve()
    if not root.is_dir():
        raise SystemExit(f"backend output directory not found: {root}")
    try:
        require_success(args.status, args.run_id)
    except ValueError as exc:
        raise SystemExit(str(exc))
    files = {}
    names = ({"classes": "classes.jsonl", "functions": "functions.jsonl", "fields": "classes.jsonl", "strings": "string_refs.jsonl"}
             if args.backend == "aotopsy" else
             {"classes": "classes.json", "functions": "functions.json", "fields": None, "strings": "strings.json"})
    required = ("classes", "functions", "strings")
    for category in required:
        filename = names[category]
        matches = list(root.rglob(filename))
        if len(matches) != 1:
            raise SystemExit(f"{args.backend} requires exactly one {filename}; found {len(matches)}")
        try:
            files[category] = read_json(matches[0])
        except (ValueError, OSError) as exc:
            raise SystemExit(f"malformed required {filename}: {exc}")
    categories = {}
    for category in ("classes", "functions", "fields", "strings"):
        values = truth[category]
        observed = collect_category(files[category], category) if category in files else set()
        matched = [name for name in values if name in observed]
        categories[category] = {"expected": len(values), "found": len(matched), "matched": matched,
                                "missing": [name for name in values if name not in matched],
                                "precision": "fuzzy_carved_strings" if category == "strings" and args.backend == "r2flutter" else "structured_exact"}
    total = sum(len(truth[k]) for k in categories)
    count = sum(x["found"] for x in categories.values())
    evidence_names = {name for name in names.values() if name}
    result = {"schema": "bulwark/canary-score@1", "fixture": truth["fixture"], "backend": args.backend,
              "run_id": args.run_id, "status": "scored",
              "evidence_files": sorted(str(p.relative_to(root)) for p in root.rglob("*") if p.is_file() and p.name in evidence_names),
              "categories": categories, "score": {"matched": count, "expected": total, "fraction": count / total},
              "obfuscation_expectation": truth["expected_obfuscation_loss"],
              "sdk_profile_caveat": truth["sdk"]["profile_caveat"], "generalization_limit": truth["generalization_limit"]}
    text = json.dumps(result, indent=2) + "\n"
    if args.report:
        Path(args.report).write_text(text)
    print(text, end="")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    subs = parser.add_subparsers(dest="command", required=True)
    b = subs.add_parser("build", help="build plain/obfuscated Android arm64 and iOS arm64 release AOT")
    b.add_argument("--output", required=True)
    b.add_argument("--platform", choices=("android", "ios", "all"), default="all")
    b.set_defaults(func=build)
    e = subs.add_parser("evaluate", help="score explicit backend structured outputs against independent ground truth")
    e.add_argument("--output", required=True)
    e.add_argument("--backend", choices=("r2flutter", "aotopsy"), required=True)
    e.add_argument("--run-id", required=True)
    e.add_argument("--status", choices=("succeeded", "failed", "unsupported"), required=True)
    e.add_argument("--report")
    e.set_defaults(func=evaluate)
    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
