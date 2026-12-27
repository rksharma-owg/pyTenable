"""Compare CodeQL findings in the coordinate system of the upstream base."""

import copy
import json
import subprocess
import sys
from collections import Counter
from difflib import SequenceMatcher
from functools import cache
from pathlib import Path

root, findings = map(Path, sys.argv[1:3])
base_sha, patch_sha = sys.argv[3:5]


@cache
def base_coordinates(path):
    def lines(sha):
        result = subprocess.run(
            ["git", "show", f"{sha}:{path}"],
            cwd=root,
            text=True,
            capture_output=True,
        )
        return result.stdout.splitlines() if result.returncode == 0 else []

    base_lines = lines(base_sha)
    patch_lines = lines(patch_sha)
    matcher = SequenceMatcher(None, base_lines, patch_lines, autojunk=False)
    return {
        patch_start + offset + 1: base_start + offset + 1
        for base_start, patch_start, length in matcher.get_matching_blocks()
        for offset in range(length)
    }


def normalize_patch(finding):
    result = copy.deepcopy(finding)
    for location in result["locations"]:
        physical = location["physicalLocation"]
        artifact = physical["artifactLocation"]
        path = artifact["uri"]
        region = physical.get("region", {})
        if "startLine" not in region:
            continue
        start = region["startLine"]
        end = region.get("endLine", start)
        coordinates = base_coordinates(path)
        mapped = [coordinates.get(line) for line in range(start, end + 1)]
        if None in mapped or mapped != list(range(mapped[0], mapped[0] + len(mapped))):
            region["on_changed_source"] = True
            continue
        region["startLine"] = mapped[0]
        if "endLine" in region:
            region["endLine"] = mapped[-1]
    return result


def read_findings(language, ref):
    path = findings / f"findings-{language}-{ref}" / "findings.json"
    data = json.loads(path.read_text())
    if not isinstance(data, list):
        raise ValueError(f"Expected findings array in {path}")
    return data


def finding_counts(rows):
    counts = Counter()
    for row in rows:
        for location in row["locations"]:
            location["physicalLocation"]["artifactLocation"].pop("index", None)
        counts[json.dumps(row, sort_keys=True)] += 1
    return counts


new_count = 0
for language in ("actions", "python"):
    base = finding_counts(read_findings(language, "base"))
    patch = finding_counts(map(normalize_patch, read_findings(language, "patch")))
    introduced = patch - base
    new_count += introduced.total()
    print(f"{language}: {base.total()} baseline, {patch.total()} patch, {introduced.total()} new")
    for finding in introduced.elements():
        print(finding)
sys.exit(bool(new_count))
