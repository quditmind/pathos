#!/usr/bin/env python3
"""Generate deploy/security/seccomp-worker.json (Governed Code 3.0.3).

The worker profile is Docker's default seccomp profile (moby/profiles,
pinned by commit and SHA-256 below) plus ONE rule: clone(2) is allowed when
its namespace flags are exactly CLONE_NEWUSER | CLONE_NEWNET. The worker
uses it to start tools whose manifest declares `network: none` in a network
namespace of their own (backend/internal/worker/netns.go). Every other
namespace flag combination (mount, PID, IPC, UTS, cgroup namespaces) stays
forbidden, unshare(2) and setns(2) stay forbidden, and clone3(2) keeps
failing with ENOSYS (callers fall back to clone).

Regenerate (after bumping UPSTREAM_COMMIT and UPSTREAM_SHA256):

    python3 deploy/security/gen-seccomp-worker.py > deploy/security/seccomp-worker.json

Check that the committed file is current:

    python3 deploy/security/gen-seccomp-worker.py | diff - deploy/security/seccomp-worker.json
"""
import hashlib
import json
import sys
import urllib.request

# moby/profiles tag seccomp/v0.3.0
UPSTREAM_COMMIT = "4b8214fc4971e06172938a1f1554ccff6647ee80"
UPSTREAM_SHA256 = "6416b47770785a41ac59073cdc77d9fe98517df2799dc83ef207e622de3053f6"
UPSTREAM_URL = f"https://raw.githubusercontent.com/moby/profiles/{UPSTREAM_COMMIT}/seccomp/default.json"

CLONE_NEWNS = 0x00020000
CLONE_NEWCGROUP = 0x02000000
CLONE_NEWUTS = 0x04000000
CLONE_NEWIPC = 0x08000000
CLONE_NEWUSER = 0x10000000
CLONE_NEWPID = 0x20000000
CLONE_NEWNET = 0x40000000
NS_MASK = CLONE_NEWNS | CLONE_NEWCGROUP | CLONE_NEWUTS | CLONE_NEWIPC | CLONE_NEWUSER | CLONE_NEWPID | CLONE_NEWNET


def main() -> int:
    with urllib.request.urlopen(UPSTREAM_URL, timeout=60) as r:  # noqa: S310 (pinned https URL)
        raw = r.read()
    got = hashlib.sha256(raw).hexdigest()
    if got != UPSTREAM_SHA256:
        print(f"upstream profile checksum mismatch: {got}", file=sys.stderr)
        return 1
    prof = json.loads(raw)
    # The upstream rule for processes without CAP_SYS_ADMIN uses the same mask.
    base = [s for s in prof["syscalls"] if s.get("names") == ["clone"] and s.get("excludes", {}).get("caps") == ["CAP_SYS_ADMIN"]
            and "s390" in s.get("excludes", {}).get("arches", [])]
    if len(base) != 1 or base[0]["args"][0]["value"] != NS_MASK:
        print("upstream clone rule not found or changed; review the profile by hand", file=sys.stderr)
        return 1
    rule = {
        "names": ["clone"],
        "action": "SCMP_ACT_ALLOW",
        "args": [{"index": 0, "value": NS_MASK, "valueTwo": CLONE_NEWUSER | CLONE_NEWNET, "op": "SCMP_CMP_MASKED_EQ"}],
        "comment": "Governed Code worker: a user and network namespace (exactly these two) for network: none tools; see backend/internal/worker/netns.go",
        "excludes": {"caps": ["CAP_SYS_ADMIN"], "arches": ["s390", "s390x"]},
    }
    i = prof["syscalls"].index(base[0])
    prof["syscalls"].insert(i + 1, rule)
    json.dump(prof, sys.stdout, indent="\t")
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
