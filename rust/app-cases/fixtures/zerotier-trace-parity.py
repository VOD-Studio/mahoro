#!/usr/bin/env python3
"""Run isolated Go and native Rust trace tests on the pinned dependency graph."""

import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REFERENCE = ROOT / "reference/mihomo"
CRATE = ROOT / "crates/mahoro-zerotier"
MODULE = "github.com/metacubex/zerotier-go"
PIN = "v0.0.0-20260813124750-13fa6f45da5f"
GO = ["go", "-C", REFERENCE]
ENV = dict(os.environ, GOPROXY="off", GOWORK="off")


def build(directory):
    version, source = subprocess.check_output(
        [*GO, "list", "-mod=readonly", "-m", "-f", "{{.Version}} {{.Dir}}", MODULE],
        text=True, env=ENV,
    ).strip().split(" ", 1)
    if version != PIN:
        raise RuntimeError(f"expected {PIN}, found {version}")
    leaf = shutil.copytree(source, directory / "leaf")
    leaf.chmod(0o700)
    shutil.copyfile(HERE / "zerotier-trace_test.go", leaf / "mahoro_trace_test.go")
    shutil.copyfile(HERE / "zerotier-trace-node_test.go", leaf / "mahoro_trace_node_test.go")
    shutil.copyfile(HERE / "zerotier-trace-routing_test.go", leaf / "mahoro_trace_routing_test.go")
    for filename in ("go.mod", "go.sum"):
        shutil.copyfile(REFERENCE / filename, directory / filename)
    modfile = directory / "go.mod"
    subprocess.run([*GO, "mod", "edit", "-modfile", modfile, f"-replace={MODULE}={leaf}"],
                   check=True, env=ENV)
    binary = directory / ("trace.exe" if os.name == "nt" else "trace")
    subprocess.run([*GO, "test", "-mod=readonly", "-modfile", modfile, "-c", "-o", binary, MODULE],
                   check=True, env=ENV)
    tests = re.findall(r"^func (Test\w+)\(", (leaf / "trace_test.go").read_text(), re.MULTILINE)
    tests.extend([
        "TestUserMessageAndRemoteTraceCallbacks", "TestUnknownPathRequiresAuthenticatedOK",
        "TestUnsolicitedOKDoesNotConfirmPath", "TestHelloOKLearnsEveryRespondingLocalSocket",
        "TestHelloIdentityCollisionDoesNotRequireValidCollidingIdentity",
        "TestHelloCommitsPeerVersionBeforeReplayingQueuedPackets",
        "TestEncryptedHelloConfirmsUnknownPath", "TestHelloProtocolRange",
        "TestRecentPathProbeSuppressesDuplicate", "TestLocalSurfaceChangeEventMatchesPathReset",
        "TestTrustedPeerReceivesParseableDirectPathPush", "TestEmptyDirectPathPushAttemptIsRateLimited",
        "TestLowBandwidthKeepsNoPathDirectPushInterval",
        "TestRendezvousInvalidEndpointAndTruncation", "TestRendezvousPunchConfirmsDirectPath",
        "TestMalformedPushDirectPathsHasNoPartialEffect", "TestPushDirectPathsOnlyStartsProbe",
        "TestPushDirectPathsDoesNotReprobeUnexpiredAuthenticatedPath",
        "TestPushDirectPathsAcceptsMoreThanPeerPathCapacity",
        "TestPushDirectPathsForgetDoesNotDeleteAuthenticatedPath",
        "TestPushDirectPathsLimitsEachScopeAndFamily",
        "TestClusterRedirectsBypassOrdinaryScopeLimitAndUseHello", "TestPathProbeProtocolCompatibility",
        "TestBroadcastSendRetainsOnlySuccessfulPendingPacketIDs",
        "TestBroadcastPendingRequestAcceptsEverySuccessfulReply",
        "TestProtocolErrorDoesNotConsumeBroadcastExpectation",
        "TestFailedPathProbeCanRetryImmediately", "TestPendingRequestCapacityReplacesNextRingEntry",
        "TestPeerPathAndRouteEventsAreStateTransitions", "TestPeerRouteEventCoalescesToLatestState",
    ])
    available = set(subprocess.check_output([binary, "-test.list", "^Test"], cwd=leaf, text=True).splitlines())
    if not tests or not available.issuperset(tests):
        raise RuntimeError(f"missing Go trace tests {set(tests) - available}")
    subprocess.run([binary, "-test.run", "^(" + "|".join(tests) + ")$"], cwd=leaf, check=True)
    print(f"Passed {len(tests)} upstream trace tests on {PIN}", flush=True)
    return binary


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="mahoro-trace-") as tmp:
        executable = build(Path(tmp))
        subprocess.run(["cargo", "test", "--manifest-path", CRATE / "Cargo.toml",
                        "--lib", "--test", "trace", "--release", "--", "--include-ignored", "--nocapture"],
                       env=dict(ENV, MAHORO_ZEROTIER_TRACE=str(executable)), check=True)
