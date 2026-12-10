#!/usr/bin/env python3
"""Pinned-build (full BA pack) native evidence for Tau Bounty 02 (issue #42).

Reproduces the native run reported in the design text: displacement and
resend (U1, U2, U1), reset collapse (fresh interpreter fed only the stored
units U1, U2), and -- as an aggregate check in the same run -- the Bounty 01
allowance text. Each case runs in its own subprocess (one TauInterface per
process) and emits one JSON line; the parent combines the child results,
evaluates the checks, and writes the summary JSON. Exit code 0 iff every
check passes.

Run it against a tau-lang build of the commit main pins
(TAU_LANG_REF=6ea436e8d3113a7d90635b9d06113e5bc506176c, no TAU_BAS set, so
the default full pack sbf,tau,qint,qlt,nlang,bv,hsb applies):

    ./venv/bin/python3 evidence/pinned_build_evidence.py \
        --tau-module-dir <dir containing the built tau python module> \
        --repo <tau-testnet checkout> \
        --workdir <scratch dir> \
        --out evidence/pinned-build-results.json

The committed pinned-build-results.json next to this script is the output
of the run reported on #42 (local absolute paths in it were reduced to
basenames; every check value, spec text, and sha256 is as produced).
Toolchain deviations of that run are stated in the design text.

The output records the engine profile the run actually loaded: the
module's option names, the profile manifest's option names and size,
whether the two sets are equal, and tau_engine_profile.manifest_digest()
(sha256 of the canonical-JSON manifest; recomputable from the repo alone,
without the native module). The pack string is recorded as the expected
tau-lang default at the pinned commit (no TAU_BAS passed at build time);
it is a build-time fact, not read back from the module -- the runtime
evidence for the full pack is that the module's option set equals the
99-entry manifest, which includes the hsb/nlang/qlt options.
"""
import argparse
import hashlib
import json
import os
import re
import subprocess
import sys

SENTINEL = "PINNED_NATIVE_RESULT "
# tau-lang's default BA pack at the pinned commit when no TAU_BAS is
# passed at build time (build-time fact; see module docstring).
EXPECTED_PACK = "sbf,tau,qint,qlt,nlang,bv,hsb"
ROUTER = "((!(i0[t] = 0)) ? ( u[t] = i0[t] && o0[t] = 0 ) : o0[t] = 1)"
U1 = "always ( o26[t]:bv[24] = { 7 }:bv[24] && o27[t]:bv[24] = { 9 }:bv[24] )."
U2 = "always ( o26[t]:bv[24] = { 3 }:bv[24] )."
CAROL = "cc" * 48
BOB = "bb" * 48

ALLOWANCE_SPEC = (
    "always ( "
    "(((i100[t]:bv[24] = { 1 }:bv[24]) && (i104[t]:bv[384] = { #x" + CAROL + " }:bv[384]) && ({ 0 }:bv[24] < i105[t]:bv[24]) && (i109[t]:bv[24] + i105[t]:bv[24] <= { 150 }:bv[24]) && (i105[t]:bv[24] <= i106[t]:bv[24]) && (i5[t]:bv[64] < { 2000 }:bv[64])) ? (o100[t]:bv[24] = { 1 }:bv[24] && o101[t]:bv[24] = i105[t]:bv[24] && o109[t]:bv[384] = i104[t]:bv[384] && o117[t]:bv[24] = i109[t]:bv[24] + i105[t]:bv[24] && o130[t]:bv[24] = { 0 }:bv[24] && ((i5[t]:bv[64] < { 1500 }:bv[64]) ? (o125[t]:bv[64] = { 1500 }:bv[64]) : (o125[t]:bv[64] = { 2000 }:bv[64]))) : (((i100[t]:bv[24] = { 2 }:bv[24]) && ({ 2000 }:bv[64] <= i5[t]:bv[64])) ? ((( { 0 }:bv[24] < i106[t]:bv[24]) ? (o100[t]:bv[24] = { 1 }:bv[24]) : (o100[t]:bv[24] = { 0 }:bv[24])) && o101[t]:bv[24] = i106[t]:bv[24] && o109[t]:bv[384] = i103[t]:bv[384] && o117[t]:bv[24] = i109[t]:bv[24] && o125[t]:bv[64] = { 0 }:bv[64] && o130[t]:bv[24] = { 1 }:bv[24]) : (((i100[t]:bv[24] = { 2 }:bv[24]) && ({ 1500 }:bv[64] <= i5[t]:bv[64]) && (i5[t]:bv[64] < { 2000 }:bv[64])) ? (o100[t]:bv[24] = { 0 }:bv[24] && o101[t]:bv[24] = { 0 }:bv[24] && o109[t]:bv[384] = i103[t]:bv[384] && o117[t]:bv[24] = { 0 }:bv[24] && o125[t]:bv[64] = { 2000 }:bv[64] && o130[t]:bv[24] = { 0 }:bv[24]) : (o100[t]:bv[24] = { 0 }:bv[24] && o101[t]:bv[24] = { 0 }:bv[24] && o109[t]:bv[384] = i103[t]:bv[384] && o117[t]:bv[24] = i109[t]:bv[24] && o130[t]:bv[24] = { 0 }:bv[24] && ((i5[t]:bv[64] < { 1500 }:bv[64]) ? (o125[t]:bv[64] = { 1500 }:bv[64]) : (o125[t]:bv[64] = { 2000 }:bv[64]))))))"
    " )."
)


def sha(text):
    return hashlib.sha256((text or "").encode("utf-8")).hexdigest()


def emit(obj, code=0):
    print(SENTINEL + json.dumps(obj, sort_keys=True))
    sys.stdout.flush()
    sys.stderr.flush()
    os._exit(code)


def has_assign(text, stream, value):
    return re.search(
        rf"o{stream}\[t\](?::bv\[24\])?\s*=\s*\{{\s*{value}\s*\}}",
        text or "",
    ) is not None


def parse_int(value):
    s = str(value).strip()
    s = s.strip("{}").strip()
    if s.startswith("#x"):
        return int(s[2:], 16)
    if s.startswith("#b"):
        return int(s[2:], 2)
    return int(s, 10)


def norm_addr(value):
    s = str(value).strip().strip("{}").strip().lower()
    if s.startswith("#x"):
        s = s[2:]
    elif s.isdigit():
        return format(int(s, 10), "096x")
    return s.zfill(96)


def setup(args):
    sys.path.insert(0, args.tau_module_dir)
    sys.path.insert(0, args.repo)
    os.chdir(args.repo)
    os.environ.setdefault("TAU_ENV", "test")
    import tau_engine_profile
    import tau_native

    # Full BA pack build: use the node's real engine profile apply/verify
    # (tau_engine_profile.apply) with no option filtering. load_tau_module
    # applies it and raises if the module's option set differs from the
    # manifest; record both sets and the manifest digest for evidence.
    module = tau_native.load_tau_module()
    option_names = sorted(module.option_names())
    manifest_names = sorted(tau_engine_profile.MANIFEST)
    profile = {
        "expected_pack": EXPECTED_PACK,
        "option_names": option_names,
        "option_count": len(option_names),
        "manifest_option_names": manifest_names,
        "manifest_size": len(manifest_names),
        "options_match_manifest": option_names == manifest_names,
        "manifest_digest": tau_engine_profile.manifest_digest(),
    }
    # One interpreter per child process; GC floor raised as in PR #137's shadow
    # driver so interpreter coexistence/teardown does not collect rooted nodes.
    if hasattr(module, "set_gc_min_size"):
        module.set_gc_min_size(100000000)
    if hasattr(module, "set_tref_budget"):
        module.set_tref_budget(0)
    return tau_native, module, profile


def feed(tau_native, iface, unit):
    out = iface.communicate(
        rule_text=unit, target_output_stream_index=0, apply_rules_update=False
    )
    current = iface.get_current_spec()
    return {
        "unit": unit,
        "o0": out,
        "receipt": getattr(iface, "last_revision_receipt", None),
        "current_spec": current,
        "current_spec_sha256": sha(current),
        "revision": tau_native._interpreter_spec_revision(iface.interpreter),
    }


def child_b02(args, units, label):
    tau_native, module, profile = setup(args)
    router = os.path.join(args.workdir, f"router-{label}.tau")
    with open(router, "w", encoding="utf-8") as f:
        f.write(ROUTER + "\n")
    iface = tau_native.TauInterface(router)
    steps = [feed(tau_native, iface, u) for u in units]
    return {
        "case": label,
        "python": sys.version,
        "tau_module_file": getattr(module, "__file__", None),
        "engine_profile": profile,
        "units": units,
        "steps": steps,
    }


def child_b01(args):
    tau_native, module, profile = setup(args)
    spec_file = os.path.join(args.workdir, "allowance.tau")
    with open(spec_file, "w", encoding="utf-8") as f:
        f.write(ALLOWANCE_SPEC + "\n")
    iface = tau_native.TauInterface(spec_file)
    raw_steps = [
        {"name": "draw_100", "inputs": {5: "1000", 100: "1", 103: BOB, 104: CAROL, 105: "100", 106: "200", 109: "0"}},
        {"name": "draw_60_refused_by_cap", "inputs": {5: "1100", 100: "1", 103: BOB, 104: CAROL, 105: "60", 106: "100", 109: "100"}},
        {"name": "period_wake_reset", "inputs": {5: "1500", 100: "2", 103: BOB, 104: "0", 105: "0", 106: "100", 109: "100"}},
        {"name": "draw_50_after_reset", "inputs": {5: "1600", 100: "1", 103: BOB, 104: CAROL, 105: "50", 106: "100", 109: "0"}},
        {"name": "deadline_refund_close", "inputs": {5: "2000", 100: "2", 103: BOB, 104: "0", 105: "0", 106: "50", 109: "50"}},
    ]
    steps = []
    for step in raw_steps:
        outputs = iface.communicate_multi(input_stream_values=step["inputs"])
        parsed = {}
        for idx in (100, 101, 117, 125, 130):
            parsed[f"o{idx}"] = parse_int(outputs[idx]) if idx in outputs else None
        parsed["o109"] = norm_addr(outputs[109]) if 109 in outputs else None
        steps.append({
            "name": step["name"],
            "inputs": {str(k): v for k, v in step["inputs"].items()},
            "raw_outputs": {str(k): v for k, v in outputs.items()},
            "parsed": parsed,
        })
    checks = {
        "draw_100_leg": steps[0]["parsed"] == {"o100": 1, "o101": 100, "o109": CAROL, "o117": 100, "o125": 1500, "o130": 0},
        "draw_60_no_leg_state_unchanged": steps[1]["parsed"]["o100"] == 0 and steps[1]["parsed"]["o101"] == 0 and steps[1]["parsed"]["o117"] == 100 and steps[1]["parsed"]["o130"] == 0,
        "period_wake_resets_drawn": steps[2]["parsed"]["o100"] == 0 and steps[2]["parsed"]["o117"] == 0 and steps[2]["parsed"]["o125"] == 2000,
        "draw_50_leg": steps[3]["parsed"] == {"o100": 1, "o101": 50, "o109": CAROL, "o117": 50, "o125": 2000, "o130": 0},
        "deadline_refund_close": steps[4]["parsed"] == {"o100": 1, "o101": 50, "o109": BOB, "o117": 50, "o125": 0, "o130": 1},
    }
    return {
        "case": "b01_allowance",
        "python": sys.version,
        "tau_module_file": getattr(module, "__file__", None),
        "engine_profile": profile,
        "spec": ALLOWANCE_SPEC,
        "spec_sha256": sha(ALLOWANCE_SPEC),
        "steps": steps,
        "checks": checks,
        "all_checks_pass": all(checks.values()),
    }


def run_child(args):
    try:
        if args.child == "b02_aba":
            result = child_b02(args, [U1, U2, U1], "b02_aba")
        elif args.child == "b02_reset_ab":
            result = child_b02(args, [U1, U2], "b02_reset_ab")
        elif args.child == "b01_allowance":
            result = child_b01(args)
        else:
            raise ValueError(args.child)
        emit(result, 0)
    except BaseException as exc:
        import traceback

        emit({"case": args.child, "error": repr(exc), "traceback": traceback.format_exc()}, 1)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--tau-module-dir", required=True)
    ap.add_argument("--repo", required=True)
    ap.add_argument("--workdir", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--child")
    args = ap.parse_args()
    os.makedirs(args.workdir, exist_ok=True)
    if args.child:
        run_child(args)
        return

    children = {}
    logs = {}
    for child in ("b02_aba", "b02_reset_ab", "b01_allowance"):
        cmd = [
            sys.executable, os.path.abspath(__file__),
            "--tau-module-dir", args.tau_module_dir,
            "--repo", args.repo,
            "--workdir", args.workdir,
            "--out", args.out,
            "--child", child,
        ]
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
        logs[child] = {"returncode": proc.returncode, "stdout": proc.stdout, "stderr": proc.stderr}
        line = next((ln for ln in proc.stdout.splitlines() if ln.startswith(SENTINEL)), None)
        if line is None:
            children[child] = {"error": "no result line", "returncode": proc.returncode}
        else:
            children[child] = json.loads(line[len(SENTINEL):])

    aba = children.get("b02_aba", {})
    reset = children.get("b02_reset_ab", {})
    b01 = children.get("b01_allowance", {})
    aba_steps = aba.get("steps", [])
    reset_steps = reset.get("steps", [])
    checks = {}
    if len(aba_steps) == 3 and len(reset_steps) == 2:
        checks = {
            "b02_displacement_o26_3_o27_9": has_assign(aba_steps[1]["current_spec"], 26, 3) and has_assign(aba_steps[1]["current_spec"], 27, 9) and not has_assign(aba_steps[1]["current_spec"], 26, 7),
            "b02_resend_o26_7_o27_9": has_assign(aba_steps[2]["current_spec"], 26, 7) and has_assign(aba_steps[2]["current_spec"], 27, 9),
            "b02_reset_ab_o26_3_o27_9": has_assign(reset_steps[1]["current_spec"], 26, 3) and has_assign(reset_steps[1]["current_spec"], 27, 9) and not has_assign(reset_steps[1]["current_spec"], 26, 7),
            "b02_reset_matches_pre_resend_ab": reset_steps[1]["current_spec"] == aba_steps[1]["current_spec"] and reset_steps[1]["current_spec_sha256"] == aba_steps[1]["current_spec_sha256"],
            "b02_reset_differs_from_aba": reset_steps[1]["current_spec_sha256"] != aba_steps[2]["current_spec_sha256"],
        }
    checks["b01_all_checks_pass"] = bool(b01.get("all_checks_pass"))
    profiles = [c.get("engine_profile") for c in children.values()]
    profile = profiles[0] if profiles and all(
        p == profiles[0] for p in profiles) else None
    summary = {
        "children": children,
        "child_logs": logs,
        "engine_profile": profile,
        "checks": checks,
        "all_checks_pass": bool(checks) and all(checks.values())
        and bool(profile) and profile["options_match_manifest"],
    }
    with open(args.out, "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2, sort_keys=True)
    print(json.dumps({"all_checks_pass": summary["all_checks_pass"], "checks": checks}, indent=2, sort_keys=True))
    raise SystemExit(0 if summary["all_checks_pass"] else 2)


if __name__ == "__main__":
    main()
