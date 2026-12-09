# Bounty 02 evidence (issue #42)

Everything the design text reports as measured is runnable from this
directory, so a reader does not have to trust the thread:

- `pinned_build_evidence.py` — the native run on the build main pins
  (`TAU_LANG_REF=6ea436e8d3113a7d90635b9d06113e5bc506176c`, no
  `TAU_BAS`, default full pack `sbf,tau,qint,qlt,nlang,bv,hsb`):
  displacement/resend, reset collapse, and the Bounty 01 allowance
  aggregate check. Run instructions are in the script docstring; it
  needs a tau-lang build of the pinned commit and a tau-testnet
  checkout. Exit code 0 iff every check passes.
- `pinned-build-results.json` — output of the run reported on #42
  (child logs omitted, local absolute paths reduced to basenames;
  checks, spec texts, and sha256 values as produced). Toolchain
  deviations of that run are stated in the design text.
- `measure_view_costs.py` — the registry serialize+hash cost per
  block and the survival-ledger read recompute at scale, on
  synthetic data. Run from the repo root:
  `python3 evidence/measure_view_costs.py`. Scripted/synthetic
  only: it measures the recording and serving machinery, not Tau
  semantics.

The scripted-driver test set is in `tests/` (`test_rule_outcomes.py`,
`test_shadow_spec.py`, `test_survival_ledger.py`,
`test_rule_view_review.py`).
