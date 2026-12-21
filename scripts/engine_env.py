"""The environment of the nodes that the scripts of this folder start."""
from __future__ import annotations

import os


def engine_env(env, *folders):
    """A copy of env for a process that loads the engine in TAU_NATIVE_PATH, else the
    engine that this Python finds. The process also imports from these folders."""
    env = dict(env)
    path = env.get("TAU_NATIVE_PATH") or env.get("PYTHONPATH") or ""
    # An empty entry means the current folder. A node starts in its own folder.
    entries = [os.path.abspath(p) for p in (*path.split(os.pathsep), *folders) if p]
    env.pop("PYTHONPATH", None)
    if entries:
        env["PYTHONPATH"] = os.pathsep.join(entries)
    return env
