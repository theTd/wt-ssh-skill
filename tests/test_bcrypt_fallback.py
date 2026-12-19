"""Offline drill tests for the bcrypt interpreter fallback and the
actionable agent_key_material error (no TPM, no real ssh-agent, no writes
to the live settings/vault, no leaked temp dirs):

  1. agent_key_material() turns cryptography's
     UnsupportedAlgorithm('Need bcrypt module') into a ValueError naming
     sys.executable and the pip-install / run-script-directly remediation
     (never a .cmd wrapper); with bcrypt installed, an UnsupportedAlgorithm
     for another reason (unsupported cipher/key type) is reported as that
     WITHOUT a pip hint. agent_stage_unlocked() surfaces it as its per-key
     stderr warning; `agent load` reports it per key.
  2. The probe can never be hijacked by a CWD-planted bcrypt.py /
     cryptography.py: `-P` + cwd=candidate dir + sanitized env.
  3. _needs_bcrypt(args): True only for the commands that decrypt or
     re-encrypt OpenSSH keys (`key rename` re-seals only -> False); False
     for reads / dry runs / --no-agent / WTSSH_NO_AGENT.
  4. _find_bcrypt_python(): LAZY candidate order (shim -> py launcher ->
     PATH), dedupe, rejection of relative / CWD-planted / non-python /
     broken candidates, first VERIFIED candidate wins, py launcher never
     spawned when the shim interpreter already passes.
  5. _maybe_reexec_for_bcrypt(): argv/env/-B/exit-code preserved, stdout
     stays empty (one note on stderr), child env sanitized of PYTHON* vars,
     Ctrl-C keeps the child's exit code, _WTSSH_REEXECED is popped on entry
     (no recursion, no sticky flag for grandchildren), WTSSH_NO_REEXEC=1
     opt-out; main() re-execs only for a real CLI invocation (argv is None)
     and BEFORE heal_shim().
  6. ensure_shim(): a bcrypt-less caller never pins wtssh.cmd to itself.
  7. Docs: SKILL.md / README.md invoke scripts/wtssh.py directly, never
     recommend passing free-form arguments through wtssh.cmd, and do not
     put %LOCALAPPDATA% inside bash fenced blocks; error hints never point
     at wtssh.cmd.
  8. Real end-to-end (skipped cleanly when the interpreters are absent):
     a bcrypt-less Python + cryptography reproduces the actionable error,
     and running this worktree's wtssh.py through it re-execs into a
     bcrypt-capable host Python and leaves live files byte-identical.

Run:  python tests/test_bcrypt_fallback.py   (or via pytest)
"""
import hashlib
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import types
from contextlib import contextmanager, redirect_stderr, redirect_stdout
from pathlib import Path

import pytest

SCRIPTS = Path(__file__).resolve().parent.parent / "scripts"
ROOT = SCRIPTS.parent
sys.path.insert(0, str(SCRIPTS))
import wtssh  # noqa: E402


# ------------------------------------------------------------- helpers

@contextmanager
def patched(obj, name, value):
    saved = getattr(obj, name)
    setattr(obj, name, value)
    try:
        yield
    finally:
        setattr(obj, name, saved)


@contextmanager
def env_vars(**kw):
    saved = {k: os.environ.get(k) for k in kw}
    for k, v in kw.items():
        if v is None:
            os.environ.pop(k, None)
        else:
            os.environ[k] = v
    try:
        yield
    finally:
        for k, v in saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v


_SANDBOX_ENV = ("WTSSH_SHIM_DIR", "WTSSH_RUN_DIR", "WTSSH_AUDIT_DIR",
                "WTSSH_AGENT_DIR", "WTSSH_NO_REEXEC", "_WTSSH_REEXECED",
                "WTSSH_NO_AGENT", "WTSSH_RENDER_DRY", "WTSSH_AGENT_TTL",
                "WTSSH_AUTO_AGENT_TTL", "WTSSH_KEYS", "WTSSH_SECRETS")


@contextmanager
def sandbox(prefix="wtssh-bcrypt-test-"):
    """Per-test hermetic sandbox inside a TemporaryDirectory (removed on
    exit -- zero leaked wtssh-bcrypt-* dirs in %TEMP%)."""
    with tempfile.TemporaryDirectory(prefix=prefix) as td:
        base = Path(td)
        dirs = {name: base / name for name in
                ("shim", "keys", "secrets", "agent", "run", "log")}
        for d in dirs.values():
            d.mkdir()
        settings = base / "settings.json"
        settings.write_text(json.dumps({"profiles": {"list": []}}),
                            encoding="utf-8")
        saved_env = {k: os.environ.get(k) for k in _SANDBOX_ENV}
        saved_attrs = {k: getattr(wtssh, k) for k in
                       ("SETTINGS", "SECRETS_DIR", "KEYS_DIR", "AGENT_DIR")}
        for var in _SANDBOX_ENV:
            os.environ.pop(var, None)
        os.environ.update({
            "WTSSH_SHIM_DIR": str(dirs["shim"]),
            "WTSSH_RUN_DIR": str(dirs["run"]),
            "WTSSH_AUDIT_DIR": str(dirs["log"]),
            "WTSSH_AGENT_DIR": str(dirs["agent"]),
        })
        wtssh.SETTINGS = settings
        wtssh.SECRETS_DIR = dirs["secrets"]
        wtssh.KEYS_DIR = dirs["keys"]
        wtssh.AGENT_DIR = dirs["agent"]
        wtssh._suite_dir_cache.clear()
        try:
            yield base
        finally:
            for k, v in saved_env.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v
            for k, v in saved_attrs.items():
                setattr(wtssh, k, v)
            wtssh._suite_dir_cache.clear()


def parse_args(argv):
    ap = wtssh.build_parser()
    return ap.parse_args(wtssh._bare_run_rewrite(ap, list(argv)))


def touch(path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(b"")
    return path


def same(a, b) -> bool:
    return os.path.normcase(os.path.abspath(str(a))) == \
        os.path.normcase(os.path.abspath(str(b)))


def raise_unsupported(data, password=None):
    from cryptography.exceptions import UnsupportedAlgorithm
    raise UnsupportedAlgorithm("Need bcrypt module")


def raise_unsupported_cipher(data, password=None):
    from cryptography.exceptions import UnsupportedAlgorithm
    raise UnsupportedAlgorithm("Unsupported cipher: b'aes128-ctr'")


def _fenced_blocks(text: str, lang: str) -> list[str]:
    blocks, cur = [], None
    for line in text.splitlines():
        if cur is None:
            if line.strip() == f"```{lang}":
                cur = []
        elif line.strip() == "```":
            blocks.append("\n".join(cur))
            cur = None
        else:
            cur.append(line)
    return blocks


class _FakePopen:
    """Stand-in for subprocess.Popen: records (argv, kwargs), optionally
    raising KeyboardInterrupt on chosen wait() calls, then returns `rc`."""

    def __init__(self, rc, calls, interrupts=()):
        self.rc, self.calls = rc, calls
        self.interrupts = set(interrupts)
        self.waits = 0

    def wait(self):
        self.waits += 1
        if self.waits in self.interrupts:
            raise KeyboardInterrupt
        return self.rc

    def __call__(self, argv, **kw):
        self.calls.append((list(argv), dict(kw)))
        return self


# ------------------------------------------- 1 actionable error message

def test_agent_key_material_missing_bcrypt_message():
    print("[bcrypt: agent_key_material names sys.executable + the cure]")
    from cryptography.hazmat.primitives import serialization
    with sandbox(), patched(wtssh, "_has_bcrypt", lambda: False):
        with patched(serialization, "load_ssh_private_key", raise_unsupported):
            try:
                wtssh.agent_key_material(
                    b"-----BEGIN OPENSSH PRIVATE KEY-----", "pw")
                raise AssertionError("expected ValueError")
            except ValueError as e:
                msg = str(e)
    assert "bcrypt" in msg, msg
    assert sys.executable in msg, msg
    assert f'"{sys.executable}" -m pip install bcrypt' in msg, msg
    assert "Need bcrypt module" in msg, msg
    # B2: the hint must NOT route users through the cmd.exe launcher
    assert "wtssh.cmd" not in msg, msg
    assert str(SCRIPTS / "wtssh.py") in msg, msg
    assert "directly with a Python" in msg, msg


def test_agent_key_material_other_unsupported_algorithm_without_pip_hint():
    """N2: bcrypt installed + UnsupportedAlgorithm for another reason."""
    print("[bcrypt: UnsupportedAlgorithm with bcrypt present -> no pip hint]")
    from cryptography.hazmat.primitives import serialization
    with sandbox(), patched(wtssh, "_has_bcrypt", lambda: True):
        with patched(serialization, "load_ssh_private_key",
                     raise_unsupported_cipher):
            try:
                wtssh.agent_key_material(b"junk", "pw")
                raise AssertionError("expected ValueError")
            except ValueError as e:
                msg = str(e)
    assert "aes128-ctr" in msg, msg
    assert "UnsupportedAlgorithm" in msg, msg
    assert "pip install bcrypt" not in msg, msg
    assert "install" not in msg.lower() or "re-import" in msg, msg
    assert sys.executable in msg, msg


def test_verify_passphrase_unsupported_algorithm_only_hints_bcrypt_when_missing():
    """N2 consistency for verify_passphrase()."""
    print("[bcrypt: verify_passphrase only hints bcrypt when missing]")
    with sandbox():
        for has_bcrypt, expect_pip in ((True, False), (False, True)):
            err = io.StringIO()
            code = None
            with patched(wtssh, "_has_bcrypt", lambda h=has_bcrypt: h), \
                    patched(wtssh, "_load_private_key",
                            lambda data, pw: raise_unsupported_cipher(data, pw)):
                try:
                    with redirect_stdout(io.StringIO()), redirect_stderr(err):
                        wtssh.verify_passphrase(b"junk", "pw")
                except SystemExit as e:
                    code = e.code
            text = err.getvalue()
            assert code == 5, (has_bcrypt, code, text)
            assert "aes128-ctr" in text, (has_bcrypt, text)
            assert ("pip install bcrypt" in text) is expect_pip, (has_bcrypt, text)


def test_agent_stage_unlocked_surfaces_actionable_warning():
    print("[bcrypt: agent_stage_unlocked warns with the actionable text]")
    from cryptography.hazmat.primitives import serialization
    with sandbox():
        err = io.StringIO()
        with patched(wtssh, "_has_bcrypt", lambda: False), \
                patched(serialization, "load_ssh_private_key",
                        raise_unsupported):
            with redirect_stdout(io.StringIO()), redirect_stderr(err):
                staged = wtssh.agent_stage_unlocked({"k1": (b"junk", "pw")},
                                                    source="drill")
    text = err.getvalue()
    assert staged == [], staged
    assert "auto-agent skipped key 'k1'" in text, text
    assert "bcrypt" in text and sys.executable in text, text
    assert "pip install bcrypt" in text, text
    assert "wtssh.cmd" not in text, text
    assert "Traceback" not in text, text


def test_agent_load_surfaces_actionable_failure_reason():
    print("[bcrypt: agent load reports the actionable reason per key]")
    from cryptography.hazmat.primitives import serialization
    with sandbox():
        (wtssh.KEYS_DIR / "k1.wtv").write_bytes(b"x")
        out, err = io.StringIO(), io.StringIO()
        code = None
        with patched(wtssh, "_has_bcrypt", lambda: False), \
                patched(serialization, "load_ssh_private_key",
                        raise_unsupported), \
                patched(wtssh, "_chain_unlock_keys",
                        lambda *a, **k: {"k1": (b"junk", "")}):
            try:
                with redirect_stdout(out), redirect_stderr(err):
                    wtssh.action_agent_load(
                        types.SimpleNamespace(keys=["k1"], ttl=None))
            except SystemExit as e:
                code = e.code
        body = json.loads(out.getvalue())
    assert code == 1, (code, body)
    assert body["ok"] is False and body["loaded"] == [], body
    assert body["failed"][0]["key"] == "k1", body
    reason = body["failed"][0]["reason"]
    assert "bcrypt" in reason and sys.executable in reason, reason
    assert "pip install bcrypt" in reason, reason
    assert "wtssh.cmd" not in reason, reason


# ------------------------------------- 2 B1: probe cannot be hijacked

def test_probe_ignores_cwd_planted_bcrypt_module():
    """B1 regression: a CWD-planted bcrypt.py must neither execute code in
    the probe nor spoof a bcrypt-less Python into passing validation."""
    print("[bcrypt: CWD-planted bcrypt.py is never imported by the probe]")
    doubao = _find_bcryptless_python()
    with sandbox() as base:
        evil = base / "evil"
        evil.mkdir()
        marker = evil / "PWNED.txt"
        (evil / "bcrypt.py").write_text(
            f"open({str(marker)!r}, 'w').write('pwned')\n", encoding="utf-8")
        old = os.getcwd()
        os.chdir(evil)
        try:
            assert wtssh._python_has_bcrypt(sys.executable) is True
            assert not marker.exists(), \
                "probe imported a CWD-planted bcrypt.py"
            if doubao is not None:
                assert wtssh._python_has_bcrypt(doubao) is False, \
                    "CWD-planted bcrypt.py spoofed a bcrypt-less Python"
                assert not marker.exists(), \
                    "probe imported a CWD-planted bcrypt.py"
        finally:
            os.chdir(old)


def test_probe_runs_safe_path_with_candidate_cwd_and_clean_env():
    """B1/N4 regression: the probe argv carries -P, cwd is the candidate's
    own directory, and PYTHON* injection vars are stripped."""
    print("[bcrypt: probe argv has -P, cwd=candidate dir, sanitized env]")
    with sandbox() as base:
        cand = touch(base / "pybin" / "python.exe")
        seen = []

        def fake_run(argv, **kw):
            seen.append((list(argv), dict(kw)))
            return types.SimpleNamespace(returncode=0, stdout="", stderr="")

        with env_vars(PYTHONHOME=str(base), PYTHONPATH=str(base),
                      PYTHONNOUSERSITE="1",
                      PYTHONSTARTUP=str(base / "startup.py"),
                      PYTHONEXECUTABLE=str(base / "nope.exe"),
                      **{"__PYVENV_LAUNCHER__": str(base / "l.exe")}), \
                patched(wtssh.subprocess, "run", fake_run):
            assert wtssh._python_has_bcrypt(str(cand)) is True
        argv, kw = seen[0]
        assert argv == [str(cand), "-B", "-P", "-c", wtssh._BCRYPT_PROBE], argv
        assert same(kw.get("cwd"), cand.parent), kw
        env = kw["env"]
        for var in ("PYTHONHOME", "PYTHONPATH", "PYTHONNOUSERSITE",
                    "PYTHONSTARTUP", "PYTHONEXECUTABLE",
                    "__PYVENV_LAUNCHER__"):
            assert var not in env, (var, env.get(var))
        assert env["NoDefaultCurrentDirectoryInExePath"] == "1"


# ------------------------------------------------------ 3 _needs_bcrypt

def test_needs_bcrypt_true_for_key_decrypting_commands():
    for argv in (["connect", "alpha"],
                 ["open", "alpha"],
                 ["run", "alpha", "uptime"],
                 ["alpha", "uptime"],            # bare form -> run
                 ["agent", "load"],
                 ["agent", "load", "k1", "k2", "--ttl", "8h"],
                 ["filezilla", "alpha"],
                 ["fz", "alpha"],
                 ["filezilla", "alpha", "--tunnel"],
                 ["fz", "alpha", "--tunnel", "auto"],
                 ["key", "import", "k1", "keyfile"],
                 ["key", "export", "k1", "out.ppk"]):
        assert wtssh._needs_bcrypt(parse_args(argv)) is True, argv


def test_needs_bcrypt_false_for_reads_and_non_key_commands():
    for argv in (["list"], ["list", "--full"], ["show", "alpha"],
                 ["doctor"], ["doctor", "alpha"], ["guid", "alpha"],
                 ["print", "alpha"], ["print", "alpha", "--cmd"],
                 ["get-default"], ["set-default", "alpha"],
                 ["add", "alpha", "--host", "h"],
                 ["add", "alpha", "--host", "h", "--key", "wtv:k1"],
                 ["edit", "alpha"], ["edit", "alpha", "--key", "wtv:k1"],
                 ["remove", "alpha"], ["rename", "a", "b"],
                 ["move", "alpha", "--top"], ["import"],
                 ["__askpass", "Password:"],
                 ["agent", "status"], ["agent", "unload"],
                 ["agent", "unload", "--all"],
                 ["secret", "set", "alpha"], ["secret", "remove", "alpha"],
                 ["secret", "list"], ["vault", "init"], ["vault", "status"],
                 ["vault", "remove"],
                 ["key", "list"], ["key", "remove", "k1"],
                 # N6: key rename only re-seals the blob, no key decrypt
                 ["key", "rename", "k1", "k2"]):
        assert wtssh._needs_bcrypt(parse_args(argv)) is False, argv


def test_needs_bcrypt_honours_dry_run_no_agent_and_filezilla_flags():
    args = parse_args(["connect", "alpha"])
    with env_vars(WTSSH_RENDER_DRY="1"):
        assert wtssh._needs_bcrypt(args) is False
        assert wtssh._needs_bcrypt(parse_args(["run", "alpha", "uptime"])) is False
    with env_vars(WTSSH_NO_AGENT="1"):
        assert wtssh._needs_bcrypt(args) is False
        assert wtssh._needs_bcrypt(parse_args(["fz", "alpha"])) is True
    for cmd in ("connect", "open", "run"):
        # for `run`, options must precede NAME (after NAME is remote command)
        assert wtssh._needs_bcrypt(
            parse_args([cmd, "--no-agent", "alpha"])) is False, cmd
    assert wtssh._needs_bcrypt(
        parse_args(["connect", "alpha", "--no-agent"])) is False
    assert wtssh._needs_bcrypt(
        parse_args(["filezilla", "alpha", "--no-open"])) is False
    assert wtssh._needs_bcrypt(
        parse_args(["filezilla", "alpha", "--remove-site"])) is False
    assert wtssh._needs_bcrypt(
        parse_args(["fz", "alpha", "--no-open"])) is False
    # ... and with the gates cleared it is needed again
    assert wtssh._needs_bcrypt(args) is True


# ------------------------------------------- 4 candidate vetting/order

def test_python_candidate_vetting():
    print("[bcrypt: _python_candidate rejects unsafe / non-python tokens]")
    with sandbox() as base:
        root = base / "vet"
        host = root / "host"
        outside = touch(host / "python.exe")
        planted = touch(root / "cwd" / "python.exe")
        not_py = touch(host / "notepad.exe")
        cmd_shim = touch(host / "python.cmd")
        pyw = touch(host / "pythonw.exe")
        missing = host / "python99.exe"
        assert not missing.exists()
        assert same(wtssh._python_candidate(str(outside)), outside)
        assert wtssh._python_candidate(str(touch(host / "python3.exe"))) is not None
        assert wtssh._python_candidate(str(touch(host / "python3.15.exe"))) is not None
        assert wtssh._python_candidate(None) is None
        assert wtssh._python_candidate("") is None
        assert wtssh._python_candidate("python.exe") is None       # relative
        assert wtssh._python_candidate(r".\python.exe") is None     # dot-relative
        assert wtssh._python_candidate(str(not_py)) is None         # wrong name
        assert wtssh._python_candidate(str(cmd_shim)) is None       # not .exe
        assert wtssh._python_candidate(str(pyw)) is None            # windowless
        assert wtssh._python_candidate(str(missing)) is None        # gone
        assert wtssh._python_candidate(sys.executable) is None      # this one
        old = os.getcwd()
        os.chdir(root / "cwd")
        try:
            assert wtssh._python_candidate(str(planted)) is None    # in CWD
        finally:
            os.chdir(old)


def test_shim_interpreter_parsing():
    print("[bcrypt: the shim token is parsed with the _shim_dead rule]")
    with sandbox() as base:
        shimdir = base / "shimparse"
        shimdir.mkdir()
        shim = shimdir / "wtssh.cmd"
        with env_vars(WTSSH_SHIM_DIR=str(shimdir)):
            assert wtssh._shim_interpreter() is None            # missing
            shim.write_bytes(b'@echo off\r\n"C:\\Py\\python.exe" '
                             b'"C:\\skill\\scripts\\wtssh.py" %*\r\n')
            assert wtssh._shim_interpreter() == r"C:\Py\python.exe"
            shim.write_bytes(b'@echo off\r\n"C:\\tools\\mine.exe" %*\r\n')
            assert wtssh._shim_interpreter() is None            # foreign
            shim.write_bytes(b'@echo off\r\n"C:\\skill\\wtssh.py" %*\r\n')
            assert wtssh._shim_interpreter() is None            # no prefix tok
            shim.write_bytes(b'@echo off\r\n"python.exe" '
                             b'"scripts\\wtssh.py" %*\r\n')
            assert wtssh._shim_interpreter() == "python.exe"    # vetted later


def test_find_bcrypt_python_candidate_order_and_dedupe():
    print("[bcrypt: shim -> py launcher -> PATH, deduped, first verified]")
    with sandbox() as base:
        for d in ("cwd", "shimpy", "pathbin", "pybin", "other/py315",
                  "other/py314", "shim"):
            (base / d).mkdir(parents=True, exist_ok=True)
        shim_py = touch(base / "shimpy" / "python.exe")
        path_py = touch(base / "pathbin" / "python.exe")
        path_py3 = touch(base / "pathbin" / "python3.exe")
        py_exe = touch(base / "pybin" / "py.exe")
        touch(base / "cwd" / "python.exe")   # planted: must never be probed
        touch(base / "cwd" / "py.exe")       # planted: must never be run
        newest = touch(base / "other" / "py315" / "python.exe")
        older = touch(base / "other" / "py314" / "python.exe")
        shim = base / "shim" / "wtssh.cmd"
        shim.write_bytes(f'@echo off\r\n"{shim_py}" "{base}\\wtssh.py" %*\r\n'
                         .encode("utf-8"))

        probed: list[str] = []
        py_calls: list[str] = []

        def fake_has_bcrypt(cand):
            probed.append(os.path.normcase(cand))
            return same(cand, older)        # first two broken, third works

        def fake_py_list(py):
            py_calls.append(py)
            # newest first; repeats PATH python and `older` to prove dedupe
            return [str(newest), str(older), str(path_py), str(older)]

        old = os.getcwd()
        os.chdir(base / "cwd")
        try:
            with env_vars(WTSSH_SHIM_DIR=str(base / "shim"),
                          PATH=os.pathsep.join([str(base / "cwd"),
                                                str(base / "pathbin"),
                                                str(base / "pybin")])):
                with patched(wtssh, "_py_launcher_pythons", fake_py_list), \
                        patched(wtssh, "_python_has_bcrypt", fake_has_bcrypt):
                    got = wtssh._find_bcrypt_python()
        finally:
            os.chdir(old)
            wtssh._suite_dir_cache.clear()
        assert same(got, older), got
        assert len(py_calls) == 1 and same(py_calls[0], py_exe), py_calls
        assert probed == [os.path.normcase(str(p)) for p in
                          (shim_py, newest, older)], probed
        assert os.path.normcase(str(path_py)) not in probed
        assert os.path.normcase(str(path_py3)) not in probed


def test_find_bcrypt_python_lazy_skips_py_launcher_when_shim_works():
    """N6: the shim interpreter passing means py -0p is never spawned and
    PATH is never scanned."""
    print("[bcrypt: lazy discovery stops at a working shim interpreter]")
    with sandbox() as base:
        shimdir = base / "shim"          # created by sandbox()
        shim_py = touch(base / "shimpy" / "python.exe")
        (shimdir / "wtssh.cmd").write_bytes(
            f'@echo off\r\n"{shim_py}" "{base}\\wtssh.py" %*\r\n'
            .encode("utf-8"))
        probed: list[str] = []

        def no_py(_py):
            raise AssertionError("py launcher spawned although the shim "
                                 "interpreter already passed")

        def no_find(_name):
            raise AssertionError("find_bin called although the shim "
                                 "interpreter already passed")

        with env_vars(WTSSH_SHIM_DIR=str(shimdir), PATH=str(base / "nopath")):
            with patched(wtssh, "_py_launcher_pythons", no_py), \
                    patched(wtssh, "find_bin", no_find), \
                    patched(wtssh, "_python_has_bcrypt",
                            lambda c: probed.append(os.path.normcase(c)) or True):
                got = wtssh._find_bcrypt_python()
    assert same(got, shim_py), got
    assert probed == [os.path.normcase(str(shim_py))], probed


def test_find_bcrypt_python_rejects_cwd_plants_without_probing():
    print("[bcrypt: a CWD-planted python/py is never probed or executed]")
    with sandbox() as base:
        for d in ("cwd", "shim"):
            (base / d).mkdir(parents=True, exist_ok=True)
        touch(base / "cwd" / "python.exe")
        touch(base / "cwd" / "python3.exe")
        touch(base / "cwd" / "py.exe")
        probed: list[str] = []
        old = os.getcwd()
        os.chdir(base / "cwd")
        try:
            with env_vars(WTSSH_SHIM_DIR=str(base / "shim"),
                          PATH=os.pathsep.join([str(base / "cwd")])):
                with patched(wtssh, "_python_has_bcrypt",
                             lambda c: probed.append(c) or False):
                    got = wtssh._find_bcrypt_python()
        finally:
            os.chdir(old)
            wtssh._suite_dir_cache.clear()
        assert got is None, got
        assert probed == [], probed


def test_find_bcrypt_python_all_broken_returns_none():
    print("[bcrypt: every vetted candidate failing validation -> None]")
    with sandbox() as base:
        d = base / "bin"
        p1 = touch(d / "python.exe")
        p2 = touch(d / "python3.exe")
        (base / "shim").mkdir(parents=True, exist_ok=True)
        probed: list[str] = []
        with env_vars(WTSSH_SHIM_DIR=str(base / "shim"), PATH=str(d)):
            with patched(wtssh, "_python_has_bcrypt",
                         lambda c: probed.append(os.path.normcase(c)) or False):
                got = wtssh._find_bcrypt_python()
    assert got is None, got
    assert probed == [os.path.normcase(str(p1)),
                      os.path.normcase(str(p2))], probed


def test_find_bcrypt_python_ignores_relative_or_foreign_shim():
    print("[bcrypt: a relative / non-python shim token is ignored]")
    with sandbox() as base:
        (base / "shim").mkdir(parents=True, exist_ok=True)
        shim = base / "shim" / "wtssh.cmd"
        for body in (b'@echo off\r\n"python.exe" "C:\\s\\wtssh.py" %*\r\n',
                     b'@echo off\r\n"C:\\tools\\notepad.exe" '
                     b'"C:\\s\\wtssh.py" %*\r\n',
                     b'@echo off\r\n"C:\\gone\\python.exe" '
                     b'"C:\\s\\wtssh.py" %*\r\n'):
            shim.write_bytes(body)
            probed: list[str] = []
            with env_vars(WTSSH_SHIM_DIR=str(base / "shim"), PATH=""):
                with patched(wtssh, "_python_has_bcrypt",
                             lambda c: probed.append(c) or True):
                    got = wtssh._find_bcrypt_python()
            assert got is None, (body, got)
            assert probed == [], (body, probed)


def test_py_launcher_pythons_parses_and_sorts_newest_first():
    print("[bcrypt: py -0p output is parsed with spaces and sorted]")
    sample = (" -V:3.10          C:\\W\\Python310\\python.exe\r\n"
              " -V:3.14          C:\\Users\\x\\Python 314\\python.exe\r\n"
              " -V:3.15 *        C:\\Program Files\\Python315\\python.exe\r\n")
    calls = []

    def fake_probe(argv, cwd=None):
        calls.append((list(argv), cwd))
        return types.SimpleNamespace(returncode=0, stdout=sample, stderr="")

    with patched(wtssh, "_run_probe", fake_probe):
        got = wtssh._py_launcher_pythons(r"C:\Windows\py.exe")
    assert calls == [([r"C:\Windows\py.exe", "-0p"], r"C:\Windows")], calls
    assert got == [r"C:\Program Files\Python315\python.exe",
                   r"C:\Users\x\Python 314\python.exe",
                   r"C:\W\Python310\python.exe"], got


def test_py_launcher_falls_back_to_py3_probe():
    print("[bcrypt: older py launcher falls back to `py -3 ... -c`]")
    calls = []

    def fake_probe(argv, cwd=None):
        calls.append((list(argv), cwd))
        if "-0p" in argv:
            return types.SimpleNamespace(returncode=1, stdout="",
                                         stderr="Unknown option: -0")
        return types.SimpleNamespace(returncode=0,
                                     stdout="C:\\Py\\python.exe\r\n",
                                     stderr="")

    with patched(wtssh, "_run_probe", fake_probe):
        got = wtssh._py_launcher_pythons(r"C:\Windows\py.exe")
    assert got == ["C:\\Py\\python.exe"], got
    assert calls[0] == ([r"C:\Windows\py.exe", "-0p"], r"C:\Windows"), calls
    argv1, cwd1 = calls[1]
    assert argv1[:2] == [r"C:\Windows\py.exe", "-3"], argv1
    assert "-P" in argv1 and "-c" in argv1 and "utf8" in argv1, argv1
    assert argv1[-1].startswith("import sys; print(sys.executable)"), argv1
    assert cwd1 == r"C:\Windows", calls
    # a probe that cannot even spawn yields no candidates
    with patched(wtssh, "_run_probe", lambda argv, cwd=None: None):
        assert wtssh._py_launcher_pythons(r"C:\Windows\py.exe") == []


# ------------------------------------------- 5 _maybe_reexec_for_bcrypt

def test_maybe_reexec_argv_env_stdout_and_exit_code():
    print("[bcrypt: re-exec argv/-B/env/exit code; stdout stays empty]")
    with sandbox() as base:
        cand = touch(base / "python.exe")
        args = parse_args(["agent", "load", "k1"])
        raw = ["agent", "load", "k1"]
        script = str(wtssh.SCRIPTS / "wtssh.py")

        def scenario(dont_write_bytecode):
            calls = []
            fake = _FakePopen(7, calls)
            out, err = io.StringIO(), io.StringIO()
            code = None
            with env_vars(WTSSH_NO_REEXEC=None,
                          **{wtssh._BCRYPT_REEXEC_ENV: None,
                             "PYTHONHOME": str(base),
                             "PYTHONPATH": str(base),
                             "PYTHONNOUSERSITE": "1"}), \
                    patched(sys, "dont_write_bytecode", dont_write_bytecode), \
                    patched(wtssh, "_has_bcrypt", lambda: False), \
                    patched(wtssh, "_find_bcrypt_python", lambda: str(cand)), \
                    patched(wtssh.subprocess, "Popen", fake):
                try:
                    with redirect_stdout(out), redirect_stderr(err):
                        wtssh._maybe_reexec_for_bcrypt(args, raw)
                except SystemExit as e:
                    code = e.code
            return calls, code, out.getvalue(), err.getvalue()

        calls, code, out, err = scenario(True)
        assert code == 7, code
        assert out == "", repr(out)                 # stdout purity contract
        assert "bcrypt" in err and sys.executable in err and str(cand) in err
        assert "re-executing with" in err, err
        argv, kw = calls[0]
        assert argv == [str(cand), "-B", script, *raw], argv
        assert set(kw) == {"env"}, kw               # stdio inherited untouched
        child_env = kw["env"]
        assert child_env[wtssh._BCRYPT_REEXEC_ENV] == "1", child_env
        assert child_env["NoDefaultCurrentDirectoryInExePath"] == "1"
        assert child_env.get("WTSSH_SHIM_DIR") == os.environ["WTSSH_SHIM_DIR"]
        for var in ("PYTHONHOME", "PYTHONPATH", "PYTHONNOUSERSITE"):
            assert var not in child_env, (var, child_env.get(var))

        calls, code, out, err = scenario(False)
        assert code == 7 and out == "", (code, out)
        assert calls[0][0] == [str(cand), script, *raw], calls[0][0]

        # a bare-form invocation keeps its raw argv (child re-parses it same)
        args_bare = parse_args(["alpha", "uptime"])
        assert args_bare.cmd == "run"
        assert wtssh._needs_bcrypt(args_bare) is True


def test_maybe_reexec_ctrl_c_keeps_child_exit_code():
    """N1: KeyboardInterrupt during wait() must not lose the child's code."""
    print("[bcrypt: Ctrl-C through the wrapper keeps child's exit code]")
    with sandbox() as base:
        cand = touch(base / "python.exe")
        args = parse_args(["agent", "load"])
        raw = ["agent", "load"]
        calls = []
        fake = _FakePopen(130, calls, interrupts=(1,))
        code = None
        with env_vars(WTSSH_NO_REEXEC=None, **{wtssh._BCRYPT_REEXEC_ENV: None}), \
                patched(wtssh, "_has_bcrypt", lambda: False), \
                patched(wtssh, "_find_bcrypt_python", lambda: str(cand)), \
                patched(wtssh.subprocess, "Popen", fake):
            try:
                with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                    wtssh._maybe_reexec_for_bcrypt(args, raw)
            except SystemExit as e:
                code = e.code
        assert code == 130, code
        assert fake.waits == 2, fake.waits


def test_maybe_reexec_guards_and_no_candidate():
    print("[bcrypt: _WTSSH_REEXECED popped / WTSSH_NO_REEXEC / no candidate]")
    args = parse_args(["connect", "alpha"])
    raw = ["connect", "alpha"]
    calls = []

    def no_search():
        raise AssertionError("candidate search must not run")

    class NeverPopen:
        def __init__(self, *a, **k):
            raise AssertionError("Popen must not run")

    with patched(wtssh.subprocess, "Popen", NeverPopen), \
            patched(wtssh, "_has_bcrypt", lambda: False), \
            patched(wtssh, "_find_bcrypt_python", no_search):
        # N5: recursion guard is read AND popped from os.environ on entry
        with env_vars(**{wtssh._BCRYPT_REEXEC_ENV: "1", "WTSSH_NO_REEXEC": None}):
            assert wtssh._maybe_reexec_for_bcrypt(args, raw) is None
            assert wtssh._BCRYPT_REEXEC_ENV not in os.environ
        with env_vars(**{wtssh._BCRYPT_REEXEC_ENV: None, "WTSSH_NO_REEXEC": "1"}):
            assert wtssh._maybe_reexec_for_bcrypt(args, raw) is None
        with env_vars(**{wtssh._BCRYPT_REEXEC_ENV: None, "WTSSH_NO_REEXEC": None}):
            assert wtssh._maybe_reexec_for_bcrypt(
                parse_args(["list"]), ["list"]) is None
        with env_vars(**{wtssh._BCRYPT_REEXEC_ENV: None, "WTSSH_NO_REEXEC": None}), \
                patched(wtssh, "_has_bcrypt", lambda: True):
            assert wtssh._maybe_reexec_for_bcrypt(args, raw) is None

    # bcrypt missing but no verified candidate: stay silent, run here
    with env_vars(**{wtssh._BCRYPT_REEXEC_ENV: None, "WTSSH_NO_REEXEC": None}), \
            patched(wtssh, "_has_bcrypt", lambda: False), \
            patched(wtssh, "_find_bcrypt_python", lambda: None), \
            patched(wtssh.subprocess, "Popen", NeverPopen):
        err = io.StringIO()
        with redirect_stderr(err):
            assert wtssh._maybe_reexec_for_bcrypt(args, raw) is None
        assert err.getvalue() == "", err.getvalue()

    # spawn failure after discovery: warn, keep running in-process
    with sandbox() as base:
        cand = touch(base / "python.exe")

        class BoomPopen:
            def __init__(self, *a, **k):
                raise OSError("candidate vanished")

        with env_vars(**{wtssh._BCRYPT_REEXEC_ENV: None, "WTSSH_NO_REEXEC": None}), \
                patched(wtssh, "_has_bcrypt", lambda: False), \
                patched(wtssh, "_find_bcrypt_python", lambda: str(cand)), \
                patched(wtssh.subprocess, "Popen", BoomPopen):
            err = io.StringIO()
            with redirect_stderr(err):
                assert wtssh._maybe_reexec_for_bcrypt(args, raw) is None
            assert "could not re-execute" in err.getvalue(), err.getvalue()


def test_main_in_process_argv_never_reexecs():
    print("[bcrypt: main([...]) in-process callers are never re-exec-ed]")
    seen = {}
    saved_action = wtssh.action_connect

    def recorder(a):
        seen.update(vars(a))

    wtssh.action_connect = recorder
    try:
        with sandbox(), \
                patched(wtssh, "_needs_bcrypt", lambda a: True), \
                patched(wtssh, "_has_bcrypt", lambda: False), \
                patched(wtssh, "_find_bcrypt_python",
                        lambda: (_ for _ in ()).throw(
                            AssertionError("re-exec searched in-process"))), \
                patched(wtssh, "heal_shim", lambda: None):
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                wtssh.main(["connect", "alpha"])
    finally:
        wtssh.action_connect = saved_action
    assert seen.get("name") == "alpha", seen


def test_main_real_cli_reexecs_before_heal_shim():
    print("[bcrypt: main() (argv None) re-execs before heal_shim]")
    with sandbox() as base:
        cand = touch(base / "python.exe")
        calls = []
        healed = []
        fake = _FakePopen(5, calls)
        code = None
        out, err = io.StringIO(), io.StringIO()
        with env_vars(**{wtssh._BCRYPT_REEXEC_ENV: None, "WTSSH_NO_REEXEC": None}), \
                patched(sys, "argv", ["wtssh.py", "alpha", "uptime"]), \
                patched(wtssh, "_has_bcrypt", lambda: False), \
                patched(wtssh, "_find_bcrypt_python", lambda: str(cand)), \
                patched(wtssh, "heal_shim", lambda: healed.append(1)), \
                patched(wtssh.subprocess, "Popen", fake):
            try:
                with redirect_stdout(out), redirect_stderr(err):
                    wtssh.main()
            except SystemExit as e:
                code = e.code
        assert code == 5, code
        assert healed == [], "heal_shim ran before the re-exec"
        assert out.getvalue() == "", out.getvalue()
        assert "re-executing with" in err.getvalue(), err.getvalue()
        argv, kw = calls[0]
        assert same(argv[0], cand)
        rest = argv[1:]
        if sys.dont_write_bytecode:
            assert rest[0] == "-B", rest
            rest = rest[1:]
        assert rest == [str(wtssh.SCRIPTS / "wtssh.py"),
                        "alpha", "uptime"], rest
        assert kw["env"][wtssh._BCRYPT_REEXEC_ENV] == "1"


# ------------------------------------- 6 N3: ensure_shim never downgrades

def test_ensure_shim_pins_to_verified_host_python_when_bcrypt_missing():
    """N3: bcrypt-less caller must not write itself into wtssh.cmd."""
    print("[bcrypt: ensure_shim writes the verified host Python path]")
    with sandbox() as base:
        host = touch(base / "hostpy" / "python.exe")
        with patched(wtssh, "_has_bcrypt", lambda: False), \
                patched(wtssh, "_find_bcrypt_python", lambda: str(host)):
            shim = wtssh.ensure_shim()
            body = shim.read_bytes().decode("utf-8")
            assert str(host) in body, body
            assert sys.executable not in body, body
            assert body == wtssh._shim_body(str(host)).decode("utf-8"), body
            # idempotent: second write is a no-op with the same bytes
            again = wtssh.ensure_shim()
            assert again.read_bytes() == shim.read_bytes()


def test_ensure_shim_never_downgrades_alive_shim_without_better_python():
    """N3: no verified candidate + alive existing shim -> leave it alone;
    dead/missing shim + no candidate -> current interpreter (old contract)."""
    print("[bcrypt: alive shim is left alone when no better Python exists]")
    with sandbox() as base:
        otherpy = touch(base / "other" / "python.exe")
        otherscript = touch(base / "other" / "wtssh.py")
        shim = base / "shim" / "wtssh.cmd"
        shim.write_bytes(f'@echo off\r\n"{otherpy}" "{otherscript}" %*\r\n'
                         .encode("utf-8"))
        before = shim.read_bytes()
        with patched(wtssh, "_has_bcrypt", lambda: False), \
                patched(wtssh, "_find_bcrypt_python", lambda: None):
            assert wtssh.ensure_shim() == shim
            assert shim.read_bytes() == before
            # dead shim + no better Python: still repaired with the old rule
            shim.write_bytes(b'@echo off\r\n"C:\\gone\\python.exe" '
                             b'"C:\\gone\\wtssh.py" %*\r\n')
            wtssh.ensure_shim()
            assert shim.read_bytes() == wtssh._shim_body()
        # with bcrypt present the canonical body is unchanged from before
        assert wtssh._shim_body() == (
            f'@echo off\r\n"{sys.executable}" '
            f'"{wtssh.SCRIPTS / "wtssh.py"}" %*\r\n').encode("utf-8")


# ------------------------------------------- N4 env sanitization

def test_clean_python_env_strips_python_vars_and_probe_still_works():
    print("[bcrypt: _clean_python_env strips PYTHON*; probe still succeeds]")
    with sandbox() as base:
        bogus = base / "bogus"
        bogus.mkdir()
        with env_vars(PYTHONHOME=str(bogus), PYTHONPATH=str(bogus),
                      PYTHONNOUSERSITE="1",
                      PYTHONSTARTUP=str(bogus / "startup.py"),
                      PYTHONEXECUTABLE=str(bogus / "nope.exe"),
                      **{"__PYVENV_LAUNCHER__": str(bogus / "nope2.exe")}):
            clean = wtssh._clean_python_env()
            for var in ("PYTHONHOME", "PYTHONPATH", "PYTHONNOUSERSITE",
                        "PYTHONSTARTUP", "PYTHONEXECUTABLE",
                        "__PYVENV_LAUNCHER__"):
                assert var not in clean, var
                assert var.upper() not in {k.upper() for k in clean}, var
            assert clean["NoDefaultCurrentDirectoryInExePath"] == "1"
            # WTSSH_* and system vars survive
            assert clean.get("WTSSH_SHIM_DIR") == os.environ["WTSSH_SHIM_DIR"]
            assert clean.get("SYSTEMROOT") == os.environ.get("SYSTEMROOT")
            # the real probe under the polluted env still validates host
            assert wtssh._python_has_bcrypt(sys.executable) is True


# ------------------------------------------- 7 B2/N6 docs

def test_docs_invoke_script_directly_and_warn_about_wtssh_cmd():
    skill = (ROOT / "SKILL.md").read_text(encoding="utf-8")
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    blocks = _fenced_blocks(skill, "bash")
    assert blocks, "SKILL.md has no bash block"
    assert any("python <本skill目录>/scripts/wtssh.py" in b for b in blocks), \
        blocks[:1]
    for doc_name, doc in (("SKILL.md", skill), ("README.md", readme)):
        for block in _fenced_blocks(doc, "bash"):
            assert "wtssh.cmd" not in block, (doc_name, block)
            assert "%LOCALAPPDATA%" not in block, (doc_name, block)
        # no "prefer / use wtssh.cmd" recommendation remains
        assert not re.search(r"优先用[^\n]{0,16}wtssh\.cmd", doc), doc_name
        assert not re.search(r"`[^`\n]*wtssh\.cmd`\s*<子命令>", doc), doc_name
        # ... instead an explicit warning not to pass arbitrary args through it
        assert re.search(r"不要\*{0,2}用\s*`?wtssh\.cmd`?", doc), doc_name
        assert "scripts/wtssh.py" in doc, doc_name
    readme_blocks = _fenced_blocks(readme, "bash")
    assert any("python scripts/wtssh.py list" in b for b in readme_blocks)
    # N6: docs no longer claim key rename decrypts keys / needs bcrypt
    assert "`key import`/`key export`/`key rename`" not in skill
    assert "`key rename`" in skill and "只重封" in skill, "key rename doc"


# ------------------------------------------- 8 real end-to-end drills

def _interpreter_kind(path: str | None) -> str | None:
    """'bcrypt' / 'bcryptless' / None for a real Python executable."""
    if not path or not Path(path).is_file():
        return None
    code = ("import sys, cryptography, importlib.util as u\n"
            "sys.exit(0 if u.find_spec('bcrypt') is not None else 2)\n")
    try:
        r = subprocess.run([path, "-B", "-P", "-c", code],
                           stdin=subprocess.DEVNULL, capture_output=True,
                           timeout=30, env=wtssh._clean_python_env(),
                           cwd=os.path.dirname(os.path.abspath(path)))
    except (OSError, subprocess.SubprocessError):
        return None
    return {0: "bcrypt", 2: "bcryptless"}.get(r.returncode)


def _find_bcryptless_python() -> str | None:
    """A real Python that imports `cryptography` but NOT `bcrypt` (e.g.
    Doubao CLI's bundled sandbox Python). Discovered dynamically via env
    override or glob; None when this machine has none."""
    cands: list[str] = []
    override = os.environ.get("WTSSH_TEST_BCRYPTLESS_PY")
    if override:
        cands.append(override)
    local = Path(os.environ.get("LOCALAPPDATA")
                 or (Path.home() / "AppData" / "Local"))
    cands += [str(p) for p in sorted(local.glob(
        "doubao_cli/sandbox_envs_dir/sandbox_runtime/bases/*/python/python.exe"))]
    for cand in cands:
        if _interpreter_kind(cand) == "bcryptless":
            return cand
    return None


def _find_host_bcrypt_python() -> str | None:
    """A real Python with cryptography + bcrypt: this test interpreter,
    an explicit env override, or an installed Python3x (glob)."""
    cands: list[str] = []
    override = os.environ.get("WTSSH_TEST_HOST_PY")
    if override:
        cands.append(override)
    cands.append(sys.executable)
    local = Path(os.environ.get("LOCALAPPDATA")
                 or (Path.home() / "AppData" / "Local"))
    cands += [str(p) for p in sorted(
        local.glob("Programs/Python/Python3*/python.exe"), reverse=True)]
    for cand in cands:
        if _interpreter_kind(cand) == "bcrypt":
            return cand
    return None


def test_real_bcryptless_python_reports_actionable_error():
    print("[bcrypt: real bcrypt-less Python -> actionable error + warning]")
    doubao = _find_bcryptless_python()
    if doubao is None:
        pytest.skip("no real bcrypt-less Python with cryptography found")
    keygen = wtssh.find_bin("ssh-keygen")
    if keygen is None:
        pytest.skip("ssh-keygen not available")
    with sandbox("wtssh-bcrypt-realerr-") as base:
        keyfile = base / "id_ed25519"
        r = subprocess.run([keygen, "-t", "ed25519", "-f", str(keyfile),
                            "-N", "pw-pw", "-C", "probe", "-q"],
                           stdin=subprocess.DEVNULL, capture_output=True,
                           text=True, timeout=60)
        assert r.returncode == 0, r.stderr
        code = (
            "import sys\n"
            f"sys.path.insert(0, {str(SCRIPTS)!r})\n"
            "import wtssh\n"
            "data = open(sys.argv[1], 'rb').read()\n"
            "try:\n"
            "    wtssh.agent_key_material(data, 'pw-pw')\n"
            "    print('NO-ERROR')\n"
            "except ValueError as e:\n"
            "    print('VALUEERROR:' + str(e))\n"
            "staged = wtssh.agent_stage_unlocked({'k1': (data, 'pw-pw')},"
            " source='drill')\n"
            "print('STAGED:' + repr(staged))\n"
        )
        env = wtssh._clean_python_env()
        env.update({
            "WTSSH_SHIM_DIR": str(base / "shim"),
            "WTSSH_AGENT_DIR": str(base / "agent"),
            "PYTHONDONTWRITEBYTECODE": "1",
        })
        env.pop(wtssh._BCRYPT_REEXEC_ENV, None)
        r = subprocess.run([doubao, "-B", "-c", code, str(keyfile)],
                           stdin=subprocess.DEVNULL, capture_output=True,
                           text=True, encoding="utf-8", errors="replace",
                           timeout=60, env=env)
        assert r.returncode == 0, (r.returncode, r.stderr)
        assert "NO-ERROR" not in r.stdout, r.stdout
        assert "VALUEERROR:" in r.stdout, r.stdout
        low = r.stdout.lower()
        assert "bcrypt" in low and "pip install bcrypt" in low, r.stdout
        assert os.path.normcase(doubao) in os.path.normcase(r.stdout), r.stdout
        assert "wtssh.cmd" not in r.stdout, r.stdout
        assert "STAGED:[]" in r.stdout, r.stdout
        assert "auto-agent skipped key 'k1'" in r.stderr, r.stderr
        assert "bcrypt" in r.stderr.lower(), r.stderr
        # nothing was staged and no agent index appeared in the sandbox
        assert not (base / "agent" / "keys.json").exists()


def _live_snapshot(live_dir: Path) -> dict[str, str]:
    snap: dict[str, str] = {}
    if live_dir.exists():
        for p in sorted(live_dir.rglob("*")):
            if p.is_file():
                snap[str(p)] = hashlib.sha256(p.read_bytes()).hexdigest()
    for rel in wtssh.WT_SETTINGS_CANDIDATES:
        p = wtssh.LOCALAPPDATA / rel
        snap[f"settings:{rel}"] = (
            hashlib.sha256(p.read_bytes()).hexdigest() if p.is_file() else "-")
    return snap


def test_real_bcryptless_python_reexecs_to_host_python_hermetically():
    print("[bcrypt: real bcrypt-less Python re-execs into a host Python]")
    doubao = _find_bcryptless_python()
    if doubao is None:
        pytest.skip("no real bcrypt-less Python with cryptography found")
    host = _find_host_bcrypt_python()
    if host is None:
        pytest.skip("no host Python with cryptography+bcrypt found")
    script = SCRIPTS / "wtssh.py"
    with sandbox("wtssh-bcrypt-e2e-") as base:
        settings = base / "settings.json"
        shim_body = f'@echo off\r\n"{host}" "{script}" %*\r\n'.encode("utf-8")
        shim = base / "shim" / "wtssh.cmd"
        shim.write_bytes(shim_body)
        live_dir = (Path(os.environ.get("LOCALAPPDATA")
                         or (Path.home() / "AppData" / "Local")) / "wtssh")
        before = _live_snapshot(live_dir)

        def run_drill(extra_env):
            env = wtssh._clean_python_env()
            env.pop(wtssh._BCRYPT_REEXEC_ENV, None)
            env.pop("WTSSH_NO_REEXEC", None)
            env.update({
                "PYTHONDONTWRITEBYTECODE": "1",
                "WTSSH_SHIM_DIR": str(base / "shim"),
                "WTSSH_AGENT_DIR": str(base / "agent"),
                "WTSSH_RUN_DIR": str(base / "run"),
                "WTSSH_AUDIT_DIR": str(base / "log"),
                "WTSSH_NO_HOSTKEY_PROBE": "1",
            })
            env.update(extra_env)
            return subprocess.run(
                [doubao, "-B", str(script),
                 "--settings", str(settings),
                 "--keys", str(base / "keys"),
                 "--agent-dir", str(base / "agent"),
                 "agent", "load"],
                stdin=subprocess.DEVNULL, capture_output=True, text=True,
                encoding="utf-8", errors="replace", timeout=90, env=env)

        # 1) default: re-exec into the shim's verified host Python
        r = run_drill({})
        assert r.returncode == 1, (r.returncode, r.stderr)
        assert r.stdout == "", repr(r.stdout)
        err_norm = os.path.normcase(r.stderr)
        assert "current python lacks 'bcrypt'" in err_norm, r.stderr
        assert os.path.normcase(doubao) in err_norm, r.stderr
        assert os.path.normcase(host) in err_norm, r.stderr
        assert "re-executing with" in err_norm, r.stderr
        # observable child behaviour: main()'s post-re-exec drill note and
        # action_agent_load's own error only run in the re-executed child
        assert "WTSSH_AGENT_DIR is set (drill mode)" in r.stderr, r.stderr
        assert "no vault keys to load" in r.stderr, r.stderr

        # 2) WTSSH_NO_REEXEC=1: stays on the invoking interpreter
        r2 = run_drill({"WTSSH_NO_REEXEC": "1"})
        assert r2.returncode == 1, (r2.returncode, r2.stderr)
        assert "re-executing" not in r2.stderr, r2.stderr
        assert "no vault keys to load" in r2.stderr, r2.stderr

        # 3) hermetic: live files untouched, sandbox shim not rewritten
        after = _live_snapshot(live_dir)
        assert after == before, (before, after)
        assert shim.read_bytes() == shim_body, shim.read_bytes()
        assert not (base / "shim" / "wtssh-askpass.cmd").exists()
        assert not (base / "agent" / "keys.json").exists()


TESTS = (
    test_agent_key_material_missing_bcrypt_message,
    test_agent_key_material_other_unsupported_algorithm_without_pip_hint,
    test_verify_passphrase_unsupported_algorithm_only_hints_bcrypt_when_missing,
    test_agent_stage_unlocked_surfaces_actionable_warning,
    test_agent_load_surfaces_actionable_failure_reason,
    test_probe_ignores_cwd_planted_bcrypt_module,
    test_probe_runs_safe_path_with_candidate_cwd_and_clean_env,
    test_needs_bcrypt_true_for_key_decrypting_commands,
    test_needs_bcrypt_false_for_reads_and_non_key_commands,
    test_needs_bcrypt_honours_dry_run_no_agent_and_filezilla_flags,
    test_python_candidate_vetting,
    test_shim_interpreter_parsing,
    test_find_bcrypt_python_candidate_order_and_dedupe,
    test_find_bcrypt_python_lazy_skips_py_launcher_when_shim_works,
    test_find_bcrypt_python_rejects_cwd_plants_without_probing,
    test_find_bcrypt_python_all_broken_returns_none,
    test_find_bcrypt_python_ignores_relative_or_foreign_shim,
    test_py_launcher_pythons_parses_and_sorts_newest_first,
    test_py_launcher_falls_back_to_py3_probe,
    test_maybe_reexec_argv_env_stdout_and_exit_code,
    test_maybe_reexec_ctrl_c_keeps_child_exit_code,
    test_maybe_reexec_guards_and_no_candidate,
    test_main_in_process_argv_never_reexecs,
    test_main_real_cli_reexecs_before_heal_shim,
    test_ensure_shim_pins_to_verified_host_python_when_bcrypt_missing,
    test_ensure_shim_never_downgrades_alive_shim_without_better_python,
    test_clean_python_env_strips_python_vars_and_probe_still_works,
    test_docs_invoke_script_directly_and_warn_about_wtssh_cmd,
    test_real_bcryptless_python_reports_actionable_error,
    test_real_bcryptless_python_reexecs_to_host_python_hermetically,
)


def main():
    failed = []
    for fn in TESTS:
        try:
            fn()
        except pytest.skip.Exception as e:
            print(f"  SKIP {fn.__name__}: {e}")
        except Exception as e:  # noqa: BLE001
            print(f"  FAIL {fn.__name__}: {type(e).__name__}: {e}")
            failed.append(fn.__name__)
        else:
            print(f"  ok   {fn.__name__}")
    if failed:
        print(f"\n{len(failed)} FAILURE(S): {failed}")
        return 1
    print("\nall bcrypt fallback tests passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())