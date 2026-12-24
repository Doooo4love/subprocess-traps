"""Scan Python for subprocess mistakes that hang or inject.

The deploy script worked in every test. In production it hung
for six hours: ``Popen(..., stdout=PIPE)`` followed by
``proc.wait()``, and the child filled the 64 KiB pipe buffer,
blocked writing its progress log, and never exited, while the
parent blocked waiting for it to exit. Nothing raised. Nothing
logged. The two processes just waited for each other, which is
what ``communicate()`` exists to prevent.

The quieter versions are worse, because they look like success.
``subprocess.run(cmd)`` without ``check=True`` returns happily
when the command fails, so the script carries on with yesterday's
output file. ``shell=True`` with an f-string turns a filename
like ``x; rm -rf ~`` into a second command. ``env={"API_KEY":
...}`` replaces the child's whole environment, so the tool that
worked in your shell cannot find ``HOME`` or anything on
``PATH``. ``proc.kill()`` without ``wait()`` leaves a zombie.
``except TimeoutExpired: pass`` after ``communicate(timeout=)``
leaves the child running, because that timeout does not kill it.

subprocess-traps parses Python source with the standard library
``ast`` module and flags the shapes that produce those bugs,
explaining in plain English what actually happens -- the pipe
that fills, the exit code nobody read, the shell that re-parses
your argument -- and what to do instead: an argument list
instead of a shell string, ``check=True``, ``communicate()``,
``timeout=``, ``{**os.environ, ...}``. It never imports or
executes the code it scans, and it only knows what names and
literal shapes tell it: it can see ``shell=True`` next to an
f-string, but it cannot know whether that variable was already
sanitised three functions away. Standard library only,
Python 3.9+.
"""

import argparse
import ast
import json
import os
import re
import sys
from typing import Dict, List, NamedTuple, Optional, Set

__version__ = "0.1.0"

SEVERITY_RANK = {"error": 0, "warning": 1, "info": 2}


class Finding(NamedTuple):
    file: str
    line: int
    severity: str  # "error", "warning" or "info"
    code: str
    message: str

    def __str__(self):
        return "%s:%d: %s %s: %s" % (self.file, self.line,
                                     self.severity, self.code,
                                     self.message)

    def as_dict(self):
        return {"file": self.file, "line": self.line,
                "severity": self.severity, "code": self.code,
                "message": self.message}


# ------------------------------------------------------------------
# Vocabularies. Detection is name- and shape-based: imports are
# tracked so ``import subprocess as sp`` and ``from subprocess
# import run`` resolve, and process objects are tracked by the
# variable they were assigned to.
# ------------------------------------------------------------------

RUN_FUNCS = {"run", "call", "check_call", "check_output",
             "Popen"}
LEGACY_FUNCS = {"getoutput", "getstatusoutput"}
OS_LEGACY = {"system", "popen", "popen2", "popen3", "popen4"}
PROC_TOKENS = {"proc", "process", "child", "popen", "subproc"}
SKIP_DIRS = {".git", "__pycache__", "venv", ".venv", ".tox",
             "node_modules", ".mypy_cache", ".pytest_cache"}

DANGEROUS = [
    (re.compile(r"\brm\s+(?:-\w+\s+)*-\w*[rf]\w*[rf]\w*\b|"
                r"\brm\s+-\w*[rf]\w*\s+-\w*[rf]\w*\b"),
     "error", "rm with recursive/force flags"),
    (re.compile(r"\b(?:curl|wget)\b[^|]*\|\s*(?:sudo\s+)?"
                r"(?:sh|bash|zsh)\b"),
     "error", "downloading a script and piping it into a shell"),
    (re.compile(r"\bdd\b[^;]*\bof=/dev/"),
     "error", "dd writing straight to a device"),
    (re.compile(r"\bmkfs(?:\.\w+)?\b"),
     "error", "mkfs formatting a filesystem"),
    (re.compile(r"\bchmod\s+(?:-R\s+)?0?777\b"),
     "warning", "chmod 777 making files world-writable"),
    (re.compile(r"(?:^|[\s;&|])sudo(?:\s|$)"),
     "warning", "sudo"),
]


def _tokens(name):
    parts = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name or "")
    return [t.lower() for t in re.split(r"[^A-Za-z]+", parts)
            if t]


def _has_token(name, tokens):
    return bool(name) and any(t in tokens
                              for t in _tokens(name))


# ------------------------------------------------------------------
# Small AST helpers.
# ------------------------------------------------------------------

def _str_literal(node):
    if isinstance(node, ast.Constant) and \
            isinstance(node.value, str):
        return node.value
    return None


def _call_name(node):
    """'subprocess.run', 'os.system', 'proc.wait', ... or ''."""
    if not isinstance(node, ast.Call):
        return ""
    parts = []
    func = node.func
    while isinstance(func, ast.Attribute):
        parts.append(func.attr)
        func = func.value
    if isinstance(func, ast.Name):
        parts.append(func.id)
        return ".".join(reversed(parts))
    return parts[0] if parts else ""


def _short_name(node):
    return _call_name(node).rsplit(".", 1)[-1]


def _expr_name(node):
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return None


def _receiver(node):
    if isinstance(node, ast.Call) and \
            isinstance(node.func, ast.Attribute):
        return node.func.value
    return None


def _keyword(node, name):
    for keyword in node.keywords:
        if keyword.arg == name:
            return keyword.value
    return None


def _has_star_kwargs(node):
    return any(k.arg is None for k in node.keywords)


def _is_true(node):
    return isinstance(node, ast.Constant) and node.value is True


def _is_false(node):
    return isinstance(node, ast.Constant) and node.value is False


def _is_none(node):
    return isinstance(node, ast.Constant) and node.value is None


def _const_str_concat(node):
    """Value of a string built only from literals, or None."""
    lit = _str_literal(node)
    if lit is not None:
        return lit
    if isinstance(node, ast.BinOp) and \
            isinstance(node.op, ast.Add):
        left = _const_str_concat(node.left)
        right = _const_str_concat(node.right)
        if left is not None and right is not None:
            return left + right
    if isinstance(node, ast.JoinedStr) and all(
            isinstance(v, ast.Constant) for v in node.values):
        return "".join(str(v.value) for v in node.values)
    return None


def _is_dynamic_string(node):
    """An f-string / concatenation / format / % / join that
    splices values into a string."""
    if isinstance(node, ast.JoinedStr):
        return any(isinstance(v, ast.FormattedValue)
                   for v in node.values)
    if isinstance(node, ast.BinOp) and isinstance(
            node.op, (ast.Add, ast.Mod)):
        return _const_str_concat(node) is None
    if isinstance(node, ast.Call) and _short_name(node) in (
            "format", "join"):
        return True
    return False


def _literal_texts(node):
    """Every string literal inside an expression."""
    return [n.value for n in ast.walk(node)
            if isinstance(n, ast.Constant)
            and isinstance(n.value, str)]


class _Scanner(ast.NodeVisitor):
    def __init__(self, text, filename):
        self.text = text
        self.filename = filename
        self.findings = []  # type: List[Finding]
        self.parents = {}   # type: Dict[int, ast.AST]
        self._seen = set()
        # Import aliases: local name -> "subprocess" / "os" /
        # "commands", and local name -> (module, original).
        self.module_alias = {}   # type: Dict[str, str]
        self.func_alias = {}     # type: Dict[str, tuple]
        # Variable tracking (deliberately crude, file-wide).
        self.popen_vars = {}     # name -> Popen call
        self.run_vars = {}       # name -> run/check_output call
        self.cmd_vars = {}       # name -> assigned command expr
        self.method_calls = {}   # var -> [(method, node), ...]
        self.returncode_vars = set()  # type: Set[str]
        self.escaped_vars = set()     # passed/returned/compared

    # -- plumbing -------------------------------------------------

    def add(self, node, severity, code, message):
        line = getattr(node, "lineno", 1) or 1
        key = (line, code, message)
        if key in self._seen:
            return
        self._seen.add(key)
        self.findings.append(
            Finding(self.filename, line, severity, code, message))

    def run(self):
        try:
            tree = ast.parse(self.text)
        except SyntaxError as exc:
            line = exc.lineno or 1
            self.findings.append(Finding(
                self.filename, line, "error", "syntax-error",
                "this file does not parse (%s), so nothing in it "
                "was scanned -- fix the syntax error and re-run; "
                "a file the tool cannot read is reported, never "
                "silently skipped" % (exc.msg or "syntax error")))
            return self.findings
        except ValueError as exc:
            self.findings.append(Finding(
                self.filename, 1, "error", "syntax-error",
                "this file does not parse (%s), so nothing in it "
                "was scanned" % exc))
            return self.findings
        for node in ast.walk(tree):
            for child in ast.iter_child_nodes(node):
                self.parents[id(child)] = node
        self._prescan(tree)
        self.visit(tree)
        self.findings.sort(
            key=lambda f: (f.line, SEVERITY_RANK[f.severity],
                           f.code))
        return self.findings

    def _prescan(self, tree):
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name in ("subprocess", "os",
                                      "commands"):
                        self.module_alias[
                            alias.asname or alias.name] = \
                            alias.name
            elif isinstance(node, ast.ImportFrom):
                if node.module in ("subprocess", "os",
                                   "commands"):
                    for alias in node.names:
                        self.func_alias[
                            alias.asname or alias.name] = (
                                node.module, alias.name)
        # Defaults, so plain subprocess.run / os.system resolve
        # even when the import is in another file or missing.
        self.module_alias.setdefault("subprocess", "subprocess")
        self.module_alias.setdefault("os", "os")
        self.module_alias.setdefault("commands", "commands")

        for node in ast.walk(tree):
            if isinstance(node, (ast.Assign, ast.AnnAssign)):
                value = node.value
                if value is None:
                    continue
                targets = node.targets if isinstance(
                    node, ast.Assign) else [node.target]
                for target in targets:
                    if not isinstance(target, ast.Name):
                        continue
                    self.cmd_vars[target.id] = value
                    kind = self._subprocess_kind(value) \
                        if isinstance(value, ast.Call) else None
                    if kind == "Popen":
                        self.popen_vars[target.id] = value
                    elif kind in ("run", "call", "check_output",
                                  "check_call"):
                        self.run_vars[target.id] = value
            if isinstance(node, ast.With):
                for item in node.items:
                    if isinstance(item.optional_vars, ast.Name) \
                            and isinstance(item.context_expr,
                                           ast.Call) \
                            and self._subprocess_kind(
                                item.context_expr) == "Popen":
                        # Managed by the with-block; record the
                        # call but mark it so unmanaged checks
                        # leave it alone.
                        self.popen_vars[item.optional_vars.id] = \
                            item.context_expr
            if isinstance(node, ast.Call):
                recv = _receiver(node)
                if isinstance(recv, ast.Name):
                    self.method_calls.setdefault(
                        recv.id, []).append(
                            (_short_name(node), node))
                for arg in list(node.args) + \
                        [k.value for k in node.keywords]:
                    if isinstance(arg, ast.Name):
                        self.escaped_vars.add(arg.id)
            if isinstance(node, ast.Attribute) and \
                    node.attr == "returncode" and \
                    isinstance(node.value, ast.Name):
                self.returncode_vars.add(node.value.id)
            if isinstance(node, (ast.Return, ast.Compare)):
                for child in ast.walk(node):
                    if isinstance(child, ast.Name):
                        self.escaped_vars.add(child.id)

    def _subprocess_kind(self, node):
        """'run'/'Popen'/'getoutput'/... if this call is a
        subprocess entry point, else None."""
        if not isinstance(node, ast.Call):
            return None
        name = _call_name(node)
        parts = name.split(".")
        if len(parts) == 2 and self.module_alias.get(
                parts[0]) == "subprocess" and parts[1] in \
                RUN_FUNCS | LEGACY_FUNCS:
            return parts[1]
        if len(parts) == 1 and parts[0] in self.func_alias:
            module, original = self.func_alias[parts[0]]
            if module == "subprocess" and original in \
                    RUN_FUNCS | LEGACY_FUNCS:
                return original
        if name == "Popen":
            # Bare Popen with no import in sight is still
            # almost certainly subprocess.Popen.
            return "Popen"
        return None

    def _legacy_kind(self, node):
        """Name of a shell-always legacy API, or None."""
        if not isinstance(node, ast.Call):
            return None
        name = _call_name(node)
        parts = name.split(".")
        if len(parts) == 2:
            module = self.module_alias.get(parts[0])
            if module == "os" and parts[1] in OS_LEGACY:
                return "os." + parts[1]
            if module == "commands":
                return "commands." + parts[1]
        if len(parts) == 1 and parts[0] in self.func_alias:
            module, original = self.func_alias[parts[0]]
            if module == "os" and original in OS_LEGACY:
                return "os." + original
            if module == "commands":
                return "commands." + original
        kind = self._subprocess_kind(node)
        if kind in LEGACY_FUNCS:
            return "subprocess." + kind
        return None

    def _is_proc_var(self, name):
        return name in self.popen_vars or _has_token(
            name, PROC_TOKENS)

    def _methods(self, var):
        return self.method_calls.get(var, [])

    def _has_method(self, var, methods, after_line=0):
        return any(m in methods and
                   (getattr(n, "lineno", 0) or 0) >= after_line
                   for m, n in self._methods(var))

    def _command_arg(self, node):
        if node.args:
            return node.args[0]
        return _keyword(node, "args")

    def _resolve_cmd(self, node, depth=0):
        """Follow a variable to its assigned command expression
        when that assignment is visible in this file."""
        if isinstance(node, ast.Name) and depth < 3 and \
                node.id in self.cmd_vars:
            return self._resolve_cmd(self.cmd_vars[node.id],
                                     depth + 1)
        return node

    # -- calls ------------------------------------------------------

    def visit_Call(self, node):
        legacy = self._legacy_kind(node)
        if legacy:
            self._check_legacy(node, legacy)
        kind = self._subprocess_kind(node)
        if kind in RUN_FUNCS:
            self._check_spawn(node, kind)
        short = _short_name(node)
        recv = _receiver(node)
        if short in ("communicate", "wait") and \
                isinstance(recv, ast.Name) and \
                self._is_proc_var(recv.id):
            self._check_wait_like(node, recv.id, short)
        if short in ("kill", "terminate") and \
                isinstance(recv, ast.Name) and \
                self._is_proc_var(recv.id):
            self._check_kill(node, recv.id, short)
        if short == "decode" and recv is not None:
            self._check_output_decode(node, recv)
        self._check_environ_call(node)
        self.generic_visit(node)

    def _check_legacy(self, node, legacy):
        dynamic = bool(node.args) and _is_dynamic_string(
            self._resolve_cmd(node.args[0]))
        self.add(
            node, "error", "legacy-shell-api",
            "%s() always runs its argument through a shell%s, "
            "gives you no argument list to keep values separate "
            "from syntax, and (for os.system) returns an encoded "
            "wait status most callers misread as an exit code "
            "-- a filename or branch name spliced into that "
            "string is shell injection, and quoting it correctly "
            "for every shell is a losing game. Use "
            "subprocess.run([...], check=True) with each argument "
            "as its own list item" % (
                legacy,
                " with values spliced straight into the command"
                if dynamic else ""))
        if node.args:
            self._check_dangerous(node, node.args[0])
            self._check_relative(node, node.args[0])

    # -- the spawn calls: run/call/check_*/Popen --------------------

    def _check_spawn(self, node, kind):
        cmd = self._command_arg(node)
        shell = _keyword(node, "shell")
        shell_true = _is_true(shell)
        shell_known = shell is None or _is_true(shell) or \
            _is_false(shell)
        star = _has_star_kwargs(node)

        if cmd is not None:
            self._check_command_shape(node, kind, cmd,
                                      shell_true, shell_known)
            self._check_dangerous(node, cmd)
            self._check_relative(node, cmd)
            if isinstance(self._resolve_cmd(cmd),
                          (ast.List, ast.Tuple)):
                self._check_arg_list(node, cmd, shell_true,
                                     shell_known)
        self._check_spawn_kwargs(node, kind, star)
        if kind in ("run", "call"):
            self._check_unchecked(node, kind, star)
        if kind == "Popen":
            self._check_popen_managed(node)
        if kind in ("run", "call", "check_call", "check_output") \
                and not star and \
                _keyword(node, "timeout") is None:
            self.add(
                node, "info", "no-timeout",
                "subprocess.%s() with no timeout= waits forever "
                "if the child hangs -- a stuck network mount, a "
                "tool waiting on stdin nobody will type, a "
                "deadlock in the child -- and the hang surfaces "
                "as a job that never finishes rather than an "
                "error anyone can act on. Pass timeout= (seconds) "
                "sized to the slowest legitimate run; %s kills "
                "and reaps the child for you when it expires"
                % (kind, "run()" if kind == "run" else
                   "the call"))

    def _check_command_shape(self, node, kind, cmd, shell_true,
                             shell_known):
        resolved = self._resolve_cmd(cmd)
        literal = _const_str_concat(resolved)
        is_list = isinstance(resolved, (ast.List, ast.Tuple))
        dynamic = _is_dynamic_string(resolved)

        if shell_true:
            if is_list:
                self.add(
                    node, "error", "shell-true-list",
                    "shell=True with a list does not do what it "
                    "looks like: on POSIX only the first item is "
                    "the command string handed to the shell and "
                    "the rest become the shell's own positional "
                    "parameters ($0, $1, ...), so "
                    "['echo hi', 'extra'] prints 'hi' and "
                    "'extra' is silently not an argument to "
                    "echo -- and ['tool', user_input] never "
                    "passes user_input to tool at all. Drop "
                    "shell=True and keep the list, or pass one "
                    "fixed string if a shell is truly required")
                return
            if literal is not None:
                self.add(
                    node, "warning", "shell-true-literal",
                    "shell=True on a fixed literal works, but it "
                    "still routes through /bin/sh: quoting and "
                    "glob rules now apply to a string a future "
                    "edit will splice a variable into, the "
                    "child's exit status is the shell's, and "
                    "signals sent to your process do not reach "
                    "the real command. If no shell feature "
                    "(pipe, redirect, glob) is actually used, "
                    "pass an argument list with shell=False "
                    "(the default) and the trap disappears")
            else:
                self.add(
                    node, "error", "shell-true-dynamic",
                    "shell=True with a command built from values "
                    "(f-string, concatenation, format, or a "
                    "variable): the shell re-parses the whole "
                    "string, so any value containing spaces, "
                    "quotes, ';', '$()' or backticks stops being "
                    "data and becomes extra commands -- a "
                    "filename like 'x; rm -rf ~' runs both. "
                    "Pass an argument list instead, "
                    "['tool', value], where each value reaches "
                    "the program as exactly one argument and no "
                    "shell ever sees it")
            return

        if not shell_known:
            return
        if literal is not None and (
                any(c.isspace() for c in literal) or
                any(c in literal for c in "|><&;*$`~")):
            self.add(
                node, "error", "string-command-no-shell",
                "a single command string without shell=True is "
                "not split into words: Python tries to execute "
                "a program literally named %r, spaces and all, "
                "and raises FileNotFoundError -- the pipes, "
                "redirects and globs in it are never interpreted "
                "either. Pass a list, ['tool', '--flag', value], "
                "or, only for a fixed string that truly needs "
                "shell features, shell=True" % literal)
        elif dynamic:
            self.add(
                node, "warning", "dynamic-command",
                "the command is built by splicing values into a "
                "string (f-string, concatenation, format, %, "
                "join): without a shell that whole string is "
                "treated as one program name and fails, and "
                "the day someone adds shell=True to make it "
                "work, every spliced value becomes shell syntax "
                "-- injection by maintenance. Build an argument "
                "list instead, ['tool', value], and let each "
                "value stay data")

    def _check_arg_list(self, node, cmd, shell_true, shell_known):
        resolved = self._resolve_cmd(cmd)
        for elt in resolved.elts:
            if isinstance(elt, ast.Constant) and \
                    not isinstance(elt.value, (str, bytes)):
                self.add(
                    elt, "error", "non-string-arg",
                    "%r in the argument list raises TypeError "
                    "('expected str, bytes or os.PathLike "
                    "object, not %s') before the child even "
                    "starts -- arguments are strings at the OS "
                    "boundary, so numbers, booleans and None "
                    "must be converted explicitly: str(value), "
                    "and decide what None should mean instead "
                    "of passing it" % (elt.value,
                                        type(elt.value).__name__))
        if shell_true or not shell_known:
            return
        for elt in resolved.elts:
            lit = _str_literal(elt)
            if lit is None:
                continue
            if lit in ("|", ">", ">>", "<", "&&", "||", ";",
                       "*", "&") or lit.startswith("~/") or \
                    lit == "~" or \
                    re.match(r"^\$[A-Za-z_{]", lit) or \
                    "$(" in lit or "`" in lit or \
                    " | " in lit or " && " in lit or \
                    " > " in lit:
                self.add(
                    elt, "warning", "shell-syntax-in-args",
                    "%r as a list argument is passed to the "
                    "program literally: with no shell, nothing "
                    "expands pipes, redirects, globs, '~' or "
                    "'$HOME', so the tool receives those "
                    "characters as data and usually errors or "
                    "creates a file named after them. Expand it "
                    "in Python first (glob.glob, "
                    "os.path.expanduser, os.environ), use "
                    "stdout=/stdin= for redirection, or wire "
                    "two Popen objects together for a pipe"
                    % lit)

    def _check_spawn_kwargs(self, node, kind, star):
        # Conflicting kwargs raise ValueError before spawning.
        input_kw = _keyword(node, "input")
        stdin_kw = _keyword(node, "stdin")
        if input_kw is not None and not _is_none(input_kw) and \
                stdin_kw is not None and not _is_none(stdin_kw):
            self.add(
                node, "error", "input-stdin-conflict",
                "input= and stdin= together raise ValueError "
                "('stdin and input arguments may not both be "
                "used') before the child starts: input= already "
                "implies stdin=PIPE so Python can feed the data "
                "in. Drop the stdin= and keep input=, or drop "
                "input= and write to proc.stdin yourself via "
                "communicate()")
        capture = _keyword(node, "capture_output")
        if _is_true(capture):
            for name in ("stdout", "stderr"):
                value = _keyword(node, name)
                if value is not None and not _is_none(value):
                    self.add(
                        node, "error", "capture-output-conflict",
                        "capture_output=True with %s= raises "
                        "ValueError ('stdout and stderr arguments "
                        "may not be used with capture_output'): "
                        "capture_output is shorthand for "
                        "stdout=PIPE, stderr=PIPE, so naming one "
                        "yourself contradicts it. Keep "
                        "capture_output=True alone, or drop it "
                        "and set stdout=/stderr= explicitly"
                        % name)
                    break
        check = _keyword(node, "check")
        if kind == "run" and _is_false(check):
            self.add(
                node, "warning", "check-false",
                "check=False spelled out means a failed command "
                "-- wrong path, bad flag, disk full -- returns "
                "quietly and the script carries on as if it "
                "worked, usually consuming stale output from a "
                "previous run. If failure is genuinely "
                "acceptable here, inspect result.returncode "
                "and handle it; otherwise check=True turns it "
                "into a CalledProcessError at the scene")
        if not star:
            text_mode = _is_true(_keyword(node, "text")) or \
                _is_true(_keyword(node, "universal_newlines"))
            encoding = _keyword(node, "encoding")
            if text_mode and (encoding is None or
                              _is_none(encoding)):
                self.add(
                    node, "warning", "text-no-encoding",
                    "text mode without encoding= decodes the "
                    "child's output with the locale encoding: "
                    "utf-8 here, cp1252 on Windows, so a tool "
                    "that prints an accented filename either "
                    "mojibakes or raises UnicodeDecodeError "
                    "inside communicate(). Pass encoding='utf-8' "
                    "(and errors= if the tool's output is not "
                    "trustworthy) to match what the child emits")
            env = _keyword(node, "env")
            if env is not None and self._is_bare_env(env):
                self.add(
                    node, "warning", "env-replaces-environment",
                    "env={...} replaces the child's entire "
                    "environment, it does not add to it: PATH, "
                    "HOME, LANG and everything the tool's own "
                    "helpers rely on are gone, so a command that "
                    "works in your shell fails or behaves "
                    "differently here. Start from the current "
                    "environment: env={**os.environ, 'KEY': "
                    "value}")
            preexec = _keyword(node, "preexec_fn")
            if preexec is not None and not _is_none(preexec):
                self.add(
                    node, "warning", "preexec-fn",
                    "preexec_fn runs in the child between fork "
                    "and exec, where only async-signal-safe "
                    "operations are safe: in a threaded program "
                    "it can deadlock on a lock another thread "
                    "held at fork time, and the subprocess docs "
                    "call it unsafe in the presence of threads. "
                    "Prefer the dedicated options "
                    "(start_new_session=, cwd=, umask= in "
                    "3.9+, process_group= in 3.11+) or set the "
                    "state up in a small wrapper program")
            executable = _keyword(node, "executable")
            if executable is not None:
                self._check_relative(node, executable,
                                     executable=True)

    def _is_bare_env(self, env):
        if isinstance(env, ast.Dict):
            # Any **spread might be os.environ; leave it alone.
            return all(k is not None for k in env.keys)
        if isinstance(env, ast.Call) and \
                _short_name(env) == "dict":
            return True
        return False

    def _check_unchecked(self, node, kind, star):
        if star or _keyword(node, "check") is not None:
            return
        parent = self.parents.get(id(node))
        if isinstance(parent, ast.Expr):
            self.add(
                node, "warning", "run-unchecked",
                "subprocess.%s() with no check=True and the "
                "result thrown away: if the command fails -- "
                "missing tool, bad flag, permission denied -- "
                "nothing raises, nothing logs, and the script "
                "continues as though it worked, typically "
                "reading stale output from a previous run. "
                "Pass check=True so failure raises "
                "CalledProcessError here, or keep the result "
                "and inspect returncode" % kind)
            return
        if isinstance(parent, (ast.Assign, ast.AnnAssign)):
            targets = parent.targets if isinstance(
                parent, ast.Assign) else [parent.target]
            names = [t.id for t in targets
                     if isinstance(t, ast.Name)]
            if names and not any(
                    n in self.returncode_vars or
                    n in self.escaped_vars for n in names):
                self.add(
                    node, "warning", "run-unchecked",
                    "subprocess.%s() without check=True, and "
                    "%s.returncode is never inspected: reading "
                    ".stdout feels like checking, but a failed "
                    "command's stdout is just empty or partial, "
                    "so the failure passes silently and "
                    "downstream code consumes it as real output. "
                    "Pass check=True, or branch on returncode "
                    "before trusting the output"
                    % (kind, names[0]))

    def _check_popen_managed(self, node):
        parent = self.parents.get(id(node))
        if isinstance(parent, ast.Expr):
            self.add(
                node, "warning", "popen-unmanaged",
                "Popen(...) with the object thrown away: nobody "
                "can wait() for this child, read its pipes, or "
                "kill it, so it runs detached, its exit status "
                "is lost, and when it finishes it can linger "
                "as a zombie until your process exits. Keep "
                "the object -- ideally 'with Popen(...) as "
                "proc:' -- and communicate() or wait() on it")
            return
        if isinstance(parent, (ast.Assign, ast.AnnAssign)):
            targets = parent.targets if isinstance(
                parent, ast.Assign) else [parent.target]
            for target in targets:
                if not isinstance(target, ast.Name):
                    continue  # self.proc etc.: stored, fine
                var = target.id
                if self._has_method(
                        var, ("wait", "communicate", "poll",
                              "kill", "terminate")):
                    continue
                if var in self.escaped_vars:
                    continue
                self.add(
                    node, "warning", "popen-unmanaged",
                    "Popen assigned to %s but never waited on "
                    "(no wait(), communicate() or poll() in "
                    "this file): the child's exit status is "
                    "never collected, a finished child lingers "
                    "as a zombie, pipes nobody reads can fill "
                    "and block it, and the resource warning at "
                    "interpreter exit is the first sign. Use "
                    "'with Popen(...) as %s:' and communicate() "
                    "inside, which waits and closes the pipes"
                    % (var, var))

    def _check_dangerous(self, node, cmd):
        resolved = self._resolve_cmd(cmd)
        texts = _literal_texts(resolved)
        joined = " ".join(texts)
        for pattern, severity, label in DANGEROUS:
            if pattern.search(joined):
                self.add(
                    node, severity, "dangerous-command",
                    "the command literal contains %s: that is "
                    "the kind of line that should never be one "
                    "typo, one empty variable, or one reused "
                    "script away from running on the wrong "
                    "machine or directory -- 'rm -rf $DIR/' "
                    "with DIR unset is the classic. If it is "
                    "genuinely required, pin the target to an "
                    "absolute path you have validated, drop "
                    "sudo by fixing permissions instead, and "
                    "make a human confirm the exact command"
                    % label)
                return

    def _check_relative(self, node, cmd, executable=False):
        resolved = self._resolve_cmd(cmd)
        first = None
        if isinstance(resolved, (ast.List, ast.Tuple)) and \
                resolved.elts:
            first = _str_literal(resolved.elts[0])
        elif not executable:
            lit = _const_str_concat(resolved)
            if lit is not None:
                first = lit.split()[0] if lit.split() else lit
        else:
            first = _str_literal(resolved)
        if not first or "/" not in first:
            return
        if first.startswith(("/", "~")) or \
                re.match(r"^[A-Za-z]:[\\/]", first):
            return
        self.add(
            node, "warning", "relative-executable",
            "%r is a relative executable path, so which program "
            "runs depends on the current working directory of "
            "whoever launched your script -- run it from "
            "elsewhere and it is FileNotFoundError, or worse, a "
            "different script that happens to sit at that path. "
            "Resolve it against a known location (Path(__file__)"
            ".parent / 'script.sh', shutil.which(...)) or pass "
            "cwd= explicitly and say why" % first)

    # -- process-object methods -------------------------------------

    def _check_wait_like(self, node, var, short):
        if short == "communicate":
            calls = [n for m, n in self._methods(var)
                     if m == "communicate"]
            # A communicate() inside an except handler is the
            # documented kill-and-reap cleanup after a timeout,
            # not a second read of a finished child.
            in_handler = False
            ancestor = self.parents.get(id(node))
            while ancestor is not None:
                if isinstance(ancestor, ast.ExceptHandler):
                    in_handler = True
                    break
                ancestor = self.parents.get(id(ancestor))
            if len(calls) >= 2 and node is not calls[0] and \
                    not in_handler:
                self.add(
                    node, "warning", "communicate-twice",
                    "communicate() called again on %s: the "
                    "first call already read the pipes to EOF, "
                    "closed them, and waited, so the second "
                    "raises ValueError ('I/O operation on "
                    "closed file', or 'Cannot send input after "
                    "starting communication' when input= is "
                    "passed) -- it does not re-read output. "
                    "Keep the (stdout, stderr) tuple from the "
                    "first call and reuse it" % var)
        if short == "wait":
            popen = self.popen_vars.get(var)
            if popen is not None and self._pipes_output(popen) \
                    and not self._has_method(var,
                                             ("communicate",)):
                self.add(
                    node, "error", "pipe-wait-deadlock",
                    "%s was started with stdout/stderr=PIPE and "
                    "wait() is called without reading the pipe: "
                    "once the child writes more than the pipe "
                    "buffer holds (64 KiB on Linux) it blocks "
                    "mid-write, never exits, and wait() never "
                    "returns -- a silent hang that only appears "
                    "when output gets large. Use communicate(), "
                    "which drains the pipes while waiting, or "
                    "redirect to a file if you do not need the "
                    "output in memory" % var)
        # no-timeout (info), unless inside an except handler,
        # where a bare communicate() after kill() is the
        # documented cleanup pattern.
        if _has_star_kwargs(node) or \
                _keyword(node, "timeout") is not None or \
                node.args:
            return
        ancestor = self.parents.get(id(node))
        while ancestor is not None:
            if isinstance(ancestor, ast.ExceptHandler):
                return
            ancestor = self.parents.get(id(ancestor))
        self.add(
            node, "info", "no-timeout",
            "%s.%s() with no timeout waits forever if the "
            "child hangs, turning a stuck tool into a stuck "
            "job with no error to act on. Pass timeout= "
            "(seconds); on TimeoutExpired from communicate()/"
            "wait() the child is still running, so kill() it "
            "and communicate() again to reap it" % (var, short))

    def _pipes_output(self, popen):
        for name in ("stdout", "stderr"):
            value = _keyword(popen, name)
            if value is None:
                continue
            if isinstance(value, ast.Attribute) and \
                    value.attr == "PIPE":
                return True
            if isinstance(value, ast.Name) and \
                    value.id == "PIPE":
                return True
        return False

    def _check_kill(self, node, var, short):
        line = getattr(node, "lineno", 0) or 0
        if self._has_method(var, ("wait", "communicate",
                                  "poll"), after_line=line):
            return
        self.add(
            node, "warning", "kill-without-wait",
            "%s.%s() sends the signal but nothing waits "
            "afterwards: the child becomes a zombie -- dead, "
            "but still holding its PID and exit status -- "
            "until something reaps it, and a loop that kills "
            "children this way accumulates them. Follow with "
            "%s.wait() (or communicate() to also drain the "
            "pipes); after terminate(), wait with a timeout "
            "and escalate to kill() if it ignores SIGTERM"
            % (var, short, var))

    def _check_output_decode(self, node, recv):
        if node.args or _keyword(node, "encoding") is not None \
                or _keyword(node, "errors") is not None or \
                _has_star_kwargs(node):
            return
        label = None
        if isinstance(recv, ast.Attribute) and \
                recv.attr in ("stdout", "stderr"):
            owner = recv.value
            if isinstance(owner, ast.Name):
                spawn = self.run_vars.get(owner.id)
                if spawn is not None and _is_true(
                        _keyword(spawn, "text")):
                    return  # already str; different bug
            label = "%s.%s" % (_expr_name(owner) or "result",
                               recv.attr)
        elif isinstance(recv, ast.Call) and \
                self._subprocess_kind(recv) == "check_output":
            if _is_true(_keyword(recv, "text")) or \
                    _keyword(recv, "encoding") is not None:
                return
            label = "check_output(...)"
        elif isinstance(recv, ast.Name) and \
                recv.id in self.run_vars and \
                self._subprocess_kind(
                    self.run_vars[recv.id]) == "check_output":
            spawn = self.run_vars[recv.id]
            if _is_true(_keyword(spawn, "text")) or \
                    _keyword(spawn, "encoding") is not None:
                return
            label = recv.id
        if label is None:
            return
        self.add(
            node, "warning", "output-decode-no-encoding",
            "%s.decode() with no encoding assumes utf-8: fine "
            "until the tool prints a filename in the locale "
            "encoding (cp1252 on Windows, latin-1 from an old "
            "Unix tool), when it raises UnicodeDecodeError on "
            "the output you needed for debugging. Name the "
            "encoding the tool emits -- decode('utf-8') -- or "
            "pass text=True, encoding='utf-8' to the spawn "
            "call and get str directly" % label)

    def _check_environ_call(self, node):
        name = _call_name(node)
        parts = name.split(".")
        if len(parts) == 2 and \
                self.module_alias.get(parts[0]) == "os" and \
                parts[1] == "putenv":
            self._environ_mutation(node, "os.putenv()")
        if len(parts) == 3 and \
                self.module_alias.get(parts[0]) == "os" and \
                parts[1] == "environ" and parts[2] in (
                    "update", "setdefault", "pop", "clear"):
            self._environ_mutation(
                node, "os.environ.%s()" % parts[2])
        if len(parts) == 2 and parts[0] == "environ" and \
                parts[1] in ("update", "setdefault", "pop",
                             "clear"):
            self._environ_mutation(
                node, "environ.%s()" % parts[1])

    def _environ_mutation(self, node, label):
        self.add(
            node, "warning", "environ-mutation",
            "%s mutates your own process environment to pass "
            "a variable to a child: the change outlives the "
            "child, leaks into every later subprocess and "
            "library that reads os.environ, and races with "
            "other threads doing the same. Pass it per-child "
            "instead: env={**os.environ, 'KEY': value}" % label)

    # -- statements and expressions ---------------------------------

    def visit_Assign(self, node):
        for target in node.targets:
            self._check_environ_assign(node, target)
        self.generic_visit(node)

    def visit_AnnAssign(self, node):
        self._check_environ_assign(node, node.target)
        self.generic_visit(node)

    def visit_AugAssign(self, node):
        self._check_environ_assign(node, node.target)
        self.generic_visit(node)

    def _check_environ_assign(self, node, target):
        if isinstance(target, ast.Subscript):
            value = target.value
            if (isinstance(value, ast.Attribute) and
                    value.attr == "environ") or \
                    (isinstance(value, ast.Name) and
                     value.id == "environ"):
                self._environ_mutation(node, "os.environ[...] =")

    def visit_While(self, node):
        has_poll = any(
            isinstance(n, ast.Call) and
            _short_name(n) == "poll" and
            isinstance(_receiver(n), ast.Name) and
            self._is_proc_var(_receiver(n).id)
            for n in ast.walk(node))
        has_sleep = any(
            isinstance(n, ast.Call) and
            _short_name(n) == "sleep"
            for n in ast.walk(node))
        if has_poll and has_sleep:
            self.add(
                node, "warning", "busy-poll-loop",
                "a poll()/sleep() loop to wait for a child: it "
                "wakes on a timer instead of when the child "
                "exits, so completion is noticed up to a sleep "
                "late, and while it polls nobody is draining "
                "stdout=PIPE -- a chatty child fills the pipe "
                "and blocks, and the loop polls a process that "
                "can never finish. communicate(timeout=...) "
                "waits and drains in one call; wait(timeout=) "
                "if there are no pipes to read")
        self.generic_visit(node)

    def visit_Try(self, node):
        body_has_wait = any(
            isinstance(n, ast.Call) and
            _short_name(n) in ("communicate", "wait") and
            isinstance(_receiver(n), ast.Name) and
            self._is_proc_var(_receiver(n).id)
            for stmt in node.body for n in ast.walk(stmt))
        if body_has_wait:
            for handler in node.handlers:
                if not self._is_timeout_expired(handler.type):
                    continue
                kills = any(
                    isinstance(n, ast.Call) and
                    _short_name(n) in ("kill", "terminate")
                    for stmt in handler.body
                    for n in ast.walk(stmt))
                if not kills:
                    self.add(
                        handler, "warning", "timeout-without-kill",
                        "except TimeoutExpired without kill(): "
                        "a communicate()/wait() timeout does not "
                        "stop the child -- it keeps running, "
                        "holding its files, ports and pipes, "
                        "while your code carries on (or exits "
                        "and orphans it). In the handler, call "
                        "proc.kill() then proc.communicate() to "
                        "reap it; only subprocess.run(timeout=) "
                        "kills the child for you")
        self.generic_visit(node)

    # Python 3.11+ parses try/except* as TryStar.
    visit_TryStar = visit_Try

    def _is_timeout_expired(self, node):
        if node is None:
            return False
        if isinstance(node, ast.Tuple):
            return any(self._is_timeout_expired(elt)
                       for elt in node.elts)
        return _expr_name(node) == "TimeoutExpired"

    def visit_Compare(self, node):
        operands = [node.left] + list(node.comparators)
        for op, left, right in zip(node.ops, operands,
                                   operands[1:]):
            if not isinstance(op, (ast.Eq, ast.NotEq, ast.In,
                                   ast.NotIn)):
                continue
            for bytes_side, str_side in ((left, right),
                                         (right, left)):
                if self._is_bytes_output(bytes_side) and (
                        _str_literal(str_side) is not None or
                        isinstance(str_side, ast.JoinedStr)):
                    self.add(
                        node, "warning",
                        "bytes-output-compared-to-str",
                        "comparing subprocess output to a str "
                        "when the child was run without "
                        "text=True: the output is bytes, and "
                        "b'ok\\n' == 'ok\\n' is False forever, "
                        "with no exception -- the check simply "
                        "never passes (or, with !=, always "
                        "does). Pass text=True, "
                        "encoding='utf-8' to get str, or compare "
                        "against a bytes literal b'...'")
                    return
        self.generic_visit(node)

    def _is_bytes_output(self, node):
        spawn = None
        if isinstance(node, ast.Call) and \
                self._subprocess_kind(node) == "check_output":
            spawn = node
        elif isinstance(node, ast.Name) and \
                node.id in self.run_vars and \
                self._subprocess_kind(
                    self.run_vars[node.id]) == "check_output":
            spawn = self.run_vars[node.id]
        elif isinstance(node, ast.Attribute) and \
                node.attr in ("stdout", "stderr") and \
                isinstance(node.value, ast.Name) and \
                node.value.id in self.run_vars:
            spawn = self.run_vars[node.value.id]
        if spawn is None:
            return False
        return not _is_true(_keyword(spawn, "text")) and \
            not _is_true(_keyword(spawn,
                                  "universal_newlines")) and \
            _keyword(spawn, "encoding") is None


def scan_text(text, filename="<stdin>"):
    """Scan Python source *text* and return a list of Finding.

    A file that does not parse yields one ``syntax-error`` finding
    rather than an exception or a silent skip.
    """
    return _Scanner(text, filename).run()


def scan_file(path):
    """Read and scan one file. Raises OSError if unreadable."""
    with open(path, "rb") as fh:
        raw = fh.read()
    return scan_text(raw.decode("utf-8", errors="replace"),
                     filename=path)


def _collect_paths(paths):
    """Expand directories to their *.py files, recursively."""
    files = []
    errors = []
    for path in paths:
        if path == "-":
            files.append(path)
        elif os.path.isdir(path):
            found = []
            for root, dirs, names in os.walk(path):
                dirs[:] = sorted(d for d in dirs
                                 if d not in SKIP_DIRS)
                for name in sorted(names):
                    if name.endswith(".py"):
                        found.append(os.path.join(root, name))
            if not found:
                errors.append("subprocess-traps: no *.py files "
                              "under %s" % path)
            files.extend(found)
        elif os.path.isfile(path):
            files.append(path)
        else:
            errors.append(
                "subprocess-traps: %s: no such file or directory"
                % path)
    return files, errors


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="subprocess-traps",
        description="Scan Python for subprocess mistakes that "
                    "hang, silently fail, or become shell "
                    "injection: shell=True with spliced values, "
                    "run() nobody checks, Popen stdout=PIPE "
                    "plus wait() deadlocking on a full pipe, "
                    "kill() without wait(), env={...} replacing "
                    "the whole environment, shell syntax in "
                    "list arguments that never expands. Exit "
                    "code: 0 clean (info findings don't count), "
                    "1 findings, 2 usage problems or unreadable "
                    "files.")
    parser.add_argument("paths", nargs="*", metavar="PATH",
                        help="Python files to scan; a directory "
                             "is scanned recursively for *.py, "
                             "and - reads standard input")
    parser.add_argument("--format", choices=("text", "json"),
                        default="text", help="output format")
    parser.add_argument("--version", action="version",
                        version="subprocess-traps " + __version__)
    args = parser.parse_args(argv)
    if not args.paths:
        parser.error("give at least one Python file, directory, "
                     "or - for stdin")

    files, errors = _collect_paths(args.paths)
    for message in errors:
        print(message, file=sys.stderr)
    unreadable = bool(errors)

    all_findings = []
    scanned = 0
    for path in files:
        try:
            if path == "-":
                found = scan_text(sys.stdin.read(),
                                  filename="<stdin>")
            else:
                found = scan_file(path)
        except OSError as exc:
            print("subprocess-traps: %s: %s"
                  % (path, exc.strerror or exc), file=sys.stderr)
            unreadable = True
            continue
        scanned += 1
        all_findings.extend(found)

    counts = {"error": 0, "warning": 0, "info": 0}
    for finding in all_findings:
        counts[finding.severity] += 1

    if args.format == "json":
        print(json.dumps({
            "files": scanned,
            "findings": [f.as_dict() for f in all_findings],
            "summary": counts,
        }, indent=2, ensure_ascii=True))
    else:
        for finding in all_findings:
            print(finding)
        print("subprocess-traps: %d file(s), %d error(s), %d "
              "warning(s), %d info"
              % (scanned, counts["error"], counts["warning"],
                 counts["info"]))

    if unreadable:
        return 2
    if counts["error"] or counts["warning"]:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
