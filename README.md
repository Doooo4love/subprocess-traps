# subprocess-traps

The deploy script worked in every test. In production it hung
for six hours: `Popen(..., stdout=PIPE)` followed by
`proc.wait()`, and the child filled the 64 KiB pipe buffer,
blocked writing its progress log, and never exited, while the
parent blocked waiting for it to exit. Nothing raised. Nothing
logged. The two processes just waited for each other, which is
what `communicate()` exists to prevent.

The quieter versions are worse, because they look like success.
`subprocess.run(cmd)` without `check=True` returns happily when
the command fails, so the script carries on with yesterday's
output file. `shell=True` with an f-string turns a filename
like `x; rm -rf ~` into a second command. `env={"API_KEY": ...}`
replaces the child's whole environment, so the tool that worked
in your shell cannot find `HOME` or anything on `PATH`.
`proc.kill()` without `wait()` leaves a zombie.
`except TimeoutExpired: pass` after `communicate(timeout=...)`
leaves the child running, because that timeout does not kill it.
And `["ls", "|", "head"]` does not pipe anything; it asks `ls`
about a file literally named `|`.

subprocess-traps parses Python source with the standard library
`ast` module and flags the shapes that produce those bugs,
explaining in plain English what actually happens -- the pipe
that fills, the exit code nobody read, the shell that re-parses
your argument -- and what to do instead: an argument list
instead of a shell string, `check=True`, `communicate()`,
`timeout=`, `{**os.environ, ...}`. Point it at files, a
directory, or stdin. Standard-library Python 3.9+, no
dependencies, and it never imports or executes the code it
scans.

It is a focused trap-finder, not a type checker or a security
audit. It does not know your types or where your values came
from; it knows names and literal shapes. It can see `shell=True`
next to an f-string, but it cannot know whether that variable
was sanitised three functions away, and a command assembled in
another module and passed in as a plain list is invisible to it.
What it does know, it explains.

It's not on PyPI. Install it from GitHub:

```bash
pip install git+https://github.com/Doooo4love/subprocess-traps
subprocess-traps deploy.py
```

Or clone it and run from the checkout:

```bash
git clone https://github.com/Doooo4love/subprocess-traps
cd subprocess-traps
python3 -m subprocess_traps deploy.py
```

## What it looks like

There's a deliberately trap-laden deploy script in `examples/`.
Checking it (output trimmed) gives:

```console
$ subprocess-traps examples/deploy.py
examples/deploy.py:19: error shell-true-dynamic: shell=True with a command built from values (f-string, concatenation, format, or a variable): the shell re-parses the whole string, so any value containing spaces, quotes, ';', '$()' or backticks stops being data and becomes extra commands -- a filename like 'x; rm -rf ~' runs both. Pass an argument list instead, ['tool', value], where each value reaches the program as exactly one argument and no shell ever sees it
...
examples/deploy.py:21: warning run-unchecked: subprocess.run() without check=True, and result.returncode is never inspected: reading .stdout feels like checking, but a failed command's stdout is just empty or partial, so the failure passes silently and downstream code consumes it as real output. Pass check=True, or branch on returncode before trusting the output
...
examples/deploy.py:26: warning env-replaces-environment: env={...} replaces the child's entire environment, it does not add to it: PATH, HOME, LANG and everything the tool's own helpers rely on are gone, so a command that works in your shell fails or behaves differently here. Start from the current environment: env={**os.environ, 'KEY': value}
...
examples/deploy.py:38: error pipe-wait-deadlock: proc was started with stdout/stderr=PIPE and wait() is called without reading the pipe: once the child writes more than the pipe buffer holds (64 KiB on Linux) it blocks mid-write, never exits, and wait() never returns -- a silent hang that only appears when output gets large. Use communicate(), which drains the pipes while waiting, or redirect to a file if you do not need the output in memory
...
subprocess-traps: 1 file(s), 8 error(s), 18 warning(s), 5 info
```

## Usage

```bash
subprocess-traps deploy.py               # one file
subprocess-traps a.py b.py               # several
subprocess-traps src/                    # a directory: *.py, recursively
subprocess-traps - < deploy.py           # stdin
subprocess-traps --format json deploy.py # machine-readable findings
```

Findings print as `file:line: severity rule-id: explanation`,
followed by a one-line summary. Exit codes: 0 if everything is
clean (info findings don't count), 1 if any warning or error
trap was found, 2 for usage problems and unreadable files. That
makes it easy to drop into CI or a pre-commit hook. A file that
does not parse is reported as a `syntax-error` finding rather
than silently skipped. Directory scans skip `.git`,
`__pycache__`, `venv`/`.venv` and friends.

## What it checks

| Rule | Severity | What it catches |
| --- | --- | --- |
| `syntax-error` | error | The file does not parse, so nothing in it was scanned; reported instead of skipped |
| `shell-true-dynamic` | error | `shell=True` with an f-string, concatenation, `format`, `%`, or a variable: the shell re-parses the whole string, so a value containing `;`, `$()` or backticks becomes extra commands. Argument lists are left alone |
| `shell-true-literal` | warning | `shell=True` on a fixed literal: works today, but quoting/glob rules apply, the exit status is the shell's, and the next edit that splices a variable in turns it into the rule above |
| `shell-true-list` | error | `shell=True` with a list: on POSIX only the first item is the command string and the rest become the shell's `$0`, `$1`, ..., so `["tool", user_input]` never passes `user_input` to `tool` |
| `legacy-shell-api` | error | `os.system`, `os.popen*`, `commands.*`, `subprocess.getoutput`/`getstatusoutput`: always a shell, no argument list, and `os.system` returns an encoded wait status most callers misread |
| `string-command-no-shell` | error | `run("make package --fast")` without `shell=True`: the string is not split, Python looks for a program literally named `make package --fast`, and pipes/redirects in it never happen. A single-word string is left alone |
| `dynamic-command` | warning | A command built by splicing values into a string (f-string, concatenation, `format`, `%`, `join`) with no shell: one program name that fails today, and shell injection the day someone adds `shell=True` to fix it. Dynamic *arguments* in a list are fine and left alone |
| `run-unchecked` | warning | `run()`/`call()` with no `check=True` and the result thrown away, or kept but `.returncode` never inspected: failure is silent and stale output gets consumed as real. Returning or passing on the result is left alone |
| `check-false` | warning | `check=False` spelled out: the failure path is explicitly "carry on as if it worked" |
| `pipe-wait-deadlock` | error | `Popen(stdout=PIPE)` (or `stderr=PIPE`) followed by `wait()` with no `communicate()`: the child blocks writing to a full pipe, the parent blocks in `wait()`, nothing ever raises |
| `communicate-twice` | warning | A second `communicate()` on the same process: the pipes are already read to EOF and closed, so it raises `ValueError` instead of re-reading output. The kill-and-reap `communicate()` inside an `except` handler is left alone |
| `kill-without-wait` | warning | `kill()`/`terminate()` with no later `wait()`/`communicate()`/`poll()`: the child becomes a zombie holding its PID and exit status |
| `busy-poll-loop` | warning | A `while proc.poll() is None: time.sleep(...)` loop: completion is noticed a sleep late, and nobody drains `stdout=PIPE`, so a chatty child can block forever. `communicate(timeout=...)` does both jobs |
| `no-timeout` | info | `run`/`call`/`check_call`/`check_output`/`communicate`/`wait` with no `timeout=`: a hung child hangs the job with no error to act on. Info only, so it never fails a build by itself |
| `timeout-without-kill` | warning | `except TimeoutExpired` around `communicate()`/`wait()` with no `kill()` in the handler: that timeout does not stop the child, it keeps its files, ports and pipes. `run(timeout=)` kills for you and is left alone |
| `env-replaces-environment` | warning | `env={...}` (or `env=dict(...)`) with no spread: it replaces the child's entire environment, `PATH` and `HOME` included. `env={**os.environ, ...}` and `env=some_variable` are left alone |
| `environ-mutation` | warning | `os.environ["K"] = ...`, `os.environ.update(...)`, `os.putenv(...)` to pass a variable to a child: it outlives the child, leaks into every later subprocess, and races other threads |
| `relative-executable` | warning | `./scripts/publish.sh`, `bin/tool`, `../tool` as the program (or `executable=`): which program runs depends on the launcher's working directory. Absolute paths, bare names resolved via `PATH`, and relative *arguments* are left alone |
| `dangerous-command` | error/warning | `rm -rf`, `curl ... \| sh`, `dd of=/dev/...`, `mkfs` (error), `sudo`, `chmod 777` (warning) in a command literal: one empty variable or wrong directory away from a very bad day |
| `shell-syntax-in-args` | warning | `"|"`, `">"`, `"*"`, `"~/data"`, `"$HOME"` as list arguments with no shell: nothing expands them, the tool receives the characters as data. Real patterns like `find -name "*.py"` are left alone |
| `non-string-arg` | error | `["tool", 3]`, `None`, `True` in the argument list: `TypeError` before the child starts. `str(value)`, variables and `Path` objects are left alone |
| `input-stdin-conflict` | error | `input=` together with `stdin=`: `ValueError` before spawning, since `input=` already implies `stdin=PIPE`. `input=None` is fine and left alone |
| `capture-output-conflict` | error | `capture_output=True` together with `stdout=`/`stderr=`: `ValueError`, since `capture_output` is shorthand for both pipes. `capture_output=False` and `stdout=None` are left alone |
| `text-no-encoding` | warning | `text=True` (or `universal_newlines=True`) without `encoding=`: output is decoded with the locale encoding, utf-8 here and cp1252 on Windows, so an accented filename mojibakes or raises inside `communicate()` |
| `output-decode-no-encoding` | warning | `result.stdout.decode()`, `check_output(...).decode()` with no encoding or errors handling: utf-8 is assumed, and a tool printing in the locale encoding raises on the output you needed. `decode("utf-8")` and generic `payload.decode()` are left alone |
| `popen-unmanaged` | warning | `Popen(...)` thrown away, or assigned and never waited on in the file: exit status lost, zombie possible, pipes nobody reads. `with Popen(...) as proc:`, returning it, and storing it on `self` are left alone |
| `preexec-fn` | warning | `preexec_fn=...`: runs between fork and exec where only async-signal-safe operations are safe, and can deadlock in threaded programs. Prefer `start_new_session=`, `cwd=`, `umask=` |
| `bytes-output-compared-to-str` | warning | Comparing `check_output(...)` / `result.stdout` to a `str` when the child ran without `text=True`: `b"ok\n" == "ok\n"` is `False` forever, no exception. `text=True` and bytes literals are left alone |

## What it is not

It is not a security audit. It will not tell you whether the
tool you are running is trustworthy, whether the argument list
you built still lets a value smuggle in a flag (`--output=/etc`
as a filename), or whether `sudo` in your deploy script is
justified. It finds the places where the way the child is
spawned, fed, waited on, or read back is itself the bug, and
explains what that costs.

## Limitations

Honest ones, so you know where the edges are:

- It has no types and no dataflow. Detection is name- and
  shape-based: imports are tracked (`import subprocess as sp`,
  `from subprocess import run` resolve), but a wrapper function
  that spawns processes three modules away is invisible, and a
  `shell=True` command that was carefully `shlex.quote`d still
  draws `shell-true-dynamic`. A finding is a prompt to show the
  guarantee, not a verdict that it is missing.
- Variable tracking is deliberately crude and file-wide: a
  `proc` assigned in one function and a different `proc` in
  another are treated as the same process for `wait()` /
  `communicate()` / `kill()` purposes, with no scopes or branch
  analysis. Reusing one name can produce a finding you dismiss
  by eye -- or hide one, as it did in an early draft of the
  example in this repo.
- Only literal shapes are judged. `shell=use_shell`,
  `check=should_check`, `env=built_elsewhere`, `**kwargs`:
  accepted as deliberate and not second-guessed, even if the
  variable turns out to hold the trap.
- `no-timeout` is info on purpose. Plenty of commands are
  legitimately unbounded, and a rule that fires on every
  `run()` would be disabled within a week; it is there so the
  choice is visible, not to fail builds.
- It reads one file at a time and does not follow imports, so
  a helper that adds `check=True, timeout=...` for you is
  invisible -- and so is a helper that forgets.
- Only `*.py` files are picked up when scanning a directory.
  Shell scripts, Makefiles and notebooks have to be extracted
  first -- or piped in through stdin.

## Contributing

Issues and pull requests are welcome. A new rule needs a
positive and a negative test, a stable rule id, and a message
that explains the actual process behavior -- what the pipe,
the shell, or the exit status really does -- plus the fix.
Rules that would fire on ordinary code that merely mentions a
command will be asked to narrow themselves by name or shape
first; keeping false positives low is the whole point.

## Development

```bash
python3 -m unittest discover -s tests -v
```

MIT licensed.
