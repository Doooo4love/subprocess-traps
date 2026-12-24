import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from subprocess_traps import main, scan_file, scan_text  # noqa: E402


def codes(source):
    return [f.code for f in scan_text(source)]


def run_cli(argv, stdin_text=None):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        if stdin_text is None:
            rc = main(argv)
        else:
            with mock.patch.object(sys, "stdin",
                                   io.StringIO(stdin_text)):
                rc = main(argv)
    return rc, out.getvalue(), err.getvalue()


class ShellTrueDynamic(unittest.TestCase):
    def test_fstring(self):
        self.assertIn("shell-true-dynamic", codes(
            "subprocess.run(f'git checkout {branch}', shell=True)"))

    def test_concatenation(self):
        self.assertIn("shell-true-dynamic", codes(
            "subprocess.run('ls ' + path, shell=True)"))

    def test_format(self):
        self.assertIn("shell-true-dynamic", codes(
            "subprocess.run('ls {}'.format(path), shell=True)"))

    def test_percent(self):
        self.assertIn("shell-true-dynamic", codes(
            "subprocess.run('ls %s' % path, shell=True)"))

    def test_variable(self):
        self.assertIn("shell-true-dynamic", codes(
            "subprocess.run(cmd, shell=True)"))

    def test_tracked_dynamic_variable(self):
        self.assertIn("shell-true-dynamic", codes(
            "cmd = f'ls {path}'\nsubprocess.run(cmd, shell=True)"))

    def test_popen_too(self):
        self.assertIn("shell-true-dynamic", codes(
            "proc = subprocess.Popen(f'ls {p}', shell=True)\n"
            "proc.communicate()"))

    def test_list_arg_is_not_dynamic(self):
        self.assertNotIn("shell-true-dynamic", codes(
            "subprocess.run(['git', 'checkout', branch], "
            "check=True, timeout=5)"))

    def test_shell_false_ok(self):
        self.assertNotIn("shell-true-dynamic", codes(
            "subprocess.run(['ls', path], shell=False, "
            "check=True, timeout=5)"))

    def test_severity_is_error(self):
        findings = scan_text(
            "subprocess.run(f'ls {p}', shell=True)")
        hit = [f for f in findings
               if f.code == "shell-true-dynamic"][0]
        self.assertEqual(hit.severity, "error")


class ShellTrueLiteral(unittest.TestCase):
    def test_fixed_literal(self):
        self.assertIn("shell-true-literal", codes(
            "subprocess.run('ls -la | head', shell=True, "
            "check=True, timeout=5)"))

    def test_const_concat(self):
        self.assertIn("shell-true-literal", codes(
            "subprocess.run('ls ' + '-la', shell=True, "
            "check=True, timeout=5)"))

    def test_tracked_literal_variable(self):
        self.assertIn("shell-true-literal", codes(
            "cmd = 'ls -la'\n"
            "subprocess.run(cmd, shell=True, check=True, "
            "timeout=5)"))

    def test_no_shell_ok(self):
        self.assertNotIn("shell-true-literal", codes(
            "subprocess.run(['ls', '-la'], check=True, "
            "timeout=5)"))

    def test_dynamic_is_not_literal(self):
        self.assertNotIn("shell-true-literal", codes(
            "subprocess.run(f'ls {p}', shell=True)"))


class ShellTrueList(unittest.TestCase):
    def test_list_with_shell(self):
        self.assertIn("shell-true-list", codes(
            "subprocess.run(['echo hi', 'extra'], shell=True, "
            "check=True, timeout=5)"))

    def test_list_without_shell_ok(self):
        self.assertNotIn("shell-true-list", codes(
            "subprocess.run(['echo', 'hi'], check=True, "
            "timeout=5)"))

    def test_string_with_shell_is_not_list(self):
        self.assertNotIn("shell-true-list", codes(
            "subprocess.run('echo hi', shell=True, check=True, "
            "timeout=5)"))


class LegacyShellApi(unittest.TestCase):
    def test_os_system(self):
        self.assertIn("legacy-shell-api",
                      codes("os.system('ls -la')"))

    def test_os_system_dynamic(self):
        self.assertIn("legacy-shell-api",
                      codes("os.system(f'ls {path}')"))

    def test_os_popen(self):
        self.assertIn("legacy-shell-api",
                      codes("os.popen('ls').read()"))

    def test_getoutput(self):
        self.assertIn("legacy-shell-api",
                      codes("subprocess.getoutput('ls')"))

    def test_getstatusoutput(self):
        self.assertIn("legacy-shell-api",
                      codes("subprocess.getstatusoutput('ls')"))

    def test_commands_module(self):
        self.assertIn("legacy-shell-api",
                      codes("commands.getoutput('ls')"))

    def test_from_os_import_system(self):
        self.assertIn("legacy-shell-api", codes(
            "from os import system\nsystem('ls')"))

    def test_run_list_ok(self):
        self.assertNotIn("legacy-shell-api", codes(
            "subprocess.run(['ls'], check=True, timeout=5)"))

    def test_os_path_ok(self):
        self.assertNotIn("legacy-shell-api",
                         codes("os.path.join('a', 'b')"))


class StringCommandNoShell(unittest.TestCase):
    def test_words(self):
        self.assertIn("string-command-no-shell", codes(
            "subprocess.run('make package --fast', check=True, "
            "timeout=5)"))

    def test_pipe_in_string(self):
        self.assertIn("string-command-no-shell", codes(
            "subprocess.run('ls|head', check=True, timeout=5)"))

    def test_single_word_ok(self):
        self.assertNotIn("string-command-no-shell", codes(
            "subprocess.run('ls', check=True, timeout=5)"))

    def test_list_ok(self):
        self.assertNotIn("string-command-no-shell", codes(
            "subprocess.run(['make', 'package'], check=True, "
            "timeout=5)"))

    def test_shell_true_is_other_rule(self):
        self.assertNotIn("string-command-no-shell", codes(
            "subprocess.run('ls -la', shell=True, check=True, "
            "timeout=5)"))


class DynamicCommand(unittest.TestCase):
    def test_fstring_no_shell(self):
        self.assertIn("dynamic-command", codes(
            "subprocess.run(f'convert {name}', check=True, "
            "timeout=5)"))

    def test_concat_no_shell(self):
        self.assertIn("dynamic-command", codes(
            "subprocess.run('convert ' + name, check=True, "
            "timeout=5)"))

    def test_join(self):
        self.assertIn("dynamic-command", codes(
            "subprocess.run(' '.join(parts), check=True, "
            "timeout=5)"))

    def test_list_with_dynamic_arg_ok(self):
        self.assertNotIn("dynamic-command", codes(
            "subprocess.run(['convert', name], check=True, "
            "timeout=5)"))

    def test_fstring_arg_in_list_ok(self):
        self.assertNotIn("dynamic-command", codes(
            "subprocess.run(['convert', f'{name}.png'], "
            "check=True, timeout=5)"))


class RunUnchecked(unittest.TestCase):
    def test_bare_run(self):
        self.assertIn("run-unchecked", codes(
            "subprocess.run(['make'], timeout=5)"))

    def test_bare_call(self):
        self.assertIn("run-unchecked", codes(
            "subprocess.call(['make'], timeout=5)"))

    def test_assigned_stdout_only(self):
        self.assertIn("run-unchecked", codes(
            "result = subprocess.run(['make'], timeout=5, "
            "capture_output=True)\nprint(result.stdout)"))

    def test_assigned_unused(self):
        self.assertIn("run-unchecked", codes(
            "result = subprocess.run(['make'], timeout=5)"))

    def test_check_true_ok(self):
        self.assertNotIn("run-unchecked", codes(
            "subprocess.run(['make'], check=True, timeout=5)"))

    def test_returncode_inspected_ok(self):
        self.assertNotIn("run-unchecked", codes(
            "result = subprocess.run(['make'], timeout=5)\n"
            "if result.returncode:\n    raise SystemExit(1)"))

    def test_returned_ok(self):
        self.assertNotIn("run-unchecked", codes(
            "def go():\n"
            "    return subprocess.run(['make'], timeout=5)"))

    def test_check_call_ok(self):
        self.assertNotIn("run-unchecked", codes(
            "subprocess.check_call(['make'], timeout=5)"))

    def test_kwargs_ok(self):
        self.assertNotIn("run-unchecked", codes(
            "subprocess.run(['make'], **opts)"))


class CheckFalse(unittest.TestCase):
    def test_explicit_false(self):
        self.assertIn("check-false", codes(
            "subprocess.run(['make'], check=False, timeout=5)"))

    def test_check_true_ok(self):
        self.assertNotIn("check-false", codes(
            "subprocess.run(['make'], check=True, timeout=5)"))

    def test_absent_is_other_rule(self):
        self.assertNotIn("check-false", codes(
            "subprocess.run(['make'], timeout=5)"))


class PipeWaitDeadlock(unittest.TestCase):
    def test_stdout_pipe_wait(self):
        self.assertIn("pipe-wait-deadlock", codes(
            "proc = subprocess.Popen(['tool'], "
            "stdout=subprocess.PIPE)\nproc.wait()"))

    def test_stderr_pipe_wait(self):
        self.assertIn("pipe-wait-deadlock", codes(
            "proc = subprocess.Popen(['tool'], "
            "stderr=subprocess.PIPE)\nproc.wait(timeout=5)"))

    def test_communicate_ok(self):
        self.assertNotIn("pipe-wait-deadlock", codes(
            "proc = subprocess.Popen(['tool'], "
            "stdout=subprocess.PIPE)\n"
            "proc.communicate(timeout=5)"))

    def test_no_pipe_wait_ok(self):
        self.assertNotIn("pipe-wait-deadlock", codes(
            "proc = subprocess.Popen(['tool'])\n"
            "proc.wait(timeout=5)"))

    def test_devnull_wait_ok(self):
        self.assertNotIn("pipe-wait-deadlock", codes(
            "proc = subprocess.Popen(['tool'], "
            "stdout=subprocess.DEVNULL)\nproc.wait(timeout=5)"))


class CommunicateTwice(unittest.TestCase):
    def test_twice(self):
        self.assertIn("communicate-twice", codes(
            "proc = subprocess.Popen(['tool'], "
            "stdout=subprocess.PIPE)\n"
            "out, _ = proc.communicate(timeout=5)\n"
            "again = proc.communicate(timeout=5)"))

    def test_once_ok(self):
        self.assertNotIn("communicate-twice", codes(
            "proc = subprocess.Popen(['tool'], "
            "stdout=subprocess.PIPE)\n"
            "out, _ = proc.communicate(timeout=5)"))

    def test_two_procs_ok(self):
        self.assertNotIn("communicate-twice", codes(
            "a = subprocess.Popen(['x'])\n"
            "b = subprocess.Popen(['y'])\n"
            "a.communicate(timeout=5)\n"
            "b.communicate(timeout=5)"))


class KillWithoutWait(unittest.TestCase):
    def test_kill_alone(self):
        self.assertIn("kill-without-wait", codes(
            "proc = subprocess.Popen(['tool'])\nproc.kill()"))

    def test_terminate_alone(self):
        self.assertIn("kill-without-wait", codes(
            "proc.terminate()"))

    def test_kill_then_wait_ok(self):
        self.assertNotIn("kill-without-wait", codes(
            "proc.kill()\nproc.wait(timeout=5)"))

    def test_terminate_then_communicate_ok(self):
        self.assertNotIn("kill-without-wait", codes(
            "proc.terminate()\nproc.communicate(timeout=5)"))

    def test_wait_before_kill_still_flagged(self):
        self.assertIn("kill-without-wait", codes(
            "proc.wait(timeout=1)\nproc.kill()"))


class BusyPollLoop(unittest.TestCase):
    def test_poll_sleep(self):
        self.assertIn("busy-poll-loop", codes(
            "while proc.poll() is None:\n    time.sleep(1)"))

    def test_while_true_poll_sleep(self):
        self.assertIn("busy-poll-loop", codes(
            "while True:\n"
            "    if proc.poll() is not None:\n        break\n"
            "    time.sleep(0.5)"))

    def test_communicate_ok(self):
        self.assertNotIn("busy-poll-loop", codes(
            "proc.communicate(timeout=5)"))

    def test_sleep_without_poll_ok(self):
        self.assertNotIn("busy-poll-loop", codes(
            "while retrying:\n    time.sleep(1)"))

    def test_poll_without_sleep_ok(self):
        self.assertNotIn("busy-poll-loop", codes(
            "while proc.poll() is None:\n    do_work()"))


class NoTimeout(unittest.TestCase):
    def test_run(self):
        self.assertIn("no-timeout", codes(
            "subprocess.run(['tool'], check=True)"))

    def test_check_output(self):
        self.assertIn("no-timeout", codes(
            "subprocess.check_output(['tool'])"))

    def test_communicate(self):
        self.assertIn("no-timeout", codes(
            "proc.communicate()"))

    def test_wait(self):
        self.assertIn("no-timeout", codes("proc.wait()"))

    def test_timeout_ok(self):
        self.assertNotIn("no-timeout", codes(
            "subprocess.run(['tool'], check=True, timeout=5)"))

    def test_communicate_timeout_ok(self):
        self.assertNotIn("no-timeout", codes(
            "proc.communicate(timeout=5)"))

    def test_cleanup_communicate_in_except_ok(self):
        self.assertNotIn("no-timeout", codes(
            "try:\n    proc.communicate(timeout=5)\n"
            "except subprocess.TimeoutExpired:\n"
            "    proc.kill()\n    proc.communicate()"))

    def test_is_info(self):
        findings = scan_text(
            "subprocess.run(['tool'], check=True)")
        hit = [f for f in findings if f.code == "no-timeout"][0]
        self.assertEqual(hit.severity, "info")


class TimeoutWithoutKill(unittest.TestCase):
    def test_pass_handler(self):
        self.assertIn("timeout-without-kill", codes(
            "try:\n    proc.communicate(timeout=5)\n"
            "except subprocess.TimeoutExpired:\n    pass"))

    def test_log_only_handler(self):
        self.assertIn("timeout-without-kill", codes(
            "try:\n    proc.wait(timeout=5)\n"
            "except TimeoutExpired:\n    print('slow')"))

    def test_kill_in_handler_ok(self):
        self.assertNotIn("timeout-without-kill", codes(
            "try:\n    proc.communicate(timeout=5)\n"
            "except subprocess.TimeoutExpired:\n"
            "    proc.kill()\n    proc.communicate()"))

    def test_run_timeout_ok(self):
        # run(timeout=) kills the child itself.
        self.assertNotIn("timeout-without-kill", codes(
            "try:\n"
            "    subprocess.run(['tool'], check=True, "
            "timeout=5)\n"
            "except subprocess.TimeoutExpired:\n    pass"))


class EnvReplacesEnvironment(unittest.TestCase):
    def test_bare_dict(self):
        self.assertIn("env-replaces-environment", codes(
            "subprocess.run(['tool'], check=True, timeout=5, "
            "env={'API_KEY': key})"))

    def test_empty_dict(self):
        self.assertIn("env-replaces-environment", codes(
            "subprocess.run(['tool'], check=True, timeout=5, "
            "env={})"))

    def test_dict_call(self):
        self.assertIn("env-replaces-environment", codes(
            "subprocess.run(['tool'], check=True, timeout=5, "
            "env=dict(API_KEY=key))"))

    def test_spread_environ_ok(self):
        self.assertNotIn("env-replaces-environment", codes(
            "subprocess.run(['tool'], check=True, timeout=5, "
            "env={**os.environ, 'API_KEY': key})"))

    def test_env_variable_ok(self):
        self.assertNotIn("env-replaces-environment", codes(
            "subprocess.run(['tool'], check=True, timeout=5, "
            "env=child_env)"))

    def test_no_env_ok(self):
        self.assertNotIn("env-replaces-environment", codes(
            "subprocess.run(['tool'], check=True, timeout=5)"))


class EnvironMutation(unittest.TestCase):
    def test_assign(self):
        self.assertIn("environ-mutation",
                      codes("os.environ['KEY'] = 'value'"))

    def test_update(self):
        self.assertIn("environ-mutation",
                      codes("os.environ.update(KEY='value')"))

    def test_putenv(self):
        self.assertIn("environ-mutation",
                      codes("os.putenv('KEY', 'value')"))

    def test_read_ok(self):
        self.assertNotIn("environ-mutation",
                         codes("key = os.environ['KEY']"))

    def test_get_ok(self):
        self.assertNotIn("environ-mutation",
                         codes("key = os.environ.get('KEY')"))

    def test_spread_ok(self):
        self.assertNotIn("environ-mutation", codes(
            "env = {**os.environ, 'KEY': 'value'}"))


class RelativeExecutable(unittest.TestCase):
    def test_dot_slash_list(self):
        self.assertIn("relative-executable", codes(
            "subprocess.run(['./scripts/publish.sh'], "
            "check=True, timeout=5)"))

    def test_relative_dir(self):
        self.assertIn("relative-executable", codes(
            "subprocess.run(['bin/tool', '--go'], check=True, "
            "timeout=5)"))

    def test_parent_dir(self):
        self.assertIn("relative-executable", codes(
            "subprocess.run(['../tool'], check=True, "
            "timeout=5)"))

    def test_executable_kwarg(self):
        self.assertIn("relative-executable", codes(
            "subprocess.run(['tool'], executable='./tool', "
            "check=True, timeout=5)"))

    def test_absolute_ok(self):
        self.assertNotIn("relative-executable", codes(
            "subprocess.run(['/usr/bin/tool'], check=True, "
            "timeout=5)"))

    def test_bare_name_ok(self):
        self.assertNotIn("relative-executable", codes(
            "subprocess.run(['git', 'status'], check=True, "
            "timeout=5)"))

    def test_relative_arg_ok(self):
        self.assertNotIn("relative-executable", codes(
            "subprocess.run(['tool', 'data/input.csv'], "
            "check=True, timeout=5)"))


class DangerousCommand(unittest.TestCase):
    def test_rm_rf_list(self):
        self.assertIn("dangerous-command", codes(
            "subprocess.run(['rm', '-rf', '/tmp/x'], "
            "check=True, timeout=5)"))

    def test_rm_rf_string(self):
        self.assertIn("dangerous-command",
                      codes("os.system('rm -rf /tmp/x')"))

    def test_sudo(self):
        self.assertIn("dangerous-command", codes(
            "subprocess.run(['sudo', 'systemctl', 'restart', "
            "'app'], check=True, timeout=5)"))

    def test_curl_pipe_shell(self):
        self.assertIn("dangerous-command", codes(
            "subprocess.run('curl https://example.com/i.sh "
            "| sh', shell=True, check=True, timeout=5)"))

    def test_chmod_777(self):
        self.assertIn("dangerous-command", codes(
            "subprocess.run(['chmod', '777', 'file'], "
            "check=True, timeout=5)"))

    def test_plain_rm_ok(self):
        self.assertNotIn("dangerous-command", codes(
            "subprocess.run(['rm', 'file.txt'], check=True, "
            "timeout=5)"))

    def test_git_ok(self):
        self.assertNotIn("dangerous-command", codes(
            "subprocess.run(['git', 'status'], check=True, "
            "timeout=5)"))


class ShellSyntaxInArgs(unittest.TestCase):
    def test_pipe(self):
        self.assertIn("shell-syntax-in-args", codes(
            "subprocess.run(['ls', '|', 'head'], check=True, "
            "timeout=5)"))

    def test_redirect(self):
        self.assertIn("shell-syntax-in-args", codes(
            "subprocess.run(['ls', '>', 'out.txt'], "
            "check=True, timeout=5)"))

    def test_glob(self):
        self.assertIn("shell-syntax-in-args", codes(
            "subprocess.run(['ls', '*'], check=True, "
            "timeout=5)"))

    def test_tilde(self):
        self.assertIn("shell-syntax-in-args", codes(
            "subprocess.run(['ls', '~/data'], check=True, "
            "timeout=5)"))

    def test_env_var(self):
        self.assertIn("shell-syntax-in-args", codes(
            "subprocess.run(['ls', '$HOME/data'], check=True, "
            "timeout=5)"))

    def test_plain_args_ok(self):
        self.assertNotIn("shell-syntax-in-args", codes(
            "subprocess.run(['ls', '-la', 'data'], check=True, "
            "timeout=5)"))

    def test_find_pattern_ok(self):
        self.assertNotIn("shell-syntax-in-args", codes(
            "subprocess.run(['find', '.', '-name', '*.py'], "
            "check=True, timeout=5)"))


class NonStringArg(unittest.TestCase):
    def test_int(self):
        self.assertIn("non-string-arg", codes(
            "subprocess.run(['tool', 3], check=True, "
            "timeout=5)"))

    def test_none(self):
        self.assertIn("non-string-arg", codes(
            "subprocess.run(['tool', None], check=True, "
            "timeout=5)"))

    def test_bool(self):
        self.assertIn("non-string-arg", codes(
            "subprocess.run(['tool', True], check=True, "
            "timeout=5)"))

    def test_str_of_int_ok(self):
        self.assertNotIn("non-string-arg", codes(
            "subprocess.run(['tool', str(3)], check=True, "
            "timeout=5)"))

    def test_path_ok(self):
        self.assertNotIn("non-string-arg", codes(
            "subprocess.run(['tool', Path('x')], check=True, "
            "timeout=5)"))

    def test_variable_ok(self):
        self.assertNotIn("non-string-arg", codes(
            "subprocess.run(['tool', count], check=True, "
            "timeout=5)"))


class InputStdinConflict(unittest.TestCase):
    def test_both(self):
        self.assertIn("input-stdin-conflict", codes(
            "subprocess.run(['tool'], input='yes', "
            "stdin=subprocess.PIPE, check=True, timeout=5)"))

    def test_input_only_ok(self):
        self.assertNotIn("input-stdin-conflict", codes(
            "subprocess.run(['tool'], input='yes', check=True, "
            "timeout=5)"))

    def test_input_none_ok(self):
        self.assertNotIn("input-stdin-conflict", codes(
            "subprocess.run(['tool'], input=None, "
            "stdin=subprocess.PIPE, check=True, timeout=5)"))


class CaptureOutputConflict(unittest.TestCase):
    def test_stdout(self):
        self.assertIn("capture-output-conflict", codes(
            "subprocess.run(['tool'], capture_output=True, "
            "stdout=subprocess.PIPE, check=True, timeout=5)"))

    def test_stderr(self):
        self.assertIn("capture-output-conflict", codes(
            "subprocess.run(['tool'], capture_output=True, "
            "stderr=subprocess.DEVNULL, check=True, timeout=5)"))

    def test_capture_only_ok(self):
        self.assertNotIn("capture-output-conflict", codes(
            "subprocess.run(['tool'], capture_output=True, "
            "check=True, timeout=5)"))

    def test_capture_false_ok(self):
        self.assertNotIn("capture-output-conflict", codes(
            "subprocess.run(['tool'], capture_output=False, "
            "stdout=subprocess.PIPE, check=True, timeout=5)"))

    def test_stdout_none_ok(self):
        self.assertNotIn("capture-output-conflict", codes(
            "subprocess.run(['tool'], capture_output=True, "
            "stdout=None, check=True, timeout=5)"))


class TextNoEncoding(unittest.TestCase):
    def test_text_true(self):
        self.assertIn("text-no-encoding", codes(
            "subprocess.run(['tool'], text=True, check=True, "
            "timeout=5)"))

    def test_universal_newlines(self):
        self.assertIn("text-no-encoding", codes(
            "subprocess.run(['tool'], universal_newlines=True, "
            "check=True, timeout=5)"))

    def test_encoding_ok(self):
        self.assertNotIn("text-no-encoding", codes(
            "subprocess.run(['tool'], text=True, "
            "encoding='utf-8', check=True, timeout=5)"))

    def test_bytes_mode_ok(self):
        self.assertNotIn("text-no-encoding", codes(
            "subprocess.run(['tool'], check=True, timeout=5)"))


class OutputDecodeNoEncoding(unittest.TestCase):
    def test_stdout_decode(self):
        self.assertIn("output-decode-no-encoding", codes(
            "result = subprocess.run(['tool'], check=True, "
            "timeout=5, capture_output=True)\n"
            "text = result.stdout.decode()"))

    def test_check_output_decode(self):
        self.assertIn("output-decode-no-encoding", codes(
            "out = subprocess.check_output(['tool'], "
            "timeout=5)\ntext = out.decode()"))

    def test_chained_decode(self):
        self.assertIn("output-decode-no-encoding", codes(
            "text = subprocess.check_output(['tool'], "
            "timeout=5).decode()"))

    def test_decode_utf8_ok(self):
        self.assertNotIn("output-decode-no-encoding", codes(
            "out = subprocess.check_output(['tool'], "
            "timeout=5)\ntext = out.decode('utf-8')"))

    def test_decode_errors_ok(self):
        self.assertNotIn("output-decode-no-encoding", codes(
            "out = subprocess.check_output(['tool'], "
            "timeout=5)\n"
            "text = out.decode(errors='replace')"))

    def test_generic_decode_ok(self):
        self.assertNotIn("output-decode-no-encoding",
                         codes("text = payload.decode()"))


class PopenUnmanaged(unittest.TestCase):
    def test_assigned_never_waited(self):
        self.assertIn("popen-unmanaged", codes(
            "child = subprocess.Popen(['worker'])\n"
            "print(child.pid)"))

    def test_bare_popen(self):
        self.assertIn("popen-unmanaged",
                      codes("subprocess.Popen(['worker'])"))

    def test_with_ok(self):
        self.assertNotIn("popen-unmanaged", codes(
            "with subprocess.Popen(['worker']) as proc:\n"
            "    proc.communicate(timeout=5)"))

    def test_waited_ok(self):
        self.assertNotIn("popen-unmanaged", codes(
            "proc = subprocess.Popen(['worker'])\n"
            "proc.wait(timeout=5)"))

    def test_returned_ok(self):
        self.assertNotIn("popen-unmanaged", codes(
            "def go():\n"
            "    return subprocess.Popen(['worker'])"))

    def test_stored_on_self_ok(self):
        self.assertNotIn("popen-unmanaged", codes(
            "self.proc = subprocess.Popen(['worker'])"))


class PreexecFn(unittest.TestCase):
    def test_preexec(self):
        self.assertIn("preexec-fn", codes(
            "proc = subprocess.Popen(['tool'], "
            "preexec_fn=os.setsid)\nproc.wait(timeout=5)"))

    def test_preexec_none_ok(self):
        self.assertNotIn("preexec-fn", codes(
            "proc = subprocess.Popen(['tool'], "
            "preexec_fn=None)\nproc.wait(timeout=5)"))

    def test_start_new_session_ok(self):
        self.assertNotIn("preexec-fn", codes(
            "proc = subprocess.Popen(['tool'], "
            "start_new_session=True)\nproc.wait(timeout=5)"))


class BytesOutputComparedToStr(unittest.TestCase):
    def test_check_output_var(self):
        self.assertIn("bytes-output-compared-to-str", codes(
            "out = subprocess.check_output(['tool'], "
            "timeout=5)\nif out == 'ok\\n':\n    pass"))

    def test_direct_call(self):
        self.assertIn("bytes-output-compared-to-str", codes(
            "if subprocess.check_output(['tool'], "
            "timeout=5) == 'ok':\n    pass"))

    def test_stdout_attr(self):
        self.assertIn("bytes-output-compared-to-str", codes(
            "result = subprocess.run(['tool'], check=True, "
            "timeout=5, capture_output=True)\n"
            "if result.stdout == 'ok':\n    pass"))

    def test_text_mode_ok(self):
        self.assertNotIn("bytes-output-compared-to-str", codes(
            "out = subprocess.check_output(['tool'], "
            "timeout=5, text=True, encoding='utf-8')\n"
            "if out == 'ok\\n':\n    pass"))

    def test_bytes_literal_ok(self):
        self.assertNotIn("bytes-output-compared-to-str", codes(
            "out = subprocess.check_output(['tool'], "
            "timeout=5)\nif out == b'ok\\n':\n    pass"))


class ImportsAndAliases(unittest.TestCase):
    def test_import_as(self):
        self.assertIn("shell-true-dynamic", codes(
            "import subprocess as sp\n"
            "sp.run(f'ls {p}', shell=True)"))

    def test_from_import_run(self):
        self.assertIn("run-unchecked", codes(
            "from subprocess import run\n"
            "run(['make'], timeout=5)"))

    def test_from_import_popen(self):
        self.assertIn("pipe-wait-deadlock", codes(
            "from subprocess import Popen, PIPE\n"
            "proc = Popen(['tool'], stdout=PIPE)\n"
            "proc.wait(timeout=5)"))

    def test_unrelated_run_ok(self):
        self.assertNotIn("run-unchecked",
                         codes("runner.run(['make'])"))


class CleanCode(unittest.TestCase):
    def test_idiomatic_run_is_clean(self):
        source = (
            "import os, subprocess\n"
            "result = subprocess.run(\n"
            "    ['git', 'status', '--porcelain'],\n"
            "    check=True, timeout=30, text=True,\n"
            "    encoding='utf-8', capture_output=True,\n"
            "    env={**os.environ, 'GIT_PAGER': 'cat'})\n"
            "print(result.stdout)\n")
        self.assertEqual(codes(source), [])

    def test_idiomatic_popen_is_clean(self):
        source = (
            "import subprocess\n"
            "with subprocess.Popen(['tool'], "
            "stdout=subprocess.PIPE, text=True, "
            "encoding='utf-8') as proc:\n"
            "    try:\n"
            "        out, _ = proc.communicate(timeout=30)\n"
            "    except subprocess.TimeoutExpired:\n"
            "        proc.kill()\n"
            "        out, _ = proc.communicate()\n")
        self.assertEqual(codes(source), [])


class Cli(unittest.TestCase):
    def write(self, tmp, relpath, text):
        path = os.path.join(tmp, relpath)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)
        return path

    def test_clean_file_exit_zero(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self.write(
                tmp, "clean.py",
                "import subprocess\n"
                "subprocess.run(['ls'], check=True, "
                "timeout=5)\n")
            rc, out, _ = run_cli([path])
        self.assertEqual(rc, 0)
        self.assertIn("0 error(s), 0 warning(s), 0 info", out)

    def test_info_only_exit_zero(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self.write(
                tmp, "info.py",
                "import subprocess\n"
                "subprocess.run(['ls'], check=True)\n")
            rc, out, _ = run_cli([path])
        self.assertEqual(rc, 0)
        self.assertIn("1 info", out)

    def test_findings_exit_one(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self.write(tmp, "bad.py",
                              "import os\nos.system('ls')\n")
            rc, out, _ = run_cli([path])
        self.assertEqual(rc, 1)
        self.assertIn("legacy-shell-api", out)

    def test_missing_file_exit_two(self):
        rc, _, err = run_cli(["/no/such/file.py"])
        self.assertEqual(rc, 2)
        self.assertIn("no such file", err)

    def test_no_paths_exit_two(self):
        with self.assertRaises(SystemExit) as ctx:
            run_cli([])
        self.assertEqual(ctx.exception.code, 2)

    def test_stdin(self):
        rc, out, _ = run_cli(["-"], stdin_text="os.system('ls')\n")
        self.assertEqual(rc, 1)
        self.assertIn("<stdin>:1:", out)

    def test_stdin_clean(self):
        rc, out, _ = run_cli(
            ["-"],
            stdin_text="subprocess.run(['ls'], check=True, "
                       "timeout=5)\n")
        self.assertEqual(rc, 0)

    def test_json_format(self):
        rc, out, _ = run_cli(["--format", "json", "-"],
                             stdin_text="os.system('ls')\n")
        self.assertEqual(rc, 1)
        payload = json.loads(out)
        self.assertEqual(payload["files"], 1)
        self.assertEqual(payload["findings"][0]["code"],
                         "legacy-shell-api")
        self.assertEqual(payload["summary"]["error"], 1)

    def test_directory_recursion_skips_vcs_and_venv(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.write(tmp, "pkg/mod.py", "os.system('ls')\n")
            self.write(tmp, ".git/hook.py", "os.system('ls')\n")
            self.write(tmp, "venv/lib.py", "os.system('ls')\n")
            self.write(tmp, "__pycache__/cached.py",
                       "os.system('ls')\n")
            self.write(tmp, "notes.txt", "os.system('ls')\n")
            rc, out, _ = run_cli([tmp])
        self.assertEqual(rc, 1)
        self.assertIn("1 file(s)", out)
        self.assertNotIn("hook.py", out)
        self.assertNotIn("lib.py", out)

    def test_empty_directory_exit_two(self):
        with tempfile.TemporaryDirectory() as tmp:
            rc, _, err = run_cli([tmp])
        self.assertEqual(rc, 2)
        self.assertIn("no *.py files", err)

    def test_multiple_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            a = self.write(tmp, "a.py", "x = 1\n")
            b = self.write(tmp, "b.py", "os.system('ls')\n")
            rc, out, _ = run_cli([a, b])
        self.assertEqual(rc, 1)
        self.assertIn("2 file(s)", out)

    def test_scan_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self.write(tmp, "a.py", "os.system('ls')\n")
            findings = scan_file(path)
        self.assertEqual([f.code for f in findings],
                         ["legacy-shell-api"])
        self.assertEqual(findings[0].file, path)

    def test_finding_shape(self):
        finding = scan_text("os.system('ls')")[0]
        self.assertEqual(finding.line, 1)
        self.assertEqual(finding.severity, "error")
        self.assertIn("shell", finding.message)
        self.assertEqual(finding.as_dict()["code"],
                         "legacy-shell-api")

    def test_syntax_error_is_error(self):
        findings = scan_text("def broken(:")
        self.assertEqual(findings[0].code, "syntax-error")
        self.assertEqual(findings[0].severity, "error")

    def test_version_flag(self):
        with self.assertRaises(SystemExit) as ctx:
            run_cli(["--version"])
        self.assertEqual(ctx.exception.code, 0)


if __name__ == "__main__":
    unittest.main()
