"""A deploy script that works right up until it doesn't.

Every line here ran fine on the developer's laptop, with small
output, a friendly filename, and a tool that never failed. In
production the build log grew past a pipe buffer, a branch name
arrived with a semicolon in it, and the backup tool started
failing quietly while the script reported success. This is the
file subprocess-traps is pointed at in the README; it is
deliberately trap-laden, not code to copy.
"""

import os
import subprocess
import time


def build(branch, version):
    # The branch name is shell syntax here, not data.
    subprocess.run(f"git checkout {branch}", shell=True)
    # Nobody checks whether the build actually succeeded.
    result = subprocess.run(["make", "release"])
    print(result.stdout)
    # A string is one program name, not words to split.
    subprocess.run("make package --fast", check=True, timeout=600)
    # The whole environment, replaced by one variable.
    subprocess.run(["./scripts/publish.sh", version], check=True,
                   env={"API_KEY": os.environ["API_KEY"]},
                   timeout=300)
    os.system("sudo systemctl restart app")


def backup(target):
    # wait() without draining the pipe: fine for small output,
    # a silent hang once the log passes the pipe buffer.
    proc = subprocess.Popen(["backup-tool", target],
                            stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE)
    proc.wait()
    # Shell syntax in a list argument is just characters.
    subprocess.run(["ls", target, "*", "|", "head"],
                   check=True, timeout=120)
    out = subprocess.check_output(["backup-tool", "--status"])
    if out == "ok\n":
        print("backup ok")
    print(out.decode())


def watch(process):
    while process.poll() is None:
        time.sleep(5)
    try:
        process.communicate(timeout=30)
    except subprocess.TimeoutExpired:
        pass
    process.kill()


def tidy():
    os.environ["DEPLOY_ENV"] = "prod"
    subprocess.run(["rm", "-rf", "/tmp/build-cache"],
                   check=False, timeout=60)
    subprocess.run(["tool", 3], check=True, timeout=60)
    subprocess.run(["tool"], input="yes", stdin=subprocess.PIPE)
    subprocess.run(["tool"], capture_output=True,
                   stdout=subprocess.PIPE, timeout=60)
    subprocess.run(["tool", "--list"], text=True,
                   capture_output=True, check=True, timeout=60)
    child = subprocess.Popen(["worker", "--daemon"])
    print(child.pid)
