#!/usr/bin/env python3
"""Answer the operator's hidden password prompts on a machine with no keyboard.

usage: operator-tty.py <command> [args...]

The lab reads the operator's password from /dev/tty and never stores it. That
is right for a person and impossible on GitHub Actions, where nobody can type.
This helper runs <command> inside a pseudo-terminal and answers each
"(hidden): " prompt with one random password. The password lives in the memory
of this process only: it is not printed, saved or passed as an argument, and it
is gone when the command ends.

Do not use it on your own machine. There, you type the password yourself.
"""
import os
import pty
import re
import secrets
import select
import sys
import termios
import time

LIMIT = 600  # seconds without any progress before giving up

if len(sys.argv) < 2:
    sys.exit("usage: operator-tty.py <command> [args...]")

password = secrets.token_urlsafe(24).encode()
prompt = re.compile(rb"\(hidden\): ")

pid, fd = pty.fork()
if pid == 0:
    os.execvp(sys.argv[1], sys.argv[1:])


def echo_is_off():
    """True once the script really reads: `read -s` switches the echo off."""
    return not termios.tcgetattr(fd)[3] & termios.ECHO


recent = b""      # the end of the output, in case a prompt arrives in two pieces
unanswered = 0
progress = time.monotonic()

while True:
    try:
        ready, _, _ = select.select([fd], [], [], 0.05 if unanswered else 5)
        if ready:
            data = os.read(fd, 65536)
            if not data:
                break
            os.write(1, data.replace(b"\r\n", b"\n"))
            progress = time.monotonic()
            recent += data
            prompts = len(prompt.findall(recent))
            unanswered += prompts
            recent = b"" if prompts else recent[-40:]
        # Answering while the echo is still on would print the password.
        if unanswered and echo_is_off():
            os.write(fd, password + b"\n")
            unanswered -= 1
            progress = time.monotonic()
    except (OSError, termios.error):  # the command ended and closed the terminal
        break
    if time.monotonic() - progress > LIMIT:
        sys.exit(f"operator-tty: no progress for {LIMIT} seconds")

_, status = os.waitpid(pid, 0)
sys.exit(os.waitstatus_to_exitcode(status))
