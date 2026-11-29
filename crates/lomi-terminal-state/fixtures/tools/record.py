#!/usr/bin/python3 -I
"""Records real tools in a PTY at 120x40 with a temp HOME. Usage: record.py <name> <out>"""
import os, pty, sys, time, select, fcntl, termios, struct, tempfile

ROWS, COLS = 40, 120
home = tempfile.mkdtemp(prefix="lomi-rec-")
os.makedirs(home + "/work")
with open(home + "/work/notes.txt", "w") as f:
    f.write("".join(f"line {i:03}: the quick brown fox jumps over the lazy dog\n" for i in range(1, 121)))
with open(home + "/tmux.conf", "w") as f:
    f.write('set -g status-left "[#S] "\nset -g status-right " demo "\nset -g default-shell /bin/sh\n')
ESC, CTRL_B = b"\x1b", b"\x02"
SCRIPTS = {
    "vim": (["/usr/bin/vim", "-u", "NONE", "-i", "NONE", "-N", "work/notes.txt"],
        [(.5, b"3G"), (.2, b"ccedited line\x1b"), (.2, b"Onew first line\x1b"), (.2, b"\x06"), (.3, b"\x06"),
         (.3, b"\x02"), (.3, b"/lazy\r"), (.3, b"n"), (.3, b":set number\r"), (.3, b"Gi\xe4\xbd\xa0\xe5\xa5\xbd e\xcc\x81\x1b"),
         (.3, b":q!\r")]),
    "less": (["/usr/bin/less", "work/notes.txt"],
        [(.5, b" "), (.3, b" "), (.3, b"b"), (.3, b"/fox\r"), (.3, b"n"), (.3, b"n"), (.3, b"G"), (.3, b"q")]),
    "top": (["/usr/bin/top", "-s", "1", "-n", "12"],
        [(3.5, b"q")]),
    "tmux": (["/opt/homebrew/bin/tmux", "-L", "lomicompat", "-f", home + "/tmux.conf", "new-session", "-s", "demo", "/bin/sh"],
        [(.8, b"PS1='$ '; echo one\r"), (.3, CTRL_B + b"%"), (.5, b"PS1='$ '; echo two\r"), (.3, CTRL_B + b'"'),
         (.5, b"ls work\r"), (.3, CTRL_B + b"c"), (.5, b"PS1='$ '; echo win2\r"), (.3, CTRL_B + b"n"), (.4, CTRL_B + b"p"),
         (.3, CTRL_B + b"o"), (.3, b"exit\r"), (.3, b"exit\r"), (.3, b"exit\r"), (.3, b"exit\r")]),
}
name, out = sys.argv[1], sys.argv[2]
argv, keys = SCRIPTS[name]
env = {"HOME": home, "TERM": "xterm-256color", "LANG": "en_US.UTF-8", "PATH": "/usr/bin:/bin", "SHELL": "/bin/sh",
       "PS1": "$ ", "TMUX_TMPDIR": home, "COLUMNS": str(COLS), "LINES": str(ROWS)}
pid, fd = pty.fork()
if pid == 0:
    os.chdir(home); os.execve(argv[0], argv, env)
fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", ROWS, COLS, 0, 0))
data = b""
def pump(t):
    global data
    end = time.time() + t
    while time.time() < end:
        r, _, _ = select.select([fd], [], [], .05)
        if r:
            try: b = os.read(fd, 65536)
            except OSError: return False
            if not b: return False
            data += b
    return True
alive = True
for delay, k in keys:
    if not pump(delay): alive = False; break
    try: os.write(fd, k)
    except OSError: break
pump(1.0)
try: os.kill(pid, 9)
except OSError: pass
# Hostname first (it contains the user name), then the user name; same lengths keep the layout.
for secret, fill in ((os.uname().nodename.split(".")[0], b"h"), (os.environ.get("USER", ""), b"u")):
    if secret: data = data.replace(secret.encode(), fill * len(secret))
open(out, "wb").write(data)
print(name, len(data))
