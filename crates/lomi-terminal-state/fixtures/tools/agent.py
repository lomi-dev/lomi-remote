#!/usr/bin/python3 -I
"""Synthetic agent-CLI style session (Claude Code / Codex like TUI). Usage: agent.py <out>"""
import sys
o = []
w = lambda s: o.append(s.encode())
CSI = "\x1b["
w("\x1b[?2004h\x1b[?25l\x1b[?1004h\x1b[>1u\x1b]0;agent ✳ ready\x07")
w("\x1b[2J\x1b[H")
w("\x1b[38;2;217;119;87m╭" + "─" * 40 + "╮\x1b[0m\r\n")
w("\x1b[38;2;217;119;87m│\x1b[0m \x1b[1m✻ Welcome to Agent\x1b[0m" + " " * 21 + "\x1b[38;2;217;119;87m│\x1b[0m\r\n")
w("\x1b[38;2;217;119;87m╰" + "─" * 40 + "╯\x1b[0m\r\n\r\n")
w("\x1b[2m/help for help, \x1b]8;;https://example.com/docs\x1b\\docs\x1b]8;;\x1b\\\x1b[0m\r\n\r\n")
# input box pinned at the bottom with a scroll region above it
w("\x1b[1;36r")
w("\x1b[37;1H\x1b[38;5;240m" + "─" * 120 + "\x1b[0m")
w("\x1b[38;1H\x1b[38;5;75m>\x1b[0m \x1b[7m \x1b[0m")
w("\x1b[39;1H\x1b[2m? for shortcuts" + " " * 80 + "context: 12%\x1b[0m")
spin = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"
w("\x1b[8;1H")
w("\x1b[1m> explain this repo ✨ \U0001f680\x1b[0m\r\n\r\n")
for i in range(30):
    w("\x1b7\x1b[?2026h\x1b[38;1H\x1b[2K\x1b[38;5;75m>\x1b[0m \x1b[7m \x1b[0m\x1b[39;1H\x1b[2K\x1b[38;2;217;119;87m%s\x1b[0m Thinking… (%ds · ↓ %d tokens · esc to interrupt)\x1b[?2026l\x1b8" % (spin[i % 10], i // 3, 40 * i))
    if i % 4 == 0:
        w("\r\n\x1b[38;5;114m●\x1b[0m Reading \x1b[1msrc/main.rs\x1b[0m (✓ %d files) 你好 日本語 \U0001f9d1‍\U0001f4bb é ñ\r\n" % i)
        w("  \x1b[48;2;30;60;30m\x1b[38;2;120;220;120m+ added line %d\x1b[0m\x1b[K\r\n  \x1b[48;2;70;30;30m\x1b[38;2;230;120;120m- removed line %d\x1b[0m\x1b[K\r\n" % (i, i))
# overlay a menu with insert/delete lines then close it
w("\x1b[10;5H\x1b[4L\x1b[48;5;236m Menu: 1. Yes  2. No  3. Always \x1b[0m\x1b[4M")
w("\x1b[?2004h\x1b[200~pasted text\x1b[201~")
w("\x1b[39;1H\x1b[2K\x1b[38;2;120;220;120m✓\x1b[0m Done\x1b[?25h\x1b[6 q\x1b[?2004l\x1b[r\x1b[40;1H\r\n")
open(sys.argv[1], "wb").write(b"".join(o))
