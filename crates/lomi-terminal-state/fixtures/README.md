# Terminal screen-compatibility fixtures (P4.1)

Raw PTY output at 120x40, replayed by `src/compat.rs`.

| File | Origin | Content |
|---|---|---|
| `vim.bin` | real (macOS /usr/bin/vim 9) | open, `cc`, `O`, page down/up, `/lazy`, `:set number`, CJK + combining insert, `:q!` |
| `less.bin` | real (/usr/bin/less) | page, back, search `/fox`, `n`, `G`, `q` |
| `top.bin` | real (/usr/bin/top, interactive) | a few refreshes, `q` |
| `tmux.bin` | real (Homebrew tmux 3.x) | vertical and horizontal split, new window, window switch, status line, exit |
| `agent.bin` | synthetic (`tools/agent.py`) | Claude Code / Codex style TUI: scroll region with pinned input box, spinner, truecolor diff lines, emoji and CJK, ZWJ and combining marks, OSC 8 link, insert/delete lines, DEC 2026 synchronized updates, bracketed paste, cursor save/restore |

Real recordings come from `tools/record.py <vim|less|top|tmux> out.bin`: a temp HOME, `-u NONE`,
a neutral `$ ` prompt and a fixed tmux config. The recorder replaces the host name and user
name with filler letters of the same length. `top` lists only system process names.
