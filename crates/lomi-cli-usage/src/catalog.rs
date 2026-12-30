//! Every agent CLI Lomi supports, in one table. Launching, process detection, updates, MCP
//! setup, titles, activity signals, usage and chat all read [`CATALOG`]; no feature keeps its
//! own list. A new CLI is one entry here (plus its name and mark in `lomi/src/cli-agents.ts`,
//! `lomi/src/cli-icons` and the wire id in `lomi-remote-protocol` `CliId`); a field without an
//! answer does not compile, and what a CLI cannot do is stated with its reason.
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "lowercase")]
pub enum TitleCli {
    Codex,
    Agy,
    Claude,
    Gemini,
    Copilot,
    Opencode,
    Openclaw,
    Hermes,
    Pi,
    Kilo,
    Qwen,
    Kiro,
    Vibe,
    Kimi,
    Grok,
    Dsh,
    Openhands,
    Cline,
    Goose,
    Aider,
    Codewhale,
    Continue,
    Reasonix,
    Crush,
    Codebuff,
}

pub struct Cli {
    pub cli: TitleCli,
    /// The id on the wire, in settings and in file names; equals the serde name.
    pub id: &'static str,
    pub name: &'static str,
    /// Commands on PATH, preferred first. Unique across the catalog.
    pub commands: &'static [&'static str],
    /// Subcommand that opens the interactive agent; most start it without one.
    pub argument: Option<&'static str>,
    /// What the user runs to sign in; Lomi never runs it.
    pub login: &'static str,
    pub process: Process,
    pub releases: Option<Releases>,
    /// The CLI's own updater, for installs no package manager owns.
    pub self_update: Option<&'static str>,
    /// Parts of the install path of the CLI's own installer.
    pub native_install: &'static [&'static str],
    /// Folder under the home directory its installer puts the command in, besides `~/.local/bin`.
    pub home_bin: Option<&'static str>,
    pub mcp: Mcp,
    pub signals: Signals,
    /// Lomi can turn notifications on in versions that do not report their state yet.
    pub notification_setup: bool,
    /// Lomi can turn on the session title in the terminal title.
    pub titles: bool,
    /// Lomi can read the account's remaining quota.
    pub usage: bool,
    pub chat: Chat,
}

/// How a running CLI is recognized besides the names in `commands`.
pub struct Process {
    /// Other file names of its native executable.
    pub executables: &'static [&'static str],
    /// Ends of the folders that hold only its executables, named by version.
    pub folders: &'static [&'static str],
    /// Path suffixes of its entry script under Node or Bun.
    pub scripts: &'static [&'static str],
    /// Modules run with `python -m`.
    pub modules: &'static [&'static str],
}

/// Where the latest version is published.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Releases {
    Npm(&'static str),
    Pypi(&'static str),
    /// `owner/repository` whose latest release tag is the version.
    Github(&'static str),
    /// The vendor's own feed, plain text or JSON with a `version`; `{platform}` becomes
    /// `darwin_arm64` and the like.
    Feed(&'static str),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum McpFormat {
    Json,
    /// JSON with comments; a trailing comma is an error.
    JsonComments,
    /// JSON with comments and trailing commas.
    Jsonc,
    Json5,
    /// One table per server.
    Toml,
    /// An array of tables with a `name`.
    TomlArray,
    Yaml,
}

/// The shape of one local server in the CLI's file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum McpEntry {
    /// `command` and `args`, with the transport kind the CLI needs, if any.
    Command(Option<&'static str>),
    /// One `command` array of the program and its arguments, with its `type`.
    Array(&'static str),
    /// `command` and `args` inside a `transport` object.
    Transport,
    /// A Goose extension: `cmd` and `args` plus `enabled`, `type` and `name`.
    Extension,
}

#[derive(Clone, Copy)]
pub enum Mcp {
    /// The CLI reads MCP servers from a user configuration file Lomi can edit.
    File {
        format: McpFormat,
        /// Path of the table, object or array that holds the servers.
        keys: &'static [&'static str],
        entry: McpEntry,
    },
    /// Lomi cannot register itself; the reason is shown to the user.
    Manual(&'static str),
}

/// How Lomi learns that the CLI works, waits for the user or has finished.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Signals {
    /// OSC 7501 program status, sent by the CLI without setup.
    Status,
    /// Its state is a mark in the terminal title.
    Title,
    /// OSC 9;4 progress: working or not, nothing more.
    Progress,
    /// The CLI reports nothing Lomi can read.
    None,
}

/// How the CLI runs behind a chat thread.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Chat {
    /// Claude Code's stream-json session.
    Claude,
    /// Codex's app-server.
    Codex,
    /// An Agent Client Protocol agent.
    Acp(Acp),
    /// Not available as a chat, with the reason.
    None(&'static str),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Acp {
    /// The agent's own executable, when it is not the CLI's command.
    pub program: Option<&'static str>,
    /// The agent speaks Pi's RPC mode; `lomi-chat` translates it and loads its approvals.
    pub pi_rpc: bool,
    /// Arguments that start the agent on stdio.
    pub args: &'static [&'static str],
    /// Options before `args` in a read-only thread, and in one that asks before changes:
    /// they outrank a looser mode in the CLI's own configuration.
    pub read_only_args: &'static [&'static str],
    pub edit_args: &'static [&'static str],
    /// Environment of threads below full access: makes the agent ask first.
    pub ask_env: Option<(&'static str, &'static str)>,
    pub read_only: Access,
    pub edit: Access,
    /// Mode ids for full access, best first; without one the agent keeps its own mode.
    pub full: &'static [&'static str],
}

/// What holds an agent to less than full access. Mode ids are listed best first.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    /// A mode in which the agent itself changes nothing.
    Mode(&'static [&'static str]),
    /// The agent asks before each change (in this mode, or always when none is listed);
    /// Lomi shows the request, and rejects it in a read-only thread.
    Asks(&'static [&'static str]),
    /// Nothing known; Lomi refuses the thread instead of pretending.
    Unlimited,
}

const NAMED: Process = Process {
    executables: &[],
    folders: &[],
    scripts: &[],
    modules: &[],
};

/// The common ACP agent; entries override what differs.
const ACP: Acp = Acp {
    program: None,
    pi_rpc: false,
    args: &["acp"],
    read_only_args: &[],
    edit_args: &[],
    ask_env: None,
    read_only: Access::Unlimited,
    edit: Access::Unlimited,
    full: &[],
};

/// What an OpenCode or Kilo agent may do unasked; everything else, MCP tools included, asks.
macro_rules! ask_rules {
    () => {
        r#""*":"ask","read":"allow","glob":"allow","grep":"allow","list":"allow","lsp":"allow","skill":"allow","question":"allow","todoread":"allow","todowrite":"allow","webfetch":"allow","websearch":"allow""#
    };
}
/// OpenCode and Kilo run every tool unasked unless their configuration says otherwise. The
/// rules are repeated for the agents Lomi uses, whose own rules would win over the common ones.
macro_rules! ask_permission {
    ($edit:literal, $read_only:literal) => {
        concat!(
            r#"{"permission":{"#,
            ask_rules!(),
            r#"},"agent":{""#,
            $edit,
            r#"":{"permission":{"#,
            ask_rules!(),
            r#"}},""#,
            $read_only,
            r#"":{"permission":{"#,
            ask_rules!(),
            r#","edit":"deny"}}}}"#
        )
    };
}

pub static CATALOG: [Cli; 25] = [
    Cli {
        cli: TitleCli::Claude,
        id: "claude",
        name: "Claude Code",
        commands: &["claude"],
        argument: None,
        login: "claude auth login",
        process: Process {
            executables: &["claude.exe"],
            folders: &["claude/versions"],
            scripts: &["@anthropic-ai/claude-code/cli.js"],
            ..NAMED
        },
        releases: Some(Releases::Npm("@anthropic-ai/claude-code")),
        self_update: Some("claude update"),
        native_install: &["/claude/versions/"],
        home_bin: None,
        mcp: Mcp::File {
            format: McpFormat::Json,
            keys: &["mcpServers"],
            entry: McpEntry::Command(Some("stdio")),
        },
        signals: Signals::Status,
        notification_setup: true,
        titles: true,
        usage: true,
        chat: Chat::Claude,
    },
    Cli {
        cli: TitleCli::Codex,
        id: "codex",
        name: "Codex",
        commands: &["codex"],
        argument: None,
        login: "codex login",
        process: Process {
            scripts: &["@openai/codex/bin/codex.js"],
            ..NAMED
        },
        releases: Some(Releases::Npm("@openai/codex")),
        self_update: Some("codex update"),
        native_install: &["/.codex/packages/"],
        home_bin: None,
        mcp: Mcp::File {
            format: McpFormat::Toml,
            keys: &["mcp_servers"],
            entry: McpEntry::Command(None),
        },
        signals: Signals::Status,
        notification_setup: true,
        titles: true,
        usage: true,
        chat: Chat::Codex,
    },
    Cli {
        cli: TitleCli::Gemini,
        id: "gemini",
        name: "Gemini CLI",
        commands: &["gemini"],
        argument: None,
        login: "gemini",
        process: Process {
            scripts: &[
                "@google/gemini-cli/dist/index.js",
                "@google/gemini-cli/bundle/gemini.js",
            ],
            ..NAMED
        },
        releases: Some(Releases::Npm("@google/gemini-cli")),
        self_update: None,
        native_install: &[],
        home_bin: None,
        mcp: Mcp::File {
            format: McpFormat::JsonComments,
            keys: &["mcpServers"],
            entry: McpEntry::Command(None),
        },
        signals: Signals::Title,
        notification_setup: false,
        titles: true,
        usage: false,
        chat: Chat::Acp(Acp {
            args: &["--acp"],
            read_only: Access::Mode(&["plan"]),
            edit: Access::Asks(&["default"]),
            full: &["yolo"],
            ..ACP
        }),
    },
    Cli {
        cli: TitleCli::Agy,
        id: "agy",
        name: "Antigravity CLI",
        commands: &["agy"],
        argument: None,
        login: "agy login",
        process: Process {
            executables: &["antigravity"],
            ..NAMED
        },
        releases: Some(Releases::Feed(
            "https://antigravity-cli-auto-updater-974169037036.us-central1.run.app/manifests/{platform}.json",
        )),
        self_update: Some("agy update"),
        native_install: &[],
        home_bin: None,
        mcp: Mcp::File {
            format: McpFormat::Json,
            keys: &["mcpServers"],
            entry: McpEntry::Command(None),
        },
        signals: Signals::Status,
        notification_setup: false,
        titles: true,
        usage: true,
        chat: Chat::Acp(Acp {
            read_only: Access::Mode(&["plan"]),
            edit: Access::Asks(&["default"]),
            full: &["yolo", "auto"],
            ..ACP
        }),
    },
    Cli {
        cli: TitleCli::Copilot,
        id: "copilot",
        name: "GitHub Copilot CLI",
        commands: &["copilot"],
        argument: None,
        login: "copilot login",
        process: Process {
            scripts: &["@github/copilot/index.js", "@github/copilot/npm-loader.js"],
            ..NAMED
        },
        releases: Some(Releases::Npm("@github/copilot")),
        self_update: Some("copilot update"),
        native_install: &[],
        home_bin: None,
        mcp: Mcp::File {
            format: McpFormat::Jsonc,
            keys: &["mcpServers"],
            entry: McpEntry::Command(Some("local")),
        },
        signals: Signals::Status,
        notification_setup: false,
        titles: false,
        usage: false,
        chat: Chat::Acp(Acp {
            args: &["--acp"],
            read_only: Access::Mode(&[
                "https://agentclientprotocol.com/protocol/session-modes#plan",
            ]),
            edit: Access::Asks(&["https://agentclientprotocol.com/protocol/session-modes#agent"]),
            full: &["https://agentclientprotocol.com/protocol/session-modes#autopilot"],
            ..ACP
        }),
    },
    Cli {
        cli: TitleCli::Opencode,
        id: "opencode",
        name: "OpenCode",
        commands: &["opencode"],
        argument: None,
        login: "opencode auth login",
        process: Process {
            executables: &["opencode.exe"],
            scripts: &["opencode-ai/bin/opencode", "opencode/bin/opencode"],
            ..NAMED
        },
        releases: Some(Releases::Npm("@opencode/cli")),
        self_update: Some("opencode upgrade"),
        native_install: &["/.opencode/bin/"],
        home_bin: Some(".opencode/bin"),
        mcp: Mcp::File {
            format: McpFormat::Jsonc,
            keys: &["mcp", "servers"],
            entry: McpEntry::Array("local"),
        },
        signals: Signals::Status,
        notification_setup: false,
        titles: false,
        usage: false,
        chat: Chat::Acp(Acp {
            ask_env: Some(("OPENCODE_CONFIG_CONTENT", ask_permission!("build", "plan"))),
            // Its plan mode still runs commands; the rules above make it ask.
            read_only: Access::Asks(&["plan"]),
            edit: Access::Asks(&["build"]),
            full: &["build"],
            ..ACP
        }),
    },
    Cli {
        cli: TitleCli::Kilo,
        id: "kilo",
        name: "Kilo Code CLI",
        commands: &["kilo", "kilocode"],
        argument: None,
        login: "kilo auth login",
        process: Process {
            scripts: &["@kilocode/cli/bin/kilo"],
            ..NAMED
        },
        releases: Some(Releases::Npm("@kilocode/cli")),
        self_update: Some("kilo upgrade"),
        native_install: &["/.kilo/bin/"],
        home_bin: Some(".kilo/bin"),
        mcp: Mcp::File {
            format: McpFormat::Jsonc,
            keys: &["mcp"],
            entry: McpEntry::Array("local"),
        },
        signals: Signals::None,
        notification_setup: false,
        titles: false,
        usage: false,
        chat: Chat::Acp(Acp {
            ask_env: Some(("KILO_CONFIG_CONTENT", ask_permission!("code", "ask"))),
            read_only: Access::Mode(&["ask"]),
            edit: Access::Asks(&["code"]),
            full: &["code"],
            ..ACP
        }),
    },
    Cli {
        cli: TitleCli::Qwen,
        id: "qwen",
        name: "Qwen Code",
        commands: &["qwen"],
        argument: None,
        login: "qwen",
        process: Process {
            scripts: &[
                "@qwen-code/qwen-code/dist/index.js",
                "@qwen-code/qwen-code/cli-entry.js",
                "qwen-code/lib/cli.js",
                "qwen-code/lib/cli-entry.js",
            ],
            ..NAMED
        },
        releases: Some(Releases::Npm("@qwen-code/qwen-code")),
        self_update: Some("qwen update"),
        native_install: &["/.local/lib/qwen-code/"],
        home_bin: None,
        mcp: Mcp::File {
            format: McpFormat::JsonComments,
            keys: &["mcpServers"],
            entry: McpEntry::Command(None),
        },
        signals: Signals::Status,
        notification_setup: false,
        titles: true,
        usage: false,
        chat: Chat::Acp(Acp {
            args: &["--acp"],
            read_only: Access::Mode(&["plan"]),
            edit: Access::Asks(&["default"]),
            full: &["yolo"],
            ..ACP
        }),
    },
    Cli {
        cli: TitleCli::Kimi,
        id: "kimi",
        name: "Kimi Code CLI",
        commands: &["kimi"],
        argument: None,
        login: "kimi login",
        process: Process {
            executables: &["kimi-code"],
            modules: &["kimi_cli", "kimi_code"],
            ..NAMED
        },
        releases: Some(Releases::Npm("@moonshot-ai/kimi-code")),
        self_update: Some("kimi upgrade"),
        native_install: &["/.kimi-code/"],
        home_bin: Some(".kimi-code/bin"),
        mcp: Mcp::File {
            format: McpFormat::Json,
            keys: &["mcpServers"],
            entry: McpEntry::Command(None),
        },
        signals: Signals::None,
        notification_setup: false,
        titles: false,
        usage: true,
        chat: Chat::Acp(Acp {
            read_only: Access::Mode(&["plan"]),
            edit: Access::Asks(&["default"]),
            full: &["yolo", "auto"],
            ..ACP
        }),
    },
    // Its ACP sessions list no modes and start in ask mode (15-agent-mode.md in its user guide).
    Cli {
        cli: TitleCli::Grok,
        id: "grok",
        name: "Grok Build",
        commands: &["grok"],
        argument: None,
        login: "grok login",
        process: Process {
            executables: &["agent-host"],
            folders: &[".grok/downloads"],
            scripts: &["@xai-official/grok/bin/grok"],
            ..NAMED
        },
        releases: Some(Releases::Feed("https://x.ai/cli/unified/latest")),
        self_update: Some("grok update"),
        native_install: &["/.grok/downloads/"],
        home_bin: Some(".grok/bin"),
        mcp: Mcp::File {
            format: McpFormat::Toml,
            keys: &["mcp_servers"],
            entry: McpEntry::Command(None),
        },
        signals: Signals::Status,
        notification_setup: false,
        titles: false,
        usage: false,
        chat: Chat::Acp(Acp {
            args: &["agent", "stdio"],
            // Its config.toml may approve everything, and it turns `bypassPermissions` in
            // Claude Code's settings into an allow rule for every tool.
            // shortcut: a thread that asks still follows the user's allow rules, because only
            // deny rules win over them; use an ask option once Grok has one.
            read_only_args: &[
                "--permission-mode",
                "default",
                "--deny",
                "Edit",
                "--deny",
                "Bash",
                "--deny",
                "MCPTool",
            ],
            edit_args: &["--permission-mode", "default"],
            read_only: Access::Asks(&[]),
            edit: Access::Asks(&[]),
            ..ACP
        }),
    },
    Cli {
        cli: TitleCli::Pi,
        id: "pi",
        name: "Pi Coding Agent",
        commands: &["pi"],
        argument: None,
        login: "pi",
        process: Process {
            scripts: &[
                "@mariozechner/pi-coding-agent/dist/cli.js",
                "@earendil-works/pi-coding-agent/dist/bundle/cli.js",
            ],
            ..NAMED
        },
        releases: Some(Releases::Npm("@earendil-works/pi-coding-agent")),
        self_update: Some("pi update"),
        native_install: &["/.pi/agent/"],
        home_bin: Some(".pi/agent/bin"),
        mcp: Mcp::File {
            format: McpFormat::Json,
            keys: &["mcpServers"],
            entry: McpEntry::Command(None),
        },
        signals: Signals::Status,
        notification_setup: false,
        titles: false,
        usage: false,
        chat: Chat::Acp(Acp {
            pi_rpc: true,
            args: &["--mode", "rpc"],
            // Adds only: a session keeps its tools, so one that lost its shell and editor
            // here would miss them after a change to more access.
            read_only_args: &["--tools", "+grep,+find,+ls"],
            read_only: Access::Asks(&[]),
            edit: Access::Asks(&[]),
            ..ACP
        }),
    },
    Cli {
        cli: TitleCli::Vibe,
        id: "vibe",
        name: "Mistral Vibe",
        commands: &["vibe"],
        argument: None,
        login: "vibe",
        process: Process {
            executables: &["vibe-rs"],
            ..NAMED
        },
        releases: Some(Releases::Pypi("mistral-vibe")),
        self_update: None,
        native_install: &[],
        home_bin: None,
        mcp: Mcp::File {
            format: McpFormat::TomlArray,
            keys: &["mcp_servers"],
            entry: McpEntry::Command(Some("stdio")),
        },
        signals: Signals::Status,
        notification_setup: false,
        titles: false,
        usage: false,
        chat: Chat::Acp(Acp {
            program: Some("vibe-acp"),
            args: &[],
            read_only: Access::Asks(&["ask"]),
            edit: Access::Asks(&["ask"]),
            full: &["auto-approve"],
            ..ACP
        }),
    },
    Cli {
        cli: TitleCli::Kiro,
        id: "kiro",
        name: "Kiro CLI",
        commands: &["kiro-cli"],
        argument: Some("chat"),
        login: "kiro-cli login",
        process: NAMED,
        releases: Some(Releases::Feed(
            "https://prod.download.cli.kiro.dev/stable/latest/manifest.json",
        )),
        self_update: Some("kiro-cli update"),
        native_install: &[],
        home_bin: None,
        mcp: Mcp::File {
            format: McpFormat::Json,
            keys: &["mcpServers"],
            entry: McpEntry::Command(None),
        },
        signals: Signals::None,
        notification_setup: false,
        titles: false,
        usage: false,
        chat: Chat::Acp(ACP),
    },
    Cli {
        cli: TitleCli::Hermes,
        id: "hermes",
        name: "Hermes Agent",
        commands: &["hermes"],
        argument: None,
        login: "hermes setup",
        process: Process {
            modules: &["hermes_cli", "hermes_cli.main"],
            ..NAMED
        },
        releases: Some(Releases::Github("NousResearch/hermes-agent")),
        self_update: Some("hermes update"),
        native_install: &["/.hermes/hermes-agent/"],
        home_bin: None,
        mcp: Mcp::File {
            format: McpFormat::Yaml,
            keys: &["mcp_servers"],
            entry: McpEntry::Command(None),
        },
        signals: Signals::Status,
        notification_setup: false,
        titles: false,
        usage: false,
        chat: Chat::Acp(Acp {
            read_only: Access::Asks(&["default"]),
            edit: Access::Asks(&["default"]),
            full: &["dont_ask"],
            ..ACP
        }),
    },
    Cli {
        cli: TitleCli::Openclaw,
        id: "openclaw",
        name: "OpenClaw",
        commands: &["openclaw"],
        argument: Some("tui"),
        login: "openclaw configure",
        process: Process {
            scripts: &["openclaw/openclaw.mjs"],
            ..NAMED
        },
        releases: Some(Releases::Npm("openclaw")),
        self_update: Some("openclaw update"),
        native_install: &[],
        home_bin: None,
        mcp: Mcp::File {
            format: McpFormat::Json5,
            keys: &["mcp", "servers"],
            entry: McpEntry::Command(None),
        },
        signals: Signals::None,
        notification_setup: false,
        titles: false,
        usage: false,
        chat: Chat::None("OpenClaw only bridges chats to its own running Gateway."),
    },
    // It has no terminal interface: `web` serves one for the browser.
    Cli {
        cli: TitleCli::Dsh,
        id: "dsh",
        name: "DeepSeek Harness",
        commands: &["dsh"],
        argument: Some("web"),
        login: "dsh web",
        process: Process {
            scripts: &["@deepseek-ai/dsh/lib/bin.js"],
            ..NAMED
        },
        releases: Some(Releases::Npm("@deepseek-ai/dsh")),
        self_update: None,
        native_install: &[],
        home_bin: None,
        mcp: Mcp::Manual(
            "DeepSeek Harness loads MCP servers as plugins. Add Lomi to ~/.dsh/cordis.patch.yml.",
        ),
        signals: Signals::None,
        notification_setup: false,
        titles: false,
        usage: false,
        chat: Chat::Acp(ACP),
    },
    Cli {
        cli: TitleCli::Openhands,
        id: "openhands",
        name: "OpenHands",
        commands: &["openhands"],
        argument: None,
        login: "openhands login",
        process: NAMED,
        releases: Some(Releases::Pypi("openhands")),
        self_update: None,
        native_install: &[],
        home_bin: None,
        mcp: Mcp::File {
            format: McpFormat::Json,
            keys: &["mcpServers"],
            entry: McpEntry::Command(None),
        },
        signals: Signals::None,
        notification_setup: false,
        titles: false,
        usage: false,
        chat: Chat::Acp(Acp {
            read_only: Access::Asks(&["always-ask"]),
            edit: Access::Asks(&["always-ask"]),
            full: &["always-approve"],
            ..ACP
        }),
    },
    Cli {
        cli: TitleCli::Cline,
        id: "cline",
        name: "Cline",
        commands: &["cline"],
        argument: None,
        login: "cline auth",
        process: Process {
            executables: &[".cline"],
            scripts: &["cline/bin/cline"],
            ..NAMED
        },
        releases: Some(Releases::Npm("cline")),
        self_update: Some("cline --update"),
        native_install: &[],
        home_bin: None,
        mcp: Mcp::File {
            format: McpFormat::Json,
            keys: &["mcpServers"],
            entry: McpEntry::Transport,
        },
        signals: Signals::None,
        notification_setup: false,
        titles: false,
        usage: false,
        chat: Chat::Acp(Acp {
            args: &["--acp"],
            read_only: Access::Mode(&["plan"]),
            edit: Access::Asks(&["act"]),
            full: &["act"],
            ..ACP
        }),
    },
    Cli {
        cli: TitleCli::Goose,
        id: "goose",
        name: "Goose",
        commands: &["goose"],
        argument: None,
        login: "goose configure",
        process: NAMED,
        releases: Some(Releases::Github("aaif-goose/goose")),
        self_update: Some("goose update"),
        native_install: &[],
        home_bin: None,
        mcp: Mcp::File {
            format: McpFormat::Yaml,
            keys: &["extensions"],
            entry: McpEntry::Extension,
        },
        signals: Signals::Status,
        notification_setup: false,
        titles: false,
        usage: false,
        chat: Chat::Acp(Acp {
            // `approve` asks before reading too and never says which tool only reads.
            read_only: Access::Unlimited,
            edit: Access::Asks(&["approve"]),
            full: &["auto"],
            ..ACP
        }),
    },
    Cli {
        cli: TitleCli::Aider,
        id: "aider",
        name: "Aider",
        commands: &["aider"],
        argument: None,
        login: "aider",
        process: Process {
            modules: &["aider"],
            ..NAMED
        },
        releases: Some(Releases::Pypi("aider-chat")),
        self_update: Some("aider --upgrade"),
        native_install: &[],
        home_bin: None,
        mcp: Mcp::Manual("Aider does not support MCP servers."),
        signals: Signals::None,
        notification_setup: false,
        titles: false,
        usage: false,
        chat: Chat::None("Aider has no protocol other programs can chat over."),
    },
    Cli {
        cli: TitleCli::Codewhale,
        id: "codewhale",
        name: "CodeWhale",
        commands: &["codewhale", "codew"],
        argument: None,
        login: "codewhale auth",
        process: Process {
            scripts: &["codewhale/bin/codewhale.js"],
            ..NAMED
        },
        releases: Some(Releases::Npm("codewhale")),
        self_update: Some("codewhale update"),
        native_install: &[],
        home_bin: None,
        mcp: Mcp::File {
            format: McpFormat::Json,
            keys: &["servers"],
            entry: McpEntry::Command(None),
        },
        signals: Signals::Progress,
        notification_setup: false,
        titles: false,
        usage: false,
        chat: Chat::Acp(Acp {
            args: &["serve", "--acp"],
            read_only: Access::Mode(&["plan"]),
            edit: Access::Asks(&["agent"]),
            full: &["agent"],
            ..ACP
        }),
    },
    Cli {
        cli: TitleCli::Continue,
        id: "continue",
        name: "Continue",
        commands: &["cn"],
        argument: None,
        login: "cn login",
        process: Process {
            scripts: &["@continuedev/cli/dist/cn.js"],
            ..NAMED
        },
        releases: Some(Releases::Npm("@continuedev/cli")),
        self_update: None,
        native_install: &[],
        home_bin: None,
        mcp: Mcp::Manual("Add Lomi to the mcpServers list in ~/.continue/config.yaml."),
        signals: Signals::None,
        notification_setup: false,
        titles: false,
        usage: false,
        chat: Chat::None("Continue has no protocol other programs can chat over."),
    },
    Cli {
        cli: TitleCli::Reasonix,
        id: "reasonix",
        name: "Reasonix",
        commands: &["reasonix"],
        argument: None,
        login: "reasonix",
        process: Process {
            scripts: &["reasonix/bin/reasonix.js"],
            ..NAMED
        },
        releases: Some(Releases::Npm("reasonix")),
        self_update: Some("reasonix upgrade"),
        native_install: &[],
        home_bin: None,
        mcp: Mcp::File {
            format: McpFormat::TomlArray,
            keys: &["plugins"],
            entry: McpEntry::Command(None),
        },
        signals: Signals::Status,
        notification_setup: false,
        titles: false,
        usage: false,
        chat: Chat::Acp(Acp {
            read_only: Access::Mode(&["plan"]),
            edit: Access::Asks(&["normal"]),
            full: &["normal"],
            ..ACP
        }),
    },
    Cli {
        cli: TitleCli::Crush,
        id: "crush",
        name: "Crush",
        commands: &["crush"],
        argument: None,
        login: "crush",
        process: Process {
            scripts: &["@charmland/crush/run-crush.js"],
            ..NAMED
        },
        releases: Some(Releases::Npm("@charmland/crush")),
        self_update: None,
        native_install: &[],
        home_bin: None,
        mcp: Mcp::File {
            format: McpFormat::Json,
            keys: &["mcp"],
            entry: McpEntry::Command(Some("stdio")),
        },
        signals: Signals::Status,
        notification_setup: false,
        titles: false,
        usage: false,
        chat: Chat::Acp(Acp {
            read_only: Access::Asks(&["normal"]),
            edit: Access::Asks(&["normal"]),
            full: &["yolo"],
            ..ACP
        }),
    },
    Cli {
        cli: TitleCli::Codebuff,
        id: "codebuff",
        name: "Codebuff",
        commands: &["codebuff"],
        argument: None,
        login: "codebuff login",
        process: Process {
            scripts: &["codebuff/index.js"],
            ..NAMED
        },
        releases: Some(Releases::Npm("codebuff")),
        self_update: None,
        native_install: &[],
        home_bin: None,
        mcp: Mcp::Manual("Codebuff has shut down."),
        signals: Signals::None,
        notification_setup: false,
        titles: false,
        usage: false,
        chat: Chat::None("Codebuff has shut down."),
    },
];

impl TitleCli {
    pub fn spec(self) -> &'static Cli {
        // Tests hold that every id has its entry.
        CATALOG
            .iter()
            .find(|entry| entry.cli == self)
            .expect("every CLI is in the catalog")
    }

    pub fn id(self) -> &'static str {
        self.spec().id
    }

    pub fn name(self) -> &'static str {
        self.spec().name
    }

    pub fn from_id(id: &str) -> Option<Self> {
        CATALOG
            .iter()
            .find(|entry| entry.id == id)
            .map(|entry| entry.cli)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn every_cli_has_one_entry_and_its_own_names() {
        let ids: HashSet<_> = CATALOG.iter().map(|entry| entry.id).collect();
        assert_eq!(ids.len(), CATALOG.len());
        let commands: Vec<_> = CATALOG.iter().flat_map(|entry| entry.commands).collect();
        assert_eq!(
            commands.iter().collect::<HashSet<_>>().len(),
            commands.len()
        );
        for entry in &CATALOG {
            assert!(!entry.commands.is_empty(), "{}", entry.id);
            // The id is the serde name: other crates and clients match on it.
            assert_eq!(
                serde_json::to_value(entry.cli).unwrap(),
                serde_json::json!(entry.id)
            );
            assert_eq!(TitleCli::from_id(entry.id), Some(entry.cli));
            assert_eq!(entry.cli.spec().id, entry.id);
        }
        // `Codebuff` is the last variant: a new one without an entry fails here.
        assert_eq!(TitleCli::Codebuff as usize + 1, CATALOG.len());
    }
}
