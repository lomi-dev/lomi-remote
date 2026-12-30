//! Pi speaks its own RPC mode (`pi --mode rpc`: JSON lines over stdio) instead of the Agent
//! Client Protocol. [`translate`] sits between an [`crate::acp::AcpSession`] and the process
//! and turns one into the other, so the rest of Lomi sees an ordinary ACP agent.
//! Pi has no approvals of its own: `pi-guard.ts`, an extension Lomi loads, asks for them.
use crate::{cli::str_at, session::line, settings::Permissions};
use serde_json::{Value, json};
use std::path::Path;
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender};

/// Pi repeats images and, at the end of a run, all of its messages in one line.
pub const LINE_CAP: usize = 64 * 1024 * 1024;
const GUARD: &str = include_str!("pi-guard.ts");
/// The command the guard registers.
const GUARD_COMMAND: &str = "lomi-guard";

/// Arguments that depend on the chat: the guard below full access and the session.
/// Without `session` Pi keeps none.
pub fn args(root: &Path, permissions: Permissions, session: Option<&str>) -> Vec<String> {
    let mut args = Vec::new();
    if permissions != Permissions::Full {
        let guard = root.join("pi-guard.ts");
        // Pi refuses to start without the file, and `Pi::open` checks that it was loaded.
        let _ = std::fs::write(&guard, GUARD);
        args.extend(["-e".into(), guard.to_string_lossy().into_owned()]);
    }
    match session {
        Some(id) => args.extend(["--session-id".into(), id.into()]),
        None => args.push("--no-session".into()),
    }
    args
}

/// Runs until the engine or the process closes its side. `guarded` chats fail to start
/// when the guard is missing.
pub async fn translate(
    mut engine: UnboundedReceiver<String>,
    lines: UnboundedReceiver<String>,
    to_engine: UnboundedSender<String>,
    to_pi: UnboundedSender<String>,
    guarded: bool,
) {
    let mut pi = Pi {
        lines,
        to_engine,
        to_pi,
        guarded,
        asked: 0,
        models: json!([]),
        turn: None,
    };
    loop {
        tokio::select! {
            l = engine.recv() => match l {
                Some(l) => pi.on_engine(serde_json::from_str(&l).unwrap_or_default()).await,
                None => return,
            },
            l = pi.lines.recv() => match l {
                Some(l) => pi.on_pi(&serde_json::from_str(&l).unwrap_or_default()),
                None => return,
            },
        }
    }
}

/// The running `session/prompt`.
struct Turn {
    /// The engine's request id.
    id: Value,
    /// Id of Pi's `prompt` command.
    prompt: String,
    usage: [u64; 3],
    /// Of the last answer: earlier ones may have failed and been retried.
    stop: String,
    error: Option<String>,
    /// What an extension reported, shown when its command was the whole turn.
    note: Option<String>,
}

struct Pi {
    lines: UnboundedReceiver<String>,
    to_engine: UnboundedSender<String>,
    to_pi: UnboundedSender<String>,
    guarded: bool,
    asked: u64,
    /// Values and names of the `model` option.
    models: Value,
    turn: Option<Turn>,
}

type Failure = (i64, String);

impl Pi {
    fn send(&self, message: Value) {
        let _ = self.to_engine.send(line(message));
    }

    fn update(&self, update: Value) {
        self.send(
            json!({"jsonrpc": "2.0", "method": "session/update", "params": {"update": update}}),
        );
    }

    fn command(&mut self, mut command: Value) -> String {
        self.asked += 1;
        let id = format!("lomi-{}", self.asked);
        command["id"] = json!(id);
        let _ = self.to_pi.send(line(command));
        id
    }

    /// Sends a command and waits for its data; events in between are handled as usual.
    async fn ask(&mut self, command: Value) -> Result<Value, Failure> {
        let id = self.command(command);
        while let Some(l) = self.lines.recv().await {
            let v: Value = serde_json::from_str(&l).unwrap_or_default();
            if v["type"] != "response" || v["id"] != id {
                self.on_pi(&v);
            } else if v["success"] == true {
                return Ok(v["data"].clone());
            } else {
                let error = v["error"].as_str().unwrap_or("Pi refused the request.");
                return Err((-32603, error.into()));
            }
        }
        Err((-32603, "Pi exited.".into()))
    }

    async fn on_engine(&mut self, v: Value) {
        let (id, p) = (&v["id"], &v["params"]);
        let answer = match v["method"].as_str() {
            Some("initialize") => Ok(json!({"protocolVersion": 1, "agentCapabilities": {
                "promptCapabilities": {"image": true},
                "sessionCapabilities": {"resume": {}},
            }})),
            Some("session/new") => self.open(None).await,
            Some("session/resume") => self.open(p["sessionId"].as_str()).await,
            Some("session/set_config_option") => self.set(&p["configId"], &p["value"]).await,
            Some("session/prompt") => return self.prompt(id.clone(), &p["prompt"]),
            Some("session/cancel") => {
                self.command(json!({"type": "abort"}));
                return;
            }
            Some(_) => Err((-32601, "Not supported by Pi.".into())),
            // The answer to an approval; its option ids are the guard's own answers.
            None => {
                let mut answer = json!({"type": "extension_ui_response", "id": id});
                match str_at(&v, &["result", "outcome", "optionId"]) {
                    Some(option) => answer["value"] = json!(option),
                    None => answer["cancelled"] = json!(true),
                }
                let _ = self.to_pi.send(line(answer));
                return;
            }
        };
        self.send(match answer {
            Ok(result) => json!({"jsonrpc": "2.0", "id": id, "result": result}),
            Err((code, message)) => {
                json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message}})
            }
        });
    }

    /// The process already has its session (see [`args`]); this reports it.
    async fn open(&mut self, wanted: Option<&str>) -> Result<Value, Failure> {
        let state = self.ask(json!({"type": "get_state"})).await?;
        // Pi starts an empty session when it does not find the one asked for.
        if wanted.is_some_and(|id| state["sessionId"] != id || state["messageCount"] == 0) {
            return Err((-32002, "Pi no longer has this conversation.".into()));
        }
        let commands = self.ask(json!({"type": "get_commands"})).await?;
        let commands = commands["commands"].as_array().cloned().unwrap_or_default();
        if self.guarded && !commands.iter().any(|c| c["name"] == GUARD_COMMAND) {
            return Err((
                -32603,
                "Pi did not load Lomi's approvals, so this chat was not started.".into(),
            ));
        }
        // Pi's own ones (`/mcp`, `/llama`) only open dialogs of its terminal interface.
        let offered: Vec<_> = commands
            .into_iter()
            .filter(|c| c["name"] != GUARD_COMMAND && c["sourceInfo"]["source"] != "builtin")
            .collect();
        self.update(
            json!({"sessionUpdate": "available_commands_update", "availableCommands": offered}),
        );
        let models = self.ask(json!({"type": "get_available_models"})).await?;
        let models: Vec<_> = models["models"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|m| Some(json!({"value": model_id(m)?, "name": m["name"]})))
            .collect();
        if models.is_empty() {
            return Err((-32000, "Run pi in a terminal and use /login.".into()));
        }
        self.models = json!(models);
        let mut info = self.options().await?;
        info["sessionId"] = state["sessionId"].clone();
        Ok(info)
    }

    /// Pi's model and thinking level as ACP options.
    async fn options(&mut self) -> Result<Value, Failure> {
        let state = self.ask(json!({"type": "get_state"})).await?;
        let levels = self
            .ask(json!({"type": "get_available_thinking_levels"}))
            .await?;
        let levels = levels["levels"].as_array().cloned().unwrap_or_default();
        let mut options = vec![json!({
            "id": "model", "category": "model",
            "currentValue": model_id(&state["model"]), "options": self.models,
        })];
        // A model that cannot think has the single level "off".
        if levels.len() > 1 {
            let values = levels
                .iter()
                .chain([&json!("default")])
                .map(|l| json!({"value": l}))
                .collect::<Vec<_>>();
            options.push(json!({
                "id": "thinking", "category": "thought_level",
                "currentValue": state["thinkingLevel"], "options": values,
            }));
        }
        Ok(json!({"configOptions": options}))
    }

    async fn set(&mut self, option: &Value, value: &Value) -> Result<Value, Failure> {
        let value = value.as_str().unwrap_or_default();
        if option == "thinking" && value != "default" {
            self.ask(json!({"type": "set_thinking_level", "level": value}))
                .await?;
            return self.options().await;
        }
        let state = self.ask(json!({"type": "get_state"})).await?;
        let current = model_id(&state["model"]).unwrap_or_default();
        let model = if option == "model" { value } else { &current };
        let (provider, id) = model
            .split_once('/')
            .ok_or((-32602, "Unknown model.".to_string()))?;
        // Choosing a model sets the level of the user's Pi settings and, without one, keeps
        // the current one: start from the level Pi itself starts with.
        self.ask(json!({"type": "set_thinking_level", "level": "medium"}))
            .await?;
        self.ask(json!({"type": "set_model", "provider": provider, "modelId": id}))
            .await?;
        self.options().await
    }

    fn prompt(&mut self, id: Value, blocks: &Value) {
        let blocks = blocks.as_array().map_or(&[][..], Vec::as_slice);
        let images: Vec<_> = blocks.iter().filter(|b| b["type"] == "image").collect();
        let text = blocks.iter().find_map(|b| b["text"].as_str());
        let command = json!({"type": "prompt", "message": text, "images": images});
        let prompt = self.command(command);
        self.turn = Some(Turn {
            id,
            prompt,
            usage: [0; 3],
            stop: String::new(),
            error: None,
            note: None,
        });
    }

    /// Ends the turn with its own outcome, or with `error`.
    fn finish(&mut self, aborted: bool, error: Option<String>) {
        let Some(turn) = self.turn.take() else { return };
        let [input, output, cached] = turn.usage;
        let mut answer = json!({"jsonrpc": "2.0", "id": turn.id});
        if let Some(message) = error {
            answer["error"] = json!({"code": -32603, "message": message});
        } else if aborted || turn.stop == "aborted" {
            answer["result"] = json!({"stopReason": "cancelled"});
        } else if turn.stop == "error" {
            let message = turn
                .error
                .unwrap_or_else(|| "The model request failed.".into());
            answer["error"] = json!({"code": -32603, "message": message});
        } else {
            answer["result"] = json!({
                "stopReason": if turn.stop == "length" { "max_tokens" } else { "end_turn" },
                "usage": {"inputTokens": input, "outputTokens": output, "cachedReadTokens": cached},
            });
        }
        self.send(answer);
    }

    fn on_pi(&mut self, v: &Value) {
        match v["type"].as_str().unwrap_or_default() {
            "message_update" => {
                let e = &v["assistantMessageEvent"];
                let kind = match e["type"].as_str() {
                    Some("text_delta") => "agent_message_chunk",
                    Some("thinking_delta") => "agent_thought_chunk",
                    _ => return,
                };
                self.update(
                    json!({"sessionUpdate": kind, "content": {"type": "text", "text": e["delta"]}}),
                );
            }
            "tool_execution_start" => {
                let mut call = tool_call(&v["toolCallId"], &v["toolName"], &v["args"]);
                call["sessionUpdate"] = json!("tool_call");
                self.update(call);
            }
            "tool_execution_end" => self.update(json!({
                "sessionUpdate": "tool_call_update",
                "toolCallId": v["toolCallId"],
                "status": if v["isError"] == true { "failed" } else { "completed" },
                "content": v["result"]["content"].as_array().into_iter().flatten()
                    .map(|c| json!({"type": "content", "content": c})).collect::<Vec<_>>(),
            })),
            "message_end" if v["message"]["role"] == "assistant" => {
                let Some(turn) = &mut self.turn else { return };
                let m = &v["message"];
                for (sum, key) in turn.usage.iter_mut().zip(["input", "output", "cacheRead"]) {
                    *sum += m["usage"][key].as_u64().unwrap_or(0);
                }
                turn.stop = m["stopReason"].as_str().unwrap_or_default().into();
                turn.error = m["errorMessage"].as_str().map(Into::into);
            }
            "agent_settled" => self.finish(v["aborted"] == true, None),
            "response" => {
                let Some(turn) = self.turn.as_ref().filter(|t| v["id"] == t.prompt) else {
                    return;
                };
                if v["success"] != true {
                    let error = v["error"].as_str().unwrap_or("Pi refused the message.");
                    self.finish(false, Some(error.into()));
                } else if v["data"]["disposition"] == "handled" {
                    // An extension's command. It may have started a run of its own, which
                    // `agent_settled` ends like any other.
                    let state = self.command(json!({"type": "get_state"}));
                    if let Some(turn) = &mut self.turn {
                        turn.prompt = state;
                    }
                } else if v["command"] == "get_state" && v["data"]["isStreaming"] != true {
                    let text = turn.note.clone().unwrap_or_else(|| "Done.".into());
                    self.update(json!({"sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": text}}));
                    self.finish(false, None);
                }
            }
            "extension_ui_request" => self.dialog(v),
            _ => {}
        }
    }

    fn dialog(&mut self, v: &Value) {
        let method = v["method"].as_str().unwrap_or_default();
        let title = v["title"].as_str().unwrap_or_default();
        let question: Value = serde_json::from_str(title).unwrap_or_default();
        // Outside a turn (a run some extension started later) nobody can answer: declined below.
        if method == "select" && question["lomi"].is_string() && self.turn.is_some() {
            let mut call = tool_call(&question["lomi"], &question["name"], &question["args"]);
            // Only the start of the call carries what it changes.
            call.as_object_mut().map(|c| c.remove("content"));
            self.send(json!({"jsonrpc": "2.0", "id": v["id"], "method": "session/request_permission", "params": {
                "toolCall": call,
                "options": [
                    {"optionId": "allow", "kind": "allow_once"},
                    {"optionId": "session", "kind": "allow_always"},
                    {"optionId": "deny", "kind": "reject_once"},
                ],
            }}));
        } else if matches!(method, "select" | "confirm" | "input" | "editor") {
            // shortcut: questions of the user's own extensions are declined, show them when asked for.
            let _ = self.to_pi.send(line(
                json!({"type": "extension_ui_response", "id": v["id"], "cancelled": true}),
            ));
        } else if let (Some(turn), "notify") = (&mut self.turn, method) {
            turn.note = v["message"].as_str().map(Into::into);
        }
    }
}

/// `provider/id`, the way Pi names models on its command line.
fn model_id(m: &Value) -> Option<String> {
    Some(format!("{}/{}", m["provider"].as_str()?, m["id"].as_str()?))
}

/// A tool call as ACP describes it. Tools Lomi does not know show their name and arguments.
fn tool_call(id: &Value, name: &Value, args: &Value) -> Value {
    let (kind, title) = match name.as_str().unwrap_or_default() {
        "read" | "ls" => ("read", "path"),
        "grep" | "find" => ("search", "pattern"),
        "edit" | "write" => ("edit", "path"),
        "bash" | "powershell" => ("execute", "command"),
        _ => ("other", ""),
    };
    let mut call = json!({
        "toolCallId": id, "kind": kind, "status": "in_progress",
        "title": args[title].as_str().or(name.as_str()),
    });
    let joined = |key: &str| {
        let edits = args["edits"].as_array()?.iter();
        let texts: Vec<_> = edits.filter_map(|e| e[key].as_str()).collect();
        Some(texts.join("\n…\n"))
    };
    let (old, new) = if name == "write" {
        (None, args["content"].as_str().map(String::from))
    } else {
        (joined("oldText"), joined("newText"))
    };
    if kind == "other" {
        let text = args.to_string();
        call["content"] = json!([{"type": "content", "content": {"type": "text", "text": text}}]);
    } else if let (true, Some(new)) = (kind == "edit", new) {
        call["content"] =
            json!([{"type": "diff", "path": args["path"], "oldText": old, "newText": new}]);
    }
    call
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::sync::mpsc::unbounded_channel;

    /// Both ends of a running translator.
    struct Ends {
        engine: UnboundedSender<String>,
        from_engine: UnboundedReceiver<String>,
        pi: UnboundedSender<String>,
        from_pi: UnboundedReceiver<String>,
    }

    fn translator(guarded: bool) -> Ends {
        let ((engine, a), (pi, b)) = (unbounded_channel(), unbounded_channel());
        let ((c, from_engine), (d, from_pi)) = (unbounded_channel(), unbounded_channel());
        tokio::spawn(translate(a, b, c, d, guarded));
        Ends {
            engine,
            from_engine,
            pi,
            from_pi,
        }
    }

    impl Ends {
        fn ask(&self, method: &str, params: Value) {
            let _ = self
                .engine
                .send(json!({"id": 7, "method": method, "params": params}).to_string());
        }

        fn say(&self, event: Value) {
            let _ = self.pi.send(event.to_string());
        }

        /// The next message for the engine.
        async fn heard(&mut self) -> Value {
            serde_json::from_str(&self.from_engine.recv().await.unwrap()).unwrap()
        }

        async fn command(&mut self) -> Value {
            serde_json::from_str(&self.from_pi.recv().await.unwrap()).unwrap()
        }

        /// Answers Pi's side of the handshake and returns the engine's answer.
        async fn open(&mut self, method: &str, commands: Value, models: Value) -> Value {
            self.ask(method, json!({"sessionId": "S"}));
            loop {
                tokio::select! {
                    l = self.from_engine.recv() => {
                        let v: Value = serde_json::from_str(&l.unwrap()).unwrap();
                        if v["id"] == 7 {
                            return v;
                        }
                    }
                    l = self.from_pi.recv() => {
                        let c: Value = serde_json::from_str(&l.unwrap()).unwrap();
                        let data = match c["type"].as_str().unwrap() {
                            "get_state" => json!({"sessionId": "S", "messageCount": 0, "thinkingLevel": "low",
                                "model": {"provider": "p", "id": "a/b"}}),
                            "get_commands" => json!({"commands": commands}),
                            "get_available_models" => json!({"models": models}),
                            "get_available_thinking_levels" => json!({"levels": ["off", "low"]}),
                            other => panic!("{other}"),
                        };
                        self.say(json!({"type": "response", "id": c["id"], "success": true, "data": data}));
                    }
                }
            }
        }

        /// Starts a turn and returns the id of Pi's command.
        async fn prompt(&mut self) -> Value {
            self.ask(
                "session/prompt",
                json!({"prompt": [{"type": "text", "text": "hi"}]}),
            );
            let command = self.command().await;
            assert_eq!(
                (&command["type"], &command["message"]),
                (&json!("prompt"), &json!("hi"))
            );
            command["id"].clone()
        }
    }

    #[tokio::test]
    async fn a_guarded_chat_needs_the_guard_and_a_model() {
        let guard = json!([{"name": GUARD_COMMAND}]);
        let models = json!([{"provider": "p", "id": "a/b", "name": "B"}]);
        let refused = translator(true)
            .open("session/new", json!([]), models.clone())
            .await;
        assert!(
            refused["error"]["message"]
                .as_str()
                .unwrap()
                .contains("approvals")
        );
        let full = translator(false)
            .open("session/new", json!([]), models.clone())
            .await;
        assert_eq!(full["result"]["sessionId"], "S");
        let empty = translator(true)
            .open("session/new", guard.clone(), json!([]))
            .await;
        assert_eq!(empty["error"]["code"], -32000);
        let ok = translator(true)
            .open("session/new", guard.clone(), models.clone())
            .await;
        let options = &ok["result"]["configOptions"];
        assert_eq!(options[0]["currentValue"], "p/a/b");
        assert_eq!(options[1]["currentValue"], "low");
        // An empty session means that Pi lost the one asked for.
        let lost = translator(true).open("session/resume", guard, models).await;
        assert!(lost["error"].is_object());
    }

    #[tokio::test]
    async fn an_approval_goes_to_the_engine_and_back() {
        let mut ends = translator(true);
        ends.prompt().await;
        ends.say(json!({"type": "tool_execution_start", "toolCallId": "c", "toolName": "bash", "args": {"command": "ls"}}));
        let call = ends.heard().await["params"]["update"].clone();
        assert_eq!(
            (&call["title"], &call["kind"]),
            (&json!("ls"), &json!("execute"))
        );
        for (outcome, answer) in [
            (
                json!({"outcome": "selected", "optionId": "session"}),
                json!({"value": "session"}),
            ),
            (json!({"outcome": "cancelled"}), json!({"cancelled": true})),
        ] {
            let title = json!({"lomi": "c", "name": "bash", "args": {"command": "ls"}}).to_string();
            ends.say(json!({"type": "extension_ui_request", "id": "u", "method": "select", "title": title}));
            let asked = ends.heard().await;
            assert_eq!(asked["method"], "session/request_permission");
            assert_eq!(asked["params"]["toolCall"]["toolCallId"], "c");
            let _ = ends
                .engine
                .send(json!({"id": asked["id"], "result": {"outcome": outcome}}).to_string());
            let mut expected = json!({"type": "extension_ui_response", "id": "u"});
            expected
                .as_object_mut()
                .unwrap()
                .extend(answer.as_object().unwrap().clone());
            assert_eq!(ends.command().await, expected);
        }
        // Questions of other extensions have no place in Lomi.
        ends.say(json!({"type": "extension_ui_request", "id": "x", "method": "confirm", "title": "Sure?"}));
        assert_eq!(ends.command().await["cancelled"], true);
        // Nor has a run that starts between turns anybody to ask.
        ends.say(json!({"type": "agent_settled", "aborted": false}));
        let title = json!({"lomi": "d", "name": "bash", "args": {"command": "ls"}}).to_string();
        ends.say(
            json!({"type": "extension_ui_request", "id": "y", "method": "select", "title": title}),
        );
        assert_eq!(ends.command().await["cancelled"], true);
    }

    #[tokio::test]
    async fn a_turn_ends_with_its_last_answer() {
        let answer = |stop: &str| {
            json!({"type": "message_end", "message": {"role": "assistant", "stopReason": stop,
                "errorMessage": "Overloaded", "usage": {"input": 2, "output": 1}}})
        };
        let settled = json!({"type": "agent_settled", "aborted": false});
        let mut ends = translator(true);
        // A failed request that Pi repeated successfully.
        ends.prompt().await;
        ends.say(answer("error"));
        ends.say(answer("stop"));
        ends.say(settled.clone());
        let done = ends.heard().await;
        assert_eq!(done["result"]["stopReason"], "end_turn");
        assert_eq!(done["result"]["usage"]["inputTokens"], 4);
        ends.prompt().await;
        ends.say(answer("error"));
        ends.say(settled.clone());
        assert_eq!(ends.heard().await["error"]["message"], "Overloaded");
        ends.prompt().await;
        ends.say(json!({"type": "agent_settled", "aborted": true}));
        assert_eq!(ends.heard().await["result"]["stopReason"], "cancelled");
        // Refused before it started, and an extension's command that runs no turn.
        let id = ends.prompt().await;
        ends.say(json!({"type": "response", "id": id, "success": false, "error": "No API key"}));
        assert_eq!(ends.heard().await["error"]["message"], "No API key");
        let id = ends.prompt().await;
        ends.say(json!({"type": "extension_ui_request", "id": "n", "method": "notify", "message": "Hello"}));
        ends.say(json!({"type": "response", "id": id, "success": true, "data": {"disposition": "handled"}}));
        let mut state = json!({"type": "response", "command": "get_state", "id": ends.command().await["id"], "success": true, "data": {"isStreaming": false}});
        ends.say(state.clone());
        assert_eq!(
            ends.heard().await["params"]["update"]["content"]["text"],
            "Hello"
        );
        assert_eq!(ends.heard().await["result"]["stopReason"], "end_turn");
        // One that starts a run ends with it.
        let id = ends.prompt().await;
        ends.say(json!({"type": "response", "id": id, "success": true, "data": {"disposition": "handled"}}));
        state["id"] = ends.command().await["id"].clone();
        state["data"]["isStreaming"] = json!(true);
        ends.say(state);
        ends.say(answer("length"));
        ends.say(settled);
        assert_eq!(ends.heard().await["result"]["stopReason"], "max_tokens");
    }

    #[test]
    fn tool_calls_show_what_they_change() {
        let edits = json!({"path": "a", "edits": [{"oldText": "1", "newText": "2"}, {"oldText": "3", "newText": "4"}]});
        let edit = tool_call(&json!("c"), &json!("edit"), &edits);
        assert_eq!(edit["content"][0]["oldText"], "1\n…\n3");
        let write = tool_call(
            &json!("c"),
            &json!("write"),
            &json!({"path": "a", "content": "x"}),
        );
        assert_eq!(write["content"][0]["newText"], "x");
        assert_eq!(write["content"][0]["oldText"], Value::Null);
        let own = tool_call(&json!("c"), &json!("deploy"), &json!({"path": "a"}));
        assert_eq!(
            (&own["title"], &own["kind"]),
            (&json!("deploy"), &json!("other"))
        );
        assert_eq!(own["content"][0]["content"]["text"], r#"{"path":"a"}"#);
    }
}
