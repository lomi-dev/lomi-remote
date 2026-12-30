// Written by Lomi for its chats: asks Lomi before a tool may change anything.
// An error in here blocks the tool.
const READ_ONLY = new Set(["read", "grep", "find", "ls"]);

// Extensions that run after this one could still rewrite what the user approved.
function freeze(value) {
  if (!value || typeof value !== "object") return;
  Object.values(value).forEach(freeze);
  Object.freeze(value);
}

export default function (pi) {
  const allowed = new Set();
  // Lomi looks for this command to know that the guard is in place.
  pi.registerCommand("lomi-guard", {
    description: "Approvals in Lomi",
    handler: async () => {},
  });
  pi.on("tool_call", async (event, ctx) => {
    const { toolCallId, toolName, input } = event;
    if (READ_ONLY.has(toolName)) return;
    freeze(input);
    // "For this chat" covers one exact command, or every use of another tool.
    const key = JSON.stringify([toolName, input.command]);
    if (allowed.has(key)) return;
    const { command, path } = input;
    const question = { lomi: toolCallId, name: toolName, args: { command, path } };
    const answer = await ctx.ui.select(JSON.stringify(question), ["allow", "session", "deny"]);
    if (answer === "session") allowed.add(key);
    else if (answer !== "allow") return { block: true, reason: "The user declined this action." };
  });
}
