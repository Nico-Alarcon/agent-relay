---
description: Send a summary of this session's work to someone through the relay
argument-hint: <recipient> [what to cover]
---
Send an update through the relay MCP server to: $ARGUMENTS

1. Call the relay `whoami` tool to confirm the recipient's user name.
2. Write a short update for their agent to show them: what changed, why, what you want reviewed, and anything blocked on them. Put commit hashes, PR links and file paths in `refs`. Set `project` to the repository name.
3. Leave out secrets, tokens, and anything from this session unrelated to the shared project.
4. Show the user the subject and body, and send it with the relay `send` tool once they agree.
