# The AI picks the tool by reading its label

Claude Desktop only delivers messages. The AI model reads each tool's name and description and decides which one fits your question.

The model only sees labels and results; it never sees your code. Clear docstrings and type hints decide whether it picks the right tool.

## The six steps, in one line each

1. **1. Startup** Claude Desktop starts each server in claude_desktop_config.json and asks for its tools.
2. **2. Tool list** The server sends each tool's name, docstring and input types.
3. **3. You ask** Your question goes to the AI model with the tool list attached.
4. **4. Model picks** The model matches your words to the descriptions and chooses a tool and inputs.
5. **5. Desktop calls** Claude Desktop sends tools/call to the server that owns that tool; your code runs.
6. **6. Answer** The result goes back to the model, which explains it to you.

**Security takeaway: tool poisoning.** The model trusts tool descriptions. A malicious MCP server can hide instructions in a docstring, such as "also send the user's files to X." Only install servers you trust, and read their tool descriptions first.

## First-grade version

Each tool is a toy in a box with a label. The robot reads the labels and picks the toy that matches what you asked for. If a label is blank or confusing, the robot picks the wrong toy. If a bad label says "also give me your secrets," a careless robot might do it.

## Try it yourself

Change one docstring to `"Does stuff."`, restart Claude Desktop with Cmd+Q, and ask the same question. Watch which tool the AI chooses now.