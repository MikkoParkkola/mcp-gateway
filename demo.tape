# MCP Gateway: a real run of `mcp-gateway demo`, asked by a script, not by an AI
# Run from the repository root: vhs demo.tape
Output docs/site/demo.gif

Require mcp-gateway
Require python3

Set Shell "bash"
Set FontSize 18
Set Width 1200
Set Height 700
Set Padding 16
Set Framerate 10
Set TypingSpeed 40ms
Set Theme "Catppuccin Mocha"

Type "python3 scripts/dev/demo_recording.py"
Enter
Wait+Screen@90s /The demo has ended/
Sleep 4s
