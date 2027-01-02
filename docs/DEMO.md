# Try the gateway: `mcp-gateway demo`

```bash
claude mcp add gateway-demo -- mcp-gateway demo   # try it
claude mcp remove gateway-demo                    # remove it again
```

In any other AI client, add a server with the command `mcp-gateway` and the argument `demo`. The demo has no options and reads no configuration file. It leaves your own gateway's settings and data alone.

## What your AI sees

Two tools: `gateway_search` finds a tool in the catalogue and `gateway_execute` runs it. All tools behind them only read.

At its start the demo prints one line on stderr for you: how many tools are connected, the measured size in bytes of the list your AI gets, and the modelled size of that list with every tool in it. Its token figures are estimates, at 4 bytes a token. An AI client usually keeps this line in its log.

## What the services see

A request goes from your computer straight to the service that answers it. It contains what the tool was asked for and, as with every request, your network address. Some services ask who is calling: they are told `mcp-gateway`, for some with the address of this project. The demo adds nothing about you.

The services and their licences are listed in [`NOTICE.md`](../NOTICE.md#services-in-the-demo).

## What stays on your computer

Nothing, when the demo ends normally. It keeps its state in one folder in your system's temporary folder, named `mcp-gateway-demo-` and a random id, and removes it when it stops. Answers are not written to it.

If the program is killed outright or the computer loses power, that folder stays behind. You can delete it once no demo is running.
