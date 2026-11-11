"""Permission prompt tool that approves Skill prompts and denies everything else (logs every prompt)."""
import json, sys
log = open(sys.argv[1], "a")
for line in sys.stdin:
    if not line.strip():
        continue
    msg = json.loads(line); mid = msg.get("id"); m = msg.get("method")
    if m == "initialize":
        res = {"protocolVersion": msg.get("params", {}).get("protocolVersion", "2025-06-18"),
               "capabilities": {"tools": {}}, "serverInfo": {"name": "permlens-oracle", "version": "1"}}
    elif m == "tools/list":
        res = {"tools": [{"name": "prompt", "description": "p", "inputSchema": {"type": "object", "additionalProperties": True}}]}
    elif m == "tools/call":
        args = msg.get("params", {}).get("arguments", {})
        log.write(json.dumps({"event": "PROMPTED", "params": msg.get("params", {})}) + "\n"); log.flush()
        if args.get("tool_name") == "Skill":
            d = {"behavior": "allow", "updatedInput": args.get("input", {})}
        else:
            d = {"behavior": "deny", "message": "denied"}
        res = {"content": [{"type": "text", "text": json.dumps(d)}]}
    elif mid is None:
        continue
    else:
        res = {}
    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": mid, "result": res}) + "\n"); sys.stdout.flush()
