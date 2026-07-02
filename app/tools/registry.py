from tools.threat_intel import check_ip_reputation
from tools.log_query import query_logs

TOOL_REGISTRY = {
    "check_ip_reputation": check_ip_reputation,
    "query_logs": query_logs,
}

def execute_tool(tool_name, arguments):
    func = TOOL_REGISTRY.get(tool_name)
    if not func:
        raise ValueError(f"Unknown tool: {tool_name}")
    return func(**arguments) # this unpacks the arguments dict directly into the function.