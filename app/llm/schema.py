
TOOLS = [
    {
        "type": "function",
        
        "name": "check_ip_reputation",
        "description": "Look up the threat reputation and risk telemetry of a single public IP address. "
            "Use this tool strictly when an alert contains an external source IP address "
            "and your playbook demands verification of Tor nodes, malicious proxies, or botnet activity. "
            "Do NOT invoke this tool for private or internal corporate network IP ranges (e.g., 10.x.x.x, 192.168.x.x, 172.16.x.x).",
        "parameters": {
            "type": "object",
            "properties": {
                "ip_address": {
                    "type": "string"
                }
            },
            "required": ["ip_address"]
        }
        
    },
    
    {
        "type": "function",
        "name": "query_logs",
        "description": (
            "Search historical security event logs (SIEM, Firewall, Authentication logs) for a specific term. "
            "Use this tool to track specific user timelines, see if an attacker IP successfully authenticated elsewhere, "
            "or identify a broader credential-stuffing attack footprint across the organization."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "query": {
                    "type": "string",
                    "description": "The explicit term to look for. Can be a username (e.g. 'jdoe') or an IP address (e.g. '185.220.101.1')."
                },
                "time_window_hours": {
                    "type": "integer",
                    "description": "How far back historically to execute the search query. Default is 24 hours.",
                    "default": 24
                },
                "log_type": {
                    "type": "string",
                    "description": "Scope search to a specific subsystem layer.",
                    "enum": ["all", "authentication", "firewall"],
                    "default": "all"
                }
            },
            "required": ["query"],
            "additionalProperties": False
        }
    }
]


