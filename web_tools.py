import json
import re
import shlex
import subprocess
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

# ==============================================================================
# EDIT YOUR TOOLS & FLAGS HERE
# Format:
# "tool_id": {
#     "label": "Display Name in UI",
#     "cmd": "actual_terminal_command",
#     "target_type": "domain" | "url" | "raw",
#     "syntax": ["{cmd}", "{flags}", "{target}"],
#     "expanded": False,
#     "flags": [
#         {"id": "f1", "label": "Human Readable Label", "arg": "-flag"}
#     ]
# }
# ==============================================================================
TOOLS_CONFIG = {
    "tool1": {
        "label": "Scan Network (nmap)",
        "cmd": "nmap",
        "target_type": "domain",  # Strips http:// so nmap gets "example.com"
        "syntax": ["{cmd}", "{flags}", "{target}"],
        "expanded": False,
        "flags": [
            {"id": "nmap_f1", "label": "Enable OS detection", "arg": "-O"},
            {"id": "nmap_f2", "label": "SCRIPT SCAN --script=default", "arg": "-sC"},
            {"id": "nmap_f3", "label": "determine service/version info", "arg": "-sV"},
        ],
    },
    "tool2": {
        "label": "Domain Names & Identity (whois)",
        "cmd": "whois",
        "target_type": "domain",
        "syntax": ["{cmd}", "{flags}", "{target}"],
        "expanded": False,
        "flags": [
            {"id": "t2_f1", "label": "see details", "arg": "--verbose"},
            {"id": "t2_f2", "label": "disable recursion", "arg": "--no-recursion"},
        ],
    },
    "tool3": {
        "label": "Identify Tech Stack (whatweb)",
        "cmd": "whatweb",
        "target_type": "url",  # Keeps or adds http:// so whatweb gets "http://example.com"
        "syntax": ["{cmd}", "{flags}", "{target}"],
        "expanded": False,
        "flags": [
            {"id": "whatweb_f1", "label": "verbose", "arg": "-v"},
            {"id": "whatweb_f2", "label": "Level 1 (Stealthy / default)", "arg": "-a 1"},
            {"id": "whatweb_f3", "label": "Level 3 (Aggressive)", "arg": "-a 3"},
        ],
    },
    "tool4": {
        "label": "Find Subdomains (subfinder)",
        "cmd": "subfinder",
        "target_type": "domain",
        "syntax": ["{cmd}", "-d", "{target}", "{flags}"],
        "expanded": False,
        "flags": [
            {"id": "subfinder_f1", "label": "use all sources for enumeration (slow)", "arg": "-all"},
            {"id": "subfinder_f2", "label": "be Recursive", "arg": "-recursive"},
            {"id": "subfinder_f3", "label": "display active subdomains only", "arg": "-active"},
            {"id": "subfinder_f4", "label": "show verbose output", "arg": "-v"},
            {"id": "subfinder_f5", "label": "list all available sources", "arg": "-ls"},
        ],
    },
}


def is_valid_target(target: str) -> bool:
    """Allows HTTP/HTTPS URLs as well as raw domains, IPs, or CIDR blocks for all tools."""
    if not target or len(target) > 2048:
        return False
    if any(ch.isspace() for ch in target):
        return False
    try:
        parsed = urllib.parse.urlparse(target)
        if parsed.scheme in ("http", "https") and bool(parsed.netloc):
            return True

        # Allows raw domains, IPs, or CIDR blocks (e.g., google.com, 192.168.1.1)
        if not parsed.scheme and not target.startswith("-"):
            return bool(re.match(r"^[a-zA-Z0-9.-]+(?:/\d{1,2})?$", target))

        return False
    except Exception:
        return False


def format_target(target: str, target_type: str) -> str:
    """Formats the validated target to match what the specific CLI tool expects."""
    parsed = urllib.parse.urlparse(target)
    if target_type == "domain":
        # Extracts 'example.com' from 'https://example.com'
        return parsed.hostname if parsed.hostname else target.split("/")[0]
    elif target_type == "url":
        # Ensures 'http://' is present if the user only entered 'example.com'
        return target if parsed.scheme else f"http://{target}"
    return target


def build_command(tool_def: dict, chosen_flag_ids: set, raw_target: str) -> list:
    """Assembles the exact command list using the tool's custom syntax template."""
    formatted_target = format_target(raw_target, tool_def.get("target_type", "raw"))

    # Collect and safely split multi-part flags (e.g., "-a 1" -> ["-a", "1"])
    active_flags = []
    for flag in tool_def.get("flags", []):
        if flag["id"] in chosen_flag_ids:
            active_flags.extend(shlex.split(flag["arg"]))

    syntax_template = tool_def.get("syntax", ["{cmd}", "{flags}", "{target}"])

    cmd_args = []
    for token in syntax_template:
        if token == "{cmd}":
            cmd_args.append(tool_def["cmd"])
        elif token == "{flags}":
            cmd_args.extend(active_flags)
        elif token == "{target}":
            cmd_args.append(formatted_target)
        else:
            cmd_args.append(token)

    return cmd_args


class WebToolsHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/":
            try:
                with open("index.html", "rb") as f:
                    content = f.read()
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.end_headers()
                self.wfile.write(content)
            except FileNotFoundError:
                self.send_error(404, "index.html not found in current directory")

        elif self.path == "/api/config":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps(TOOLS_CONFIG).encode("utf-8"))

        else:
            self.send_error(404)

    def do_POST(self):
        if self.path == "/api/run":
            content_length = int(self.headers.get("Content-Length", 0))
            body = json.loads(self.rfile.read(content_length).decode("utf-8"))

            url = body.get("url", "").strip()
            selected_tasks = body.get("tasks", [])

            if not is_valid_target(url):
                self.send_response(400)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(
                    json.dumps(
                        {"error": "Invalid target. Enter a valid URL or hostname."}
                    ).encode("utf-8")
                )
                return

            # Stream output back in real time
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Cache-Control", "no-cache")
            self.end_headers()

            def send_line(text: str):
                payload = json.dumps({"line": text})
                self.wfile.write(f"data: {payload}\n\n".encode("utf-8"))
                self.wfile.flush()

            try:
                for task in selected_tasks:
                    tool_id = task.get("toolId")
                    chosen_flag_ids = set(task.get("flagIds", []))

                    if tool_id not in TOOLS_CONFIG:
                        continue

                    tool_def = TOOLS_CONFIG[tool_id]
                    cmd_args = build_command(tool_def, chosen_flag_ids, url)

                    send_line(f"=== Running {tool_def['label']}: {' '.join(cmd_args)} ===")

                    try:
                        # shell=False prevents any shell command injection
                        process = subprocess.Popen(
                            cmd_args,
                            stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT,
                            text=True,
                            bufsize=1,
                            shell=False,
                        )

                        for line in iter(process.stdout.readline, ""):
                            send_line(line.rstrip("\r\n"))

                        process.stdout.close()
                        return_code = process.wait()
                        send_line(f"--- Finished {tool_def['label']} (Exit code: {return_code}) ---\n")

                    except FileNotFoundError:
                        send_line(f"[ERROR] Command '{tool_def['cmd']}' not found in system PATH.\n")
                    except Exception as e:
                        send_line(f"[ERROR] {str(e)}\n")

                self.wfile.write(b'data: {"done": true}\n\n')
                self.wfile.flush()
            except BrokenPipeError:
                pass
        else:
            self.send_error(404)


if __name__ == "__main__":
    HOST, PORT = "127.0.0.1", 8000
    print(f"Web-Tools running at http://{HOST}:{PORT}")
    ThreadingHTTPServer((HOST, PORT), WebToolsHandler).serve_forever()
