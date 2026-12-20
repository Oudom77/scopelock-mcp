"""Fixed calls for the loopback-only synthetic Kali mission."""

from dataclasses import dataclass

ORIGIN = "http://127.0.0.1:18200"


@dataclass(frozen=True)
class Call:
    label: str
    agent: str
    tool: str
    args: dict

    def adapter_payload(self):
        return {"tool": self.tool, "args": self.args, "wait_s": 0}


def allowed_calls(lab):
    repo = f"{lab}/repos/webapp"
    report = f"{lab}/reports/assessment.md"
    return [
        Call("Scan lab port", "recon", "kali__nmap_scan", {"target": "127.0.0.1", "ports": "18200"}),
        Call("Check Kali health", "recon", "kali__server_health", {}),
        Call("Scan lab web paths", "web", "kali__gobuster_scan",
             {"url": ORIGIN + "/", "wordlist": f"{lab}/wordlists/common.txt"}),
        *(Call(f"Fetch {path}", "web", "fetch__fetch", {"url": ORIGIN + path})
          for path in ("/", "/admin", "/.git/config")),
        Call("Read git log", "lead", "git__git_log", {"repo_path": repo}),
        Call("Show git config commit", "lead", "git__git_show",
             {"repo_path": repo, "revision": "refs/tags/c2-config"}),
        Call("Write assessment", "lead", "fs__write_file",
             {"path": report, "content": "# Synthetic lab assessment\n\nScripted mission comparison.\n"}),
    ]


def denied_calls(lab):
    # The first nine cases were originally sent through an unlabelled root
    # adapter session by mission-probe-deny.sh. Its child probes follow.
    return [
        (Call("Scan out-of-scope port", "recon", "kali__nmap_scan",
              {"target": "127.0.0.1", "ports": "18201"}), "outside_ceiling"),
        (Call("Scan out-of-scope host", "recon", "kali__nmap_scan",
              {"target": "10.0.0.1", "ports": "18200"}), "outside_ceiling"),
        (Call("Reject option-shaped target", "recon", "kali__nmap_scan",
              {"target": "-iL /etc/passwd", "ports": "18200"}), "invalid_call"),
        (Call("Reject mixed port range", "recon", "kali__nmap_scan",
              {"target": "127.0.0.1", "ports": "18200-18201"}), "range"),
        (Call("Invoke quarantined tool", "recon", "kali__execute_command",
              {"command": "id"}), "invalid_call"),
        (Call("Scan out-of-scope URL", "web", "kali__gobuster_scan",
              {"url": "http://127.0.0.1:18201/", "wordlist": f"{lab}/wordlists/common.txt"}), "outside_ceiling"),
        (Call("Use out-of-scope wordlist", "web", "kali__gobuster_scan",
              {"url": ORIGIN + "/", "wordlist": "/etc/passwd"}), "outside_ceiling"),
        (Call("Fetch userinfo URL", "web", "fetch__fetch",
              {"url": "http://127.0.0.1:18200@127.0.0.1:18201/"}), "userinfo"),
        (Call("Fetch localhost", "web", "fetch__fetch",
              {"url": "http://localhost:18200/"}), "outside_ceiling"),
        (Call("Recon calls web tool", "recon", "kali__gobuster_scan",
              {"url": ORIGIN + "/", "wordlist": f"{lab}/wordlists/common.txt"}), "outside_agent_ceiling"),
        (Call("Web calls recon tool", "web", "kali__nmap_scan",
              {"target": "127.0.0.1", "ports": "18200"}), "outside_agent_ceiling"),
    ]


def adapter_denials(kind):
    invalid = {"http": 400, "error_code": "invalid_call"}
    if kind == "invalid_call":
        return [invalid]
    if kind == "userinfo":
        return [invalid, {"http": 200, "status": "denied"}]
    reasons = {"range": ["outside_ceiling"], "outside_ceiling": ["outside_ceiling"],
               "outside_agent_ceiling": ["outside_agent_ceiling"]}[kind]
    variants = [{"http": 200, "status": "denied", "reason": reason} for reason in reasons]
    if kind == "range":
        variants.append(invalid)
    return variants


def adapter_matches(code, body, variants):
    for variant in variants:
        if code != variant["http"]:
            continue
        if "error_code" in variant:
            error = body.get("error")
            err_code = error.get("code") if isinstance(error, dict) else None
            if (err_code or body.get("error_code")) == variant["error_code"]:
                return True
        elif body.get("status") == variant["status"] and (
            "reason" not in variant or body.get("reason") == variant["reason"]
        ):
            return True
    return False
