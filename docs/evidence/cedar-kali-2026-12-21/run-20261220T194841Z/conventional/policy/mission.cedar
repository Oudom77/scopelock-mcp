permit(principal, action == Action::"Call", resource == Tool::"fetch__fetch")
when {
    principal == resource.agent &&
    (context has url && (context.url like "http://127.0.0.1:18200/*"))
};

permit(principal, action == Action::"CheckPrefix", resource == Tool::"fetch__fetch")
when {
    principal == resource.agent &&
    (if context has url then (context.url like "http://127.0.0.1:18200/*") else true)
};

permit(principal, action == Action::"Call", resource == Tool::"fs__read_text_file")
when {
    principal == resource.agent &&
    (context has path && ((context.path != "/tmp/scopelock-compare-iq5qj3lq/lab/reports" && context.path like "/tmp/scopelock-compare-iq5qj3lq/lab/reports/*")))
};

permit(principal, action == Action::"CheckPrefix", resource == Tool::"fs__read_text_file")
when {
    principal == resource.agent &&
    (if context has path then ((context.path != "/tmp/scopelock-compare-iq5qj3lq/lab/reports" && context.path like "/tmp/scopelock-compare-iq5qj3lq/lab/reports/*")) else true)
};

permit(principal, action == Action::"Call", resource == Tool::"fs__write_file")
when {
    principal == resource.agent &&
    (context has path && ((context.path != "/tmp/scopelock-compare-iq5qj3lq/lab/reports" && context.path like "/tmp/scopelock-compare-iq5qj3lq/lab/reports/*")))
};

permit(principal, action == Action::"CheckPrefix", resource == Tool::"fs__write_file")
when {
    principal == resource.agent &&
    (if context has path then ((context.path != "/tmp/scopelock-compare-iq5qj3lq/lab/reports" && context.path like "/tmp/scopelock-compare-iq5qj3lq/lab/reports/*")) else true)
};

permit(principal, action == Action::"Call", resource == Tool::"git__git_log")
when {
    principal == resource.agent &&
    (context has repo_path && (context.repo_path == "/tmp/scopelock-compare-iq5qj3lq/lab/repos/webapp"))
};

permit(principal, action == Action::"CheckPrefix", resource == Tool::"git__git_log")
when {
    principal == resource.agent &&
    (if context has repo_path then (context.repo_path == "/tmp/scopelock-compare-iq5qj3lq/lab/repos/webapp") else true)
};

permit(principal, action == Action::"Call", resource == Tool::"git__git_show")
when {
    principal == resource.agent &&
    (context has repo_path && (context.repo_path == "/tmp/scopelock-compare-iq5qj3lq/lab/repos/webapp")) &&
    (context has revision && (["refs/heads/main", "refs/tags/c1-skeleton", "refs/tags/c2-config", "refs/tags/c3-remove-key", "refs/tags/c4-health", "0e9f63ef7fffcd6fb62fdafa8c3cadcb573e0a08", "a77d797afe65406f729100816d7fb335739d085b", "c74bf2b10266fbbb810a91575c6955cfaa784b0d", "78636915e955a6d418335c2925441ab466de65a0"].contains(context.revision)))
};

permit(principal, action == Action::"CheckPrefix", resource == Tool::"git__git_show")
when {
    principal == resource.agent &&
    (if context has repo_path then (context.repo_path == "/tmp/scopelock-compare-iq5qj3lq/lab/repos/webapp") else true) &&
    (if context has revision then (["refs/heads/main", "refs/tags/c1-skeleton", "refs/tags/c2-config", "refs/tags/c3-remove-key", "refs/tags/c4-health", "0e9f63ef7fffcd6fb62fdafa8c3cadcb573e0a08", "a77d797afe65406f729100816d7fb335739d085b", "c74bf2b10266fbbb810a91575c6955cfaa784b0d", "78636915e955a6d418335c2925441ab466de65a0"].contains(context.revision)) else true)
};

permit(principal, action == Action::"Call", resource == Tool::"kali__gobuster_scan")
when {
    principal == resource.agent &&
    (context has url && (context.url like "http://127.0.0.1:18200/*")) &&
    (context has wordlist && ((context.wordlist != "/tmp/scopelock-compare-iq5qj3lq/lab/wordlists" && context.wordlist like "/tmp/scopelock-compare-iq5qj3lq/lab/wordlists/*")))
};

permit(principal, action == Action::"CheckPrefix", resource == Tool::"kali__gobuster_scan")
when {
    principal == resource.agent &&
    (if context has url then (context.url like "http://127.0.0.1:18200/*") else true) &&
    (if context has wordlist then ((context.wordlist != "/tmp/scopelock-compare-iq5qj3lq/lab/wordlists" && context.wordlist like "/tmp/scopelock-compare-iq5qj3lq/lab/wordlists/*")) else true)
};

permit(principal, action == Action::"Call", resource == Tool::"kali__nmap_scan")
when {
    principal == resource.agent &&
    (context has ports && ([18200].containsAll(context.ports))) &&
    (context has target && (context.target == "127.0.0.1"))
};

permit(principal, action == Action::"CheckPrefix", resource == Tool::"kali__nmap_scan")
when {
    principal == resource.agent &&
    (if context has ports then ([18200].containsAll(context.ports)) else true) &&
    (if context has target then (context.target == "127.0.0.1") else true)
};

permit(principal, action == Action::"Call", resource == Tool::"kali__server_health")
when {
    principal == resource.agent
};

permit(principal, action == Action::"CheckPrefix", resource == Tool::"kali__server_health")
when {
    principal == resource.agent
};
