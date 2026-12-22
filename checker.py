"""RabbitMQ Config Security Auditor — offline auditor.

Analyses only the text you provide, locally, with the Python standard
library. It never connects to any server, never runs the audited software
and needs no credentials. Secret-looking values are redacted from every
finding and the raw input is never stored — only a summary + findings.
"""
import re
SEVERITY_POINTS={"critical":20,"high":12,"medium":6,"low":2,"info":0}
SEVERITY_ORDER={"critical":0,"high":1,"medium":2,"low":3,"info":4}
RULES=[{'id': 'default-user', 'title': 'Default guest user not deleted', 'severity': 'critical', 'category': 'auth', 'kind': 'contains', 'key': 'default_user', 'values': ['guest'], 'good': 'admin', 'fix': 'Delete guest; create named admin users.'}, {'id': 'loopback-users', 'title': 'loopback_users allows guest locally', 'severity': 'high', 'category': 'auth', 'kind': 'contains', 'key': 'loopback_users', 'values': ['guest'], 'good': 'none', 'fix': 'Set loopback_users to none / remove guest.'}, {'id': 'mgmt-port-all', 'title': 'Management UI on all interfaces', 'severity': 'high', 'category': 'network', 'kind': 'contains', 'key': 'management.tcp.ip', 'values': ['0.0.0.0'], 'good': '127.0.0.1', 'fix': 'Bind management to localhost / private network, behind TLS.'}, {'id': 'mgmt-ssl-off', 'title': 'Management SSL not enabled', 'severity': 'high', 'category': 'tls', 'kind': 'missing', 'key': 'management.ssl.port', 'values': [], 'good': '15671', 'fix': 'Enable management.ssl with certificates.'}, {'id': 'amqp-plain', 'title': 'Plain AMQP listener enabled', 'severity': 'medium', 'category': 'tls', 'kind': 'present', 'key': 'listeners.tcp.default', 'values': [], 'good': '', 'fix': 'Prefer listeners.ssl only; disable plain 5672 externally.'}, {'id': 'ssl-verify-none', 'title': 'TLS peer verification disabled', 'severity': 'high', 'category': 'tls', 'kind': 'eq', 'key': 'ssl_options.verify', 'values': ['verify_none'], 'good': 'verify_peer', 'fix': 'Set ssl_options.verify=verify_peer.'}, {'id': 'ssl-fail-no-cert', 'title': 'Clients without cert still accepted', 'severity': 'medium', 'category': 'tls', 'kind': 'eq', 'key': 'ssl_options.fail_if_no_peer_cert', 'values': ['false'], 'good': 'true', 'fix': 'Set fail_if_no_peer_cert=true for mTLS.'}, {'id': 'tls-versions', 'title': 'Weak TLS versions allowed', 'severity': 'medium', 'category': 'tls', 'kind': 'contains', 'key': 'ssl_options.versions', 'values': ['tlsv1.0', 'tlsv1.1'], 'good': 'tlsv1.2,tlsv1.3', 'fix': 'Allow only TLS 1.2+ (tlsv1.2, tlsv1.3).'}, {'id': 'ssl-cacert-missing', 'title': 'No CA cert for TLS', 'severity': 'medium', 'category': 'tls', 'kind': 'missing', 'key': 'ssl_options.cacertfile', 'values': [], 'good': '/etc/rabbitmq/ssl/ca.pem', 'fix': 'Configure ssl_options.cacertfile.'}, {'id': 'ssl-cert-missing', 'title': 'No server cert for TLS', 'severity': 'medium', 'category': 'tls', 'kind': 'missing', 'key': 'ssl_options.certfile', 'values': [], 'good': '/etc/rabbitmq/ssl/server.pem', 'fix': 'Configure ssl_options.certfile/keyfile.'}, {'id': 'cluster-partition', 'title': 'Cluster partition handling is ignore', 'severity': 'high', 'category': 'cluster', 'kind': 'eq', 'key': 'cluster_partition_handling', 'values': ['ignore'], 'good': 'pause_minority', 'fix': 'Use pause_minority or autoheal, never ignore.'}, {'id': 'erlang-cookie', 'title': 'Erlang cookie in config / weak', 'severity': 'critical', 'category': 'cluster', 'kind': 'contains', 'key': 'erlang_cookie', 'values': ['demo', 'changeme', 'secret'], 'good': '', 'fix': 'Keep the Erlang cookie secret, long, and out of repos.'}, {'id': 'disk-free-limit', 'title': 'Disk free limit too low', 'severity': 'medium', 'category': 'dos', 'kind': 'lt', 'key': 'disk_free_limit', 'values': ['1000000000'], 'good': '2000000000', 'fix': 'Set disk_free_limit to at least ~2GB / relative value.'}, {'id': 'mem-watermark', 'title': 'Memory high watermark too high', 'severity': 'medium', 'category': 'dos', 'kind': 'gt', 'key': 'vm_memory_high_watermark.relative', 'values': ['0.8'], 'good': '0.6', 'fix': 'Keep vm_memory_high_watermark around 0.6.'}, {'id': 'max-message-size', 'title': 'No max message size', 'severity': 'medium', 'category': 'dos', 'kind': 'missing', 'key': 'max_message_size', 'values': [], 'good': '16777216', 'fix': 'Set max_message_size to bound abuse.'}, {'id': 'channel-max', 'title': 'channel_max unlimited/high', 'severity': 'low', 'category': 'dos', 'kind': 'gt', 'key': 'channel_max', 'values': ['2047'], 'good': '1024', 'fix': 'Cap channel_max.'}, {'id': 'heartbeat-low', 'title': 'Heartbeat too low / disabled', 'severity': 'low', 'category': 'network', 'kind': 'eq', 'key': 'heartbeat', 'values': ['0'], 'good': '60', 'fix': 'Set heartbeat=60.'}, {'id': 'connection-max', 'title': 'No connection limit', 'severity': 'low', 'category': 'dos', 'kind': 'missing', 'key': 'connection_max', 'values': [], 'good': '1000', 'fix': 'Set connection_max where supported / via limits.'}, {'id': 'auth-mechanisms', 'title': 'PLAIN auth mechanism only', 'severity': 'medium', 'category': 'auth', 'kind': 'eq', 'key': 'auth_mechanisms.1', 'values': ['PLAIN'], 'good': 'EXTERNAL', 'fix': 'Prefer EXTERNAL (mTLS) or strong mechanisms over PLAIN.'}, {'id': 'password-hashing', 'title': 'Weak password hashing module', 'severity': 'medium', 'category': 'auth', 'kind': 'contains', 'key': 'password_hashing_module', 'values': ['rabbit_password_hashing_sha256'], 'good': 'rabbit_password_hashing_sha512', 'fix': 'Use SHA-512 password hashing.'}, {'id': 'log-level', 'title': 'Log level debug in production', 'severity': 'low', 'category': 'logging', 'kind': 'eq', 'key': 'log.file.level', 'values': ['debug'], 'good': 'info', 'fix': 'Use info/warning in production.'}, {'id': 'log-missing', 'title': 'File logging not configured', 'severity': 'low', 'category': 'logging', 'kind': 'missing', 'key': 'log.file', 'values': [], 'good': '/var/log/rabbitmq/rabbit.log', 'fix': 'Configure log.file and rotate it.'}, {'id': 'prometheus-all', 'title': 'Prometheus endpoint on all interfaces', 'severity': 'medium', 'category': 'network', 'kind': 'contains', 'key': 'prometheus.tcp.ip', 'values': ['0.0.0.0'], 'good': '127.0.0.1', 'fix': 'Bind Prometheus/metrics to localhost.'}, {'id': 'mqtt-plain', 'title': 'MQTT plain listener enabled', 'severity': 'medium', 'category': 'network', 'kind': 'present', 'key': 'mqtt.listeners.tcp.default', 'values': [], 'good': '', 'fix': 'Use MQTT over TLS only if MQTT is needed.'}, {'id': 'stomp-plain', 'title': 'STOMP plain listener enabled', 'severity': 'medium', 'category': 'network', 'kind': 'present', 'key': 'stomp.listeners.tcp.default', 'values': [], 'good': '', 'fix': 'Use STOMP over TLS only if needed.'}, {'id': 'web-mqtt-plain', 'title': 'Web MQTT plain listener', 'severity': 'low', 'category': 'network', 'kind': 'present', 'key': 'web_mqtt.tcp.port', 'values': [], 'good': '', 'fix': 'Prefer web_mqtt.ssl.'}, {'id': 'default-vhost', 'title': 'Default vhost / in use', 'severity': 'low', 'category': 'auth', 'kind': 'eq', 'key': 'default_vhost', 'values': ['/'], 'good': 'app', 'fix': 'Use a named vhost per application.'}, {'id': 'default-permissions', 'title': 'Default user has full permissions', 'severity': 'high', 'category': 'auth', 'kind': 'eq', 'key': 'default_permissions.configure', 'values': ['.*'], 'good': '^app-', 'fix': 'Scope permissions with anchored regexes, not .*.'}, {'id': 'hipe', 'title': 'HiPE enabled (legacy)', 'severity': 'info', 'category': 'ops', 'kind': 'eq', 'key': 'hipe_compile', 'values': ['true'], 'good': 'false', 'fix': 'HiPE is removed/legacy; keep it off.'}, {'id': 'tcp-listen-options', 'title': 'No TCP backlog / nodelay tuning', 'severity': 'info', 'category': 'network', 'kind': 'missing', 'key': 'tcp_listen_options.backlog', 'values': [], 'good': '128', 'fix': 'Tune tcp_listen_options for your load.'}, {'id': 'frame-max', 'title': 'frame_max too large', 'severity': 'low', 'category': 'dos', 'kind': 'gt', 'key': 'frame_max', 'values': ['1048576'], 'good': '131072', 'fix': 'Keep frame_max at the default 131072.'}, {'id': 'queue-index-embed', 'title': 'queue_index_embed_msgs_below too high', 'severity': 'info', 'category': 'dos', 'kind': 'gt', 'key': 'queue_index_embed_msgs_below', 'values': ['4096'], 'good': '4096', 'fix': 'Keep the default embed threshold.'}, {'id': 'anonymous-login', 'title': 'Anonymous login plugin hint', 'severity': 'critical', 'category': 'auth', 'kind': 'contains', 'key': 'auth_backends', 'values': ['anonymous'], 'good': 'rabbit_auth_backend_internal', 'fix': 'Never enable anonymous auth in production.'}, {'id': 'ldap-ssl-off', 'title': 'LDAP auth without SSL', 'severity': 'high', 'category': 'auth', 'kind': 'eq', 'key': 'auth_ldap.use_ssl', 'values': ['false'], 'good': 'true', 'fix': 'Use LDAPS for the LDAP auth backend.'}, {'id': 'oauth-missing', 'title': 'No OAuth2 / SSO for management', 'severity': 'info', 'category': 'auth', 'kind': 'missing', 'key': 'management.oauth_enabled', 'values': [], 'good': 'true', 'fix': 'Consider OAuth2 SSO for the management UI.'}, {'id': 'definitions-import', 'title': 'Definitions auto-import from file', 'severity': 'medium', 'category': 'ops', 'kind': 'present', 'key': 'definitions.import_backend', 'values': [], 'good': '', 'fix': 'Review auto-imported definitions; they can create users.'}]

def norm_key(k):
    return re.sub(r"[^a-z0-9.]","",k.strip().lower().replace("_","-").replace("-","_")) if False else k.strip().lower().replace("-","_")
# canonical: lower-case, '-' -> '_', keep dots for dotted keys
def canon(k):
    return k.strip().strip('"').strip("'").lower().replace("-","_")

def redact(text):
    if not text: return ""
    out=str(text)
    out=re.sub(r"(?i)\b(password|passwd|privatekey|presharedkey|secret|cookie|token)\b\s*[=:]\s*\S+",r"\1=[REDACTED]",out)
    out=re.sub(r"[A-Za-z0-9+/]{40,}={0,2}","[REDACTED]",out)
    return " ".join(out.split())[:220]

def parse(text):
    """Return dict canon_key -> list of raw values (strings)."""
    data={}
    for raw in (text or "").splitlines():
        line=raw.strip()
        if not line or line.startswith(("#",";")): continue
        if line.startswith("[") and line.endswith("]"): continue
        line=line.split(" #",1)[0].split(" ;",1)[0].strip()
        if "=" in line:
            k,v=line.split("=",1)
        elif ":" in line and "://" not in line:
            k,v=line.split(":",1)
        else:
            parts=line.split(None,1)
            k=parts[0]; v=parts[1] if len(parts)>1 else ""
        k=canon(k); v=v.strip().strip(",")
        if k: data.setdefault(k,[]).append(v)
    return data

def _num(v):
    m=re.search(r"-?\d+(\.\d+)?",str(v).replace(",",""))
    return float(m.group()) if m else None

def _triggered(rule,data):
    vals=data.get(canon(rule["key"]),[])
    kind=rule["kind"]; targets=[str(t).lower() for t in rule["values"]]
    if kind=="missing": return not vals
    if kind=="missing_or_empty": return (not vals) or all(not v.strip() for v in vals)
    if kind=="present": return bool(vals)
    if kind=="duplicate": return len(vals)>1
    if not vals: return False
    low=[v.lower().strip().strip('"').strip("'") for v in vals]
    if kind=="eq": return any(v in targets for v in low)
    if kind=="contains": return any(t in v for v in low for t in targets)
    if kind=="notin_contains": return not any(t in v for v in low for t in targets)
    if kind in ("lt","gt"):
        lim=float(targets[0])
        for v in vals:
            n=_num(v)
            if n is None: continue
            if kind=="lt" and n<lim: return True
            if kind=="gt" and n>lim: return True
        return False
    return False

def audit_text(text,name="Audit"):
    text=text or ""
    data=parse(text)
    findings=[]
    for rule in RULES:
        if _triggered(rule,data):
            vals=data.get(canon(rule["key"]),[])
            ev=f"{rule['key']}={vals[0]}" if vals else f"{rule['key']} is missing"
            findings.append({"id":rule["id"],"title":rule["title"],
                "severity":rule["severity"],"category":rule["category"],
                "fix":rule["fix"],"evidence":redact(ev)})
    if not text.strip():
        findings.append({"id":"empty-input","title":"Empty input","severity":"info",
            "category":"input","fix":"Paste a config / answers to audit.","evidence":""})
    findings.sort(key=lambda f:(SEVERITY_ORDER[f["severity"]],f["id"]))
    score=max(0,100-sum(SEVERITY_POINTS[f["severity"]] for f in findings))
    grade="A" if score>=90 else "B" if score>=75 else "C" if score>=60 else "D" if score>=40 else "F"
    cats={}
    for rule in RULES: cats.setdefault(rule["category"],{"total":0,"failed":0})
    for rule in RULES: cats[rule["category"]]["total"]+=1
    for f in findings:
        if f["category"] in cats: cats[f["category"]]["failed"]+=1
    for c in cats.values():
        c["score"]=round(100*(c["total"]-c["failed"])/c["total"]) if c["total"] else 100
    return {"name":name or "Audit","score":score,"grade":grade,
             "findings":findings,"categories":cats,
             "summary":{"keys_found":len(data),"rules_checked":len(RULES),
                         "findings":len(findings)}}
