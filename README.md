# RabbitMQ Config Security Auditor

Offline RabbitMQ rabbitmq.conf security auditor: guest user, TLS, management UI, cluster and limits. Flask UI + CLI.



By **KADIM Mohamed**. Defensive/offline only: it analyses text you provide
from your own systems, never connects to any server, needs no credentials,
redacts secret-looking values, and never stores the raw input.

![KADIM Mohamed](static/signature.svg)

## Run the web UI (port 3131)

```bash
pip install -r requirements.txt
python app.py          # http://127.0.0.1:3131
```

## CLI

```bash
python cli.py --demo good
python cli.py --demo bad
python cli.py --file my-config.txt --out report.md
python cli.py --list
```

## Tests

```bash
pip install -r requirements-dev.txt
python -m pytest -q
```

## Checks (36)

- [critical] Default guest user not deleted (auth)
- [high] loopback_users allows guest locally (auth)
- [high] Management UI on all interfaces (network)
- [high] Management SSL not enabled (tls)
- [medium] Plain AMQP listener enabled (tls)
- [high] TLS peer verification disabled (tls)
- [medium] Clients without cert still accepted (tls)
- [medium] Weak TLS versions allowed (tls)
- [medium] No CA cert for TLS (tls)
- [medium] No server cert for TLS (tls)
- [high] Cluster partition handling is ignore (cluster)
- [critical] Erlang cookie in config / weak (cluster)
- [medium] Disk free limit too low (dos)
- [medium] Memory high watermark too high (dos)
- [medium] No max message size (dos)
- [low] channel_max unlimited/high (dos)
- [low] Heartbeat too low / disabled (network)
- [low] No connection limit (dos)
- [medium] PLAIN auth mechanism only (auth)
- [medium] Weak password hashing module (auth)
- [low] Log level debug in production (logging)
- [low] File logging not configured (logging)
- [medium] Prometheus endpoint on all interfaces (network)
- [medium] MQTT plain listener enabled (network)
- [medium] STOMP plain listener enabled (network)
- [low] Web MQTT plain listener (network)
- [low] Default vhost / in use (auth)
- [high] Default user has full permissions (auth)
- [info] HiPE enabled (legacy) (ops)
- [info] No TCP backlog / nodelay tuning (network)
- [low] frame_max too large (dos)
- [info] queue_index_embed_msgs_below too high (dos)
- [critical] Anonymous login plugin hint (auth)
- [high] LDAP auth without SSL (auth)
- [info] No OAuth2 / SSO for management (auth)
- [medium] Definitions auto-import from file (ops)

## License

MIT — see [LICENSE](LICENSE).
