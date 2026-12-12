# Security notes: what you are trusting

1. **Docker socket.** The orchestrator container mounts `/var/run/docker.sock` to start scanner containers. Anything that controls that container
   controls Docker on the host, which means root on the machine. Run ASPM on a dedicated VM or host, not next to unrelated workloads.
   Only the orchestrator has the socket; DefectDojo and Dependency-Track do not. (Alternative if this is unacceptable: a rootless Docker or a
   socket proxy that allows only container create/start/remove. Not provided here.)
2. **Network exposure.** By default DefectDojo and Dependency-Track listen on 127.0.0.1 only. If you expose them (`DD_BIND=0.0.0.0`), they speak plain HTTP:
   put a TLS reverse proxy (nginx, Caddy, Traefik) in front and a firewall that limits who can reach it. Set `DD_ALLOWED_HOSTS` in `.env` to your host name instead of `*`.
3. **Dojo service account.** With asset management on (the default) ASPM's Dojo account is a *Maintainer*: it can create and edit products and product types, but not delete them (that is *Owner*). Answer *no* in setup to keep it at *Writer* (scans only).
   The orchestrator still never holds an administrator token: `--ask-token` prompts for one per command and does not store it.
4. **Secrets.** `.env` (mode 600) holds all passwords and tokens in clear text. It is git-ignored: keep it that way, back it up somewhere safe, never paste it into tickets.
   The Dojo token ASPM uses belongs to a *Writer* service account, not an admin. Rotate tokens if a machine is retired.
5. **Authorised scanning only.** ASPM actively scans the targets you register. Production is scanned passively; ZAP, Nuclei "standard" and GVM are intrusive: preprod and your own servers only.
   A scan from inside your network is not an outside-in test.
6. **Supply chain.** Versions of DefectDojo, Dependency-Track, databases and scanners are pinned (images by tag, some by digest). Pick versions deliberately and read release notes when you bump them.
   DefectDojo's own compose defaults to `registry.defectdojo.com`, which records pulls; this install uses Docker Hub unless you change `DD_IMAGE_REGISTRY`.
7. **Data.** Findings describe your weaknesses. Treat DefectDojo, the reports and `./backups` as confidential; encrypt the backup copies.
8. **Reporting a vulnerability in ASPM itself.** Tell the maintainers privately before opening a public issue.
