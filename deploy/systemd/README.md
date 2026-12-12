# Advanced: bare-metal install (systemd) instead of Docker

The supported install is `./setup.sh` (Docker Compose). This folder is only for running the orchestrator
directly on a host with a Python virtualenv. Paths below assume the project in /opt/aspm and a user `aspm`.

# Run the ASPM scheduler as a service (VM-1)

Before enabling the service, check by hand (venv active, DOJO_TOKEN exported):

    aspm doctor                  # everything OK except WARNs you accept
    aspm assets sync
    aspm schedule due            # what WOULD start now, and why the rest waits
    aspm daemon --once           # one scheduling pass; waits for the jobs it started, then exits
    aspm runs list

IMPORTANT: the scheduler scans EVERY asset tagged scan:* in Dojo. Only tag assets you are
authorised to scan. With <= 8 GB RAM set `concurrency.global: 1` in config/aspm.yml.

Use `aspm` in any new terminal (the service runs by absolute path; your shell does not know the
command until the venv is active, which is why `aspm` said "command not found" after a reboot):

    mkdir -p ~/.local/bin
    install -m 755 /opt/aspm/deploy/bin/aspm ~/.local/bin/aspm
    # log out and in once; then, from any folder:
    aspm doctor

The launcher uses the project's venv and loads secrets/aspm.env (never overriding variables you
already exported). Without it: `cd /opt/aspm && . .venv/bin/activate` before every session.

Install:

    cp deploy/systemd/aspm.env.example secrets/aspm.env
    nano secrets/aspm.env && chmod 600 secrets/aspm.env
    sudo cp deploy/systemd/aspm.service /etc/systemd/system/aspm.service   # edit user/paths first
    sudo systemctl daemon-reload
    sudo systemctl enable --now aspm

Operate:

    systemctl status aspm
    journalctl -u aspm -f                   # live log (job starts/finishes, alerts)
    sudo systemctl restart aspm             # after changing config/aspm.yml or the code
    sudo systemctl stop aspm                # waits up to scheduler.shutdown_wait for running jobs
    aspm runs list ; aspm schedule due ; tail data/alerts.log

Notes
 - Stopping the service while a long scan runs leaves that run 'running' until it is recovered
   as stale (12 h) and the scan container may keep running. Prefer stopping between scans.
 - Alerts always go to data/alerts.log; they are emailed once notify.smtp / notify.to in
   config/aspm.yml are real values (example.com counts as unconfigured). Test: aspm notify test
