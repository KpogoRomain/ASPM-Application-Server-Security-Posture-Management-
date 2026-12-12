# Troubleshooting

First look: `./aspmctl status` and `./aspmctl logs`. For a service: `docker compose logs <service> --tail 200`
(services: orchestrator, nginx, uwsgi, celeryworker, celerybeat, initializer, postgres, valkey, dtrack-apiserver, dtrack-frontend, dtrack-postgres).

**setup.sh: "cannot talk to the Docker daemon".** Start Docker; add your user to the group: `sudo usermod -aG docker $USER`, log out and in.

**setup.sh refuses to run with sudo.** On purpose: files and the `aspm` command link would belong to root. Add yourself to the docker group
(`sudo usermod -aG docker $USER`, log out and in) and run `./setup.sh` as yourself. Be aware that docker-group membership is itself
root-equivalent on that machine (docs/SECURITY.md). `ASPM_ALLOW_SUDO=1` overrides the check.

**"Docker Compose ... too old".** Install the compose plugin 2.24 or newer from Docker's own repository (distribution packages are often older).

**Dependency-Track: clicking Login does nothing (UI reachable from another computer).** The DT web page calls its API *from your browser*, at the address stored in
`DT_API_BASE_URL`. In the browser dev tools (Network tab) look at the failing `.../api/v1/user/login` request: its host must be the **server's** address, the same one you typed to open the page.
If it is your own computer's address (or a docker/VM-internal one), that is the cause: the page is calling the wrong machine. Fix: put the right address in `.env`, then recreate the containers:
`sed -i "s#^BROWSER_HOST=.*#BROWSER_HOST='1.2.3.4'#; s#^DT_API_BASE_URL=.*#DT_API_BASE_URL='http://1.2.3.4:8081'#; s#^DD_SITE_URL=.*#DD_SITE_URL='http://1.2.3.4:8080'#" .env && docker compose up -d`
(or re-run `./setup.sh` and answer the address question). Still nothing? From your laptop run `curl http://1.2.3.4:8081/api/version`: no answer means a firewall
(`sudo ufw allow 8080,8081,8082/tcp`) or the wrong ports. Hard-refresh the page (Ctrl+Shift+R) after the change.

**Image pull fails with "network is unreachable" on an IPv6 address (cloudfront / registry).** The machine resolves registry names to IPv6 but has no IPv6 route. setup.sh retries
automatically (downloads resume). If it keeps failing, fix the route or disable IPv6 for Docker's lookups (`sudo sysctl -w net.ipv6.conf.all.disable_ipv6=1`), then re-run `./setup.sh`.

**"failed to mkdir ... aspm_defectdojo_media ... file exists".** Docker race when several containers create the same new volume at once. setup.sh starts containers one at a time and retries; if you start by hand: `COMPOSE_PARALLEL_LIMIT=1 docker compose up -d`.

**Image pull fails.** Check network/proxy. A tag in `versions.env` may not exist: `docker manifest inspect <image:tag>`. DefectDojo images come from
`DD_IMAGE_REGISTRY` (default docker.io).

**Orchestrator image build fails at `docker compose version`.** The `docker:<n>-cli` base image lacks the compose plugin at the expected path.
Set `DOCKER_CLI_IMAGE` in `versions.env` to another `docker:<version>-cli` tag and re-run setup.

**"port is already allocated".** Another program uses 8080/8081/8082. Re-run `./setup.sh`, answer *yes* to changing ports.

**Bootstrap: "DefectDojo refused the admin login".** Typically you reinstalled and deleted `.env` but kept the Docker volumes, so the database still
has the *old* admin password. Use that password in `.env` as `DD_ADMIN_PASSWORD`, or reset it:
`docker compose exec uwsgi python manage.py changepassword admin`. Starting from scratch (destroys all data):
`docker compose down -v`, delete `.env`, run setup again.

**Bootstrap: "did not become ready".** First start of DefectDojo (database migrations) or Dependency-Track can take 5-10 minutes on a small machine.
`docker compose logs initializer uwsgi dtrack-apiserver`. Re-running `./setup.sh` is safe.

**Dependency-Track keeps restarting / is killed.** Not enough memory: `docker compose logs dtrack-apiserver`, `dmesg | grep -i oom`. Set `DT_API_MEM=4g` minimum
(more if you can) in `.env`, or do not install it (`./setup.sh`, choose none).

**"Compatibility test failed" at the end of setup.** ASPM's calls to DefectDojo's API are checked by `diagnostics/dojo_smoke_test.py` (T1-T8). The failing step is
printed. DefectDojo 3.x changed several internals compared to the 2.x line ASPM was first verified on: please report the output (without tokens) as an issue,
and meanwhile do not rely on the failing feature (enrichment of EPSS/KEV, or reimport). Re-run it: `./aspmctl shell`, then
`DOJO_URL=http://defectdojo:8080 DOJO_TOKEN=<admin token> python /opt/aspm/diagnostics/dojo_smoke_test.py`.

**Orchestrator log says "ASPM is waiting: DOJO_TOKEN is empty".** The token was not created. See POST_INSTALL section 2e, then `./aspmctl up`.

**`aspm doctor`: "docker unreachable" or scans fail with mount errors.** The data folder must be mounted at the same path inside and outside the container;
setup.sh does this. If you moved the folder, re-run `./setup.sh` (it rewrites `ASPM_DATA_DIR`). Check `ls -ld /var/run/docker.sock`.

**`aspm assets add` says "permission denied".** Creating/editing products needs the Maintainer role; scanning alone only needs Writer. Re-run `./setup.sh` and answer *yes* to
"Let ASPM create and edit assets from the command line?" (it promotes the service account), or use `--ask-token` once with an administrator's token.

**"scan:x is set but nothing can be scanned".** The tool needs a target the asset does not have (zap needs a pre-production URL, trivy a repo or images, gvm hosts).
`aspm assets scans <asset>` shows what each scan needs; add the target with `aspm assets edit`, or drop the scan with `aspm assets scan-remove`.

**A Dependency-Track alert has an empty destination / no alert types.** Setups from before this was fixed created the rules but Dependency-Track kept only their names. Run `./setup.sh --yes --accept-scan-policy --skip-pull` once: the rules are found and completed.

**A catalogue tool is never scanned / its asset shows a configuration error.** Its image is still `:PIN`: `aspm pin --list`, then `aspm pin <tool> <version>`, `aspm restart`.

**"expected output ... is missing" for a catalogue tool.** The tool wrote no file where the manifest says. Run `aspm run <asset> --tool <tool> --dry-run` and read the command; check the tool's flags with `docker run --rm <image> --help`.
Tools that print their report need `stdout_to:` on their scan step (setup adds it for the ones that are known to).

**"Dojo does not know this scan type".** `dojo_scan_type` must match the name in your DefectDojo's Import Scan dropdown exactly. Edit it in `tools/<tool>.yml`
(setup printed the closest match). Re-check any time: `aspm shell`, then `python /opt/aspm/catalog.py --tools-dir /app/tools check-scan-types --url http://defectdojo:8080` (your Dojo's URL if external).

**A scan fails.** `./aspmctl runs list`, then `runs show <id>` and `runs logs <id>`. Re-run by hand with `--dry-run` to see the exact command.
Common causes: target unreachable from Docker (use real addresses, not `localhost`), WPScan without token or over the free quota, ZAP out of memory.

**Greenbone step: "mkdir: cannot create directory 'greenbone/socket': Permission denied".** `./greenbone` had been created by Docker as root. Current setup.sh repairs this by itself;
on an install made with an older version run `sudo chown $USER greenbone` once, then `./setup.sh --gvm-init`.

**Greenbone: scan times out / "not ready".** The feed is still loading (30-90+ minutes the first time). Check in the Greenbone UI: Administration > Feed Status.
`./setup.sh --gvm-init` repeats the initialisation.

**Report PDF has missing characters.** Install fonts for your language in the orchestrator image (add a `fonts-*` package to the `apt-get install` line in `Dockerfile`), rebuild: `docker compose build orchestrator && ./aspmctl up`.

**I changed `config/aspm.yml` / a manifest and nothing happened.** `./aspmctl restart`.

**Start over completely.** `docker compose down -v`, `rm -rf .env config/aspm.yml tools data greenbone`, `./setup.sh`. This deletes all findings.

**DefectDojo does not send mail.** Check `dojo/extra.env`: `DD_EMAIL_URL=smtp+tls://user%40example.com:password@host:587` (`smtp+ssl` for 465, `smtp` for none; `@` in the user name must be `%40`).
After changing it: `docker compose up -d` (recreates the Dojo containers). Test: `docker compose exec uwsgi python manage.py shell -c "from django.core.mail import send_mail; send_mail('t','t','from@example.com',['you@example.com'])"`.
Then check Configuration > System Settings: mail notifications enabled and "Mail notifications to" filled.

**Dependency-Track sends no alert mail.** Administration > Configuration > Email must be enabled with your SMTP server; Notifications > Alerts shows the two ASPM rules.
Use the alert's test button. `aspm logs dtrack-apiserver` shows SMTP errors.

**E-mail is not sent.** `./aspmctl notify test` prints the error. "STARTTLS extension not supported": your server has no STARTTLS, use encryption `none` (internal relay only) or
port 465 with `ssl`. "certificate verify failed": the server uses a private or self-signed certificate (not supported, see POST_INSTALL "SMTP"). "authentication failed": wrong
credentials, or the provider needs an app password / has SMTP AUTH disabled. Edit the `smtp:` line in `config/aspm.yml` (`ssl:`, `starttls:`) and `./aspmctl restart`, or re-run `./setup.sh`.
