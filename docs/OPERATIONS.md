# Operating ASPM

## Resources

| Selection | RAM | Disk |
|---|---|---|
| DefectDojo only | 4 GB | 20 GB |
| + Dependency-Track | 12 GB minimum, 16 GB recommended (its API server alone is given 4-6 GB) | 40 GB |
| + Greenbone | + 4-6 GB while a scan runs | about 60 GB free for images and feeds |
| + ZAP | + about 4 GB while a scan runs | |

With less RAM, lower `concurrency.global` in `config/aspm.yml` (setup.sh does it automatically under 12 GB). Scan results older than
`retention.raw_outputs_days` (14) are deleted automatically; findings live in DefectDojo.

## Everyday

`./aspmctl status`, `./aspmctl logs [service]`, `./aspmctl restart` (after editing `config/aspm.yml` or `tools/`), `./aspmctl up`, `./aspmctl down`.
**Never** `docker compose down -v` (or `docker volume prune`): it deletes the DefectDojo and Dependency-Track databases and Greenbone's feed.

## Changing settings

Re-run `./setup.sh`: every question shows the current value as the default, existing passwords and tokens are kept, the previous `.env` and
`config/aspm.yml` are saved as `.bak-<date>`. Your own edits in `tools/*.yml` are never overwritten. Direct edits to `config/aspm.yml` are
fine but are replaced the next time setup.sh runs (the backup is next to it).

## Reboot or power loss

Everything comes back by itself, provided the Docker service starts at boot (`sudo systemctl enable docker`; the default on most distributions, and setup.sh warns if not).

* Every long-running container has `restart: unless-stopped`: DefectDojo, Dependency-Track, their databases and the orchestrator restart with Docker. Allow
  **2-5 minutes** for DefectDojo and **5-10 minutes** for Dependency-Track before the pages answer; a few services may restart once or twice while their database starts.
* Findings and settings live in Docker volumes and in `data/`, so they survive. PostgreSQL recovers after a power cut on its own; backups (`aspm backup`) are your protection against rarer disk damage.
* **Scans:** the scheduler keeps no memory except `data/state.db`. A scan interrupted by the outage is marked failed at start-up and retried; scans that fell due while the
  server was off run once when it is back (most overdue first, within the concurrency limit and each tool's time window). There is no catch-up burst of missed periods.
  Alerts are only sent after repeated failures, so a normal reboot does not trigger any.
* Greenbone is started per scan, so it needs nothing after a reboot.
* Not restarted: anything you stopped yourself with `aspm down` (or `docker compose stop`/`down`) before the reboot. Run `aspm up`.
* If the server gets a different IP address after the reboot (DHCP), Dependency-Track's login stops working: give the server a static address or a DHCP reservation
  (see TROUBLESHOOTING: login does nothing).
* Check afterwards: `aspm status`.

## Backups

```bash
./aspmctl backup        # ./backups/defectdojo-<date>.sql.gz, dependency-track-<date>.sql.gz, state-<date>.db
```

Schedule it (`crontab -e`: `15 2 * * * cd /path/to/aspm && ./aspmctl backup`), keep copies **off this machine**, delete old ones.
Also keep `.env` somewhere safe: without `DD_SECRET_KEY` / `DD_CREDENTIAL_AES_256_KEY` a restored DefectDojo cannot decrypt stored credentials.

Restore DefectDojo (do a rehearsal on a scratch machine before you need it):

```bash
docker compose stop nginx uwsgi celerybeat celeryworker
docker compose exec -T postgres psql -U defectdojo -d postgres -c 'DROP DATABASE defectdojo' -c 'CREATE DATABASE defectdojo OWNER defectdojo'
gunzip -c backups/defectdojo-<date>.sql.gz | docker compose exec -T postgres psql -U defectdojo defectdojo
docker compose up -d
```

Dependency-Track is the same with service `dtrack-postgres`, user and database `dtrack`, and `dtrack-apiserver` instead of the Dojo services.
The orchestrator's `state.db` (run history) is a plain file in `data/`; losing it only loses history.

## Updating

```bash
./aspmctl backup
./aspmctl update        # git pull + setup.sh --yes: new pinned versions, new images, bootstrap, compatibility test
```

Versions are pinned in `versions.env`. To move DefectDojo to another release: check the tag exists
(`docker manifest inspect docker.io/defectdojo/defectdojo-django:<tag>`), **read DefectDojo's upgrade notes for every release in between**
(database migrations run automatically at start and cannot be undone: that is what the backup is for), edit `DD_VERSION`, run `./aspmctl update`.
The compatibility test at the end of setup tells you whether ASPM's API calls still work. Scanner versions are the `image:` lines in `tools/*.yml`.
Dependency-Track: stay on the same major line (4.x) unless you have tested another.

## Moving to another machine

Copy the repository folder (with `.env`, `config/`, `tools/`, `data/`), restore the database dumps as above, then run `./setup.sh` **interactively** and check the address question: the old server's address is stored in `.env` (`BROWSER_HOST`, `DT_API_BASE_URL`) and is wrong on the new machine. (Unattended: `BROWSER_HOST=<new-ip> ./setup.sh --yes --accept-scan-policy`.)

## Uninstall

```bash
docker compose down            # keeps data
docker compose down -v         # DESTROYS DefectDojo / Dependency-Track data
(cd greenbone && docker compose -f docker-compose.yml -f docker-compose.override.yml down -v)   # if installed
```
Then delete the folder. Scanner images: `docker image prune -a` (review what it removes first).
