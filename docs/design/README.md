# Design notes and decision log (historical)

These files are the engineering record of how ASPM was designed and built (decisions D1-D46, report
decisions R1-R14, phase-by-phase status). They are kept because the *reasons* behind the design are
valuable when you change it.

They describe the project as it was first built and verified by hand on a single VM. Some details are
superseded by the container-based installer (setup.sh, docker-compose.yml, `aspm bootstrap`,
`tools-available/` + `tools/`): where a design note says "copy files manually", "systemd" or `tools/`,
read the top-level README and docs/ instead. Personal data (e-mails, internal IPs, user names) was removed.

Start with ASPM_05 (what was built and verified), then ASPM_00 (decisions).
