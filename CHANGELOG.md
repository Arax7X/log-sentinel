# Changelog

## Unreleased

- RFC 5424 lines, as log servers forward them, are read. Before, their logins were not counted.
- `journalctl -o json` output is read. Before, it gave a clean score with nothing counted.
- `--window MINUTES` counts a burst only when the attempts are that close together.
- Starting a libvirt or Proxmox virtual machine is no longer reported as promiscuous mode.
- Removing a user such as `paddy` from `sudo` is no longer reported as granting admin rights.
- Promiscuous mode is also found in the message newer kernels write.
- Attempts from an IPv6 address ending in `::` are counted for that address.
- Redirected output on Windows no longer crashes on names with letters outside its codepage.
- Cutting the output short, as with `| head`, no longer ends in an error.
- Loading an unsigned kernel module is reported.
- A network card in promiscuous mode is reported.
- A replaced root crontab is reported.
- A root login that used a password is reported, even with no failures before it.
- A change of the root password is reported.
- Deleted accounts are reported.
- A new or changed account with user number 0 is reported: it is a second root.
- An account created straight into the `sudo` or `wheel` group, as with `useradd -G sudo`, is reported as granting admin rights.
- A warning says so when a file holds no login, SSH or sudo lines, instead of a clean score on its own.
- Several logs can be given at once, such as `auth.log` and its rotated copies, and `-` reads standard input.
- `--allow` now also keeps trusted networks out of the root login, targeted account and mostly-failed findings, which name no address.
- Can be installed with pipx or pip, which adds a `log-sentinel` command.
- `--csv` exports findings for spreadsheets.
- `--markdown` prints a table of findings.
- Reports an account guessed from many addresses, each too quiet to count as a burst.
- Reports failed `su` attempts.
- `sudo` refusals (`user NOT in sudoers`, `command not allowed`) are reported, and refused commands no longer count as commands run.
- Attempts against a server that only allows keys, logged as `Connection closed by authenticating user ... [preauth]`, are now counted.
- `--allow` with an IPv4 network also covers the same address written as `::ffff:10.0.0.1`.
- A login after repeated failures now names the account that got in.
- Keys offered before a successful key login are no longer counted as failed logins.
- rsyslog "message repeated N times" lines are counted N times instead of not at all.
- A user name holding a Unicode line separator can no longer add a made-up log line to the report,
  and a user name that copies a log message is no longer counted as one.
- `--allow` no longer counts hidden findings in the score.
- `--allow CIDR` leaves out findings from trusted networks.
- One `usermod` grant is counted once.
- Reports accounts added to `sudo` or `wheel`.
- Reports wrong sudo passwords.
- Reports newly created accounts.
- The text report says which address each finding is about
- `--burst 0` is refused
- A compressed log is refused instead of being reported as clean
- A login that succeeds after repeated failures from the same address is flagged
- Successful logins no longer count towards a burst from one address

## 0.1.0

- Initial offline SSH and sudo log analyzer
- Source-IP burst and root-login findings
- Text and JSON summaries
