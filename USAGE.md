# LogSentinel

LogSentinel is an offline Linux authentication-log analyzer for detecting repeated SSH failures, root-login attempts, sudo activity, and source-IP bursts.

## Use cases

- Review SSH authentication anomalies
- Identify repeated source addresses
- Track sudo command volume
- Generate local JSON summaries for scripts

The tool is read-only and does not send log data to a remote service.

## Usage

```bash
python3 log_sentinel.py /var/log/auth.log
python3 log_sentinel.py /var/log/secure --burst 10 --json
```

Try it with the bundled sample:

```bash
python3 log_sentinel.py examples/auth.log
```

## Development

```bash
python3 -m unittest test_log_sentinel.py
python3 -m py_compile log_sentinel.py
```

## Newer findings

Also reports new accounts, failed sudo passwords, refused `sudo` commands, failed `su`, accounts added to `sudo` or `wheel`, accounts with user number 0, root logins that used a password, and one account guessed from many addresses.

## In pipelines

```sh
log-sentinel /var/log/auth.log.2.gz --fail-on medium
```

`--fail-on` sets the lowest severity that gives exit status 1: high (default), medium, low or never.

Rotated `.gz` logs can be read directly.

## Several logs, or a pipe

```sh
log-sentinel /var/log/auth.log*
journalctl -u ssh -u sshd | log-sentinel -
```

Several files give one report, so an attack that carries on over a log rotation is counted whole. They are read oldest first, going by the time each file was last changed. `-` reads standard input.

## Time window

`--window 10` counts attempts towards a burst, a success after failures or a targeted account only when they fall within 10 minutes. Use it on long logs, where a few typos over several weeks would otherwise add up. Totals and the other findings still cover the whole log.

## Trusted networks

`--allow 10.0.0.0/8` leaves out findings that come from that network, such as your own scanner. Its attempts also do not count towards the root login, targeted account or mostly-failed findings. Repeat it for more than one. The counts still include that traffic.

## Markdown report

`--markdown` prints the findings as a table for a ticket or an incident note.

## Spreadsheet export

`--csv > findings.csv` opens in Excel. Text that Excel would run as a formula is quoted.

## Install as a command

```sh
pipx install git+https://github.com/Arax7X/log-sentinel
log-sentinel --help
```

`pip install` works too, inside a virtual environment.
