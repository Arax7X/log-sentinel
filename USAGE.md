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

Also reports new accounts, failed sudo passwords and accounts added to `sudo` or `wheel`.
