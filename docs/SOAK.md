# Seven-day relay exercise

Use a trusted checkout on an always-on machine with Python 3.11 or later.
Run this command once in a supervisor that keeps the process alive. Use a
new report filename each time. The script refuses to overwrite an earlier run.

```sh
python3 -I scripts/soak.py --report week.jsonl
```

The test runs for 168 elapsed hours, plus setup and cleanup. It binds only
ephemeral loopback ports. It creates a temporary SQLite relay, two disposable
PKCE grants and two signed webhook receivers. It reads no deployment files,
sends nothing to external owners and accepts no remote endpoint. Keep the
host awake and its clock synchronized. A missed checkpoint by three minutes
or more fails the run. An interrupted run cannot resume as a continuous test.

For a quick check or accelerated coverage, run either of these commands.

```sh
python3 -I scripts/soak.py --smoke --report smoke.jsonl
python3 -I scripts/soak.py --accelerated --report simulated.jsonl
```

The smoke check exercises both directions once. Accelerated mode advances
the relay clock in 12-hour steps. Its 15 checkpoints exercise 30 messages
and 28 subscription renewals, with real loopback HTTP and signed callbacks.
Only elapsed mode can report `seven_days_elapsed` as true.

## Read the evidence

```sh
tail -1 week.jsonl
```

Every checkpoint records UTC time and cumulative counts, synced to disk.
An elapsed pass requires exit code zero, a final `complete` record, 169
hourly checkpoints including hour zero, 338 acknowledged messages, 28
renewals and `seven_days_elapsed` true. Treat any other ending as incomplete
or failed. A rerun needs a fresh file.

The fixture refreshes both OAuth tokens hourly and renews each event
subscription every 12 hours, checking stable identity before expiry. It
replays each synthetic send with its original idempotency key. Only after
the signed receiver activates does the peer retrieve the matching message
and acknowledge it. The sender verifies one accepted delivery attempt with
the same event ID. Both subscriptions and grants are retired at completion.

These are synthetic relay checks. The fixture drives the delivery worker
directly and acts as the renewing client. Live hosting, a platform renewing
its own subscription and a native Dot waking require separate evidence.
