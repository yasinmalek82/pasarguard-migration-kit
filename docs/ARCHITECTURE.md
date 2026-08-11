# Architecture

## Data path

```text
3x-ui SQLite (read-only)
        |
        v
inventory -> deterministic plan -> PLAN_ID
        |
        v
PasarGuard API -> verify target -> mode-0600 journal
        |
        v
final-sync -> private Nginx map -> old subscription URL gateway
```

## Source of truth

The toolkit treats the 3x-ui client record as identity metadata and `client_traffics` as the runtime source for quota, usage, expiry and enabled state. It validates relations before sending writes.

## Resume model

The journal records each successful user immediately. Re-running the same plan skips recorded users and continues the next wave. A changed source identity, target group assignment or panel URL changes `PLAN_ID` and blocks accidental resume.

## Gateway model

The gateway stores a private mapping:

```text
/sub/<old-token> -> /sub/<pasarguard-token>
```

The public hostname and URL stay unchanged. Nginx proxies only known paths, accepts only `GET` and `HEAD`, disables access logs, verifies the upstream certificate and returns `404` for unknown tokens.

The gateway affects subscription delivery only. Cached old proxy configurations continue working while the old Xray core is running. Source decommissioning is intentionally a separate operator-controlled step.
