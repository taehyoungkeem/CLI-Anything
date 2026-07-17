# JumpServer Command Reference

Use this reference to select the exact command path. Add `--output json` for
agent-readable results. Preview mutations with `--dry-run`; require explicit
authorization before executing a mutation, revealing a secret, killing a
session, or changing authentication state.

## Command Coverage

| Area | Command paths |
|---|---|
| Authentication | `auth login`, `auth logout`, `auth status`, `auth org` |
| Assets | `asset list`, `asset get`, `asset create`, `asset update`, `asset delete` |
| Asset organization | `asset node list`, `asset node create`, `asset node delete`, `asset node add-assets`, `asset platform list`, `asset gateway list`, `asset gateway test`, `asset zone list` |
| Users | `user list`, `user get`, `user create`, `user update`, `user delete`, `user reset-password`, `user unblock`, `user profile`, `user my-assets` |
| User groups | `user group list`, `user group create`, `user group members` |
| Permissions | `perm list`, `perm get`, `perm create`, `perm update`, `perm delete`, `perm users`, `perm assets` |
| Accounts | `account list`, `account get`, `account create`, `account update`, `account delete` |
| Account secrets and templates | `account secret view`, `account secret history`, `account template list` |
| Sessions | `session list`, `session get`, `session replay`, `session kill`, `session command list`, `session terminal list`, `session terminal status` |
| Audit | `audit login`, `audit operate`, `audit ftp`, `audit password`, `audit activity` |
| Operations | `ops job-list`, `ops job-log`, `ops adhoc-list`, `ops playbook-list` |
| System and access model | `system settings`, `system health`, `system info`, `label list`, `role list`, `role bindings` |

## Key Planning Flags

| Command | Useful flags |
|---|---|
| `auth login` | `--url`, `--username`, `--password`, `--org`, `--insecure` |
| `auth org` | `--list` for discovery; omit it only when intentionally switching organization |
| `asset list` | `--type`, `--search`, `--node`, `--platform`, `--active/--inactive`, `--limit`, `--offset` |
| `asset create` | `--name`, `--address`, `--platform`, `--type`, `--nodes`, `--dry-run` |
| `asset update` | `--name`, `--address`, `--comment`, `--active/--inactive`, `--dry-run` |
| `asset delete` | `--force`, `--dry-run` |
| `user list` | `--search`, `--source`, `--active/--inactive` |
| `user create` | `--name`, `--username`, `--email`, `--groups`, `--dry-run` |
| `perm create` | `--name`, `--users`, `--assets`, `--nodes`, `--accounts`, `--actions`, `--dry-run` |
| `session list` | `--active`, `--user`, `--asset`, `--date-from`, `--date-to` |
| `session command list` | `--session`, `--user`, `--asset`, `--risk`, `--command` |

For flags not summarized here, inspect the selected command with `--help`
before constructing a mutation or security-sensitive request.
