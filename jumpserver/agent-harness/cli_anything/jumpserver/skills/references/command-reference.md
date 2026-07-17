# JumpServer Command Reference

This catalog is generated from the installed Click command declarations. Each
section preserves the exact command path, usage, arguments, options, aliases,
choices, defaults exposed by Click, and command description. Use the selected
command's block as the source of truth when planning an invocation.

Preview mutations with `--dry-run`; require explicit authorization before
executing a mutation, revealing a secret, killing a session, or changing
authentication state. Prefer `--output json` when the command supports it.

## Command Index

| Area | Commands |
|---|---|
| Auth | [`auth login`](#auth-login), [`auth logout`](#auth-logout), [`auth status`](#auth-status), [`auth org`](#auth-org) |
| Asset | [`asset list`](#asset-list), [`asset get`](#asset-get), [`asset create`](#asset-create), [`asset update`](#asset-update), [`asset delete`](#asset-delete), [`asset node list`](#asset-node-list), [`asset node create`](#asset-node-create), [`asset node delete`](#asset-node-delete), [`asset node add-assets`](#asset-node-add-assets), [`asset platform list`](#asset-platform-list), [`asset gateway list`](#asset-gateway-list), [`asset gateway test`](#asset-gateway-test), [`asset zone list`](#asset-zone-list) |
| User | [`user list`](#user-list), [`user get`](#user-get), [`user create`](#user-create), [`user update`](#user-update), [`user delete`](#user-delete), [`user reset-password`](#user-reset-password), [`user unblock`](#user-unblock), [`user group list`](#user-group-list), [`user group create`](#user-group-create), [`user group members`](#user-group-members), [`user profile`](#user-profile), [`user my-assets`](#user-my-assets) |
| Perm | [`perm list`](#perm-list), [`perm get`](#perm-get), [`perm create`](#perm-create), [`perm update`](#perm-update), [`perm delete`](#perm-delete), [`perm users`](#perm-users), [`perm assets`](#perm-assets) |
| Account | [`account list`](#account-list), [`account get`](#account-get), [`account create`](#account-create), [`account update`](#account-update), [`account delete`](#account-delete), [`account secret view`](#account-secret-view), [`account secret history`](#account-secret-history), [`account template list`](#account-template-list) |
| Session | [`session list`](#session-list), [`session get`](#session-get), [`session replay`](#session-replay), [`session kill`](#session-kill), [`session command list`](#session-command-list), [`session terminal list`](#session-terminal-list), [`session terminal status`](#session-terminal-status) |
| Audit | [`audit login`](#audit-login), [`audit operate`](#audit-operate), [`audit ftp`](#audit-ftp), [`audit password`](#audit-password), [`audit activity`](#audit-activity) |
| Ops | [`ops job-list`](#ops-job-list), [`ops job-log`](#ops-job-log), [`ops adhoc-list`](#ops-adhoc-list), [`ops playbook-list`](#ops-playbook-list) |
| System | [`system settings`](#system-settings), [`system health`](#system-health), [`system info`](#system-info) |
| Label | [`label list`](#label-list) |
| Role | [`role list`](#role-list), [`role bindings`](#role-bindings) |

## `auth login`

```text
Usage: cli-anything-jumpserver auth login [OPTIONS]

  Authenticate to JumpServer and store session token.

Options:
  -u, --url TEXT                  JumpServer base URL (e.g., https://jumpserver.example.com)
                                  [required]
  -n, --username TEXT             Username  [required]
  -p, --password TEXT             Password  [required]
  --org TEXT                      Organization ID (for multi-org deployments)
  --insecure                      Disable SSL verification
  -o, --output [table|json|yaml]  Output format
  --help                          Show this message and exit.
```

## `auth logout`

```text
Usage: cli-anything-jumpserver auth logout [OPTIONS]

  Clear the current session and remove stored credentials.

Options:
  --help  Show this message and exit.
```

## `auth status`

```text
Usage: cli-anything-jumpserver auth status [OPTIONS]

  Show current authentication status.

Options:
  -o, --output [table|json|yaml]  Output format
  --help                          Show this message and exit.
```

## `auth org`

```text
Usage: cli-anything-jumpserver auth org [OPTIONS] [ORG_ID]

  Switch or list organizations (multi-org deployments).

Options:
  --list                          List available organizations
  -o, --output [table|json|yaml]  Output format
  --help                          Show this message and exit.
```

## `asset list`

```text
Usage: cli-anything-jumpserver asset list [OPTIONS]

  List assets of a given type.

Options:
  -t, --type [host|device|database|web|cloud|gpt|ds|custom]
                                  Asset type
  -s, --search TEXT               Search by name or address
  -n, --node TEXT                 Filter by node ID
  -p, --platform TEXT             Filter by platform ID
  --active / --inactive           Filter by active status
  --limit INTEGER                 Results per page
  --offset INTEGER                Pagination offset
  -o, --output [table|json|yaml]  Output format
  -c, --columns TEXT              Comma-separated column names
  --help                          Show this message and exit.
```

## `asset get`

```text
Usage: cli-anything-jumpserver asset get [OPTIONS] ASSET_ID

  Get details of a specific asset.

Options:
  -t, --type [host|device|database|web|cloud|gpt|ds|custom]
                                  Asset type
  -o, --output [table|json|yaml]  Output format
  --help                          Show this message and exit.
```

## `asset create`

```text
Usage: cli-anything-jumpserver asset create [OPTIONS]

  Create a new asset.

Options:
  --name TEXT                     Asset name  [required]
  --address TEXT                  IP address or hostname  [required]
  -p, --platform INTEGER          Platform ID  [required]
  -t, --type [host|device|database|web|cloud|gpt|ds|custom]
                                  Asset type
  --nodes TEXT                    Comma-separated node IDs
  --comment TEXT                  Comment
  --domain TEXT                   Domain (for domain assets)
  --active / --inactive           Active status
  -o, --output [table|json|yaml]  Output format
  --dry-run                       Preview without executing
  --help                          Show this message and exit.
```

## `asset update`

```text
Usage: cli-anything-jumpserver asset update [OPTIONS] ASSET_ID

  Update an existing asset.

Options:
  -t, --type [host|device|database|web|cloud|gpt|ds|custom]
                                  Asset type
  --name TEXT                     New name
  --address TEXT                  New address
  --comment TEXT                  New comment
  --active / --inactive           Set active status
  -o, --output [table|json|yaml]  Output format
  --dry-run                       Preview without executing
  --help                          Show this message and exit.
```

## `asset delete`

```text
Usage: cli-anything-jumpserver asset delete [OPTIONS] ASSET_ID

  Delete an asset.

Options:
  -t, --type [host|device|database|web|cloud|gpt|ds|custom]
                                  Asset type
  -f, --force                     Skip confirmation
  --dry-run                       Preview without executing
  --help                          Show this message and exit.
```

## `asset node list`

```text
Usage: cli-anything-jumpserver asset node list [OPTIONS]

  List asset nodes.

Options:
  -p, --parent TEXT               Parent node ID or key
  -s, --search TEXT               Search by name
  --tree                          Show full tree
  -o, --output [table|json|yaml]  Output format
  --help                          Show this message and exit.
```

## `asset node create`

```text
Usage: cli-anything-jumpserver asset node create [OPTIONS]

  Create a new asset node.

Options:
  --name TEXT                     Node name  [required]
  -p, --parent TEXT               Parent node ID
  -o, --output [table|json|yaml]  Output format
  --dry-run                       Preview without executing
  --help                          Show this message and exit.
```

## `asset node delete`

```text
Usage: cli-anything-jumpserver asset node delete [OPTIONS] NODE_ID

  Delete an asset node.

Options:
  -f, --force  Skip confirmation
  --dry-run    Preview without executing
  --help       Show this message and exit.
```

## `asset node add-assets`

```text
Usage: cli-anything-jumpserver asset node add-assets [OPTIONS] NODE_ID

  Add assets to a node.

Options:
  -a, --assets TEXT               Comma-separated asset IDs  [required]
  -o, --output [table|json|yaml]  Output format
  --dry-run                       Preview without executing
  --help                          Show this message and exit.
```

## `asset platform list`

```text
Usage: cli-anything-jumpserver asset platform list [OPTIONS]

  List asset platforms.

Options:
  -s, --search TEXT               Search by name
  -c, --category TEXT             Filter by category
  -o, --output [table|json|yaml]  Output format
  --help                          Show this message and exit.
```

## `asset gateway list`

```text
Usage: cli-anything-jumpserver asset gateway list [OPTIONS]

  List gateways.

Options:
  -s, --search TEXT               Search by name or address
  -o, --output [table|json|yaml]  Output format
  --help                          Show this message and exit.
```

## `asset gateway test`

```text
Usage: cli-anything-jumpserver asset gateway test [OPTIONS] GATEWAY_ID

  Test gateway connectivity.

Options:
  -o, --output [table|json|yaml]  Output format
  --help                          Show this message and exit.
```

## `asset zone list`

```text
Usage: cli-anything-jumpserver asset zone list [OPTIONS]

  List zones.

Options:
  -s, --search TEXT               Search by name
  -o, --output [table|json|yaml]  Output format
  --help                          Show this message and exit.
```

## `user list`

```text
Usage: cli-anything-jumpserver user list [OPTIONS]

  List users.

Options:
  -s, --search TEXT               Search by username or name
  --source TEXT                   Filter by source (local, ldap, oauth2, etc.)
  --active / --inactive           Filter by active status
  --limit INTEGER                 Results per page
  --offset INTEGER                Pagination offset
  -o, --output [table|json|yaml]  Output format
  -c, --columns TEXT              Comma-separated column names
  --help                          Show this message and exit.
```

## `user get`

```text
Usage: cli-anything-jumpserver user get [OPTIONS] USER_ID

  Get user details.

Options:
  -o, --output [table|json|yaml]  Output format
  --help                          Show this message and exit.
```

## `user create`

```text
Usage: cli-anything-jumpserver user create [OPTIONS]

  Create a new user.

Options:
  --name TEXT                     Display name  [required]
  --username TEXT                 Login username  [required]
  --email TEXT                    Email address  [required]
  --password TEXT                 Password (required for local users)
  --role [Admin|User|Auditor]     User role
  --active / --inactive           Active status
  -o, --output [table|json|yaml]  Output format
  --dry-run                       Preview without executing
  --help                          Show this message and exit.
```

## `user update`

```text
Usage: cli-anything-jumpserver user update [OPTIONS] USER_ID

  Update a user.

Options:
  --name TEXT                     New display name
  --email TEXT                    New email
  --role [Admin|User|Auditor]     New role
  --active / --inactive           Set active status
  -o, --output [table|json|yaml]  Output format
  --dry-run                       Preview without executing
  --help                          Show this message and exit.
```

## `user delete`

```text
Usage: cli-anything-jumpserver user delete [OPTIONS] USER_ID

  Delete a user.

Options:
  -f, --force  Skip confirmation
  --dry-run    Preview without executing
  --help       Show this message and exit.
```

## `user reset-password`

```text
Usage: cli-anything-jumpserver user reset-password [OPTIONS] USER_ID

  Reset a user's password.

Options:
  -p, --password TEXT             New password  [required]
  -f, --force                     Skip confirmation
  --yes                           Alias for --force
  -o, --output [table|json|yaml]  Output format
  --dry-run                       Preview without executing
  --help                          Show this message and exit.
```

## `user unblock`

```text
Usage: cli-anything-jumpserver user unblock [OPTIONS] USER_ID

  Unblock a locked user.

Options:
  -o, --output [table|json|yaml]  Output format
  --dry-run                       Preview without executing
  --help                          Show this message and exit.
```

## `user group list`

```text
Usage: cli-anything-jumpserver user group list [OPTIONS]

  List user groups.

Options:
  -s, --search TEXT               Search by name
  -o, --output [table|json|yaml]  Output format
  --help                          Show this message and exit.
```

## `user group create`

```text
Usage: cli-anything-jumpserver user group create [OPTIONS]

  Create a user group.

Options:
  --name TEXT                     Group name  [required]
  --comment TEXT                  Comment
  -o, --output [table|json|yaml]  Output format
  --dry-run                       Preview without executing
  --help                          Show this message and exit.
```

## `user group members`

```text
Usage: cli-anything-jumpserver user group members [OPTIONS] GROUP_ID

  List members of a user group.

Options:
  -o, --output [table|json|yaml]  Output format
  --help                          Show this message and exit.
```

## `user profile`

```text
Usage: cli-anything-jumpserver user profile [OPTIONS]

  Show current user profile.

Options:
  -o, --output [table|json|yaml]  Output format
  --help                          Show this message and exit.
```

## `user my-assets`

```text
Usage: cli-anything-jumpserver user my-assets [OPTIONS]

  List assets the current user can access.

Options:
  -s, --search TEXT               Search by name or address
  -o, --output [table|json|yaml]  Output format
  --help                          Show this message and exit.
```

## `perm list`

```text
Usage: cli-anything-jumpserver perm list [OPTIONS]

  List asset permissions.

Options:
  -s, --search TEXT               Search by name
  -u, --user TEXT                 Filter by user ID
  --active / --inactive           Filter by active status
  --limit INTEGER                 Results per page
  --offset INTEGER                Pagination offset
  -o, --output [table|json|yaml]  Output format
  -c, --columns TEXT              Comma-separated column names
  --help                          Show this message and exit.
```

## `perm get`

```text
Usage: cli-anything-jumpserver perm get [OPTIONS] PERM_ID

  Get permission details.

Options:
  -o, --output [table|json|yaml]  Output format
  --help                          Show this message and exit.
```

## `perm create`

```text
Usage: cli-anything-jumpserver perm create [OPTIONS]

  Create a new asset permission.

Options:
  --name TEXT                     Permission rule name  [required]
  --users TEXT                    Comma-separated user IDs
  --user-groups TEXT              Comma-separated user group IDs
  --assets TEXT                   Comma-separated asset IDs
  --nodes TEXT                    Comma-separated node IDs
  --actions TEXT                  Actions (all, connect, upload, download, clipboard_copy,
                                  clipboard_paste)
  --date-start TEXT               Start date (YYYY-MM-DD)
  --date-expired TEXT             Expiry date (YYYY-MM-DD)
  --active / --inactive           Active status
  -o, --output [table|json|yaml]  Output format
  --dry-run                       Preview without executing
  --help                          Show this message and exit.
```

## `perm update`

```text
Usage: cli-anything-jumpserver perm update [OPTIONS] PERM_ID

  Update an asset permission.

Options:
  --name TEXT                     New name
  --users TEXT                    Comma-separated user IDs
  --user-groups TEXT              Comma-separated user group IDs
  --assets TEXT                   Comma-separated asset IDs
  --nodes TEXT                    Comma-separated node IDs
  --actions TEXT                  Actions
  --active / --inactive           Set active status
  -o, --output [table|json|yaml]  Output format
  --dry-run                       Preview without executing
  --help                          Show this message and exit.
```

## `perm delete`

```text
Usage: cli-anything-jumpserver perm delete [OPTIONS] PERM_ID

  Delete an asset permission.

Options:
  -f, --force  Skip confirmation
  --dry-run    Preview without executing
  --help       Show this message and exit.
```

## `perm users`

```text
Usage: cli-anything-jumpserver perm users [OPTIONS] PERM_ID

  List users assigned to a permission.

Options:
  -o, --output [table|json|yaml]  Output format
  --help                          Show this message and exit.
```

## `perm assets`

```text
Usage: cli-anything-jumpserver perm assets [OPTIONS] PERM_ID

  List assets authorized by a permission.

Options:
  -o, --output [table|json|yaml]  Output format
  --help                          Show this message and exit.
```

## `account list`

```text
Usage: cli-anything-jumpserver account list [OPTIONS]

  List asset accounts.

Options:
  -s, --search TEXT               Search by username or name
  -a, --asset TEXT                Filter by asset ID
  --secret-type [password|ssh_key]
                                  Secret type
  --privileged / --unprivileged   Filter by privileged status
  --active / --inactive           Filter by active status
  --limit INTEGER                 Results per page
  --offset INTEGER                Pagination offset
  -o, --output [table|json|yaml]  Output format
  -c, --columns TEXT              Comma-separated column names
  --help                          Show this message and exit.
```

## `account get`

```text
Usage: cli-anything-jumpserver account get [OPTIONS] ACCOUNT_ID

  Get account details.

Options:
  -o, --output [table|json|yaml]  Output format
  --help                          Show this message and exit.
```

## `account create`

```text
Usage: cli-anything-jumpserver account create [OPTIONS]

  Create a new asset account.

Options:
  -a, --asset INTEGER             Asset ID  [required]
  --username TEXT                 Account username  [required]
  --name TEXT                     Display name
  --secret-type [password|ssh_key]
                                  Secret type
  --secret TEXT                   Password or SSH private key
  --privileged                    Is privileged account
  --active / --inactive           Active status
  --comment TEXT                  Comment
  -o, --output [table|json|yaml]  Output format
  --dry-run                       Preview without executing
  --help                          Show this message and exit.
```

## `account update`

```text
Usage: cli-anything-jumpserver account update [OPTIONS] ACCOUNT_ID

  Update an asset account.

Options:
  --username TEXT                 New username
  --name TEXT                     New display name
  --secret-type [password|ssh_key]
                                  New secret type
  --secret TEXT                   New password or SSH key
  --privileged / --unprivileged   Set privileged status
  --active / --inactive           Set active status
  -o, --output [table|json|yaml]  Output format
  --dry-run                       Preview without executing
  --help                          Show this message and exit.
```

## `account delete`

```text
Usage: cli-anything-jumpserver account delete [OPTIONS] ACCOUNT_ID

  Delete an asset account.

Options:
  -f, --force  Skip confirmation
  --dry-run    Preview without executing
  --help       Show this message and exit.
```

## `account secret view`

```text
Usage: cli-anything-jumpserver account secret view [OPTIONS] ACCOUNT_ID

  View an account's password/secret (requires permission).

Options:
  -o, --output [table|json|yaml]  Output format
  --help                          Show this message and exit.
```

## `account secret history`

```text
Usage: cli-anything-jumpserver account secret history [OPTIONS] ACCOUNT_ID

  View password change history for an account.

Options:
  -o, --output [table|json|yaml]  Output format
  --help                          Show this message and exit.
```

## `account template list`

```text
Usage: cli-anything-jumpserver account template list [OPTIONS]

  List account templates.

Options:
  -s, --search TEXT               Search by name
  -o, --output [table|json|yaml]  Output format
  --help                          Show this message and exit.
```

## `session list`

```text
Usage: cli-anything-jumpserver session list [OPTIONS]

  List terminal sessions.

Options:
  -s, --search TEXT               Search by user or asset
  -u, --user TEXT                 Filter by user ID
  -a, --asset TEXT                Filter by asset ID
  -p, --protocol [ssh|rdp|vnc|telnet|mysql|redis|http|k8s]
                                  Protocol
  --active / --finished           Filter by session status
  --limit INTEGER                 Results per page
  --offset INTEGER                Pagination offset
  -o, --output [table|json|yaml]  Output format
  -c, --columns TEXT              Comma-separated column names
  --help                          Show this message and exit.
```

## `session get`

```text
Usage: cli-anything-jumpserver session get [OPTIONS] SESSION_ID

  Get session details.

Options:
  -o, --output [table|json|yaml]  Output format
  --help                          Show this message and exit.
```

## `session replay`

```text
Usage: cli-anything-jumpserver session replay [OPTIONS] SESSION_ID

  Get session replay URL/info.

Options:
  -o, --output [table|json|yaml]  Output format
  --help                          Show this message and exit.
```

## `session kill`

```text
Usage: cli-anything-jumpserver session kill [OPTIONS] SESSION_ID

  Kill an active session.

Options:
  -f, --force  Skip confirmation
  --dry-run    Preview without executing
  --help       Show this message and exit.
```

## `session command list`

```text
Usage: cli-anything-jumpserver session command list [OPTIONS]

  List command records.

Options:
  -s, --session TEXT              Filter by session ID
  -u, --user TEXT                 Filter by user ID
  --search TEXT                   Search commands
  --risk [0|1|2|3|4|5]            Risk level (0-5)
  --limit INTEGER                 Results per page
  --offset INTEGER                Pagination offset
  -o, --output [table|json|yaml]  Output format
  -c, --columns TEXT              Comma-separated column names
  --help                          Show this message and exit.
```

## `session terminal list`

```text
Usage: cli-anything-jumpserver session terminal list [OPTIONS]

  List terminal components (KoKo, Lion, etc.).

Options:
  -s, --search TEXT               Search by name
  -o, --output [table|json|yaml]  Output format
  --help                          Show this message and exit.
```

## `session terminal status`

```text
Usage: cli-anything-jumpserver session terminal status [OPTIONS] TERMINAL_ID

  Get terminal component status (CPU, memory, connections).

Options:
  -o, --output [table|json|yaml]  Output format
  --help                          Show this message and exit.
```

## `audit login`

```text
Usage: cli-anything-jumpserver audit login [OPTIONS]

  View user login audit logs.

Options:
  -s, --search TEXT               Search by username
  --status [success|failed]       Login status
  --limit INTEGER                 Results per page
  --offset INTEGER                Pagination offset
  -o, --output [table|json|yaml]  Output format
  --help                          Show this message and exit.
```

## `audit operate`

```text
Usage: cli-anything-jumpserver audit operate [OPTIONS]

  View resource operation audit logs.

Options:
  -s, --search TEXT               Search by user or resource
  -u, --user TEXT                 Filter by user ID
  -a, --action [create|update|delete]
                                  Action type
  -r, --resource TEXT             Resource type (e.g., Asset, User)
  --limit INTEGER                 Results per page
  --offset INTEGER                Pagination offset
  -o, --output [table|json|yaml]  Output format
  -c, --columns TEXT              Comma-separated column names
  --help                          Show this message and exit.
```

## `audit ftp`

```text
Usage: cli-anything-jumpserver audit ftp [OPTIONS]

  View FTP file transfer audit logs.

Options:
  -s, --search TEXT               Search by user or filename
  -u, --user TEXT                 Filter by user ID
  --limit INTEGER                 Results per page
  --offset INTEGER                Pagination offset
  -o, --output [table|json|yaml]  Output format
  --help                          Show this message and exit.
```

## `audit password`

```text
Usage: cli-anything-jumpserver audit password [OPTIONS]

  View password change audit logs.

Options:
  -s, --search TEXT               Search by user
  --limit INTEGER                 Results per page
  --offset INTEGER                Pagination offset
  -o, --output [table|json|yaml]  Output format
  --help                          Show this message and exit.
```

## `audit activity`

```text
Usage: cli-anything-jumpserver audit activity [OPTIONS]

  View user activity logs.

Options:
  --limit INTEGER                 Results per page
  --offset INTEGER                Pagination offset
  -o, --output [table|json|yaml]  Output format
  --help                          Show this message and exit.
```

## `ops job-list`

```text
Usage: cli-anything-jumpserver ops job-list [OPTIONS]

  List execution jobs.

Options:
  -s, --search TEXT               Search by name
  --limit INTEGER                 Results per page
  --offset INTEGER                Pagination offset
  -o, --output [table|json|yaml]  Output format
  --help                          Show this message and exit.
```

## `ops job-log`

```text
Usage: cli-anything-jumpserver ops job-log [OPTIONS] EXECUTION_ID

  Get job execution log.

Options:
  -o, --output [table|json|yaml]  Output format
  --help                          Show this message and exit.
```

## `ops adhoc-list`

```text
Usage: cli-anything-jumpserver ops adhoc-list [OPTIONS]

  List ad-hoc command executions.

Options:
  -s, --search TEXT               Search by name
  --limit INTEGER                 Results per page
  --offset INTEGER                Pagination offset
  -o, --output [table|json|yaml]  Output format
  --help                          Show this message and exit.
```

## `ops playbook-list`

```text
Usage: cli-anything-jumpserver ops playbook-list [OPTIONS]

  List Ansible playbooks.

Options:
  -s, --search TEXT               Search by name
  -o, --output [table|json|yaml]  Output format
  --help                          Show this message and exit.
```

## `system settings`

```text
Usage: cli-anything-jumpserver system settings [OPTIONS]

  List system settings.

Options:
  -s, --search TEXT               Filter settings by name
  -c, --category TEXT             Filter by category
  -o, --output [table|json|yaml]  Output format
  --help                          Show this message and exit.
```

## `system health`

```text
Usage: cli-anything-jumpserver system health [OPTIONS]

  Check system health.

Options:
  -o, --output [table|json|yaml]  Output format
  --help                          Show this message and exit.
```

## `system info`

```text
Usage: cli-anything-jumpserver system info [OPTIONS]

  Show system information.

Options:
  -o, --output [table|json|yaml]  Output format
  --help                          Show this message and exit.
```

## `label list`

```text
Usage: cli-anything-jumpserver label list [OPTIONS]

  List labels.

Options:
  -s, --search TEXT               Search by name
  -o, --output [table|json|yaml]  Output format
  --help                          Show this message and exit.
```

## `role list`

```text
Usage: cli-anything-jumpserver role list [OPTIONS]

  List roles.

Options:
  -s, --search TEXT               Search by name
  -o, --output [table|json|yaml]  Output format
  --help                          Show this message and exit.
```

## `role bindings`

```text
Usage: cli-anything-jumpserver role bindings [OPTIONS]

  List role bindings.

Options:
  -u, --user TEXT                 Filter by user ID
  -r, --role TEXT                 Filter by role ID
  -o, --output [table|json|yaml]  Output format
  --help                          Show this message and exit.
```
