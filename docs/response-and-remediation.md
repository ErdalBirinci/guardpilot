# Response and remediation

GuardPilot never changes the system automatically. Every response is a separate, previewed, confirmed and audited action.

## Flow

1. **Choose an action** from an alert drawer, the Applications page or Protection Center → "Request an action yourself" (block IP, block application, quarantine file, disable startup entry).
2. **Preview** (`preview_action`): returns `canExecute`, title, what will happen, why it is recommended, what is affected, possible consequences, whether it can be reversed, rollback note, and an explicit reason when the target is unsupported.
3. **Approval modal** (`ActionModal`): shows the five explanation sections and a note about UAC where relevant. The primary button stays disabled until the user types the exact confirmation phrase (`BLOCK`, `QUARANTINE`, `DISABLE`). Nothing executes before this.
4. **Execution** (`execute_action`): backend validates the action type, target and confirmation again, records a pending row, performs the OS operation, stores result and rollback data, and writes audit entries (`action_requested`, `action`, plus failure detail). A toast reports the result.
5. **Rollback** (`rollback_action`): offered only when saved rollback data exists and the action is reversible. The user types `ROLLBACK` and approves. The backend checks saved data and current state before reversing.

## Supported actions

| Action | What it does | Reversible | Platform |
|---|---|---|---|
| `block_destination` | Adds an outbound Windows Firewall block rule for one IP address (hostnames rejected; strict IP validation) | Yes — removes the named rule (new UAC prompt) | Windows only; macOS/Linux report unsupported and never simulate |
| `block_app` | Adds Windows Firewall rules blocking one executable (full path) | Yes — removes the named rules | Windows only |
| `quarantine_file` | Moves an approved file to the local quarantine folder, stores a UUID-prefixed filename and SHA-256 metadata; refuses system folders, Program Files and GuardPilot's own files | Yes — restores after verifying SHA-256 and confirming destination is free | Shared action engine; verified on Windows, macOS/Linux code untested |
| `disable_startup` | Disables a user startup entry: registry Run value (backed up to a `.guardpilot-backup` value) or startup-folder file (renamed with a GuardPilot suffix). Machine-wide entries require UAC via elevated helper. Only entries GuardPilot can safely restore are offered | Yes — restores the registry value/file | Windows verified paths; macOS/Linux user autostart code untested |

## Safety properties

- GuardPilot never deletes user files. Quarantine keeps the file and metadata until rollback or manual removal.
- GuardPilot never disables Windows Defender, other native security protections, or critical system settings.
- Firewall and machine-wide startup changes use a separate elevated PowerShell helper after user confirmation; if UAC is declined the action is recorded as failed and nothing changes. GuardPilot does not cache admin rights.
- Validation happens on the backend even if the UI is bypassed. Confirmation phrases and targets are checked again in `execute_action` / `rollback_action`.
- Rollbacks fail safely: if a file with the same path exists, or the quarantined copy's hash changed, restore stops and reports what happened.

## Audit history

`audit_log` records: action requested/approved, action result, rollback requested/result, feedback, settings changes, feed imports/rejections, protected-path changes, retention, history clearing, report generation, database checks and self-check runs. Protection Center shows the newest audit records and full action history. Exporting the "Remediation history" report includes actions and rollbacks from local records.

## Verified behaviour on this host

- Quarantine of a harmless probe file and rollback were exercised in the running app: preview modal, confirmation phrase, file moved with SHA-256 recorded, action history showed "Applied" and an Undo action, rollback restored the original file with matching content and marked the action `rolled_back`; audit entries existed for requested, action and rollback.
- Firewall actions and startup remediation were not executed through a real UAC prompt during verification; previews, validation and capability states are implemented and covered by unit tests where pure logic exists. Treat them as requiring your own careful first run.
