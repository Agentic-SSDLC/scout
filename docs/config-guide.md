# Configuration Guide

Scout uses a single `config.md` in the workspace. Claude reads it directly — no structured schema. Use `validate_config` to check required sections before starting.

## Sections

### `## Environment` (required)

Target endpoint, credentials at different privilege levels, paths to SAST results (Neon repo) and source code. Technology stack if relevant.

Scout discovers what's deployed — don't enumerate services, just provide the entry point.

**Credentials** are listed in this section. At assessment startup, the early-check agent first verifies that a target cluster URL and at least one credential are present, that the target URL is reachable (curl liveness check), and that any URLs in credentials match the target. Then the credentials agent validates each credential and creates a per-credential kubeconfig at `/tmp/scout/cred-{credential_id}.kubeconfig`. The credentials agent calls `oc_whoami` and `oc_derive_role` to verify identity and classify privilege level. The validated roster is written to `credentials.md` in the workspace.

Three credential types are supported:

- **Token**: a server URL and bearer token. The credentials agent calls `oc_login` to create the kubeconfig.
- **Username/password**: a server URL, username, and password. The credentials agent calls `oc_login` to create the kubeconfig.
- **Kubeconfig file path**: a path to an existing kubeconfig file. The credentials agent copies the file to the standard credential location using `cp` (the file is never read into LLM context — it's too large). Relative paths are resolved from the workspace root (the directory containing config.md).

The credential_id is derived from the label if one is provided, or from the kubeconfig filename otherwise. The planner reads the credential roster and assigns the appropriate credential to each test.

### `## Scope` (required)

Safety mode (autonomous / supervised / dry-run), what's allowed and excluded, what actions are permitted and prohibited, time window if applicable, escalation policy.

Journal setting:
- `reasoning` — Claude logs its thinking at each decision point (why this approach, what was considered, what's expected). Produces a richer audit trail for peer review.
- `actions` — only auto-logged mechanical actions and explicit notable decisions. Less verbose.
- If not specified, defaults to `actions`.

Max iterations (optional):
- Number (e.g., `Max iterations: 5`) — maximum ReAct loop iterations per test before the tester classifies a finding as could-not-confirm.
- If not specified, defaults to 3.

Max concurrent testers (optional):
- Number (e.g., `Max concurrent testers: 2`) — limits how many tester agents run simultaneously during parallel test phases. Overrides the profile's per-phase concurrency setting.
- Use this to protect fragile environments from excessive load. If not specified, the profile's per-phase default applies (typically 2-3).

### `## Notes` (optional)

Anything Claude should know that doesn't fit elsewhere — areas of concern, prior incidents, specific hypotheses to test, context from threat modeling. Claude reads this and factors it into assessment planning and prioritization.

### `## Profiles` (required)

List the profile IDs to use for this assessment, one per line. Use `list_available_profiles` to see options. Call `load_profiles` to load them all. Either `## Profile` or `## Profiles` works as the heading.

Multiple profiles can be combined when a target spans environment types (e.g., an operator that also exposes a web API).

## Example

See the [configuration guide](config-guide.md) sections above and `docs/running.md` for a complete walkthrough.
