<p align="center">
  <img src="docs/ai-art/project.png" alt="Scout" width="400">
</p>

# Scout

Scout is an AI-driven Dynamic Application Security Testing (DAST) pipeline designed for internal deployments. It targets the software Red Hat creates, curates, and ships — OpenShift operators, web applications, RHEL, and everything that runs on top of it. Scout runs as a [Claude Code](https://docs.anthropic.com/en/docs/claude-code) plugin: profiles and methodology are text, tools are MCP servers, and Claude Code is the runtime.

## Why Scout

Most existing AI security pipelines take the same approach: chain together off-the-shelf vulnerability scanners and exploit frameworks, point them at a target, and try the low-hanging fruit. For software that has already gone through extensive security processes — static analysis, code review, threat modeling — this yields little. These tools also operate with a very limited view of what is happening: they see network responses, not the application's internals. Without access to source code, logs, or domain context, they are left throwing payloads at the wall to see what sticks. Using AI to replicate what automated scanners can do on their own is a waste of the technology.

Scout is different by construction. It has access to source code, application logs, SAST results, and expert domain knowledge — giving it a far richer understanding of the system under test than any external scanner can achieve. Security testing is also not one-size-fits-all: testing an OpenShift operator is fundamentally different from testing a RHEL system, which is fundamentally different from testing a web application. Each requires its own methodology, its own understanding of the attack surface, and its own set of relevant tests. Scout encodes this reality through **profiles** — curated documents containing expert domain knowledge on how to approach testing for a specific type of environment. These profiles are written and maintained by the Scout team and guide the pipeline toward tests that are meaningful for the target under assessment.

Beyond domain-aware test selection, Scout uses signals from the testing environment itself — such as application logs — to follow execution paths in the source code and ensure adequate coverage. It cross-references SAST results against the live target to verify whether static findings are exploitable in practice. The result is a pipeline that tests with intent rather than by exhaustion.

## Quick Start

```bash
git clone --recursive https://github.com/Agentic-SSDLC/scout.git
cd scout
podman build -f Containerfile -t scout .
```

Create a workspace directory with a [`config.md`](docs/config-guide.md) describing your target, then run:

```bash
podman run \
  -e CLAUDE_CODE_USE_VERTEX=1 \
  -e ANTHROPIC_VERTEX_PROJECT_ID=<project-id> \
  -e CLOUD_ML_REGION=global \
  -e GOOGLE_APPLICATION_CREDENTIALS=/home/user/.config/gcloud/application_default_credentials.json \
  -v /path/to/workspace:/workspace:z \
  -v $PWD/.gcloud/application_default_credentials.json:/home/user/.config/gcloud/application_default_credentials.json:ro,z \
  scout /workspace
```

See [docs/running.md](docs/running.md) for Vertex AI configuration, resuming assessments, model selection, and troubleshooting.

## How It Works

Scout requires the following inputs:

- **Credentials** at different privilege levels for the system under test
- **Endpoints** or target identifiers for the deployment being assessed
- **Scoping rules** defining what should be tested and what should not be touched
- **SAST results** to verify against the live target
- **Relevant source code** for the system under test
- **A profile** identifying the type of environment and the testing methodology to apply

A coordinator agent spawns specialized sub-agents: a planner designs tests from the profile, testers validate findings through a ReAct loop with evidence capture, and an analyst identifies attack chains and classifies severity. The pipeline produces a set of findings with evidence, a [SARIF](https://sarifweb.azurewebsites.net/) report, and a full testing journal. See [docs/architecture.md](docs/architecture.md) for details.

## What Scout Is Not

Running Scout itself is not sufficient for a penetration test. It does not replace the judgment, creativity, and adversarial thinking of a human tester. It is a set of automated security tests — domain-aware, and informed by expert knowledge, but automated nonetheless. What we additionally need is human verification. In cases where Scout is used for pentest automation, the following limitations must be considered and accepted:
- It can miss things, due to unexpected AI behavior (e.g., hallucinations, while putting the best effort)
- All pentest reports include a disclaimer
- It cannot support all the edge cases that require specific domain knowledge
- Scout is expected to be extensible to support various cases by integrating additional external components (e.g., [Mango](https://github.com/Agentic-SSDLC/mango) for OpenShift operators)
