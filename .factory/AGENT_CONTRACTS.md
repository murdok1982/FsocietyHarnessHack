# AGENT CONTRACTS

## Manifest

Every agent is registered by trusted code with an explicit immutable manifest.
No agent code is imported from an untrusted directory.

```json
{
  "agent_id": "recon.agent",
  "version": "1.2.0",
  "name": "Recon agent",
  "description": "Passive collection for an authorized engagement",
  "capabilities": [
    {
      "name": "recon.domain",
      "version": "1.0.0",
      "description": "Collect passive domain metadata",
      "input_schema": {"type": "object", "required": ["target"], "properties": {"target": {"type": "string"}}},
      "output_schema": {"type": "object", "required": ["target", "observations"]},
      "required_operations": ["passive_osint"],
      "read_only": true
    }
  ],
  "required_permissions": ["recon.passive"],
  "budget": {"max_seconds": 30, "max_tokens": 0, "max_concurrency": 1},
  "timeout_seconds": 30
}
```

Rules:

- `agent_id` and capability names are lower-case, stable and namespaced.
- Versions are `major.minor.patch`; the registry resolves the highest version
  for a capability unless a version is requested.
- `required_permissions` are checked against the caller context by the policy
  engine; missing permissions deny with `permission_missing`.
- `timeout_seconds <= budget.max_seconds`.
- `ADMIN` cannot be a required operation.
- Duplicate `(agent_id, version)` or duplicate capability names are rejected.

## Request / response

```python
AgentRequest {
  request_id, mission_id, engagement_id, capability,
  input: dict, budget?: ExecutionBudget, metadata: dict
}

AgentResponse {
  request_id, agent_id, agent_version,
  status: ok|error|blocked|timeout|cancelled,
  output: dict, error?: str,
  started_at, finished_at, metadata: dict
}
```

The runtime verifies that the response identity matches the manifest and that
`output` satisfies the capability output schema. Errors are sanitized; stack
traces stay in server logs.

## Execution pipeline

1. Resolve manifest + trusted factory.
2. Authorize `agent_execute` against the engagement's `allowed_agents`.
3. Check required permissions.
4. Validate input against `input_schema` (subset: type, required, properties,
   items, enum, additionalProperties=false).
5. Acquire a per-mission budget lease (seconds, tokens, concurrency).
6. Execute with a hard timeout.
7. Validate response identity and output schema.
8. Record health/latency/outcome in the audit log.

## Isolation requirements

- Agents receive only the request and an authorization context.
- Agents must not receive platform secrets, signing keys or raw API keys.
- Network access must go through the gateway with an explicit operation.
- Filesystem access must be scoped to an engagement workspace (planned).
- An agent failure cannot crash the runtime, publisher or other agents.
- Cancellation is cooperative and bounded by the timeout.

## Health

`HealthMonitor` tracks per `agent_id@version`: status, consecutive failures,
calls, last success/failure/error and latency. Two consecutive failures mark an
agent `unhealthy`; a success resets the counter.

## Planned agents

Supervisor, Recon Intelligence, OSINT Analysis, CTI Correlation, Vulnerability
Intelligence, Asset Intelligence, Risk Assessment, MITRE Analysis, Evidence
Verification, Reporting, Compliance and Quality Assurance. Each must ship with
a manifest, tests and an explicit evidence contract. LLM-backed agents are
optional and their conclusions are hypotheses until linked to evidence.
