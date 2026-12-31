# Explanation engine and Security Assistant

## Alert explanations

Rule-specific explanation text is built in `crates/core/src/detection.rs` and rendered by the UI and the report PDF writer from the stored `AlertExplanation` fields. Each alert has six sections:

1. **What happened?** — one or two plain sentences describing observed facts.
2. **Why was it flagged?** — the actual evidence that matched the rule.
3. **What does this mean for me?** — realistic consequences without exaggeration.
4. **How serious is it?** — severity and confidence shown separately.
5. **What should I do?** — concrete, optional next steps.
6. **Technical details** — paths, IPs, hashes, rule ID/version and event metadata (progressively disclosed by Simple / Advanced / Expert mode).

Wording is chosen from the rule and evidence. GuardPilot does not say "you are safe" and does not claim encrypted traffic content was inspected.

## Security Assistant

The assistant is a deterministic local engine (`crates/core/src/assistant.rs`) over the actual assistant context assembled in `build_assistant_context` (`src-tauri/src/runtime.rs`): open alerts, recent events, health report, changes, vulnerability findings/feed state, sensors and privacy status.

Supported intents include: "Is my computer safe right now?", "What happened during the last 24 hours?", "Why is this connection suspicious?" / explain a focused alert, "Which application is generating unusual traffic?", "What should I do next?", "Which vulnerabilities should I prioritize?", "Has anything changed since yesterday?", and general overview questions.

Every answer contains:

- **Answer paragraph** — grounded in stored records.
- **Evidence references** — alert IDs/rule IDs, event titles, feed versions, destination/process details.
- **Facts from local data** — explicit list of numbers and observations.
- **Uncertainty** — what GuardPilot cannot prove or observe.
- **Suggestions** — questions to ask next or safe next steps.

Behaviour rules enforced by tests:

- Never claims absolute safety; states "I cannot prove that a computer is safe…".
- Lists areas with no active monitoring or data source and says it has no visibility there.
- Says when there is not enough data, including when the vulnerability feed is empty ("will not invent" vulnerabilities).
- Treats empty event lists honestly; never fabricates events.
- Cannot execute, block, quarantine or change anything; it directs the user to Protection Center and approval flows.
- Stores conversation history locally (`assistant_messages`) with intent and provider name.

## Optional local LLM provider interface (not enabled)

The engine is deliberately separated so a future provider can be added behind an extensible trait/interface without changing callers: input is the structured local `AssistantContext`, output is an `AssistantAnswer` with evidence and uncertainty. Any future provider must remain local/offline-capable and optional. This build ships only the deterministic provider (`guardpilot-deterministic-v1`); it makes no external AI calls, and no API keys are read or stored.

## Limits

- The assistant only knows what GuardPilot recorded. If a sensor is inactive or a feed is missing, it says so rather than guessing.
- It does not summarize packet contents, HTTPS payloads or kernel events that were never collected.
- "No open alerts" is framed as "no alerts in local records", not proof that nothing happened.
