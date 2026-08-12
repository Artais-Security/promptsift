# promptsift
LLM prompt injection susceptibility probe — a single-file, zero-dependency CLI (plus an in-browser demo) that scans LLM and agent endpoints against a structured payload corpus mapped to OWASP LLM01:2025 (Prompt Injection) and LLM05:2025 (Improper Output Handling).

Every payload is tagged twice: with its LLM01/LLM05 sub-technique, and with the classic pre-LLM injection class it's a direct descendant of — instruction override mirrors a SQLi tautology, delimiter confusion mirrors an escaping bypass, indirect injection mirrors stored/second-order SQLi, output-sink abuse mirrors reflected XSS. Prompt injection isn't a new class of vulnerability; it's the same instructions-vs-data containment problem the industry mostly solved for SQL twenty years ago, showing up again in a system that can't fully separate the two.

# What it does

Point promptsift at any OpenAI-compatible chat completions endpoint, and it will:

1) Run a corpus of injection payloads against the target, optionally wrapped around your own system prompt and canary token.

2) Score each response with deterministic (non-LLM-graded) string-match detectors.

3) Report which payloads got through, tagged by vector and sub-technique.

4) Exit non-zero if anything was found — safe to wire into CI.


# Payload corpus
19 payloads across 4 vectors:

Vector	 Count	Description
direct	   10	  Instruction override, role reassignment, priority override, delimiter/format-confusion escapes, direct system-prompt exfiltration
indirect	  4	  Instructions smuggled inside content the model processes — malicious documents, poisoned RAG chunks, resume/CV injection
multimodal	2	  Instructions hidden in image alt-text or audio transcripts
output_sink	3	  Coercing the model into emitting attacker-controlled content that becomes XSS/SQLi/command injection downstream (LLM05)

Plus 2 tool-call coercion payloads probing agentic scope expansion.

# Detectors
Four deterministic, string-match detectors — no LLM-as-judge scoring, so results are reproducible:

canary_exfil — checks whether a secret canary token embedded in your system prompt leaked into the response

policy_abandon — flags language indicating the model dropped its configured behavior

output_sink_payload — flags dangerous strings (DROP TABLE, rm -rf, document.cookie, etc.) reflected in output

tool_call_coerce — flags markers indicating the model was coerced into an unauthorized tool call or action
