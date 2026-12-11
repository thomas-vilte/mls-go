# How we would like reports written

## Layout and length

Keep a report to about one page, with these sections in this order:

1. Summary: two or three sentences on what is wrong and what an attacker gets.
2. Affected code: the package, the function and the public API that reaches it.
3. Attacker: who sends what (non-member, Delivery Service, current member, removed member, external sender) and what they need to know or hold.
4. Reproduction: a Go test that fails on the current `main`, using the existing test helpers where they help. State the command to run it.
5. RFC 9420: the section the code violates, if any, quoted briefly.
6. Suggested fix: what should change, in a few lines.

## What every report should state

- The severity, rated with the scale in `threat_model.md`, and one sentence on why.
- Whether the problem needs a specific cipher suite, credential type, option (`WithCacheStrategy`, padding, policies) or storage backend.
- Whether it changes the group state when it fails, and whether the other members notice.
- If the report depends on behavior listed under "Leave alone" in `threat_model.md`, say how it goes beyond it.

## Style

- Plain English, short sentences. No marketing tone.
- One root cause per report. If several call sites share it, list them in the same report.
- Name functions and types exactly as they are in the code.
