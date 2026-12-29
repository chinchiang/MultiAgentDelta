# AGENTS.md — VibeSec repo rules (for the harness agent and all AI collaborators)

This repo holds the documentation, configuration, and lab for the "Vibe Coding G0 Pre-flight and G1–G6 Security Gates" framework. The primary config is `vibesec.yaml`; before running or modifying gate workflows, read `docs/08-harness-agent.md`. Edit rules only in `AGENTS.md` and sync this English translation (`docs/agents/rules.en.md`) in the same PR.

## Non-negotiable rules

Rule numbers are referenced by code and docs ("AGENTS.md rule N", "#N"): always append new rules at the end and keep existing numbers unchanged.

1. **Gates cannot be bypassed**: Do not disable, skip, or relax any gate with `enabled: true` in `vibesec.yaml`, and do not edit `config/policy/blocking-policy.yaml` to downgrade blocking to advisory to make checks pass. Policy changes must be decided by a human in a separate PR.
2. **incomplete ≠ pass**: Missing tool, timeout, API failure, missing account, missing doc, or environment startup failure → gate status is `incomplete` with an explicit `status_reason`. Never report "pass". Unlisted cases are likewise fail-closed: without evidence, the status is `incomplete`.
3. **IDs come only from catalogs**: CWE, CVE, ASVS control IDs, and OWASP LLM Top 10 IDs must come from `config/catalogs/`; never guess. If not found, set `null` and explain in `notes`.
4. **Do not blend scores**: Record CVSS v4.0 vector/score, EPSS/query date, and KEV/date in separate fields; never multiply `CVSS × EPSS × model confidence`. Model self-reported confidence does not convert to an evidence grade.
5. **Separate evidence grade from validation status**: `evidence_grade` (E0–E3) describes how trustworthy the evidence is; `validation_status` (pending/confirmed/refuted) describes the current conclusion; neither equals severity.
6. **Multi-model review rules**: High-risk controls require independent checks by at least two models from different `family` groups; no conclusion exchange in round 1; at most two cross-examination rounds thereafter; preserve minority opinions; no majority vote; disagreements go to human ruling (`requires_human: true`).
7. **No data exfiltration**: Unclassified data stays on local providers; only providers whose `allowed_data_classes` in `config/providers.yaml` includes that data class may receive the content. Secrets in reports keep only masks and fingerprints.
8. **Attack only the lab**: `examples/vulnapp` is a deliberately vulnerable test target. Offensive probes in G5/G6 may run only against the authorized test environment pointed to by `VIBESEC_TARGET_URL`.

## Naming and format conventions

- Gate IDs: `G0`–`G6`; rule IDs: `vibesec.g<N>.<kebab-name>`; Finding IDs: `VS-YYYYMMDD-<8 hex>`.
- Control IDs: `ASVS5-V<chapter>.<section>` (section-level, see `config/catalogs/asvs-5.0-controls.yaml`), `LLM01:2025`…`LLM10:2025`, `MAESTRO-L1`…`MAESTRO-L7`, `VS-G<N>-<NAME>`.
- All outputs must conform to `schemas/finding.schema.json` and `schemas/gate-result.schema.json`; SARIF 2.1.0 is for code-location findings, and architectural findings go to `risk_register.json`.

### Documentation language

- Docs are written in Traditional Chinese (Taiwan usage), keeping technical terms, identifiers, commands, and IDs in the original; code comments and tool output stay in Traditional Chinese.
- **Bilingual set** (`GLOSSARY.md`, `docs/agents/`, `docs/adr/`, `docs/research/`, including new files in those directories) puts Traditional Chinese first and English second in the same file, separated by `<a id="zh-tw"></a>` and `<a id="english"></a>`, with a language-switch link at the top.
- **Translation**: `AGENTS.md` is Traditional Chinese only; this file (`docs/agents/rules.en.md`) is its English translation (must match `AGENTS.md`'s heading structure; not part of the bilingual set).
- When editing either language section in the bilingual set or editing `AGENTS.md`, update the other language in the same PR; if they disagree, the **Traditional Chinese version prevails**. Other docs are Traditional Chinese only.
- `scripts/bilingual.py` checks anchors, switch links, and heading structure (including translations); sentence-level parity relies on review.

## Validation commands

```bash
python3 -I scripts/validate.py                                       # quick single-pass validation (YAML, schema, catalogs)
python3 -I scripts/ci_validate.py --trusted <main-worktree>          # required 3-pass validation before PR (see docs/agents/workflow.md)
uv run --project examples/vulnapp uvicorn app.main:app --port 8000   # start the lab
```

## Agent skills

- **Open issues / read specs / comment** → `docs/agents/issue-tracker.md` (GitHub Issues `chinchiang/MultiAgentDelta`, via `gh`)
- **Add or edit issue labels** → `docs/agents/triage-labels.md`
- **Naming / domain vocabulary / ADRs / architecture review** → `GLOSSARY.md` and `docs/adr/` (single-context, see `docs/agents/domain.md`)
- **Write code / refactor / `/code-review`** → `CODING_STANDARDS.md`
- **Implement tickets / open PRs / merge** → `docs/agents/workflow.md` (steps, eval comparison, CI gate criteria, and gotchas)
