# Domain Docs

How the engineering skills should consume this repo's domain documentation when exploring the codebase.

**Layout: single-context.**

## Before exploring, read these

- **`CONTEXT.md`** at the repo root (when present).
- **`docs/architecture/GLOSSARY.md`** — existing Mihomo (Go) to Mahoro (Rust) domain term mapping.
- **`docs/adr/`** — read per-decision ADRs that touch the area you're about to work in (when present).
- **`docs/architecture/DECISIONS.md`** — existing ADR log (ADR-001 through ADR-016). Read entries touching the area you're about to work in.

If `CONTEXT.md` or `docs/adr/` don't exist yet, **proceed silently**. Don't flag their absence; don't suggest creating them upfront. The `/domain-modeling` skill (reached via `/grill-with-docs` and `/improve-codebase-architecture`) creates them lazily when terms or decisions actually get resolved.

## File structure

Single-context repo:

```
/
├── CONTEXT.md
├── docs/
│   ├── adr/
│   │   ├── 0017-example-decision.md
│   │   └── ...
│   └── architecture/
│       ├── DECISIONS.md               ← existing ADR-001–016
│       └── GLOSSARY.md                ← existing Go → Rust glossary
└── crates/
```

## Use the glossary's vocabulary

When your output names a domain concept (in an issue title, a refactor proposal, a hypothesis, a test name), use the term as defined in `CONTEXT.md` and `docs/architecture/GLOSSARY.md`. Don't drift to synonyms the glossary explicitly avoids.

If the concept you need isn't in the glossary yet, that's a signal — either you're inventing language the project doesn't use (reconsider) or there's a real gap (note it for `/domain-modeling`).

## Flag ADR conflicts

If your output contradicts an existing ADR (in either `docs/adr/` or `docs/architecture/DECISIONS.md`), surface it explicitly rather than silently overriding:

> _Contradicts ADR-002 (compatibility contract) — but worth reopening because…_
