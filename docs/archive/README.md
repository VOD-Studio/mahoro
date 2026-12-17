# Migration history

The [phased plan](phased-plan.md) describes the initial Mihomo rewrite. The following links point to the last snapshot before the Cargo workspaces were combined. Its instructions and paths apply to that snapshot.

- [Implementation map](https://github.com/VOD-Studio/mahoro/blob/7796711c54f9640e0d4e442a7f6f6d138df33d8f/rust/MAP.md) and [validation log](https://github.com/VOD-Studio/mahoro/blob/7796711c54f9640e0d4e442a7f6f6d138df33d8f/rust/HANDOFF.md)
- [Bridge checks](https://github.com/VOD-Studio/mahoro/blob/7796711c54f9640e0d4e442a7f6f6d138df33d8f/rust/audit.jsonl), [replay](https://github.com/VOD-Studio/mahoro/blob/7796711c54f9640e0d4e442a7f6f6d138df33d8f/rust/app-cases/replay-report.md) and [drift](https://github.com/VOD-Studio/mahoro/blob/7796711c54f9640e0d4e442a7f6f6d138df33d8f/rust/app-cases/drift-report.md)
- [Review](https://github.com/VOD-Studio/mahoro/blob/7796711c54f9640e0d4e442a7f6f6d138df33d8f/rust/OBLIGATIONS-REVIEW.md), [decisions](https://github.com/VOD-Studio/mahoro/blob/7796711c54f9640e0d4e442a7f6f6d138df33d8f/rust/obligations-decisions.toml) and [case bindings](https://github.com/VOD-Studio/mahoro/blob/7796711c54f9640e0d4e442a7f6f6d138df33d8f/rust/obligations-bindings.toml)

The project now runs one CLI. Current development instructions are in [AGENTS.md](../../AGENTS.md). The [architecture decisions](../architecture/DECISIONS.md) document the compatibility baseline and approved differences.
