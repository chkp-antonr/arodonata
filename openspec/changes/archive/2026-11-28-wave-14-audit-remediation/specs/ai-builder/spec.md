# Spec Delta

## ADDED Requirements

### Requirement: Symlink-Safe Forced Skill Reinstallation and Mode Switching

**ID**: REQ-AIBUILD-009\
**Intent**: Allow `arodonata-skill install --force` to refresh an existing symlinked skill installation or switch cleanly between symlink and copy modes without false self-overlap errors.\
**Non-goals**: Permitting project directories that genuinely reside inside the skill source directory (`REQ-AIBUILD-008`).

The overlap guard in `arodonata-skill install` MUST resolve only the parent directory when an existing destination is already a symlink, so `--force` can safely unlink and reinstall symlinked skill targets or switch between `--mode symlink` and `--mode copy`.

#### Scenario: SCN-AIBUILD-009-1 — Forced reinstall and mode switch succeed on an existing skill symlink

- **GIVEN** a target project where `arodonata-skill install --mode symlink` previously installed `.claude/skills/arodonata-aibuilder` and `.agents/skills/arodonata-aibuilder` as symlinks to the skill source
- **WHEN** `arodonata-skill install --mode symlink --force` or `arodonata-skill install --mode copy --force` executes
- **THEN** the overlap guard SHALL NOT raise a self-overlap `ValueError`, SHALL replace the existing symlinks cleanly, and SHALL still reject non-`--force` runs with `FileExistsError`
