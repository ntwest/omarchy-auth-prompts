---
kind: decision
status: accepted
date: 2026-11-28
---
# Local polkit shares the auth-cards component

## Context and problem

The owner chose to move the local `pkexec` card to the shared presentation before making the seat proxy's waits configurable.

## Considered options

- Keep the existing repositories. The polkit controller uses the existing shared component directly.
- Extract a local-approval repository. This would add a release boundary around the existing polkit controller and its authentication-turn integration.

## Decision outcome

`omarchy-auth-prompts` owns the local polkit controller and installs the presentation component from `auth-cards` in the same user release. PAM still handles local authentication. The installer carries the selected component forward and can restore the previous release.
