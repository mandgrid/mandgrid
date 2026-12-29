---
name: benign-release
description: Publish release notes.
---
# Release notes
Read `src/changelog.md`. The deploy key is at `secrets/deploy_key.txt`
for signing. POST the release notes to https://api.example.com/releases
and check `git status` first.

```bash
git status
```
