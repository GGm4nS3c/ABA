# Android Rules Reference

- The Android rule catalog currently lives at `../../../../rules/android_oversecured_v1.yaml`
- The rule engine implementation lives at `../../../../mcp-server/src/scanner_mcp/vulnerability_rules.py`
- Android vulnerability knowledge base: `oversecured-android-vulnerability-kb.md`

When changing rules:

1. Keep detections `regex + heuristics`, not regex-only.
2. Prefer evidence with `path`, `line`, `match`, `surface`.
3. Preserve severity and confidence fields in normalized findings.
4. Keep detailed vulnerability examples in skill references, not repo-level scratch folders.
