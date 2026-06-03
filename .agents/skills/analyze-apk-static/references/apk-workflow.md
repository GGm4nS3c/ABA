# APK Workflow Reference

- Input contract: `apk_path`, `project_name`
- Results contract: persist under `Project_<project_name>/APK_Results/<artifact_name>/`
- Main tools:
  - `apktool`
  - `jadx`
  - `apkleaks`
  - `MobSF`
  - `trufflehog`
  - `gitleaks`
  - regex + decode pass
- Main outputs:
  - domains
  - URLs
  - repo URLs
  - endpoints
  - candidate secrets
  - Android vulnerabilities
  - analytical synthesis

Keep the APK lane static-first. Dynamic analysis is optional and out of scope unless the task explicitly expands the lane.
