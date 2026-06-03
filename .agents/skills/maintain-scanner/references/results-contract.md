# Results Contract Reference

- Every analysis tool that processes an artifact must require `project_name`
- Persisted output root comes from `config/scanner.local.yaml`
- Persisted path shape:

```text
<results_root>/
  Project_<project_name>/
    <Type>_Results/
      <artifact_name>/
```

- `artifact` metadata must include:
  - `project_name`
  - `result_type_dir`
  - `results_root`
- `artifacts.persisted_dir` and `artifacts.persisted_report_path` must point to the external results tree
- `artifacts.analysis_json_path` and `artifacts.analysis_md_path` must point to the persisted synthesis outputs

Legacy output folders inside the repo are deprecated and should not receive new runs.
