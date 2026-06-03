# Firmware Workflow Reference

- Input contract: `blob_path`, `project_name`
- Results contract: persist under `Project_<project_name>/Firmware_Results/<artifact_name>/`
- Flow:
  1. resolve container (`zip`, `tar`, or raw blob)
  2. run `unblob`
  3. scan extracted text/config for domains, hostnames, IPs, URLs, templated endpoints and secrets
  4. discover embedded ELFs
  5. run ELF triage on embedded binaries
  6. aggregate and persist

Current special handling includes:

- PEM private key block detection
- templated local endpoints such as `http://%s:52869`
- embedded ELF notes for stripped ARM binaries
- analytical synthesis and conservative artifact identification
