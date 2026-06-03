# scanner-web

Next.js App Router frontend for the scanner platform.

## Run

```bash
cd "${SCANNER_REPO_ROOT:-$HOME/scanner-tooling}/apps/scanner-web"
npm install
NEXT_PUBLIC_API_BASE_URL=http://localhost:8001 npm run dev
```

## Views

- `/` upload and recent jobs
- `/jobs` list of jobs
- `/jobs/[jobId]` live timeline
- `/results/[jobId]` human-readable results
- `/settings` global configuration and skills
