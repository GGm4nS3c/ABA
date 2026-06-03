import type { Metadata } from "next";

import { JobList } from "@/components/job-list";
import { fetchJobs } from "@/lib/api";

export const metadata: Metadata = {
  title: "Jobs"
};

export default async function JobsPage() {
  const jobs = await fetchJobs();
  return (
    <div className="grid gap-6">
      <header>
        <p className="text-xs uppercase tracking-[0.25em] text-sky-300">Jobs</p>
        <h1 className="mt-2 text-4xl font-semibold text-white">Cola de analisis</h1>
      </header>
      <JobList jobs={jobs} />
    </div>
  );
}
