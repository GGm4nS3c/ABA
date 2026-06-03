"use client";

import { useCallback, useEffect, useMemo, useState } from "react";
import {
  Binary,
  ChevronDown,
  ChevronRight,
  File,
  FileArchive,
  FileCode2,
  FileJson,
  FileText,
  Folder,
  FolderOpen,
  KeyRound,
  Search,
  ScrollText
} from "lucide-react";

import { fetchArtifactContent, searchArtifacts } from "@/lib/api";
import type { ArtifactContent, ArtifactItem, ArtifactSearchItem } from "@/lib/types";
import { Card } from "@/components/ui/card";
import { Button } from "@/components/ui/button";

type TreeNode = {
  name: string;
  path: string;
  type: "dir" | "file";
  children: Map<string, TreeNode>;
};

type FlowSection = {
  keys: string[];
  title: string;
  badge: string;
  description: string;
};

const FLOW_SECTIONS: FlowSection[] = [
  {
    keys: ["readable", "rootfs", "jadx", "apktool"],
    title: "Contenido legible",
    badge: "readable/",
    description: "Código descompilado, rootfs reconstruido y material legible generado por el análisis."
  },
  {
    keys: ["script-results", "analysis-artifacts"],
    title: "Resultados de scripts",
    badge: "script-results/",
    description: "Salidas deterministas de herramientas y observables brutos persistidos por categoría."
  },
  {
    keys: ["ai-results"],
    title: "Resultados de IA",
    badge: "ai-results/",
    description: "Interpretación semántica, revisiones por categoría y resúmenes generados sobre la evidencia."
  }
];

function createNode(name: string, path: string, type: "dir" | "file"): TreeNode {
  return { name, path, type, children: new Map() };
}

function buildTree(items: ArtifactItem[]): TreeNode {
  const root = createNode("/", "", "dir");
  for (const item of items) {
    const parts = item.relative_path.split("/").filter(Boolean);
    let cursor = root;
    let currentPath = "";
    for (const [index, part] of parts.entries()) {
      currentPath = currentPath ? `${currentPath}/${part}` : part;
      const isLeaf = index === parts.length - 1;
      if (!cursor.children.has(part)) {
        cursor.children.set(part, createNode(part, currentPath, isLeaf ? "file" : "dir"));
      }
      cursor = cursor.children.get(part)!;
    }
  }
  return root;
}

function iconForPath(name: string, type: "dir" | "file", open = false) {
  if (type === "dir") {
    return open ? FolderOpen : Folder;
  }
  const lower = name.toLowerCase();
  if (lower.endsWith(".jsonl")) return FileJson;
  if (lower.endsWith(".pem") || lower.endsWith(".key") || lower.endsWith(".crt") || lower.endsWith(".cer")) return KeyRound;
  if (lower.endsWith(".json")) return FileJson;
  if (lower.endsWith(".log") || lower.endsWith(".md") || lower.endsWith(".txt")) return ScrollText;
  if (
    lower.endsWith(".js") ||
    lower.endsWith(".ts") ||
    lower.endsWith(".tsx") ||
    lower.endsWith(".c") ||
    lower.endsWith(".h") ||
    lower.endsWith(".php") ||
    lower.endsWith(".py") ||
    lower.endsWith(".sh") ||
    lower.endsWith(".smali")
  ) return FileCode2;
  if (lower.endsWith(".so") || lower.endsWith(".dll") || lower.endsWith(".exe") || lower.endsWith(".elf")) return Binary;
  if (lower.endsWith(".zip") || lower.endsWith(".tar") || lower.endsWith(".gz")) return FileArchive;
  if (lower.endsWith(".xml") || lower.endsWith(".ini") || lower.endsWith(".cfg") || lower.endsWith(".yaml") || lower.endsWith(".yml")) return FileText;
  return File;
}

function sortedChildren(node: TreeNode | null | undefined): TreeNode[] {
  if (!node) return [];
  return Array.from(node.children.values()).sort((left, right) => {
    if (left.type !== right.type) return left.type === "dir" ? -1 : 1;
    return left.name.localeCompare(right.name);
  });
}

function preferredArtifactPath(items: ArtifactItem[]): string | null {
  return (
    items.find((item) =>
      ["readable/", "rootfs/", "jadx/", "apktool/"].some((prefix) => item.relative_path.startsWith(prefix))
    )?.relative_path ?? items[0]?.relative_path ?? null
  );
}

function TreeBranch({
  jobId,
  node,
  depth,
  selectedPath,
  onSelect
}: {
  jobId: string;
  node: TreeNode;
  depth: number;
  selectedPath: string | null;
  onSelect: (path: string) => void;
}) {
  const [open, setOpen] = useState(depth < 1);
  const Icon = iconForPath(node.name, node.type, open);
  const isDir = node.type === "dir";

  if (isDir) {
    const entries = sortedChildren(node);
    return (
      <div className="grid min-w-0 gap-1">
        {node.path ? (
          <button
            className="flex min-w-0 items-center gap-2 rounded-lg px-2 py-1 text-left text-sm text-slate-300 hover:bg-white/5 hover:text-white"
            onClick={() => setOpen((current) => !current)}
            type="button"
          >
            {open ? <ChevronDown className="h-4 w-4 text-slate-500" /> : <ChevronRight className="h-4 w-4 text-slate-500" />}
            <Icon className="h-4 w-4 text-amber-200" />
            <span className="truncate">{node.name}</span>
          </button>
        ) : null}
        {open ? (
          <div className={`grid min-w-0 gap-1 ${node.path ? "ml-5 border-l border-white/10 pl-3" : ""}`}>
            {entries.map((child) => (
              <TreeBranch
                depth={depth + 1}
                jobId={jobId}
                key={child.path}
                node={child}
                onSelect={onSelect}
                selectedPath={selectedPath}
              />
            ))}
          </div>
        ) : null}
      </div>
    );
  }

  return (
    <button
      className={`flex min-w-0 items-center gap-2 rounded-lg px-2 py-1 text-left text-sm transition ${selectedPath === node.path ? "bg-sky-400/10 text-white" : "text-slate-300 hover:bg-white/5 hover:text-white"}`}
      onClick={() => onSelect(node.path)}
      type="button"
    >
      <Icon className="h-4 w-4 text-sky-200" />
      <span className="truncate">{node.name}</span>
    </button>
  );
}

export function ArtifactExplorer({
  jobId,
  artifacts
}: {
  jobId: string;
  artifacts: ArtifactItem[];
}) {
  const tree = useMemo(() => buildTree(artifacts), [artifacts]);
  const sectionNodes = useMemo(
    () =>
      FLOW_SECTIONS.map((section) => ({
        ...section,
        nodes: sortedChildren(tree).filter((node) => node.type === "dir" && section.keys.includes(node.name))
      })).filter((section) => section.nodes.length > 0),
    [tree]
  );
  const rootFiles = useMemo(
    () => sortedChildren(tree).filter((node) => node.type === "file"),
    [tree]
  );
  const otherRootNodes = useMemo(
    () =>
      sortedChildren(tree).filter(
        (node) => node.type === "dir" && !FLOW_SECTIONS.some((section) => section.keys.includes(node.name))
      ),
    [tree]
  );
  const [selectedPath, setSelectedPath] = useState<string | null>(preferredArtifactPath(artifacts));
  const [preview, setPreview] = useState<ArtifactContent | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [query, setQuery] = useState("");
  const [searchResults, setSearchResults] = useState<ArtifactSearchItem[]>([]);
  const [searching, setSearching] = useState(false);
  const [searchError, setSearchError] = useState<string | null>(null);
  const [submittedQuery, setSubmittedQuery] = useState("");

  const handleSelect = useCallback(async (path: string) => {
    setSelectedPath(path);
    setLoading(true);
    setError(null);
    try {
      const payload = await fetchArtifactContent(jobId, path);
      setPreview(payload);
    } catch (previewError) {
      setError(previewError instanceof Error ? previewError.message : "No fue posible leer el artefacto.");
      setPreview(null);
    } finally {
      setLoading(false);
    }
  }, [jobId]);

  useEffect(() => {
    if (!artifacts.length) {
      setSelectedPath(null);
      setPreview(null);
      return;
    }
    if (!selectedPath || !artifacts.some((item) => item.relative_path === selectedPath)) {
      setSelectedPath(preferredArtifactPath(artifacts));
    }
  }, [artifacts, selectedPath]);

  useEffect(() => {
    if (selectedPath) {
      void handleSelect(selectedPath);
    }
  }, [handleSelect, selectedPath]);

  const handleSearch = useCallback(async () => {
    const normalizedQuery = query.trim();
    setSubmittedQuery(normalizedQuery);
    if (!normalizedQuery) {
      setSearchResults([]);
      setSearchError(null);
      return;
    }
    setSearching(true);
    setSearchError(null);
    try {
      const items = await searchArtifacts(jobId, normalizedQuery);
      setSearchResults(items);
    } catch (searchRequestError) {
      setSearchError(searchRequestError instanceof Error ? searchRequestError.message : "No fue posible buscar en los artefactos.");
      setSearchResults([]);
    } finally {
      setSearching(false);
    }
  }, [jobId, query]);

  const clearSearch = useCallback(() => {
    setQuery("");
    setSubmittedQuery("");
    setSearchResults([]);
    setSearchError(null);
  }, []);

  return (
    <div className="grid min-w-0 gap-6 xl:grid-cols-[minmax(0,360px)_minmax(0,1fr)]">
      <Card className="space-y-4">
        <div>
          <p className="text-xs uppercase tracking-[0.25em] text-sky-300">Artefactos</p>
          <h2 className="mt-2 text-xl font-semibold text-white">Árbol de resultados</h2>
          <p className="mt-2 text-sm text-slate-400">
            Busca por nombre de archivo o por texto contenido dentro de los resultados persistidos.
          </p>
        </div>
        <div className="space-y-3 rounded-2xl border border-white/10 bg-slate-950/60 p-4">
          <div className="flex flex-col gap-3 sm:flex-row">
            <label className="flex min-w-0 flex-1 items-center gap-3 rounded-xl border border-white/10 bg-slate-900/80 px-3 py-2">
              <Search className="h-4 w-4 shrink-0 text-sky-300" />
              <input
                className="min-w-0 flex-1 bg-transparent text-sm text-white outline-none placeholder:text-slate-500"
                onChange={(event) => setQuery(event.target.value)}
                onKeyDown={(event) => {
                  if (event.key === "Enter") {
                    event.preventDefault();
                    void handleSearch();
                  }
                }}
                placeholder="Ej: mqtt_client_ca.key o BEGIN RSA PRIVATE KEY"
                type="text"
                value={query}
              />
            </label>
            <div className="flex gap-2">
              <Button className="px-3 py-2" onClick={() => void handleSearch()} type="button">
                Buscar
              </Button>
              <Button className="border-white/15 bg-transparent px-3 py-2 text-white hover:bg-white/10 hover:text-white" onClick={clearSearch} type="button">
                Limpiar
              </Button>
            </div>
          </div>
          {searching ? <p className="text-sm text-slate-400">Buscando en nombres y contenido…</p> : null}
          {searchError ? <p className="text-sm text-rose-300">{searchError}</p> : null}
          {submittedQuery ? (
            <div className="space-y-3">
              <div className="flex items-center justify-between gap-3 text-sm text-slate-400">
                <p className="min-w-0 break-words">
                  {searchResults.length ? `${searchResults.length} coincidencias para ` : "Sin coincidencias para "}
                  <span className="text-white">{submittedQuery}</span>
                </p>
              </div>
              {searchResults.length ? (
                <div className="max-h-72 space-y-3 overflow-auto pr-1">
                  {searchResults.map((item) => (
                    <button
                      className={`w-full rounded-xl border p-3 text-left transition ${selectedPath === item.relative_path ? "border-sky-400/30 bg-sky-400/10" : "border-white/10 bg-slate-900/70 hover:border-white/20 hover:bg-white/5"}`}
                      key={`${item.relative_path}-${item.match_types.join("-")}`}
                      onClick={() => void handleSelect(item.relative_path)}
                      type="button"
                    >
                      <div className="flex flex-wrap items-center gap-2">
                        {item.match_types.includes("filename") ? (
                          <span className="rounded-full border border-sky-400/30 bg-sky-400/10 px-2 py-1 text-[11px] uppercase tracking-[0.2em] text-sky-200">
                            nombre
                          </span>
                        ) : null}
                        {item.match_types.includes("content") ? (
                          <span className="rounded-full border border-emerald-400/30 bg-emerald-400/10 px-2 py-1 text-[11px] uppercase tracking-[0.2em] text-emerald-200">
                            contenido
                          </span>
                        ) : null}
                      </div>
                      <p className="mt-2 break-all text-sm font-medium text-white">{item.relative_path}</p>
                      <p className="mt-1 text-xs text-slate-500">{item.size} bytes</p>
                      {item.content_snippet ? (
                        <p className="mt-3 break-words rounded-xl border border-white/10 bg-slate-950/80 p-3 text-xs text-slate-300">
                          {item.content_line ? `Línea ${item.content_line}: ` : ""}
                          {item.content_snippet}
                        </p>
                      ) : null}
                    </button>
                  ))}
                </div>
              ) : null}
            </div>
          ) : null}
        </div>
        <div className="max-h-[70vh] overflow-auto pr-2">
          <div className="space-y-5">
            {sectionNodes.map((section) => (
              <div className="space-y-3 rounded-2xl border border-white/10 bg-slate-950/55 p-4" key={section.title}>
                <div className="space-y-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <p className="text-sm font-semibold text-white">{section.title}</p>
                    <span className="rounded-full border border-sky-400/20 bg-sky-400/10 px-2 py-1 text-[11px] uppercase tracking-[0.2em] text-sky-200">
                      {section.badge}
                    </span>
                  </div>
                  <p className="text-xs leading-6 text-slate-400">{section.description}</p>
                </div>
                <div className="grid min-w-0 gap-1 border-l border-white/10 pl-3">
                  {section.nodes.map((node) => (
                    <TreeBranch
                      depth={0}
                      jobId={jobId}
                      key={node.path}
                      node={node}
                      onSelect={(path) => void handleSelect(path)}
                      selectedPath={selectedPath}
                    />
                  ))}
                </div>
              </div>
            ))}
            {rootFiles.length ? (
              <div className="space-y-3 rounded-2xl border border-white/10 bg-slate-950/45 p-4">
                <div className="space-y-2">
                  <p className="text-sm font-semibold text-white">Documentos de control</p>
                  <p className="text-xs leading-6 text-slate-400">
                    Reportes principales, README, log operativo y metadatos del resultado persistido.
                  </p>
                </div>
                <div className="grid min-w-0 gap-1 border-l border-white/10 pl-3">
                  {rootFiles.map((node) => (
                    <TreeBranch
                      depth={1}
                      jobId={jobId}
                      key={node.path}
                      node={node}
                      onSelect={(path) => void handleSelect(path)}
                      selectedPath={selectedPath}
                    />
                  ))}
                </div>
              </div>
            ) : null}
            {otherRootNodes.length ? (
              <div className="space-y-3 rounded-2xl border border-white/10 bg-slate-950/35 p-4">
                <div className="space-y-2">
                  <p className="text-sm font-semibold text-white">Otros artefactos</p>
                  <p className="text-xs leading-6 text-slate-400">
                    Contenido persistido adicional fuera de las tres etapas principales del flujo.
                  </p>
                </div>
                <div className="grid min-w-0 gap-1 border-l border-white/10 pl-3">
                  {otherRootNodes.map((node) => (
                    <TreeBranch
                      depth={0}
                      jobId={jobId}
                      key={node.path}
                      node={node}
                      onSelect={(path) => void handleSelect(path)}
                      selectedPath={selectedPath}
                    />
                  ))}
                </div>
              </div>
            ) : null}
          </div>
        </div>
      </Card>
      <Card className="space-y-4">
        <div>
          <p className="text-xs uppercase tracking-[0.25em] text-emerald-300">Vista previa</p>
          <h2 className="mt-2 break-all text-xl font-semibold text-white">{selectedPath ?? "Selecciona un artefacto"}</h2>
        </div>
        {loading ? <p className="text-sm text-slate-400">Cargando archivo…</p> : null}
        {error ? <p className="text-sm text-rose-300">{error}</p> : null}
        {preview ? (
          preview.is_text ? (
            <pre className="max-h-[70vh] overflow-auto whitespace-pre-wrap break-words rounded-2xl border border-white/10 bg-slate-950/80 p-4 text-xs text-slate-200">
              {preview.content}
            </pre>
          ) : (
            <div className="rounded-2xl border border-white/10 bg-slate-950/80 p-4 text-sm text-slate-300">
              <p>Archivo binario no renderizable como texto.</p>
              <p className="mt-2 text-slate-400">MIME: {preview.mime_type}</p>
              <p className="text-slate-400">Tamaño: {preview.size} bytes</p>
            </div>
          )
        ) : (
          <p className="text-sm text-slate-400">Selecciona un archivo del árbol para inspeccionarlo.</p>
        )}
      </Card>
    </div>
  );
}
