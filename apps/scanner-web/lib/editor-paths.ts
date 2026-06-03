const WSL_DISTRO_NAME = process.env.NEXT_PUBLIC_WSL_DISTRO_NAME ?? process.env.WSL_DISTRO_NAME ?? "";
const EDITOR_PATH_MAPPINGS = process.env.NEXT_PUBLIC_EDITOR_PATH_MAPPINGS ?? "";

type PathMapping = {
  from: string;
  to: string;
};

function trimTrailingSlash(value: string) {
  if (value === "/") return value;
  return value.replace(/\/+$/, "");
}

function parsePathMappings(spec: string): PathMapping[] {
  return spec
    .split(";")
    .map((entry) => entry.trim())
    .filter(Boolean)
    .map((entry) => {
      const separatorIndex = entry.indexOf("=");
      if (separatorIndex <= 0) return null;
      const from = trimTrailingSlash(entry.slice(0, separatorIndex).trim());
      const to = trimTrailingSlash(entry.slice(separatorIndex + 1).trim());
      if (!from || !to) return null;
      return { from, to };
    })
    .filter((entry): entry is PathMapping => Boolean(entry));
}

function replacePathPrefix(path: string, mapping: PathMapping) {
  if (path !== mapping.from && !path.startsWith(`${mapping.from}/`)) return path;
  const suffix = path.slice(mapping.from.length);
  return `${mapping.to}${suffix}`;
}

export function mapPathForEditor(path: string | undefined) {
  const targetPath = String(path ?? "").trim();
  if (!targetPath) return "";
  return parsePathMappings(EDITOR_PATH_MAPPINGS).reduce(
    (currentPath, mapping) => replacePathPrefix(currentPath, mapping),
    targetPath
  );
}

export function buildVscodeHref(path: string | undefined, line: number | undefined) {
  const targetPath = mapPathForEditor(path);
  if (!targetPath) return null;
  const targetLine = Number(line ?? 1) || 1;
  if (WSL_DISTRO_NAME && targetPath.startsWith("/")) {
    const uncUriPath = `//wsl.localhost/${encodeURIComponent(WSL_DISTRO_NAME)}${encodeURI(targetPath)}`;
    return `vscode://file${uncUriPath}:${targetLine}:1`;
  }
  return `vscode://file${encodeURI(targetPath)}:${targetLine}:1`;
}
