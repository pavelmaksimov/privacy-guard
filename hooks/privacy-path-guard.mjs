#!/usr/bin/env node
// privacy-path-guard.mjs — общий оценщик политики доступа к файлам (allow/guard/deny)
// и PreToolUse / beforeReadFile хук для Antigravity, Claude Code и Cursor.

import {
  existsSync,
  lstatSync,
  readFileSync,
  readlinkSync,
  realpathSync,
  statSync,
} from "node:fs";
import {
  basename,
  dirname,
  extname,
  isAbsolute,
  join,
  resolve,
} from "node:path";
import { homedir } from "node:os";
import { fileURLToPath } from "node:url";

const HOME_DIR = resolve(homedir());

const DEFAULT_POLICY_PATH = resolve(
  process.env.XDG_CONFIG_HOME || resolve(HOME_DIR, ".config"),
  "privacy-guard",
  "privacy-paths.json",
);
const PRIVACY_GUARD_CMD_PREFIX =
  process.env.PRIVACY_GUARD_CMD_PREFIX || "privacy-guard";
const VALID_GUARD_MODES = new Set(["fast", "auto", "deep"]);
const DECISION_PRIORITY = { allow: 0, guard: 1, deny: 2 };

const SAFE_PG_SUBCOMMANDS = new Set([
  "health",
  "check-path",
  "redact",
  "redact-doc",
  "read-yandex-mail",
  "read-gmail",
  "read-cdp-page",
  "read-telegram",
  "telegram-action",
  "demask",
]);

const SAFE_SB_SUBCOMMANDS = new Set([
  "init",
  "list",
  "request",
  "fill-cdp",
  "write-env",
  "capture-botfather",
  "push-ssh-env",
  "timeweb-dns-a",
  "http",
  "proxy-exec",
  "env-keys",
  "import-env",
  "scrub",
]);

const SAFE_SB_DOTENV_RULES = new Set([".env", ".env.*", "*.env"]);
const SAFE_SB_DOTENV_GLOBS = [".env", ".env.*", "*.env"];
const SAFE_VAULT_OUT_GLOBS = ["*pg-vault*.json", "*privacy-guard-vault*.json"];
const SAFE_SB_DENIED_GLOBS = [
  "*.env.sops",
  "*.sops",
  "*.key",
  "*.pem",
  "*.p12",
  "*.pfx",
  "id_rsa*",
  "id_ed25519*",
  "id_ecdsa*",
  "*pg-vault*.json",
  "*privacy-guard-vault*.json",
];

const PYTHON_NOARG_FLAGS = new Set(["-u", "-B", "-E", "-s", "-S", "-I", "-O", "-OO", "-q", "-v", "-d"]);
const PYTHON_VALUE_FLAGS = new Set(["-W", "-X", "--check-hash-based-pycs"]);

const SB_SUBCOMMAND_FLAGS = {
  init: { bool: new Set(), value: new Set() },
  list: { bool: new Set(["--json"]), value: new Set() },
  request: {
    bool: new Set(),
    value: new Set(["--var", "--purpose", "--origins", "--env-files", "--description"]),
  },
  "fill-cdp": {
    bool: new Set(),
    value: new Set(["--selector", "--cdp", "--tab-url-prefix"]),
  },
  "write-env": { bool: new Set(), value: new Set(["--file", "--var"]) },
  "env-keys": { bool: new Set(["--json"]), value: new Set(["--file"]) },
  "import-env": {
    bool: new Set(),
    value: new Set(["--file", "--var", "--origins", "--env-files", "--description"]),
  },
  http: {
    bool: new Set(["--data-stdin", "--json"]),
    value: new Set([
      "-X",
      "--method",
      "-H",
      "--header",
      "-d",
      "--data",
      "--data-file",
      "--basic-auth-user",
      "--basic-auth-secret",
      "--timeout",
      "--max-response-bytes",
      "--privacy-guard",
      "--pg-url",
      "--vault-out",
    ]),
  },
  "capture-botfather": {
    bool: new Set(),
    value: new Set(["--bot-username", "--cdp", "--tab-url-prefix", "--origins", "--env-files", "--description"]),
  },
  "push-ssh-env": {
    bool: new Set(),
    value: new Set(["--ssh-host", "--remote-file", "--var"]),
  },
  "timeweb-dns-a": {
    bool: new Set(),
    value: new Set(["--domain", "--subdomain", "--ip", "--ttl"]),
  },
  scrub: { bool: new Set(), value: new Set() },
};

const METADATA_ONLY_CMDS = new Set([
  "ls",
  "ll",
  "dir",
  "stat",
  "file",
  "wc",
  "du",
  "df",
  "tree",
  "dirname",
  "basename",
  "realpath",
  "readlink",
  "touch",
  "mkdir",
  "chmod",
  "chown",
  "ln",
  "mv",
  "cp",
  "rm",
  "git",
  "echo",
  "printf",
  "true",
  "false",
  "test",
  "[",
  "[[",
  "pwd",
  "which",
  "type",
]);

const READER_CMDS = new Set([
  "cat",
  "tac",
  "head",
  "tail",
  "less",
  "more",
  "nl",
  "bat",
  "batcat",
  "sed",
  "awk",
  "gawk",
  "grep",
  "egrep",
  "fgrep",
  "rg",
  "ag",
  "ack",
  "strings",
  "base64",
  "xxd",
  "od",
  "hexdump",
  "pdftotext",
  "pdftohtml",
  "pdfimages",
  "pdfinfo",
  "antiword",
  "catdoc",
  "xlsx2csv",
  "jq",
  "yq",
  "cut",
  "sort",
  "uniq",
  "diff",
  "cmp",
  "comm",
  "tr",
  "tee",
  "source",
  ".",
  "python",
  "python3",
  "uv",
  "node",
  "perl",
  "ruby",
  "php",
  "sh",
  "bash",
  "curl",
]);

const GREP_CMDS = new Set(["grep", "egrep", "fgrep", "rg", "ag", "ack"]);
const GREP_VALUE_FLAGS = new Set([
  "-A",
  "-B",
  "-C",
  "-m",
  "-g",
  "-t",
  "-T",
  "-j",
  "--after-context",
  "--before-context",
  "--context",
  "--max-count",
  "--glob",
  "--iglob",
  "--type",
  "--type-not",
  "--threads",
  "--max-columns",
  "--color",
  "--encoding",
]);
const INTERPRETER_CMDS = new Set([
  "python",
  "python3",
  "node",
  "perl",
  "ruby",
  "php",
  "sh",
  "bash",
]);

/**
 * Resolves the policy file path from environment or standard repository locations.
 */
export function resolvePolicyPath(explicitPath = null) {
  if (explicitPath) return resolve(explicitPath);
  if (process.env.PRIVACY_PATHS_POLICY) {
    return resolve(process.env.PRIVACY_PATHS_POLICY);
  }
  if (existsSync(DEFAULT_POLICY_PATH)) return DEFAULT_POLICY_PATH;
  const sibling = resolve(
    dirname(fileURLToPath(import.meta.url)),
    "privacy-paths.example.json",
  );
  if (existsSync(sibling)) return sibling;
  return DEFAULT_POLICY_PATH;
}

/**
 * Loads and validates the JSON path policy. Throws on missing or invalid JSON.
 */
export function loadPolicy(explicitPath = null) {
  const path = resolvePolicyPath(explicitPath);
  const raw = readFileSync(path, "utf8");
  const parsed = JSON.parse(raw);
  if (!parsed || typeof parsed !== "object") {
    throw new Error(`Invalid privacy-paths policy object: ${path}`);
  }
  const exp = (p) => expandAndResolve(String(p), HOME_DIR);
  if (parsed.deny && typeof parsed.deny === "object") {
    if (Array.isArray(parsed.deny.exact_paths)) parsed.deny.exact_paths = parsed.deny.exact_paths.map(exp);
    if (Array.isArray(parsed.deny.prefixes)) parsed.deny.prefixes = parsed.deny.prefixes.map(exp);
  }
  for (const key of ["guard_roots", "mixed_roots"]) {
    if (Array.isArray(parsed[key])) {
      parsed[key] = parsed[key].map((e) => (e && e.path ? { ...e, path: exp(e.path) } : e));
    }
  }
  for (const key of [
    "allow_roots",
    "system_allow_prefixes",
    "default_external_media_prefixes",
    "marker_stop_dirs",
  ]) {
    if (Array.isArray(parsed[key])) parsed[key] = parsed[key].map(exp);
  }
  return parsed;
}

const policyCache = new Map();

/**
 * Loads and caches the JSON path policy keyed by resolved path and mtimeMs.
 * Reloads automatically on change and throws fail-closed if missing/invalid.
 */
export function loadPolicyCached(explicitPath = null) {
  const path = resolvePolicyPath(explicitPath);
  const st = statSync(path);
  const cached = policyCache.get(path);
  if (cached && cached.mtimeMs === st.mtimeMs) {
    return cached.policy;
  }
  const policy = loadPolicy(path);
  policyCache.set(path, { mtimeMs: st.mtimeMs, policy });
  return policy;
}

/**
 * Expands leading ~ and resolves relative paths against cwd.
 */
export function expandAndResolve(rawPath, cwd = HOME_DIR) {
  let target = String(rawPath || "").trim();
  if (target === "~") {
    target = HOME_DIR;
  } else if (target.startsWith("~/")) {
    target = `${HOME_DIR}/${target.slice(2)}`;
  } else if (target === "$HOME") {
    target = HOME_DIR;
  } else if (target.startsWith("$HOME/")) {
    target = `${HOME_DIR}/${target.slice(6)}`;
  }
  return isAbsolute(target) ? resolve(target) : resolve(cwd || HOME_DIR, target);
}

function isInside(child, parent) {
  const cleanParent = parent === "/" ? "/" : resolve(parent);
  if (cleanParent === "/") return child.startsWith("/");
  return child === cleanParent || child.startsWith(`${cleanParent}/`);
}

function safeStat(path) {
  try {
    return statSync(path);
  } catch {
    return null;
  }
}

function safeLstat(path) {
  try {
    return lstatSync(path);
  } catch {
    return null;
  }
}

/**
 * Resolves symlinks for existing paths, dangling symlinks, and existing ancestor directories.
 */
function resolveRealWithAncestors(targetPath, depth = 0) {
  if (depth > 16) return targetPath;
  try {
    return realpathSync(targetPath);
  } catch {
    const parts = [];
    let cur = targetPath;
    while (cur && cur !== dirname(cur)) {
      const curLst = safeLstat(cur);
      if (curLst) {
        if (curLst.isSymbolicLink()) {
          try {
            const linkTarget = readlinkSync(cur);
            const nextCur = isAbsolute(linkTarget)
              ? resolve(linkTarget)
              : resolve(dirname(cur), linkTarget);
            const resolvedCur = resolveRealWithAncestors(nextCur, depth + 1);
            return resolve(resolvedCur, ...parts.reverse());
          } catch {
            return targetPath;
          }
        }
        try {
          return resolve(realpathSync(cur), ...parts.reverse());
        } catch {
          return targetPath;
        }
      }
      parts.push(basename(cur));
      cur = dirname(cur);
    }
    return targetPath;
  }
}

function globToRegex(glob) {
  const escaped = glob
    .replace(/[.+^${}()|[\]\\]/g, "\\$&")
    .replace(/\*/g, ".*")
    .replace(/\?/g, ".");
  return new RegExp(`^${escaped}$`, "i");
}

function normalizeWorktreeAgentPath(resolvedPath, policy) {
  const cfg = policy.worktree_agent_rewrite;
  if (!cfg || typeof cfg !== "object") return resolvedPath;

  const marker = cfg.worktree_marker || "/worktrees/";
  const segment = cfg.repo_segment || "/agent";
  const canonicalPrefix = expandAndResolve(cfg.canonical_prefix || HOME_DIR, HOME_DIR);
  const idx = resolvedPath.indexOf(marker);
  if (idx !== -1) {
    const afterMarker = resolvedPath.slice(idx + marker.length);
    const slashIdx = afterMarker.indexOf("/");
    if (slashIdx > 0) {
      const rest = afterMarker.slice(slashIdx);
      if (rest === segment) return canonicalPrefix;
      if (rest.startsWith(`${segment}/`)) {
        return `${canonicalPrefix}${rest.slice(segment.length)}`;
      }
    }
  }

  const gwPrefix = cfg.git_workspaces_prefix;
  if (gwPrefix && isInside(resolvedPath, gwPrefix) && resolvedPath !== gwPrefix) {
    const tail = resolvedPath.slice(gwPrefix.length + 1);
    const branchSlash = tail.indexOf("/");
    if (branchSlash === -1) return canonicalPrefix;
    return `${canonicalPrefix}${tail.slice(branchSlash)}`;
  }

  return resolvedPath;
}

function readMarkerMode(markerPath, defaultMode) {
  try {
    const text = readFileSync(markerPath, "utf8");
    for (const line of text.split(/\r?\n/)) {
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith("#")) continue;
      const candidate = trimmed.toLowerCase();
      if (VALID_GUARD_MODES.has(candidate)) return candidate;
      return defaultMode;
    }
  } catch {
    return defaultMode;
  }
  return defaultMode;
}

function findGuardedMarker(resolvedPath, isDir, policy) {
  const markerName = policy.marker_file || ".guarded";
  const stopDirs = new Set(
    (policy.marker_stop_dirs || [HOME_DIR, "/"]).map((d) =>
      expandAndResolve(d, HOME_DIR),
    ),
  );
  const defaultMode = policy.marker_default_mode || "auto";

  let dir = isDir ? resolvedPath : dirname(resolvedPath);
  while (dir && !stopDirs.has(dir)) {
    const markerPath = join(dir, markerName);
    const st = safeStat(markerPath);
    if (st && st.isFile()) {
      return {
        markerPath,
        mode: readMarkerMode(markerPath, defaultMode),
      };
    }
    const parent = dirname(dir);
    if (parent === dir) break;
    dir = parent;
  }
  return null;
}

function buildRecommendedCommand(targetPath, mode, ext, isDir, policy) {
  if (isDir) return null;
  const docExts = new Set((policy.redact_doc_extensions || []).map((e) => e.toLowerCase()));
  const textExts = new Set((policy.redact_text_extensions || []).map((e) => e.toLowerCase()));
  const quoted = shellQuote(targetPath);

  if (docExts.has(ext)) {
    return `${PRIVACY_GUARD_CMD_PREFIX} redact-doc ${quoted} --mode ${mode} --vault-out /tmp/pg-vault.json --json`;
  }
  if (!ext || textExts.has(ext)) {
    return `${PRIVACY_GUARD_CMD_PREFIX} redact --file ${quoted} --mode ${mode} --vault-out /tmp/pg-vault.json --json`;
  }
  return null;
}

function shellQuote(value) {
  if (/^[A-Za-z0-9_./:-]+$/.test(value)) return value;
  return `'${value.replace(/'/g, "'\\''")}'`;
}

function evaluateSingleResolvedPath(resolvedPath, policy) {
  const base = basename(resolvedPath);
  const lowerBase = base.toLowerCase();
  const ext = extname(lowerBase);
  const st = safeStat(resolvedPath);
  const isDir = Boolean(st && st.isDirectory());

  const denyCfg = policy.deny || {};
  const exactPaths = new Set((denyCfg.exact_paths || []).map((p) => resolve(p)));
  if (exactPaths.has(resolvedPath)) {
    return {
      decision: "deny",
      mode: null,
      reason: "secret_file",
      rule: resolvedPath,
      path: resolvedPath,
      recommendedCommand: null,
    };
  }

  for (const prefix of denyCfg.prefixes || []) {
    if (isInside(resolvedPath, prefix)) {
      return {
        decision: "deny",
        mode: null,
        reason: "secret_prefix",
        rule: resolve(prefix),
        path: resolvedPath,
        recommendedCommand: null,
      };
    }
  }

  const exemptions = new Set(
    (denyCfg.basename_exemptions || []).map((n) => n.toLowerCase()),
  );
  if (!exemptions.has(lowerBase)) {
    for (const glob of denyCfg.basename_globs || []) {
      if (globToRegex(glob).test(base)) {
        return {
          decision: "deny",
          mode: null,
          reason: "secret_glob",
          rule: glob,
          path: resolvedPath,
          recommendedCommand: null,
        };
      }
    }
  }

  const alwaysAllowNames = new Set(
    (policy.always_allow_basenames || [".guarded"]).map((n) => n.toLowerCase()),
  );
  if (alwaysAllowNames.has(lowerBase)) {
    return {
      decision: "allow",
      mode: null,
      reason: "marker_file",
      rule: base,
      path: resolvedPath,
      recommendedCommand: null,
    };
  }

  const markerHit = findGuardedMarker(resolvedPath, isDir, policy);
  if (markerHit) {
    return {
      decision: "guard",
      mode: markerHit.mode,
      reason: "guarded_marker",
      rule: markerHit.markerPath,
      path: resolvedPath,
      recommendedCommand: buildRecommendedCommand(
        resolvedPath,
        markerHit.mode,
        ext,
        isDir,
        policy,
      ),
    };
  }

  const canonicalPath = normalizeWorktreeAgentPath(resolvedPath, policy);

  const guardRoots = [...(policy.guard_roots || [])].sort(
    (a, b) => b.path.length - a.path.length,
  );
  for (const entry of guardRoots) {
    if (isInside(canonicalPath, entry.path)) {
      const exempt = new Set(
        (entry.exempt_basenames || []).map((n) => n.toLowerCase()),
      );
      if (exempt.has(lowerBase)) break;
      const mode = entry.mode || "auto";
      return {
        decision: "guard",
        mode,
        reason: "guard_root",
        rule: entry.path,
        path: resolvedPath,
        recommendedCommand: buildRecommendedCommand(
          resolvedPath,
          mode,
          ext,
          isDir,
          policy,
        ),
      };
    }
  }

  const mixedRoots = [...(policy.mixed_roots || [])].sort(
    (a, b) => b.path.length - a.path.length,
  );
  for (const entry of mixedRoots) {
    if (isInside(canonicalPath, entry.path)) {
      if (!isDir) {
        const guardExts = new Set(
          (entry.guard_extensions || []).map((e) => e.toLowerCase()),
        );
        if (guardExts.has(ext)) {
          const mode = entry.mode || "auto";
          return {
            decision: "guard",
            mode,
            reason: "mixed_root_ext",
            rule: entry.path,
            path: resolvedPath,
            recommendedCommand: buildRecommendedCommand(
              resolvedPath,
              mode,
              ext,
              isDir,
              policy,
            ),
          };
        }
      }
      break;
    }
  }

  const allowRoots = [...(policy.allow_roots || [])].sort(
    (a, b) => b.length - a.length,
  );
  for (const root of allowRoots) {
    if (isInside(resolvedPath, root)) {
      return {
        decision: "allow",
        mode: null,
        reason: "allow_root",
        rule: root,
        path: resolvedPath,
        recommendedCommand: null,
      };
    }
  }

  for (const extPrefix of policy.default_external_media_prefixes || []) {
    if (isInside(resolvedPath, extPrefix)) {
      const mode = policy.default_home_mode || "auto";
      return {
        decision: "guard",
        mode,
        reason: "external_media",
        rule: extPrefix,
        path: resolvedPath,
        recommendedCommand: buildRecommendedCommand(
          resolvedPath,
          mode,
          ext,
          isDir,
          policy,
        ),
      };
    }
  }

  for (const sysPrefix of policy.system_allow_prefixes || []) {
    if (isInside(resolvedPath, sysPrefix)) {
      return {
        decision: "allow",
        mode: null,
        reason: "system_allow",
        rule: sysPrefix,
        path: resolvedPath,
        recommendedCommand: null,
      };
    }
  }

  if (isInside(resolvedPath, HOME_DIR)) {
    const mode = policy.default_home_mode || "auto";
    return {
      decision: policy.default_home_decision || "guard",
      mode,
      reason: "outside_allowlist",
      rule: HOME_DIR,
      path: resolvedPath,
      recommendedCommand: buildRecommendedCommand(
        resolvedPath,
        mode,
        ext,
        isDir,
        policy,
      ),
    };
  }

  return {
    decision: "allow",
    mode: null,
    reason: "outside_home",
    rule: null,
    path: resolvedPath,
    recommendedCommand: null,
  };
}

/**
 * Evaluates a target path (and its symlink-resolved realpath) against the policy.
 */
export function evaluatePath(targetPath, { policy, cwd = HOME_DIR } = {}) {
  const logical = expandAndResolve(targetPath, cwd);
  const real = resolveRealWithAncestors(logical);

  const logicalRes = evaluateSingleResolvedPath(logical, policy);
  if (real === logical) return logicalRes;

  const realRes = evaluateSingleResolvedPath(real, policy);
  if (DECISION_PRIORITY[realRes.decision] > DECISION_PRIORITY[logicalRes.decision]) {
    return {
      ...realRes,
      path: logical,
      resolvedPath: real,
      viaSymlink: true,
    };
  }
  return {
    ...logicalRes,
    resolvedPath: real,
  };
}

/**
 * Splits a shell command into pipeline/sequence segments while respecting quotes.
 */
function splitShellSegments(command) {
  const segments = [];
  let current = "";
  let inSingle = false;
  let inDouble = false;
  let escaped = false;

  for (let i = 0; i < command.length; i += 1) {
    const ch = command[i];
    if (escaped) {
      current += ch;
      escaped = false;
      continue;
    }
    if (!inSingle && ch === "\\") {
      current += ch;
      escaped = true;
      continue;
    }
    if (!inDouble && ch === "'") {
      inSingle = !inSingle;
      current += ch;
      continue;
    }
    if (!inSingle && ch === '"') {
      inDouble = !inDouble;
      current += ch;
      continue;
    }
    if (!inSingle && !inDouble) {
      const two = command.slice(i, i + 2);
      if (two === "&&" || two === "||") {
        segments.push({ text: current, piped: false });
        current = "";
        i += 1;
        continue;
      }
      if (ch === ";") {
        segments.push({ text: current, piped: false });
        current = "";
        continue;
      }
      if (ch === "|") {
        segments.push({ text: current, piped: true });
        current = "";
        continue;
      }
      if (ch === "\n") {
        segments.push({ text: current, piped: false });
        current = "";
        continue;
      }
    }
    current += ch;
  }
  if (current.trim()) segments.push({ text: current, piped: false });
  return segments;
}

/**
 * Tokenizes a single shell segment, separating input redirections (`< path`).
 */
function tokenizeSegment(segment) {
  const tokens = [];
  const inputRedirs = [];
  let current = "";
  let hasToken = false;
  let inSingle = false;
  let inDouble = false;
  let escaped = false;

  const pushCurrent = () => {
    if (hasToken) {
      tokens.push(current);
      current = "";
      hasToken = false;
    }
  };

  for (let i = 0; i < segment.length; i += 1) {
    const ch = segment[i];
    if (escaped) {
      current += ch;
      hasToken = true;
      escaped = false;
      continue;
    }
    if (!inSingle && ch === "\\") {
      escaped = true;
      hasToken = true;
      continue;
    }
    if (!inDouble && ch === "'") {
      inSingle = !inSingle;
      hasToken = true;
      continue;
    }
    if (!inSingle && ch === '"') {
      inDouble = !inDouble;
      hasToken = true;
      continue;
    }
    if (!inSingle && !inDouble && /\s/.test(ch)) {
      pushCurrent();
      continue;
    }
    if (!inSingle && !inDouble && (ch === "<" || ch === ">")) {
      // Preserve fd prefix such as 0< or 2> as non-redirection if only digits.
      if (hasToken && !/^\d+$/.test(current)) pushCurrent();
      else {
        current = "";
        hasToken = false;
      }
      const next = segment[i + 1];
      if (ch === "<" && next === "<") {
        // Here-doc / here-string: skip token marker << or <<<.
        while (segment[i + 1] === "<") i += 1;
        tokens.push("<<HEREDOC>>");
        continue;
      }
      if (ch === "<" && next !== "&") {
        // Skip optional whitespace, capture next word as input redirection target.
        let j = i + 1;
        while (j < segment.length && /\s/.test(segment[j])) j += 1;
        let redirPath = "";
        let rSingle = false;
        let rDouble = false;
        while (j < segment.length) {
          const rc = segment[j];
          if (!rDouble && rc === "'") {
            rSingle = !rSingle;
            j += 1;
            continue;
          }
          if (!rSingle && rc === '"') {
            rDouble = !rDouble;
            j += 1;
            continue;
          }
          if (!rSingle && !rDouble && /[\s<>]/.test(rc)) break;
          redirPath += rc;
          j += 1;
        }
        if (redirPath) inputRedirs.push(redirPath);
        i = j - 1;
        continue;
      }
      // Output redirection (`>` / `>>` / `>&`): skip operator and target filename.
      let j = i + 1;
      if (segment[j] === ">") j += 1;
      if (segment[j] === "&") {
        i = j;
        continue;
      }
      while (j < segment.length && /\s/.test(segment[j])) j += 1;
      let oSingle = false;
      let oDouble = false;
      while (j < segment.length) {
        const oc = segment[j];
        if (!oDouble && oc === "'") oSingle = !oSingle;
        else if (!oSingle && oc === '"') oDouble = !oDouble;
        else if (!oSingle && !oDouble && /[\s<>]/.test(oc)) break;
        j += 1;
      }
      i = j - 1;
      continue;
    }
    current += ch;
    hasToken = true;
  }
  pushCurrent();
  return { tokens, inputRedirs };
}

function stripEnvPrefix(tokens) {
  let idx = 0;
  while (idx < tokens.length) {
    const tok = tokens[idx];
    if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(tok)) {
      idx += 1;
      continue;
    }
    if (tok === "env") {
      idx += 1;
      while (idx < tokens.length) {
        const sub = tokens[idx];
        if (sub === "-u" || sub === "--unset" || sub === "-C" || sub === "--chdir") {
          idx += 2;
          continue;
        }
        if (sub.startsWith("-") || /^[A-Za-z_][A-Za-z0-9_]*=/.test(sub)) {
          idx += 1;
          continue;
        }
        break;
      }
      continue;
    }
    break;
  }
  return tokens.slice(idx);
}

function unwrapUvCommand(args) {
  if (!args.length) return [];
  const sub = args[0];
  if (sub === "run") {
    let i = 1;
    while (i < args.length) {
      const a = args[i];
      if (a === "--") {
        i += 1;
        break;
      }
      if (a === "--with" || a === "--python" || a === "-p" || a === "--directory") {
        i += 2;
        continue;
      }
      if (a.startsWith("-")) {
        i += 1;
        continue;
      }
      break;
    }
    return args.slice(i);
  }
  if (sub === "tool" && args[1] === "run") {
    return args.slice(2);
  }
  return [];
}

function extractCliScriptArgs(tokens, binaryName, scriptBasename) {
  if (!tokens.length) return null;
  const cmdName = basename(tokens[0]);
  if (cmdName === binaryName) {
    return tokens.slice(1);
  }
  if (cmdName === "python" || cmdName === "python3") {
    let i = 1;
    while (i < tokens.length) {
      const tok = tokens[i];
      if (tok === "-c" || tok === "-m" || tok === "-") return null;
      if (PYTHON_VALUE_FLAGS.has(tok)) {
        i += 2;
        continue;
      }
      if (tok.startsWith("-W") || tok.startsWith("-X") || PYTHON_NOARG_FLAGS.has(tok)) {
        i += 1;
        continue;
      }
      if (tok.startsWith("-")) return null;
      if (basename(tok) === scriptBasename) {
        return tokens.slice(i + 1);
      }
      return null;
    }
  }
  return null;
}

function detectPrivacyGuardInvocation(tokens) {
  const pgArgs = extractCliScriptArgs(tokens, "privacy-guard", "privacy-guard.py");
  if (!pgArgs) return null;

  let i = 0;
  while (i < pgArgs.length) {
    const tok = pgArgs[i];
    if (tok === "--url" || tok === "--timeout") {
      i += 2;
      continue;
    }
    if (tok.startsWith("--url=") || tok.startsWith("--timeout=")) {
      i += 1;
      continue;
    }
    if (tok.startsWith("-")) {
      i += 1;
      continue;
    }
    if (SAFE_PG_SUBCOMMANDS.has(tok)) {
      return { subcommand: tok, rest: pgArgs.slice(i + 1) };
    }
    break;
  }
  return null;
}

function parsePrivacyGuardTarget(subcommand, rest) {
  const fileArgs = [];
  const outArgs = [];
  const vaultOutArgs = [];

  const valueFlags = new Set([
    "--mode",
    "--vault-out",
    "--vault",
    "--file",
    "--out",
    "--cdp",
    "--tab-url-prefix",
    "--allowed-mailbox",
    "--selector",
    "--max-chars",
    "--policy",
    "--allow-chat",
    "--max-messages",
    "--action",
    "--ref",
    "--text",
  ]);

  const positional = [];
  for (let i = 0; i < rest.length; i += 1) {
    const tok = rest[i];
    if (tok.startsWith("--file=")) {
      fileArgs.push(tok.slice(7));
      continue;
    }
    if (tok.startsWith("--out=")) {
      outArgs.push(tok.slice(6));
      continue;
    }
    if (tok.startsWith("--vault-out=")) {
      vaultOutArgs.push(tok.slice("--vault-out=".length));
      continue;
    }
    if (valueFlags.has(tok)) {
      const val = rest[i + 1] ?? "";
      if (tok === "--file") fileArgs.push(val);
      if (tok === "--out") outArgs.push(val);
      if (tok === "--vault-out") vaultOutArgs.push(val);
      i += 1;
      continue;
    }
    if (tok.startsWith("-")) continue;
    positional.push(tok);
  }

  const outArg = outArgs.length ? outArgs[outArgs.length - 1] : null;
  if (subcommand === "redact-doc") {
    return { targets: positional[0] ? [positional[0]] : [], outArg, outArgs, vaultOutArgs };
  }
  if (subcommand === "redact" || subcommand === "demask") {
    return { targets: fileArgs, outArg, outArgs, vaultOutArgs };
  }
  return { targets: [], outArg, outArgs, vaultOutArgs };
}

function detectSecretBrokerInvocation(tokens) {
  const sbArgs = extractCliScriptArgs(tokens, "secret-broker", "secret-broker.py");
  if (!sbArgs) return null;

  const configDirs = [];
  const policyArgs = [];
  let i = 0;
  while (i < sbArgs.length) {
    const tok = sbArgs[i];
    if (tok === "--config-dir" || tok === "--policy") {
      if (i + 1 >= sbArgs.length) {
        return { invalid: true, token: tok };
      }
      const val = sbArgs[i + 1];
      if (tok === "--config-dir") configDirs.push(val);
      if (tok === "--policy") policyArgs.push(val);
      i += 2;
      continue;
    }
    if (tok.startsWith("--config-dir=")) {
      configDirs.push(tok.slice("--config-dir=".length));
      i += 1;
      continue;
    }
    if (tok.startsWith("--policy=")) {
      policyArgs.push(tok.slice("--policy=".length));
      i += 1;
      continue;
    }
    if (tok === "-h" || tok === "--help") {
      return {
        invalid: false,
        helpOnly: true,
        subcommand: null,
        rest: [],
        configDirs,
        policyArgs,
      };
    }
    if (tok.startsWith("-")) {
      return { invalid: true, token: tok };
    }
    if (SAFE_SB_SUBCOMMANDS.has(tok)) {
      return {
        invalid: false,
        subcommand: tok,
        rest: sbArgs.slice(i + 1),
        configDirs,
        policyArgs,
      };
    }
    return { invalid: true, token: tok };
  }
  return { invalid: true, token: "(missing-subcommand)" };
}

function evaluateSafeVaultOutTarget(rawPath, { policy, cwd }) {
  const logical = expandAndResolve(rawPath, cwd);
  const lst = safeLstat(logical);
  if (lst && lst.isSymbolicLink()) {
    return {
      decision: "deny",
      mode: null,
      reason: "vault_out_requires_pg_vault_filename",
      rule: "*pg-vault*.json",
      path: logical,
      recommendedCommand: null,
    };
  }
  const real = resolveRealWithAncestors(logical);
  for (const candidate of [logical, real]) {
    if (
      isInside(candidate, "/dev") ||
      isInside(candidate, "/proc") ||
      (!isInside(candidate, "/tmp") && !isInside(candidate, HOME_DIR))
    ) {
      return {
        decision: "deny",
        mode: null,
        reason: "vault_out_requires_pg_vault_filename",
        rule: "*pg-vault*.json",
        path: logical,
        recommendedCommand: null,
      };
    }
    const base = basename(candidate);
    const matchesVaultGlob = SAFE_VAULT_OUT_GLOBS.some((g) => globToRegex(g).test(base));
    if (!matchesVaultGlob) {
      return {
        decision: "deny",
        mode: null,
        reason: "vault_out_requires_pg_vault_filename",
        rule: "*pg-vault*.json",
        path: logical,
        recommendedCommand: null,
      };
    }
    const st = safeStat(candidate);
    if (st && !st.isFile()) {
      return {
        decision: "deny",
        mode: null,
        reason: "vault_out_requires_pg_vault_filename",
        rule: "*pg-vault*.json",
        path: logical,
        recommendedCommand: null,
      };
    }
  }
  return null;
}

function isSafeBrokerDotenvSinglePath(resolvedPath, policy) {
  const base = basename(resolvedPath);
  const matchesDenied = SAFE_SB_DENIED_GLOBS.some((g) => globToRegex(g).test(base));
  const matchesDotenv = !matchesDenied && SAFE_SB_DOTENV_GLOBS.some((g) => globToRegex(g).test(base));
  if (!matchesDotenv) {
    return {
      ok: false,
      violation: {
        decision: "deny",
        mode: null,
        reason: "secret_broker_non_dotenv_file",
        rule: "dotenv_only",
        path: resolvedPath,
        recommendedCommand: null,
      },
    };
  }
  const singleRes = evaluateSingleResolvedPath(resolvedPath, policy);
  if (
    singleRes.decision === "deny" &&
    !(singleRes.reason === "secret_glob" && SAFE_SB_DOTENV_RULES.has(singleRes.rule))
  ) {
    return { ok: false, violation: singleRes };
  }
  return { ok: true, violation: null };
}

function evaluateSafeBrokerDotenvTarget(rawPath, { policy, cwd }) {
  const logical = expandAndResolve(rawPath, cwd);
  const real = resolveRealWithAncestors(logical);
  const logChk = isSafeBrokerDotenvSinglePath(logical, policy);
  if (!logChk.ok) return logChk.violation;
  if (real !== logical) {
    const realChk = isSafeBrokerDotenvSinglePath(real, policy);
    if (!realChk.ok) {
      return {
        ...realChk.violation,
        path: logical,
        resolvedPath: real,
        viaSymlink: true,
      };
    }
  }
  return null;
}

function parseStrictSubcommandFlags(rest, spec) {
  const values = new Map();
  const pushVal = (k, v) => {
    if (!values.has(k)) values.set(k, []);
    values.get(k).push(v);
  };
  for (let i = 0; i < rest.length; i += 1) {
    const tok = rest[i];
    if (tok === "--") continue;
    if (!tok.startsWith("-")) continue;
    if (tok === "-h" || tok === "--help") continue;
    if (tok === "--allow-unlisted-origin" || tok.startsWith("--allow-unlisted-origin=")) {
      return { humanOnly: true, unknownFlag: null, values };
    }
    const eqIdx = tok.indexOf("=");
    if (eqIdx !== -1) {
      const flag = tok.slice(0, eqIdx);
      const val = tok.slice(eqIdx + 1);
      if (!spec.value.has(flag)) {
        return { humanOnly: false, unknownFlag: tok, values };
      }
      pushVal(flag, val);
      continue;
    }
    if (spec.bool.has(tok)) continue;
    if (spec.value.has(tok)) {
      if (i + 1 >= rest.length) {
        return { humanOnly: false, unknownFlag: tok, values };
      }
      pushVal(tok, rest[i + 1]);
      i += 1;
      continue;
    }
    return { humanOnly: false, unknownFlag: tok, values };
  }
  return { humanOnly: false, unknownFlag: null, values };
}

function parseProxyExecInvocation(rest) {
  const valueFlags = new Set([
    "--bind",
    "--base-url-env",
    "--timeout",
    "--max-response-bytes",
    "--privacy-guard",
    "--pg-url",
  ]);
  for (let i = 0; i < rest.length; i += 1) {
    const tok = rest[i];
    if (tok === "--") {
      return { unknownFlag: null, innerTokens: rest.slice(i + 1) };
    }
    if (!tok.startsWith("-")) {
      return { unknownFlag: null, innerTokens: rest.slice(i) };
    }
    const eqIdx = tok.indexOf("=");
    if (eqIdx !== -1) {
      const flag = tok.slice(0, eqIdx);
      if (!valueFlags.has(flag)) return { unknownFlag: tok, innerTokens: [] };
      continue;
    }
    if (valueFlags.has(tok)) {
      if (i + 1 >= rest.length) return { unknownFlag: tok, innerTokens: [] };
      i += 1;
      continue;
    }
    return { unknownFlag: tok, innerTokens: [] };
  }
  return { unknownFlag: null, innerTokens: [] };
}

function evaluateSecretBrokerCommand(sb, { policy, cwd }) {
  if (sb.invalid) {
    return {
      decision: "deny",
      mode: null,
      reason: "secret_broker_forbidden_subcommand_or_flag",
      rule: String(sb.token || "secret-broker"),
      path: "secret-broker",
      recommendedCommand: null,
    };
  }

  let worst = null;

  for (const cfgDir of sb.configDirs) {
    const cfgResolved = expandAndResolve(cfgDir, cwd);
    const cfgReal = resolveRealWithAncestors(cfgResolved);
    for (const candidate of [cfgResolved, cfgReal]) {
      if (!isInside(candidate, "/tmp") && candidate !== resolve(HOME_DIR, ".config", "secret-broker")) {
        const cfgRes = evaluatePath(candidate, { policy, cwd });
        if (cfgRes.decision !== "allow") {
          worst = stricterViolation(worst, cfgRes);
        }
      }
    }
  }

  for (const polPath of sb.policyArgs) {
    const polRes = evaluatePath(polPath, { policy, cwd });
    if (polRes.decision !== "allow") {
      worst = stricterViolation(worst, polRes);
    }
  }

  if (sb.helpOnly) {
    return worst;
  }

  if (sb.subcommand === "proxy-exec") {
    const px = parseProxyExecInvocation(sb.rest);
    if (px.unknownFlag || !px.innerTokens.length) {
      return {
        decision: "deny",
        mode: null,
        reason: "secret_broker_forbidden_subcommand_or_flag",
        rule: px.unknownFlag || "proxy-exec",
        path: "secret-broker",
        recommendedCommand: null,
      };
    }
    const innerCmd = px.innerTokens.map((t) => shellQuote(t)).join(" ");
    const nested = evaluateShellCommand(innerCmd, { policy, cwd });
    if (nested.violation) {
      worst = stricterViolation(worst, nested.violation);
    }
    return worst;
  }

  const flagSpec = SB_SUBCOMMAND_FLAGS[sb.subcommand];
  if (!flagSpec) {
    return {
      decision: "deny",
      mode: null,
      reason: "secret_broker_forbidden_subcommand_or_flag",
      rule: sb.subcommand,
      path: "secret-broker",
      recommendedCommand: null,
    };
  }

  const parsedFlags = parseStrictSubcommandFlags(sb.rest, flagSpec);
  if (parsedFlags.humanOnly) {
    return {
      decision: "deny",
      mode: null,
      reason: "secret_broker_human_only_flag",
      rule: "--allow-unlisted-origin",
      path: "secret-broker",
      recommendedCommand: null,
    };
  }
  if (parsedFlags.unknownFlag) {
    return {
      decision: "deny",
      mode: null,
      reason: "secret_broker_forbidden_subcommand_or_flag",
      rule: parsedFlags.unknownFlag,
      path: "secret-broker",
      recommendedCommand: null,
    };
  }

  for (const fileArg of parsedFlags.values.get("--file") || []) {
    worst = stricterViolation(worst, evaluateSafeBrokerDotenvTarget(fileArg, { policy, cwd }));
  }

  for (const envFilesArg of parsedFlags.values.get("--env-files") || []) {
    if (envFilesArg.trim() === "-") continue;
    for (const item of envFilesArg.split(",").map((s) => s.trim()).filter(Boolean)) {
      if (item.startsWith("ssh://")) continue;
      worst = stricterViolation(worst, evaluateSafeBrokerDotenvTarget(item, { policy, cwd }));
    }
  }

  for (const dataFile of parsedFlags.values.get("--data-file") || []) {
    const dfRes = evaluatePath(dataFile, { policy, cwd });
    if (dfRes.decision !== "allow") {
      worst = stricterViolation(worst, dfRes);
    }
  }

  for (const vaultOut of parsedFlags.values.get("--vault-out") || []) {
    worst = stricterViolation(worst, evaluateSafeVaultOutTarget(vaultOut, { policy, cwd }));
  }

  return worst;
}

function isCanonicalAgentScriptPath(_rawArg, _expectedBasenames, _opts) {
  return false;
}

function isDiagnosticTestInvocation(tokens, { policy, cwd }) {
  if (!tokens.length) return false;
  if (tokens.some((t) => t === "-c" || t === "-e" || t === "--eval" || t.startsWith("-e"))) {
    return false;
  }
  const base = basename(tokens[0]);
  if (base === "node") {
    const nonFlags = tokens.slice(1).filter((t) => !t.startsWith("-"));
    if (
      tokens.includes("--test") &&
      nonFlags.length === 1 &&
      isCanonicalAgentScriptPath(nonFlags[0], ["test_privacy_path_guard.mjs"], { policy, cwd })
    ) {
      return true;
    }
    if (
      tokens.includes("--check") &&
      nonFlags.length === 1 &&
      isCanonicalAgentScriptPath(nonFlags[0], ["privacy-path-guard.mjs"], { policy, cwd })
    ) {
      return true;
    }
  }
  if (base === "python" || base === "python3") {
    const allowedScripts = ["test_privacy_guard.py", "test_secret_broker.py"];
    const rest = tokens.slice(1);
    if (
      rest.length >= 1 &&
      rest.every((t, idx) =>
        idx === rest.length - 1
          ? isCanonicalAgentScriptPath(t, allowedScripts, { policy, cwd })
          : t === "-v" || t === "-u" || (t === "-m" && rest[idx + 1] === "unittest") || (t === "unittest" && rest[idx - 1] === "-m"),
      ) &&
      isCanonicalAgentScriptPath(rest[rest.length - 1], allowedScripts, { policy, cwd })
    ) {
      return true;
    }
  }
  return false;
}

function extractInlineCodePaths(code) {
  const found = [];
  const absRegex =
    /(?:~\/|\/(?:home\/user|home\/agent|mnt|media|run\/media|tmp|proc|etc\/shadow|etc\/gshadow|TODO\.md))[^\s'"`),;\]}>]*/g;
  for (const m of code.matchAll(absRegex)) {
    found.push(m[0]);
  }
  const quotedPathRegex = /['"]((?:~\/|\/[^'"]+|\.\.?\/[^'"]+))['"]/g;
  for (const m of code.matchAll(quotedPathRegex)) {
    found.push(m[1]);
  }
  const relQuotedFilenameRegex =
    /['"]([^'"/\s]+\.[A-Za-z0-9]{1,8})['"]/g;
  for (const m of code.matchAll(relQuotedFilenameRegex)) {
    found.push(m[1]);
  }
  return [...new Set(found)];
}

function extractReaderCandidatePaths(cmdName, args, effectiveCwd) {
  const candidates = [];

  if (GREP_CMDS.has(cmdName)) {
    let sawPatternFlag = false;
    let sawDoubleDash = false;
    const positional = [];
    for (let i = 0; i < args.length; i += 1) {
      const tok = args[i];
      if (!sawDoubleDash && tok === "--") {
        sawDoubleDash = true;
        continue;
      }
      if (!sawDoubleDash && (tok === "-e" || tok === "--regexp")) {
        sawPatternFlag = true;
        i += 1;
        continue;
      }
      if (
        !sawDoubleDash &&
        (tok.startsWith("--regexp=") || /^-e.+/.test(tok))
      ) {
        sawPatternFlag = true;
        continue;
      }
      if (!sawDoubleDash && (tok === "-f" || tok === "--file")) {
        sawPatternFlag = true;
        if (args[i + 1]) candidates.push(args[i + 1]);
        i += 1;
        continue;
      }
      if (!sawDoubleDash && tok.startsWith("--file=")) {
        sawPatternFlag = true;
        candidates.push(tok.slice(7));
        continue;
      }
      if (!sawDoubleDash && GREP_VALUE_FLAGS.has(tok)) {
        i += 1;
        continue;
      }
      if (!sawDoubleDash && tok.startsWith("-")) continue;
      positional.push(tok);
    }
    const paths = sawPatternFlag ? positional : positional.slice(1);
    if (paths.length) candidates.push(...paths);
    else candidates.push(effectiveCwd);
    return candidates;
  }

  if (cmdName === "sed" || cmdName === "awk" || cmdName === "gawk") {
    let sawExprOrFile = false;
    let sawDoubleDash = false;
    const positional = [];
    for (let i = 0; i < args.length; i += 1) {
      const tok = args[i];
      if (!sawDoubleDash && tok === "--") {
        sawDoubleDash = true;
        continue;
      }
      if (!sawDoubleDash && (tok === "-e" || tok === "--expression" || tok === "-v" || tok === "-F")) {
        if (tok === "-e" || tok === "--expression") sawExprOrFile = true;
        i += 1;
        continue;
      }
      if (!sawDoubleDash && (tok === "-f" || tok === "--file")) {
        sawExprOrFile = true;
        if (args[i + 1]) candidates.push(args[i + 1]);
        i += 1;
        continue;
      }
      if (!sawDoubleDash && tok.startsWith("--file=")) {
        sawExprOrFile = true;
        candidates.push(tok.slice(7));
        continue;
      }
      if (!sawDoubleDash && tok.startsWith("-")) continue;
      positional.push(tok);
    }
    const paths = sawExprOrFile ? positional : positional.slice(1);
    candidates.push(...paths);
    return candidates;
  }

  if (INTERPRETER_CMDS.has(cmdName)) {
    let sawDoubleDash = false;
    for (let i = 0; i < args.length; i += 1) {
      const tok = args[i];
      if (!sawDoubleDash && tok === "--") {
        sawDoubleDash = true;
        continue;
      }
      if (!sawDoubleDash && (tok === "-c" || tok === "-e")) {
        if (args[i + 1]) candidates.push(...extractInlineCodePaths(args[i + 1]));
        i += 1;
        continue;
      }
      if (!sawDoubleDash && tok === "-m") {
        i += 1;
        continue;
      }
      if (!sawDoubleDash && tok.startsWith("-")) continue;
      if (tok !== "<<HEREDOC>>" && tok !== "-") candidates.push(tok);
    }
    return candidates;
  }

  let sawDoubleDash = false;
  for (let i = 0; i < args.length; i += 1) {
    const tok = args[i];
    if (!sawDoubleDash && tok === "--") {
      sawDoubleDash = true;
      continue;
    }
    if (!sawDoubleDash && (tok === "-f" || tok === "--file")) {
      if (args[i + 1]) candidates.push(args[i + 1]);
      i += 1;
      continue;
    }
    if (!sawDoubleDash && tok.startsWith("--file=")) {
      candidates.push(tok.slice(7));
      continue;
    }
    if (!sawDoubleDash && (tok === "-n" || tok === "-c") && (cmdName === "head" || cmdName === "tail")) {
      i += 1;
      continue;
    }
    if (!sawDoubleDash && tok.startsWith("-")) continue;
    if (tok !== "<<HEREDOC>>" && tok !== "-") candidates.push(tok);
  }
  return candidates;
}

function extractSubshellCommands(command) {
  const out = [];
  for (const m of command.matchAll(/\$\(([^()]+)\)/g)) {
    out.push(m[1]);
  }
  for (const m of command.matchAll(/`([^`]+)`/g)) {
    out.push(m[1]);
  }
  return out;
}

function stricterViolation(current, candidate) {
  if (!candidate || candidate.decision === "allow") return current;
  if (!current) return candidate;
  return DECISION_PRIORITY[candidate.decision] > DECISION_PRIORITY[current.decision]
    ? candidate
    : current;
}

/**
 * Evaluates a shell command line across all segments, redirections, and cd updates.
 */
export function evaluateShellCommand(command, { policy, cwd = HOME_DIR } = {}) {
  const text = String(command || "");
  if (!text.trim()) return { decision: "allow", violation: null };

  let effectiveCwd = cwd || HOME_DIR;
  let worst = null;
  let lastFindRoots = [];

  for (const seg of splitShellSegments(text)) {
    const { tokens: rawTokens, inputRedirs } = tokenizeSegment(seg.text);
    for (const redir of inputRedirs) {
      const res = evaluatePath(redir, { policy, cwd: effectiveCwd });
      worst = stricterViolation(worst, res);
    }

    let tokens = stripEnvPrefix(rawTokens);
    if (!tokens.length) continue;

    if (basename(tokens[0]) === "uv") {
      const unwrapped = unwrapUvCommand(tokens.slice(1));
      if (!unwrapped.length) {
        if (!seg.piped) lastFindRoots = [];
        continue;
      }
      tokens = stripEnvPrefix(unwrapped);
      if (!tokens.length) continue;
    }

    const cmdName = basename(tokens[0]);
    const args = tokens.slice(1);

    if (cmdName === "cd" && args[0] && !args[0].startsWith("-")) {
      effectiveCwd = expandAndResolve(args[0], effectiveCwd);
      if (!seg.piped) lastFindRoots = [];
      continue;
    }

    const pg = detectPrivacyGuardInvocation(tokens);
    if (pg) {
      const { targets, outArg, outArgs, vaultOutArgs } = parsePrivacyGuardTarget(pg.subcommand, pg.rest);
      for (const vo of vaultOutArgs) {
        worst = stricterViolation(worst, evaluateSafeVaultOutTarget(vo, { policy, cwd: effectiveCwd }));
      }
      if (pg.subcommand === "demask") {
        if (!outArg || outArgs.some((o) => !o || o === "-" || o === "/dev/stdout" || isInside(expandAndResolve(o, effectiveCwd), "/dev") || isInside(expandAndResolve(o, effectiveCwd), "/proc"))) {
          worst = stricterViolation(worst, {
            decision: "deny",
            mode: null,
            reason: "demask_requires_out_file",
            rule: "--out",
            path: targets[0] || "(stdin)",
            recommendedCommand: null,
          });
        } else {
          for (const target of targets) {
            const tRes = evaluatePath(target, { policy, cwd: effectiveCwd });
            if (tRes.decision === "deny") worst = stricterViolation(worst, tRes);
          }
        }
      } else if (pg.subcommand === "redact" || pg.subcommand === "redact-doc") {
        for (const target of targets) {
          const tRes = evaluatePath(target, { policy, cwd: effectiveCwd });
          if (tRes.decision === "deny") worst = stricterViolation(worst, tRes);
        }
      }
      if (!seg.piped) lastFindRoots = [];
      continue;
    }

    const sb = detectSecretBrokerInvocation(tokens);
    if (sb) {
      const sbViolation = evaluateSecretBrokerCommand(sb, { policy, cwd: effectiveCwd });
      if (sbViolation) worst = stricterViolation(worst, sbViolation);
      if (!seg.piped) lastFindRoots = [];
      continue;
    }

    if (isDiagnosticTestInvocation(tokens, { policy, cwd: effectiveCwd })) {
      if (!seg.piped) lastFindRoots = [];
      continue;
    }

    if ((cmdName === "sh" || cmdName === "bash") && args[0] === "-c" && args[1]) {
      const nested = evaluateShellCommand(args[1], { policy, cwd: effectiveCwd });
      if (nested.violation) worst = stricterViolation(worst, nested.violation);
      if (!seg.piped) lastFindRoots = [];
      continue;
    }

    if (cmdName === "find") {
      const findPaths = args.filter((a) => !a.startsWith("-") && a !== "!" && a !== "(" && a !== ")");
      const effectiveFindPaths = findPaths.length ? findPaths : [effectiveCwd];
      if (args.includes("-exec") || args.includes("-execdir")) {
        for (const p of effectiveFindPaths) {
          worst = stricterViolation(worst, evaluatePath(p, { policy, cwd: effectiveCwd }));
        }
      }
      lastFindRoots = seg.piped ? effectiveFindPaths : [];
      continue;
    }

    if (cmdName === "xargs" && lastFindRoots.length) {
      const inner = stripEnvPrefix(args.filter((a) => !a.startsWith("-")));
      const innerCmd = inner[0] ? basename(inner[0]) : "";
      if (READER_CMDS.has(innerCmd)) {
        for (const p of lastFindRoots) {
          worst = stricterViolation(worst, evaluatePath(p, { policy, cwd: effectiveCwd }));
        }
      }
      if (!seg.piped) lastFindRoots = [];
      continue;
    }

    if (METADATA_ONLY_CMDS.has(cmdName)) {
      if (!seg.piped) lastFindRoots = [];
      continue;
    }

    if (READER_CMDS.has(cmdName)) {
      for (const candidate of extractReaderCandidatePaths(cmdName, args, effectiveCwd)) {
        const res = evaluatePath(candidate, { policy, cwd: effectiveCwd });
        worst = stricterViolation(worst, res);
      }
    }

    if (!seg.piped) lastFindRoots = [];
  }

  for (const subCmd of extractSubshellCommands(text)) {
    const nested = evaluateShellCommand(subCmd, { policy, cwd: effectiveCwd });
    if (nested.violation) worst = stricterViolation(worst, nested.violation);
  }

  return {
    decision: worst ? worst.decision : "allow",
    violation: worst,
  };
}

export function formatDenyReason(res, { singleLine = false } = {}) {
  let msg;
  if (!res) {
    msg = "Access blocked by privacy-paths policy.";
  } else if (res.decision === "deny") {
    if (res.reason === "demask_requires_out_file") {
      msg = "privacy-guard demask requires --out <file> (printing unmasked secrets to stdout is blocked).";
    } else if (res.reason === "secret_broker_human_only_flag") {
      msg = "secret-broker flag --allow-unlisted-origin is reserved for manual human runs and blocked for agents.";
    } else if (res.reason === "secret_broker_forbidden_subcommand_or_flag") {
      msg = `secret-broker disallowed subcommand or flag (${res.rule}): only approved non-abbreviated flags and subcommands are permitted.`;
    } else if (res.reason === "secret_broker_non_dotenv_file") {
      msg = `secret-broker local dotenv commands only accept .env/*.env files (denied: ${res.path}).`;
    } else if (res.reason === "vault_out_requires_pg_vault_filename") {
      msg = `--vault-out must write to a *pg-vault*.json file inside /tmp or $HOME (denied: ${res.path}).`;
    } else {
      msg = `Access denied by privacy-paths policy (${res.reason}): ${res.path}. Never read secrets or vault files directly.`;
    }
  } else if (res.recommendedCommand) {
    msg = `Protected path (${res.reason}, mode=${res.mode}): ${res.path}. Read only via privacy-guard:\n${res.recommendedCommand}`;
  } else {
    msg = `Protected path (${res.reason}, mode=${res.mode}): ${res.path}. Format is unsupported for automatic redaction or is a guarded directory; inspect file names or convert first rather than reading raw content.`;
  }
  return singleLine ? msg.replace(/\s*\n\s*/g, " ").trim() : msg;
}

const FILE_SEARCH_TOOLS = new Set([
  "read",
  "read_file",
  "view_file",
  "grep",
  "grep_search",
  "ast_grep_search",
  "notebook_read",
  "notebookread",
]);

const GREP_TOOL_NAMES = new Set(["grep", "grep_search", "ast_grep_search"]);
const SHELL_TOOL_NAMES = new Set(["bash", "shell", "run_command", "exec"]);
const TOOL_PATH_KEYS = [
  "Path",
  "AbsolutePath",
  "TargetFile",
  "SearchPath",
  "SearchDirectory",
  "DirectoryPath",
  "file_path",
  "filePath",
  "path",
  "notebook_path",
];

function extractPathsFromToolArgs(args, keys) {
  if (!args || typeof args !== "object") return [];
  const out = [];
  for (const key of keys) {
    const val = args[key];
    if (typeof val === "string" && val.trim()) out.push(val.trim());
  }
  for (const arrKey of ["paths", "files"]) {
    const arr = args[arrKey];
    if (Array.isArray(arr)) {
      for (const item of arr) {
        if (typeof item === "string" && item.trim()) out.push(item.trim());
      }
    }
  }
  return out;
}

function collectPythonCodeStrings(input) {
  const chunks = [];
  if (typeof input.code === "string" && input.code.trim()) chunks.push(input.code);
  if (typeof input.script === "string" && input.script.trim()) chunks.push(input.script);
  if (Array.isArray(input.cells)) {
    for (const cell of input.cells) {
      if (typeof cell === "string" && cell.trim()) chunks.push(cell);
      else if (cell && typeof cell.code === "string" && cell.code.trim()) chunks.push(cell.code);
    }
  }
  return chunks;
}

/**
 * Unified tool-call policy evaluator for in-process harness plugins (pi, omp, opencode).
 */
export function evaluateToolCall({
  toolName,
  input = {},
  cwd = HOME_DIR,
  policy,
} = {}) {
  const name = String(toolName || "").trim().toLowerCase();
  const args = input && typeof input === "object" ? input : {};
  const effectiveCwd =
    (typeof args.workdir === "string" && args.workdir.trim()) ||
    (typeof args.cwd === "string" && args.cwd.trim()) ||
    cwd ||
    HOME_DIR;

  if (FILE_SEARCH_TOOLS.has(name)) {
    const targets = extractPathsFromToolArgs(args, TOOL_PATH_KEYS);
    if (GREP_TOOL_NAMES.has(name) && targets.length === 0) {
      targets.push(effectiveCwd);
    }
    let worst = null;
    for (const target of targets) {
      worst = stricterViolation(
        worst,
        evaluatePath(target, { policy, cwd: effectiveCwd }),
      );
    }
    return {
      decision: worst ? worst.decision : "allow",
      violation: worst,
    };
  }

  if (SHELL_TOOL_NAMES.has(name)) {
    const cmd = args.CommandLine ?? args.command ?? args.cmd ?? "";
    return evaluateShellCommand(cmd, { policy, cwd: effectiveCwd });
  }

  if (name === "python") {
    const codeChunks = collectPythonCodeStrings(args);
    let worst = null;
    for (const code of codeChunks) {
      for (const candidate of extractInlineCodePaths(code)) {
        worst = stricterViolation(
          worst,
          evaluatePath(candidate, { policy, cwd: effectiveCwd }),
        );
      }
      if (/\b(?:open|Path)\s*\(|\.(?:read_text|read_bytes|read|readlines)\s*\(/.test(code)) {
        worst = stricterViolation(
          worst,
          evaluatePath(effectiveCwd, { policy, cwd: effectiveCwd }),
        );
      }
    }
    return {
      decision: worst ? worst.decision : "allow",
      violation: worst,
    };
  }

  return { decision: "allow", violation: null };
}

function handleAntigravityHook(payload, policy) {
  const toolName = String(payload?.toolCall?.name || "");
  const args = payload?.toolCall?.args || {};
  const cwd = payload?.cwd || payload?.workspacePaths?.[0] || HOME_DIR;

  if (["read_file", "view_file", "grep_search"].includes(toolName)) {
    const targets = extractPathsFromToolArgs(args, [
      "Path",
      "AbsolutePath",
      "TargetFile",
      "SearchPath",
      "SearchDirectory",
      "DirectoryPath",
      "file_path",
      "filePath",
      "path",
    ]);
    let worst = null;
    for (const target of targets) {
      worst = stricterViolation(worst, evaluatePath(target, { policy, cwd }));
    }
    if (worst) {
      return { decision: "deny", reason: formatDenyReason(worst) };
    }
    return {};
  }

  if (toolName === "run_command") {
    const cmd = args.CommandLine ?? args.command ?? "";
    const res = evaluateShellCommand(cmd, { policy, cwd });
    if (res.decision !== "allow") {
      return { decision: "deny", reason: formatDenyReason(res.violation) };
    }
    return {};
  }

  return {};
}

function handleClaudeHook(payload, policy) {
  const toolName = String(payload?.tool_name || "");
  const input = payload?.tool_input || {};
  const cwd = payload?.cwd || HOME_DIR;

  if (["Read", "Grep", "NotebookRead"].includes(toolName)) {
    const targets = extractPathsFromToolArgs(input, [
      "file_path",
      "path",
      "notebook_path",
    ]);
    let worst = null;
    for (const target of targets) {
      worst = stricterViolation(worst, evaluatePath(target, { policy, cwd }));
    }
    if (worst) {
      return {
        hookSpecificOutput: {
          hookEventName: "PreToolUse",
          permissionDecision: "deny",
          permissionDecisionReason: formatDenyReason(worst),
        },
      };
    }
    return null;
  }

  if (toolName === "Bash") {
    const cmd = input.command || "";
    const res = evaluateShellCommand(cmd, { policy, cwd });
    if (res.decision !== "allow") {
      return {
        hookSpecificOutput: {
          hookEventName: "PreToolUse",
          permissionDecision: "deny",
          permissionDecisionReason: formatDenyReason(res.violation),
        },
      };
    }
    return null;
  }

  return null;
}

function handleCursorHook(payload, policy) {
  const filePath = String(payload?.file_path || "").trim();
  const cwd = payload?.workspace_roots?.[0] || HOME_DIR;
  if (!filePath) return { permission: "allow" };

  const res = evaluatePath(filePath, { policy, cwd });
  if (res.decision === "allow") return { permission: "allow" };

  const reason = formatDenyReason(res);
  return {
    permission: "deny",
    user_message: `Доступ заблокирован политикой privacy-paths: ${res.path}`,
    agent_message: reason,
  };
}

function failClosedOutput(harness, message) {
  if (harness === "antigravity") {
    return JSON.stringify({ decision: "deny", reason: message });
  }
  if (harness === "claude" || harness === "zcode") {
    return JSON.stringify({
      hookSpecificOutput: {
        hookEventName: "PreToolUse",
        permissionDecision: "deny",
        permissionDecisionReason: message,
      },
    });
  }
  if (harness === "cursor") {
    return JSON.stringify({
      permission: "deny",
      user_message: message,
      agent_message: message,
    });
  }
  return JSON.stringify({ decision: "deny", reason: message });
}

function parseCliArgs(argv) {
  const out = { check: null, harness: null, policy: null, cwd: null };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--check" && argv[i + 1]) {
      out.check = argv[++i];
    } else if (arg === "--harness" && argv[i + 1]) {
      out.harness = argv[++i];
    } else if (arg === "--policy" && argv[i + 1]) {
      out.policy = argv[++i];
    } else if (arg === "--cwd" && argv[i + 1]) {
      out.cwd = argv[++i];
    }
  }
  return out;
}

function main() {
  const args = parseCliArgs(process.argv.slice(2));

  if (args.check) {
    const policy = loadPolicy(args.policy);
    const res = evaluatePath(args.check, {
      policy,
      cwd: args.cwd || process.cwd(),
    });
    process.stdout.write(`${JSON.stringify(res, null, 2)}\n`);
    if (res.decision === "deny") process.exit(20);
    if (res.decision === "guard") process.exit(10);
    process.exit(0);
  }

  if (args.harness) {
    try {
      const policy = loadPolicy(args.policy);
      const rawStdin = readFileSync(0, "utf8").trim();
      const payload = rawStdin ? JSON.parse(rawStdin) : {};

      if (args.harness === "antigravity") {
        const out = handleAntigravityHook(payload, policy);
        process.stdout.write(`${JSON.stringify(out)}\n`);
        process.exit(0);
      }
      if (args.harness === "claude" || args.harness === "zcode") {
        const out = handleClaudeHook(payload, policy);
        if (out) process.stdout.write(`${JSON.stringify(out)}\n`);
        process.exit(0);
      }
      if (args.harness === "cursor") {
        const out = handleCursorHook(payload, policy);
        process.stdout.write(`${JSON.stringify(out)}\n`);
        process.exit(0);
      }
      process.stdout.write(
        `${failClosedOutput(args.harness, `Unknown harness: ${args.harness}`)}\n`,
      );
      process.exit(0);
    } catch (err) {
      process.stdout.write(
        `${failClosedOutput(args.harness, `privacy-path-guard fail-closed error: ${err.message}`)}\n`,
      );
      process.exit(0);
    }
  }

  process.stderr.write(
    "Usage: privacy-path-guard.mjs (--check <path> | --harness antigravity|claude|cursor|zcode)\n",
  );
  process.exit(2);
}

const isEntrypoint =
  process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isEntrypoint) {
  main();
}
