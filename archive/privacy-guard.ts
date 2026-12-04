// Privacy guard extension for oh-my-pi (omp).
// Enforces that protected repositories only route to providers declared in the
// local model registry (or the explicit compatibility allowlist below).
// Credential delivery and the Kepr network boundary remain separate controls.
import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
import { spawnSync } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import { homedir } from "node:os";
import { basename, dirname, join } from "node:path";

const DEFAULT_ALLOWED_PROVIDERS: Record<string, true> = {
  anthropic: true,
  "claude-waddhwaa": true,
  "codex-waddhwaa": true,
  openai: true,
  "openai-codex": true,
  litellm: true,
  google: true,
  "google-antigravity": true,
  "google-vertex": true,
  deepseek: true,
  groq: true,
  mistral: true,
  xai: true,
  nvidia: true,
  ollama: true,
  "local-decider": true,
  selora: true,
  fireworks: true,
  moonshot: true,
  venice: true,
  agentrouter: true,
  openrouter: true,
  "cursor-agent": true,
  cerebras: true,
  sambanova: true,
  huggingface: true,
  "cline-pass": true,
  "ollama-cloud": true,
  "cloudflare-ai-gateway": true,
  minimax: true,
  cohere: true,
  "vercel-ai-gateway": true,
  novita: true,
  nanogpt: true,
  commandcode: true,
  baseten: true,
  zai: true,
  bluesminds: true,
  zenmux: true,
  aimagicx: true,
  qronos: true,
  "qronos-openai": true,
  omniroute: true,
  hcnsec: true,
  vyceai: true,
  pixrouter: true,
  dlab: true,
  dlab2: true,
  miarouter: true,
  relay: true,
  "relay-anthropic": true,
  "relay-gemini": true,
  tryingopen: true,
};

const DEFAULT_RESTRICTED_REPOS: Record<string, true> = {};

interface PrivacyPolicy {
  allowedProviders: Record<string, true>;
  allowConfiguredProviders: boolean;
  restrictedRepos: Record<string, true>;
}

function configuredProviders(): Record<string, true> {
  const providers: Record<string, true> = {};
  const agentDir = process.env.PI_CODING_AGENT_DIR || join(homedir(), ".config", "pi", "agent");
  const candidates = [
    join(agentDir, "models.yml"),
    join(agentDir, "config.yml"),
    join(homedir(), ".config", "omp", "agent", "models.yml"),
    join(homedir(), ".config", "omp", "agent", "config.yml"),
  ];

  for (const file of candidates) {
    if (!existsSync(file)) continue;
    try {
      let section = "";
      for (const rawLine of readFileSync(file, "utf8").split("\n")) {
        const line = rawLine.trim();
        if (!line || line.startsWith("#")) continue;

        if (line === "providers:" || line === "enabledProviders:" || line === "enabledModels:") {
          section = line.slice(0, -1);
          continue;
        }
        if (!rawLine.startsWith(" ") && !rawLine.startsWith("\t")) {
          section = "";
          continue;
        }

        if (section === "providers") {
          const match = rawLine.match(/^ {2}([A-Za-z0-9][A-Za-z0-9_-]*):\s*(?:#.*)?$/);
          if (match) providers[match[1]] = true;
        } else if (section === "enabledProviders") {
          const match = line.match(/^-\s+([A-Za-z0-9][A-Za-z0-9_-]*)$/);
          if (match) providers[match[1]] = true;
        } else if (section === "enabledModels") {
          const match = line.match(/^-\s+([A-Za-z0-9][A-Za-z0-9_-]*)\//);
          if (match) providers[match[1]] = true;
        }
      }
    } catch {
      // Keep the explicit compatibility allowlist on read errors.
    }
  }

  return providers;
}

function loadPolicy(): PrivacyPolicy {
  let allowed: Record<string, true> = { ...DEFAULT_ALLOWED_PROVIDERS };
  const repos: Record<string, true> = { ...DEFAULT_RESTRICTED_REPOS };
  let allowConfiguredProviders = false;

  const candidates = [
    join(process.env.PI_CODING_AGENT_DIR || join(homedir(), ".config", "pi", "agent"), "privacy-policy.yaml"),
    join(homedir(), ".config", "pi", "agent", "privacy-policy.yaml"),
    join(homedir(), ".pi", "agent", "privacy-policy.yaml"),
  ];

  for (const file of candidates) {
    if (!existsSync(file)) continue;
    try {
      const content = readFileSync(file, "utf8");
      let currentSection = "";
      for (const rawLine of content.split("\n")) {
        const line = rawLine.trim();
        if (!line || line.startsWith("#")) continue;
        if (line === "strict: true") {
          allowed = {};
          currentSection = "";
          continue;
        }
        if (line.startsWith("allowed_providers:")) {
          currentSection = "allowed";
          continue;
        }
        if (line.startsWith("provider_mode:")) {
          allowConfiguredProviders = line.slice("provider_mode:".length).trim() === "configured";
          currentSection = "";
          continue;
        }
        if (line.startsWith("restricted_repos:")) {
          currentSection = "repos";
          continue;
        }
        if (line.startsWith("- ")) {
          const item = line.slice(2).trim();
          if (currentSection === "allowed" && item) allowed[item] = true;
          if (currentSection === "repos" && item) repos[item] = true;
        } else if (!line.startsWith("-") && line.endsWith(":")) {
          currentSection = "";
        }
      }
      break;
    } catch {
      // Keep defaults on read error
    }
  }

  if (allowConfiguredProviders) {
    allowed = { ...allowed, ...configuredProviders() };
  }

  return { allowedProviders: allowed, allowConfiguredProviders, restrictedRepos: repos };
}

function findGitRoot(startDir: string): string | null {
  let curr = startDir;
  while (curr && curr !== dirname(curr)) {
    if (existsSync(join(curr, ".git"))) return curr;
    curr = dirname(curr);
  }
  return null;
}

function extractProvider(candidate: unknown): string | undefined {
  if (!candidate || typeof candidate !== "object") return undefined;

  if ("provider" in candidate && typeof candidate.provider === "string") {
    return candidate.provider;
  }

  if ("model" in candidate && candidate.model && typeof candidate.model === "object") {
    const inner = candidate.model;
    if ("provider" in inner && typeof inner.provider === "string") {
      return inner.provider;
    }
  }

  return undefined;
}

export function isRestrictedRepo(cwd: string, policy: PrivacyPolicy): { restricted: boolean; reason?: string } {
  const gitRoot = findGitRoot(cwd);
  const checkDirs = [cwd];
  if (gitRoot && gitRoot !== cwd) checkDirs.push(gitRoot);

  for (const dir of checkDirs) {
    // 1. Explicit marker file .omp-strict or .privacy-strict
    if (existsSync(join(dir, ".omp-strict"))) {
      return { restricted: true, reason: "marker file .omp-strict present" };
    }
    if (existsSync(join(dir, ".privacy-strict"))) {
      return { restricted: true, reason: "marker file .privacy-strict present" };
    }
    if (existsSync(join(dir, ".git", "omp-strict"))) {
      return { restricted: true, reason: ".git/omp-strict marker present" };
    }

    // 2. Git config check: omp.privacy == strict or true
    try {
      const gitRes = spawnSync("git", ["config", "omp.privacy"], { cwd: dir, encoding: "utf8" });
      const val = gitRes.stdout?.trim();
      if (gitRes.status === 0 && (val === "strict" || val === "true")) {
        return { restricted: true, reason: `git config omp.privacy=${val}` };
      }
    } catch {
      // Ignore git failure
    }

    // 3. Central policy restricted_repos match
    const base = basename(dir).toLowerCase();
    if (policy.restrictedRepos[base] || policy.restrictedRepos[dir]) {
      return { restricted: true, reason: `listed in privacy-policy.yaml (${base})` };
    }
  }

  return { restricted: false };
}

export default function privacyGuard(pi: ExtensionAPI) {
  const policy = loadPolicy();
  const cwd = process.cwd();
  const check = isRestrictedRepo(cwd, policy);

  if (check.restricted) {
    const blockMessage = (provider: string) =>
      `[PRIVACY GUARD BLOCKED] Repository '${basename(cwd)}' enforces protected provider routing (${check.reason}). ` +
      `Provider '${provider}' is not declared in the configured model registry or compatibility allowlist. ` +
      `Add the provider to the managed models configuration; Kepr credentials and network routes remain required.`;

    pi.on("session_start", async (_event, ctx) => {
      if (ctx.hasUI) {
        ctx.ui.notify(
          `Privacy Guard: Active repository '${basename(cwd)}' allows configured providers only (${check.reason}). Unknown routes are blocked.`,
          "info"
        );
      }
    });

    // Short-circuit interactive input before agent receives it
    pi.on("input", async (_event, ctx) => {
      const provider = extractProvider(ctx);
      if (provider && !policy.allowedProviders[provider]) {
        const msg = blockMessage(provider);
        if (ctx.hasUI) ctx.ui.notify(msg, "error");
        return { handled: true };
      }
      return undefined;
    });

    // Block non-interactive / programmatic prompt execution
    pi.on("before_agent_start", async (_event, ctx) => {
      const provider = extractProvider(ctx);
      if (provider && !policy.allowedProviders[provider]) {
        const msg = blockMessage(provider);
        if (ctx.hasUI) ctx.ui.notify(msg, "error");
        throw new Error(msg);
      }
    });

    // Backstop: strip transcript context so no prompt data ever leaves
    pi.on("context", async (_event, ctx) => {
      const provider = extractProvider(ctx);
      if (provider && !policy.allowedProviders[provider]) {
        return {
          messages: [
            {
              role: "assistant",
              content: [{ type: "text", text: blockMessage(provider) }],
            },
          ],
        };
      }
      return undefined;
    });
  }
}
