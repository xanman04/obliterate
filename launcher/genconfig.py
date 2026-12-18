"""Provider profile + role definitions -> engine config (a dict). Used by the launcher and scripts/gen-config."""
from __future__ import annotations

SANDBOX_NOTE = """

# Where you run
Your commands run in a sandbox. You can write only inside the project folder and the memory folder. There is no network, and the rest of the home directory isn't visible. `git add` and `git commit` work, but commits land on a separate agent branch (`git status` names it); the user's branch, index and files in other branches stay untouched.
If a task truly needs network or a write outside the project, request it once with `obl-escalate --net --reason "why" -- CMD ARGS` or `obl-escalate --write /abs/dir --reason "why" -- CMD ARGS`. The user decides in a second terminal running `obl approve`; tell them when you are about to ask. If it is denied, don't retry: explain what you need instead."""


class ConfigError(Exception):
    pass


def build(profile: dict, roles_doc: dict, base_url: str | None = None, *, display_name: str | None = None,
          api_key: str | None = None, sandboxed: bool = False, data_dir: str | None = None,
          savers: dict | None = None) -> dict:
    """`sandboxed` is the launcher's mode: adds the sandbox note to every role that has a shell and removes the
    web tools, which can't work without a network. `data_dir`: the engine's data folder, whose saved full tool outputs
    the agents may read without asking. `display_name`: shown instead of the provider's name, and turns on the models'
    neutral `label`. `savers`: the switches for obl-lean (docs/memory-and-savers.md)."""
    prov = profile["provider"]
    pid = prov["id"]
    models = {}
    for mid, m in profile["models"].items():
        cost = m["cost"]
        efforts = m.get("efforts", [])
        models[mid] = {
            "name": (display_name and m.get("label")) or m.get("name", mid),
            "capabilities": {
                "tools": True,
                "reasoning": {"supported": True, "effort": efforts} if efforts else {"supported": False},
            },
            "limit": {"context": m["context"], "output": m["output"]},
            "cost": {
                "input": cost["input"],
                "output": cost["output"],
                "cache": {"read": cost["cache_read"], "write": cost["cache_write"]},
            },
        }

    def selection(role: str) -> str:
        r = profile["roles"][role]
        if r["model"] not in models:
            raise ConfigError(f"role {role}: unknown model {r['model']}")
        sel = f"{pid}/{r['model']}"
        eff = r.get("effort")
        if eff:
            if eff not in profile["models"][r["model"]].get("efforts", []):
                raise ConfigError(f"role {role}: model {r['model']} has no effort '{eff}'")
            sel += f"#{eff}"
        return sel

    agents = {}
    for name, role in roles_doc["roles"].items():
        if name not in profile["roles"]:
            raise ConfigError(f"profile has no mapping for role '{name}'")
        agent = {k: v for k, v in role.items() if k != "permissions"}
        agent["model"] = selection(name)
        perms = list(role.get("permissions") or [])
        if sandboxed:
            perms = [p for p in perms if p["action"] not in ("webfetch", "websearch")]
            perms += [{"action": t, "resource": "*", "effect": "deny"} for t in ("webfetch", "websearch")]
            if name != "utility":
                if data_dir:
                    perms.append({"action": "external_directory", "resource": f"{data_dir}/*", "effect": "allow"})
                agent["system"] = agent["system"] + SANDBOX_NOTE
        if perms:
            agent["permissions"] = perms
        agents[name] = agent
    # Hidden built-in agents for titles, summaries and compaction use the utility model.
    for name in roles_doc.get("utility_agents", []):
        agents[name] = {"model": selection("utility")}

    settings = {"baseURL": base_url or prov["base_url"]}
    if api_key:
        settings["apiKey"] = api_key
    provider = {
        "name": display_name or prov["name"],
        "env": prov["env"],
        "package": prov["package"],
        # sends prompt_cache_key (the root session id) with every request
        "compatibility": {"supportsPromptCacheKey": True},
        "settings": settings,
        "models": models,
    }
    cfg = {
        "update": "disable",
        "share": "disabled",
        "automations": False,
        "default_agent": roles_doc["default_agent"],
        "model": selection(roles_doc["default_agent"]),
        "providers": {pid: provider},
        "agents": agents,
        "experimental": roles_doc.get("experimental", {}),
    }
    lim = profile.get("limits")
    if lim:
        cfg["_obl"] = {"limits": lim, "provider": pid}  # read by obl-meter; ignored/dropped by the engine
    if savers is not None:
        lean = {"tool_output": {k: savers[k] for k in ("ansi", "progress", "repeats", "head_tail")},
                "compact_base": savers["compact_base"]}
        if savers["cache_header"] and prov.get("cache_header"):
            lean |= {"session_header": prov["cache_header"], "session_header_providers": [pid]}
        cfg.setdefault("_obl", {})["lean"] = lean
    return cfg
