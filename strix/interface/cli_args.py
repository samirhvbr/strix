"""Command-line argument parsing for the ``strix`` scan entrypoint."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any, cast

from strix.config import (
    apply_config_override,
    ephemeral,
    load_settings,
    pin_web_run_settings,
    target_secrets,
)
from strix.config.settings import DEFAULT_MAX_TURNS
from strix.core.assessment import (
    bind_assessment_policy,
    read_assessment_json,
    read_assessment_policy,
    validate_assessment_scope,
)
from strix.core.assessment_context import bind_context, parse_context
from strix.core.inference_source import (
    CREDENTIALS_MISSING,
    apply_choice,
    local_credentials_state,
)
from strix.core.native_control import validate_control_ref
from strix.core.paths import RUNS_DIR_NAME, run_dir_for, runtime_state_dir
from strix.core.web_authorization import WebAuthorization
from strix.fork_version import fork_version
from strix.interface.scan_setup import attach_workspace_mount, build_targets_info
from strix.interface.update_check import self_update
from strix.interface.utils import (
    check_mountable_dir,
    collect_local_sources,
    resolve_workspace_files,
    stage_api_specs,
    validate_config_file,
)
from strix.report.runs import list_run_summaries
from strix.runtime.network_policy import parse_network_policy, read_network_policy
from strix.skills import SKILLS_DIR_ENV, env_skill_dirs, validate_requested_skills


# Severities ``--fail-on`` accepts, most severe first.
FAIL_ON_SEVERITIES = ("critical", "high", "medium", "low", "info")

# Injected into a resumed session that was widened past its recorded diff
# scope, so the diff-scope preamble replayed from the original conversation
# stops telling the agents to report findings only inside the old diff.
RESUME_SCOPE_WIDENED_INSTRUCTION = (
    "The diff scope of the original run has been lifted (--scope-mode full): "
    "analyze the full repository. Findings are no longer limited to the "
    "changes listed in the earlier scope instructions."
)


def get_version() -> str:
    try:
        from importlib.metadata import version

        return version("strix-agent")
    except Exception:
        return "unknown"


def _positive_budget(value: str) -> float:
    try:
        budget = float(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"invalid float value: {value!r}") from exc
    import math

    if not math.isfinite(budget) or budget <= 0:
        raise argparse.ArgumentTypeError("must be a finite number greater than 0")
    return budget


def _positive_int(value: str) -> int:
    try:
        parsed = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"invalid int value: {value!r}") from exc
    if parsed <= 0:
        raise argparse.ArgumentTypeError("must be an integer greater than 0")
    return parsed


def _native_control_ref(value: str) -> str:
    try:
        validate_control_ref(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("requires POSIX and a canonical controller UUID") from exc
    return value


def parse_arguments() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Strix Multi-Agent Cybersecurity Penetration Testing Tool",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Web application penetration test
  strix --target https://example.com

  # GitHub repository analysis
  strix --target https://github.com/user/repo
  strix --target git@github.com:user/repo.git

  # Local code analysis
  strix --target ./my-project

  # API spec test (OpenAPI/Swagger file or Postman collection export)
  strix --target ./openapi.yaml --target https://api.example.com
  strix --target ./collection.postman_collection.json

  # Postman collection pulled live by id (needs POSTMAN_API_KEY); optional environment
  strix --target postman://<collection-uuid> --target https://api.example.com
  strix --target "postman://<collection-uuid>?env=<environment-uuid>"

  # Domain penetration test
  strix --target example.com

  # IP address penetration test
  strix --target 192.168.1.42

  # Multiple targets (e.g., white-box testing with source and deployed app)
  strix --target https://github.com/user/repo --target https://example.com
  strix --target ./my-project --target https://staging.example.com --target https://prod.example.com

  # Targets from a file, one target per non-empty, non-comment line
  strix --target-list ./targets.txt

  # Custom instructions (inline)
  strix --target example.com --instruction "Focus on authentication vulnerabilities"

  # Custom instructions (from file)
  strix --target example.com --instruction-file ./instructions.txt
  strix --target https://app.com --instruction-file /path/to/detailed_instructions.md

  # Extra files placed in the sandbox workspace
  strix --target ./my-project --workspace-file ./wordlist.txt
  strix --target https://app.com --workspace-file ./openapi.yaml:specs/openapi.yaml

Strix Cloud:
  strix cloud login
  strix cloud scans start --source . --yes --wait
  strix cloud                      # list every cloud resource

  Run a pentest in Strix Cloud     https://app.strix.ai
  Try Strix Enterprise             https://strix.ai/demo
        """,
    )

    parser.add_argument(
        "-v",
        "--version",
        action="version",
        version=f"strix {get_version()}",
    )

    # ``--version`` prints the UPSTREAM package version (``strix 1.7.0``), which says nothing about
    # which SHVIA build this is: a gate on it accepts every fork build, old ones included. The fork
    # version has its own flag so a native client can compare it. ``unknown`` is not an ``X.Y.Z``
    # and a strict client refuses it.
    parser.add_argument(
        "--fork-version",
        action="version",
        version=fork_version() or "unknown",
        help="Print the SHVIA fork version (X.Y.Z) and exit; the upstream version is --version",
    )

    parser.add_argument(
        "--update",
        action="store_true",
        help="Update strix to the latest version and exit. Self-updates the "
        "standalone binary install; for pip/pipx/uv installs, prints the "
        "matching upgrade command instead.",
    )

    parser.add_argument(
        "-t",
        "--target",
        type=str,
        action="append",
        help="Target to test: URL, repository, local directory path, domain name, IP address, "
        "an API spec file (OpenAPI/Swagger .json/.yaml or a Postman collection export), or a "
        "Postman collection by id (postman://<collection-uuid>[?env=<environment-uuid>], needs "
        "POSTMAN_API_KEY). Local directories are mounted into the sandbox writable. "
        "Can be specified multiple times for multi-target scans. "
        "Fresh runs require --target or --target-list.",
    )
    parser.add_argument(
        "--target-list",
        type=str,
        action="append",
        metavar="PATH",
        help="Path to a file containing targets, one per non-empty, non-comment line. "
        "Can be specified multiple times and combined with --target.",
    )
    parser.add_argument(
        "--instruction",
        type=str,
        help="Custom instructions for the penetration test. This can be "
        "specific vulnerability types to focus on (e.g., 'Focus on IDOR and XSS'), "
        "testing approaches (e.g., 'Perform thorough authentication testing'), "
        "test credentials (e.g., 'Use the following credentials to access the app: "
        "admin:password123'), "
        "or areas of interest (e.g., 'Check login API endpoint for security issues').",
    )

    parser.add_argument(
        "--instruction-file",
        type=str,
        help="Path to a file containing detailed custom instructions for the penetration test. "
        "Use this option when you have lengthy or complex instructions saved in a file "
        "(e.g., '--instruction-file ./detailed_instructions.txt').",
    )

    parser.add_argument(
        "--skills",
        type=str,
        metavar="NAMES",
        help="Comma-separated skills to load into the root agent before the scan starts "
        "(for example '--skills idor,mass_assignment,custom/my_method'). Use the bare name "
        "or '<category>/<name>'. Unknown names stop the run and list the available skills.",
    )

    parser.add_argument(
        "--skills-dir",
        dest="skills_dir",
        action="append",
        metavar="PATH",
        help="Directory with extra skills, in the same '<category>/<name>.md' layout as the "
        "built-in set. Repeat the option for more directories. A skill with the same path as "
        f"a built-in skill replaces it. Also read from the {SKILLS_DIR_ENV} environment variable.",
    )

    parser.add_argument(
        "--workspace-file",
        type=str,
        action="append",
        metavar="PATH[:DEST]",
        help="Place a file from this machine into the sandbox workspace before the scan "
        "starts, for example a wordlist, an API specification, or notes. Repeat the option "
        "for more files. DEST is the path inside /workspace and defaults to the file name "
        "(for example '--workspace-file ./wordlist.txt:lists/wordlist.txt'). Strix copies "
        "the file into the sandbox, outside every target directory. The agent can edit the "
        "copy. The file on this machine does not change.",
    )

    parser.add_argument(
        "-n",
        "--non-interactive",
        action="store_true",
        help=(
            "Run in non-interactive mode (no TUI, exits on completion). "
            "Default is interactive mode with TUI."
        ),
    )

    parser.add_argument(
        "--fail-on",
        dest="fail_on",
        type=str.lower,
        choices=FAIL_ON_SEVERITIES,
        default=None,
        metavar="SEVERITY",
        help=(
            "Headless mode only: exit 2 only when a finding is at or above this severity "
            "(critical, high, medium, low, info). Lower findings are still written to every "
            "report artifact. A finding with an unrecognized severity always counts. "
            "Default: any finding exits 2."
        ),
    )

    parser.add_argument(
        "-m",
        "--scan-mode",
        type=str,
        choices=["quick", "standard", "deep"],
        default=None,
        help=(
            "Scan mode: "
            "'quick' for fast CI/CD checks, "
            "'standard' for routine testing, "
            "'deep' for thorough security reviews (default). "
            "Default: deep."
        ),
    )

    parser.add_argument(
        "--scope-mode",
        type=str,
        choices=["auto", "diff", "full"],
        default="auto",
        help=(
            "Scope mode for code targets: "
            "'auto' enables PR diff-scope in CI/headless runs, "
            "'diff' forces changed-files scope, "
            "'full' disables diff-scope."
        ),
    )

    parser.add_argument(
        "--diff-base",
        type=str,
        help=(
            "Target branch or commit to compare against (e.g., origin/main). "
            "Defaults to the repository's default branch."
        ),
    )

    parser.add_argument(
        "--config",
        type=str,
        help="Path to a custom config file (JSON) to use instead of ~/.strix/cli-config.json",
    )

    parser.add_argument(
        "--mcp-config",
        type=str,
        metavar="PATH",
        help="Path to an MCP servers JSON file to use instead of ~/.strix/mcp-servers.json.",
    )

    parser.add_argument(
        "--mcp-server",
        dest="mcp_server",
        action="append",
        metavar="NAME",
        help="Use only this MCP connection for the run, by its config name "
        "(repeatable). Every other configured connection is skipped.",
    )

    parser.add_argument(
        "--mcp-exclude",
        dest="mcp_exclude",
        action="append",
        metavar="NAME",
        help="Skip this MCP connection for the run, by its config name (repeatable).",
    )

    parser.add_argument(
        "--max-budget",
        "--max-budget-usd",
        dest="max_budget_usd",
        metavar="USD",
        type=_positive_budget,
        default=None,
        help=(
            "Maximum LLM cost in USD (> 0). The scan stops cleanly when this limit is reached. "
            "Graduated wrap-up warnings are sent to all agents as it is approached."
        ),
    )

    parser.add_argument(
        "--native-control",
        type=_native_control_ref,
        metavar="CONTROLLER_UUID",
        help="Enable a private Unix control socket for the owning native application.",
    )

    parser.add_argument(
        "--pause-every-n-tests",
        type=_positive_int,
        default=None,
        metavar="N",
        help="Pause before the next model call after N completed catalog tests; "
        "requires explicit controller resume. Restarts retain the pause and interval.",
    )

    parser.add_argument(
        "--max-turns",
        dest="max_turns",
        metavar="N",
        type=_positive_int,
        default=DEFAULT_MAX_TURNS,
        help=(
            "Maximum turns per agent (> 0, default %(default)s). Each agent is force-stopped "
            "when it reaches this limit, with graduated wrap-up warnings as it is approached."
        ),
    )

    parser.add_argument(
        "-r",
        "--resume",
        type=str,
        nargs="?",
        const="",
        metavar="RUN_NAME",
        help=(
            "Resume a prior scan by its run name (the dir under ./strix_runs/). "
            "Picks up the root + every non-terminal subagent's full LLM history "
            "and agent topology. Skips fresh run-name generation. Without a "
            "name, opens a picker of the prior runs."
        ),
    )

    parser.add_argument(
        "--network-policy",
        metavar="FILE",
        help="Enforce an explicit IP/protocol/port policy in the Docker sandbox (JSON file).",
    )
    parser.add_argument("--assessment-context", help="Host-approved identity/case context JSON")
    parser.add_argument(
        "--identity-credentials",
        help="Private rotating credential file (never stored in run artifacts)",
    )
    parser.add_argument(
        "--assessment-policy",
        metavar="FILE",
        help="Bind network targets and executor grants to a host-approved assessment (JSON file).",
    )
    parser.add_argument(
        "--web-authorization", help="Private WEB authorization handoff from Desktop"
    )
    parser.add_argument(
        "--inspect-web-authorization",
        metavar="FILE",
        help="Print approved scope as JSON without starting a scan or model",
    )
    args = parser.parse_args()
    if target_secrets.refusal():
        # A malformed value is refused whole, before any scope, sandbox or model work, and the
        # reason never quotes it. It is never trimmed or repaired into shape.
        parser.error(str(target_secrets.refusal()))
    args.scan_mode_explicit = args.scan_mode is not None
    args.scan_mode = args.scan_mode or "deep"
    if args.inspect_web_authorization:
        args.web_authorization = args.inspect_web_authorization
    if args.web_authorization:
        if args.config:
            # ``--config`` replaces the whole settings source after the approved model (and the
            # key it was handed) has been pinned in memory, so the run would silently use the
            # file's model and credentials instead of the approved ones.
            parser.error(
                "--config cannot be combined with --web-authorization: the approved model and "
                "its credentials are not taken from a configuration file"
            )
        try:
            web_authorization = WebAuthorization(Path(args.web_authorization))
            approved_policy, approved_context, approved_budget = web_authorization.fetch()
            if args.assessment_policy or args.assessment_context:
                parser.error("WEB authorization supplies its own immutable assessment context")
            args.assessment_policy = approved_policy.model_dump()
            args.assessment_context = (
                approved_context.model_dump() if approved_context is not None else None
            )
            if not args.target and not args.resume:
                args.target = [target.value for target in approved_policy.targets]
            _refuse_secret_in_scope(parser, [target.value for target in approved_policy.targets])
            args.max_budget_usd = min(args.max_budget_usd or approved_budget, approved_budget)
            args.non_interactive = True
            # Before the approved model is pinned, so nothing below can resolve a sub-agent
            # model, a judge model or a quota pause from the person's own settings.
            pin_web_run_settings()
            approved_inference = web_authorization.inference
            args.inference = approved_inference.summary() if approved_inference else None
            inference_summary: dict[str, str] | None = None
            if approved_inference is not None:
                apply_choice(approved_inference, inspecting=bool(args.inspect_web_authorization))
                credentials = local_credentials_state(
                    approved_inference.model, approved_inference.credential
                )
                inference_summary = {**approved_inference.summary(), "credentials": credentials}
                if credentials == CREDENTIALS_MISSING and not args.inspect_web_authorization:
                    parser.error(
                        "The approved model has no credentials on this machine; "
                        "configure them for that provider or ask for another model"
                    )
            else:
                # No model was approved: this run pays with whatever is already configured on
                # this machine (``inference_source: local``), exactly like an unauthorized scan.
                # Nothing until now ever checked that configuration exists before spending the
                # budget's time; surface it here, before the sandbox even starts.
                ephemeral.discard_stray_run_credentials("WEB approved no model for this run")
                local_model = (load_settings().llm.model or "").strip()
                if not local_model:
                    inference_summary = {
                        "source": "local",
                        "model": "",
                        "credentials": CREDENTIALS_MISSING,
                    }
                    if not args.inspect_web_authorization:
                        parser.error(
                            "No model is configured on this machine for Strix to use; "
                            "run 'strix auth login' or set a provider's API key, then try again"
                        )
                else:
                    credentials = local_credentials_state(local_model)
                    inference_summary = {
                        "source": "local",
                        "model": local_model,
                        "credentials": credentials,
                    }
                    if credentials == CREDENTIALS_MISSING and not args.inspect_web_authorization:
                        parser.error(
                            f"The locally configured model '{local_model}' has no credentials "
                            "on this machine; configure its provider's API key, or sign in again"
                            " if it is a subscription model, then try again"
                        )
            if args.inspect_web_authorization:
                sys.stdout.write(
                    json.dumps(
                        {
                            "policy": args.assessment_policy,
                            "context": args.assessment_context,
                            "max_budget_usd": approved_budget,
                            "inference": inference_summary,
                            "target_secrets": target_secrets.capability(),
                        }
                    )
                    + "\n"
                )
                parser.exit()
        except ValueError as exc:
            parser.error(str(exc))
    else:
        ephemeral.discard_stray_run_credentials("this run has no WEB authorization")
    if args.assessment_context and not args.web_authorization:
        try:
            identity_context = parse_context(read_assessment_json(Path(args.assessment_context)))
            args.assessment_context = identity_context.model_dump() if identity_context else None
        except (OSError, ValueError, TypeError):
            parser.error("Invalid assessment identity context file")
    if args.assessment_policy and not args.web_authorization:
        try:
            args.assessment_policy = read_assessment_policy(
                Path(args.assessment_policy).expanduser()
            ).model_dump()
        except (OSError, ValueError):
            parser.error("--assessment-policy: cannot read a valid assessment policy JSON file")
    if args.network_policy:
        try:
            args.network_policy = read_network_policy(
                Path(args.network_policy).expanduser()
            ).model_dump()
        except (OSError, ValueError):
            parser.error("--network-policy: cannot read a valid network policy JSON file")
    # Startup-resolved state lives alongside the parsed flags. The full schema
    # is established here so downstream code reads attributes directly.
    args.needs_setup = False
    args.resume_picker = False
    args.targets_info = cast("list[dict[str, Any]]", [])
    args.local_sources = []
    args.diff_scope = {"active": False}
    args.run_name = None

    if args.config:
        apply_config_override(validate_config_file(args.config))

    if args.mcp_config:
        mcp_config_path = Path(args.mcp_config).expanduser()
        if not mcp_config_path.is_file():
            parser.error(f"--mcp-config file not found: {args.mcp_config}")
        # The MCP loader reads this env var as its config-path override, so
        # setting it here makes the flag win over the default location.
        os.environ["STRIX_MCP_CONFIG"] = str(mcp_config_path)

    # The skill registry reads this env var on every lookup, so writing the flag
    # into it (ahead of any entries the user already set) is enough to register.
    if args.skills_dir:
        skill_dirs: list[str] = []
        for raw in args.skills_dir:
            skills_dir = Path(raw).expanduser()
            if not skills_dir.is_dir():
                parser.error(f"--skills-dir directory not found: {raw}")
            skill_dirs.append(str(skills_dir))
        skill_dirs.extend(str(d) for d in env_skill_dirs() if str(d) not in skill_dirs)
        os.environ[SKILLS_DIR_ENV] = os.pathsep.join(skill_dirs)

    args.skills = parse_skill_names(args.skills)
    if args.skills and (skills_error := validate_requested_skills(args.skills, max_skills=None)):
        parser.error(f"--skills: {skills_error}")

    # The MCP loader reads these as its per-run include/exclude selection.
    if args.mcp_server:
        os.environ["STRIX_MCP_ONLY"] = ",".join(args.mcp_server)
    if args.mcp_exclude:
        os.environ["STRIX_MCP_EXCLUDE"] = ",".join(args.mcp_exclude)

    if args.update:
        sys.exit(0 if self_update() else 1)

    if args.fail_on and not args.non_interactive and terminal_attached():
        # Without a terminal main() switches to headless anyway, so the
        # flag is only out of place when the TUI would actually open.
        parser.error("--fail-on only applies to headless runs; add -n/--non-interactive.")

    if args.instruction and args.instruction_file:
        parser.error(
            "Cannot specify both --instruction and --instruction-file. Use one or the other."
        )

    if args.instruction_file:
        instruction_path = Path(args.instruction_file)
        try:
            with instruction_path.open(encoding="utf-8") as f:
                args.instruction = f.read().strip()
                if not args.instruction:
                    parser.error(f"Instruction file '{instruction_path}' is empty")
        except Exception as e:
            parser.error(f"Failed to read instruction file '{instruction_path}': {e}")

    if args.instruction:
        # A person may have typed the credentials here as well.
        args.instruction = target_secrets.mask_text(args.instruction)

    try:
        args.workspace_files = resolve_workspace_files(getattr(args, "workspace_file", None))
    except ValueError as error:
        parser.error(f"--workspace-file: {error}")

    args.user_explicit_instruction = args.instruction if args.resume is not None else None
    # What the user actually asked for, kept apart from args.instruction because
    # prepare_run prepends the diff-scope preamble to that. This is the text the
    # transcript shows as their opening message.
    args.user_instruction = args.instruction or None

    if args.resume is not None:
        if args.target or args.target_list:
            parser.error(
                "Cannot combine --resume with --target/--target-list. "
                "--resume picks up where the prior run left off, including the "
                "original target list."
            )
        if args.scope_mode == "diff" or args.diff_base:
            # Re-resolving a diff mid-run would rebuild the scope the resumed
            # state was recorded against; only widening to "full" is supported.
            parser.error(
                "Cannot combine --resume with --scope-mode diff or --diff-base. "
                "Start a fresh run to change the diff scope; --scope-mode full "
                "is honored and widens the resume to the full repository."
            )
        if not args.resume.strip():
            # A bare --resume: main() opens the inline picker of prior runs
            # before anything launches; headless has nobody to pick, so it
            # lists them.
            args.resume = None
            args.resume_picker = True
            if args.non_interactive:
                parser.error(resume_run_list_message("--resume needs a run name in headless mode."))
            if not list_run_summaries():
                parser.error(f"--resume: no runs in ./{RUNS_DIR_NAME} to resume")
            return args
        try:
            load_resume_state(args)
        except ResumeError as exc:
            parser.error(str(exc))
    else:
        if not args.target and not args.target_list:
            if args.non_interactive:
                parser.error(
                    "the following arguments are required: -t/--target or --target-list "
                    "(or use --resume <run_name> to continue a prior scan)"
                )
            # Interactive launch with no target: open the normal TUI on its
            # start screen, where the user gives a target or a bare prompt
            # before the scan starts.
            args.needs_setup = True
            return args

        try:
            build_targets_info(args)
        except ValueError as e:
            parser.error(str(e))

    _refuse_secret_in_scope(
        parser, [args.targets_info, args.workspace_files, args.assessment_context]
    )

    if args.assessment_policy is not None:
        from strix.core.assessment import parse_assessment_policy

        try:
            policy = parse_assessment_policy(args.assessment_policy)
            assert policy is not None
            validate_assessment_scope(
                policy,
                {
                    "targets": args.targets_info,
                    "network_policy": args.network_policy,
                },
            )
            args.network_policy = policy.network_policy.model_dump()
            identity_context = parse_context(args.assessment_context)
            if identity_context is not None:
                identity_context.validate_scope(policy)
        except ValueError as exc:
            parser.error(str(exc))
    elif args.assessment_context is not None:
        parser.error("--assessment-context requires --assessment-policy")
    return args


def _refuse_secret_in_scope(parser: argparse.ArgumentParser, scope: list[Any]) -> None:
    """Stop when a target's address, a path the run reads or the identity context holds a secret.

    Hiding the value would hide the address or the path with it: the agents could not reach the
    target, and a resume would look for a file that does not exist.
    """
    text = json.dumps(scope, ensure_ascii=False, default=str)
    if names := target_secrets.names_in(text):
        parser.error(
            f"{target_secrets.ENV_NAME}: the address of a target, the path of a file or the "
            "identity context of this run holds the value of "
            + ", ".join(f"'{name}'" for name in names)
            + ", so it cannot be hidden. A login that is no secret can go in the instructions "
            "instead"
        )
    target_secrets.keep_visible(text)


def terminal_attached() -> bool:
    """Whether the TUI can take over the terminal: a tty on both ends, not dumb."""
    if os.environ.get("TERM", "").strip().lower() == "dumb":
        return False
    return all(hasattr(stream, "isatty") and stream.isatty() for stream in (sys.stdin, sys.stdout))


class ResumeError(ValueError):
    """A prior run cannot be resumed as recorded; the message names why."""


def resume_run_list_message(lead: str) -> str:
    """``lead`` followed by the runs that ``--resume <name>`` would accept."""
    runs = list_run_summaries()
    if not runs:
        return f"{lead} There are no runs in ./{RUNS_DIR_NAME}."
    name_width = max(len(run.run_name) for run in runs)
    status_width = max(len(run.status) for run in runs)
    lines = [f"{lead} Runs in ./{RUNS_DIR_NAME}:"]
    lines.extend(
        f"  {run.run_name:<{name_width}}  {run.status:<{status_width}}  "
        f"{run.started_at[:19]:<19}  {run.target}".rstrip()
        for run in runs
    )
    return "\n".join(lines)


def parse_skill_names(raw: str | None) -> list[str]:
    """Split a comma-separated ``--skills`` value, dropping blanks and repeats."""
    names: list[str] = []
    for part in (raw or "").split(","):
        name = part.strip()
        if name and name not in names:
            names.append(name)
    return names


def load_resume_state(args: argparse.Namespace) -> None:
    """Populate ``args.targets_info`` and friends from a prior run's run.json.

    Raises :class:`ResumeError` when the run is missing, unreadable, or its
    recorded workspace is gone.
    """
    from strix.report.writer import read_run_record

    run_dir = run_dir_for(args.resume)
    state_path = run_dir / "run.json"
    if not state_path.exists():
        raise ResumeError(
            f"--resume {args.resume}: no such run "
            f"(missing {state_path}; remove --resume for a fresh start)"
        )
    try:
        state = read_run_record(run_dir)
    except (RuntimeError, TypeError) as exc:
        raise ResumeError(f"--resume {args.resume}: run.json unreadable: {exc}") from exc

    try:
        assessment = bind_assessment_policy(
            runtime_state_dir(run_dir),
            args.resume,
            getattr(args, "assessment_policy", None),
            resuming=True,
        )
        args.assessment_policy = assessment.model_dump() if assessment is not None else None
    except (OSError, ValueError) as exc:
        raise ResumeError(
            "Cannot resume with a missing, changed or invalid assessment binding"
        ) from exc
    if state.get("assessment") is not None and (
        assessment is None or state["assessment"] != assessment.summary()
    ):
        raise ResumeError("Assessment report and binding disagree")

    try:
        identity_context = bind_context(
            runtime_state_dir(run_dir),
            args.resume,
            assessment,
            getattr(args, "assessment_context", None),
            resuming=True,
        )
        saved_context = state.get("assessment_context")
        if saved_context is not None and (
            identity_context is None
            or saved_context.get("context_sha256") != identity_context.digest
        ):
            raise ResumeError("Assessment context report and binding disagree")
        args.assessment_context = identity_context.model_dump() if identity_context else None
    except (OSError, ValueError) as exc:
        raise ResumeError(
            "Cannot resume with a missing, changed or invalid identity context"
        ) from exc

    try:
        saved_policy = parse_network_policy(state.get("network_policy"))
        requested_policy = parse_network_policy(getattr(args, "network_policy", None))
    except ValueError as exc:
        raise ResumeError("Cannot resume with a changed or invalid network policy") from exc
    if requested_policy is not None and requested_policy != saved_policy:
        raise ResumeError("Network policy cannot change on resume; start a new run")
    args.network_policy = saved_policy.model_dump() if saved_policy is not None else None

    from strix.core.test_pause import validate_interval

    saved_interval = state.get("pause_every_n_tests")
    requested_interval = getattr(args, "pause_every_n_tests", None)
    try:
        validate_interval(saved_interval)
        validate_interval(requested_interval)
    except ValueError as exc:
        raise ResumeError("Invalid saved test pause interval") from exc
    if saved_interval is not None and requested_interval not in (None, saved_interval):
        raise ResumeError("Test pause interval cannot change on resume")
    args.pause_every_n_tests = saved_interval or requested_interval

    targets_info: Any = state.get("targets_info") or []
    args.targets_info = targets_info
    # A target-less run has no targets_info at all. It is driven by its
    # instruction, over a mounted working directory or over nothing when the
    # mount was declined, so either of those is enough to resume it.
    workspace_mount = state.get("workspace_mount") or None
    if not args.targets_info and not workspace_mount and not state.get("user_instruction"):
        raise ResumeError(f"--resume {args.resume}: run.json has no targets_info")

    for target in args.targets_info:
        if not isinstance(target, dict):
            continue
        details = target.get("details") or {}
        if target.get("type") == "local_code" and details.get("target_path"):
            try:
                check_mountable_dir(Path(details["target_path"]).expanduser())
            except ValueError as exc:
                raise ResumeError(f"--resume {args.resume}: {exc}") from exc
            continue
        if target.get("type") != "repository":
            continue
        cloned = details.get("cloned_repo_path")
        if not cloned:
            continue
        if not Path(cloned).expanduser().exists():
            raise ResumeError(
                f"--resume {args.resume}: cloned repo at {cloned} is missing. "
                f"It was deleted between runs. Pick a fresh --run-name to "
                f"re-clone, or restore the directory before resuming."
            )

    # The run keeps the instruction it was started with. One given on the resume
    # command is a note for the resumed agents (resume_instruction below), never a
    # replacement: until fork 1.2.59 it overwrote the record's instruction.
    args.instruction = state.get("instruction")
    args.user_instruction = state.get("user_instruction") or None
    if not args.skills:
        stored_skills = cast("list[str]", state.get("skills") or [])
        args.skills = [str(name) for name in stored_skills if str(name).strip()]
    args.local_sources = collect_local_sources(args.targets_info)
    try:
        args.local_sources.extend(stage_api_specs(targets_info, args.resume, resume=True))
    except ValueError as exc:
        raise ResumeError(f"--resume {args.resume}: {exc}") from exc
    # Remount the workspace the run was started with. The user already confirmed
    # this directory, so the target mount guard does not apply to it; it only has
    # to still be there.
    args.workspace_mount = workspace_mount

    # Replace the workspace files the run started with, unless this resume names
    # its own. The persisted record is revalidated like a fresh flag, so an
    # edited run.json cannot widen what a resume places. A file deleted between
    # runs is dropped rather than fatal: it is context for the agent, not scope.
    if not getattr(args, "workspace_files", None):
        restored = [
            f"{source_path}:{workspace_path}"
            for workspace_file in state.get("workspace_files") or []
            if isinstance(workspace_file, dict)
            and (source_path := Path(str(workspace_file.get("source_path") or ""))).is_file()
            and (workspace_path := str(workspace_file.get("workspace_path") or ""))
        ]
        try:
            args.workspace_files = resolve_workspace_files(restored)
        except ValueError as error:
            raise ResumeError(f"--resume {args.resume}: invalid workspace file: {error}") from error
    if workspace_mount:
        if not Path(workspace_mount).expanduser().is_dir():
            raise ResumeError(
                f"--resume {args.resume}: the working directory {workspace_mount} "
                f"is missing. Restore it before resuming, or start a fresh run."
            )
        attach_workspace_mount(args)
    if state.get("diff_scope"):
        args.diff_scope = state.get("diff_scope")
    persisted_scan_mode = state.get("scan_mode")
    if persisted_scan_mode and not getattr(args, "scan_mode_explicit", False):
        args.scan_mode = persisted_scan_mode
    # Same contract as scan_mode above: the persisted scope describes the run
    # being resumed and wins over the flags' defaults, so the record never
    # writes a scope_mode next to a diff_scope it contradicts.
    persisted_scope_mode = state.get("scope_mode")
    if persisted_scope_mode and args.scope_mode == "auto":
        args.scope_mode = persisted_scope_mode
    if state.get("diff_base") and not args.diff_base:
        args.diff_base = state.get("diff_base")
    # What reaches the resumed session as a fresh message: the runner injects
    # scan_config["resume_instruction"], because a replayed session would
    # otherwise ignore any new instruction entirely.
    args.resume_instruction = args.user_explicit_instruction or ""
    if args.scope_mode == "full":
        # An explicit --scope-mode full widens the resume to the full
        # repository, as --help promises; the flag's "auto" default keeps the
        # intent unambiguous.
        widened = bool(isinstance(args.diff_scope, dict) and args.diff_scope.get("active"))
        args.diff_scope = {"active": False, "mode": "full"}
        if widened:
            # The instruction recorded for a diff-scoped run carries the
            # preamble prepare_run() prepended to it; the widened resume
            # records the clean user text instead. Without a note of the
            # user's own, it injects one into the replayed session so the old
            # restriction is lifted for the agents too, not just in the
            # published record.
            args.instruction = state.get("user_instruction") or None
            if not args.user_explicit_instruction:
                args.resume_instruction = RESUME_SCOPE_WIDENED_INSTRUCTION
    agents_path = runtime_state_dir(run_dir) / "agents.json"
    if not agents_path.exists():
        raise ResumeError(
            f"--resume {args.resume}: missing {agents_path}. The run was "
            f"persisted but never reached its first agent snapshot — "
            f"there's nothing to resume from. Pick a fresh --run-name "
            f"or remove --resume to start over with the same targets."
        )
