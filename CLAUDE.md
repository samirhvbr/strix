# CLAUDE.md — fork SHVIA do Strix

Guia para agentes/sessões futuras trabalhando neste repositório. **Leia antes de mexer.**

## Continuidade das revisões

Comece por [docs/upstream-tracking.md](docs/upstream-tracking.md), pelo ledger e pela última rodada.
Confira todos os itens conhecidos antes de novas incorporações, inclusive fechados, adiados
e já carregados. Atualize os marcos de sincronização e de revisão separadamente; preserve
o último estado validado se houver trabalho parcial. O histórico da conversa não substitui
esse registro. Uma branch de revisão não é uma entrega em `master` nem autoriza release.

## O que é

Fork de [`usestrix/strix`](https://github.com/usestrix/strix) (ferramenta de
pentest com IA, Apache-2.0) em [`samirhvbr/strix`](https://github.com/samirhvbr/strix).
O upstream é frequente; mantemos as **nossas** mudanças isoladas para reduzir dor de merge.

## Branches (ver [FORK.md](FORK.md))

- **`master`** = nossa branch principal (default). Features nossas entram aqui.
- **`main`** = espelho do upstream; base para PRs pro upstream. **Não** colocar features nossas aqui.
- Feature nossa → `feat/*` a partir de `master`. Fix pro upstream → `fix/*` a partir de `main`.
- **Sempre `git fetch` antes de começar.** Sincronização com upstream: ver FORK.md.

## Versão

Our own `X.Y.Z`, independent of upstream's number, in [`.fork-version`](.fork-version) (source of
truth: [`version.md`](version.md)). `Z` is one delivery, `Y` a new upstream release or a structural
change of ours, `X` a stable release. The upstream release the fork sits on is recorded apart (field in
`version.md`, a column in `FORK.md`, the Release title). Tags are `shvia-vX.Y.Z`; delivery commits are
`X.Y.Z - description`. The old `<upstream>+shvia.<n>` names map to the new ones in `version.md`.
**Do not** edit `version` in `pyproject.toml` (it conflicts with upstream). Log changes in
[FORK.md](FORK.md).

## Setup / build / testes

```bash
uv sync                        # instala deps (editável). Roda com `uv run strix` ou o wrapper global `strix`.
uv run ruff format . && uv run ruff check .    # formatação + lint (limite 100 colunas)
uv run pytest -q               # suíte (~1139 testes, ~2min)
```

- **Interativo (TUI)** exige Go 1.24+ — **instalado** (`go1.24.4`), roda via `go run` na instalação editável. Runs manuais do `strix-run` abrem a TUI por padrão; `--auto` é sempre headless.
  `uv tool install .` também exige Go (build-hook `scripts/tui_sidecar_hook.py`).
- Rodar precisa de **Docker** (puxa imagem sandbox no 1º run).
- The suite no longer writes your real `~/.strix` or leaves `strix_runs/run-*` in the repo root: `tests/conftest.py` redirects the config and identity paths and three tests were fixed (upstream PR #1471, carried here). Before that, every run replaced `~/.strix/cli-config.json` (the stored model, API key and API base), regenerated `cli-identity.json` and created `wallet-npm-cache/`. Real runs live in `$STRIX_WORKDIR/strix_runs`. If a new test starts leaking again, find it by running the suite with `HOME=$(mktemp -d)` and listing what appears under `$HOME/.strix` afterwards.
- **`import litellm` loads the `.env` of the current directory into the process by default**, so any Python probe or test run from this repo's root gets the real provider keys and can make real calls. Set `LITELLM_MODE=PRODUCTION` for probes and throwaway test runs (measured: the key is visible after the import by default and not with that variable). Never print the environment or request headers in a probe. For the full suite also set `LITELLM_LOCAL_MODEL_COST_MAP=True`: LiteLLM otherwise downloads its live price map, and when that data changes (on 2026-10-30 `kyma/grok-4.5` made bare `grok-4.5` ambiguous) `tests/test_pricing.py::test_resolves_common_bare_model_names` fails with no code change.

## Configuração de execução (nosso launcher)

Não use `.bashrc` para chaves. Use o `.env` (no `.gitignore`) + o launcher:

```bash
cp .env.example .env           # preencha chaves, primário/secundário, budgets
./bin/strix-run <alvo>         # novo scan, agente PRIMÁRIO (TUI nativa; -n força headless)
./bin/strix-run --resume -2    # religa o último run no SECUNDÁRIO (-3 = TERCIÁRIO)
./bin/strix-run pdf <run>      # PDF do relatório LOCAL (sem e-mail/relay)
./bin/strix-run <alvo> --auto  # FILA primário→secundário→terciário (-3): esgotou janela/budget → próximo
```

O `bin/strix-run` resolve modelo + chave do provedor + `--max-budget` a partir do `.env`.
`resolve_creds` maps the provider prefix to variables by convention (`<PROVIDER>_API_KEY` and `STRIX_BUDGET_<PROVIDER>`, the budget falling back to `STRIX_BUDGET_DEFAULT`), so a new provider needs no script edit, only its key in `.env`. The generic `LLM_API_KEY` is borrowed only by providers the launcher does not know by name (custom gateways); openai, anthropic, deepseek, gemini, moonshot and minimax never borrow it, so a key is not sent to the wrong vendor. Touch the script only for an alias or to add a vendor to that named list, and add the case to `tests/test_strix_run_providers.py`. One agent without touching the queue: `strix-run --agent <provider>/<model> <alvo>`.
Runs saem em `$STRIX_WORKDIR/strix_runs/<run>/`. Ver o cabeçalho do script para todos os flags.

### Como o failover funciona (fatos do motor, mapeados)

- **`--resume <run>` continua com OUTRO modelo**: o `run.json` não guarda `STRIX_LLM`; o modelo
  vem do env no momento do resume. Por isso religar no secundário é limpo e é a base do `--auto`.
- Modelo é resolvido **por turno** a partir de `run_config.model` (um único string compartilhado);
  agentes são criados com `model=None` (`strix/agents/factory.py`). Um swap in-engine seria possível
  flipando `run_config.model` (`strix/core/runner.py:~327`), **mas escolhemos o orquestrador externo**
  (o launcher) para não divergir do upstream.
- `usage_limit_reached` = "janela esgotada" (429 da assinatura ChatGPT). Nós adicionamos o predicado
  `codex.is_usage_limit_error()` (F3) que o torna **terminal** nas 2 camadas de retry
  (`_is_transient_model_error` em `execution.py` + a policy do SDK em `models.py`, via
  `retry_policies.all(any(...), _not_usage_limit_error)`) e o roteia p/ a **parada resumível** em
  `run_strix_scan` mesmo para provedores não-OpenAI (LiteLLM). O `--auto` detecta o 1º marcador (na
  saída capturada OU no log do run) e faz failover: **RESUME** se já há run, **SCAN NOVO** no secundário
  se o esgotamento foi no preflight (antes de criar run). ⚠️ o preflight chama o modelo fora do run-loop,
  então retenta pelo cliente Codex (`max_retries=2`), não pela policy do F3.

## Patches nossos sobre o upstream (reaplicar se um merge sobrescrever)

- **Import-race warm-up: superseded upstream (v1.6.x).** Upstream now solves the same
  agents-SDK import race with `wait_for_import_warmup()` (the main thread joins the warm-up
  before its first import from that graph) and dropped `docker` from `WARMUP_MODULES`. Our
  synchronous pre-import (`_preimport_thread_unsafe_sdk`) and `tests/test_warmup.py` were
  dropped in the v1.6.2 sync; PR #1173 is superseded — nothing to reapply here.
- **Botão de PDF baixa local** (`viewer/server.py` + `frontend/src/App.tsx` + `static/` recompilado): `GET /api/report/pdf?run=` devolve o PDF plano (attachment, session-gated); os botões "Export report" baixam dele em vez de mandar por e-mail/relay. Rebuild do front: `cd frontend && npm ci && npm run build` (saída em `../static/`, commitar). Fork-only. On a sync conflict in `static/` (upstream and we rename the hashed bundle differently, git then text-merges minified JS), never resolve it by hand: finish the source merge, rebuild, and `git add -A strix/interface/viewer/static`.
- **ShvIA identity on the viewer and its PDF (fork 1.2.51)** (`strix/interface/viewer/report_pdf.py`, `frontend/` and the rebuilt `static/`, `server.py` download name, `bin/strix-run pdf`): the cover mark and word, PDF properties, file name `shvia-report-<run>.pdf`, tab title, logo, `SHVIA-<n>` finding ids, and **no** Strix cloud call to action, upgrade modal or feedback form anywhere in the front (the components `UpgradeModal`, `FeedbackView`, `ProCta` are deleted). On a sync conflict in `App.tsx`, `Sidebar.tsx`, `VulnerabilityDetail.tsx` or `cta.ts`, keep our side and re-delete any call to action upstream adds (`grep -rn "strix.ai\|ctaUrl\|ProInlineCta" frontend/src`), then rebuild `static/` (never merge the minified bundle by hand). The shield in the PDF is drawn from the web app's `public/img/brand/favicon.svg`; `logo.png` is its 196 px PNG.
- **Viewer sem gate de e-mail** (`strix/interface/viewer/server.py`): removido `and auth.is_verified()` de `/api/runs` (lista) e do acesso a runs históricos (`/api/run|vulnerabilities|report|transcript`), pra ver os runs local sem verificação por e-mail. Mantém `self._has_session()` (token de sessão = segurança real). Fork-only. O report POR e-mail (`_handle_*report`, ~l.364) fica gateado (legítimo).
- **Usage-limit terminal (F3)** (`strix/config/codex.py`, `strix/core/execution.py`,
  `strix/config/models.py`, `strix/core/runner.py`): `is_usage_limit_error()` → `usage_limit_reached`
  é terminal (fail-fast) e resumível em qualquer provedor. Testes: `test_execution_transient_retry.py`,
  `test_model_retry.py`, `test_runner_rate_limit.py`. Enviado ao upstream como PR #1174.
- **Third-party upstream PRs carried in `master`** (forty-four, listed in FORK.md with their upstream status; merged with `--no-ff`, never rebased). On a sync, if upstream already has one of them, keep upstream's and drop ours. PR #1311 changes the same failure path of `_run_cycle` in `strix/core/execution.py` as our F3: after any merge that touches that file, re-run `test_execution_transient_retry.py`, `test_model_retry.py` and `test_runner_rate_limit.py`, and check that a usage-limit stop leaves the agent's stored session as it was (on plain master it doubled: 201 items became 402). The todo tests from #663 live in `tests/test_todo_ids.py` because `tests/test_todo.py` already existed.

- **Third-party PRs carried with changes** (FORK.md `1.2.33`): #1161 keeps master's no-session branch in `AgentCoordinator.consume_pending` (it warns and still delivers; the PR returned `(0, [])` and dropped the messages); #1505 keeps #681's query-parameter handling in `apply_modifications`; #1362's tests call `warm_up_llm()` without `show_model_warning`. If upstream merges these PRs as they are, re-run `tests/test_wait_dedupe.py`, `tests/test_execution.py` and `tests/test_proxy_modifications.py` before taking upstream's version.
- **cryptography without upstream's `<49` cap** (`pyproject.toml`, `uv.lock`; carried from upstream PR #1067, lock at 50.0.2): upstream keeps the cap for its Intel macOS universal2 wheel; the fork is Linux-only and needs 50.x for CVE-2026-69247. On a sync conflict in that line keep `cryptography>=50.0.0` and run `uv lock`; drop this note once upstream's floor reaches 50.
- **Ephemeral run credentials (fork 1.2.47)** (`strix/config/ephemeral.py`, `strix/config/loader.py`, `strix/core/inference_source.py`, `strix/interface/cli_args.py`, `strix/interface/main.py`; `docs/PENTEST/ephemeral-credentials.md`): a WEB grant whose `inference` block says `credential: account` runs on a model key the Desktop hands in `STRIX_RUN_LLM_API_KEY`, taken out of `os.environ` as the first statement of `main()`, pinned in memory and never persisted. The variable must never become an alias of a setting (`persist_current` would write it; a test asserts it), an account grant without the key must never start, and the person's own `*_API_KEY`/`*_API_BASE` variables must be removed first (LiteLLM prefers them to the pinned key for seven of nine providers). On a sync conflict keep all of it and re-run `tests/test_ephemeral_credentials.py`, `tests/test_inference_source.py`. The same version carries two small fixes: `NativeControl._accept` closes and waits up to a second before `abort()` (an immediate abort cut large answers on small socket buffers) and `ledger_snapshot` keeps the newest events/incidents when it cuts (`tests/test_native_control.py`, `tests/test_test_ledger.py`).
- **Activity window (fork 1.2.49, hardened in 1.2.50)** (`strix/core/activity.py`, `strix/interface/activity.py`, `strix activity` in `main.py`; `docs/PENTEST/activity-window.md`): a read-only, bounded and masked window of `agents.db` for a screen that embeds the run. It is separate from `ledger_snapshot` on purpose: that one is metadata-only, this is the only path that carries agent text. Masking happens on a 4,000-character window BEFORE the clip (`tests/test_activity.py` holds a secret that straddles the clip); the opening-task skip reads the agent's first stored row; the guidance skip reuses the TUI's `_is_internal_agent_turn`. The mask is the only barrier before the page, so a new credential format gets a case in `tests/test_activity_masking.py`, and a pattern that adds a quantifier gets a hostile input there too: every quantifier around a name is capped at 32 characters because the unbounded one took 4.5 s on one hostile line. Every field is also normalised to what the Desktop's `activity.rs` accepts (ids 128, names 80, none empty, no control bytes), because the Desktop refuses the WHOLE answer for one bad field and its cursor then never advances; the test file carries a copy of those checks. The cursor is the stored row id, so a compaction of an agent's context repeats its recent rows (documented in the page, pinned by a test). On a sync conflict keep all of it and re-run `tests/test_activity.py` and `tests/test_activity_masking.py`.
- **Target secrets (fork 1.3.3)** (`strix/config/target_secrets.py`; `_with_target_secrets` in `strix/agents/factory.py`; `_sanitize_input` and `_TurnGuardModel` in `strix/config/models.py`; the masked writers in `strix/report/writer.py`, `strix/report/sarif.py`, `strix/core/sessions.py`, `strix/core/agents.py`, `strix/core/test_catalog.py`, the todo/notes/threat_model/coverage/test_objects tools, `strix/core/action_approvals.py`, `strix/telemetry/test_ledger.py`, `strix/telemetry/logging.py`; the scope section of `scope.jinja`; `docs/PENTEST/target-secrets.md`): the Desktop hands a test account's login and password in `STRIX_RUN_TARGET_SECRETS`, taken out of `os.environ` in `main()` right after the run's model key and kept in memory only. Every writer masks a held value to `[secret:<name>]` before it writes, `_TurnGuardModel` masks every model call, and only `exec_command`, `write_stdin` and `repeat_request` turn `{{secret:<name>}}` into the value; every other tool gets its arguments masked. A new file writer in an upstream merge must go through `atomic_write_text`, or call `mask_json` for a JSON file and `mask_text` for any other; a new tool must be built through the factory wrappers; a new model call must go through `StrixProvider`; text that is cut (a page, a preview, a search hit, a size limit) must be masked before the cut, or with `mask_cut` after it. Never mask JSON or conversation items as plain text: with a login like `user` that renamed fields and roles, and the run broke. `strix/tools/proxy/caido_api.py` also runs inside the sandbox, so it cannot import the masks: its caller does it. The variable must never become an alias of a setting. On a sync conflict keep all of it and re-run `tests/test_target_secrets.py` (its run test walks every file a run writes and fails with the masks emptied).
- **A resume note on the next turn (fork 1.2.59)** (`run_strix_scan` in `strix/core/runner.py`, `load_resume_state` in `strix/interface/cli_args.py`, `ReportState.record_resume_instruction` in `strix/report/state.py`): headless, the note sent on `--resume` is drained into root's session before the first resumed turn. Upstream leaves it in the mailbox until `wait_for_agents` or an agent-graph tool, and never delivers it on a completed run. The resume keeps the recorded `instruction` and lists notes in `resume_instructions`. On a sync conflict keep both and re-run `tests/test_resume_note.py`.
- **A resume keeps a completed result (fork 1.2.58)** (`ReportState.set_scan_config` in `strix/report/state.py`): the record is reopened (status `running`, no `end_time`, no `scan_results`) only when the run had not completed. On a sync conflict keep that guard and re-run `tests/test_resume_completed_run.py`.
- **Scope-only runs in the exports (fork 1.2.57)** (`load_export_scope`, `context_sha256` and `NO_CONTEXT_SHA256` in `strix/core/assessment_review.py`, used by `stopped_assessment` in `strix/core/history_export.py` and by `strix/core/report_export.py`): the history and report exports accept a run approved with no identity context (the site's «Executar»), and give it the digest of `null`. Review and retest keep `load_review_scope`, which still requires a context. On a sync conflict keep the exports on `load_export_scope`, keep the evidence guard, and re-run the `scope_only` tests in `tests/test_history_export.py` and `tests/test_report_export.py`.
- **Run record bound of the exports (fork 1.2.56)** (`RUN_RECORD_LIMIT` in `strix/core/history_export.py`, used there and in `strix/core/report_export.py`): both read `run.json` up to 64 MiB, because a long run's record passes the 2 and 4 MiB they had (2.18 MB in 46 minutes on 2026-11-11) and the Desktop then never gets the history or the report. The same version reads a run with no `.state/test_catalog.json` (stopped before its first test) as a run with no tests instead of failing it. On a sync conflict keep the shared constant in both reads and the optional catalog, and re-run `tests/test_history_export.py` and `tests/test_report_export.py`.
- **Local PDF command (fork 1.2.55)** (`strix/interface/pdf_export.py`, `strix report-pdf` in `main.py`; `docs/PENTEST/local-pdf.md`): writes `generate_report_pdf`'s document to a NEW file (`O_CREAT|O_EXCL`, 0600) and prints `{"bytes": N}`; every failure is the fixed `{"error":"report_pdf_unavailable"}`, exit 1, with no path or trace. It is the engine side of the Desktop's "save the PDF" action, so the one-line answer and the exit code are a contract with `shvia-desktop` (`code_bridge/pentest/report_pdf.rs`): change them only together. On a sync conflict in `main.py` keep the dispatch beside `report-export`. Tests: `tests/test_pdf_export.py`.
- **Sandbox image pinned to a validated immutable digest** (`RuntimeSettings.image` in `strix/config/settings.py` and `STRIX_IMAGE` in `scripts/install.sh`; fork 1.2.54): both defaults select the published `ghcr.io/samirhvbr/strix-sandbox:1.4.1-shvia-ac827485f0ca@sha256:c8d87cdefe834c9e7829fc571ceba84b57c0a583f4f0e61c3ef749f01c894f30`. This is official 1.4.1 plus the existing fork entrypoint, carrying #1499's NSS restart guard. Official 1.4.1 failed same-container restart; the published derivative passed restart, default-deny network and protected mount checks on Linux/arm64 before selection. The same digest subsequently passed native Linux/amd64 runtime checks, including controls before and after the same-container restart (docs/UPSTREAM_SANDBOX_AMD64_2026-11-12.md). A further native check passed real IPv6 allow/deny traffic and the complete offline Opengrep bundle (2,006 rules loaded, 706 applicable rules on seven synthetic files); see docs/UPSTREAM_SANDBOX_AMD64_IPV6_OPENGREP_2026-11-12.md. Opengrep #1625 and tool updates #1729 are now adapted in master. A test keeps installer/runtime defaults equal. On a sync conflict preserve this paired pin until a replacement passes registry, restart, network and mount acceptance; tag existence alone is insufficient. See `docs/UPSTREAM_SANDBOX_2026-11-12.md` and `docs/upstream-tracking.md` for source SHAs, the recorded first Docker startup timeout, validation limits and the unchanged full upstream synchronization checkpoint. Historical release/image observations remain in their dated records.
- **The controlled profile approves tools by identity (fork 1.3.2)** (`build_strix_agent` in `strix/agents/factory.py`): a tool that upstream starts to hand out as an adjusted copy (`dataclasses.replace`) drops out of `_CONTROLLED_TOOLS` in silence, as `create_agent` did in the 1.3.0 sync. A copy made in that function of an approved tool goes in `approved_copies`. Never approve by name: a plugin could take one. On a sync, re-run `tests/test_controlled_assessment.py`.
- **The provider pause is a pause reason (fork 1.3.0)** (`strix/core/agents.py`): upstream 1.8 added `pause_for_provider` with its own `_budget_paused`/`_operator_paused`/`_operator_hold` flags. The fork keeps its reason set (`_pause_reasons`) and makes the provider pause a fourth reason, `provider`. `pause_reason`/`pause_detail` report only while that reason is set. `resume_budget()` with no reason releases one reason in the order test, operator, provider, budget, so ending the provider pause never lifts another reason. Agents park on it through `budget_paused` in `hooks._pause_if_limited`. Upstream's `test_provider_pause_holds_until_resumed` and `test_ending_a_provider_pause_keeps_an_operator_pause` carry fork assertions. The Desktop's `control.rs` accepts only `budget|operator|test` in `pause_reasons`, so the Desktop must learn `provider` before it runs a scan with `STRIX_PAUSE_ON_PROVIDER_QUOTA` on. On a sync conflict keep the reason set and re-run `tests/test_provider_quota_pause.py`, `tests/test_budget_pause_policy.py`, `tests/test_native_control.py` and `tests/test_test_pause.py`.
- **A WEB-authorized run turns off three 1.8 settings (fork 1.3.0)** (`pin_web_run_settings` in `strix/config/loader.py`, called in the WEB branch of `parse_arguments`): `STRIX_EFFORT_LLMS` (sub-agents on other models of the same key), `STRIX_ACTION_APPROVALS` (a judge model with its own key, and a person the headless run does not have) and `STRIX_PAUSE_ON_PROVIDER_QUOTA` (a parked run and a pause reason the Desktop does not know). The pin lives in the memoized settings, like `pin_run_model`. A new setting that spends outside the approved model, or that waits for a person, joins this pin. Test: `tests/test_web_run_settings.py`.
- **Duplicate-check lock kept over upstream's re-check (fork 1.3.0)** (`_do_create` and the dependency filing in `strix/tools/reporting/tool.py`, `ReportState.dedupe_lock`): upstream 1.8 (`7c195398`) dropped its `filing_lock` for `_check_duplicate_of_filed`, a re-check loop that lets checks run at once. The fork keeps its lock, which `tests/test_reporting_dedupe_race.py` relies on. Upstream's helper stays in the file unused, so later syncs conflict less, and `test_concurrent_identical_reports_file_once` asserts one check at a time. On a sync conflict keep the lock and re-run `tests/test_reporting_dedupe_race.py` and `tests/test_reporting_fields.py`.
- **CI layout (kept at every sync)**: upstream's `binary.yml` and `workflows.yml` are removed; the fork's workflows keep their `timeout-minutes`.

## Regras

- **Nada de chaves/segredos no git.** `.env` é ignorado; use-o.
- A change validated on `master` means a bump in `.fork-version` and `version.md` plus a row in `FORK.md`, committed as `X.Y.Z - description`. Then tag `shvia-vX.Y.Z` and publish a GitHub Release titled `SHVIA X.Y.Z (Strix <base>)` (step 5 of the checklist in `version.md`); a sync also means pushing the `main` mirror and recording the new upstream base.
- Never answer `y` to strix's "A new version of strix is available" prompt. Here the install method is detected as `pip`, so `y` runs a package upgrade from PyPI over our editable clone and drops every fork patch. `n` asks again next run and `s` silences only that one version (newer releases still notify), so both are safe; sync through `master` instead (see FORK.md), and once `pyproject.toml` carries the new upstream version the prompt stops by itself. `STRIX_NO_UPDATE_CHECK=1` turns the check off entirely.
- After every sync run `bin/pr-watch` (read-only) and deal with each `!!` line: it flags our open upstream PRs that conflict, whose files upstream touched, that have unanswered human feedback, or that were closed (`version.md`, "Reviewing our pull requests upstream"). Update an open PR by merging `upstream/main` into its branch, never by force-pushing.
- Não reescrever histórico do working copy (o ambiente ~/x faz auto-commit/pull --rebase).
