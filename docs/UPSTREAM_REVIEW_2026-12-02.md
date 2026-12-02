# Upstream operational review, December 2, 2026

Reviewed upstream main at `e458d8a76152c34f35965326cf484f7803be923f`.
The relevant installer and PDF renderer sources match the released
[v1.8.0](https://github.com/usestrix/strix/releases/tag/v1.8.0).
The review began at fork master `e3a8fcb747ff2fa9f569e906a643c393b012077f`.

## Contributions

| Contribution | Reproduction and validation | Follow-up |
| --- | --- | --- |
| [Installer PR #1895](https://github.com/usestrix/strix/pull/1895), [issue #1894](https://github.com/usestrix/strix/issues/1894) | A stubbed DNS failure returned status 6 with empty stdout and stderr on main. The patch preserves the status and reports failure on stderr. The transport and empty-tag regressions failed on base. All five installer tests passed on the patch, including successful pinned and latest version controls. | Bash syntax, Ruff, Mypy, Bandit, lockfile and diff checks passed. ShellCheck retained the same two notes. Pyright reported the same 970 diagnostics before and after. The tests used local stubs and synthetic archives. Follow [PR checks](https://github.com/usestrix/strix/pull/1895/checks) for the exact head `7f73d0b`. |
| [PDF issue #1893](https://github.com/usestrix/strix/issues/1893) | ReportLab renders black squares for Cyrillic and Japanese in the cover target, executive summary, and finding title. The Portuguese control retained accented text. Rendered covers and Poppler extraction confirmed the difference. The existing PDF, viewer, and run-summary suites passed (71 tests). | Maintainers need to choose script coverage and whether to bundle a redistributable fallback font or surface unsupported text. The reproduction uses synthetic files and no relay. |

## Previous contributions and CI

- #1784 and #1786 received clear automated Arcanist verdicts on their
  unchanged heads. Both still await human review. #1713 and #1840 also
  remain open at their recorded heads. Their individual pytest timeouts
  remain the latest observed suite results for those heads.
  [#1784 review](https://github.com/usestrix/strix/pull/1784#issuecomment-7245135153) ·
  [#1786 review](https://github.com/usestrix/strix/pull/1786#issuecomment-7245114667)
- The community proposal for #1838, #1841, remains open at `0793caec`.
  Seven focused tests failed at import because Hatchling is absent in
  the locked dev environment. The independent check used Python 3.12.16
  and `uv sync --frozen --no-install-project`. Both Actions workflows
  require approval and have zero jobs. [PR #1841](https://github.com/usestrix/strix/pull/1841) ·
  [Dependency finding](https://github.com/usestrix/strix/pull/1841#discussion_r4708640149)
- The community #1846 proposal covers #1839. The current diff documents
  a proposed advisory Pyright policy in the repository guides. Check
  whether the hosted guide should be updated and ensure the final wording
  distinguishes the separate lockfile check. The unchanged main
  `make check-all` still stops at 970 Pyright diagnostics. Ruff, Mypy,
  Bandit, and the standalone lockfile check passed. [PR #1846](https://github.com/usestrix/strix/pull/1846)
- Main CI still stops at 15 minutes for pytest 3.12 and 3.14. The maintainer's
  #1884 proposal completes the suites in roughly three minutes, with
  24 failed, 2,807 passed, and three expected failures on each version.
  Pending failures include an existing budget fixture and a bare-name
  pricing test. Revalidate dependent PRs when the fixes land.
  [Main CI](https://github.com/usestrix/strix/actions/runs/46532677345) ·
  [PR #1884](https://github.com/usestrix/strix/pull/1884) ·
  [PR CI](https://github.com/usestrix/strix/actions/runs/46718402518)

## Inventory and decisions

GitHub returned 819 of the 823 existing ledger IDs. #1067, #1294, #1338,
and #1474 remain unavailable, with their prior observations retained.
Seven open-inventory pages returned 694 unique items before publication.
Three all-state pages returned 268 updates using the 48-hour overlap
from November 7 at 09:55 UTC. Of those and the open inventory, 51 IDs
were new to the ledger. The three publications bring the total to 877.

None of the 191 adopted, adapted, or already covered records showed a
change in title, state, head, or update timestamp. Their implementation
records and the 99 recorded import SHAs retain their existing provenance.
Dependabot closed #1814 because another dependency update path was
available. #1858 and #1883 already cover the checked issues on unreadable
persisted data and stale configuration variables.
[Closure rationale](https://github.com/usestrix/strix/pull/1814#issuecomment-7284908572) ·
[#1858](https://github.com/usestrix/strix/pull/1858) ·
[#1883](https://github.com/usestrix/strix/pull/1883)

GitHub Discussions is disabled. Private vulnerability reporting is enabled.
The [security page](https://github.com/usestrix/strix/security/policy) has no
policy file. The submitted changes concern installer diagnostics and local PDF text.

## Release and continuation

The annotated upstream `v1.8.0` tag resolves to `eb4e683e` and has ten
release assets. The latest fork release remains `shvia-v1.2.58` at
`982caf14`, with an Apple Silicon binary and checksum manifest. Verification
covered refs, versions, and asset metadata. The last validated integration
still points to upstream `6b7ae2eb`. [Upstream release](https://github.com/usestrix/strix/releases/tag/v1.8.0) ·
[Fork release](https://github.com/samirhvbr/strix/releases/tag/shvia-v1.2.58)

Recheck #1893 for the font decision, #1895 for CI and review, #1841 and
#1846 for updates to the community proposals, and #1884 for completion
and remaining test failures. Resume from the retained discovery cursor
in [checkpoints.json](upstream-tracking/checkpoints.json). The
[round data](upstream-tracking/round-2026-12-02.json) records exact SHAs,
cataloged IDs, coverage, and selected observations.
