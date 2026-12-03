# Copyright (C) 2026 JoeyZzZzZz
# SPDX-License-Identifier: Apache-2.0
"""CLI wrappers for the analyzers (diff-driven and pattern-driven) and atlas views.

Thin Click wrappers only — all logic lives in lib/hunt/ and lib/query/. A small set of
top-level commands; not a file-per-analyzer.
"""

from __future__ import annotations

import logging
import re
import shlex
import sqlite3
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any

import click

from treasure_map.cli.interrupts import (
    InterruptCommand,
    interrupt_exit_code,
    is_interrupt_exit,
)
from treasure_map.lib import last_run, rescan_version
from treasure_map.lib.errors import ConfigError, TreasureMapError
from treasure_map.lib.query.diff_workflow import DIFF_WORKFLOW
from treasure_map.lib.query.runs import extraction_attempt_state
from treasure_map.lib.ro_db import ro_connect
from treasure_map.version import UNKNOWN_VERSION, installed_commit

if TYPE_CHECKING:
    from treasure_map.lib.atlas.models import RunRow
    from treasure_map.lib.config.config import Config
    from treasure_map.lib.query import CandidateExplanation, Dimension, TriageCandidate

logger = logging.getLogger(__name__)


def _complete_workspace(ctx: click.Context, param: click.Parameter, incomplete: str) -> list[Any]:
    """Shell completion for ``scan -w``: existing workspace names under the configured base.

    A convenience for re-scanning an existing workspace without a typo; a brand-new name is still
    accepted (completion suggests, never restricts). Best-effort and side-effect-free — any failure
    yields no suggestions rather than an error (a completion helper must never crash the shell)."""
    from click.shell_completion import CompletionItem

    try:
        from treasure_map.lib.config.config import load_config
        from treasure_map.lib.workspace.resolver import list_workspace_names

        names = list_workspace_names(load_config(None).workspace_dir)
    except Exception:
        return []
    return [CompletionItem(n) for n in names if n.startswith(incomplete)]


def _complete_run_id(ctx: click.Context, param: click.Parameter, incomplete: str) -> list[Any]:
    """Shell completion for a run-id argument: the run names already recorded in the atlas.

    Honors a ``--atlas`` value already parsed into the context (so completion targets the same atlas
    the command will use), else the configured atlas. Opens the atlas READ-ONLY (no create/migrate
    side effects) and lists list_runs' run_ids. Absent atlas or any error -> no suggestions, never a
    crash. This is the ONE run-id completer (the former ``_complete_run_ids`` duplicate was merged
    in, keeping this read-only open over its migrating one so a tab-press never mutates it)."""
    import sqlite3

    from click.shell_completion import CompletionItem

    try:
        from treasure_map.lib.config.config import load_config
        from treasure_map.lib.query import list_runs

        override = ctx.params.get("atlas_path") if ctx is not None else None
        atlas = Path(override) if override else load_config(None).atlas.db_path
        if not atlas.exists():
            return []
        conn = ro_connect(atlas)
        conn.row_factory = sqlite3.Row
        try:
            ids = [r.run_id for r in list_runs(conn) if r.run_id]
        finally:
            conn.close()
    except Exception:
        return []
    return [CompletionItem(i) for i in ids if i.startswith(incomplete)]


def _require_atlas(path: Path) -> None:
    """A read-only command never creates the atlas it was asked to read."""
    if not Path(path).exists():
        raise click.ClickException(f"no atlas yet at {path}: `tmap scan` creates it")


def _echo_legal_notice(*, as_json: bool = False) -> None:
    """Print the intended-use / legal reminder to stderr (skipped under --json).

    stderr keeps stdout clean; skipping it under --json keeps machine output free of any
    framing. Substance lives in lib.notice so this wrapper carries no banned vocabulary into
    the scanned CLI module."""
    if as_json:
        return
    from treasure_map.lib.notice import LEGAL_NOTICE

    click.echo(LEGAL_NOTICE, err=True)
    click.echo("", err=True)


def _safe_function_states(atlas: Any, diff_id: str) -> dict[str, Any] | None:
    """lib/query/patch_view.function_states for the progress line, or ``{"unreadable": why}`` when
    reading them fails. The line is printed from inside the diff's loop, so an error here must not
    end the diff: the binary's diff is already stored, only its summary could not be shown."""
    from treasure_map.lib.query.patch_view import function_states

    try:
        return function_states(atlas, diff_id)
    except Exception as exc:  # a display step: report it on the line and let the sweep go on
        return {"unreadable": f"{type(exc).__name__}: {exc}"}


def _safe_string_delta(atlas: Any, diff_id: str) -> dict[str, Any]:
    """lib/query/patch_view.string_delta's counts (no list) for the per-binary line, or
    ``{"unreadable": why}`` when reading them fails — a display step, like _safe_function_states,
    so an error here never ends the diff."""
    from treasure_map.lib.query.patch_view import string_delta

    try:
        return string_delta(atlas, diff_id, want_refs=False)
    except Exception as exc:  # a display step: report it on the line and let the sweep go on
        return {"unreadable": f"{type(exc).__name__}: {exc}"}


def _string_line(sd: dict[str, Any]) -> str:
    """How many string literals one side of the diff holds and the other does not. A side
    that could not be read prints no counts — the other side's whole list would read as one-sided;
    a truncated or unknown side keeps the counts but says they are unconfirmed. The caller names
    the line ("strings")."""
    if "unreadable" in sd:
        return f"unreadable ({sd['unreadable']})"
    if not sd.get("found"):
        return "no diff row to read"
    errors = sd.get("read_error") or {}
    bad = [side.upper() for side in ("a", "b") if errors.get(side)]
    if bad:
        return f"unknown ({', '.join(bad)} could not be read; see get_diff_meta)"
    line = f"A-only {sd['a_only_count']}, B-only {sd['b_only_count']}"
    if sd.get("unconfirmed"):
        line += f" (unconfirmed: {', '.join(sd.get('unconfirmed_by') or [])})"
    return line


def _function_line(states: dict[str, Any] | None) -> str:
    """One binary's functions as the diff left them (lib/query/patch_view.function_states): what
    its aligned pairs' pseudocode says, never similarity alone. A diff that did not run, or is
    undetermined as a whole, prints no counts — zeros would read as 'nothing moved'."""
    if states is None:
        return "no diff row to read (see get_diff_meta)"
    if "unreadable" in states:
        return (
            f"functions unreadable ({states['unreadable']}) — the diff itself is stored; "
            "see get_diff_meta"
        )
    if states.get("withheld"):
        banners = states.get("banners", [])
        if "diff_undetermined:diff_failed" in banners:
            return "BLIND SPOT (did not diff)"
        return f"undetermined as a whole ({', '.join(banners)}) — no counts"
    changed, unverified = states["changed"], states["unverified"]
    line = (
        f"{states['aligned']} aligned: {states['unchanged']} unchanged, {changed['total']} changed "
        f"({changed['with_scoped_sink_delta']} with a scoped sink delta, "
        f"{changed['no_scoped_signal']} no scoped signal), {unverified['total']} unverified, "
        f"{states['no_body']} no body; {states['alignment_undetermined']} alignment undetermined"
    )
    # An undetermined pair's proposed reading (never counted into the aligned states above): how
    # many reading differs are anchored at or above the read-first floor (line-number shifts with
    # proven-equal callee sets and sizes already demoted out of it), and how many are anchored with
    # one side a micro-stub.
    proposed = states.get("alignment_undetermined_reading") or {}
    read = ", ".join(f"{n} {state}" for state, n in proposed.items() if n)
    anchored = states.get("alignment_undetermined_anchored_differs")
    micro = states.get("alignment_undetermined_anchored_micro_side")
    if anchored is not None and read:
        read += f"; anchored_differs={anchored}"
        if micro is not None:
            read += f", anchored_micro_side={micro}"
    if states["alignment_undetermined"] and read:
        line += f" (read: {read})"
    # The sink signals the view floats or lifts, and the similarity-1 pairs it lists as bucket S.
    swaps = changed.get("with_sink_callee_swap")
    deltas = changed.get("with_sink_candidate_counts_delta")
    if swaps is not None and deltas is not None:
        n_swap = {k: sum(v.values()) for k, v in swaps.items()}
        line += (
            f"; sink callee swaps {n_swap.get('aligned', 0)} aligned / "
            f"{n_swap.get('proposed', 0)} proposed, sink candidate count deltas "
            f"{deltas.get('aligned', 0)} aligned / {deltas.get('proposed', 0)} proposed "
            f"({changed.get('with_sink_candidate_counts_unknown', 0)} with a count unknown), "
            f"{changed.get('listed_as_s', 0)} listed as S"
        )
        lifted = changed.get("with_supported_r_lift")
        if lifted is not None:
            line += (
                f", {lifted} R floated by supported pair evidence, "
                f"{changed.get('with_counterpart_conflict', 0)} R with a counterpart conflict"
            )
    sides = "; ".join(
        f"{side.upper()} " + ", ".join(f"{n} {state}" for state, n in by_state.items())
        for side, by_state in states["one_sided"].items()
    )
    return line + (f"; no counterpart — {sides}" if sides else "")


def _echo_single_diff(
    summary: Any,
    resolved_atlas: Path,
    states: dict[str, Any] | None,
    strings: dict[str, Any] | None = None,
) -> None:
    """Print one binary's diff result (the --binary or single-binary path)."""
    for w in summary.warnings:
        click.echo(f"warning: {w}", err=True)
    click.echo(f"Atlas: {resolved_atlas}")
    click.echo(f"  diff_id       : {summary.diff_id}")
    click.echo(f"  binary        : {summary.binary}")
    click.echo(f"  matched_pairs : {summary.matched_pairs}")
    click.echo(f"  version_skew  : {summary.version_skew}")
    click.echo(f"  functions     : {_function_line(states)}")
    if strings is not None:
        click.echo(f"  strings       : {_string_line(strings)}")
    if summary.baseline is not None:
        rows = summary.baseline_rows
        held = f" ({rows} candidate rows)" if rows is not None else ""
        click.echo(f"  baseline      : {summary.baseline.replace('_', ' ')}{held}")
    click.echo(
        DIFF_WORKFLOW + " Also: get_diff_meta / get_function_alignment / get_diff_capabilities; "
        "get_diff_deltas for the string-keyed edges (a switchable view)."
    )


def _echo_coverage(coverage: dict[str, Any] | None, after: str) -> None:
    """What no diff of the pair can see (lib/query/diff_align.run_pair_coverage): the genuine blind
    spots, and — apart, never as one — the binaries byte-identical in both runs."""
    if coverage is None:
        return
    identical = coverage["identical_binaries"]
    same = identical.get("b") or identical.get("a")
    if same:
        click.echo(
            f"  identical     : {same['binaries']} candidate-holding binaries are byte-identical "
            f"in both runs (no diff needed, none can show them); their {same['candidates']} "
            f"candidates are on the scan map — tmap triage {after}"
        )
    for side, by_reason in coverage["not_diffed_binaries"].items():
        for reason, g in by_reason.items():
            click.echo(
                f"  not diffed    : {side.upper()} {g['binaries']} binaries / {g['candidates']} "
                f"candidates ({reason}) — {', '.join(g['names'])}"
            )
    from treasure_map.lib.query.coverage import UNSEEN

    presence = coverage.get("binary_presence") or {}
    for tag, label in (("a_only", "A"), ("b_only", "B")):
        items = presence.get(tag) or []
        if not items:
            click.echo(f"  only in {label}     : none")
            continue
        unjudged = sum(1 for b in items if b.get("review_state") == UNSEEN)
        click.echo(
            f"  only in {label}     : {len(items)} binaries / "
            f"{sum(b['candidates'] for b in items)} candidates, {unjudged} not looked at — "
            f"{', '.join(b['rel_path'] for b in items)} (the other run holds no binary, file or "
            "symlink like them; judge each subject start_diff_review(run_pair=...) lists for it — "
            "a function holding candidates, or a binary holding none — with run_pair)"
        )
    if coverage["all_candidate_binaries_covered"]:
        click.echo(
            "  coverage      : every candidate-holding binary is diffed or byte-identical in "
            "both runs"
        )
    else:
        click.echo(
            "  coverage      : NOT every candidate-holding binary is covered by a diff — the "
            "failed diffs and the not-diffed binaries above are blind spots, and a binary only "
            "one run holds has no diff (its review is its own judgment)"
        )


def _echo_full_diff(
    fsum: Any, resolved_atlas: Path, coverage: dict[str, Any] | None = None, after: str = ""
) -> None:
    """Print a full diff's roll-up: what was diffed vs skipped (incremental), which failures
    self-healed, and which persist as blind spots — so a coverage gap is never invisible."""
    plan = fsum.plan
    limit = fsum.retry_limit
    for w in fsum.warnings:
        click.echo(f"warning: {w}", err=True)
    click.echo(f"Atlas: {resolved_atlas}")
    if fsum.cancelled:
        # Ctrl-C: the completed binaries are persisted; the rest are simply un-diffed and will be
        # picked up on the next full run (incremental). Show the roll-up of what DID complete below.
        click.echo(
            f"Interrupted — completed {len(fsum.outcomes)} binaries; the rest will be diffed on "
            "the next run."
        )
    if not plan.changed:
        click.echo("No changed binaries between the two runs (nothing to diff).")
        return
    ok = [o for o in fsum.outcomes if o.error is None]
    failed = [o for o in fsum.outcomes if o.error is not None]
    recovered = [o.binary for o in ok if o.recovered]
    # a failure that has hit the retry cap is a suspected hard boundary; below the cap it retries.
    still_hard = [o for o in failed if (o.attempts or 0) >= limit]
    will_retry = [o for o in failed if (o.attempts or 0) < limit]
    click.echo(
        f"  binaries      : {len(plan.changed)} changed, {len(plan.unchanged)} unchanged "
        f"(skipped), only-in-A {len(plan.only_in_a)}, only-in-B {len(plan.only_in_b)}"
    )
    if plan.ambiguous_by_name:
        # Neither changed nor unchanged: the name carries more than one binary on a side, so
        # "did it change" was never answered for it. Said out loud, with the way to answer it.
        click.echo(
            f"  ambiguous     : {len(plan.ambiguous_by_name)} binaries share a short name with "
            "another (not compared — diff them by sha256 or path): "
            f"{', '.join(plan.ambiguous_by_name)}"
        )
    # "new" counts what this run actually diffed out of the planned new ones: an interrupted run
    # completes only part of plan.to_diff, and quoting the plan would claim the rest as done.
    to_diff = set(plan.to_diff)
    new_ok = sum(1 for o in ok if o.binary in to_diff)
    click.echo(
        f"  diffed        : {len(ok)} ok ({new_ok} new, {len(plan.already_ok)} "
        f"skipped-already-ok), {len(failed)} failed this run"
    )
    if recovered:
        click.echo(
            f"  recovered     : {len(recovered)} retried and now ok — {', '.join(recovered)}"
        )
    stored = [o for o in ok if o.summary.baseline in ("stored", "restored")]
    not_stored = [o for o in ok if o.summary.baseline in ("not_stored", "not_restored")]
    if stored or not_stored:
        # Every diff run stores its candidate baseline with its rows; a refusal leaves it without
        # one (each read then computes the overlay), and says why.
        empty = sum(1 for o in stored if o.summary.baseline_rows == 0)
        click.echo(
            f"  baselines     : {len(stored)} stored"
            + (f" ({empty} with no candidate row)" if empty else "")
            + f", {len(not_stored)} not"
        )
        for o in not_stored:
            click.echo(f"    - {o.binary}: {o.summary.baseline_note}")
    refresh_empty = fsum.baselines_refresh_empty
    if fsum.baselines_refreshed or fsum.baselines_refresh_refused or refresh_empty:
        # Diffs left as they are (nothing they read moved) whose baseline was missing, read stale
        # or was dropped.
        click.echo(
            f"  baselines refreshed (unchanged diffs): {len(fsum.baselines_refreshed)}, "
            f"{len(fsum.baselines_refresh_refused)} refused"
            + (f", {len(refresh_empty)} with no candidate row" if refresh_empty else "")
        )
    if fsum.hunt_marks_restamped or fsum.hunt_marks_left:
        # Diffs left as they are whose recorded hunt marks were brought up to the runs' current
        # ones, so a later read need not recompute their hunt-input digests.
        click.echo(
            f"  hunt marks    : {len(fsum.hunt_marks_restamped)} refreshed, "
            f"{len(fsum.hunt_marks_left)} left (digest moved or run changed)"
        )
    if still_hard:
        click.echo(
            f"  still failing : {len(still_hard)} at the retry cap (suspected hard boundary; "
            "--force-retry to re-attempt)"
        )
        for o in still_hard:
            click.echo(f"    - {o.binary}: {o.reason or o.error} (attempts={o.attempts})")
    if will_retry:
        click.echo(f"  will retry    : {len(will_retry)} failed this run (next full diff retries)")
        for o in will_retry:
            click.echo(f"    - {o.binary}: {o.reason or o.error} (attempts={o.attempts})")
    if plan.hard_failed:
        # suspected-hard binaries SKIPPED this run (not re-attempted without --force-retry)
        click.echo(
            f"  blind spots   : {len(plan.hard_failed)} suspected-hard skipped this run — "
            f"{', '.join(plan.hard_failed)} (list_diff_blindspots / --force-retry)"
        )
    _echo_coverage(coverage, after)
    click.echo(
        DIFF_WORKFLOW + " Also: get_diff_meta for the per-function split; get_diff_deltas for the "
        "string-keyed edges (a switchable view); list_diff_blindspots for un-diffed binaries."
    )


# ── tmap diff ─────────────────────────────────────────────────────────────────────────────────

_DIFF_USAGE = "usage: tmap diff --before <run_id> --after <run_id> [options]"
# The driver names the two sides A and B in what it refuses; this says which option is which.
_DIFF_ROLES = "(A = --before, B = --after)"
# Said whenever the rescan a diff starts will run the decompiler: a re-extraction can re-key the
# evidence refs that durable judgements are anchored on.
_REKEY_WARNING = (
    "This re-extracts (the decompiler runs): evidence refs may be re-keyed, so annotations may "
    "lose their anchor. Back up the atlas first; after the rescan, list_overlays flags any "
    "annotation whose anchor moved. To rescan yourself later, add --no-rescan."
)
_DIFF_SKEW = (
    "the two runs were produced by different tmap/Ghidra versions (or a version was not "
    "recorded), so every delta would be version_skew undetermined. Re-scan both with the same "
    "toolchain, or pass --force to diff anyway (the result stays honestly degraded)."
)


def _legacy_diff_refusal(ctx: click.Context, legacy: tuple[str, ...]) -> click.UsageError:
    """The refusal for the positional form ``tmap diff X Y``.

    Two values and no role option given: the command that replaces it, ready to copy, carrying
    every other option of this invocation. Anything else cannot be read as the two roles without a
    guess, so it gets the usage line."""
    if len(legacy) != 2 or ctx.params.get("before") or ctx.params.get("after"):
        return click.UsageError(_DIFF_USAGE, ctx=ctx)
    words = ["tmap", "diff", "--before", legacy[0], "--after", legacy[1]]
    for param in ctx.command.params:
        if not isinstance(param, click.Option) or param.name in ("before", "after"):
            continue
        value = ctx.params.get(param.name or "")
        flag = next(o for o in param.opts if o.startswith("--"))
        if param.is_flag:
            if value:
                words.append(flag)
        elif value is not None:
            words += [flag, str(value)]
    command = " ".join(shlex.quote(w) for w in words)
    return click.UsageError(f"tmap diff now takes the two runs as roles: `{command}`", ctx=ctx)


def _driver_refusal(exc: TreasureMapError) -> click.ClickException:
    """A driver error as the CLI states it; a ConfigError may name the sides A and B, so it says
    which option each one is."""
    roles = f" {_DIFF_ROLES}" if isinstance(exc, ConfigError) else ""
    return click.ClickException(f"{type(exc).__name__}: {exc}{roles}")


@dataclass(frozen=True)
class _DiffRescan:
    """One run the diff rescans first, and what to tell the user about it before it starts."""

    role: str
    run: RunRow
    axis: str
    why: str
    rebuilds: bool  # the decompiler runs: a re-extraction, a whole scan, or a missing extraction
    other_diffs: int


def _diff_rescan_plan(
    *,
    before: str,
    after: str,
    binary_name: str | None,
    no_rescan: bool,
    allow_reverse: bool,
    resolved_atlas: Path,
    workspace_dir: Path,
    cfg: Config,
) -> list[_DiffRescan]:
    """Every refusal a diff can give before it starts, and the runs it has to rescan first.

    Both runs are checked to the end before anything runs: a run that cannot be diffed must not be
    found after the other one has spent a rescan. Only a run PROVEN out of date is rescanned; one
    whose currency cannot be confirmed either way is diffed as it is, with a warning — so diffing
    the same pair twice never rescans anything the second time.

    Raises ``click.ClickException`` on a refusal."""
    from treasure_map.lib.analyze.ghidra_runner import current_pass_version
    from treasure_map.lib.atlas.connection import open_atlas
    from treasure_map.lib.binary_id import resolve_binary_in_db
    from treasure_map.lib.diff.alignment import _resolve_run, make_diff_id
    from treasure_map.lib.diff.driver import _analysis_build_hash, _concrete_hash, _selector_error
    from treasure_map.lib.query.diff_align import pair_diffs
    from treasure_map.lib.query.runs import Staleness, _remedy_for, run_staleness

    build = current_pass_version()
    commit = installed_commit()
    current = rescan_version.current_code_stamp(cfg)
    tools = _scan_tools(cfg)
    roles = (("before", "A", before), ("after", "B", after))
    warnings: list[str] = []
    stale: list[tuple[str, RunRow, Staleness]] = []
    # Not opened read-only: an atlas no newer tmap has opened yet lacks columns the run reader
    # selects, and opening it is what adds them.
    conn = open_atlas(resolved_atlas)
    try:
        try:
            runs = {role: _resolve_run(conn, rid, role) for role, _side, rid in roles}
        except ConfigError as exc:
            raise click.ClickException(f"{type(exc).__name__}: {exc}") from exc

        # The roles first: a pair asked for the other way round from the diffs already recorded is
        # most often two swapped options, and every check below would be spent on the wrong one.
        if before != after and not allow_reverse:
            n, example = pair_diffs(conn, after, before)
            if n:
                raise click.ClickException(
                    f"{n} diffs already exist with these runs the other way round (e.g. "
                    f"`{example}`): --before and --after may be swapped. To run in this direction "
                    "anyway, add --allow-reverse."
                )

        # Resolved here as well as in the driver, so a mistyped name is refused before it has cost
        # a rescan; the short name is what this command's own diff id is made from.
        this_diff: str | None = None
        # The binaries whose exports this diff reads, per role (None: every binary of the run).
        export_shas: dict[str, set[str] | None] = {role: None for role, _s, _r in roles}
        if binary_name is not None:
            names: list[str] = []
            for role, _side, rid in roles:
                row, miss = resolve_binary_in_db(str(runs[role].analysis_db_path), binary_name)
                if row is None:
                    refusal = _selector_error(rid, binary_name, miss, runs[role])
                    unreadable = (
                        f" (its analysis.db could not be read: {miss.get('detail')})"
                        if miss and miss.get("reason") == "db_error"
                        else ""
                    )
                    raise click.ClickException(f"{type(refusal).__name__}: {refusal}{unreadable}")
                names.append(row.name)
                export_shas[role] = {row.sha256} if row.sha256 else set()
            this_diff = make_diff_id(before, after, names[0])

        for role, side, rid in roles:
            run = runs[role]
            label = f"run '{rid}' (--{role})"
            # ★ Before the staleness check, which cannot see this state: a scan that started
            # clears the hunt stamp, so the run reads as unconfirmable rather than out of date while
            # its old candidates may still be in the table. It is refused, not rescanned — the
            # scan that has not finished may be running right now in another terminal (its
            # workspace lock would refuse a rescan, but this reads the atlas, not the workspace).
            if run.scan_status != "complete":
                raise click.ClickException(
                    f"{label}: its last scan did not finish (scan_status={run.scan_status}). Run "
                    f"`tmap rescan {rid}` to finish it; if another terminal is scanning it, wait "
                    "for that to end."
                )
            db_hash = _analysis_build_hash(run.analysis_db_path)
            if _concrete_hash(db_hash) and _concrete_hash(run.build_hash):
                if db_hash != run.build_hash:
                    raise click.ClickException(
                        f"ConfigError: run {side} '{rid}' was hunted from extraction "
                        f"{run.build_hash}, but its analysis.db now holds extraction {db_hash}: "
                        "the candidates the diff would read belong to the earlier extraction. "
                        f"Re-hunt run '{rid}' first. `tmap rescan --force {rid}` re-hunts it. "
                        f"{_DIFF_ROLES}"
                    )
            else:
                warnings.append(
                    f"{label}: its extraction hash ({run.build_hash}) and that of its analysis.db "
                    f"({db_hash}) cannot be compared, so whether its candidates come from the "
                    "extraction it holds now is not known."
                )
            st = run_staleness(run, build_hash=build, current=current, commit=commit)
            if not st.stale:
                # Its facts are current; the exports the diff reads may not be (an edited export
                # script, another BinExport build): those binaries are re-scanned first, after the
                # cost is said — the diff compares only exports made by this install's exporter.
                stale_export = (
                    _export_reason(run, tools.export_hash, export_shas[role])
                    if tools.export_hash is not None
                    else None
                )
                if stale_export is not None:
                    st = Staleness(True, "export", stale_export, _remedy_for(run))
                else:
                    if st.remedy:  # named exactly when the run could not be confirmed current
                        warnings.append(
                            f"{label}: {st.detail} Not rescanned: it is not shown to be out of "
                            "date."
                        )
                    continue
            if no_rescan:
                raise click.ClickException(
                    f"ConfigError: run {side} '{rid}' is out of date ({st.axis}): {st.detail} "
                    f"{st.remedy} {_DIFF_ROLES}"
                )
            if not run.firmware_path:
                raise click.ClickException(
                    f"{label} is out of date ({st.axis}) and cannot be rescanned: "
                    f"{_remedy_for(run)}"
                )
            if not Path(run.firmware_path).is_dir():
                # Not _remedy_for: it reads only whether a root was recorded, and would offer a
                # rescan of a directory that is not there.
                ws_name = Path(str(run.analysis_db_path)).parent.name
                raise click.ClickException(
                    f"run '{rid}' (--{role}): its firmware root `{run.firmware_path}` no longer "
                    "exists, so it cannot be rescanned. Put the firmware back there and run "
                    f"`tmap rescan {rid}`, or rescan from a new location: "
                    f"`tmap scan <firmware-root> -w {shlex.quote(ws_name)} --run-id {rid}`."
                )
            # Refuses a workspace a rescan would re-resolve somewhere else.
            _recorded_workspace_name(run, workspace_dir=workspace_dir)
            if all(r.run_id != rid for _role, r, _st in stale):
                stale.append((role, run, st))

        live = _live_instance_counts(conn)
        plan: list[_DiffRescan] = []
        for role, run, st in stale:
            reason = (
                ("export", st.detail)
                if st.axis == "export"
                else _rescan_reason(
                    run,
                    current_build=build,
                    current=current,
                    live_instances=live.get(run.run_id, 0),
                    tools=tools,
                )
            )
            # The looser rescan rule never confirms a proven-stale run current; were it to, the
            # proof itself is what is reported.
            axis, why = reason or (st.axis or "hunt", st.detail)
            rebuilds = axis in ("incomplete", "extraction", "toolchain", "export")
            if not rebuilds:
                try:
                    rebuilds = _no_stored_facts(Path(str(run.analysis_db_path))) is not None
                except sqlite3.DatabaseError as exc:
                    raise click.ClickException(
                        f"run '{run.run_id}' (--{role}): its recorded analysis.db is not a "
                        f"readable database ({exc}); a rescan leaves it untouched, so it cannot "
                        "be brought up to date here."
                    ) from exc
            involving = conn.execute(
                "SELECT diff_id, run_a_id, run_b_id FROM diff_meta "
                "WHERE run_a_id = ? OR run_b_id = ?",
                (run.run_id, run.run_id),
            ).fetchall()
            # This command's own diffs are re-run, so they are not among the ones left behind.
            own = [
                d
                for d, a, b in involving
                if a == before and b == after and (this_diff is None or d == this_diff)
            ]
            plan.append(_DiffRescan(role, run, axis, why, rebuilds, len(involving) - len(own)))
    finally:
        conn.close()

    for w in warnings:
        click.echo(f"warning: {w}", err=True)
    return plan


def _announce_diff_rescan(plan: list[_DiffRescan]) -> None:
    """What the rescan about to start is, for each run, in full: it can take a long time, and it
    can move what other diffs and stored judgements rest on."""
    unstamped = installed_commit() == UNKNOWN_VERSION
    for p in plan:
        r = p.run
        click.echo(
            f"\nrun '{r.run_id}' (--{p.role}) is out of date for the running tmap; rescanning it "
            "before the diff."
        )
        click.echo(f"  {_TIER_LABEL[p.axis]}: {_reason_human(p.axis, p.why, binaries=r.binaries)}")
        click.echo(f"  cost: {_TIER_COST[p.axis]}")
        click.echo(f"  {_tier_line(r, p.why, p.axis)}")
        if p.rebuilds:
            click.echo(f"  {_REKEY_WARNING}")
            click.echo(
                f"  {p.other_diffs} other diffs involving this run will read as source_stale."
            )
        else:
            click.echo(
                f"  {p.other_diffs} other diffs involving this run will have their stored "
                "baseline read as stale (recomputed in memory on read); they become source_stale "
                "only if the hunt output actually changes."
            )
        if unstamped:
            click.echo(
                "  This install records no commit, so the rescan will write this run's "
                "hunt_commit as unknown."
            )


def _recheck_after_rescan(
    *, before: str, after: str, force: bool, resolved_atlas: Path, cfg: Config
) -> None:
    """The one look at the two runs after the rescan. A rescan where a run failed does not stop
    the diff (it names the run and exits RESCAN_PARTIAL_EXIT, which the caller lets through), so
    its outcome is read from the atlas, never assumed. Refuses rather than rescanning again."""
    from treasure_map.lib.atlas.connection import open_atlas
    from treasure_map.lib.diff.alignment import _resolve_run, _version_skew
    from treasure_map.lib.diff.driver import check_run_pair_currency

    again = "Not rescanning again; see the rescan output above."
    conn = open_atlas(resolved_atlas)
    try:
        try:
            run_a = _resolve_run(conn, before, "before")
            run_b = _resolve_run(conn, after, "after")
        except ConfigError as exc:
            raise click.ClickException(f"{type(exc).__name__}: {exc}") from exc
    finally:
        conn.close()
    for role, run in (("before", run_a), ("after", run_b)):
        if run.scan_status != "complete":
            raise click.ClickException(
                f"run '{run.run_id}' (--{role}) is still out of date after the rescan: its last "
                f"scan did not finish (scan_status={run.scan_status}). {again}"
            )
    try:
        check_run_pair_currency(run_a, run_b, config=cfg)
    except ConfigError as exc:
        raise click.ClickException(
            f"still out of date after the rescan: {exc} {again} {_DIFF_ROLES}"
        ) from exc
    if _version_skew(run_a, run_b) and not force:
        raise click.ClickException(f"ConfigError: after the rescan, {_DIFF_SKEW}")


@click.command(
    "diff",
    cls=InterruptCommand,
    short_help="Compare two firmware runs (all changed binaries, or one with --binary)",
)
# Only so the positional form `tmap diff X Y` is refused with the command that replaces it, rather
# than with click's "unexpected extra argument".
@click.argument("legacy_runs", nargs=-1, metavar="", shell_complete=_complete_run_id)
@click.option(
    "--before",
    default=None,
    shell_complete=_complete_run_id,
    help="The run diffed FROM (side A): a run id (scan's --run-id), not a path. Required.",
)
@click.option(
    "--after",
    default=None,
    shell_complete=_complete_run_id,
    help="The run diffed TO (side B): a run id (scan's --run-id), not a path. Required.",
)
@click.option(
    "--binary",
    "binary_name",
    default=None,
    help="Diff only this ONE binary. Accepts a sha256 (a >=8-hex prefix works), a full path, or a "
    "short name; a short name that several binaries share is refused with the candidates listed, "
    "since there is no single binary to diff. Omitted (the default) diffs EVERY binary whose "
    "content changed between the two runs — the cross-binary view is tmap diff's unique value; a "
    "single binary you can already do in Ghidra.",
)
@click.option(
    "--force",
    is_flag=True,
    default=False,
    help="Run even when the two runs used different tmap/Ghidra versions -- every delta will then "
    "be version_skew undetermined (the result stays honestly degraded).",
)
@click.option(
    "--force-retry",
    is_flag=True,
    default=False,
    help="In a full diff, also re-attempt binaries that hit the retry cap (suspected hard "
    "boundaries), which are skipped by default. Use after fixing a toolchain issue.",
)
@click.option(
    "--assume-current",
    is_flag=True,
    default=False,
    help="In a full diff, keep a recorded diff whose binary content is unchanged even when what "
    "it was computed from has changed since (the binary's extraction, the hunt output it read, "
    "the diff code). The read tools still report such a diff as source_stale. Does not override "
    "the refusal to diff a run that is out of date.",
)
@click.option(
    "--no-rescan",
    is_flag=True,
    default=False,
    help="Do not rescan a run proven out of date first; refuse to diff it instead.",
)
@click.option(
    "--allow-reverse",
    is_flag=True,
    default=False,
    help="Diff in this direction even though diffs of the two runs exist the other way round "
    "(refused by default, as the sign of swapped --before / --after).",
)
@click.option(
    "--config",
    "-c",
    type=click.Path(exists=True, path_type=Path),
    default=None,
    help="Path to config.yaml (overrides ~/.treasure-map/config.yaml).",
)
@click.option(
    "--atlas",
    "atlas_path",
    type=click.Path(path_type=Path),
    default=None,
    help="Atlas DB path (defaults to the configured atlas.db_path).",
)
@click.pass_context
def hunt_diff(
    ctx: click.Context,
    legacy_runs: tuple[str, ...],
    before: str | None,
    after: str | None,
    binary_name: str | None,
    force: bool,
    force_retry: bool,
    assume_current: bool,
    no_rescan: bool,
    allow_reverse: bool,
    config: Path | None,
    atlas_path: Path | None,
) -> None:
    """Diff two scanned firmware runs, in a single command.

    --before / --after are run ids (a run id is scan's --run-id, default = the -w workspace name),
    NOT paths; tab-completion lists this atlas's runs. By default diffs every binary that changed
    between the two runs (in parallel, with progress); ``--binary NAME`` focuses one. Drives the
    external aligner end-to-end (BinExport -> BinDiff, you never touch an intermediate file), then
    writes alignment facts and tri-state dimension deltas to the atlas. A delta is a PROJECTION of
    existing annotations, never a change/defect verdict -- read it with the get_diff_* MCP tools
    (list_diffs to browse, then get_diff_patch_view; get_diff_deltas for string-keyed edges) and
    judge it yourself.

    A run proven out of date for the running tmap is rescanned first (`tmap rescan`), with what
    that costs said before it starts; --no-rescan refuses instead. A run that cannot be confirmed
    either way is diffed as it is, with a warning.
    """
    from treasure_map.lib.atlas.connection import open_atlas
    from treasure_map.lib.config.config import load_config
    from treasure_map.lib.diff.driver import run_full_diff, run_version_diff
    from treasure_map.lib.query.diff_align import list_diffs

    # Refused before anything is opened: nothing has been read, so nothing can have been written.
    if legacy_runs:
        raise _legacy_diff_refusal(ctx, legacy_runs)
    if not before or not after:
        raise click.UsageError("both --before and --after are required.", ctx=ctx)

    cfg = load_config(config)
    resolved_atlas = atlas_path if atlas_path is not None else cfg.atlas.db_path

    plan = _diff_rescan_plan(
        before=before,
        after=after,
        binary_name=binary_name,
        no_rescan=no_rescan,
        allow_reverse=allow_reverse,
        resolved_atlas=Path(resolved_atlas),
        workspace_dir=cfg.workspace_dir,
        cfg=cfg,
    )
    if plan:
        _announce_diff_rescan(plan)
        run_ids = tuple(p.run.run_id for p in plan)
        try:
            ctx.invoke(
                rescan,
                run_ids=run_ids,
                force=False,
                dry_run=False,
                config=config,
                atlas_path=atlas_path,
            )
        except SystemExit as exc:
            # The decompile stage turns an interrupt into 128 + its signal. A rescan where some
            # runs failed is not a reason to stop here: the recheck below names whatever is still
            # stale. Any other exit is not ours.
            if is_interrupt_exit(exc.code):
                _rescan_interrupted(ctx, run_ids)
            elif exc.code != RESCAN_PARTIAL_EXIT:
                raise
        except (KeyboardInterrupt, click.exceptions.Abort):
            # The hunt stage lets the interrupt itself through.
            _rescan_interrupted(ctx, run_ids)
        _recheck_after_rescan(
            before=before, after=after, force=force, resolved_atlas=Path(resolved_atlas), cfg=cfg
        )

    def _on_start(n: int) -> None:
        # The full sweep is the normal usage, so it runs unconfirmed. Announce the size + the escape
        # hatch (one binary) once, then stream per-binary progress. Ctrl-C stops it cleanly.
        click.echo(f"Diffing {n} changed binaries.")
        click.echo("Use --binary <name> to diff just one.")

    def _on_outcome(i: int, total: int, outcome: Any) -> None:
        if outcome.error is not None:
            click.echo(f"  [{i}/{total}] {outcome.binary}: FAILED — {outcome.error}")
        else:
            did = outcome.summary.diff_id
            states = _safe_function_states(atlas, did)
            strings_line = "strings " + _string_line(_safe_string_delta(atlas, did))
            click.echo(
                f"  [{i}/{total}] {outcome.binary}: {_function_line(states)}; {strings_line}"
            )

    atlas = open_atlas(Path(resolved_atlas))
    states: dict[str, Any] | None = None
    strings: dict[str, Any] | None = None
    coverage: dict[str, Any] | None = None
    try:
        if binary_name is not None:
            single = run_version_diff(atlas, before, after, binary_name, config=cfg, force=force)
            states = _safe_function_states(atlas, single.diff_id)
            strings = _safe_string_delta(atlas, single.diff_id)
            full = None
        else:
            single = None
            full = run_full_diff(
                atlas,
                before,
                after,
                config=cfg,
                force=force,
                force_retry=force_retry,
                assume_current=assume_current,
                on_start=_on_start,
                on_outcome=_on_outcome,
            )
            coverage = list_diffs(atlas, before, after).get("coverage")
    except TreasureMapError as exc:
        raise _driver_refusal(exc) from exc
    finally:
        atlas.close()

    if single is not None:
        _echo_single_diff(single, resolved_atlas, states, strings)
    else:
        _echo_full_diff(full, resolved_atlas, coverage, after)
        if full is not None and full.cancelled:
            # The completed binaries are kept, but the run did not finish: not a 0.
            ctx.exit(interrupt_exit_code())


# `tmap rescan` finished, but some selected runs failed: distinct from 1 (an error before any work)
# and from the interrupt exits, so a caller can tell a partial refresh apart.
RESCAN_PARTIAL_EXIT = 3


def _rescan_interrupted(ctx: click.Context, run_ids: tuple[str, ...]) -> None:
    """Stop the command after an interrupted rescan, before the diff starts."""
    click.echo(
        f"\nRescan interrupted; the diff did not start. `tmap rescan {' '.join(run_ids)}` "
        "resumes it on its own.",
        err=True,
    )
    ctx.exit(interrupt_exit_code())


@click.command(
    "hunt", short_help="Match call-chains against known sink patterns (scan's 2nd stage)"
)
@click.argument("db", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option("--run-id", required=True, help="Neutral per-run id (the device_spread unit).")
@click.option(
    "--config",
    "-c",
    type=click.Path(exists=True, path_type=Path),
    default=None,
    help="Path to config.yaml (overrides ~/.treasure-map/config.yaml).",
)
@click.option(
    "--rehunt",
    is_flag=True,
    default=False,
    help="Hunt again even when this run's stored candidates were already produced by this hunt "
    "code from this analysis.db. The skip exists because that pair reproduces the same result; "
    "use this to re-run it anyway (e.g. to check that it still does).",
)
@click.option(
    "--atlas",
    "atlas_path",
    type=click.Path(path_type=Path),
    default=None,
    help="Atlas DB path (defaults to the configured atlas.db_path).",
)
def hunt_pattern(
    db: Path,
    run_id: str,
    rehunt: bool,
    config: Path | None,
    atlas_path: Path | None,
) -> None:
    """Scan one analysis.db for call-sequence shape candidates and write atlas instances.

    Runs locally, with no model and no API key. Every instance it writes is a lead to verify, not
    a confirmed result.

    It reads the analysis.db as the last `tmap scan` or `tmap analyze` left it and rebuilds
    nothing in it, cross-binary call edges included; after upgrading tmap, `tmap rescan`
    refreshes a scanned firmware end to end.
    """
    import contextlib

    from treasure_map.lib.config.config import load_config
    from treasure_map.lib.errors import WorkspaceError
    from treasure_map.lib.hunt import run_analyzer
    from treasure_map.lib.last_run import write_last_run
    from treasure_map.lib.workspace.workspace import Workspace, workspace_of

    cfg = load_config(config)
    resolved_atlas = atlas_path if atlas_path is not None else cfg.atlas.db_path
    # The hunt reads analysis.db, so when that database is a workspace's it holds the workspace
    # lock for the whole hunt, as `tmap scan` does: a scan of the same workspace re-extracting the
    # database mid-hunt would hand the hunt part of each extraction.
    ws_dir = workspace_of(db, cfg.workspace_dir)
    try:
        with contextlib.ExitStack() as held:
            if ws_dir is not None:
                try:
                    held.enter_context(Workspace(ws_dir))
                except WorkspaceError as exc:
                    raise click.ClickException(str(exc)) from exc
            stats = run_analyzer(db, resolved_atlas, source_run_id=run_id, rehunt=rehunt)
    except KeyboardInterrupt:
        click.echo(
            "\nAborted — the hunt's write was rolled back (stored candidates unchanged); the run "
            "reads in_progress until a hunt finishes.",
            err=True,
        )
        raise SystemExit(interrupt_exit_code()) from None
    # Record this as the last run so `tmap mcp` can serve it without explicit paths.
    write_last_run(db, resolved_atlas, run_id)

    click.echo(f"Atlas: {resolved_atlas}")
    if stats.skipped:
        # Reported before the counts, which are all zero on a skip and would otherwise read as a
        # hunt that ran and found nothing.
        click.echo(f"  Hunt SKIPPED      : {stats.hunt_currency}")
        click.echo("                      stored candidates kept; --rehunt runs it anyway")
        return
    click.echo(f"  Functions scanned : {stats.scanned}")
    click.echo(f"  Shape candidates  : {stats.matches}")
    click.echo(f"  Instances written : {stats.instances_written}")
    click.echo(
        "  By reachability   : "
        f"confirmed={stats.by_status.get('confirmed', 0)}, "
        f"unknown={stats.by_status.get('unknown', 0)}"
    )
    if stats.data_gap_skipped:
        # Honesty flag: the candidate set is incomplete — these matches had no decompilable body.
        click.echo(
            f"  Data-gap skipped  : {stats.data_gap_skipped} "
            "(shape matches with no decompilable body — candidate set is INCOMPLETE)"
        )
    _name_unfinished_decompiles(db, resolved_atlas, run_id, "  ")
    if stats.callee_parse_failed:
        # The other data gap, one stage earlier: the function was admitted for scanning and its
        # stored callee list would not parse, so no detector ever saw it.
        click.echo(
            f"  Callee-parse failed : {stats.callee_parse_failed} function(s) whose stored callees "
            "could not be parsed — NOT scanned, candidate set incomplete"
        )
    if stats.fmt_wrapper_unknown_source_demoted:
        # Not a recall flag: these candidates are IN the set, just ranked below a controllable
        # source. Shown so the reader knows how much of the fmt axis rests on an unknown.
        click.echo(
            f"  fmt-wrapper demote: {stats.fmt_wrapper_unknown_source_demoted} "
            "(fmt wrapper candidates KEPT but ranked low — forwarded source unknown)"
        )
    if stats.nvram_flows_written:
        click.echo(f"  nvram key-flow    : {stats.nvram_flows_written} ops flattened")
    if stats.nvram_wrapper_edges:
        click.echo(
            f"  nvram wrapper edge: {stats.nvram_wrapper_edges} indirect key edges (via wrappers)"
        )
    if stats.nvram_defaults_written:
        click.echo(
            f"  router_defaults   : {stats.nvram_defaults_written} web-settable default keys"
        )
    if stats.web_form_fields_written:
        click.echo(
            f"  web form fields   : {stats.web_form_fields_written} editable front-end fields"
        )
    click.echo(
        "Note: every instance is a candidate/lead, not a confirmed result. With one firmware "
        "device_spread stays ~1 — cross-device spread needs more devices (future)."
    )


_DEFAULT_TOP = 20


def _effective_top(top_n: int | None, *, show_all: bool, sink: str | None) -> int | None:
    """Resolve the row cap. --all (or --sink, which surfaces one sink in full) lifts the cap;
    an explicit --top wins; otherwise the default 20 keeps the list scannable."""
    if show_all:
        return None
    if top_n is not None:
        return top_n
    if sink is not None:
        return None
    return _DEFAULT_TOP


def _parse_dim_filters(specs: tuple[str, ...]) -> list[tuple[str, str]]:
    """Parse repeated --filter ``dim=value`` options into (dim, value) pairs. A fragment that is not
    dim=value is refused: dropping it ran the command unfiltered and said nothing."""
    from treasure_map.lib.query import malformed_filter_refusal

    bad = malformed_filter_refusal(list(specs))
    if bad is not None:
        raise click.UsageError(bad)
    out: list[tuple[str, str]] = []
    for spec in specs:
        d, sep, v = spec.partition("=")
        if sep and d.strip() and v.strip():
            out.append((d.strip(), v.strip()))
    return out


def _lens_label(
    base: str,
    *,
    view: str | None,
    sort_by: str | None,
    dim_filters: list[tuple[str, str]],
    impact_order: str | None,
) -> str:
    """The current-lens label: the base default plus any active view / spine / filter / order so a
    reader always sees exactly which lens produced this ordering."""
    parts: list[str] = []
    if view:
        parts.append(f"view={view}")
    if sort_by:
        parts.append(f"spine={sort_by}")
    if dim_filters:
        parts.append("filter=" + ",".join(f"{d}={v}" for d, v in dim_filters))
    if impact_order:
        parts.append(f"impact-order={impact_order}")
    return base if not parts else f"{base}  [{' ; '.join(parts)}]"


# Display a dimension's value compactly: the concrete reading, or a bare '?' when unknown so a
# not-established layer never reads as a value. Shared by the list row and the JSON row.
def _dv(c: TriageCandidate, name: str, *, unknown_as: str = "?") -> str:
    d = c.dim(name)
    return unknown_as if d.state == "unknown" else d.value


class _OnlyRefused(click.ClickException):
    """An ``--only`` prune refused on a non-reducible dimension. Exits 2 (not the generic 1) so
    automation / an agent can distinguish a refusal from success (0) and other failures (1)."""

    exit_code = 2


def _render_triage(
    candidates: list[TriageCandidate],
    *,
    run_label: str,
    lens_label: str,
    caveats: tuple[str, ...],
    top_n: int | None,
    status: str | None,
    sink: str | None,
    as_json: bool,
    corpus_size: int | None = None,
    filter_note: str | None = None,
) -> None:
    """Render the candidate map under the current lens. Shared by `tmap triage` and `tmap scan`.

    ``corpus_size`` is the full corpus count (the invariant total); when an ``--only`` sweep has
    reduced the displayed view below it, the header shows ``corpus N · sweep shows M``. Absent (or
    equal to the shown count), the header reads ``N candidates`` as before. ``filter_note`` is the
    circle-and-weight ``--filter`` line (match count while the corpus stays whole).

    candidates arrives already projected into the active lens (apply_view sorted+filtered it). The
    row number # is the position in THAT lens order, so #N is safe to pass to --explain (which
    resolves it under the same lens). There is no score column — each row shows its dimension
    layers' three-state. top_n is None for an untruncated (full) view."""
    import json

    from treasure_map.lib.query import impact_tier as _impact_tier
    from treasure_map.lib.query import shown_statuses as _shown_statuses
    from treasure_map.lib.query import sink_matches as _sink_matches

    tier_name = {3: "hi", 2: "med", 1: "lo", 0: "?"}

    counts = {"reachable": 0, "to-verify": 0}
    for c in candidates:
        counts[c.review_status] = counts.get(c.review_status, 0) + 1

    # Rank over the lens-ordered list, before the status/sink visibility fold + truncation.
    ranked = list(enumerate(candidates, 1))  # [(rank, candidate), ...]
    visible_statuses = _shown_statuses(status, sink=sink)
    visible = [
        (r, c)
        for r, c in ranked
        if c.review_status in visible_statuses and (sink is None or _sink_matches(c, sink))
    ][:top_n]

    if as_json:
        click.echo(
            json.dumps(
                [
                    {
                        "rank": r,
                        "function": c.function,
                        "sink_class": c.sink_class,
                        "sink_anchor": c.sink_anchor,
                        "nvram_source_key": c.nvram_source_key,
                        "anchor_facts": c.anchor_facts,
                        "dimensions": [
                            {
                                "name": d.name,
                                "state": d.state,
                                "value": d.value,
                                "source": d.source,
                                "note": d.note,
                            }
                            for d in c.dimensions
                        ],
                        "review_status": c.review_status,
                        "reachability_status": c.reachability_status,
                        "source_class": c.source_class,
                        "blocking_mechanism": c.blocking_mechanism,
                        "exposure_shape": c.exposure_shape,
                        "origin": c.origin,
                        "source_run_id": c.source_run_id,
                        "evidence_ref": c.evidence_ref,
                        "binary_path": c.binary_path,
                    }
                    for r, c in visible
                ],
                indent=2,
            )
        )
        return

    counts_str = f"{counts['reachable']} reachable, {counts['to-verify']} to-verify"
    if corpus_size is not None and corpus_size != len(candidates):
        # --only prune: the corpus stays whole, the sweep is a reduced VIEW (its own honest header,
        # never the "never reduce" footer's promise).
        click.echo(
            f"triage: {run_label}   (corpus {corpus_size} · sweep shows {len(candidates)} "
            f"(pruned view): {counts_str})"
        )
    else:
        click.echo(f"triage: {run_label}   ({len(candidates)} candidates: {counts_str})")
    click.echo(f"  lens: {lens_label}")
    if filter_note is not None:
        click.echo(f"  {filter_note}")
    if sink is not None:
        click.echo(f"  filter: sink = {sink}   ({len(visible)} shown, all statuses)")
    elif top_n is not None and len(candidates) > top_n:
        click.echo(f"  showing top {top_n} of {len(candidates)} — use --all or --sink to see more")
    click.echo(
        "  #   sink(impact)   ctrl        reach   filter  writer      function (evidence_ref)"
    )
    for r, c in visible:
        sink_tag = f"{c.sink_class}/{tier_name.get(_impact_tier(c.sink_class), '?')}"
        click.echo(
            f"  {r:<3} {sink_tag:<14} {_dv(c, 'controllability'):<11} "
            f"{_dv(c, 'reachability'):<7} {_dv(c, 'filtering'):<7} {_dv(c, 'writer'):<11} "
            f"{c.function or '?'} ({c.evidence_ref or '?'})"
        )
        # Where to open it: the binary's full path, read straight from the atlas so a candidate
        # stays locatable even if its analysis.db is gone.
        loc = f"        in: {c.binary_path or '?'}"
        if c.nvram_source_key:
            loc += f"   nvram_source_key={c.nvram_source_key}"
        # the orthogonal source=param signal (analyzer external_input) — surfaced here so the human
        # list carries it too, not only the MCP compact row / explain.
        if c.dim("source").value == "param":
            loc += "   source=param"
        click.echo(loc)
        for key in ("anchor_note", "extraction_note"):
            if key in c.anchor_facts:
                click.echo(f"        ! {c.anchor_facts[key]}")
    click.echo("\ncaveats (this map is honest but low-resolution — do not read it as complete):")
    for cav in caveats:
        click.echo(f"  - {cav}")
    click.echo(
        "\nNote: candidates are leads for manual review, arranged by the current lens (switch it "
        "with --sort-by / --view / --filter) — NOT confirmed results, and the list is re-ranked, "
        "never reduced."
    )


# Glyph = certainty bucket: ✓ proven (a positive proof) · ~ soft (likely / structural: a lead, NOT
# a proof) · ✗ excluded (ruled out) · ? unknown (not established). ``likely`` and ``structural`` map
# to the SAME ~ so a reader never mistakes an optimistic/structural lead for the ✓ of a proof.
_STATE_GLYPH = {"proven": "✓", "likely": "~", "structural": "~", "excluded": "✗", "unknown": "?"}


def _read_fact_lines(d: Dimension) -> list[str]:
    """One summary line per kind of read-time evidence row on layer ``d`` (form fields, network
    imports, launch strings, an analysis.db that could not be read); none for a layer without
    them. The rows themselves are in ``--json``."""
    rows = [r for r in d.evidence if isinstance(r, dict)]
    lines = []
    fields = [r["form_field"] for r in rows if isinstance(r.get("form_field"), dict)]
    if fields:
        found = sum(1 for f in fields if f.get("match") is True)
        lines.append(f"form fields: {found} true / {len(fields) - found} uncertain")
    for r in rows:
        if r.get("via") == "net_imports":
            names = ", ".join(str(s.get("name")) for s in r.get("symbols") or ())
            lines.append(f"network imports: {names}")
    launch = [r for r in rows if r.get("via") == "rc_launch_string"]
    if launch:
        parts = []
        for r in launch:
            s = f"{r.get('string')} @ {r.get('in_binary')}"
            funcs = [
                ref.get("ref_in_func") for ref in r.get("refs") or () if ref.get("ref_in_func")
            ]
            if funcs:
                s += f" (ref in {funcs[0]})"
            parts.append(s)
        lines.append("launch strings: " + ", ".join(parts))
    for r in rows:
        if r.get("via") == "analysis_facts":
            lines.append(f"analysis facts not read: {r.get('why')}")
    return lines


def _render_explain(ex: CandidateExplanation, *, as_json: bool) -> None:
    """Render one candidate's dimension layers, honest caveats, bounds, and verify checklist.

    Presents each layer's three-state (state / value / source / note) — no score. It does not
    declare the candidate real and prints no triggering input. Shared shape for human and --json."""
    import json

    c = ex.candidate
    if as_json:
        click.echo(
            json.dumps(
                {
                    "evidence_ref": c.evidence_ref,
                    "function": c.function,
                    "review_status": c.review_status,
                    "reachability_status": c.reachability_status,
                    "lens_label": ex.lens_label,
                    "caveats": list(ex.caveats),
                    "controllability": ex.controllability,
                    "sink_impact": ex.sink_impact,
                    # honest state:value siblings — a bare "free" alone loses the likely state
                    "controllability_labeled": ex.controllability_labeled,
                    "sink_impact_labeled": ex.sink_impact_labeled,
                    "dimensions": [
                        {
                            "name": d.name,
                            "state": d.state,
                            "value": d.value,
                            "source": d.source,
                            "note": d.note,
                            "evidence": list(d.evidence),
                        }
                        for d in ex.dimensions
                    ],
                    "structure": {
                        "source_class": c.source_class,
                        "source_kind": c.source_kind,
                        "source_names": (
                            list(ex.source_names) if ex.source_names is not None else None
                        ),
                        "sink_class": c.sink_class,
                        "sink_anchor": c.sink_anchor,
                        "nvram_source_key": c.nvram_source_key,
                        "anchor_facts": c.anchor_facts,
                        "call_sequence_shape": ex.call_sequence_shape,
                        "blocking_mechanism": c.blocking_mechanism,
                        "exposure_shape": c.exposure_shape,
                        "origin": c.origin,
                        "binary_path": c.binary_path,
                    },
                    "sink_arg_provenance_summary": list(ex.sink_arg_provenance_summary),
                    "copy_path_provenance_summary": list(ex.copy_path_provenance_summary),
                    "claims_does": list(ex.claims_does),
                    "claims_does_not": list(ex.claims_does_not),
                    "verify": list(ex.verify_steps),
                },
                indent=2,
            )
        )
        return

    click.echo(
        f"explain: {c.evidence_ref}   function {c.function or '?'}   "
        f"sink_class={c.sink_class} ({c.sink_anchor or '?'})"
    )
    click.echo(f"\nlens: {ex.lens_label}")
    click.echo("\ndimension layers (state / value / source):")
    for d in ex.dimensions:
        glyph = _STATE_GLYPH.get(d.state, "?")
        click.echo(f"  {glyph} {d.name:<18} = {d.value:<16} [{d.source}]")
        if d.note:
            click.echo(f"      {d.note}")
        for line in _read_fact_lines(d):
            click.echo(f"      {line}")

    click.echo("\nstructure:")
    click.echo(f"  source_class = {c.source_class}")
    click.echo(f"  source_kind  = {c.source_kind}")
    if ex.source_names is None:
        click.echo("  source_names = (not recorded)")
    else:
        names = ", ".join(f"{n.get('name')} ({n.get('strength')})" for n in ex.source_names)
        click.echo(f"  source_names = {names}")
    if c.nvram_source_key:
        click.echo(f"  nvram_key    = {c.nvram_source_key}")
    click.echo(f"  sink         = {c.sink_anchor or '?'} ({c.sink_class})")
    click.echo(f"  shape        = {ex.call_sequence_shape or '?'}")
    click.echo(f"  function     = {c.function or '?'}")
    click.echo(f"  binary       = {c.binary_path or '?'}   (open this in the decompiler)")
    if "anchor_note" in c.anchor_facts:
        label = "degraded" if c.anchor_facts.get("callsite_located") is False else "formal"
        click.echo(
            f"  anchor       = {label} ({c.anchor_facts.get('anchor_degraded')}): "
            f"{c.anchor_facts['anchor_note']}"
        )
    if c.anchor_facts.get("extraction_current") is False:
        click.echo(
            f"  extraction   = {c.anchor_facts.get('extraction_pass')}: "
            f"{c.anchor_facts['extraction_note']}"
        )

    click.echo("\nin-function dataflow & filter:")
    click.echo(f"  {_reachability_inline(c.reachability_status)}")
    click.echo(f"  filter: {c.blocking_mechanism or 'none identified'}")
    if c.exposure_shape:
        # A danger SHAPE (e.g. bare_sink), not a mitigation — shown on its own line so it is never
        # read as a filter that blocks the value.
        click.echo(f"  exposure shape: {c.exposure_shape} (danger form, not a mitigation)")

    if ex.sink_arg_provenance_summary:
        click.echo("\nsink-arg provenance (def-use; get_sink_provenance for full detail):")
        for sp in ex.sink_arg_provenance_summary:
            extra = ""
            if sp.get("nearest_dominating_writer"):
                extra = f"   nearest_dominating_writer={sp['nearest_dominating_writer']}"
            elif sp.get("writer_count") is not None:
                extra = f"   writers={sp['writer_count']}"
            mark = "" if sp.get("resolved") else "   [unresolved — a boundary, not 'safe']"
            click.echo(
                f"  [{sp.get('sink_idx')}] {sp.get('sink') or '?'}@{sp.get('sink_addr') or '?'} "
                f"kind={sp.get('kind')}{extra}{mark}"
            )

    if ex.copy_path_provenance_summary:
        click.echo(
            "\ncopy/path source provenance (this call's own records; get_sink_provenance for "
            "full detail):"
        )
        for cp in ex.copy_path_provenance_summary:
            mark = "" if cp.get("resolved") else "   [unresolved — a boundary, not 'safe']"
            click.echo(
                f"  [{cp.get('arg_record_idx')}] {cp.get('sink') or '?'}"
                f"@{cp.get('sink_addr') or '?'} arg{cp.get('arg_idx')} ({cp.get('arg_role')}) "
                f"kind={cp.get('kind')}{mark}"
            )

    click.echo("\ncaveats (honest but low-resolution — do not read the map as complete):")
    for cav in ex.caveats:
        click.echo(f"  - {cav}")

    click.echo("\nwhat this view does / does NOT claim:")
    for line in ex.claims_does:
        click.echo(f"  DOES: {line}")
    for line in ex.claims_does_not:
        click.echo(f"  DOES NOT: {line}")

    click.echo("\nverify (manual — anchors point back to the source function):")
    for i, step in enumerate(ex.verify_steps, 1):
        click.echo(f"  {i}. {step}")

    click.echo(
        "\nNote: this presents the candidate's dimension layers and where to verify it — it does "
        "NOT confirm a real issue and prints no triggering input."
    )


def _reachability_inline(status: str) -> str:
    if status == "confirmed":
        return (
            "a source->sink flow was seen within ONE function (L1 at most) — not caller-confirmed, "
            "not cross-function"
        )
    return "not shown reachable within the function (a lead to verify)"


def _run_lineage_line(
    r: RunRow, *, id_width: int = 0, status_width: int = 0, bins_width: int = 0
) -> str:
    """One human line: id + status + scan date + counts.

    Provenance — the build hash, the hunt stamp, the row count — is in ``--json``. It is what a
    machine compares; a person reading a list of runs is answering a different question (what is
    here, and is it current), and six lines of hashes answer it worse than the grouping does.

    The three width arguments pad the ragged columns so a list of runs reads down as well as
    across; a single non-``complete`` status is enough to knock every column after it out of line.
    All default to 0, which is the unpadded single-line form.

    A run with no lineage row (a pre-existing scan) is shown but flagged — never hidden."""
    if not r.resolved:
        return (
            f"{r.run_id:<{id_width}}   [no lineage row — pre-existing scan; re-scan to record it]"
        )
    parts = [f"{r.run_id:<{id_width}}", f"{r.scan_status or 'unknown':<{status_width}}"]
    if r.scanned_at:
        parts.append(f"scanned {str(r.scanned_at).split(' ')[0]}")
    if r.binaries is not None or r.functions is not None:
        parts.append(f"{r.binaries or 0:>{bins_width}} bins / {r.functions or 0} fns")
    return "   ".join(parts)


def _line_widths(run_rows: list[RunRow]) -> tuple[int, int, int]:
    """The id, status and binary-count column widths for a listing, measured over EVERY run it
    will show — so the tiers line up with each other, not only within themselves."""
    ids = max((len(r.run_id) for r in run_rows), default=0)
    status = max((len(r.scan_status or "unknown") for r in run_rows if r.resolved), default=0)
    bins = max((len(str(r.binaries or 0)) for r in run_rows if r.resolved), default=0)
    return ids, status, bins


def _run_provenance_line(r: RunRow) -> str:
    """The lineage line WITH provenance: build hash + hunt stamp + row count.

    ★ Kept for the one-run banner at the top of a candidate view, which is a different surface
    answering a different question: it exists so a STALE scan cannot be read in silence, and that
    view has no ``--json`` to fall back on. The listing line drops these because the listing has
    somewhere else to put them; here there is nowhere else. Both parts distinguish "not recorded"
    from a value: ``hunt none`` is a run graded before the stamp existed and ``rows ?`` one graded
    before the count did, neither of which is a run that legitimately produced zero candidates."""
    if not r.resolved:
        return _run_lineage_line(r)
    parts = [r.run_id, r.scan_status or "unknown"]
    if r.scanned_at:
        parts.append(f"scanned {str(r.scanned_at).split(' ')[0]}")
    if r.build_hash:
        parts.append(f"build {r.build_hash}")
    if not r.hunt_commit:
        parts.append("hunt none")
    elif r.hunt_commit == UNKNOWN_VERSION:
        parts.append("hunt unknown")
    else:
        parts.append(f"hunt {r.hunt_commit[:12]}")
    parts.append(f"code {(r.hunt_code_version or 'none')[:12]}")
    parts.append(f"rows {r.hunt_instances if r.hunt_instances is not None else '?'}")
    if r.binaries is not None or r.functions is not None:
        parts.append(f"{r.binaries or 0} bins / {r.functions or 0} fns")
    return "   ".join(parts)


def _refuse_stale_triage_run(atlas_path: Path, run_id: str, *, cfg: Config) -> None:
    """Raise when ``run_id`` is a PROVEN stale scan (run_staleness), with its remedy. An unknown
    run, or one whose currency cannot be confirmed, is left to the listing."""
    from treasure_map.lib.analyze.ghidra_runner import current_pass_version
    from treasure_map.lib.atlas.connection import open_atlas
    from treasure_map.lib.query import get_run as run_get_run
    from treasure_map.lib.query.runs import run_staleness

    conn = open_atlas(atlas_path)
    try:
        run = run_get_run(conn, run_id)
    finally:
        conn.close()
    if run is None:
        return
    stale = run_staleness(
        run,
        build_hash=current_pass_version(),
        current=rescan_version.current_code_stamp(cfg),
        commit=installed_commit(),
    )
    if stale.stale:
        raise click.ClickException(
            f"run '{run_id}' is a STALE scan ({stale.axis}): {stale.detail.rstrip('.')}. "
            f"{stale.remedy}"
        )


def _echo_run_lineage(atlas_path: Path, selected_run: str) -> None:
    """Print the run's scan lineage at the top of a CLI view — the stale-scan guard.

    Print the run's lineage line so its build/date/status is in front of the reader (a stale scan
    is otherwise silent); a run id the atlas does not hold prints the run count + how to list them.
    Best-effort: any read failure is silent (a lineage banner never breaks the command)."""
    try:
        from treasure_map.lib.atlas.connection import open_atlas
        from treasure_map.lib.query import get_run as run_get_run
        from treasure_map.lib.query import list_runs as run_list_runs

        conn = open_atlas(atlas_path)
        try:
            r = run_get_run(conn, selected_run)
            if r is not None:
                click.echo(f"run: {_run_provenance_line(r)}")
                return
            n = len(run_list_runs(conn))
        finally:
            conn.close()
    except Exception:
        return
    click.echo(f"atlas: {n} run(s), none named {selected_run!r} — `tmap runs` to list them")


def _human_bytes(n: int | None) -> str:
    """A size like '3.2 GiB'; 'size unknown' when it could not be read."""
    if n is None:
        return "size unknown"
    size = float(n)
    for unit in ("B", "KiB", "MiB", "GiB"):
        if size < 1024:
            return f"{int(size)} {unit}" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024
    return f"{size:.1f} TiB"


def _diff_row_status(row: dict[str, Any]) -> str:
    """One diff row's status: failed / stale / unverified / current — the same split as the counts.
    A diff that did not run is failed; an unanswerable side is unverified, never rounded to current
    or stale (UNKNOWN is not 'no change')."""
    if not row["diff_ok"]:
        return "failed"
    if row["source_stale"] is True:
        return "stale"
    if row["source_stale"] is None:
        return "unverified"
    return "current"


_NO_REASON = "reason not recorded"


def _diff_row_reason(row: dict[str, Any], status: str) -> str:
    """Why one diff row has its status: the failure reason for a failed diff, the staleness reason
    otherwise. A row that recorded none says so — never a guessed reason."""
    key = "diff_status_reason" if status == "failed" else "source_stale_reason"
    return row.get(key) or _NO_REASON


def _reason_summary(rows: list[dict[str, Any]], status: str) -> str:
    """The reasons of the rows with one status, once each: ``(r)`` when they share one reason,
    ``(r1 20, r2 12)`` otherwise, most frequent first."""
    tally: dict[str, int] = {}
    for row in rows:
        if _diff_row_status(row) == status:
            reason = _diff_row_reason(row, status)
            tally[reason] = tally.get(reason, 0) + 1
    if len(tally) == 1:
        return f"({next(iter(tally))})"
    ordered = sorted(tally.items(), key=lambda kv: (-kv[1], kv[0]))
    return "(" + ", ".join(f"{reason} {n}" for reason, n in ordered) + ")"


def _render_diff_pairs(pairs: list[dict[str, Any]], *, show_all: bool) -> list[str]:
    """The diff listing: ONE line per run pair, its counts with the reasons behind every count that
    is not current written once on that line — a pair gone stale for one reason is one fact, and a
    line per binary repeating it hid the list. ``show_all`` (--diffs) adds a line per binary under
    each pair. Trailing lines point at `tmap diff` for stale pairs and at --diffs for the detail."""
    lines = [f"\ndiffs ({len(pairs)} pair(s)):"]
    pair_w = max((len(e["run_pair"]) for e in pairs), default=0)
    for entry in pairs:
        counts = entry["counts"]
        fields = []
        for key, label in (
            ("current", "current"),
            ("stale", "stale"),
            ("unverified", "unverified"),
            ("failed", "FAILED"),
        ):
            if not counts[key]:
                continue
            field = f"{label} {counts[key]}"
            if key != "current":
                field += " " + _reason_summary(entry["diffs"], key)
            fields.append(field)
        date = (entry["last_diffed_at"] or "")[:10] or "unknown"
        parts = [entry["run_pair"].ljust(pair_w), f"{counts['total']} diffs", *fields]
        lines.append("  " + "   ".join(parts) + f"   last diffed {date}")
        if not show_all:
            continue
        width = max((len(row.get("binary") or "?") for row in entry["diffs"]), default=0)
        for row in entry["diffs"]:
            binary = (row.get("binary") or "?").ljust(width)
            status = _diff_row_status(row)
            if status == "current":
                lines.append(f"    {binary}   current {row.get('matched_pairs') or 0} pairs")
            elif status == "failed":
                lines.append(f"    {binary}   FAILED   {_diff_row_reason(row, status)}")
            else:
                lines.append(f"    {binary}   {status}: {_diff_row_reason(row, status)}")
    if any(e["counts"]["stale"] for e in pairs):
        lines.append(
            "`tmap diff --before <run_a> --after <run_b>` recomputes a pair's stale diffs."
        )
    if not show_all and any(e["counts"]["total"] != e["counts"]["current"] for e in pairs):
        lines.append("`tmap runs --diffs` lists each binary.")
    return lines


def _workspace_report_lines(report: Any) -> list[str]:
    """The kept-files block for one deleted run (files are never removed by a delete)."""
    if report.path is None:
        return [f"  run '{report.run_id}' recorded no analysis.db"]
    if report.path.name == "analysis.db":
        return [f"  analysis.db kept: {report.path} (not in a tmap workspace)"]
    if report.also_recorded_by:
        recorded = "also recorded by run(s) in this atlas: " + ", ".join(report.also_recorded_by)
    else:
        recorded = "no other run in this atlas records it"
    return [
        f"  workspace kept: {report.path} ({_human_bytes(report.size_bytes)})",
        f"    {recorded}",
        "    other atlases may also record this workspace; delete it by hand once you are sure",
    ]


def _delete_preview_lines(plan: Any) -> list[str]:
    """What `tmap runs --delete` is about to remove, before it is confirmed."""
    lines = ["To delete (atlas records only; files are kept):"]
    if plan.runs:
        lines.append(f"  run(s): {', '.join(plan.runs)}")
    if plan.pairs:
        lines.append("  pair(s): " + ", ".join(f"{a}::{b}" for a, b in plan.pairs))
    if plan.diff_ids:
        by_pair: dict[str, int] = {}
        for diff_id in plan.diff_ids:
            parts = diff_id.split("::")
            key = "::".join(parts[:2]) if len(parts) >= 2 else diff_id
            by_pair[key] = by_pair.get(key, 0) + 1
        grouped = "; ".join(f"{k}: {v}" for k, v in sorted(by_pair.items()))
        lines.append(f"  diff rows: {len(plan.diff_ids)} ({grouped})")
    lines.append(
        f"  annotations kept: {plan.annotations_kept} (they re-attach if the same run id is "
        "scanned or the same pair is diffed again)"
    )
    for report in plan.workspaces:
        lines.extend(_workspace_report_lines(report))
    return lines


def _delete_runs(conn: Any, ids: list[str], *, cfg: Any, assume_yes: bool, as_json: bool) -> None:
    """Resolve, preview, confirm and apply `tmap runs --delete`. The plan's scan locks are always
    released, deletion applied or not."""
    import json

    from treasure_map.lib.errors import TreasureMapError
    from treasure_map.lib.run_delete import execute_delete, plan_delete
    from treasure_map.lib.setup.selector import can_use_tty

    if as_json and not assume_yes:
        raise click.ClickException("pass --yes to delete with --json")
    try:
        plan = plan_delete(conn, ids, workspace_dir=cfg.workspace_dir)
    except TreasureMapError as exc:
        raise click.ClickException(str(exc)) from exc
    try:
        if as_json:
            deleted = execute_delete(conn, plan)
            click.echo(
                json.dumps(
                    {
                        "runs": plan.runs,
                        "pairs": [f"{a}::{b}" for a, b in plan.pairs],
                        "diff_ids": plan.diff_ids,
                        "annotations_kept": plan.annotations_kept,
                        "workspaces": [
                            {
                                "run_id": w.run_id,
                                "path": str(w.path) if w.path is not None else None,
                                "size_bytes": w.size_bytes,
                                "also_recorded_by": w.also_recorded_by,
                            }
                            for w in plan.workspaces
                        ],
                        "deleted": deleted,
                    },
                    indent=2,
                    default=str,
                )
            )
            return
        for line in _delete_preview_lines(plan):
            click.echo(line)
        if not assume_yes:
            if not can_use_tty():
                raise click.ClickException("pass --yes to delete without a prompt")
            if not click.confirm("Proceed?", default=True):
                click.echo("Nothing changed.")
                return
        deleted = execute_delete(conn, plan)
        detail = ", ".join(
            f"{deleted[k]} {k}"
            for k in (
                "instances",
                "nvram_flow",
                "string_keyed_edges",
                "exec_edges",
                "detector_status",
                "capabilities",
                "nvram_defaults",
                "web_form_fields",
            )
            if deleted[k]
        )
        suffix = f" ({detail})" if detail else ""
        click.echo(f"deleted {deleted['runs']} run(s), {deleted['diffs']} diff(s){suffix}.")
    finally:
        plan.release()


@click.command("runs", short_help="List scans and diffs; delete them")
@click.option(
    "--config",
    "-c",
    type=click.Path(exists=True, path_type=Path),
    default=None,
    help="Path to config.yaml (overrides ~/.treasure-map/config.yaml).",
)
@click.option(
    "--atlas",
    "atlas_path",
    type=click.Path(path_type=Path),
    default=None,
    help="Atlas DB path (defaults to the configured atlas.db_path).",
)
@click.option("--json", "as_json", is_flag=True, default=False, help="Emit structured JSON.")
@click.option(
    "--delete",
    "delete",
    multiple=True,
    shell_complete=_complete_run_id,
    help="Delete atlas records for an id. Accepts a run id, run_a::run_b, or "
    "run_a::run_b::binary. Removes atlas records only; files are kept. Repeatable, and applied "
    "atomically. Does not stop a tmap diff of the same run that is running now — let it finish "
    "first.",
)
@click.option(
    "--yes",
    "-y",
    "assume_yes",
    is_flag=True,
    default=False,
    help="Delete without the confirmation prompt.",
)
@click.option(
    "--diffs",
    "show_diffs",
    is_flag=True,
    default=False,
    help="In the listing, show every binary of every diff pair under its pair's line.",
)
def runs(
    config: Path | None,
    atlas_path: Path | None,
    as_json: bool,
    delete: tuple[str, ...],
    assume_yes: bool,
    show_diffs: bool,
) -> None:
    """List every scan and every version diff in the atlas, and delete them.

    Each run shows its scan_status (in_progress / complete / partial / failed / unknown), build
    hash (the extraction pass_version — a differing build for the same firmware means a STALE
    scan), scan date, and binary/function counts. Diffs follow, grouped by run pair, with each
    pair's current / stale / unverified / failed counts. ``--delete`` removes a run, a run pair's
    diffs, or one binary diff from the atlas (records only — files are always kept). Use a run id
    here as ``--run`` for ``tmap triage`` or as run_id for the MCP fact tools."""
    import json
    from dataclasses import asdict

    from treasure_map.lib.analyze.ghidra_runner import current_pass_version
    from treasure_map.lib.atlas.connection import open_atlas
    from treasure_map.lib.config.config import load_config
    from treasure_map.lib.query import list_runs as run_list_runs
    from treasure_map.lib.query.diff_align import list_diff_pairs

    cfg = load_config(config)
    resolved_atlas = atlas_path if atlas_path is not None else cfg.atlas.db_path
    _require_atlas(resolved_atlas)
    conn = open_atlas(resolved_atlas)
    try:
        if delete:
            _delete_runs(conn, list(delete), cfg=cfg, assume_yes=assume_yes, as_json=as_json)
            return
        run_rows = run_list_runs(conn)
        live = _live_instance_counts(conn)
        # The human view prints no per-function counts; only --json carries them.
        pairs = list_diff_pairs(conn, function_counts=as_json)
    finally:
        conn.close()
    current_build = current_pass_version()
    tiers, current = _staleness_tiers(
        run_rows,
        current_build=current_build,
        current=rescan_version.current_code_stamp(cfg),
        live=live,
        tools=_scan_tools(cfg),
    )
    if as_json:
        # The same classification the human view groups on, per run, so a script does not have to
        # re-derive it (and cannot derive a different one).
        #
        # ★ Built from EVERY tier, by iterating them. Naming two of three here left the third
        # reporting `staleness: null` — which reads as "confirmed current", the one thing those
        # runs are not. A script cannot tell that apart from a run that really is up to date, and
        # the omission looks like nothing at all in the output.
        axis_reason: dict[str, tuple[str, str]] = {}
        for axis in _TIER_ORDER:
            axis_reason.update({r.run_id: (axis, why) for r, why in tiers[axis]})
        kept = _kept_earlier_by_run(run_rows, current_build=current_build)
        rows = []
        for r in run_rows:
            found = axis_reason.get(r.run_id)
            rows.append(
                {
                    **asdict(r),
                    "staleness": (
                        None if found is None else {"axis": found[0], "reason": found[1]}
                    ),
                    "kept_earlier": kept.get(r.run_id, []),
                }
            )
        # ``diffs`` is ALWAYS the full per-pair view (--diffs changes only the human listing); a
        # script reads every binary. The object shape holds even when there is nothing: a bare
        # ``[]`` of runs would have hidden the diffs entirely.
        click.echo(json.dumps({"runs": rows, "diffs": pairs}, indent=2, default=str))
        return
    if not run_rows and not pairs:
        click.echo("no runs in this atlas yet — run `tmap scan <firmware>` first.")
        return
    if run_rows:
        click.echo(f"{len(run_rows)} run(s) in {resolved_atlas}:")
        id_w, status_w, bins_w = _line_widths(run_rows)
        # Grouped by WHICH input has moved on, not merely by whether something has. The two groups
        # cost different amounts of time to bring forward, so a reader deciding what to do next
        # needs them apart; the same classifier answers `tmap rescan`, so they cannot disagree.
        for axis in _TIER_ORDER:
            tier = tiers[axis]
            if not tier:
                continue
            click.echo(f"\n{_TIER_LABEL[axis]} ({len(tier)}):")
            for r, _why in tier:
                line = _run_lineage_line(r, id_width=id_w, status_width=status_w, bins_width=bins_w)
                click.echo(f"  {line}")
            # The reason once per tier, not once per run. Six runs out of date for the same reason
            # is one fact about the install, and repeating it beside every line hid the list it
            # annotates. Several reasons -> several lines, each naming the runs it is about, so
            # grouping never merges two different situations into whichever sentence came first.
            for reason, ids in _reasons_grouped(tier, axis).items():
                named = "" if len(ids) == len(tier) else f": {', '.join(ids)}"
                click.echo(f"  → {reason}{named}")
        if current:
            click.echo(f"\nup to date ({len(current)}):")
            for r in current:
                line = _run_lineage_line(r, id_width=id_w, status_width=status_w, bins_width=bins_w)
                click.echo(f"  {line}")
        kept_lines = _kept_earlier_lines(run_rows, current_build=current_build)
        if kept_lines:
            click.echo("")
            for line in kept_lines:
                click.echo(line)
        # ★ EVERY tier, not the two that happen to be named. The closing line claims what `tmap
        # rescan` can do about what was just listed, so a tier left out of this check is a tier
        # whose runs are quietly assumed refreshable — and the tier most likely to hold
        # un-refreshable runs is the one for runs that never finished.
        stale_runs = [r for axis in _TIER_ORDER for r, _why in tiers[axis]]
        if any(not r.firmware_path or not Path(r.firmware_path).is_dir() for r in stale_runs):
            # Some of what is listed above cannot be refreshed at all — saying "rescan them"
            # without that would send the reader at a command that fails on a subset, with no hint.
            click.echo(
                "\n`tmap rescan` refreshes the runs that still have a firmware root; the others "
                "are readable via `tmap fact pseudocode <func> --analysis-db <path>`."
            )
        else:
            click.echo("\n`tmap rescan` refreshes them.")
    if pairs:
        for line in _render_diff_pairs(pairs, show_all=show_diffs):
            click.echo(line)
    click.echo("\n`tmap runs --delete <run | run_a::run_b | run_a::run_b::binary>` removes one.")


@click.command(
    "triage",
    cls=InterruptCommand,
    short_help="Rank & show candidates only (scan's 3rd stage)",
)
@click.argument("run_id", required=False, default=None, shell_complete=_complete_run_id)
@click.option(
    "--run",
    "run_opt",
    default=None,
    help="Restrict to one run id (overrides RUN_ID).",
    shell_complete=_complete_run_id,
)
@click.option(
    "--top",
    "top_n",
    type=click.IntRange(min=0),
    default=None,
    help="Show at most N candidates (default 20).",
)
@click.option(
    "--all", "show_all", is_flag=True, default=False, help="Show every candidate (no cap)."
)
@click.option(
    "--sink",
    default=None,
    help="Show only candidates for this sink — by callee (system/popen/execl/strcpy/…) or class "
    "(cmd/copy/format). Shows all statuses and is NOT capped, so a recalled-but-low-scored sink "
    "(e.g. system) is never hidden by the default top-N.",
)
@click.option(
    "--status",
    type=click.Choice(["to-verify", "reachable", "all"]),
    default=None,
    help="Show only this review status. Default shows to-verify + reachable.",
)
@click.option(
    "--sort-by",
    "sort_by",
    type=click.Choice(["impact", "controllability", "reachability", "sink_impact", "by-sink"]),
    default=None,
    help="Pivot axis (the spine). Default: impact. The demotion iron law rides under every spine, "
    "so a '?' is never buried by switching the lens.",
)
@click.option(
    "--view",
    "view",
    type=click.Choice(["default", "by-sink", "nvram-source", "reachable-first", "reachable-only"]),
    default=None,
    help="A preset lens for a hunting goal: default (balanced start) | by-sink (sweep one sink "
    "class, e.g. all system()) | nvram-source (hunt nvram-mediated bugs — the router-bug hotspot) "
    "| reachable-first (FLOATS candidates with a direct rootfs entry reference to the top — a "
    "MECHANISTIC reference, NOT call-graph reachability, an incomplete slice; corpus whole). "
    "reachable-only is a deprecated alias for reachable-first.",
)
@click.option(
    "--filter",
    "dim_filter_specs",
    multiple=True,
    help="Circle-and-weight a dimension: dim=value (controllability=free / sink_impact=cmd / "
    "source=nvram / reachability=entry:web / writer=located). Matches FLOAT to the first screen; "
    "the corpus is never reduced (every candidate stays listed). Repeatable (AND).",
)
@click.option(
    "--only",
    "only_specs",
    multiple=True,
    help="SWEEP mode — prune the view to dim=value (e.g. sink_class=cmd). Reduces the shown set, "
    "but the corpus total stays whole in the header. Accepted only on a ground-truth dimension "
    "(sink_class/sink_impact); refused on an optimistic one (controllability/source/...) — use "
    "--filter there. Repeatable; combinable with --filter (sweep, then float within it).",
)
@click.option(
    "--impact-order",
    "impact_order",
    default=None,
    help="Override the impact tiers, e.g. 'cmd=fmt_string,copy,log' (comma = descending tier, "
    "'=' co-ranks). Overridable judgment.",
)
@click.option("--json", "as_json", is_flag=True, default=False, help="Emit structured JSON.")
@click.option(
    "--explain",
    "explain_ref",
    default=None,
    help="Explain ONE candidate by its # (rank, under the current lens) or evidence_ref: the "
    "dimension layers, honest caveats, and a manual-verify checklist. Ignores --top/--status.",
)
@click.option(
    "--config",
    "-c",
    type=click.Path(exists=True, path_type=Path),
    default=None,
    help="Path to config.yaml (overrides ~/.treasure-map/config.yaml).",
)
@click.option(
    "--atlas",
    "atlas_path",
    type=click.Path(path_type=Path),
    default=None,
    help="Atlas DB path (defaults to the configured atlas.db_path).",
)
def triage(
    run_id: str | None,
    run_opt: str | None,
    top_n: int | None,
    show_all: bool,
    sink: str | None,
    status: str | None,
    sort_by: str | None,
    view: str | None,
    dim_filter_specs: tuple[str, ...],
    only_specs: tuple[str, ...],
    impact_order: str | None,
    as_json: bool,
    explain_ref: str | None,
    config: Path | None,
    atlas_path: Path | None,
) -> None:
    """Map atlas candidates across honest dimension layers, ordered by a switchable lens.

    Read-only: nothing is written back to the atlas and no field is altered. There is NO score —
    each row shows its dimension layers' three-state, ordered by the current lens (default: spine
    on sink-impact, band by impact x controllability, only PROVEN-safe sinks demoted; a '?' never
    sinks). Switch the lens with --sort-by / --view / --filter / --impact-order — the list is
    re-ranked, NEVER reduced. The # is the row's position under the current lens; --explain <#|ref>
    resolves it under the SAME lens. Each row carries its evidence_ref plus the binary path to open
    in the decompiler. The list caps at 20 by default; --all shows everything and --sink <x> shows
    every candidate for one sink (uncapped). Candidates are leads, NOT confirmed results.
    """
    from treasure_map.lib.atlas.connection import open_atlas
    from treasure_map.lib.config.config import load_config
    from treasure_map.lib.query import (
        DEFAULT_LENS_LABEL,
        PHASE1_CAVEATS,
        canonical_view,
        explain_candidate,
        filter_match_count,
        only_refusal,
        unknown_dimension_refusal,
    )
    from treasure_map.lib.query import apply_view as run_apply_view
    from treasure_map.lib.query import parse_impact_order as run_parse_impact_order
    from treasure_map.lib.query import triage as run_triage

    _echo_legal_notice(as_json=as_json)
    selected_run = run_opt if run_opt is not None else run_id
    cfg = load_config(config)
    resolved_atlas = atlas_path if atlas_path is not None else cfg.atlas.db_path
    _require_atlas(resolved_atlas)
    # ★ A run is REQUIRED: the whole-atlas triage materialised every run's
    # candidates. Name the scan; `tmap runs` lists them.
    if selected_run is None:
        from treasure_map.lib.atlas.connection import open_atlas
        from treasure_map.lib.query import list_runs as _list_runs

        conn = open_atlas(resolved_atlas)
        try:
            ids = [r.run_id for r in _list_runs(conn) if r.run_id]
        finally:
            conn.close()
        listed = ", ".join(ids) if ids else "none yet — run `tmap scan`"
        raise click.ClickException(
            "tmap triage needs a run: pass one as the argument or --run. "
            f"Runs in this atlas: {listed}"
        )
    # ★ The same gate MCP's list_candidates stands behind: a run PROVEN to have been graded by
    # different code than is running is refused here too. Serving it from the CLI while the MCP
    # refused it gave two answers to one question — and a script reading --json could not tell.
    _refuse_stale_triage_run(resolved_atlas, selected_run, cfg=cfg)
    # ★ A misspelled --run is a hard error naming the available runs, never an empty list at exit 0
    # (which reads as "this run has no candidates"). The stale check above leaves an unknown run
    # alone, so it is caught here against the same authority on which runs exist.
    from treasure_map.lib.query import list_runs as _list_runs_for_check

    conn = open_atlas(resolved_atlas)
    try:
        known_runs = [r.run_id for r in _list_runs_for_check(conn) if r.run_id]
    finally:
        conn.close()
    if selected_run not in known_runs:
        listed = ", ".join(known_runs) if known_runs else "none yet — run `tmap scan`"
        raise click.ClickException(
            f"no such run in this atlas: {selected_run}. Runs in this atlas: {listed}"
        )
    # ★ print the current run's scan lineage (build / date / status) at the top — a stale scan
    # is otherwise silent, and this is exactly where a reader forgets an old build was scanned.
    if not as_json:
        _echo_run_lineage(resolved_atlas, selected_run)

    dim_filters = _parse_dim_filters(dim_filter_specs)
    only_filters = _parse_dim_filters(only_specs)
    # An unrecognised dimension name matches everything, so it would come back looking like a
    # filter that matched the whole corpus. Refuse it here and name the ones that exist.
    bad_dim = unknown_dimension_refusal(dim_filters) or unknown_dimension_refusal(only_filters)
    if bad_dim is not None:
        raise click.ClickException(bad_dim)
    overrides = run_parse_impact_order(impact_order) if impact_order else None
    # A deprecated alias (reachable-only) resolves to its canonical name everywhere the lens is
    # named, so the header nudges the reader onto the current spelling instead of echoing the old.
    view = canonical_view(view)
    lens_label = _lens_label(
        DEFAULT_LENS_LABEL,
        view=view,
        sort_by=sort_by,
        dim_filters=dim_filters,
        impact_order=impact_order,
    )

    def _lensed(cands: list[TriageCandidate]) -> list[TriageCandidate]:
        """Project the full candidate list into the current lens (sort + --filter float + --only
        sweep). The SAME projection feeds the rendered list and the --explain N index, so #N is
        consistent."""
        return run_apply_view(
            cands,
            view=view,
            sort_by=sort_by,
            dim_filters=dim_filters,
            only_filters=only_filters,
            impact_overrides=overrides or None,
        )

    explanation: CandidateExplanation | None = None
    error: str | None = None
    refusal: str | None = None
    corpus_size = 0
    conn = open_atlas(resolved_atlas)
    try:
        if explain_ref is not None and not explain_ref.isdigit():
            explanation = explain_candidate(conn, explain_ref)
        else:
            full = run_triage(conn, run_id=selected_run)
            # --only prune is refused on a dimension that is not a proven ground truth on THIS
            # corpus (would silently hide unknown/null candidates) — same refusal for CLI and MCP.
            refusal = only_refusal(only_filters, full)
            if refusal is None:
                corpus_size = len(full)
                candidates = _lensed(full)
                if explain_ref is not None:  # --explain N: resolve N under the SAME lens order
                    n = int(explain_ref)
                    if 1 <= n <= len(candidates):
                        ref = candidates[n - 1].evidence_ref
                        explanation = explain_candidate(conn, ref) if ref else None
                    else:
                        run_hint = selected_run
                        error = (
                            f"rank {n} out of range; {len(candidates)} candidates — "
                            f"run `tmap triage {run_hint}` to list"
                        )
    finally:
        conn.close()

    if refusal is not None:
        # exit 2 (distinct from a generic error's 1) so automation/an agent can tell an --only
        # refusal apart from success (0) and from other failures (1).
        raise _OnlyRefused(refusal)
    if error is not None:
        raise click.ClickException(error)

    if explain_ref is not None:
        if explanation is None:
            run_hint = explain_ref.split("#", 1)[0] if "#" in explain_ref else "<run>"
            raise click.ClickException(
                f"no candidate with evidence_ref {explain_ref}; "
                f"run `tmap triage {run_hint}` to list refs"
            )
        _render_explain(explanation, as_json=as_json)
        return

    # --filter is a circle-and-weight lens, not a reducer: report how many candidates match (within
    # the sweep, if --only is also active) while the corpus total stays whole.
    filter_note = None
    if dim_filters:
        spec = ",".join(f"{d}={v}" for d, v in dim_filters)
        n_match = filter_match_count(candidates, dim_filters)
        if only_filters:
            filter_note = f"--filter {spec} → {n_match} floated within sweep"
        else:
            filter_note = (
                f"--filter {spec} → {n_match} match of {len(candidates)} "
                "(circle-and-weight lens: matches float to the top, corpus NOT reduced)"
            )

    _render_triage(
        candidates,
        run_label=selected_run,
        lens_label=lens_label,
        caveats=PHASE1_CAVEATS,
        top_n=_effective_top(top_n, show_all=show_all, sink=sink),
        status=status,
        sink=sink,
        as_json=as_json,
        corpus_size=corpus_size,
        filter_note=filter_note,
    )


@click.command("atlas-view", short_help="Query the atlas database")
@click.argument("view", type=click.Choice(["density", "ledger"]))
@click.option(
    "--config",
    "-c",
    type=click.Path(exists=True, path_type=Path),
    default=None,
    help="Path to config.yaml (overrides ~/.treasure-map/config.yaml).",
)
@click.option(
    "--atlas",
    "atlas_path",
    type=click.Path(path_type=Path),
    default=None,
    help="Atlas DB path (defaults to the configured atlas.db_path).",
)
def atlas_view(view: str, config: Path | None, atlas_path: Path | None) -> None:
    """Print a neutral atlas aggregation view. Every row is a lead/candidate, not a result."""
    from treasure_map.lib.atlas.connection import open_atlas
    from treasure_map.lib.config.config import load_config
    from treasure_map.lib.query import density, ledger

    cfg = load_config(config)
    resolved_atlas = atlas_path if atlas_path is not None else cfg.atlas.db_path
    _require_atlas(resolved_atlas)
    conn = open_atlas(resolved_atlas)
    try:
        if view == "density":
            drows = density(conn)
            click.echo(f"density (count per run / sink_class / fingerprint): {len(drows)}")
            for d in drows:
                click.echo(
                    f"  run={d.source_run_id} sink_class={d.sink_class} "
                    f"fp={d.structural_fingerprint} count={d.instance_count}"
                )
        else:  # ledger
            lrows = ledger(conn)
            click.echo(f"pattern ledger (device_spread vs pattern_breadth): {len(lrows)} patterns")
            for lr in lrows:
                click.echo(
                    f"  pattern {lr.pattern_id} sink_class={lr.sink_class} "
                    f"fp={lr.structural_fingerprint} "
                    f"device_spread={lr.device_spread} pattern_breadth={lr.pattern_breadth} "
                    f"algo={lr.fine_fp_algo_version}"
                )
    finally:
        conn.close()
    click.echo("Note: rows are leads/candidates, not findings; interpretation is out of scope.")


@click.command("scan", short_help="Scan firmware and record sink call-sites")
@click.argument("fs_root", type=click.Path(exists=True, file_okay=False, path_type=Path))
@click.option(
    "--workspace",
    "-w",
    type=str,
    default=None,
    help="Workspace NAME, managed under your base. Omitted: auto name. Same name -> same dir.",
    shell_complete=_complete_workspace,
)
@click.option(
    "--run-id",
    "run_id",
    default=None,
    help="Neutral per-run id written to the atlas. Defaults to the workspace name.",
)
@click.option(
    "--top",
    "top_n",
    type=click.IntRange(min=0),
    default=None,
    help="Show at most N candidates (default 20).",
)
@click.option(
    "--all", "show_all", is_flag=True, default=False, help="Show every candidate (no cap)."
)
@click.option(
    "--sink",
    default=None,
    help="Show only candidates for this sink — by callee (system/popen/…) or class (cmd/copy/"
    "format); uncapped, all statuses.",
)
@click.option(
    "--status",
    type=click.Choice(["to-verify", "reachable", "all"]),
    default=None,
    help="Show only this review status. Default shows to-verify + reachable.",
)
@click.option("--json", "as_json", is_flag=True, default=False, help="Emit triage list as JSON.")
@click.option(
    "--reanalyze",
    is_flag=False,
    flag_value="__all__",
    default=None,
    help="Force re-analysis, ignoring the Ghidra cache. Bare --reanalyze redoes ALL binaries. "
    "--reanalyze <name|path> scopes the run to ONLY that binary, ignoring every other binary's "
    "staleness — after editing the Ghidra extraction pass, '--reanalyze rc' re-runs just rc (the "
    "fast iteration path); a plain run with no flag re-runs every binary the edited pass "
    "invalidated (the full-update path).",
)
@click.option(
    "--rehunt",
    is_flag=True,
    default=False,
    help="Hunt again even when this run's stored candidates were already produced by this hunt "
    "code from this analysis.db. The skip exists because that pair reproduces the same result; "
    "use this to re-run it anyway (e.g. to check that it still does).",
)
@click.option(
    "--config",
    "-c",
    type=click.Path(exists=True, path_type=Path),
    default=None,
    help="Path to config.yaml (overrides ~/.treasure-map/config.yaml).",
)
@click.option(
    "--atlas",
    "atlas_path",
    type=click.Path(path_type=Path),
    default=None,
    help="Atlas DB path (defaults to the configured atlas.db_path).",
)
@click.option(
    "--force-retry",
    is_flag=True,
    default=False,
    help="Also re-attempt binaries that timed out at a budget this scan would repeat, which are "
    "skipped by default (a timeout is deterministic — the same budget reproduces it). Use after "
    "raising the timeout, or on a machine with more to spare.",
)
@click.option(
    "--yes",
    "-y",
    "assume_yes",
    is_flag=True,
    default=False,
    help="Overwrite an earlier scan of other firmware under the same run id or workspace without "
    "asking.",
)
def scan(
    fs_root: Path,
    workspace: str | None,
    run_id: str | None,
    top_n: int | None,
    show_all: bool,
    sink: str | None,
    status: str | None,
    as_json: bool,
    reanalyze: str | None,
    rehunt: bool,
    config: Path | None,
    atlas_path: Path | None,
    force_retry: bool,
    assume_yes: bool,
) -> None:
    """Run the whole main path on one extracted firmware: analyze -> hunt -> triage.

    Ends by printing the same ranked, evidence_ref-anchored triage list as `tmap triage`. The
    three sub-commands stay independent for re-running a single step; this is the one-shot path.
    Slow stage is analyze (one Ghidra JVM per binary) — progress is shown per stage.
    """

    # --json: stdout carries the JSON and nothing else. Every progress line of the two stages
    # (and of the helpers they call) goes to stderr instead, so the output parses.
    import contextlib
    import sys

    progress = contextlib.redirect_stdout(sys.stderr) if as_json else contextlib.nullcontext()
    # ``held`` keeps the workspace lock taken in stage 1 until both stages are done: the hunt reads
    # analysis.db, and a second scan of this workspace re-extracting it mid-hunt would hand the
    # hunt part of each extraction. Released before triage, which reads only the atlas.
    with progress, contextlib.ExitStack() as held:
        from treasure_map.cli.analyze_cli import _report_timeout_skips, report_extraction_state
        from treasure_map.lib.atlas.connection import open_atlas
        from treasure_map.lib.config.config import load_config
        from treasure_map.lib.errors import GhidraNotFoundError, TreasureMapError
        from treasure_map.lib.hunt import run_analyzer
        from treasure_map.lib.query import DEFAULT_LENS_LABEL, PHASE1_CAVEATS
        from treasure_map.lib.query import triage as run_triage
        from treasure_map.lib.workspace.resolver import resolve_workspace
        from treasure_map.lib.workspace.workspace import Workspace

        _echo_legal_notice(as_json=as_json)
        cfg = load_config(config)
        try:
            resolved = resolve_workspace(
                workspace, workspace_dir=cfg.workspace_dir, fs_root=fs_root
            )
        except TreasureMapError as exc:
            raise click.ClickException(str(exc)) from exc
        ws_path = resolved.path

        # ★ Store an ABSOLUTE firmware root so a later `tmap diff` can locate the binaries from ANY
        # cwd (binaries.path and firmware_path both derive from this one fs_root). The window is
        # tight and bounded on BOTH sides: resolve AFTER resolve_workspace (auto-naming without -w
        # uses the raw fs_root.name — resolving '.' first would rename the workspace and silently
        # re-scan from scratch) but BEFORE run_analyze (the traversal that writes binaries.path runs
        # there, well before firmware_path is recorded — resolving only near firmware_path would
        # leave binaries.path relative, exactly the half that blocks diff). One resolve here keeps
        # both paths consistent (mirrors analyzer's resolve of analysis_db_path).
        fs_root = fs_root.resolve()

        effective_run_id = run_id if run_id is not None else ws_path.name
        resolved_atlas = atlas_path if atlas_path is not None else cfg.atlas.db_path

        # Read-only overwrite check, before the atlas is opened for writing and before any Ghidra:
        # confirm when this run id already records OTHER firmware, or the workspace already
        # holds a scan of other firmware. A missing atlas is neither opened nor created — an
        # unreadable one just skips the run-id check. (A same-firmware re-scan and `tmap rescan`
        # match and pass.)
        import sqlite3

        from treasure_map.cli.analyze_cli import confirm_overwrite
        from treasure_map.lib.query.runs import run_recorded_elsewhere
        from treasure_map.lib.ro_db import ro_connect
        from treasure_map.lib.workspace.workspace import workspace_holds_other_firmware

        overwrite_hits: list[str] = []
        if resolved_atlas.exists():
            elsewhere = None
            try:
                _ro = ro_connect(resolved_atlas, row_factory=True)
                try:
                    elsewhere = run_recorded_elsewhere(
                        _ro, run_id=effective_run_id, fs_root=fs_root
                    )
                finally:
                    _ro.close()
            except sqlite3.Error:
                elsewhere = None
            if elsewhere is not None:
                overwrite_hits.append(
                    f"run '{effective_run_id}' was a scan of {elsewhere.firmware_path} "
                    "(same run id)"
                )
        other_fw = workspace_holds_other_firmware(ws_path / "analysis.db", fs_root)
        if other_fw:
            overwrite_hits.append(f"workspace {ws_path} holds a scan of {other_fw}")
        confirm_overwrite(overwrite_hits, assume_yes=assume_yes)

        def _progress(step: str, meta: dict[str, Any]) -> None:
            click.echo(f"  [{step}] {meta}")

        click.echo(
            f"note: re-running run-id '{effective_run_id}' refreshes its atlas entries "
            "(replace-by-run); keep one run-id per device+firmware version"
        )

        # rescan invokes scan with top_n=0 to refresh WITHOUT reading — the candidate list is a
        # separate act (`tmap triage <run>`), so a multi-run refresh is neither buried under six
        # triage tables nor contradicted by a "showing top 0 of N" summary (the renderer's header,
        # lens and caveats print regardless of the cap, so a 0 cap left an empty table under a line
        # counting thousands).
        #
        # This 0 is a MAGIC-VALUE OVERLOAD, not an internal-only value: --top carries no IntRange,
        # so a user can type `tmap scan --top 0` and land here too, and they get no triage stage
        # rather than an empty one. Acceptable — that input only ever rendered an empty list.
        #
        # ★ Computed ONCE. The stage denominator and the skip are two statements of one fact, and
        # deriving them separately is how a label comes to say "of 3" over a run that does 2.
        show_triage = top_n != 0
        total_stages = 3 if show_triage else 2

        # Stage 1 — analyze: reuse the analyze command's resolve_workspace + Workspace +
        # run_analyze.
        click.echo(f"\n[1/{total_stages}] analyzing firmware (Ghidra) …")
        from treasure_map.lib.analyze.pipeline import run_analyze

        try:
            ws = held.enter_context(Workspace(ws_path))
            # A plain call, not asyncio.run: the analysis has no await points, and asyncio's own
            # SIGINT handling turned the first Ctrl-C into a cancel that waited for the whole run.
            result = run_analyze(
                fs_root,
                ws,
                cfg,
                _progress,
                reanalyze=reanalyze,
                force_retry=force_retry,
            )
        except KeyboardInterrupt:
            click.echo(
                "\nAborted — all Ghidra processes terminated. Finished binaries are kept; re-run "
                "the same command to continue.",
                err=True,
            )
            raise SystemExit(interrupt_exit_code()) from None
        except GhidraNotFoundError as exc:
            raise click.ClickException(str(exc)) from exc
        except TreasureMapError as exc:
            raise click.ClickException(f"{type(exc).__name__}: {exc}") from exc
        click.echo(
            f"      → analysis.db: {result.binary_count} binaries, "
            f"{result.functions_ingested} functions"
        )
        _report_timeout_skips(result.timeout_skipped)
        report_extraction_state(result, reanalyze)

        # Stage 2 — hunt call-sequence shapes -> atlas.
        click.echo(
            f"\n[2/{total_stages}] hunting call-sequence shapes → atlas "
            f"(run-id={effective_run_id}) …"
        )
        try:
            h = run_analyzer(
                result.db_path,
                resolved_atlas,
                source_run_id=effective_run_id,
                firmware_path=str(fs_root),
                rehunt=rehunt,
            )
        except KeyboardInterrupt:
            click.echo(
                "\nAborted — the hunt's write was rolled back (stored candidates unchanged); "
                "the run reads in_progress until a hunt finishes.",
                err=True,
            )
            raise SystemExit(interrupt_exit_code()) from None
        except TreasureMapError as exc:
            raise click.ClickException(f"{type(exc).__name__}: {exc}") from exc
        if h.skipped:
            # Said out loud, because the counts below would otherwise print as zeros and read as a
            # hunt that found nothing. The stored candidates are untouched and still queryable.
            click.echo(
                f"      → hunt SKIPPED — {h.hunt_currency}; stored candidates kept as they are"
            )
            click.echo("        (--rehunt runs it anyway)")
        else:
            click.echo(
                f"      → {h.instances_written} candidates written "
                f"(confirmed={h.by_status.get('confirmed', 0)}, "
                f"unknown={h.by_status.get('unknown', 0)})"
            )
        if h.data_gap_skipped:
            # Honesty flag: matches whose body Ghidra could not decompile were dropped — candidate
            # set is incomplete for this run (a real sink can hide in an un-decompilable function).
            click.echo(
                f"      → {h.data_gap_skipped} shape matches skipped (data gap: no decompilable "
                "body) — candidate set INCOMPLETE"
            )
        _name_unfinished_decompiles(result.db_path, resolved_atlas, effective_run_id, "      ")
        if h.callee_parse_failed:
            # The same honesty, one stage earlier: admitted for scanning, callee list unparseable.
            click.echo(
                f"      → {h.callee_parse_failed} functions whose stored callees could not be "
                "parsed — NOT scanned, candidate set INCOMPLETE"
            )
        if h.fmt_wrapper_unknown_source_demoted:
            # Not a recall flag: kept in the set, only ranked lower (a '?' is never removed).
            click.echo(
                f"      → {h.fmt_wrapper_unknown_source_demoted} fmt-wrapper candidates KEPT but "
                "ranked low (forwarded source unknown)"
            )
        if h.nvram_flows_written:
            click.echo(f"      → {h.nvram_flows_written} nvram key-flow ops flattened → atlas")
        if h.nvram_wrapper_edges:
            click.echo(
                f"      → {h.nvram_wrapper_edges} nvram wrapper-indirect key edges recovered"
            )
        if h.nvram_defaults_written:
            click.echo(
                f"      → {h.nvram_defaults_written} router_defaults web-settable keys → atlas"
            )
        if h.web_form_fields_written:
            click.echo(f"      → {h.web_form_fields_written} editable web form fields → atlas")
        # Record this as the last run so `tmap mcp` (no args) serves this firmware's analysis.db.
        from treasure_map.lib.last_run import write_last_run

        write_last_run(result.db_path, resolved_atlas, effective_run_id)

    if show_triage:
        # [3/3] triage — the readable, ranked candidate list (same renderer as `tmap triage`).
        # The denominator is literal 3 because this is the only way in: reaching here IS what makes
        # the total 3. The whole stage is inside the condition, the ranking included — capping the
        # render at 0 rows still sorted every candidate in the run first, which is a full sort
        # computed so that none of it could be shown.
        click.echo("\n[3/3] triage — ranked candidates for manual review:\n", err=as_json)
        conn = open_atlas(resolved_atlas)
        try:
            candidates = run_triage(conn, run_id=effective_run_id)
        finally:
            conn.close()
        _render_triage(
            candidates,
            run_label=effective_run_id,
            lens_label=DEFAULT_LENS_LABEL,
            caveats=PHASE1_CAVEATS,
            top_n=_effective_top(top_n, show_all=show_all, sink=sink),
            status=status,
            sink=sink,
            as_json=as_json,
        )


@dataclass(frozen=True)
class _ScanTools:
    """What a scan run on this machine would be made by, beside the code: the Ghidra version and
    the export hash (lib/export_stamp; None when no BinExport extension is available — a re-scan
    would then make no export). Either None = not known here, and decides nothing."""

    ghidra: str | None
    export_hash: str | None


def _scan_tools(cfg: Config) -> _ScanTools:
    """The Ghidra and export hash a scan here would use, read once per command."""
    from treasure_map.lib.analyze.ghidra_runner import detect_ghidra_version, find_headless
    from treasure_map.lib.errors import GhidraNotFoundError
    from treasure_map.lib.export_stamp import (
        SCAN_BUILDER,
        export_code_hash,
        export_hash,
        scan_extension,
    )

    try:
        headless = find_headless(cfg.ghidra)
    except GhidraNotFoundError:
        return _ScanTools(None, None)
    ghidra = detect_ghidra_version(headless)
    ext = scan_extension(headless.resolve().parent.parent)
    exp = (
        export_hash(export_code_hash(SCAN_BUILDER), ext.stamp or "unknown")
        if ext.ext_dir is not None
        else None
    )
    return _ScanTools(None if ghidra == UNKNOWN_VERSION else ghidra, exp)


def _export_reason(
    run: RunRow, export_hash: str | None, shas: set[str] | None = None
) -> str | None:
    """Why a scan here would re-make some of the run's BinExport exports, or None."""
    from treasure_map.lib.binexport_archive import stale_exports

    if not run.analysis_db_path:
        return None
    counted = stale_exports(run.analysis_db_path, export_hash, shas)
    if counted is None or counted[0] == 0:
        return None
    return (
        f"BinExport exports out of date: {counted[0]} of {counted[1]} binaries' exports were made "
        "by other export scripts or another BinExport build, or not at all"
    )


def _rescan_reason(
    run: RunRow,
    *,
    current_build: str | None,
    current: rescan_version.CodeStamp,
    live_instances: int | None,
    tools: _ScanTools | None = None,
) -> tuple[str, str] | None:
    """WHICH input is out of date and why, or None when both are confirmed current.

    Returns ``(axis, reason)``. The axis names what has to be redone, because they cost wildly
    different amounts of time and a caller deciding whether to start now deserves to know which it
    is: 'incomplete' means the run never finished (or never recorded a lineage at all), so there is
    a whole scan to run; 'extraction' means the analysis.db itself would be rebuilt differently (a
    full decompile); 'hunt' means the same stored facts would only be graded again (no decompiler
    at all). The more work an axis implies, the earlier it is reported — redoing the extraction
    redoes the hunt anyway, so listing a run twice would overstate what is left.

    Mirrors the hunt-side currency rule and lands on "out of date" wherever sameness cannot be
    CONFIRMED, so a run whose code stamp cannot be confirmed (none recorded, or unreadable) is
    offered for rescan rather than passed
    over — the cost of an unnecessary rescan is time, the cost of a missed one is a stale answer
    that reads exactly like a fresh one. This is why it is NOT ``run_staleness``: that one refuses
    reads and so must only ever fire on a PROVEN mismatch, which means it treats every unknown as
    current. Offering an unknown run for refresh and refusing to answer from it are opposite
    decisions and cannot share a predicate.
    """
    # ★ FIRST, ahead of every comparison. A run that never finished, or that has no lineage row at
    # all, has nothing to compare: asking whether its extraction or its code stamp is current
    # presumes a scan that completed. It did not, and the fix is a whole scan — the decompiler
    # included. Reported as a fast re-hunt (which is where this used to land, via the scan_status
    # branch below) it promises seconds and then runs Ghidra.
    #
    # The ORDER is load-bearing, not stylistic: the incomplete tier costs a full decompile and must
    # be claimed before the cheaper hunt branches, or an unfinished run would be offered as a fast
    # re-hunt. (Unlike the old commit stamp, the hunt code stamp is recorded even for an editable
    # checkout, so that install no longer lands every run in one unknown branch — the code stamp
    # matching is what leaves a current run alone there.)
    #
    # ``resolved`` appears twice below and only ONE of them decides anything today. In the
    # condition it is implied: every unresolved run also carries scan_status='unknown', so the
    # status half already places it in this tier — it is written out because unresolved-or-
    # unfinished is what the tier MEANS, not because it currently adds a run. In the sentence it
    # is load-bearing: reporting "previous run did not finish" about a pre-existing scan states
    # something that did not happen. It never failed; it was never recorded.
    #
    # (``incomplete`` here names the RUN's state, and scan_status carries its own 'partial' value
    # plus there is an unrelated edge-completeness vocabulary elsewhere. Different namespaces, no
    # functional overlap — noted so a reader does not go looking for one.)
    if not run.resolved or run.scan_status != "complete":
        why = (
            "no lineage row — a pre-existing scan this tmap never recorded"
            if not run.resolved
            else f"previous run did not finish (scan_status={run.scan_status})"
        )
        return ("incomplete", why)
    # The decompiler: a run extracted by another Ghidra than the installed one is re-extracted
    # whole (every binary's rows came from it). Both versions known, or it decides nothing.
    if (
        tools is not None
        and tools.ghidra
        and run.ghidra_version
        and run.ghidra_version != UNKNOWN_VERSION
        and run.ghidra_version != tools.ghidra
    ):
        return ("toolchain", f"scanned with Ghidra {run.ghidra_version}, {tools.ghidra} installed")
    # Extraction is next because it is the only remaining axis that can be PROVEN here, and the
    # axis is a claim about how long the work takes. Both values present and different is that
    # proof; a run with no stored hash, or an install that cannot compute one, falls through to the
    # hunt axis rather than being claimed for the expensive one on no evidence. Re-extracting
    # re-hunts as a matter of course, so a run whose extraction AND stamp both moved belongs here
    # only — listing it as a fast re-hunt would promise a few seconds and then run a decompiler.
    #
    # A differing hash is not yet proof that the decompiler has work to do, though: a run whose
    # binaries were ALL attempted by the running pass, one of which failed and kept an earlier
    # pass's rows, reads ``mixed:2`` forever — and offering it for re-extraction would promise a
    # decompile that re-runs that one failure to the same end. So the analysis.db is asked which
    # pass last attempted each binary; only binaries the running pass has not attempted are work.
    # A database that cannot answer keeps the old reading.
    if run.build_hash and current_build and run.build_hash != current_build:
        legacy = ("extraction", f"extracted by {run.build_hash[:12]}, running {current_build[:12]}")
        state = (
            extraction_attempt_state(run.analysis_db_path, current_build)
            if run.analysis_db_path
            else None
        )
        if state is None:
            return legacy
        if state.not_attempted:
            return (
                "extraction",
                f"{legacy[1]} ({len(state.not_attempted)} of {state.total} binaries not yet "
                "attempted by it)",
            )
        if state.db_build_hash != run.build_hash:
            return (
                "hunt",
                f"analysis.db re-extracted since the hunt (now {state.db_build_hash}, hunted "
                f"from {run.build_hash})",
            )
        # Every binary was attempted by the running pass and the hunt read this very extraction:
        # nothing to decompile. Whatever else moved is the hunt axis's to find below.
    # The exports the scan writes with each extraction: an edited export script or another
    # BinExport build re-scans the binaries whose export it made (a diff of them reads stale until
    # then). Not a refusal — the facts are unchanged — but a decompile of those binaries.
    if tools is not None:
        stale = _export_reason(run, tools.export_hash)
        if stale is not None:
            return ("export", stale)
    if run.hunt_code_version is None:
        return ("hunt", "hunted before the code stamp existed")
    if run.hunt_code_version != current.hunt:
        return ("hunt", f"hunted by hunt code {run.hunt_code_version}, running {current.hunt}")
    cmp = rescan_version.compare_scan_stamps(run.scan_stamp, current.scan)
    if cmp.differing:
        return ("hunt", f"scanned with {'; '.join(cmp.differing)}")
    if cmp.unknown:
        return ("hunt", f"scan stamp cannot be confirmed: {', '.join(cmp.unknown)}")
    # The stamp vouches for rows, so the rows are checked here too — same rule the skip gate
    # applies (see hunt_currency): a stamp whose count no longer matches the table is describing
    # a result that is no longer there.
    if run.hunt_instances is None:
        return ("hunt", "hunted before the instance count was recorded")
    if run.hunt_instances != live_instances:
        return (
            "hunt",
            f"stored candidate rows changed since the hunt "
            f"({live_instances} now, {run.hunt_instances} then)",
        )
    return None


def _live_instance_counts(conn: sqlite3.Connection) -> dict[str, int]:
    """Candidate rows currently in the atlas, per run — the live half of the stamp comparison."""
    return {
        r[0]: r[1]
        for r in conn.execute(
            "SELECT source_run_id, COUNT(*) FROM instance "
            "WHERE source_run_id IS NOT NULL GROUP BY source_run_id"
        ).fetchall()
    }


# What each tier costs to redo, stated where the tier is named. The point of splitting the axes is
# that they differ by orders of magnitude, and a reader deciding whether to start now cannot see
# that from "out of date".
_TIER_LABEL = {
    "incomplete": "needs a full re-scan",
    "toolchain": "needs re-extraction (Ghidra upgraded)",
    "extraction": "needs re-extraction",
    "export": "needs re-export",
    "hunt": "needs re-hunt",
}
_TIER_COST = {
    # ★ Not measured, and deliberately the pessimistic reading. Analyze is per-binary and
    # idempotent, so a run that stopped after every binary was already extracted can come back
    # quickly — but a run that stopped is not known to be that one, and quoting the faster figure
    # would be a promise about work nobody has looked at. Over-stating costs the reader a pause;
    # under-stating costs them a Ghidra run they were told would not happen.
    "incomplete": "a full scan, the decompiler runs (time not measured; assume the slow case)",
    "toolchain": "the decompiler runs over every binary of the run (each was extracted by the old "
    "Ghidra); until then the run is refused",
    "extraction": "the decompiler runs over every binary the running pass has not extracted yet",
    # An export is written only in the session of its extraction, so a binary is re-scanned whole.
    "export": "the decompiler runs over the binaries whose export is out of date (an export is "
    "made only in the session that extracts its binary); the run's facts stay served meanwhile",
    # ★ Says what IS redone, not only what is skipped. build_hash covers the per-binary extraction
    # and nothing else, so the ELF inventory, the symlink table, the xrefs and the non-binary
    # ingesters are rebuilt every time — a re-hunt is cheap because no decompiler starts, not
    # because nothing happens. The retry clause is the other half a reader can act on: the scan's
    # dirty check picks up binaries whose last extraction FAILED (a timeout is not retried at the
    # same budget), so a re-hunt can legitimately run Ghidra on a few of them.
    "hunt": (
        "no decompile on cache hit; the inventory, xrefs and non-binary facts are rebuilt and the "
        "run is hunted again — binaries whose last extraction failed are retried"
    ),
}


# The machine reason -> one sentence a person can act on, with the cost of acting folded in.
# Prefix-matched because several reasons carry interpolated values (hashes, counts) that say
# nothing to a reader; what they need is which input moved and how long the fix takes.
#
# "no decompile" rather than "fast": the tier cost above carries what a re-hunt actually redoes,
# and a one-word promise of speed over a rebuild nobody has timed is the kind of claim this file
# exists to avoid making.
_REASON_HUMAN: tuple[tuple[str, str], ...] = (
    (
        "analysis.db re-extracted since the hunt",
        "the analysis.db was re-extracted after this run was hunted; re-hunt needs no decompile",
    ),
    (
        "hunted by hunt code ",
        "the hunt code changed since this run was hunted; re-hunt needs no decompile",
    ),
    (
        "scan stamp cannot be confirmed",
        "what built this run's analysis.db cannot be confirmed; rescan needs no decompile",
    ),
    (
        "hunted before the code stamp existed",
        "hunted before tmap recorded what it ran; re-hunt needs no decompile",
    ),
    (
        "hunted before the instance count was recorded",
        "hunted before tmap recorded what it ran; re-hunt needs no decompile",
    ),
    (
        "stored candidate rows changed since the hunt",
        "stored candidates were modified after the hunt; re-hunt needs no decompile",
    ),
)


def _reason_human(axis: str, reason: str, *, binaries: int | None = None) -> str:
    """One actionable sentence for a tier's reason, or the machine reason verbatim.

    ★ An unmapped reason passes through UNCHANGED. Rewriting only the reasons that were thought of
    is how a new one becomes invisible: the reader would see a familiar sentence describing a
    situation nobody had considered. Verbatim is worse prose and a true statement.
    """
    todo = _extraction_todo(reason) if axis == "extraction" else None
    if todo is not None and binaries is None:
        binaries = todo[0]
    scale = f" (decompiles {binaries} binaries)" if binaries else ""
    if axis == "extraction" and reason.startswith("extracted by "):
        return f"extracted by an older tmap; re-extraction is slow{scale}"
    if reason.startswith("scanned with "):
        # Keeps the detail (which names the stamps that differ) and adds what it costs.
        return f"{reason}; rescan needs no decompile"
    if axis == "incomplete":
        # Sized like the extraction tier, and for the same reason: a full scan decompiles, so how
        # much there is to decompile is the part of "slow" a reader can act on. The machine reason
        # rides verbatim after the colon rather than being replaced — this tier holds two different
        # situations (a scan that stopped, and one that was never recorded at all) and a single
        # sentence covering both would be wrong about one of them.
        return f"needs a full scan{scale}: {reason}"
    for prefix, human in _REASON_HUMAN:
        if reason.startswith(prefix):
            return human
    return reason


def _reasons_grouped(tier: list[tuple[RunRow, str]], axis: str) -> dict[str, list[str]]:
    """``{human reason -> the run ids it covers}`` for one tier, in first-appearance order.

    The extraction sentence names how many binaries would be decompiled, which is a property of
    the whole tier rather than of one run, so it is summed here — per run, the binaries its
    running pass has not attempted when the reason knows them, else all of its binaries."""
    total_bins = sum(_binaries_to_decompile(r, why, axis) or 0 for r, why in tier)
    out: dict[str, list[str]] = {}
    for r, why in tier:
        out.setdefault(_reason_human(axis, why, binaries=total_bins or None), []).append(r.run_id)
    return out


# The tiers in the order a reader should meet them: most work first, so the thing that will take
# longest is not the last thing found. Every consumer iterates this, so adding a tier is one edit
# rather than a hunt for the places that enumerate them by hand.
_TIER_ORDER: tuple[str, ...] = ("incomplete", "toolchain", "extraction", "export", "hunt")


def _staleness_tiers(
    run_rows: list[RunRow],
    *,
    current_build: str | None,
    current: rescan_version.CodeStamp,
    live: dict[str, int],
    tools: _ScanTools | None = None,
) -> tuple[dict[str, list[tuple[RunRow, str]]], list[RunRow]]:
    """Split runs into ``{axis -> [(run, reason)]}`` plus the confirmed-current ones.

    A mapping keyed by axis rather than one list per tier: the tiers grew from two to three, and
    every caller that unpacked a fixed-width tuple had to be found and changed by hand — the kind
    of edit that is easy to do in four places out of five. Every axis in ``_TIER_ORDER`` is present
    as a key, empty or not, so a consumer never has to guess whether a missing key means empty.

    One classifier for both commands, so what `tmap runs` calls out of date and what `tmap rescan`
    offers to redo can never drift apart."""
    tiers: dict[str, list[tuple[RunRow, str]]] = {axis: [] for axis in _TIER_ORDER}
    confirmed: list[RunRow] = []
    for r in run_rows:
        res = _rescan_reason(
            r,
            current_build=current_build,
            current=current,
            live_instances=live.get(r.run_id, 0),
            tools=tools,
        )
        if res is None:
            confirmed.append(r)
        else:
            # An axis the order does not know would silently vanish from every render, so it is
            # refused here rather than dropped: a new axis must be declared, not just returned.
            axis = res[0]
            if axis not in tiers:
                raise ConfigError(f"unknown staleness axis {axis!r} (not in {_TIER_ORDER})")
            tiers[axis].append((r, res[1]))
    return tiers, confirmed


def _tier_line(r: RunRow, why: str, axis: str) -> str:
    """One tier entry: the run, why it is in that tier, and how big the work is when known."""
    # The decompiling tiers carry the size of the work; the hunt tier does not decompile.
    sized = axis in ("extraction", "incomplete", "toolchain")
    todo = _extraction_todo(why) if axis == "extraction" else None
    if todo is not None:
        scale = f" [{todo[0]} of {todo[1]} binaries]"
    else:
        scale = f" [{r.binaries} binaries]" if sized and r.binaries is not None else ""
    return f"{r.run_id}: {why}{scale}"


# The "k of N binaries not yet attempted" an extraction reason carries (see _rescan_reason). Read
# back from the reason the reader is shown, so the size quoted can never disagree with it.
_TODO_RE = re.compile(r"\((\d+) of (\d+) binaries not yet attempted by it\)")


def _extraction_todo(why: str) -> tuple[int, int] | None:
    """``(k, N)`` from an extraction reason that names them, else None (the size is not known)."""
    m = _TODO_RE.search(why)
    return (int(m.group(1)), int(m.group(2))) if m else None


def _binaries_to_decompile(r: RunRow, why: str, axis: str) -> int | None:
    """How many binaries redoing ``r`` decompiles: k for an extraction reason that knows it, else
    the run's whole binary count."""
    todo = _extraction_todo(why) if axis == "extraction" else None
    return todo[0] if todo is not None else r.binaries


def _kept_earlier_by_run(run_rows: list[RunRow], *, current_build: str | None) -> dict[str, Any]:
    """``{run_id: [{binary, reason, earlier_pass, has_rows}, …]}`` — per run, the binaries the
    running pass attempted, failed on, and left holding an earlier pass's extraction. Every run is
    asked, whichever tier it lands in (an up-to-date run can hold one); a run whose analysis.db
    cannot be read maps to []."""
    out: dict[str, Any] = {}
    for r in run_rows:
        state = (
            extraction_attempt_state(r.analysis_db_path, current_build)
            if r.analysis_db_path and current_build
            else None
        )
        out[r.run_id] = list(state.kept_earlier) if state is not None else []
    return out


def _kept_earlier_line(run_id: str, kept: list[dict[str, Any]]) -> str:
    """The one sentence `tmap runs`, `tmap rescan` and `tmap init` all print for such a run."""
    named = ", ".join(f"{k['binary']}: {k.get('reason') or 'unknown'}" for k in kept)
    return (
        f"{run_id}: {len(kept)} binaries keep an earlier extraction — the running pass failed on "
        f"them ({named}); the next scan retries them (a timeout: only with --force-retry or a "
        "larger budget)"
    )


def _kept_earlier_lines(run_rows: list[RunRow], *, current_build: str | None) -> list[str]:
    kept = _kept_earlier_by_run(run_rows, current_build=current_build)
    return [_kept_earlier_line(r.run_id, kept[r.run_id]) for r in run_rows if kept.get(r.run_id)]


def _recorded_workspace_name(run: RunRow, *, workspace_dir: Path) -> str | None:
    """The workspace NAME a re-scan of ``run`` must re-use, or None when the run recorded none.

    A run's identity is its run_id, and the atlas records WHERE that run's analysis.db lives. A
    re-scan has to land in that same workspace. Handing ``scan`` only the firmware root instead
    lets it derive an AUTO name from that root, which is not the name a run scanned as
    ``-w my_device`` was stored under: the re-scan then opens an empty database, finds every binary
    dirty, decompiles the whole firmware again — and re-points the run at the new directory,
    orphaning the one that held the original extraction.

    ★ It is the PARENT directory's name, never ``Path(analysis_db_path).name``. That one is the
    file name "analysis.db", identical for every run, and ``resolve_workspace`` accepts it as a
    perfectly valid NAME — so every run would resolve into one shared workspace/analysis.db
    directory that holds no extraction at all. Silent, and worse than the bug it replaces.

    Refuses a workspace that does not sit directly under ``workspace_dir``: ``-w`` takes a NAME and
    re-resolves it against the configured base, so a name lifted from somewhere else would quietly
    designate a DIFFERENT directory (an unrelated run's, when the names collide). Naming the run as
    failed costs one line; scanning it into another run's workspace merges two firmware.
    """
    if not run.analysis_db_path:
        return None
    ws = Path(run.analysis_db_path).parent
    if ws.parent.resolve() != workspace_dir.resolve():
        raise click.ClickException(
            f"recorded workspace {ws} is not under the configured workspace_dir {workspace_dir}, "
            f"and -w resolves a NAME against that base — re-scanning would write somewhere else. "
            f"Point workspace_dir at {ws.parent} to refresh this run in place."
        )
    return ws.name


def _no_stored_facts(db: Path | None) -> str | None:
    """Why ``db`` cannot supply a run's stored extraction, or None when it can.

    The hunt tier's whole claim is that the extraction on disk is current, so the scan it triggers
    will find nothing dirty and never start Ghidra. That claim rests on there BEING an extraction.
    A recorded path that is missing, empty, or schema-less is not a cheap re-scan — ``scan`` creates
    the database it cannot open and then decompiles the entire firmware into it. Which is the right
    repair; it is the silence that is wrong, so the caller announces it first.

    ``build_hash`` cannot see any of this: it is stamped per binary inside the database, so a run
    whose database has since been truncated still compares as current against the running pass.

    Read-only ON PURPOSE. ``open_db`` would CREATE the schema in a 0-byte file (measured), which
    both destroys the evidence of what was wrong and makes states 2 and 3 indistinguishable.

    Raises ``sqlite3.DatabaseError`` when the file is not a database at all — the one state that
    must NOT be rebuilt over, since those bytes may be the only copy of an extraction. The caller
    turns that into a failure for this run alone.
    """
    if db is None:
        return "this run recorded no analysis.db"
    if not db.exists():
        return f"recorded analysis.db is gone: {db}"
    if db.stat().st_size == 0:
        return f"recorded analysis.db is empty (0 bytes): {db}"
    try:
        # ★ The connect is INSIDE the try. sqlite3 opens lazily, so the two failures arrive at
        # different moments: a directory where the file should be raises at CONNECT ("disk I/O
        # error"), while bytes that are not a database get all the way to the first query ("file is
        # not a database"). Connecting outside meant the whole class raised past this decision and
        # was never classified — it reached the right outcome by escaping rather than by deciding.
        conn = ro_connect(db)
        try:
            row = conn.execute("SELECT COUNT(*) FROM binaries").fetchone()
        finally:
            conn.close()
    except sqlite3.OperationalError as exc:
        # "no such table" is a readable database holding no extraction — rebuildable. Anything else
        # (unopenable, locked, no permission) rides out to the caller as the un-rebuildable state:
        # scan would replace a file nobody has established is replaceable.
        if "no such table" not in str(exc):
            raise
        return f"recorded analysis.db holds no binaries table: {db}"
    if not row or row[0] == 0:
        return f"recorded analysis.db holds no extracted binaries: {db}"
    return None


@click.command("rescan", short_help="Re-run scans that predate the running tmap")
@click.argument("run_ids", nargs=-1, shell_complete=_complete_run_id)
@click.option(
    "--force",
    is_flag=True,
    default=False,
    help="Rescan the selected runs even when they are already current (re-runs the hunt too).",
)
@click.option(
    "--dry-run",
    is_flag=True,
    default=False,
    help="List what would be rescanned and why, without running anything.",
)
@click.option(
    "--config",
    "-c",
    type=click.Path(exists=True, path_type=Path),
    default=None,
    help="Path to config.yaml (overrides ~/.treasure-map/config.yaml).",
)
@click.option(
    "--atlas",
    "atlas_path",
    type=click.Path(path_type=Path),
    default=None,
    help="Atlas DB path (defaults to the configured atlas.db_path).",
)
@click.pass_context
def rescan(
    ctx: click.Context,
    run_ids: tuple[str, ...],
    force: bool,
    dry_run: bool,
    config: Path | None,
    atlas_path: Path | None,
) -> None:
    """Bring runs scanned by an older tmap up to date with the one installed now.

    With no arguments, selects every run whose stored result was NOT produced by the code this tmap
    would run (its hunt and rescan code stamps). Name run ids to scope it. Each selected run is
    re-scanned IN PLACE, into the workspace the atlas records for it, so a refresh never starts a
    second workspace for a run that has one. A run whose extraction is already current costs no
    decompiler time — the scan finds every binary cached — but it does rebuild the parts no
    fingerprint covers: the ELF inventory, the symlinks, the cross-binary xrefs and the non-binary
    facts. Runs whose code stamps match are left alone (--force re-runs them anyway). Exits 3 when
    some selected runs failed to refresh.

    WHAT --force CAN AND CANNOT REFRESH. It re-runs the scan, so a changed config or a firmware
    directory whose contents moved is picked up. It does NOT re-extract on its own: the scan it
    drives carries no --reanalyze. The scan does re-extract every binary the installed Ghidra did
    not extract (an upgraded decompiler; until then such a run is refused), and re-scans the
    binaries whose BinExport export another export script or BinExport build made (their facts stay
    served meanwhile). After upgrading pyelftools (which the stub-resolve step parses ELF with) the
    stored extraction is stale in a way nothing here can see — that one needs
    `tmap scan <firmware-root> --run-id <run> --reanalyze`. The run-level scan stamp records the
    pyelftools version, but it covers only the inventory/non-binary rebuild, not the per-binary
    decompile cache (keyed on the extraction fingerprint), so it does not stand in for --reanalyze.

    A run whose firmware root was never recorded, or is no longer on disk, CANNOT be rescanned —
    those are listed by name with the reason. They are never dropped from the report: a run that
    silently vanishes from a refresh list reads as one that did not need refreshing.
    """
    from treasure_map.lib.analyze.ghidra_runner import current_pass_version
    from treasure_map.lib.atlas.connection import open_atlas
    from treasure_map.lib.config.config import load_config
    from treasure_map.lib.query import list_runs as run_list_runs

    cfg = load_config(config)
    resolved_atlas = atlas_path if atlas_path is not None else cfg.atlas.db_path
    # ★ Do not CREATE the atlas just to read it. open_atlas builds the file and schema when it is
    # absent, so under a fresh HOME a plain (or --dry-run) rescan would leave an empty atlas.db
    # behind — a read/plan command writing state. With no atlas there are no runs to rescan, so
    # say so and stop before anything is opened.
    if not Path(resolved_atlas).exists():
        click.echo(f"atlas: {resolved_atlas}")
        click.echo("no atlas yet — nothing to rescan (run `tmap scan` to create one).")
        return
    conn = open_atlas(resolved_atlas)
    try:
        all_runs = run_list_runs(conn)
        # Read on the open connection: the stored stamp is compared against the rows that are in
        # the table right now, so both halves come from one read of one atlas.
        live = _live_instance_counts(conn)
    finally:
        conn.close()

    if run_ids:
        known = {r.run_id for r in all_runs}
        missing = [rid for rid in run_ids if rid not in known]
        if missing:
            raise click.ClickException(
                f"no such run in {resolved_atlas}: {', '.join(missing)} — `tmap runs` lists them"
            )
        selected = [r for r in all_runs if r.run_id in set(run_ids)]
    else:
        selected = list(all_runs)

    commit = installed_commit()
    current_build = current_pass_version()
    stamp = rescan_version.current_code_stamp(cfg)
    click.echo(f"atlas: {resolved_atlas}")
    # The commit is shown for reference only; currency is decided by the code stamps below.
    click.echo(f"running tmap commit: {commit}")
    click.echo(f"hunt code {stamp.hunt} / scan code {rescan_version.pipeline_code_version()}")

    tiers, current = _staleness_tiers(
        selected, current_build=current_build, current=stamp, live=live, tools=_scan_tools(cfg)
    )
    # ★ Both maps filled from EVERY tier. Missing a tier here fails in two different ways, and
    # neither is loud: leaving it out of ``todo`` drops its runs from the report altogether, while
    # leaving it out of ``axis_of`` keeps them in the count and out of every tier listing below —
    # "to rescan (N)" over a list of N-1.
    axis_of: dict[str, str] = {}
    todo: list[tuple[RunRow, str]] = []
    for axis in _TIER_ORDER:
        for r, why in tiers[axis]:
            axis_of[r.run_id] = axis
            todo.append((r, why))
    if force:
        # --force redoes the runs nothing else would offer. They go in the hunt tier because that
        # is the work: their extraction is already current, so the run is re-graded in place and
        # the decompiler never starts — the report says what is about to happen, not merely that
        # something is.
        for r in current:
            axis_of[r.run_id] = "hunt"
            todo.append((r, "--force"))
        current = []

    # Split by whether the firmware is actually there to be re-read. Both halves are REPORTED;
    # only the first can be acted on.
    runnable: list[tuple[RunRow, str]] = []
    unrunnable: list[tuple[RunRow, str]] = []
    for r, reason in todo:
        if not r.firmware_path:
            unrunnable.append((r, "no firmware root recorded for this run"))
        elif not Path(r.firmware_path).is_dir():
            unrunnable.append((r, f"firmware root is gone: {r.firmware_path}"))
        else:
            runnable.append((r, reason))

    if current:
        click.echo(f"\nup to date ({len(current)}): {', '.join(r.run_id for r in current)}")
    kept_lines = _kept_earlier_lines(selected, current_build=current_build)
    if kept_lines:
        click.echo("")
        for line in kept_lines:
            click.echo(line)
    if unrunnable:
        click.echo(f"\nCANNOT rescan ({len(unrunnable)}) — out of date but not re-readable:")
        for r, why in unrunnable:
            click.echo(f"  {r.run_id}: {why}")
    if not runnable:
        click.echo("\nnothing to rescan.")
        return

    click.echo(f"\nto rescan ({len(runnable)}):")
    # Split by WHICH input moved, because the two cost different amounts of time: naming the axis
    # and its cost is the difference between knowing this will take a while and discovering it.
    for axis in _TIER_ORDER:
        tier = [(r, why) for r, why in runnable if axis_of.get(r.run_id) == axis]
        if not tier:
            continue
        click.echo(f"\n  {_TIER_LABEL[axis]} ({len(tier)}) — {_TIER_COST[axis]}:")
        for r, why in tier:
            click.echo(f"    {_tier_line(r, why, axis)}")
    if dry_run:
        click.echo("\n--dry-run: nothing was run.")
        return

    # ★ A refresh is not a new "last run". Each scan it drives re-points last_run.json at the run
    # it just scanned, so a rescan of several runs would leave `tmap mcp` serving whichever came
    # last — not the run the user last chose. The pointer as it was is put back once the loop
    # ends, however it ends; with none before, the one the scans wrote is kept.
    pointer = last_run.pointer_path()
    try:
        saved_pointer: bytes | None = pointer.read_bytes()
    except FileNotFoundError:
        saved_pointer = None
    try:
        failed = _rescan_each(ctx, runnable, axis_of, cfg, config, resolved_atlas, force)
    finally:
        if saved_pointer is not None:
            pointer.parent.mkdir(parents=True, exist_ok=True)
            pointer.write_bytes(saved_pointer)

    click.echo(f"\nrescanned {len(runnable) - len(failed)}/{len(runnable)}")
    if failed:
        click.echo(f"failed ({len(failed)}):")
        for rid, msg in failed:
            click.echo(f"  {rid}: {msg}")
    click.echo("`tmap triage <run-id>` for the refreshed candidate list.")
    if failed:
        # Not 0: a script must be able to tell "everything refreshed" from "some runs did not".
        raise SystemExit(RESCAN_PARTIAL_EXIT)


def _rescan_each(
    ctx: click.Context,
    runnable: list[tuple[RunRow, str]],
    axis_of: dict[str, str],
    cfg: Config,
    config: Path | None,
    resolved_atlas: Path,
    force: bool,
) -> list[tuple[str, str]]:
    """Scan each runnable run in place, in order; returns the runs that failed, with why.

    The runs share their Ghidra sessions (lib/analyze/extraction_share): a binary several runs hold
    byte for byte is decompiled once, and every one of them stores that one session's output."""
    from treasure_map.lib.analyze.pipeline import sharing_extractions

    with sharing_extractions() as share:
        failed = _rescan_each_sharing(ctx, runnable, axis_of, cfg, config, resolved_atlas, force)
    if share.handed:
        click.echo(
            f"\nshared extraction: {share.handed} binary session(s) handed to another run "
            f"instead of decompiled again ({share.sessions} session(s) run)"
        )
    return failed


def _rescan_each_sharing(
    ctx: click.Context,
    runnable: list[tuple[RunRow, str]],
    axis_of: dict[str, str],
    cfg: Config,
    config: Path | None,
    resolved_atlas: Path,
    force: bool,
) -> list[tuple[str, str]]:
    failed: list[tuple[str, str]] = []
    for i, (r, _why) in enumerate(runnable, start=1):
        click.echo(f"\n=== [{i}/{len(runnable)}] rescanning {r.run_id} ===")
        try:
            # EVERY tier goes through scan. ``build_hash`` proves one thing — that the per-binary
            # extraction can be re-used — and the scan's own dirty check is what spends that proof
            # (0 dirty, so Ghidra never starts). It proves nothing about the ELF inventory, the
            # symlink table, the cross-binary xrefs or the non-binary ingesters, none of which are
            # in any stamp: scan rebuilds all four unconditionally, and a path that skipped straight
            # to the grading would have kept whatever stale version of them was on disk while
            # claiming the run was refreshed.
            recorded_db = Path(r.analysis_db_path) if r.analysis_db_path else None
            if axis_of.get(r.run_id) == "hunt":
                # The hunt tier is the one that promised "the decompiler does not run", and that
                # promise is only kept while there IS an extraction to find current. Checked before
                # scan rather than after, because scan's repair for a missing database is to build
                # one — correctly, and over the whole firmware.
                no_facts = _no_stored_facts(recorded_db)
                if no_facts:
                    click.echo(f"  {no_facts} — rebuilding it: the decompiler runs")
            ctx.invoke(
                scan,
                fs_root=Path(str(r.firmware_path)),
                # ★ The workspace the run is RECORDED in, never one derived from the firmware root:
                # see _recorded_workspace_name. None only when the run recorded no analysis.db at
                # all, which is the one case with nothing to re-use.
                workspace=_recorded_workspace_name(r, workspace_dir=cfg.workspace_dir),
                run_id=r.run_id,
                atlas_path=resolved_atlas,
                config=config,
                rehunt=force,
                # A rescan re-scans the SAME firmware into its own workspace, so the overwrite
                # check matches and would pass anyway; assume_yes keeps it silent for certain (a
                # refresh never asks).
                assume_yes=True,
                # This command refreshes; it does not read. The candidate list is a separate act —
                # `tmap triage <run>` — so a multi-run rescan does not bury its own summary.
                top_n=0,
            )
        except click.ClickException as exc:
            # One firmware failing must not abandon the rest: the others are still refreshable,
            # and a half-done rescan that stops silently is worse than one that says what broke.
            click.echo(f"  FAILED: {exc.format_message()}", err=True)
            failed.append((r.run_id, exc.format_message()))
        except sqlite3.DatabaseError as exc:
            # ★ The same law, for the exception nothing else catches. A recorded file whose bytes
            # are not a database raises this — from the check above, or from deeper inside scan on a
            # corrupt page it only reaches later. It is not a TreasureMapError, so scan does not
            # convert it, and the handler above does not see it: unhandled, ONE bad file ends the
            # whole refresh and every run queued behind it is silently never attempted.
            #
            # Not rebuilt over, either. A missing or empty database has nothing to lose, but these
            # bytes may be the only copy of an extraction that took hours, and `scan` would replace
            # them. Naming the run and moving on leaves the decision with the person who can tell.
            msg = f"recorded analysis.db is not a readable database ({exc}) — left untouched"
            click.echo(f"  FAILED: {msg}", err=True)
            failed.append((r.run_id, msg))
    return failed


# How many unfinished functions the hunt summary names one by one (the count is always exact).
_UNFINISHED_SHOWN = 20


def _name_unfinished_decompiles(
    db: Path | str, atlas_path: Path | str | None, run_id: str | None, indent: str
) -> None:
    """Name the run's functions whose decompile did not finish: the hunt reads pseudocode, so each
    holds no candidate whatever it calls. With the sinks its call list names and, where a stored
    diff pairs it, the candidates the same function holds on the other side. Read-only."""
    from treasure_map.lib.query import extraction_gaps
    from treasure_map.lib.ro_db import ro_connect

    atlas = None
    if atlas_path is not None and Path(atlas_path).is_file():
        try:
            atlas = ro_connect(Path(atlas_path))
        except sqlite3.Error:
            atlas = None
    try:
        gaps = extraction_gaps.unfinished_decompiles(db, atlas=atlas, run_id=run_id)
    finally:
        if atlas is not None:
            atlas.close()
    probe = extraction_gaps.wrapper_probe_unfinished(db)
    if probe:
        small = sum(p["small"] for p in probe)
        large = sum(p["large"] for p in probe)
        click.echo(
            f"{indent}Command-wrapper probe undecided: {small + large} shell-sink caller(s) in "
            f"{len(probe)} binary/ies could not be decompiled to tell ({small} under 8KB, "
            f"{large} larger) — information only"
        )
    if not gaps:
        return
    click.echo(
        f"{indent}Decompile unfinished: {len(gaps)} function(s) with no pseudocode — no "
        "candidate can come from them:"
    )
    for g in gaps[:_UNFINISHED_SHOWN]:
        click.echo(f"{indent}  {extraction_gaps.describe(g)}")
    if len(gaps) > _UNFINISHED_SHOWN:
        click.echo(f"{indent}  … and {len(gaps) - _UNFINISHED_SHOWN} more")
