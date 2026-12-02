# Copyright (C) 2026 JoeyZzZzZz
# SPDX-License-Identifier: Apache-2.0
"""The pair review's report in three faces — terminal summary, markdown, HTML — all rendered from
one reading (lib/query/review_units.PairReview), so they never part. The terminal summary's first
line is the ``coverage_statement``; markdown and HTML add every unit in the hand-out order, each
member with its review state and the reasons it is must-read. A subject under an open audit
shows neither: its state names the verdict under audit, which an audit reads blind.

A reading face only: nothing here writes. Every string taken from the firmware (binary names,
paths, entry ids) is escaped in the HTML, which carries no script.
"""

from __future__ import annotations

import html
import json
import re
import sqlite3
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any

from treasure_map.lib import handoff_boundary as _handoff_boundary
from treasure_map.lib.query import diff_review as dr
from treasure_map.lib.query import dispatch_groups as dg
from treasure_map.lib.query import review_navigation as _rn
from treasure_map.lib.query import review_units as ru
from treasure_map.lib.query import scan_review as _sr
from treasure_map.lib.query import upstream_version as uv
from treasure_map.lib.query.diff_workflow import PAIR_SIDES

if TYPE_CHECKING:
    from treasure_map.lib.query.same_shape_siblings import SameShapeReads

# How many next units the terminal summary names.
TERMINAL_NEXT = 10

_STATEMENT_NOTE = (
    "Quote the coverage_statement as it is: it is computed by tmap from the judgements, not by "
    "whoever ran the review."
)
_NOT_SEEN_NOTE = (
    "What this view cannot see — a gap here is closed only by a judgement on the subject that "
    "holds it, never by acknowledging it."
)


# The state a subject under an open audit shows, in every row it appears in: its own state
# (inconclusive / concluded) would name the verdict the audit reads blind.
UNDER_AUDIT = "under audit"


def _shown_states(review: ru.PairReview) -> dict[str, str]:
    """Each member's state as the member tables show it: a subject under an open audit as
    ``UNDER_AUDIT``."""
    shown = dict(review.progress.states)
    for a in review.audits.open:
        shown[a.member.anchor_ref] = UNDER_AUDIT
    return shown


def _short(stream: str) -> str:
    return stream.rsplit("::", 1)[-1]


def _unit_line(u: ru.Unit, states: dict[str, str]) -> str:
    done = sum(1 for m in u.members if ru.disposed(states.get(m.anchor_ref)))
    first = u.members[0]
    what = first.entry_id or first.anchor_ref.rsplit("#", 1)[-1]
    more = f" (+{len(u.members) - 1})" if len(u.members) > 1 else ""
    return (
        f"{u.unit_id}  {u.kind:<18} {_short(u.stream):<24} round {u.position:<4} "
        f"{done}/{len(u.members)} disposed  {what}{more}"
    )


def terminal(review: ru.PairReview, *, header: dict[str, Any] | None = None) -> str:
    """The terminal summary: the coverage_statement first, then the must-read set by kind and by
    reason, what no unit can reach, and the next units in the hand-out order."""
    rep = review.report
    states = review.progress.states
    out = [rep["coverage_statement"]]
    for k, v in (header or {}).items():
        out.append(f"{k}: {v}")
    mr = rep["must_read"]
    out.append(
        f"must_read_complete: {str(rep['must_read_complete']).lower()}   "
        f"complete: {str(rep['complete']).lower()}"
    )
    out.append(
        f"must-read units {mr['units_disposed']}/{mr['units']} disposed; members "
        f"{mr['members_disposed']}/{mr['members']}; candidate rows in them {mr['candidate_rows']}"
    )
    out.append("units by kind (disposed / units, members):")
    for kind, row in rep["units_by_kind"].items():
        out.append(f"  {kind:<18} {row['disposed']}/{row['units']}  ({row['members']})")
    out.append(
        "must-read by reason: " + ", ".join(f"{r} {n}" for r, n in mr["by_reason"].items() if n)
    )
    nr = rep["not_reachable"]
    out.append(
        f"not reachable: failed diffs {len(nr['failed_diffs'])}, withheld diffs "
        f"{len(nr['withheld_diffs'])}, binaries no diff covers "
        f"{'yes' if nr['not_diffed_binaries'] else 'none'}, files "
        f"{nr['non_binary_files_unavailable'] or 'read'}"
    )
    out.append("not seen: " + ", ".join(rep["not_seen"]))
    pending = [
        u for u in ru.dispatch_order(review.units, sweep=False) if not ru.unit_disposed(u, states)
    ]
    out.append(
        f"next units ({len(pending)} with a member not disposed; the second tier is handed out "
        "only with --until complete):"
    )
    out += ["  " + _unit_line(u, states) for u in pending[:TERMINAL_NEXT]]
    return "\n".join(out)


# Under the report's list of units: the second tier is listed after every must-read unit, as it is
# handed out — and only on request.
_SECOND_TIER_NOTE = (
    "Every must-read unit first (the reduce and the audits among them), then the second tier — "
    "handed out only with sweep=true (start_diff_review) or --until complete (tmap review run)."
)


def _md_cell(text: Any) -> str:
    return str(text).replace("|", "\\|").replace("\n", " ")


# Above this many members a callee group is listed, not drawn (a diagram that size reads worse
# than the table under it; the HTML page lists it the same way).
MERMAID_MAX_MEMBERS = 15
_MERMAID_SAFE = re.compile(r"[^0-9A-Za-z_:.]")


def _mermaid_group(u: ru.Unit) -> list[str]:
    """A callee group as a mermaid graph: each member -> the callee it newly calls."""
    g = u.group or {}
    # Members kept though their A-side call list was unreadable: "newly calls" is UNCONFIRMED for
    # them, so the report names them rather than letting "N members newly call X" read as settled.
    unread = list(g.get("members_a_side_unread") or [])
    caveat = (
        [
            f"_{len(unread)} member(s) kept with the A-side call list unreadable, so "
            "'newly calls' is UNCONFIRMED for: "
            + ", ".join(f"`{_md_cell(x)}`" for x in unread)
            + "._",
            "",
        ]
        if unread
        else []
    )
    if len(u.members) > MERMAID_MAX_MEMBERS:
        return [
            f"_Callee group `{_md_cell(g.get('ref'))}`: {len(u.members)} members newly call "
            f"`{_md_cell(g.get('name'))}` — too many to draw; listed below._",
            "",
            *caveat,
        ]

    def label(text: Any) -> str:
        return _MERMAID_SAFE.sub("_", str(text))

    out = ["```mermaid", "graph LR"]
    callee = f'X["{label(g.get("name"))} {label(g.get("callee_b"))}"]'
    for i, m in enumerate(u.members):
        out.append(f'  M{i}["{label(m.entry_id)}"] --> {callee if i == 0 else "X"}')
    out += ["```", ""]
    return out + caveat


def _counts(by: dict[str, int]) -> str:
    return ", ".join(f"{k} {v}" for k, v in sorted(by.items())) or "none"


def _keys(keys: list[str]) -> str:
    return ", ".join(f"`{_md_cell(k)}`" for k in keys) or "—"


def _side(value: Any) -> str:
    return f"`{_md_cell(value)}`" if value is not None else "null"


def _dispatch_md(review: ru.PairReview) -> list[str]:
    """The full dispatch-group table (every group, every member with its keys per side) — the
    report file's face of review_navigation; the MCP answer carries its counts and member labels."""
    nav = review.navigation
    block = review.report.get("dispatch_groups")
    if nav is None or not isinstance(block, dict):
        return []
    out = ["", "## Dispatch groups", ""]
    if "unreadable" in block or nav.dispatch is None:
        return [*out, f"- unreadable: `{_md_cell(block.get('unreadable'))}`"]
    unc, det = block["uncovered"], block["static_table_detector"]
    out += [
        f"_{_md_cell(_rn.DISPATCH_NOTES['mechanism'])}_",
        "",
        f"- grouped must-read entries: {block['grouped_members']} ({block['grouped_pct']}%), "
        f"also in a callee group: {block['also_in_callee_group']}",
        f"- uncovered: {unc['count']} — {_md_cell(_rn.DISPATCH_NOTES['uncovered'])}",
        f"  - side a: {_md_cell(_counts(unc['by_static_table_detector'].get('a') or {}))}",
        f"  - side b: {_md_cell(_counts(unc['by_static_table_detector'].get('b') or {}))}",
        f"- static-table detector supported_scope: "
        f"{_keys(det['supported_scope'])}; unsupported: {_keys(det['unsupported_note'])}",
        f"- {_md_cell(_rn.DISPATCH_NOTES['static_table_detector'])}",
        f"- {_md_cell(_rn.DISPATCH_NOTES['counterpart'])}",
    ]
    for g in nav.dispatch.groups:
        j = dg.group_json(g)
        where = j.get("table") or j.get("dispatch_function") or {}
        out += [
            "",
            f"### `{_md_cell(j['group_ref'])}`",
            "",
            f"{j['mechanism']} ({_md_cell(j['note'])}), `{_md_cell(j['binary'])}`, "
            f"{j['member_count']} member(s); a {_side(where.get('a'))}, b {_side(where.get('b'))}",
        ]
        if j.get("counterpart_enumerates") is False:
            out.append(
                f"- counterpart_enumerates: false; counterpart {_side(j.get('counterpart'))}"
            )
        if "completeness" in j:
            c = j["completeness"]
            out.append(
                f"- completeness: {_keys(c['reasons'])}; split_by_undefined_handler: "
                f"{str(c['split_by_undefined_handler']).lower()}"
            )
        out += ["", "| entry | keys (a) | keys (b) |", "|---|---|---|"]
        for m in j["members"]:
            keys = m["keys"]
            out.append(f"| `{_md_cell(m['entry_id'])}` | {_keys(keys['a'])} | {_keys(keys['b'])} |")
    return out


def _upstream_md(review: ru.PairReview) -> list[str]:
    """Every upstream library group, each diff with the versions its two sides state."""
    nav = review.navigation
    block = review.report.get("upstream_groups")
    if nav is None or not isinstance(block, dict):
        return []
    out = ["", "## Upstream library groups", ""]
    if "unreadable" in block:
        return [*out, f"- unreadable: `{_md_cell(block['unreadable'])}`"]
    out += [f"_{_md_cell(_rn.UPSTREAM_NOTES['groups'])}_", ""]
    if not nav.upstream_rows:
        return [*out, "- none"]
    out += ["| library | diffs | units | must-read units | open units |", "|---|---|---|---|---|"]
    for r in nav.upstream_rows:
        out.append(
            f"| {_md_cell(r['library'])} | {r['diffs']} | {r['units']} | {r['must_read_units']} | "
            f"{r['open_units']} |"
        )
    for r in nav.upstream_rows:
        out += ["", f"- {_md_cell(r['library'])}:"]
        for did in r["diff_ids"]:
            lab = uv.label(nav.upstream.get(did)) or {}
            out.append(f"  - `{_md_cell(did)}`: a `{lab.get('a')}`, b `{lab.get('b')}`")
    return out


def _navigation_md(review: ru.PairReview) -> list[str]:
    return _dispatch_md(review) + _upstream_md(review)


def markdown(review: ru.PairReview, *, header: dict[str, Any] | None = None) -> str:
    """The whole report as markdown: the summary, then every unit in the hand-out order."""
    rep = review.report
    states = review.progress.states
    shown = _shown_states(review)
    out = [f"# Review of {_md_cell(rep['run_pair'])}", "", f"**{rep['coverage_statement']}**", ""]
    out.append(f"_{_STATEMENT_NOTE}_")
    out.append("")
    for k, v in (header or {}).items():
        out.append(f"- {k}: `{_md_cell(v)}`")
    out += [
        f"- must_read_complete: **{str(rep['must_read_complete']).lower()}**",
        f"- complete: **{str(rep['complete']).lower()}**",
        f"- predicate: `{rep['predicate_version']}`, k = {rep['k']}",
        "",
        "## Units by kind",
        "",
        "| kind | units | disposed | members |",
        "|---|---|---|---|",
    ]
    for kind, row in rep["units_by_kind"].items():
        out.append(f"| {kind} | {row['units']} | {row['disposed']} | {row['members']} |")
    out += ["", "## Must-read by reason", "", "| reason | members |", "|---|---|"]
    for reason, n in rep["must_read"]["by_reason"].items():
        out.append(f"| {reason} | {n} |")
    nr = rep["not_reachable"]
    out += ["", "## Not reachable by any unit", ""]
    out.append(f"- failed diffs: {len(nr['failed_diffs'])}")
    for d in nr["failed_diffs"]:
        out.append(f"  - `{_md_cell(d.get('diff_id'))}` ({_md_cell(d.get('diff_status_reason'))})")
    out.append(f"- withheld diffs: {len(nr['withheld_diffs'])}")
    for d in nr["withheld_diffs"]:
        out.append(f"  - `{_md_cell(d['diff_id'])}`: {_md_cell(', '.join(d['banners']))}")
    out.append(f"- binaries no diff covers: `{_md_cell(nr['not_diffed_binaries'] or 'none')}`")
    out.append(f"- non-binary files: {_md_cell(nr['non_binary_files_unavailable'] or 'read')}")
    out += ["", "## Not seen by this view", "", f"_{_NOT_SEEN_NOTE}_", ""]
    out += [f"- {x}" for x in rep["not_seen"]]
    if rep["dangling_judgements"]:
        out += ["", "## Judgements whose subject is gone", ""]
        out += [f"- `{_md_cell(a)}`" for a in rep["dangling_judgements"]]
    jnl = rep.get("judged_not_listed") or {}
    if jnl.get("count"):
        by = ", ".join(f"{v} {n}" for v, n in jnl["by_verdict"].items())
        out += ["", "## Judgements whose subject is no longer listed", "", f"_{jnl['means']}_", ""]
        out.append(
            f"- {jnl['count']} ({_md_cell(by)}); changed_real {jnl['changed_real']['count']}"
        )
        out += [f"  - changed_real: `{_md_cell(a)}`" for a in jnl["changed_real"]["anchors"]]
        apart = set(jnl["changed_real"]["anchors"])
        rest = [a for a in jnl["anchors"] if a not in apart]
        out += [f"  - `{_md_cell(a)}`" for a in rest]
        listed = len(apart) + len(rest)  # what the lines above name, each anchor once
        if jnl["count"] > listed:
            out.append(f"  - … {jnl['count'] - listed} more")
    out += _navigation_md(review)
    out += ["", "## Units in hand-out order", "", f"_{_SECOND_TIER_NOTE}_", ""]
    for u in ru.dispatch_order(review.units, sweep=True):
        done = sum(1 for m in u.members if ru.disposed(states.get(m.anchor_ref)))
        tag = "must-read" if u.must_read else "second tier"
        out.append(
            f"### `{u.unit_id}` — {u.kind}, {tag}, round {u.position}, "
            f"{_md_cell(_short(u.stream))} ({done}/{len(u.members)} disposed)"
        )
        out.append("")
        out.append(
            f'Read: `start_diff_review(run_pair="{_md_cell(rep["run_pair"])}", '
            f'unit="{u.unit_id}"' + (f", k={rep['k']}" if rep["k"] != ru.DEFAULT_K else "") + ")`"
        )
        anchor = "" if len(u.members) == 1 else " --anchor <anchor_ref>"
        out.append(
            f"Judge (a person): `tmap review judge {u.unit_id} {_md_cell(rep['run_pair'])}"
            f"{anchor} --verdict <changed_real|no_real_change|change_inconclusive> "
            '--rationale "<why>"`'
        )
        out.append("")
        if u.kind == ru.GROUP and u.group is not None:
            out += _mermaid_group(u)
        out.append("| member | bucket | state | reasons |")
        out.append("|---|---|---|---|")
        for m in u.members:
            out.append(
                f"| `{_md_cell(m.entry_id or m.anchor_ref)}` | {_md_cell(m.bucket or '')} | "
                f"{_md_cell(shown.get(m.anchor_ref, ''))} | {_md_cell(', '.join(m.reasons))} |"
            )
        out.append("")
    return "\n".join(out) + "\n"


_CSS = (
    "body{font:14px/1.5 system-ui,sans-serif;margin:16px;max-width:1100px}"
    "table{border-collapse:collapse;margin:8px 0}td,th{border:1px solid #bbb;padding:2px 6px;"
    "text-align:left}code{font-size:13px}.stmt{font-weight:600;font-size:15px}"
    ".done{color:#2a7a2a}.open{color:#a0522d}"
)


def _navigation_html(review: ru.PairReview) -> list[str]:
    """The dispatch-group and upstream-group tables of the markdown report, as HTML (escaped)."""
    e = html.escape
    nav = review.navigation
    if nav is None:
        return []
    out: list[str] = []
    block = review.report.get("dispatch_groups")
    if isinstance(block, dict):
        out.append("<h2>Dispatch groups</h2>")
        if "unreadable" in block or nav.dispatch is None:
            out.append(f"<p>unreadable: <code>{e(str(block.get('unreadable')))}</code></p>")
        else:
            unc, det = block["uncovered"], block["static_table_detector"]
            by = unc["by_static_table_detector"]
            out += [
                f"<p><em>{e(_rn.DISPATCH_NOTES['mechanism'])}</em></p><ul>",
                f"<li>grouped must-read entries: {block['grouped_members']} "
                f"({block['grouped_pct']}%), also in a callee group: "
                f"{block['also_in_callee_group']}</li>",
                f"<li>uncovered: {unc['count']} — {e(_rn.DISPATCH_NOTES['uncovered'])}; side a: "
                f"{e(_counts(by.get('a') or {}))}; side b: {e(_counts(by.get('b') or {}))}</li>",
                f"<li>static-table detector supported_scope: "
                f"{e(', '.join(det['supported_scope']) or '—')}; unsupported: "
                f"{e(', '.join(det['unsupported_note']) or '—')}</li>",
                f"<li>{e(_rn.DISPATCH_NOTES['static_table_detector'])}</li>"
                f"<li>{e(_rn.DISPATCH_NOTES['counterpart'])}</li></ul>",
            ]
            for g in nav.dispatch.groups:
                j = dg.group_json(g)
                where = j.get("table") or j.get("dispatch_function") or {}
                facts = f"a {where.get('a')}, b {where.get('b')}"
                if j.get("counterpart_enumerates") is False:
                    facts += f"; counterpart_enumerates false, counterpart {j.get('counterpart')}"
                if "completeness" in j:
                    c = j["completeness"]
                    facts += (
                        f"; completeness {', '.join(c['reasons'])}, split_by_undefined_handler "
                        f"{str(c['split_by_undefined_handler']).lower()}"
                    )
                out.append(
                    f"<h3><code>{e(j['group_ref'])}</code></h3><p>{e(j['mechanism'])} "
                    f"({e(j['note'])}), <code>{e(str(j['binary']))}</code>, "
                    f"{j['member_count']} member(s); {e(facts)}</p>"
                )
                out.append("<table><tr><th>entry</th><th>keys (a)</th><th>keys (b)</th></tr>")
                for m in j["members"]:
                    out.append(
                        f"<tr><td><code>{e(m['entry_id'])}</code></td>"
                        f"<td>{e(', '.join(m['keys']['a']) or '—')}</td>"
                        f"<td>{e(', '.join(m['keys']['b']) or '—')}</td></tr>"
                    )
                out.append("</table>")
    ublock = review.report.get("upstream_groups")
    if isinstance(ublock, dict):
        out.append("<h2>Upstream library groups</h2>")
        if "unreadable" in ublock:
            out.append(f"<p>unreadable: <code>{e(str(ublock['unreadable']))}</code></p>")
            return out
        out.append(f"<p><em>{e(_rn.UPSTREAM_NOTES['groups'])}</em></p>")
        out.append(
            "<table><tr><th>library</th><th>diff</th><th>a</th><th>b</th><th>units</th>"
            "<th>must-read units</th><th>open units</th></tr>"
        )
        for r in nav.upstream_rows:
            for i, did in enumerate(r["diff_ids"]):
                lab = uv.label(nav.upstream.get(did)) or {}
                tail = (
                    f"<td>{r['units']}</td><td>{r['must_read_units']}</td><td>{r['open_units']}</td>"
                    if i == 0
                    else "<td></td><td></td><td></td>"
                )
                out.append(
                    f"<tr><td>{e(r['library'] if i == 0 else '')}</td><td><code>{e(did)}</code>"
                    f"</td><td>{e(str(lab.get('a')))}</td><td>{e(str(lab.get('b')))}</td>{tail}</tr>"
                )
        out.append("</table>")
    return out


def html_page(review: ru.PairReview, *, header: dict[str, Any] | None = None) -> str:
    """The whole report as one static HTML page — no script; every value escaped."""
    rep = review.report
    states = review.progress.states
    shown = _shown_states(review)
    e = html.escape
    out = [
        "<!doctype html><html><head><meta charset='utf-8'>",
        "<meta name='viewport' content='width=device-width, initial-scale=1'>",
        "<meta http-equiv='Content-Security-Policy' content=\"default-src 'none'; "
        "style-src 'unsafe-inline'\">",
        f"<title>Review {e(rep['run_pair'])}</title><style>{_CSS}</style></head><body>",
        f"<h1>Review of {e(rep['run_pair'])}</h1>",
        f"<p class='stmt'>{e(rep['coverage_statement'])}</p>",
        f"<p><em>{e(_STATEMENT_NOTE)}</em></p><ul>",
    ]
    for k, v in (header or {}).items():
        out.append(f"<li>{e(str(k))}: <code>{e(str(v))}</code></li>")
    out.append(f"<li>must_read_complete: <b>{str(rep['must_read_complete']).lower()}</b></li>")
    out.append(f"<li>complete: <b>{str(rep['complete']).lower()}</b></li></ul>")
    out.append("<h2>Units by kind</h2><table><tr><th>kind</th><th>units</th><th>disposed</th>")
    out.append("<th>members</th></tr>")
    for kind, row in rep["units_by_kind"].items():
        out.append(
            f"<tr><td>{e(kind)}</td><td>{row['units']}</td><td>{row['disposed']}</td>"
            f"<td>{row['members']}</td></tr>"
        )
    out.append("</table><h2>Must-read by reason</h2><table>")
    for reason, n in rep["must_read"]["by_reason"].items():
        out.append(f"<tr><td>{e(reason)}</td><td>{n}</td></tr>")
    out.append("</table><h2>Not seen by this view</h2>")
    out.append(f"<p><em>{e(_NOT_SEEN_NOTE)}</em></p><ul>")
    out += [f"<li>{e(x)}</li>" for x in rep["not_seen"]]
    out.append("</ul>")
    out += _navigation_html(review)
    out.append("<h2>Units in hand-out order</h2>")
    out.append(f"<p><em>{e(_SECOND_TIER_NOTE)}</em></p>")
    for u in ru.dispatch_order(review.units, sweep=True):
        done = sum(1 for m in u.members if ru.disposed(states.get(m.anchor_ref)))
        cls = "done" if done == len(u.members) else "open"
        tag = "must-read" if u.must_read else "second tier"
        out.append(
            f"<h3 class='{cls}'><code>{e(u.unit_id)}</code> {e(u.kind)}, {tag}, round "
            f"{u.position}, {e(_short(u.stream))} ({done}/{len(u.members)} disposed)</h3>"
        )
        out.append("<table><tr><th>member</th><th>bucket</th><th>state</th><th>reasons</th></tr>")
        for m in u.members:
            out.append(
                f"<tr><td><code>{e(m.entry_id or m.anchor_ref)}</code></td>"
                f"<td>{e(m.bucket or '')}</td><td>{e(shown.get(m.anchor_ref, ''))}</td>"
                f"<td>{e(', '.join(m.reasons))}</td></tr>"
            )
        out.append("</table>")
    out.append("</body></html>")
    return "\n".join(out) + "\n"


# ── the findings handoff (Design B) ─────────────────────────────────────────────────────────────
# A standardized hand-off of a run pair's changed_real findings: one block per finding, the facts
# rendered by tmap, the analysis left to a person (hypotheses and device checks), the status always
# "awaiting human verification". tmap draws NO conclusion here — it emits facts and the recorded
# judgment, never a verdict about whether the change can be reached or what it could do, and never
# the word "blocked". The whole pair is far larger than one MCP response, so get_diff_handoff pages
# the blocks and the CLI `review report --handoff` writes them all to a file; the two are the same
# text byte for byte. The batch driver writes the same document with an agent's two texts filled in
# under each block's placeholders (handoff_blocks' ``analysis``).
#
# Every fact is read through the lib call its MCP tool makes (get_diff_patch_view, get_xrefs,
# get_file_diff, same_shape_siblings), so a cell states what that tool would answer.
#
# Text tmap did not write never reads as one of a block's own lines: a multi-line text (a rationale,
# an agent's text, a hunk) is fenced, and a firmware value on one of the block's own lines (a size
# expression, a caller's name, a path) is inline code with its line breaks escaped.

# Neutral section titles: the analysis a person fills, never a verdict in a tmap string.
HANDOFF_HYPOTHESES_TITLE = "agent analysis — unverified hypotheses"
HANDOFF_DEVICE_TITLE = "to check on a device"
HANDOFF_STATUS = "awaiting human verification"
# The boundary lives outside this neutral layer (it spells what NOT to write); imported, not
# spelled here, so the query layer stays neutral while the hand-off still carries it at runtime.
HANDOFF_BOUNDARY = _handoff_boundary.HANDOFF_BOUNDARY
# What an analysis section of the driver's document says when the agent wrote nothing for it.
HANDOFF_NOTHING_WRITTEN = "(the agent wrote nothing for this finding)"
# A block's ceiling, in the bytes of its JSON string form (the measure of the MCP page contract).
# A longer block is cut here, where it is rendered, so the CLI file and the MCP pages carry the
# same cut; the placeholders and the status are never cut.
HANDOFF_BLOCK_CAP = 30_000
# How much of a file's line difference a block shows (JSON-encoded bytes of the shown lines); the
# rest is named by its get_file_diff call.
HANDOFF_FILE_HUNK_BYTES = 6_000
# How many caller names, and how many hunk-shape segments, a cell lists.
HANDOFF_LIST_ITEMS = 10
# The structural labels of a block, scanned for neutrality: they carry no verdict word. The embedded
# verdict / change_kind / rationale / pseudocode are the agent's or the firmware's, not scanned.
_HANDOFF_LABELS: tuple[str, ...] = (
    "subject",
    "recorded verdict",
    "recorded change kind",
    "recorded rationale",
    "basis",
    "change (tmap facts)",
    "change (tmap facts, proposed pairing — alignment undetermined)",
    "substitution group",
    "reachable shape (tmap facts)",
    "sink class",
    "candidate rows",
    "one-level callers",
    "same-shape unchanged siblings (tmap facts)",
    "file difference (tmap facts)",
    "file hunk (tmap facts)",
    "whole-binary presence (tmap facts)",
    HANDOFF_HYPOTHESES_TITLE,
    HANDOFF_DEVICE_TITLE,
    "status",
    # an open item's block (handoff_open_chunk)
    "open item",
    "recorded by",
    "recorded at",
    "review state",
    "alternative pairings (tmap facts)",
    "earlier writes and deletes",
    # an alternative entry's block, and an open item on a pairing component
    "pairing (tmap facts)",
    "pairing component (tmap facts)",
    # a candidate's block (candidate_chunk)
    "candidate (tmap facts)",
    "dimensions (tmap facts)",
    "sink argument provenance (tmap facts)",
    "copy/path source provenance (tmap facts)",
    "recorded chain",
    "recorded verification gaps",
)
_CANDIDATE = "candidate (tmap facts)"
_DIMENSIONS = "dimensions (tmap facts)"
_PROVENANCE = "sink argument provenance (tmap facts)"
_COPY_PATH_PROVENANCE = "copy/path source provenance (tmap facts)"
# The subject kinds of a candidate's block: a one-sided binary's candidate in a run pair's
# hand-off, one run's candidate in a scan's.
PRESENCE_CANDIDATE_SUBJECT = "presence_candidate"
SCAN_CANDIDATE_SUBJECT = "scan_candidate"
CANDIDATE_SUBJECTS = (PRESENCE_CANDIDATE_SUBJECT, SCAN_CANDIDATE_SUBJECT)
# The candidate verdicts a hand-off carries a block for: those that carry a lead forward (named
# once, by the scan profile).
CANDIDATE_FINDING_VERDICTS = _sr.LEAD_VERDICTS
# The verdicts a candidate's block is for, and an open item's, as the templates name them.
_LEADS = " or ".join(CANDIDATE_FINDING_VERDICTS)
_OPEN_VERDICT = _sr.OPEN_VERDICT
# How many sink argument provenance entries a candidate's block lists.
_PROVENANCE_SHOWN = 6
_OPEN_ALT = "alternative pairings (tmap facts)"
_OPEN_HISTORY = "earlier writes and deletes"
_PAIRING = "pairing (tmap facts)"
_COMPONENT = "pairing component (tmap facts)"
_CHANGE = "change (tmap facts)"
_CHANGE_PROPOSED = "change (tmap facts, proposed pairing — alignment undetermined)"
_SHAPE = "reachable shape (tmap facts)"
_SIBLINGS = "same-shape unchanged siblings (tmap facts)"
_FILE = "file difference (tmap facts)"
_FILE_HUNK = "file hunk (tmap facts)"
_FENCE = "```"
# How many of a subject's command-sink records one cell shows. The sink CLASS itself is
# binary_presence.CMD_CLASS — the gate's own constant, read rather than spelled again here.
_CMD_SINKS_SHOWN = 6


@dataclass(frozen=True)
class HandoffStamp:
    """The staleness context same_shape_siblings needs (its ``build_hash`` / ``current`` /
    ``commit``). The MCP tool and the CLI build it the same way (CLI uses installed_commit() for
    the same ``commit``), so a block reads the same either side."""

    build_hash: str | None
    current: Any
    commit: str


def local_handoff_context(
    atlas: Any, config: Any = None
) -> tuple[HandoffStamp, Callable[[str, str], dict[str, Any]]]:
    """The staleness context and the file judgements' ``file_staleness`` reading for a caller with
    no MCP server of its own (the command line, the batch driver): the values the server builds
    (the running code stamp, installed_commit, each run's stale-run reading), so the CLI file and
    the server's pages are one text."""
    from treasure_map.lib import rescan_version
    from treasure_map.lib.analyze.ghidra_runner import current_pass_version
    from treasure_map.lib.config.config import load_config
    from treasure_map.version import installed_commit

    cfg = config if config is not None else load_config(None)
    stamp = HandoffStamp(
        build_hash=current_pass_version(),
        current=rescan_version.current_code_stamp(cfg),
        commit=installed_commit(),
    )
    read: dict[tuple[str, str], dict[str, Any]] = {}

    def file_staleness(run_a: str, run_b: str) -> dict[str, Any]:
        if (run_a, run_b) not in read:
            read[(run_a, run_b)] = ru.pair_staleness(atlas, run_a, run_b, cfg)
        return read[(run_a, run_b)]

    return stamp, file_staleness


def _cell(label: str, value: str) -> str:
    """One fact line; ``value`` is never blank (an unavailable fact states its reason)."""
    return f"- {label}: {value}"


def _unavailable(reason: str) -> str:
    return f"unavailable ({reason})"


def _json_len(text: str) -> int:
    """The bytes ``text`` takes inside a JSON string (json.dumps' default form, no quotes)."""
    return len(json.dumps(text)) - 2


def _val(value: Any) -> str:
    return "null" if value is None else str(value)


def _short_error(text: Any, limit: int = 300) -> str:
    s = str(text)
    return s if len(s) <= limit else f"{s[:limit]}… ({len(s)} chars)"


_BACKTICKS = re.compile(r"`+")
# What a markdown reader can take as a line break: the C0 controls, NEL and the two Unicode
# separators. A value tmap did not write, put on one of the block's own lines, has them escaped
# (``\xNN`` / ``\uNNNN``), so it cannot start a line of its own (a status, a heading).
_LINE_BREAKERS = re.compile("[\x00-\x1f\x85\u2028\u2029]")


def _escape_controls(text: str) -> str:
    """``text`` with every line-breaking character (_LINE_BREAKERS) escaped."""

    def esc(m: re.Match[str]) -> str:
        c = ord(m.group())
        return f"\\x{c:02x}" if c < 0x100 else f"\\u{c:04x}"

    return _LINE_BREAKERS.sub(esc, text)


def _inline(value: Any) -> str:
    """A firmware value (a name, a path, an expression) written inside one of the block's own
    lines: a code span — a backtick run longer than any the value holds, so no backtick in it can
    close the span, and no markup in it (HTML, emphasis) is read as markup — with its line-breaking
    characters escaped."""
    text = _escape_controls(str(value))
    if not text:
        return "` `"
    ticks = "`" * (max((len(m) for m in _BACKTICKS.findall(text)), default=0) + 1)
    # A span whose text starts or ends with a backtick or a space is padded with one space each
    # side; a markdown reader strips exactly that padding, so the value reads as it is.
    pad = " " if text[0] in "` " or text[-1] in "` " else ""
    return f"{ticks}{pad}{text}{pad}{ticks}"


def handoff_anchor_text(anchor: str) -> str:
    """A finding's anchor_ref as its block's heading writes it (inside ``## `...` ``): line-breaking
    characters escaped, nothing else changed — the text an agent copies back to name the block."""
    return _escape_controls(anchor)


def _fenced(lines: list[str]) -> list[str]:
    """``lines`` inside a code fence longer than any backtick run they hold (three at least), so no
    line of embedded text — a rationale, an agent's text, firmware text — can close it and be read
    as one of the block's own lines (a status, a basis, a heading)."""
    longest = max((len(m) for x in lines for m in _BACKTICKS.findall(x)), default=0)
    fence = "`" * max(len(_FENCE), longest + 1)
    return [fence, *lines, fence]


def _is_fence(line: str) -> bool:
    return len(line) >= len(_FENCE) and line == "`" * len(line)


def _open_fence(lines: list[str]) -> str | None:
    """The fence ``lines`` leave open (as _fenced writes them: a line of backticks only, closed by
    one at least as long), or None."""
    open_: str | None = None
    for x in lines:
        if not _is_fence(x):
            continue
        if open_ is None:
            open_ = x
        elif len(x) >= len(open_):
            open_ = None
    return open_


def _embedded(label: str, text: str) -> list[str]:
    """A cell whose value is text tmap did not write (a recorded rationale): the label, then the
    text fenced, line by line as it was written."""
    return [f"- {label}:", *_fenced(text.splitlines() or [""])]


# ── the function shapes ─────────────────────────────────────────────────────────────────────────


def _view_entry(atlas: Any, diff_id: str, anchor_ref: str) -> tuple[dict[str, Any] | None, str]:
    """The finding's entry as get_diff_patch_view(diff_id, entry_id=anchor_ref) gives it, or
    (None, why not)."""
    from treasure_map.lib.query import patch_view as _pv

    try:
        page = _pv.get_diff_patch_view(atlas, diff_id, entry_id=anchor_ref)
    except Exception as exc:  # noqa: BLE001 — a fact that cannot be read is stated, not raised
        return None, f"view error: {type(exc).__name__}"
    if page.get("error"):
        return None, f"view: {_short_error(page['error'])}"
    entries = page.get("entries") or []
    if not entries:
        return None, "entry not in the view"
    return entries[0], ""


def _hunk_lines(label: str, delta: dict[str, Any]) -> list[str]:
    """A pseudocode delta's inline hunk, shown as the view gives it: the structural runs (original
    text, ``-`` / ``+`` / `` `` / ``=`` prefixed) and the substitution groups — or why there is none
    (withheld over the gate, or a delta with nothing to show)."""
    hunk = delta.get("inline_hunk")
    if not isinstance(hunk, dict):
        kind = delta.get("kind") or "unknown kind"
        return [_cell(label, _unavailable(f"the pseudocode delta ({kind}) carries no inline hunk"))]
    if hunk.get("withheld"):
        return [
            _cell(
                label,
                _unavailable(
                    f"inline hunk withheld: {hunk['withheld']}, "
                    f"{_val(hunk.get('structural_lines'))} structural line(s), "
                    f"{_val(hunk.get('groups'))} substitution group(s); read it with "
                    f"{_val(hunk.get('read_with'))}"
                ),
            )
        ]
    out = [f"- {label}:"]
    runs = [r for r in hunk.get("structural") or [] if r]
    if runs:
        shown: list[str] = []
        for k, run in enumerate(runs):
            if k:
                shown.append("…")
            shown += [str(x) for x in run]
        out += _fenced(shown)
    for g in hunk.get("substitution_groups") or []:
        step = f" step {g['step']}" if "step" in g else ""
        first = "; ".join(
            f"{_val(p[0])} → {_val(p[1])} (line {_val(p[2])} / {_val(p[3])})"
            for p in g.get("first") or []
            if isinstance(p, list | tuple) and len(p) == 4
        )
        out.append(
            f"  - substitution group: {_val(g.get('kind'))}{step}, {_val(g.get('total'))} "
            f"time(s): {first or 'none shown'}"
        )
    if len(out) == 1:
        return [_cell(label, _unavailable("the inline hunk shows no line"))]
    return out


def _change_lines(entry: dict[str, Any]) -> list[str]:
    """The change: the entry's pseudocode delta, else — an undetermined pair — the delta read as
    if paired (proposed_pair_reading), titled so; else why there is none."""
    delta = entry.get("pseudocode_delta")
    if isinstance(delta, dict):
        return _hunk_lines(_CHANGE, delta)
    proposed = entry.get("proposed_pair_reading")
    if isinstance(proposed, dict):
        pdelta = proposed.get("pseudocode_delta")
        if isinstance(pdelta, dict):
            return _hunk_lines(_CHANGE_PROPOSED, pdelta)
        why = f"no pseudocode delta; the proposed pairing reads {proposed.get('state')}"
        return [_cell(_CHANGE_PROPOSED, _unavailable(why))]
    state = entry.get("pseudocode_sameness")
    why = f"no pseudocode delta; the pair reads {state}" if state else "no pseudocode delta"
    return [_cell(_CHANGE, _unavailable(why))]


# The sink-axis fields whose value is firmware text (an expression or a name from the code), written
# inline as code; the other fields are tmap's own kinds.
_FIRMWARE_AXIS_FIELDS = frozenset({"size_arg", "size_var"})


def _axis_value(value: dict[str, Any], name: str) -> str:
    v = value.get(name)
    return _inline(v) if v is not None and name in _FIRMWARE_AXIS_FIELDS else _val(v)


def _axis_text(axes: Any, axis: str, fields: tuple[str, ...]) -> str:
    """One axis of a row's sink_axes, per side the row has: the fields' values (a firmware one
    inline as code), or the reason the view gives for not giving the axis."""
    if not isinstance(axes, dict):
        return "not given (no sink_axes on the row)"
    parts: list[str] = []
    for side in ("a", "b"):
        sa = axes.get(side)
        if not isinstance(sa, dict):
            continue
        value = sa.get(axis)
        if isinstance(value, dict):
            parts.append(f"{side} {','.join(_axis_value(value, f) for f in fields)}")
            continue
        why = next(
            (r for r, names in (sa.get("unavailable") or {}).items() if axis in (names or [])),
            "not in the row's axes",
        )
        parts.append(f"{side} not given ({why})")
    return "; ".join(parts) if parts else "not given (neither side has axes)"


def _row_line(i: int, v: dict[str, Any]) -> str:
    axes = v.get("sink_axes")
    return (
        f"  - row {i}: a_ref {_val(v.get('a_ref'))} · b_ref {_val(v.get('b_ref'))} · sink_class "
        f"{_val(v.get('sink_class'))} · landing {_val(v.get('landing'))} · size_kind,size_arg "
        f"{_axis_text(axes, 'bound', ('size_kind', 'size_arg'))} · source_kind "
        f"{_axis_text(axes, 'source', ('source_kind',))}"
    )


def _row_sink_classes(v: dict[str, Any]) -> list[str]:
    return [str(v[k]) for k in ("sink_class", "class_a", "class_b") if v.get(k)]


def _shape_lines(diff_id: str, entry: dict[str, Any]) -> list[str]:
    """The reachable shape the entry's candidate rows give: how many are shown of how many (and the
    call that reads the rest), their sink classes, and one line per row."""
    rows = entry.get("rows") or []
    total = entry.get("rows_total")
    total = len(rows) if not isinstance(total, int) else total
    if total == 0:
        return [
            _cell(_SHAPE, "the entry has no candidate row"),
            _cell("sink class", _unavailable("the entry has no candidate row")),
        ]
    head = f"rows shown {len(rows)} of {total}"
    if len(rows) < total:
        head += (
            f' — rest: get_diff_patch_view(diff_id="{diff_id}", '
            f'entry_id="{entry.get("anchor_ref")}", rows_offset={len(rows)})'
        )
    classes = sorted({c for v in rows for c in _row_sink_classes(v)})
    of = f" (of the {len(rows)} rows shown)" if len(rows) < total else ""
    out = [
        _cell(_SHAPE, head),
        _cell("sink class", (", ".join(classes) + of) if classes else _unavailable("no class")),
        "- candidate rows:",
    ]
    out += [_row_line(i, v) for i, v in enumerate(rows, 1)]
    return out


def _diff_side(atlas: Any, diff_id: str, side: str) -> tuple[str, str] | None:
    """(run id, binary selector) of one side of a diff — the binary by its content hash when the
    diff records one, else its path, else its short name."""
    row = atlas.execute(
        "SELECT run_a_id, run_b_id, sha256_a, sha256_b, binary_path_a, binary_path_b, binary_a, "
        "binary_b FROM diff_meta WHERE diff_id = ?",
        (diff_id,),
    ).fetchone()
    if row is None:
        return None
    k = 0 if side == "a" else 1
    run, sha, path, name = row[k], row[2 + k], row[4 + k], row[6 + k]
    return str(run), str(sha or path or name or "")


def _callers_cell(atlas: Any, diff_id: str, side: str, addr: Any) -> str:
    """One-level callers of the finding's function on ``side``, as the get_xrefs tool
    (direction="callers") reads them from that side's run's analysis.db — through the same lib call,
    entry_words.xrefs_with_entry_words, so a function with no caller carries the tool's note on the
    data words holding its entry value: a count, the first names and that note, verbatim. A function
    the run cannot resolve is stated, never read as 'no caller'."""
    from treasure_map.lib import facts as _facts
    from treasure_map.lib.query import entry_words as _entry_words
    from treasure_map.lib.query.runs import get_run

    if not addr:
        return _unavailable("no function address on the entry")
    where = _diff_side(atlas, diff_id, side)
    if where is None:
        return _unavailable(f"no diff {diff_id!r}")
    run_id, binary = where
    run = get_run(atlas, run_id)
    if run is None or not run.analysis_db_path:
        return _unavailable(f"run {run_id!r} records no analysis.db")
    if not Path(run.analysis_db_path).is_file():
        return _unavailable(f"the analysis.db of run {run_id!r} is not at its recorded path")
    try:
        conn = _facts.open_analysis_ro(run.analysis_db_path)
        try:
            xr = _entry_words.xrefs_with_entry_words(
                conn, func=str(addr), direction="callers", binary=binary or None
            )
        finally:
            conn.close()
    except Exception as exc:  # noqa: BLE001
        return _unavailable(f"xref error: {type(exc).__name__}")
    if not xr.get("found"):
        why = "ambiguous" if xr.get("reason") == "ambiguous" else "no such function"
        return _unavailable(f"function not resolved: {addr} on side {side}, {why}")
    edges = xr.get("edges") or []
    names = []
    for e in edges:
        a = e.get("anchor") or {}
        name = a.get("function") or a.get("address") or a.get("binary")
        shown = _val(name) if name is None else _inline(name)
        names.append(f"{shown} (library-level)" if e.get("library_level") else shown)
    body = f"{len(edges)} caller(s) on side {side}"
    if names:
        body += ": " + ", ".join(names[:HANDOFF_LIST_ITEMS])
        if len(names) > HANDOFF_LIST_ITEMS:
            body += f" (+{len(names) - HANDOFF_LIST_ITEMS} more: get_xrefs)"
    note = xr.get("note")
    return f"{body} — {note}" if note else body


def _siblings_lines(
    atlas: Any,
    diff_id: str,
    rows: list[dict[str, Any]],
    stamp: HandoffStamp | None,
    reads: SameShapeReads | None = None,
) -> list[str]:
    """The same-shape groups of the rows shown, one line per group (its size and by-landing counts,
    and which rows fall in it); the member lists stay in same_shape_siblings' own pages. A row
    whose group cannot be read states why. ``reads`` (same_shape_siblings.SameShapeReads) is the
    hand-off pass's holder: each diff's view is built once for all its rows, not once per row."""
    from treasure_map.lib.query import same_shape_siblings as _sss

    reads = _sss.SameShapeReads() if reads is None else reads

    if stamp is None:
        return [_cell(_SIBLINGS, _unavailable("staleness context not provided"))]
    if not rows:
        return [_cell(_SIBLINGS, _unavailable("entry has no candidate row to key a shape"))]
    groups: dict[str, tuple[Any, Any, list[int]]] = {}
    other: dict[str, list[int]] = {}
    read: dict[str, dict[str, Any]] = {}
    for i, v in enumerate(rows, 1):
        ref = v.get("b_ref") or v.get("a_ref")
        if not ref:
            other.setdefault(_unavailable("the row names no candidate"), []).append(i)
            continue
        if ref not in read:
            try:
                read[ref] = _sss.same_shape_siblings(
                    atlas,
                    diff_id,
                    evidence_ref=str(ref),
                    build_hash=stamp.build_hash,
                    current=stamp.current,
                    commit=stamp.commit,
                    reads=reads,
                )
            except Exception as exc:  # noqa: BLE001
                read[ref] = {"error": f"siblings error: {type(exc).__name__}"}
        res = read[ref]
        if res.get("error"):
            other.setdefault(_unavailable(_short_error(res["error"])), []).append(i)
        elif res.get("not_a_member") is not None or res.get("group_ref") is None:
            other.setdefault("no same-shape group for this candidate", []).append(i)
        else:
            n = res.get("member_count")
            groups.setdefault(str(res["group_ref"]), (n, res.get("by_landing"), []))[2].append(i)
    out = [_cell(_SIBLINGS, f"{len(groups)} group(s) over the {len(rows)} row(s) shown")]
    for gref, (n, landing, idx) in groups.items():
        out.append(
            f"  - group `{gref}`: {_val(n)} member(s), by landing "
            f"{json.dumps(landing, sort_keys=True)} — row(s) {', '.join(map(str, idx))}"
        )
    for what, idx in other.items():
        out.append(f"  - row(s) {', '.join(map(str, idx))}: {what}")
    return out


def _handoff_function_facts(
    atlas: Any,
    diff_id: str,
    anchor_ref: str,
    stamp: HandoffStamp | None,
    *,
    paired: bool,
    reads: SameShapeReads | None = None,
) -> list[str]:
    """A function's facts — a pair's or a single side's: the change, the reachable shape (the
    candidate rows, their sink classes, size / source kind), the one-level callers and the
    same-shape siblings. Each cell stated; an unavailable one with its reason, never blank."""
    entry, why = _view_entry(atlas, diff_id, anchor_ref)
    if entry is None:
        return [
            _cell(_CHANGE, _unavailable(why)),
            _cell(_SHAPE, _unavailable(why)),
            _cell(_SIBLINGS, _unavailable(why)),
        ]
    if paired:
        out = []
        if entry.get("alignment_state") == "alternative":
            pc = entry.get("pairing_correction") or {}
            out.append(
                _cell(
                    _PAIRING,
                    "alignment_state: alternative — a pairing an alternative-pairing claim "
                    f"proposes (component {_val(pc.get('component_id'))}), not the diff's pairing",
                )
            )
        out += _change_lines(entry)
        side, addr = "b", entry.get("addr_b") or entry.get("addr_a")
        if not entry.get("addr_b"):
            side = "a"
    else:
        side, addr = str(entry.get("side") or ""), entry.get("addr")
        out = [
            _cell(
                _CHANGE,
                f"function on side {side} only ({_val(entry.get('presence_state'))}): no "
                "counterpart pseudocode to compare",
            )
        ]
    out += _shape_lines(diff_id, entry)
    out.append(_cell("one-level callers", _callers_cell(atlas, diff_id, side, addr)))
    out += _siblings_lines(atlas, diff_id, entry.get("rows") or [], stamp, reads)
    return out


# ── the file and whole-binary shapes ──────────────────────────────────────────────────────────


def _handoff_file_facts(atlas: Any, run_a: str, run_b: str, path: str) -> list[str]:
    """A non-binary file's difference as get_file_diff(run_pair, path=…) gives it: its change,
    kind, hunk stats and structured counts, then the first page of its line difference — or, when
    file_diff holds the text back (sensitive), only its shape. Values are masked by file_diff
    itself; nothing here reads a file. Sink and sibling cells do not apply to a file."""
    from treasure_map.lib.query import file_diff as _fd

    tail = [
        _cell(_SHAPE, "not applicable (file)"),
        _cell(_SIBLINGS, "not applicable (file)"),
    ]
    pair = f"{run_a}::{run_b}"
    try:
        pf = _fd.read_pair(atlas, run_a, run_b)
        summary = _fd.file_diff(atlas, run_a, run_b, path=path, detail="summary", pf=pf).get(
            "entry"
        )
        full = _fd.file_diff(atlas, run_a, run_b, path=path, hunk_offset=0, pf=pf).get("entry")
    except Exception as exc:  # noqa: BLE001
        return [_cell(_FILE, _unavailable(f"file_diff: {_short_error(exc)}")), *tail]
    if not isinstance(summary, dict) or not isinstance(full, dict):
        return [_cell(_FILE, _unavailable("file_diff gave no entry for the path")), *tail]
    kind = full.get("kind") or f"{_val(full.get('kind_a'))} → {_val(full.get('kind_b'))}"
    parts = [f"change {_val(full.get('change'))}", f"kind {kind}"]
    if isinstance(summary.get("hunk_stats"), dict):
        parts.append(f"hunk stats {json.dumps(summary['hunk_stats'], sort_keys=True)}")
    if summary.get("hunk_unavailable"):
        parts.append(_unavailable(f"no line difference: {summary['hunk_unavailable']}"))
    counts = summary.get("structured_counts")
    if counts:
        parts.append(f"structured counts {json.dumps(counts, sort_keys=True)}")
    out = [_cell(_FILE, ", ".join(parts))]
    shape, hunk = full.get("hunk_shape"), full.get("hunk")

    def more(offset: int) -> str:
        return _inline(f'get_file_diff(run_pair="{pair}", path="{path}", hunk_offset={offset})')

    if isinstance(shape, dict):
        segments = shape.get("segments") or []
        out.append(
            _cell(
                _FILE_HUNK,
                f"hunk held back (sensitive: {_val(full.get('hunk_suppressed'))}): shape only, "
                f"{_val(shape.get('total_segments'))} segment(s)",
            )
        )
        out += [
            f"  - {_val(s.get('range'))}: +{_val(s.get('plus_lines'))} / "
            f"-{_val(s.get('minus_lines'))}"
            for s in segments[:HANDOFF_LIST_ITEMS]
        ]
        total = shape.get("total_segments")
        if isinstance(total, int) and total > min(len(segments), HANDOFF_LIST_ITEMS):
            shown = min(len(segments), HANDOFF_LIST_ITEMS)
            out.append(f"  - segments shown {shown} of {total} — rest: {more(shown)}")
    elif isinstance(hunk, dict):
        lines = [str(x) for x in hunk.get("lines") or []]
        kept: list[str] = []
        size = 0
        for x in lines:
            cost = _json_len(x + "\n")
            if kept and size + cost > HANDOFF_FILE_HUNK_BYTES:
                break
            kept.append(x)
            size += cost
        out += [f"- {_FILE_HUNK}:", *_fenced(kept)]
        total = hunk.get("total_pieces")
        total = len(lines) if not isinstance(total, int) else total
        if len(kept) < total:
            out.append(f"  - hunk shown {len(kept)} of {total} piece(s) — rest: {more(len(kept))}")
    return out + tail


def _handoff_binary_facts(
    atlas: Any,
    run_pair: str,
    anchor: str,
    side_path: str,
    addr: str | None = None,
    *,
    reads: SameShapeReads | None = None,
) -> list[str]:
    """A binary present in one run of the pair only, or one function of it (``addr``).

    ★ The three cells below used to read "not applicable (whole-binary add / remove)" on every one
    of these. On a REMOVAL that is the wrong shape of answer: a reader settles it with "the
    function is gone", and what the removed code HELD — the sink classes, whether an entry edge
    reached it, where each command argument came from — never reaches the hand-off at all. They
    carry those facts now, for every one-sided finding and whatever the characterisation gate
    covers, so the facts never depend on a judgement having been written. ``same-shape unchanged
    siblings`` stays not applicable: it compares against a counterpart, and there is none."""
    where = f"present on one side only: {_inline(side_path)}"
    if addr is not None:
        where = f"function {_inline(addr)} of one-sided binary {_inline(side_path)} ({where})"
    out = [_cell("whole-binary presence (tmap facts)", where)]
    facts = _presence_facts(atlas, run_pair, anchor, reads=reads)
    if facts is None:
        out.append(_cell(_CHANGE, _unavailable("the pair's one-sided binaries cannot be read")))
        out.append(_cell(_SHAPE, _unavailable("the pair's one-sided binaries cannot be read")))
    else:
        out += _presence_fact_cells(facts)
    out.append(_cell(_SIBLINGS, "not applicable (whole-binary add / remove — no counterpart)"))
    return out


def _presence_facts(
    atlas: Any, run_pair: str, anchor: str, *, reads: SameShapeReads | None
) -> dict[str, Any] | None:
    """The hunt facts of the subject ``anchor`` names: the candidates removed or added with it,
    their sink classes, the weak entry reading over them, and each command sink's argument
    provenance. None when the pair or the anchor cannot be resolved."""
    from treasure_map.lib.query import binary_presence as bp
    from treasure_map.lib.query import file_diff as _fd

    runs = _fd.split_run_pair(atlas, run_pair)
    if runs is None:
        return None
    # ``sqlite3.Error`` ONLY: a store this read cannot reach is what "unavailable" means, and the
    # cell says exactly that. ``ValueError`` / ``KeyError`` used to be caught here too, which made
    # a parse bug or a missing key in the presence reading indistinguishable from an unreadable
    # atlas — a BUG rendered as a coverage note, which is the one direction this cell must not
    # fail in. Those now raise, and a caller that wants them survivable has to say so.
    try:
        presence = (
            reads.presence(atlas, runs[0], runs[1])
            if reads is not None
            else bp.find_presence(atlas, runs[0], runs[1])
        )
        found = presence.resolve(anchor)
    except sqlite3.Error:
        return None
    if found is None:
        return None
    b, addr = found
    per_ref = b.function_facts(addr) if addr is not None else dict(b.facts_by_ref)
    classes: dict[str, int] = {}
    # One entry PER COMMAND CANDIDATE, keyed by the callee at its own callsite — never a flat list
    # of the def-use records, which is what the gate's required set is NOT. A candidate whose
    # callsite has no record is an entry with no records, so the cell still names its callee: the
    # gate asks for every command candidate's callee (``characterization_gap``), and a callee the
    # hand-off never prints is one the writer cannot restate.
    cmd: dict[str, list[dict[str, Any]]] = {}
    for f in per_ref.values():
        cls = f.get("sink_class")
        classes[str(cls)] = classes.get(str(cls), 0) + 1
        if cls == bp.CMD_CLASS:
            callee = str(f.get("sink_anchor") or "?")
            cmd.setdefault(callee, []).extend(dict(r) for r in f.get("arg_provenance") or ())
    return {
        "side": b.tag,
        "functions": len(b.functions),
        "candidates": len(per_ref),
        "sink_classes": dict(sorted(classes.items())),
        "reachability": bp.reachability_of(per_ref),
        # callee -> its def-use records (possibly none). The KEYS are the set the gate
        # requires. NOT spelled ``cmd_sinks``: that name belongs to what the WRITER supplies
        # (a list of records, each naming its callee), and two shapes under one name is how a
        # reader comes to believe this dict is the write shape.
        "cmd_by_callee": {k: cmd[k] for k in sorted(cmd)},
        "scope": "function" if addr is not None else "binary",
    }


def _presence_fact_cells(facts: dict[str, Any]) -> list[str]:
    """The ``change`` and ``reachable shape`` cells of a one-sided subject, from ``_presence_facts``
    — the SAME reading the characterisation gate is held to, rendered once here."""
    gone = "removed" if facts["side"] == "a_only" else "added"
    classes = facts["sink_classes"]
    spread = ", ".join(f"{k} {v}" for k, v in classes.items()) or "none"
    scope = (
        f"{facts['candidates']} candidate(s) in this function"
        if facts["scope"] == "function"
        else f"{facts['candidates']} candidate(s) in {facts['functions']} function(s)"
    )
    reach = facts["reachability"]
    shape = f"entry {reach['status']}"
    if reach["kinds"]:
        shape += f" ({', '.join(reach['kinds'])}, basis {reach['basis']})"
    shape += f" — {reach['note']}"
    cmd = facts["cmd_by_callee"]
    out = [
        _cell(_CHANGE, f"whole-binary {gone}: {scope}; by sink class: {spread}"),
        _cell(_SHAPE, shape),
    ]
    if cmd:
        # EVERY callee, always. The cap limits how many records ONE callee shows, never how many
        # callees are named: a callee left out is one the gate requires and the hand-off never
        # mentioned, which is the one thing this cell must not do.
        parts = []
        for callee, records in cmd.items():
            if not records:
                parts.append(
                    f"{callee}(arg not traced — no def-use record at its own callsite, which is "
                    "not a statement that the argument is constant)"
                )
                continue
            shown = [
                f"arg {r.get('arg_kind') or 'not traced'}, "
                f"source {r.get('source_kind') or 'unknown'}"
                for r in records[:_CMD_SINKS_SHOWN]
            ]
            more = f", +{len(records) - len(shown)} more" if len(records) > len(shown) else ""
            parts.append(f"{callee}({'; '.join(shown)}{more})")
        out.append(_cell("command sinks (tmap facts)", "; ".join(parts)))
    return out


def _finding_change_kind(finding: dict[str, Any]) -> str:
    basis = finding.get("verdict_basis") or {}
    ck = basis.get("change_kind") if isinstance(basis, dict) else None
    if isinstance(ck, list) and ck:
        return ", ".join(str(x) for x in ck)
    if isinstance(ck, str) and ck:
        return ck
    return "not named"


def _finding_basis_line(finding: dict[str, Any]) -> str:
    """Whether the facts the judgment rests on still hold — a moved basis is marked, not dropped,
    and never read as the current conclusion. The reason names a subject no longer listed,
    or one that no longer resolves (the judgement is dangling), apart; else it is the basis state
    when the basis itself moved, else why the source reads stale (the diff's or the runs')."""
    state = finding.get("review_state")
    if state == "concluded":
        return "current"
    moved = finding.get("basis_moved") or {}
    basis = finding.get("basis_state")
    if state == "subject_unlisted":
        reason = "subject_unlisted — no longer listed (now read identical)"
    elif basis == "anchor_unresolved":
        reason = "anchor_unresolved — the subject no longer resolves (pairing moved?)"
    elif basis and basis != "unchanged":
        reason = str(basis)
    else:
        reason = str(finding.get("source_stale_reason") or state or "moved")
    extra = f" — {json.dumps(moved, sort_keys=True, default=str)}" if moved else ""
    return f"MOVED since the judgment ({reason}){extra}; re-read before relying on it"


def _read_more(kind: str, run_pair: str, diff_id: Any, anchor: str) -> str:
    """The call that reads a block's whole facts, named in a cut block's note — inline as code, as
    it carries firmware text (a path, a binary name)."""
    if kind in ("function_pair", "function_presence") and isinstance(diff_id, str):
        return _inline(f'get_diff_patch_view(diff_id="{diff_id}", entry_id="{anchor}")')
    if kind == "non_binary" and "#non_binary#" in anchor:
        path = anchor.split("#non_binary#", 1)[1]
        return _inline(f'get_file_diff(run_pair="{run_pair}", path="{path}")')
    call = _inline(f'list_overlays(anchor_kind="diff_subject", run_id="{run_pair}")')
    return f"{call}, following its next_offset until null"


def _cap_lines(lines: list[str], room: int, more: str) -> list[str]:
    """``lines`` within ``room`` bytes (JSON string form, each line with its newline): whole lines
    kept in order, an open code fence closed, and a note naming what was cut and where to read it.
    Unchanged when they fit."""
    total = sum(_json_len(x + "\n") for x in lines)
    if total <= room:
        return lines
    note_room = 400 + _json_len(more)
    kept: list[str] = []
    size = 0
    for x in lines:
        cost = _json_len(x + "\n")
        if size + cost > room - note_room:
            break
        kept.append(x)
        size += cost
    left_open = _open_fence(kept)
    if left_open is not None:
        kept.append(left_open)
    left = total - sum(_json_len(x + "\n") for x in kept)
    kept.append(f"- [block cut to fit a page: {left} more bytes of facts; read them with {more}]")
    return kept


def _analysis_lines(text: str | None) -> list[str]:
    """A filled analysis section's body (the driver's document): the agent's text, fenced so none
    of its lines reads as one of the block's own (a status, a heading), or the line saying it wrote
    nothing; the skeleton (None) has no body."""
    if text is None:
        return []
    body = text.strip()
    if not body:
        return [HANDOFF_NOTHING_WRITTEN, ""]
    return [*_fenced(body.splitlines()), ""]


def _handoff_tail(analysis: dict[str, str] | None) -> list[str]:
    """A block's two analysis sections and its status: the placeholders, filled with the agent's
    texts in the driver's document (``analysis``), left for a person in the skeleton (None)."""
    filled = analysis is not None
    return [
        "",
        f"### {HANDOFF_HYPOTHESES_TITLE}",
        f"_{HANDOFF_BOUNDARY}_",
        "",
        *_analysis_lines((analysis or {}).get("hypotheses", "") if filled else None),
        f"### {HANDOFF_DEVICE_TITLE}",
        f"_{HANDOFF_BOUNDARY}_",
        "",
        *_analysis_lines((analysis or {}).get("device_checks", "") if filled else None),
        _cell("status", HANDOFF_STATUS),
        "",
    ]


def handoff_chunk(
    atlas: Any,
    run_pair: str,
    finding: dict[str, Any],
    *,
    stamp: HandoffStamp | None = None,
    analysis: dict[str, str] | None = None,
    cap: int | None = None,
    reads: SameShapeReads | None = None,
) -> str:
    """One finding's hand-off block (Design B): the recorded judgment, the tmap facts for its
    subject shape, the two analysis placeholders a person fills, and the standing status. The block
    is self-contained text; the same text is served by get_diff_handoff and written by
    `review report --handoff`. ``stamp`` is the staleness context for same_shape_siblings; the MCP
    tool and the CLI pass the same one so the block reads identically either side.

    ``cap`` (default HANDOFF_BLOCK_CAP, JSON-string bytes) cuts the judgment and facts part, with a
    note naming the call that reads the rest; the placeholders and the status are never cut, and
    the basis line comes before the recorded rationale, so a long rationale never cuts it.
    ``analysis`` (the driver's document) fills the two placeholders with an agent's
    ``hypotheses`` / ``device_checks`` — a missing or blank one says the agent wrote nothing; the
    skeleton (None) leaves them for a person. The agent's texts do not count against ``cap``: the
    facts are cut where the skeleton cuts them, and the texts follow whole. Text tmap did not write
    (the rationale, the agent's texts) is fenced, and a firmware value on one of the block's own
    lines is inline code, so none of it can read as the block's own basis or status line; the
    heading's anchor_ref has its line breaks escaped (handoff_anchor_text).
    ``reads`` (same_shape_siblings.SameShapeReads) is the caller's holder for one pass over many
    blocks; handoff_blocks passes one."""
    from treasure_map.lib.query import file_diff as _fd

    if finding.get("subject_kind") in CANDIDATE_SUBJECTS:
        return candidate_chunk(atlas, finding, analysis=analysis, cap=cap)
    anchor = str(finding["anchor_ref"])
    kind = finding.get("subject_kind") or ""
    diff_id = finding.get("diff_id")
    lines = [
        f"## `{handoff_anchor_text(anchor)}`",
        "",
        _cell("subject", kind or "unknown"),
        _cell("recorded verdict", str(finding.get("verdict") or "")),
        _cell("recorded change kind", _finding_change_kind(finding)),
        _cell("basis", _finding_basis_line(finding)),
    ]
    rationale = str(finding.get("rationale") or "")
    if rationale:
        lines += _embedded("recorded rationale", rationale)
    else:
        lines.append(_cell("recorded rationale", "(none recorded)"))
    lines.append("")
    if kind in ("function_pair", "function_presence") and isinstance(diff_id, str):
        lines += _handoff_function_facts(
            atlas, diff_id, anchor, stamp, paired=kind == "function_pair", reads=reads
        )
    elif kind == "non_binary":
        runs = _fd.split_run_pair(atlas, run_pair)
        path = anchor.split("#non_binary#", 1)[1] if "#non_binary#" in anchor else ""
        if runs is None or not path:
            lines.append(_cell(_FILE, _unavailable("cannot resolve the file")))
            lines.append(_cell(_SHAPE, "not applicable (file)"))
            lines.append(_cell(_SIBLINGS, "not applicable (file)"))
        else:
            lines += _handoff_file_facts(atlas, runs[0], runs[1], path)
    elif kind == "binary_presence":
        fn = dr.split_presence_function(anchor)
        base = fn[0] if fn is not None else anchor
        side = base.split("#binary_presence#", 1)[1] if "#binary_presence#" in base else base
        lines += _handoff_binary_facts(
            atlas, run_pair, anchor, side, fn[1] if fn is not None else None, reads=reads
        )
    else:
        why = f"unknown subject kind {kind!r}" if kind else "no diff for this finding"
        lines.append(_cell(_CHANGE, _unavailable(why)))
        lines.append(_cell(_SHAPE, _unavailable(why)))
        lines.append(_cell(_SIBLINGS, _unavailable(why)))
    tail = _handoff_tail(analysis)
    # The room is the skeleton's: the agent's texts (the driver's document, written whole to a file,
    # never paged) do not count against the cap, so however long they are, the facts — the heading,
    # the subject, the basis — are cut exactly where the skeleton cuts them.
    skeleton_tail = tail if analysis is None else _handoff_tail(None)
    room = (HANDOFF_BLOCK_CAP if cap is None else cap) - sum(
        _json_len(x + "\n") for x in skeleton_tail
    )
    lines = _cap_lines(lines, room, _read_more(kind, run_pair, diff_id, anchor))
    return "\n".join(lines + tail) + "\n"


def candidate_findings(
    atlas: Any, run_id: str, refs: frozenset[str] | None, subject_kind: str
) -> list[dict[str, Any]]:
    """The candidates of ``run_id`` judged ``suspicious`` or ``exploitable`` — of ``refs`` only,
    when given — as hand-off findings, by anchor_ref: each with its recorded verdict, rationale,
    basis fields, who and when, and its review state as the candidate map reads it.

    WHATEVER their tier: a candidate a person judged by hand in the tail is in, so a lead does not
    leave the hand-off because of where the cut put it."""
    from treasure_map.lib.query import coverage as cov  # noqa: PLC0415

    marks = ",".join("?" * len(CANDIDATE_FINDING_VERDICTS))
    rows = atlas.execute(
        "SELECT anchor_ref, verdict, rationale, verdict_basis, attributed_to, updated_at "  # noqa: S608
        f"FROM overlay WHERE anchor_kind = 'evidence_ref' AND run_id = ? AND verdict IN ({marks}) "
        "ORDER BY anchor_ref",
        (run_id, *CANDIDATE_FINDING_VERDICTS),
    ).fetchall()
    index = cov.load_coverage_index(atlas) if rows else None
    out: list[dict[str, Any]] = []
    for ref, verdict, rationale, basis, who, at in rows:
        if refs is not None and ref not in refs:
            continue
        out.append(
            {
                "anchor_ref": str(ref),
                "subject_kind": subject_kind,
                "run_id": run_id,
                "verdict": verdict,
                "rationale": rationale,
                "verdict_basis": _json_obj(basis),
                "attributed_to": who,
                "updated_at": at,
                "review_state": index.state_for(str(ref)) if index is not None else None,
            }
        )
    return out


def presence_candidate_findings(atlas: Any, run_pair: str) -> list[dict[str, Any]]:
    """The candidates of the pair's one-sided binaries (either side, every tier) judged
    ``suspicious`` or ``exploitable`` (``candidate_findings``), by anchor_ref."""
    from treasure_map.lib.query import binary_presence as bp  # noqa: PLC0415
    from treasure_map.lib.query import file_diff as fd  # noqa: PLC0415
    from treasure_map.lib.query.diff_align import not_diffed_groups  # noqa: PLC0415

    runs = fd.split_run_pair(atlas, run_pair)
    if runs is None:
        return []
    presence = bp.find_presence(atlas, runs[0], runs[1], not_diffed_groups(atlas, *runs))
    by_run: dict[str, set[str]] = {}
    for b in presence.items:
        by_run.setdefault(b.run, set()).update(b.facts_by_ref)
    out: list[dict[str, Any]] = []
    for run, refs in sorted(by_run.items()):
        if refs:
            out += candidate_findings(atlas, run, frozenset(refs), PRESENCE_CANDIDATE_SUBJECT)
    out.sort(key=lambda f: str(f["anchor_ref"]))
    return out


def finding_counts(findings: list[dict[str, Any]]) -> tuple[int, int]:
    """``(changed_real findings, candidate findings)`` of a hand-off's findings."""
    cands = sum(1 for f in findings if f.get("subject_kind") in CANDIDATE_SUBJECTS)
    return len(findings) - cands, cands


def _candidate_fact_lines(atlas: Any, ref: str) -> list[str]:
    """A candidate's facts as explain_candidate reads them: where it is, its sink and source, every
    dimension's state and value, and the first sink argument provenance entries — tmap's facts,
    never a conclusion. A candidate that no longer resolves says so."""
    from treasure_map.lib.query import explain_candidate as _explain  # noqa: PLC0415

    try:
        # These lines print each layer's state and value alone, so the read-time evidence rows
        # (and the analysis.db they open) are not read: every block, on every page, would pay.
        ex = _explain(atlas, ref, read_facts=False)
    except Exception as exc:  # noqa: BLE001 -- a cell that cannot be read states its reason
        return [_cell(_CANDIDATE, _unavailable(_short_error(exc)))]
    if ex is None:
        return [_cell(_CANDIDATE, _unavailable("no candidate carries this evidence_ref now"))]
    c = ex.candidate
    lines = [
        f"- {_CANDIDATE}:",
        f"  - binary: {_inline(c.binary_path or 'unknown')}",
        f"  - function: {_inline(c.function or 'unknown')}",
        f"  - sink: {_inline(c.sink_anchor or 'unknown')} (class {_inline(c.sink_class)})",
        f"  - source: {_inline(ex.source_class)} / {_inline(ex.source_kind)}",
        f"  - entry reach: {_inline(c.entry_reach)}",
        f"- {_DIMENSIONS}:",
    ]
    for d in ex.dimensions:
        lines.append(f"  - {d.name}: {_inline(f'{d.state}:{d.value}')}")
    summary = list(ex.sink_arg_provenance_summary or ())
    if summary:
        lines.append(f"- {_PROVENANCE}: {len(summary)}")
        for s in summary[:_PROVENANCE_SHOWN]:
            lines.append(f"  - {_inline(json.dumps(s, sort_keys=True, default=str))}")
        if len(summary) > _PROVENANCE_SHOWN:
            lines.append(
                f"  - ... {len(summary) - _PROVENANCE_SHOWN} more: "
                + _inline(f'get_sink_provenance(evidence_ref="{ref}", sink_idx=<idx>)')
            )
    else:
        lines.append(_cell(_PROVENANCE, "none recorded"))
    copy_path = list(ex.copy_path_provenance_summary or ())
    if copy_path:
        # A copy / path candidate's own source records: at most a few, never cut.
        lines.append(f"- {_COPY_PATH_PROVENANCE}: {len(copy_path)}")
        for s in copy_path:
            lines.append(f"  - {_inline(json.dumps(s, sort_keys=True, default=str))}")
    return lines


def candidate_chunk(
    atlas: Any,
    finding: dict[str, Any],
    *,
    analysis: dict[str, str] | None = None,
    cap: int | None = None,
) -> str:
    """One candidate's hand-off block — THE one assembly, shared by a scan's hand-off
    (get_scan_handoff) and a run pair's for its one-sided binaries' candidates (every face of it:
    get_diff_handoff, the driver's document, the command line's file): the recorded judgement
    (verdict, rationale, the chain and verification gaps when recorded, who and when, the review
    state), explain_candidate's facts, the two analysis placeholders and the standing status.
    Cut at ``cap`` (default HANDOFF_BLOCK_CAP) as a finding block is; the placeholders and the
    status are never cut."""
    anchor = str(finding["anchor_ref"])
    kind = str(finding.get("subject_kind") or SCAN_CANDIDATE_SUBJECT)
    basis = finding.get("verdict_basis") or {}
    state = finding.get("review_state")
    lines = [
        f"## `{handoff_anchor_text(anchor)}`",
        "",
        _cell("subject", kind),
        _cell("recorded verdict", str(finding.get("verdict") or "")),
        _cell("recorded by", _val(finding.get("attributed_to"))),
        _cell("recorded at", _val(finding.get("updated_at"))),
        _cell("review state", _val(state)),
        _cell(
            "basis",
            "current"
            if state == "concluded"
            else f"MOVED or unsettled ({_val(state)}); re-read before relying on it",
        ),
    ]
    rationale = str(finding.get("rationale") or "")
    if rationale:
        lines += _embedded("recorded rationale", rationale)
    else:
        lines.append(_cell("recorded rationale", "(none recorded)"))
    chain = basis.get("chain") if isinstance(basis, dict) else None
    if chain:
        lines += _embedded("recorded chain", str(chain))
    gaps = basis.get("verification_gaps") if isinstance(basis, dict) else None
    if isinstance(gaps, list) and gaps:
        lines.append(f"- recorded verification gaps: {len(gaps)}")
        lines += [f"  - {_inline(str(g))}" for g in gaps]
    lines.append("")
    lines += _candidate_fact_lines(atlas, anchor)
    tail = _handoff_tail(analysis)
    skeleton_tail = tail if analysis is None else _handoff_tail(None)
    room = (HANDOFF_BLOCK_CAP if cap is None else cap) - sum(
        _json_len(x + "\n") for x in skeleton_tail
    )
    more = _inline(f'explain_candidate(evidence_ref="{anchor}")')
    lines = _cap_lines(lines, room, more)
    return "\n".join(lines + tail) + "\n"


def candidate_open_chunk(
    atlas: Any, ref: str, verdict: str | None, *, cap: int | None = None
) -> str:
    """One open item of a scan's hand-off: a tier 1 candidate judged ``inconclusive`` — read and
    left open — with explain_candidate's facts. No placeholders and no status: it is listed for a
    person to pick up, not handed off."""
    lines = [
        f"## open item: `{handoff_anchor_text(ref)}`",
        "",
        _cell("subject", SCAN_CANDIDATE_SUBJECT),
        _cell("recorded verdict", _val(verdict)),
        "",
        *_candidate_fact_lines(atlas, ref),
        "",
    ]
    more = _inline(f'explain_candidate(evidence_ref="{ref}")')
    lines = _cap_lines(lines, HANDOFF_BLOCK_CAP if cap is None else cap, more)
    return "\n".join(lines) + "\n"


def scan_handoff_header(dec: dict[str, Any], n_findings: int, n_open: int) -> str:
    """A scan hand-off's header (the declaration ``dec`` it is served under): the tier 2 still
    undisposed and where tier 1's unread part sat, how the tier 1 members were judged, the read
    gate count, the tail by predicate, the named gaps — counts, never a ruling — and how many
    blocks follow."""
    t1, t2 = dec["tier_1"], dec["tier_2"]
    judged = ", ".join(f"{v} {n}" for v, n in t1["disposed_by_verdict"].items()) or "none"
    tail = ", ".join(f"{p} {n}" for p, n in dec["tail"]["by_predicate"].items())
    return (
        f"# Scan hand-off for {dec['run_id']}\n\n"
        f"_{n_findings} candidate(s) judged {_LEADS}, any tier. Each block "
        "carries tmap's facts and the recorded judgment; the analysis is for a person to fill. "
        f"{HANDOFF_BOUNDARY}_\n\n"
        f"_{n_open} tier 1 candidate(s) judged {_OPEN_VERDICT} listed as open items after "
        "them._\n\n"
        f"_Tier 1: {t1['disposed']}/{t1['members']} disposed — by verdict: {judged}; read gate "
        f"not applicable to {dec['read_gate_unverifiable']}. Tier 2: {t2['undisposed']} of "
        f"{t2['members']} not disposed. Tail: {dec['tail']['members']} counted ({tail}). Named "
        f"gaps: {', '.join(dec['not_seen'])}._\n\n"
        f"_{dec['unread_not_unfound']}_\n\n"
    )


def handoff_findings(
    atlas: Any,
    run_pair: str,
    *,
    file_staleness: Callable[[str, str], dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """The pair's changed_real findings, ordered by anchor_ref (a stable paging order), each with
    its review_state and basis as list_overlays reads them — then the one-sided binaries'
    candidates judged suspicious or exploitable (``presence_candidate_findings``). Only this
    pair's judgements are read and only their diffs' views built — no review_progress.
    ``file_staleness`` is the caller's reading of the two runs for the file and binary_presence
    judgements (the MCP server's stale-run gate, or local_handoff_context's); without it they read
    needs_recheck."""
    from treasure_map.lib.query import diff_annotations as da

    res = da.list_diff_overlays(
        atlas,
        verdict="changed_real",
        run_id=run_pair,
        progress=False,
        file_staleness=file_staleness,
    )
    rows = [r for r in res.get("overlays", []) if r.get("run_id") == run_pair]
    rows.sort(key=lambda r: str(r["anchor_ref"]))
    # The one-sided binaries' candidates judged suspicious or exploitable follow, as findings of
    # their own (candidate_chunk): appended HERE, the one reading every face of the hand-off calls,
    # so the MCP pages, the driver's document (whose texts may name them) and the command line's
    # file all carry them.
    return rows + presence_candidate_findings(atlas, run_pair)


def handoff_report(
    atlas: Any,
    run_pair: str,
    *,
    file_staleness: Callable[[str, str], dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """The pair's review report at the default k — what the hand-off's header states (how the
    disposed subjects were judged, and whether the must-read set is done). ``file_staleness`` is
    the same reading of the two runs the findings are read with; without it they read current.
    Each hand-off (the MCP pages, the command line's file, the driver's document) reads it once,
    on the atlas as it is then, so the same state gives the same header."""
    from treasure_map.lib.query import file_diff as fd

    runs = fd.split_run_pair(atlas, run_pair)
    if runs is None:
        raise ValueError(f"run pair {run_pair!r} does not name two runs of this atlas")
    staleness = (
        file_staleness(*runs)
        if file_staleness is not None
        else {"source_stale": False, "source_stale_reason": None}
    )
    review = ru.review_pair(
        atlas, runs[0], runs[1], k=ru.DEFAULT_K, pair_staleness=staleness, server_commit=None
    )
    return review.report


def handoff_header(
    run_pair: str, n_findings: int, rep: dict[str, Any], *, open_items: int, candidates: int = 0
) -> str:
    """The document's header line, served as its own first page by get_diff_handoff so the CLI file
    and the MCP pages are the same text. ``rep`` is the pair's report at the default k
    (``handoff_report``): the header counts its disposed subjects by verdict and, when the
    must-read set is not done, says the hand-off is a partial one (the MCP tool serves none then;
    the command line writes it for a person). ``open_items`` is how many change_inconclusive
    blocks follow the findings (handoff_open_items). ``candidates`` is how many of the one-sided
    binaries' candidates judged suspicious or exploitable follow the changed_real findings
    (``finding_counts``); the line saying so states the one-sided candidates' counts as the
    report reads them (``presence_candidates``)."""
    v = rep["verdicts"]["disposed"]
    n = sum(v.values())
    without = f" / {v['without_verdict']} without a verdict" if v["without_verdict"] else ""
    mr = rep["must_read"]
    partial = (
        ""
        if rep["must_read_complete"]
        else (
            "_must_read_complete false: a PARTIAL hand-off, not the official one — "
            f"{mr['members'] - mr['members_disposed']} must-read member(s) not disposed._\n\n"
        )
    )
    return (
        f"# Findings hand-off for {run_pair}\n\n"
        f"_{n_findings} changed_real finding(s). Each block carries tmap's facts and the "
        f"recorded judgment; the analysis is for a person to fill. {HANDOFF_BOUNDARY}_\n\n"
        f"_{open_items} change_inconclusive judgement(s) listed as open items after the "
        "findings._\n\n"
        f"_Of {n} disposed subjects: {v['changed_real']} changed_real / "
        f"{v['no_real_change']} no_real_change / {v['change_inconclusive']} "
        f"change_inconclusive{without}._\n\n"
        f"{_candidates_line(rep, candidates)}"
        f"{partial}"
        f"_{PAIR_SIDES}_\n\n"
    )


def _candidates_line(rep: dict[str, Any], candidates: int) -> str:
    """The header's line on the one-sided binaries' candidates: how the scan reading put them
    (tier 1, tier 2, the tail by predicate), how far each tier is disposed and how, the binaries
    holding no tier 1 candidate, and how many blocks follow — or nothing when there is none."""
    pc = rep.get("presence_candidates") or {}
    if not (pc.get("tier_1") or pc.get("tier_2") or pc.get("tail") or candidates):
        return ""
    tail = ", ".join(f"{p} {n}" for p, n in (pc.get("tail_by_predicate") or {}).items())
    judged = ", ".join(f"{v} {n}" for v, n in (pc.get("disposed_by_verdict") or {}).items() if n)
    return (
        f"_One-sided binaries' candidates, read as their own run's scan reads them: tier 1 "
        f"{pc.get('tier_1_disposed', 0)}/{pc.get('tier_1', 0)} disposed, tier 2 "
        f"{pc.get('tier_2_disposed', 0)}/{pc.get('tier_2', 0)}, tail {pc.get('tail', 0)} counted "
        f"({tail}); judged: {judged or 'none'}; binaries with no tier 1 candidate: "
        f"{pc.get('binaries_without_tier_1', 0)}. {candidates} judged {_LEADS} "
        "follow the changed_real findings, each awaiting human verification._\n\n"
    )


def handoff_blocks(
    atlas: Any,
    run_pair: str,
    findings: list[dict[str, Any]],
    *,
    stamp: HandoffStamp | None = None,
    analysis: dict[str, dict[str, str]] | None = None,
) -> list[str]:
    """One block per finding, in the findings' order. ``analysis`` maps an anchor_ref to the agent's
    two texts (the driver's document); with it, a finding the map does not name says the agent
    wrote nothing for it. The blocks are one pass: each diff's view (and each side's calls) that
    the same-shape cells read is built once for all of them, and dropped when the pass ends."""
    from treasure_map.lib.query import same_shape_siblings as _sss

    reads = _sss.SameShapeReads()
    return [
        handoff_chunk(
            atlas,
            run_pair,
            f,
            stamp=stamp,
            analysis=None if analysis is None else analysis.get(str(f["anchor_ref"]), {}),
            reads=reads,
        )
        for f in findings
    ]


# ── the open items: the change_inconclusive judgements, after the findings ─────────────────────


def _json_obj(raw: Any) -> dict[str, Any]:
    try:
        data = json.loads(raw) if raw else {}
    except (TypeError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _open_history(atlas: Any, anchor: str) -> list[dict[str, Any]]:
    """Every write and delete overlay_history records on ``anchor`` but the one its current
    judgement is (the last write), in order — a cleared round included: ``{history_id, at, event,
    verdict, attributed_to}``, a delete's verdict the one it took away. A blind shadow is not a
    write and is not listed."""
    rows = atlas.execute(
        "SELECT id, at, event, before, after, attributed_to FROM overlay_history "
        "WHERE anchor_kind = 'diff_subject' AND anchor_ref = ? "
        "AND event IN ('insert', 'update', 'delete') ORDER BY id",
        (anchor,),
    ).fetchall()
    writes = [i for i, r in enumerate(rows) if r[2] in ("insert", "update")]
    current = writes[-1] if writes else None
    out = []
    for i, r in enumerate(rows):
        if i == current:
            continue
        side = _json_obj(r[3] if r[2] == "delete" else r[4])
        out.append(
            {
                "history_id": r[0],
                "at": r[1],
                "event": r[2],
                "verdict": side.get("verdict"),
                "attributed_to": r[5],
            }
        )
    return out


def handoff_open_items(
    atlas: Any,
    run_pair: str,
    *,
    file_staleness: Callable[[str, str], dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """The pair's change_inconclusive judgements — the subjects the review left open — ordered by
    anchor_ref, each as list_diff_overlays reads it (review_state, basis) with its ``history``
    (``_open_history``). Read like handoff_findings: only this pair's judgements, and only the
    views they are read against."""
    from treasure_map.lib.query import diff_annotations as da

    res = da.list_diff_overlays(
        atlas,
        verdict="change_inconclusive",
        run_id=run_pair,
        progress=False,
        file_staleness=file_staleness,
    )
    rows = [r for r in res.get("overlays", []) if r.get("run_id") == run_pair]
    rows.sort(key=lambda r: str(r["anchor_ref"]))
    for r in rows:
        r["history"] = _open_history(atlas, str(r["anchor_ref"]))
    return rows


def _open_pairing_lines(atlas: Any, diff_id: str, anchor: str) -> list[str]:
    """A function_pair open item's pairing facts, as get_diff_patch_view(diff_id, entry_id=anchor)
    gives them: its pairing component and the review state of each claim when it is in one (or is
    an alternative entry itself), else its alternative pairings — each one's via, direction, target
    and evidence count. Nothing when the entry has none."""
    entry, why = _view_entry(atlas, diff_id, anchor)
    if entry is None:
        return [_cell(_OPEN_ALT, _unavailable(why))]
    pc = entry.get("pairing_correction")
    if isinstance(pc, dict):
        # A member of a pairing component, or an alternative entry: the component and where each
        # of its claims stands.
        states = pc.get("claim_review_states") or {}
        lines = [f"- {_COMPONENT}: {_val(pc.get('component_id'))}"]
        for claim in pc.get("claims") or []:
            lines.append(f"  - claim {_inline(claim)}: {_val(states.get(claim))}")
        return lines
    items = entry.get("alt_pairings") or []
    if not items:
        withheld = entry.get("alt_pairings_withheld")
        return [_cell(_OPEN_ALT, _unavailable(f"withheld: {withheld}"))] if withheld else []
    lines = [f"- {_OPEN_ALT}: {len(items)}"]
    for i in items:
        lines.append(
            f"  - via {_val(i.get('via'))}, {_val(i.get('direction'))} "
            f"{_inline(_val(i.get('target_addr')))}, evidence {_val(i.get('evidence_count'))}"
        )
    return lines


def handoff_open_chunk(
    atlas: Any, run_pair: str, item: dict[str, Any], *, cap: int | None = None
) -> str:
    """One open item's block: the change_inconclusive judgement as recorded (who, when, its review
    state now, its basis as a finding block reads it, the rationale), a function pair's alternative
    pairings, and every earlier write and delete on its anchor. No analysis placeholders and no
    status: it is listed for a person to pick up, not handed off. Cut at ``cap`` (default
    HANDOFF_BLOCK_CAP) as a finding block is."""
    anchor = str(item["anchor_ref"])
    kind = item.get("subject_kind") or ""
    diff_id = item.get("diff_id")
    lines = [
        f"## open item: `{handoff_anchor_text(anchor)}`",
        "",
        _cell("subject", kind or "unknown"),
        _cell("recorded verdict", str(item.get("verdict") or "")),
        _cell("recorded by", _val(item.get("attributed_to"))),
        _cell("recorded at", _val(item.get("updated_at"))),
        _cell("review state", _val(item.get("review_state"))),
        # The same reading a finding block's basis line gives: a dangling judgement says so.
        _cell("basis", _finding_basis_line(item)),
    ]
    rationale = str(item.get("rationale") or "")
    if rationale:
        lines += _embedded("recorded rationale", rationale)
    else:
        lines.append(_cell("recorded rationale", "(none recorded)"))
    if kind == "function_pair" and isinstance(diff_id, str):
        lines += _open_pairing_lines(atlas, diff_id, anchor)
    history = item.get("history") or []
    if history:
        lines.append(f"- {_OPEN_HISTORY}: {len(history)}")
        for h in history:
            lines.append(
                f"  - {_val(h.get('at'))} {_val(h.get('event'))} {_val(h.get('verdict'))} "
                f"({_val(h.get('attributed_to'))})"
            )
    else:
        lines.append(_cell(_OPEN_HISTORY, "(none recorded)"))
    lines.append("")
    room = HANDOFF_BLOCK_CAP if cap is None else cap
    lines = _cap_lines(lines, room, _read_more(kind, run_pair, diff_id, anchor))
    return "\n".join(lines) + "\n"


def handoff_open_blocks(atlas: Any, run_pair: str, items: list[dict[str, Any]]) -> list[str]:
    """One block per open item, in the items' order."""
    return [handoff_open_chunk(atlas, run_pair, i) for i in items]
