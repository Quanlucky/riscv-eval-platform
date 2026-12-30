#!/usr/bin/env python3
"""scripts/format_pr_scorecard.py -- 将多核打榜 JSON 渲染为参赛者友好的 PR 成绩单 Markdown。

用途：
  1. 在 GitHub Actions Step Summary 与 PR 自动评论区清晰展示：
     - 总分（综合分 / 同频速度分 / 功能合规分 / 代码密度分）及明确的「满分 / 基线标杆」；
     - 性能基准组（CoreMark + Embench-IoT）逐题得分（相对基线 100.0 标杆 + 直观评级 + 优势/瓶颈摘要）；
     - 功能合规组（riscv-tests + custom）逐题得分（每项满分 1/1，汇总满分 100.0，失败项高亮定位）；
     - 硬件 ISA 探针核验结果与离线 report.html 报告下载入口。

用法示例：
  python3 scripts/format_pr_scorecard.py \
    --compare-json build/compare_ibex_vs_vexriscv.json \
    --core vexriscv \
    --isa-probe build/vexriscv/isa_probe.json \
    --artifact-name vexriscv-ci-leaderboard-report \
    --out build/vexriscv/pr_scorecard.md
"""

from __future__ import annotations

import argparse
import json
import math
import re
import sys
from pathlib import Path
from typing import Any

HIDDEN_ALIAS_RE = re.compile(r"^hidden_(?:perf|func)_(?:\d{2,}|[0-9a-f]{8})$")
SCORING_PERF_TRACKS = ("compute", "control", "memory")
PERF_TRACK_ORDER = ("compute", "control", "memory", "e2e_ref", "composite")
PERF_TRACK_LABELS_ZH = {
    "compute": "计算赛道 (`compute`)",
    "control": "控制流赛道 (`control`)",
    "memory": "访存赛道 (`memory`)",
    "e2e_ref": "端到端参考组 (`e2e_ref` · 不计权)",
    "composite": "综合赛道 (`composite` · 历史兼容)",
}


def _sanitize_md_inline(text: Any, max_len: int = 140) -> str:
    """清洗写入 Markdown 表格与正文的非受控文本，防止表格破坏、HTML 注释/标签注入及 @mention 滥发。"""
    s = re.sub(r"[\x00-\x1f\x7f]+", " ", str(text or "")).strip()
    if not s:
        return "-"
    if len(s) > max_len:
        s = s[: max(1, max_len - 3)] + "..."
    s = (
        s.replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace("|", "\\|")
        .replace("`", "'")
        .replace("@", "@\u200b")
    )
    return s


def _safe_float_score(raw: Any) -> float | None:
    if raw is None or isinstance(raw, bool):
        return None
    try:
        val = float(str(raw).strip())
    except (TypeError, ValueError):
        return None
    if not math.isfinite(val) or val < 0.0 or val > 1_000_000.0:
        return None
    return val


def _build_hidden_alias_map(rows: list[dict[str, Any]], target_core: str) -> dict[str, str]:
    perf_real: set[str] = set()
    func_real: set[str] = set()
    alias_map: dict[str, str] = {}
    used_p: set[str] = set()
    used_f: set[str] = set()
    for r in rows:
        tr = r.get(target_core) or {}
        is_h = (
            r.get("visibility") == "hidden"
            or tr.get("visibility") == "hidden"
            or str(tr.get("rel_dir", "")).startswith("<hidden>")
        )
        if not is_h:
            continue
        rn = str(r.get("name") or "")
        if HIDDEN_ALIAS_RE.match(rn):
            alias_map[rn] = rn
            (used_p if rn.startswith("hidden_perf_") else used_f).add(rn)
        elif r.get("suite") == "bench":
            perf_real.add(rn)
        else:
            func_real.add(rn)
    ip = 1
    for rn in sorted(perf_real):
        while f"hidden_perf_{ip:02d}" in used_p:
            ip += 1
        alias_map[rn] = f"hidden_perf_{ip:02d}"
        used_p.add(alias_map[rn])
        ip += 1
    if_idx = 1
    for rn in sorted(func_real):
        while f"hidden_func_{if_idx:02d}" in used_f:
            if_idx += 1
        alias_map[rn] = f"hidden_func_{if_idx:02d}"
        used_f.add(alias_map[rn])
        if_idx += 1
    return alias_map


def rate_perf_score(score: float | None, status: str) -> str:
    if status in ("SKIP_INCOMPATIBLE", "SKIP_FUNC_GATE"):
        return "⏭️ 跳过"
    if status != "PASS" or score is None:
        return "❌ 失败"
    if score >= 105.0:
        return f"🔥 显著超越 (+{score - 100.0:.1f}%)"
    if score >= 100.0:
        return f"🚀 超越基线 (+{score - 100.0:.1f}%)"
    if score >= 85.0:
        return "✅ 接近基线"
    if score >= 50.0:
        return "🟡 中等"
    return "🔴 明显落后"


def render_scorecard(
    cmp_doc: dict[str, Any],
    target_core: str,
    isa_probe: dict[str, Any] | None = None,
    provenance_doc: dict[str, Any] | None = None,
    run_url: str = "",
    artifact_name: str = "",
    comment_marker: str = "",
) -> str:
    baseline = cmp_doc.get("baseline", "")
    leaderboard = cmp_doc.get("leaderboard", [])
    lb_by_core = {e["core"]: e for e in leaderboard}
    target_lb = lb_by_core.get(target_core)
    base_lb = lb_by_core.get(baseline)
    if target_lb is None:
        raise ValueError(f"compare JSON 中未找到目标核 '{target_core}'（可用：{list(lb_by_core.keys())}）")

    rows = cmp_doc.get("rows", [])
    perf_rows = [r for r in rows if r.get("suite") == "bench"]
    func_rows = [r for r in rows if r.get("suite") != "bench"]
    has_hidden = bool(cmp_doc.get("has_hidden", False)) or any(r.get("visibility") == "hidden" for r in rows)
    hidden_alias_map = _build_hidden_alias_map(rows, target_core)

    def _is_hidden_row(r: dict[str, Any], tr: dict[str, Any]) -> bool:
        return (
            r.get("visibility") == "hidden"
            or tr.get("visibility") == "hidden"
            or str(tr.get("rel_dir", "")).startswith("<hidden>")
        )

    def _public_name(r: dict[str, Any], tr: dict[str, Any]) -> str:
        raw_n = str(r.get("name") or "")
        return hidden_alias_map.get(raw_n, raw_n) if _is_hidden_row(r, tr) else raw_n

    def _safe_reason(r: dict[str, Any], tr: dict[str, Any]) -> str:
        st = tr.get("status", "")
        raw = tr.get("reason") or "-"
        if _is_hidden_row(r, tr) and st not in ("PASS", "SKIP_INCOMPATIBLE", "SKIP_FUNC_GATE"):
            return "hidden test failed (details redacted)"
        return _sanitize_md_inline(raw, max_len=140)

    cert = target_lb.get("certification", "UNVERIFIED")
    if cert == "CERTIFIED":
        cert_badge = f"✅ **CERTIFIED（正式上榜 · 名次 #{target_lb.get('rank')}）**"
    elif cert == "DISQUALIFIED":
        raw_bad = target_lb.get("failed_func_tests") or target_lb.get("failed_perf_tests") or []
        pub_bad: list[str] = []
        hid_bad_cnt = 0
        for x in raw_bad:
            sx = str(x)
            if sx in hidden_alias_map or HIDDEN_ALIAS_RE.match(sx):
                hid_bad_cnt += 1
            else:
                pub_bad.append(_sanitize_md_inline(sx, max_len=64))
        if hid_bad_cnt > 0:
            pub_bad.append(f"隐藏项 ({hid_bad_cnt})")
        bad_s = "、".join(f"`{x}`" for x in pub_bad) if pub_bad else "存在失败项"
        cert_badge = f"⚠️ **DISQUALIFIED（未过功能门禁·仅性能参考，失败项：{bad_s}）**"
    else:
        cert_badge = "ℹ️ **UNVERIFIED（未含功能合规组）**"

    if isa_probe:
        p_st = isa_probe.get("status", "UNKNOWN")
        p_prof = isa_probe.get("detected_profile") or target_lb.get("isa_profile", "-")
        p_icon = "✅" if p_st == "VERIFIED" else ("⚠️" if p_st == "WARN_UNDECLARED" else "❌")
        probe_str = f"{p_icon} `{p_st}`（硬件实测 `{p_prof}`）"
    else:
        probe_str = f"`{target_lb.get('isa_profile', '-')}`"

    def _fmt_score_vs_100(val: float | None, is_capped_100: bool = False) -> str:
        if val is None:
            return "-"
        if is_capped_100:
            return f"**{val:.1f} / 100.0**"
        return f"**{val:.1f}**（基线 `100.0`）"

    has_cm3 = any(e.get("coremark_o3") is not None for e in leaderboard)

    def _fmt_cm(lb: dict[str, Any] | None) -> str:
        if not lb:
            return "-"
        c2 = f"{lb['coremark_o2']:.3f}" if lb.get("coremark_o2") is not None else "-"
        if has_cm3:
            c3 = f"{lb['coremark_o3']:.3f}" if lb.get("coremark_o3") is not None else "-"
            return f"`{c2}` / `{c3}`"
        return f"`{c2}`"

    func_compat_den = max(0, target_lb.get("func_total_count", 0) - target_lb.get("func_skip_count", 0))
    func_pass_cnt = target_lb.get("func_pass_count", 0)
    perf_ratio = target_lb.get("cycle_ratio_all_common")
    perf_ratio_s = f"`{perf_ratio:.2f}x`" if perf_ratio is not None else "-"

    std_cls = target_lb.get("standard_isa_class") or target_lb.get("isa_profile", "-")
    cm_row_lbl = "**CoreMark (`-O2` / `-O3`, 仿真估算\\*)**" if has_cm3 else "**CoreMark (统一 `-O2`, 仿真估算\\*)**"

    prov_header_line = ""
    if provenance_doc:
        up = provenance_doc.get("upstream_rtl") or {}
        snap = provenance_doc.get("snapshot") or {}
        p_att = provenance_doc.get("attestation_status", "reproducible_local")
        p_ic = "✅" if p_att in ("verified_ci", "reproducible_local") else "⚠️"
        snap_s = f" · 只读快照 `{snap.get('archive_filename')}`" if isinstance(snap, dict) and snap.get("archive_filename") else ""
        prov_header_line = (
            f"- **场景 A 可信溯源**：{p_ic} `{p_att}`（Commit `{str(up.get('pinned_commit', ''))[:12]}` · "
            f"`rtl_tree_sha256={str(up.get('rtl_tree_sha256', ''))[:12]}...`{snap_s}）"
        )

    perf_total_cnt = int(target_lb.get("perf_total_count") or len(perf_rows))
    perf_basis = target_lb.get("perf_basis") or ("perf_bench" if perf_total_cnt > 0 else "all_common_fallback")
    is_perf_fallback = (perf_total_cnt == 0) or (perf_basis != "perf_bench")
    mem_delay_cycles = int(cmp_doc.get("memory_delay_cycles") or (cmp_doc.get("fairness_contract") or {}).get("memory_delay_cycles") or 0)
    marker_line = comment_marker.strip() or f"<!-- riscv-eval-scorecard:{target_core} -->"
    safe_target_disp = _sanitize_md_inline(target_lb.get("display_name", target_core), max_len=100)
    safe_base_disp = _sanitize_md_inline(base_lb.get("display_name", baseline) if base_lb else baseline, max_len=100)
    if is_perf_fallback:
        heading = f"## 📋 PR 初审评测成绩单：`{target_core}` ({safe_target_disp})"
        composite_label = "**性能参考分 (`Overall`, 功能集回退)**"
        composite_note = "基于公开功能集周期比回退估算（未含私有性能基准，非正式总榜分）"
        perf_note = f"未挂载性能基准组（`0` 项），暂按公开功能集公共周期比回退参考（本核 {perf_ratio_s}）"
        density_note = "独立诊断列（未挂载性能基准组，暂按基线 `100.0` 占位，不参与排名）"
        stage_notice = [
            "",
            "> ℹ️ **评测阶段说明**：本次运行未挂载私有性能基准集（性能组 `0` 项，例如外部 Fork PR 阶段出于防作弊隔离不注入私有 Secrets）。下表性能分为基于公开 L1 功能测试周期比的**初审回退参考分**，不代表正式性能总榜成绩；PR 经审核并入 `main` 后，平台将自动挂载私有性能基准集运行完整正式打榜并回帖正式成绩单。",
        ]
    else:
        heading = f"## 🏆 自动打榜评测成绩单：`{target_core}` ({safe_target_disp})"
        composite_label = "**性能总分 (`Overall Perf`, 两级几何平均)**"
        mem_hint = f"；访存赛道含 `lat=0` + `lat={mem_delay_cycles}` 双延迟几何合成" if mem_delay_cycles > 0 else ""
        composite_note = f"三赛道等权两级加权几何平均 `(S_compute · S_control · S_memory)^(1/3)`（严格基线无关，超 `100` 优于基线{mem_hint}）"
        perf_note = f"基于 `{perf_total_cnt}` 项性能基准按正交三赛道两级聚合（综合等效周期比 {perf_ratio_s}，越低越快）"
        density_note = "独立诊断列（性能组 `.text` 体积反比，彻底剥离主榜排名，防启动代码翻盘）"
        stage_notice = []

    pareto_flag = target_lb.get("pareto_optimal")
    arch_tag = target_lb.get("arch_profile_tag")
    target_badges = target_lb.get("track_badges") or []
    badge_bits = [f"{b.get('icon', '')} {b.get('label', '')}".strip() for b in target_badges]
    if pareto_flag:
        badge_bits.insert(0, "⭐ 帕累托最优前沿")
    if arch_tag:
        badge_bits.append(str(arch_tag))
    profile_line = f"- **微架构画像与单项荣誉**：{' · '.join(badge_bits)}" if badge_bits else ""

    min_tk = target_lb.get("min_track_name")
    min_sc = target_lb.get("min_track_score")
    bal_r = target_lb.get("balance_ratio")
    min_track_row = []
    if min_sc is not None and min_tk:
        bal_s = f"（均衡度 `min/max = {bal_r:.3f}`）" if bal_r is not None else ""
        min_track_row = [
            f"| **短板赛道 (`Min-Track`)** | **{min_sc:.1f}** (`{min_tk}`) | 均衡度越接近 `1.000` 越均衡 | 透明呈现最弱能力维度{bal_s} |"
        ]

    e2e_score = (target_lb.get("perf_track_scores") or {}).get("e2e_ref")
    e2e_total = ((target_lb.get("perf_track_details") or {}).get("e2e_ref") or {}).get("total")
    e2e_cnt_s = f"{e2e_total} 项" if e2e_total else "多款"
    e2e_div = target_lb.get("e2e_divergence_pct")
    e2e_signed = target_lb.get("e2e_signed_delta_pct")
    e2e_notice = bool(target_lb.get("e2e_divergence_notice"))
    e2e_hint = target_lb.get("e2e_divergence_hint")
    e2e_cons = cmp_doc.get("e2e_consistency") if isinstance(cmp_doc.get("e2e_consistency"), dict) else None
    e2e_row = []
    if e2e_score is not None:
        div_tail = ""
        if e2e_div is not None:
            sgn = "+" if (e2e_signed or 0.0) >= 0 else ""
            div_tail = f"；相对三赛道偏离 `Δ_e2e = {float(e2e_div):.1f}%` ({sgn}{float(e2e_signed or 0.0):.1f}%)"
            if e2e_notice:
                div_tail += " ℹ️"
        if e2e_cons and e2e_cons.get("spearman_eligible") and e2e_cons.get("spearman_rho") is not None:
            div_tail += f"；多核 Spearman `ρ = {float(e2e_cons['spearman_rho']):.4f}` (n={e2e_cons.get('formal_sample_count')})"
        e2e_row = [
            f"| **端到端参考组 (`e2e_ref`)** | {_fmt_score_vs_100(e2e_score)} | 基线 `{baseline}` = **`100.0`**（不计权） | {e2e_cnt_s}端到端混合负载聚合参考，不参与主榜加权{div_tail} |"
        ]
    e2e_notice_block = (
        ["", f"> {e2e_hint}"]
        if (e2e_notice and isinstance(e2e_hint, str) and e2e_hint.strip())
        else []
    )

    hf_tot = int(target_lb.get("hidden_func_total_count") or 0)
    hf_pass = int(target_lb.get("hidden_func_pass_count") or 0)
    hf_skip = int(target_lb.get("hidden_func_skip_count") or 0)
    hf_fail = int(target_lb.get("hidden_func_fail_count") or 0)
    hf_den = max(0, hf_tot - hf_skip)
    hf_row = []
    if hf_tot > 0:
        hf_pct = round(100.0 * hf_pass / hf_den, 1) if hf_den > 0 else None
        hf_status = "✅ 全通" if (hf_fail == 0 and hf_den > 0 and hf_pass == hf_den) else f"❌ 失败 {hf_fail} 项"
        hf_row = [
            f"| **🔒 L1.5 隐藏功能门禁 (`hidden_func`)** | {_fmt_score_vs_100(hf_pct, is_capped_100=True)} | **0/1 防过拟合硬门禁** | 隐藏功能测试 `{hf_pass} / {hf_den}` 通过（{hf_status}，不暴露单题名与签名明细） |"
        ]

    overall_val = target_lb.get("overall_perf_score") if target_lb.get("overall_perf_score") is not None else target_lb.get("composite_score")

    lines: list[str] = [
        marker_line,
        heading,
        "",
        f"- **对比基线核**：`{baseline}`（{safe_base_disp}，基线标杆 = `100.0 分` / `1.00x`）",
        f"- **标准榜归属分榜**：`{std_cls}` 标准榜（统一 `-O2` 编译 · 统一 MMIO `TIMER_MTIME` 计时 · 两级层次化几何平均）",
        f"- **硬件 ISA 探针**：{probe_str}",
        *([prov_header_line] if prov_header_line else []),
        f"- **合规认证与上榜状态**：{cert_badge}",
        *([profile_line] if profile_line else []),
        *stage_notice,
        *e2e_notice_block,
        "",
        "### 一、总分与多目标画像总览",
        "",
        "| 评测维度 | 本次得分 | 满分 / 参考标杆 | 评分规则与结果解读 |",
        "| :--- | :---: | :---: | :--- |",
        f"| {composite_label} | {_fmt_score_vs_100(overall_val)} | 基线 `{baseline}` = **`100.0`**（无上限） | {composite_note} |",
        *min_track_row,
        f"| **L1 功能合规门禁 (`Gate`)** | {_fmt_score_vs_100(target_lb.get('compliance_score'), is_capped_100=True)} | **0/1 硬门禁（不计总分权重）** | 全部兼容功能测试 `{func_pass_cnt} / {func_compat_den}` 通过（100% 通过方可 `CERTIFIED` 正式上榜并参与帕累托前沿） |",
        *hf_row,
        f"| **代码密度 (`Density`, 独立)** | {_fmt_score_vs_100(target_lb.get('code_density_score'))} | 基线 `{baseline}` = **`100.0`**（不计权） | {density_note} |",
        *e2e_row,
        f"| {cm_row_lbl} | {_fmt_cm(target_lb)} | 基线 `{baseline}` = {_fmt_cm(base_lb)} `CoreMark/MHz` | MMIO 计时周期级仿真估算值（单列参考，不参与加权，非 EEMBC ≥10s 官方申报成绩） |",
        *(
            [
                f"| **公开门禁集 (`Public`)** | {_fmt_score_vs_100(target_lb.get('public_score'), is_capped_100=True)} | 通过 `{target_lb.get('public_pass_count', 0)} / {target_lb.get('public_total_count', 0)}` | 主仓公开 L1 功能门禁通过率 |",
                f"| **🔒 隐藏性能集 (`Hidden`)** | {_fmt_score_vs_100(target_lb.get('hidden_score'))} | 通过 `{target_lb.get('hidden_pass_count', 0)} / {target_lb.get('hidden_total_count', 0)}` | 外部私有隐藏性能集两级几何总分（防作弊脱敏：不输出隐藏单题明细） |",
            ]
            if has_hidden
            else []
        ),
        "",
        "### 二、多目标公平排行榜对照",
        "",
        f"| 排名 | 处理器核 | ISA Profile | 性能总分 (两级几何) |{' 公开门禁 | 🔒 隐藏总分 |' if has_hidden else ''} Min-Track / 均衡 | 周期比 | 均值 CPI | L1 门禁 (独立) | 代码密度 (独立) | 状态 |",
        f"| :---: | :--- | :---: | ---: |{' ---: | ---: |' if has_hidden else ''} :---: | ---: | ---: | ---: | ---: | :--- |",
    ]

    for e in leaderboard:
        rk = f"**#{e['rank']}**" if e.get("rank") is not None else "⚠️ 参考"
        rt = f"{e['cycle_ratio_all_common']:.2f}x" if e.get("cycle_ratio_all_common") is not None else "-"
        cpi = f"{e['avg_cpi']:.2f}" if e.get("avg_cpi") is not None else "-"
        st = "✅ 正式上榜" if e.get("certification") == "CERTIFIED" else (
            "⚠️ 仅参考" if e.get("certification") == "DISQUALIFIED" else "ℹ️ 未含功能组"
        )
        mark = " 👈" if e["core"] == target_core else ""
        pareto_m = " ⭐" if e.get("pareto_optimal") else ""
        b_icons = "".join(b.get("icon", "") for b in (e.get("track_badges") or []))
        b_tail = f" {b_icons}" if b_icons else ""
        e_ov = e.get("overall_perf_score") if e.get("overall_perf_score") is not None else e.get("composite_score", 0.0)
        e_min = (
            f"{e['min_track_score']:.1f} (`{e['min_track_name']}` · {e['balance_ratio']:.2f})"
            if (e.get("min_track_score") is not None and e.get("min_track_name") and e.get("balance_ratio") is not None)
            else "-"
        )
        vis_cols = ""
        if has_hidden:
            p_sc = f"{e['public_score']:.1f}" if e.get("public_score") is not None else "-"
            h_sc = f"{e['hidden_score']:.1f}" if e.get("hidden_score") is not None else "-"
            vis_cols = (
                f" {p_sc} (`{e.get('public_pass_count', 0)}/{e.get('public_total_count', 0)}`) |"
                f" {h_sc} (`{e.get('hidden_pass_count', 0)}/{e.get('hidden_total_count', 0)}`) |"
            )
        lines.append(
            f"| {rk} | `{e['core']}`{pareto_m}{b_tail}{mark} | `{e['isa_profile']}` | **{e_ov:.1f}** |{vis_cols} "
            f"{e_min} | {rt} | {cpi} | {e['compliance_score']:.1f}/100 | "
            f"{e['code_density_score']:.1f} | {st} |"
        )

    # --- 三、性能组得分（对外严格按正交三赛道 + 端到端参考组聚合展示，严禁输出隐藏单题明细与单题周期指纹） ---
    track_details = target_lb.get("perf_track_details") if isinstance(target_lb.get("perf_track_details"), dict) else {}
    track_scores = target_lb.get("perf_track_scores") if isinstance(target_lb.get("perf_track_scores"), dict) else {}
    track_ranks = target_lb.get("track_ranks") if isinstance(target_lb.get("track_ranks"), dict) else {}
    active_tracks = [
        tk for tk in PERF_TRACK_ORDER
        if (isinstance(track_details.get(tk), dict) and (track_details[tk].get("total") or 0) > 0)
        or (track_scores.get(tk) is not None)
    ]
    public_perf_rows = [r for r in perf_rows if not _is_hidden_row(r, r.get(target_core) or {})]

    if active_tracks:
        lines.extend([
            "",
            f"### 三、正交三赛道与端到端参考组聚合得分（共 {perf_total_cnt} 项 · 赛道标杆 `{baseline} = 100.0`，无上限）",
            "",
            f"> **公平计分与防作弊说明**：主榜总分仅对 **计算 / 控制流 / 访存** 正交三赛道执行两级等权加权几何平均（消除题数倾斜并严格满足基线无关性）；`e2e_ref` 为不计权端到端参考组。对外仅输出赛道聚合得分与通过统计，**不暴露单题名、单题周期与代码指纹**。",
            "",
            "| 性能赛道 | 计权角色 | 赛道排名 | 通过 / 总数 | 相对基线周期比 | 赛道得分 / 标杆(100) | 评级 |",
            "| :--- | :---: | :---: | :---: | ---: | ---: | :--- |",
        ])
        scored_tracks: list[tuple[float, str]] = []
        for tk in active_tracks:
            td = track_details.get(tk) if isinstance(track_details.get(tk), dict) else {}
            t_sc = td.get("score") if "score" in td else track_scores.get(tk)
            t_rt = td.get("cycle_ratio")
            t_pass = td.get("pass")
            t_tot = td.get("total")
            t_fail = td.get("fail") or 0
            role_cell = "主榜计权 (`1/3`)" if tk in SCORING_PERF_TRACKS else "独立参考 (不计权)"
            rk_t = track_ranks.get(tk)
            rk_cell = ("👑 **#1**" if rk_t == 1 else f"#{rk_t}") if rk_t is not None else "-"
            cnt_cell = f"`{t_pass} / {t_tot}`" if (t_pass is not None and t_tot is not None) else "-"
            rt_cell = f"**{t_rt:.2f}x**" if t_rt is not None else "-"
            sc_cell = f"**{t_sc:.1f}** / 100" if t_sc is not None else "-"
            t_status = "PASS" if (t_fail == 0 and t_sc is not None) else ("FAIL_WRONG_RESULT" if t_fail > 0 else "SKIP_INCOMPATIBLE")
            rating = rate_perf_score(t_sc, t_status if t_sc is None else "PASS")
            if t_fail > 0:
                rating = f"⚠️ 含失败 ({t_fail} 项) · {rating}"
            if t_sc is not None and tk in SCORING_PERF_TRACKS:
                scored_tracks.append((float(t_sc), tk))
            lines.append(f"| {PERF_TRACK_LABELS_ZH[tk]} | {role_cell} | {rk_cell} | {cnt_cell} | {rt_cell} | {sc_cell} | {rating} |")

        mem_td = track_details.get("memory") if isinstance(track_details.get("memory"), dict) else {}
        if mem_td.get("dual_latency"):
            d_cyc = mem_td.get("memory_delay_cycles") or mem_delay_cycles
            id_sc = f"**{mem_td['ideal_score']:.1f}**" if mem_td.get("ideal_score") is not None else "-"
            dl_sc = f"**{mem_td['delayed_score']:.1f}**" if mem_td.get("delayed_score") is not None else "-"
            sy_sc = f"**{mem_td['score']:.1f}**" if mem_td.get("score") is not None else "-"
            sd_rt = f"`{mem_td['slowdown_ratio']:.2f}x`" if mem_td.get("slowdown_ratio") is not None else "-"
            lines.extend([
                "",
                f"#### 💾 访存赛道双存储延迟子项（`lat=0` 片上 SRAM + `lat={d_cyc}` 片外延迟）",
                "",
                f"- 片上零等待 (`lat=0`)：{id_sc} · 片外延迟 (`lat={d_cyc}`)：{dl_sc} · 几何合成访存分：{sy_sc} · 片外降速敏感度 (`delayed/ideal`)：{sd_rt}",
            ])

        de_track = cmp_doc.get("dual_env_cache_track")
        if isinstance(de_track, dict) and de_track.get("entries"):
            ce_delay = de_track.get("memory_delay_cycles") or mem_delay_cycles or 6
            lines.extend([
                "",
                f"#### 🧭 片上 vs 片外 / 缓存效益独立双环境分榜（共 {de_track.get('total', 0)} 项 · 独立展示不改变三赛道主榜权重）",
                "",
                f"| 处理器核 | Cache | 片上 (`lat=0`) | 片外 (`lat={ce_delay}`) | 名次变化 | 保持率 | 总线停顿归因 (`i_axi` / `d_axi`) |",
                "| :--- | :---: | ---: | ---: | :---: | ---: | :--- |",
            ])
            for ce in de_track["entries"]:
                mark_ce = " 👈" if ce.get("core") == target_core else ""
                i_cell = f"**{ce['ideal_score']:.1f}**" + (f" (#{ce['ideal_rank']})" if ce.get("ideal_rank") else "") if ce.get("ideal_score") is not None else "-"
                d_cell = f"**{ce['delayed_score']:.1f}**" + (f" (#{ce['delayed_rank']})" if ce.get("delayed_rank") else "") if ce.get("delayed_score") is not None else "-"
                rd = ce.get("rank_delta")
                rd_cell = (f"⬆️ +{rd}" if rd > 0 else (f"⬇️ {rd}" if rd < 0 else "➖ 0")) if rd is not None else "-"
                ret_cell = f"**{ce['retention_pct']:.1f}%**" if ce.get("retention_pct") is not None else "-"
                if ce.get("ibus_stall_share_pct") is not None and ce.get("dbus_stall_share_pct") is not None:
                    st_cell = f"`i_axi` {ce['ibus_stall_share_pct']:.1f}% / `d_axi` {ce['dbus_stall_share_pct']:.1f}%"
                elif ce.get("delayed_bus_wait_cycles") is not None:
                    st_cell = f"单口总线 (`{ce['delayed_bus_wait_cycles']:,}`)"
                else:
                    st_cell = "-"
                lines.append(
                    f"| `{ce.get('core')}`{mark_ce} | {_sanitize_md_inline(ce.get('cache_label', '无 Cache'), 32)} | {i_cell} | {d_cell} | {rd_cell} | {ret_cell} | {st_cell} |"
                )

        if len(scored_tracks) >= 2:
            scored_tracks.sort(key=lambda x: x[0], reverse=True)
            best_t = scored_tracks[0]
            worst_t = scored_tracks[-1]
            lines.extend([
                "",
                f"- **优势赛道**：`{best_t[1]}` (**{best_t[0]:.1f}**)",
                f"- **短板赛道 (`Min-Track`)**：`{worst_t[1]}` (**{worst_t[0]:.1f}**)",
            ])

    if public_perf_rows:
        sec_hdr = (
            f"#### 公开性能基准逐项明细（共 {len(public_perf_rows)} 项）"
            if active_tracks
            else f"### 三、性能基准逐题得分（共 {len(public_perf_rows)} 项 · 单项标杆 `{baseline} = 100.0`，无上限）"
        )
        lines.extend([
            "",
            sec_hdr,
            "",
            f"| 性能基准 | `{target_core}` 周期 | `{baseline}` 基线周期 | CPI | 周期比 | 单项得分 / 标杆(100) | 评级 | 专项分 (`CoreMark/MHz`) |",
            "| :--- | ---: | ---: | ---: | ---: | ---: | :--- | :---: |",
        ])
        scored_items: list[tuple[float, str]] = []
        for r in public_perf_rows:
            tr = r.get(target_core) or {}
            br = r.get(baseline) or {}
            name = _public_name(r, tr)
            t_st = tr.get("status", "UNKNOWN")
            t_cyc = f"{tr['cycles']:,}" if tr.get("cycles") is not None else "-"
            b_cyc = f"{br['cycles']:,}" if br.get("cycles") is not None else "-"
            t_cpi = f"{tr['cpi']:.2f}" if tr.get("cpi") is not None else "-"
            ratio = (r.get("cycle_ratios") or {}).get(target_core)
            ratio_s = f"**{ratio:.2f}x**" if ratio is not None else "-"
            item_sc = (r.get("item_scores") or {}).get(target_core)
            if item_sc is not None:
                sc_cell = f"**{item_sc:.1f}** / 100"
                if t_st == "PASS":
                    scored_items.append((item_sc, name))
            else:
                sc_cell = "-"
            rating = rate_perf_score(item_sc, t_st)
            cm_cell = "-"
            t_sf = _safe_float_score(tr.get("score"))
            b_sf = _safe_float_score(br.get("score"))
            if t_sf is not None or b_sf is not None:
                ts = f"{t_sf:.3f}" if t_sf is not None else "-"
                bs = f"{b_sf:.3f}" if b_sf is not None else "-"
                cm_cell = f"**{ts}** (基线 {bs})"
            lines.append(
                f"| `{name}` | {t_cyc} | {b_cyc} | {t_cpi} | {ratio_s} | {sc_cell} | {rating} | {cm_cell} |"
            )

        if scored_items and not active_tracks:
            scored_items.sort(key=lambda x: x[0], reverse=True)
            best = "、".join(f"`{n}` ({s:.1f})" for s, n in scored_items[:3])
            worst = "、".join(f"`{n}` ({s:.1f})" for s, n in reversed(scored_items[-3:]))
            lines.extend([
                "",
                f"- **优势 Top 3**：{best}",
                f"- **薄弱 Top 3**：{worst}",
            ])

    # --- 四、功能合规组逐题得分（仅展示公开功能项；隐藏项不输出单题明细） ---
    public_func_rows = [r for r in func_rows if not _is_hidden_row(r, r.get(target_core) or {})]
    if public_func_rows:
        f_pass = sum(1 for r in public_func_rows if (r.get(target_core) or {}).get("status") == "PASS")
        f_skip = sum(1 for r in public_func_rows if (r.get(target_core) or {}).get("status") in ("SKIP_INCOMPATIBLE", "SKIP_FUNC_GATE"))
        f_fail_rows = [
            r for r in public_func_rows
            if (r.get(target_core) or {}).get("status") not in ("PASS", "SKIP_INCOMPATIBLE", "SKIP_FUNC_GATE")
        ]
        f_compat = len(public_func_rows) - f_skip
        lines.extend([
            "",
            f"### 四、功能合规测试（共 {len(public_func_rows)} 项 · 每项满分 `1/1` · 兼容得分 **{f_pass} / {f_compat}**，跳过 {f_skip} 项）",
            "",
        ])
        if f_fail_rows:
            lines.append("⚠️ **未通过的功能测试（需修复后方可获得 `CERTIFIED` 正式上榜名次）**：")
            for r in f_fail_rows:
                tr = r.get(target_core) or {}
                reason = _safe_reason(r, tr)
                pub_n = _public_name(r, tr)
                lines.append(f"- ❌ `{pub_n}` (`{r['suite']}`): `{tr.get('status')}` — 得分 **`0 / 1`**（原因：`{reason}`）")
            lines.append("")
        else:
            lines.append("✅ 所有兼容功能合规用例全部通过（**满分 `100.0 / 100`**）！")
            lines.append("")

        lines.extend([
            f"<details><summary>展开查看全部 {len(public_func_rows)} 项功能测试逐题得分（每项满分 1/1）</summary>",
            "",
            f"| 功能用例 | 层级 | 状态 | 单项得分 / 满分 | `{target_core}` 周期 | CPI | 相对 `{baseline}` | 备注 |",
            "| :--- | :---: | :---: | :---: | ---: | ---: | ---: | :--- |",
        ])
        for r in public_func_rows:
            tr = r.get(target_core) or {}
            st = tr.get("status", "UNKNOWN")
            if st == "PASS":
                sc_s = "✅ `1 / 1`"
            elif st in ("SKIP_INCOMPATIBLE", "SKIP_FUNC_GATE"):
                sc_s = "⏭️ `SKIP`"
            else:
                sc_s = "❌ `0 / 1`"
            cyc = f"{tr['cycles']:,}" if tr.get("cycles") is not None else "-"
            cpi = f"{tr['cpi']:.2f}" if tr.get("cpi") is not None else "-"
            rt = (r.get("cycle_ratios") or {}).get(target_core)
            rt_s = f"{rt:.2f}x" if rt is not None else "-"
            reason = _safe_reason(r, tr)
            pub_n = _public_name(r, tr)
            lines.append(f"| `{pub_n}` | `{r['suite']}` | `{st}` | {sc_s} | {cyc} | {cpi} | {rt_s} | {reason} |")
        lines.extend(["", "</details>"])

    # --- 五、场景 A 可信溯源与只读快照归档（可选） ---
    if provenance_doc:
        up = provenance_doc.get("upstream_rtl") or {}
        ad = provenance_doc.get("adapter") or {}
        sim = provenance_doc.get("simulator") or {}
        art = provenance_doc.get("benchmark_artifacts") or {}
        snap = provenance_doc.get("snapshot")
        snap_desc = (
            f"`{snap['archive_filename']}` (`{snap['archive_sha256'][:16]}...`, {snap['archive_size_bytes']:,} B)"
            if isinstance(snap, dict)
            else "-"
        )
        lines.extend([
            "",
            "### 五、场景 A 可信溯源与只读快照 (`open_upstream_pinned`)",
            "",
            "| 溯源锚点 | 绑定指纹 / 归档 |",
            "| :--- | :--- |",
            f"| **锁定 Commit (40-char SHA)** | `{up.get('pinned_commit', '-')}` (`{'HEAD 严格一致' if up.get('commit_verified') else '快照核验'}`) |",
            f"| **RTL 源码树指纹 (`rtl_tree_sha256`)** | `{up.get('rtl_tree_sha256', '-')}` ({up.get('file_count', 0)} 文件 / {up.get('rtl_file_count', 0)} RTL) |",
            f"| **适配器目录 (`adapter_tree_sha256`)** | `{ad.get('adapter_tree_sha256') or '-'}` |",
            f"| **Verilator 仿真器 (`sim_binary_sha256`)** | `{sim.get('binary_sha256') or '-'}` (`{sim.get('binary_name') or '-'}`) |",
            f"| **测试 ELF 清单 (`elf_manifest_sha256`)** | `{art.get('elf_manifest_sha256') or '-'}` ({art.get('elf_count', 0)} 份 ELF) |",
            f"| **只读源码快照归档 (`snapshot`)** | {snap_desc} |",
            f"| **自校验摘要 (`provenance_digest_sha256`)** | `{provenance_doc.get('provenance_digest_sha256', '-')}` |",
        ])

    # --- 交互式报告入口 ---
    lines.extend(["", "---"])
    footer_bits = []
    if artifact_name:
        footer_bits.append(f"交互式对比可视化报告（`report.html` + 完整 JSON/CSV/MD）已上传至 Artifact **`{artifact_name}`**")
    if run_url:
        footer_bits.append(f"[点此前往 CI Run 页面底部下载]({run_url})")
    if footer_bits:
        lines.append("📦 " + "，".join(footer_bits) + "。")
    lines.append("")
    return "\n".join(lines)


def main() -> int:
    ap = argparse.ArgumentParser(description="将多核对比 JSON 渲染为参赛者友好的 PR 成绩单 Markdown")
    ap.add_argument("--compare-json", type=Path, required=True, help="runner.py --compare 输出的 compare_*.json 路径")
    ap.add_argument("--core", required=True, help="待评测的目标处理器核名（如 vexriscv）")
    ap.add_argument("--isa-probe", type=Path, default=None, help="可选：build/<core>/isa_probe.json 路径")
    ap.add_argument("--provenance", type=Path, default=None, help="可选：build/<core>/provenance.json 路径（场景 A 溯源证明）")
    ap.add_argument("--run-url", default="", help="可选：GitHub Actions Run URL")
    ap.add_argument("--artifact-name", default="", help="可选：上传的 Artifact 名称")
    ap.add_argument("--comment-marker", default="", help="可选：PR 评论去重 HTML 注释标记（默认 <!-- riscv-eval-scorecard:<core> -->）")
    ap.add_argument("--out", type=Path, default=None, help="可选：输出 Markdown 文件路径（默认打印到 stdout）")
    args = ap.parse_args()

    cmp_doc = json.loads(args.compare_json.read_text(encoding="utf-8"))
    probe_doc = None
    if args.isa_probe and args.isa_probe.is_file():
        probe_doc = json.loads(args.isa_probe.read_text(encoding="utf-8"))
    prov_doc = None
    if args.provenance and args.provenance.is_file():
        prov_doc = json.loads(args.provenance.read_text(encoding="utf-8"))

    md = render_scorecard(
        cmp_doc=cmp_doc,
        target_core=args.core,
        isa_probe=probe_doc,
        provenance_doc=prov_doc,
        run_url=args.run_url,
        artifact_name=args.artifact_name,
        comment_marker=args.comment_marker,
    )
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(md, encoding="utf-8", newline="\n")
        print(f"[ OK ] PR scorecard written to: {args.out}")
    else:
        print(md)
    return 0


if __name__ == "__main__":
    sys.exit(main())
