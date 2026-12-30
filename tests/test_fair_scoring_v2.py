#!/usr/bin/env python3
"""tests/test_fair_scoring_v2.py -- 公平打分体系（两级加权几何平均、正交三赛道、帕累托前沿与双延迟访存）单元测试。"""

from __future__ import annotations

import json
import math
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
PLATFORM_DIR = REPO_ROOT / "platform"
SCRIPTS_DIR = REPO_ROOT / "scripts"
for _p in (PLATFORM_DIR, SCRIPTS_DIR):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import dynamic_profile  # noqa: E402
import format_pr_scorecard  # noqa: E402
import history  # noqa: E402
import report  # noqa: E402
import runner  # noqa: E402


def _make_cfg(name: str, *, has_cache: bool = False) -> runner.CoreConfig:
    return runner.CoreConfig(
        name=name,
        display_name=f"Core {name}",
        description=f"Synthetic test core {name}",
        role="standard",
        architecture="in-order pipeline",
        language="SystemVerilog",
        xlen=32,
        default_march="rv32imc_zicsr",
        isa_extensions={"I", "M", "C", "Zicntr"},
        priv_modes=[],
        isa_base="RV32IMC",
        isa_profile="RV32IMC",
        isa_track="RV32IMC",
        standard_isa_class="RV32IMC",
        bus_protocol="axi4_lite",
        memory_map=dict(runner.STANDARD_MEMORY_MAP),
        backend="verilator",
        run_script=REPO_ROOT / "flow" / "run_axi4_core.sh",
        log_file=f"{name}_sim.log",
        timeout_re=re.compile(r"timeout"),
        cycle_scale=1.0,
        cycles_source="mmio_timer",
        instret_source="minstret",
        env={},
        yaml_path=REPO_ROOT / "cores" / "picorv32" / "core.yaml",
        cache_info={
            "has_cache": has_cache,
            "icache_kb": 4 if has_cache else 0,
            "dcache_kb": 4 if has_cache else 0,
            "policy": "write_back" if has_cache else "none",
            "label": "4KB I$ + 4KB D$" if has_cache else "无 Cache",
        },
        provenance={"submission_mode": "open_upstream_pinned"},
    )


def _build_track_results(
    *,
    compute_cycles: list[int],
    control_cycles: list[int],
    memory_cycles: list[int],
    memory_delayed_cycles: list[int] | None = None,
    memory_delay_n: int = 0,
    e2e_cycles: list[int] | None = None,
    func_pass: bool = True,
    text_bytes: int = 4096,
    coremark_score: str | None = "1.500",
    fail_tracks: set[str] | None = None,
    fail_delayed_memory: bool = False,
) -> list[runner.TestResult]:
    fail_tracks = fail_tracks or set()
    items: list[runner.TestResult] = [
        runner.TestResult(
            name="rv32ui_add",
            suite="isa",
            rel_dir="bench/riscv_tests/rv32ui_add",
            status=runner.ST_PASS if func_pass else runner.ST_FAIL_WRONG,
            reason="" if func_pass else "mismatch",
            cycles=500 if func_pass else None,
            instret=250 if func_pass else None,
            cpi=2.0 if func_pass else None,
            text_bytes=1024,
            visibility=runner.VIS_PUBLIC,
        )
    ]

    def _add_track(trk: str, cycs: list[int], delayed: list[int] | None = None) -> None:
        is_fail = trk in fail_tracks
        for idx, c in enumerate(cycs, 1):
            tname = f"bench_{trk}_{idx:02d}"
            d_cyc = None
            d_st = None
            m_del = None
            if delayed is not None and memory_delay_n > 0:
                m_del = memory_delay_n
                if is_fail or fail_delayed_memory:
                    d_st = runner.ST_FAIL_WRONG
                    d_cyc = None
                else:
                    d_st = runner.ST_PASS
                    d_cyc = delayed[idx - 1]
            sc = coremark_score if (trk == "e2e_ref" and idx == 1 and not is_fail) else None
            if trk == "e2e_ref" and idx == 1:
                tname = "coremark_o2"
            items.append(
                runner.TestResult(
                    name=tname,
                    suite="bench",
                    rel_dir=f"<hidden>/{tname}",
                    status=runner.ST_FAIL_WRONG if is_fail else runner.ST_PASS,
                    cycles=None if is_fail else c,
                    text_bytes=text_bytes,
                    score=sc,
                    visibility=runner.VIS_HIDDEN,
                    perf_track=trk,
                    delayed_cycles=d_cyc,
                    delayed_status=d_st,
                    memory_delay_cycles=m_del,
                )
            )

    _add_track("compute", compute_cycles)
    _add_track("control", control_cycles)
    _add_track("memory", memory_cycles, delayed=memory_delayed_cycles)
    if e2e_cycles:
        _add_track("e2e_ref", e2e_cycles)
    return items


class TestOrthogonalTracksAndE2ERef(unittest.TestCase):
    """验证正交三赛道 schema、dynamic_profile 支持及 e2e_ref 不参与主榜加权。"""

    def test_test_schema_accepts_e2e_ref_and_dynamic_profile_recognizes_track(self) -> None:
        schema = json.loads((PLATFORM_DIR / "schemas" / "test.schema.json").read_text(encoding="utf-8"))
        enum_vals = schema["properties"]["perf_track"]["enum"]
        for expected in ("compute", "control", "memory", "e2e_ref", "composite"):
            self.assertIn(expected, enum_vals)
        self.assertIn("perf_e2e_ref", dynamic_profile.TRACK_LABELS_ZH)

        with tempfile.TemporaryDirectory() as td:
            bdir = Path(td)
            tdir = bdir / "cat" / "app_one"
            tdir.mkdir(parents=True)
            (tdir / "test.yaml").write_text(
                "schema_version: 1\nname: app_one\nsuite: bench\nperf_track: e2e_ref\n",
                encoding="utf-8",
            )
            tmap = dynamic_profile._load_track_membership([bdir])
            self.assertEqual(tmap.get("app_one"), "perf_e2e_ref")

    def test_e2e_ref_is_unweighted_and_never_affects_overall_perf_score(self) -> None:
        cfgs = [_make_cfg("core_a"), _make_cfg("core_b")]
        res_a = _build_track_results(
            compute_cycles=[1000, 2000],
            control_cycles=[1000, 2000],
            memory_cycles=[1000, 2000],
            e2e_cycles=[5000, 6000, 7000, 8000],
        )
        res_b_fast_e2e = _build_track_results(
            compute_cycles=[500, 1000],
            control_cycles=[800, 1600],
            memory_cycles=[1000, 2000],
            e2e_cycles=[500, 600, 700, 800],  # 10x faster on e2e_ref
        )
        res_b_slow_e2e = _build_track_results(
            compute_cycles=[500, 1000],
            control_cycles=[800, 1600],
            memory_cycles=[1000, 2000],
            e2e_cycles=[50000, 60000, 70000, 80000],  # 10x slower on e2e_ref
        )
        _, cmp_fast = runner.build_comparison_report(cfgs, [res_a, res_b_fast_e2e])
        _, cmp_slow = runner.build_comparison_report(cfgs, [res_a, res_b_slow_e2e])
        lb_fast = {e["core"]: e for e in cmp_fast["leaderboard"]}
        lb_slow = {e["core"]: e for e in cmp_slow["leaderboard"]}

        self.assertAlmostEqual(
            lb_fast["core_b"]["overall_perf_score"],
            lb_slow["core_b"]["overall_perf_score"],
            places=6,
        )
        self.assertAlmostEqual(lb_fast["core_b"]["perf_track_scores"]["e2e_ref"], 1000.0, places=1)
        self.assertAlmostEqual(lb_slow["core_b"]["perf_track_scores"]["e2e_ref"], 10.0, places=1)
        self.assertFalse(lb_fast["core_b"]["perf_track_details"]["e2e_ref"]["weighted"])


class TestHierarchicalGeometricScoring(unittest.TestCase):
    """验证两级层次化加权几何平均的数学公理：基线无关、题数无关、反偏科木桶惩罚与合规/密度解耦。"""

    def test_strict_baseline_invariance_across_three_cores(self) -> None:
        cfg_a = _make_cfg("core_a")
        cfg_b = _make_cfg("core_b")
        cfg_c = _make_cfg("core_c", has_cache=True)

        res_a = _build_track_results(
            compute_cycles=[1200, 3400, 5600],
            control_cycles=[2100, 4300],
            memory_cycles=[1500, 2500],
            memory_delayed_cycles=[4500, 7500],
            memory_delay_n=6,
            e2e_cycles=[9000, 8000, 7000, 6000],
            text_bytes=4000,
        )
        res_b = _build_track_results(
            compute_cycles=[700, 1900, 3300],
            control_cycles=[1400, 2800],
            memory_cycles=[1100, 2200],
            memory_delayed_cycles=[3100, 6100],
            memory_delay_n=6,
            e2e_cycles=[5100, 4800, 4200, 3900],
            text_bytes=5200,
        )
        res_c = _build_track_results(
            compute_cycles=[850, 2100, 3900],
            control_cycles=[1200, 2400],
            memory_cycles=[1400, 2800],
            memory_delayed_cycles=[1800, 3500],
            memory_delay_n=6,
            e2e_cycles=[4500, 4300, 4100, 3800],
            text_bytes=6100,
        )

        orders = [
            ([cfg_a, cfg_b, cfg_c], [res_a, res_b, res_c]),
            ([cfg_b, cfg_c, cfg_a], [res_b, res_c, res_a]),
            ([cfg_c, cfg_a, cfg_b], [res_c, res_a, res_b]),
        ]
        snapshots = []
        for c_list, r_list in orders:
            _, cmp_doc = runner.build_comparison_report(c_list, r_list)
            lb_map = {e["core"]: e for e in cmp_doc["leaderboard"]}
            rank_order = [e["core"] for e in cmp_doc["leaderboard"]]
            snapshots.append((lb_map, rank_order))

        ref_map, ref_order = snapshots[0]
        for lb_map, rank_order in snapshots[1:]:
            self.assertEqual(rank_order, ref_order)
            for x in ("core_a", "core_b", "core_c"):
                for y in ("core_a", "core_b", "core_c"):
                    r0 = ref_map[x]["overall_perf_score"] / ref_map[y]["overall_perf_score"]
                    r1 = lb_map[x]["overall_perf_score"] / lb_map[y]["overall_perf_score"]
                    self.assertLess(abs(r0 - r1), 1e-6)

    def test_test_count_invariance_when_duplicating_compute_benchmarks(self) -> None:
        cfgs = [_make_cfg("base"), _make_cfg("dut")]
        res_base_1x = _build_track_results(
            compute_cycles=[1000, 2000],
            control_cycles=[1000, 1000],
            memory_cycles=[1000, 1000],
        )
        res_dut_1x = _build_track_results(
            compute_cycles=[500, 1000],  # 200 pts
            control_cycles=[1000, 1000],  # 100 pts
            memory_cycles=[2000, 2000],   # 50 pts
        )
        res_base_4x = _build_track_results(
            compute_cycles=[1000, 2000] * 4,
            control_cycles=[1000, 1000],
            memory_cycles=[1000, 1000],
        )
        res_dut_4x = _build_track_results(
            compute_cycles=[500, 1000] * 4,
            control_cycles=[1000, 1000],
            memory_cycles=[2000, 2000],
        )
        _, cmp_1x = runner.build_comparison_report(cfgs, [res_base_1x, res_dut_1x])
        _, cmp_4x = runner.build_comparison_report(cfgs, [res_base_4x, res_dut_4x])
        lb_1x = {e["core"]: e for e in cmp_1x["leaderboard"]}
        lb_4x = {e["core"]: e for e in cmp_4x["leaderboard"]}

        self.assertLess(
            abs(lb_1x["dut"]["overall_perf_score"] - lb_4x["dut"]["overall_perf_score"]),
            1e-6,
        )
        # (200 * 100 * 50)^(1/3) = 100.0 exactly
        self.assertAlmostEqual(lb_1x["dut"]["overall_perf_score"], 100.0, places=5)

    def test_anti_skew_penalty_and_density_compliance_decoupling(self) -> None:
        cfgs = [_make_cfg("base"), _make_cfg("balanced"), _make_cfg("skewed"), _make_cfg("small_slow")]
        res_base = _build_track_results(
            compute_cycles=[1500], control_cycles=[1500], memory_cycles=[1500], text_bytes=4096
        )
        # balanced: (100, 100, 100) -> geomean 100.0, larger ELF text (8192B -> density 50.0)
        res_bal = _build_track_results(
            compute_cycles=[1500], control_cycles=[1500], memory_cycles=[1500], text_bytes=8192
        )
        # skewed: (150, 50, 100) -> arith mean 100.0, geomean = (750000)^(1/3) = 90.856... < 100.0
        res_skew = _build_track_results(
            compute_cycles=[1000], control_cycles=[3000], memory_cycles=[1500], text_bytes=4096
        )
        # small_slow: 95.0 across all tracks, but tiny text_bytes=1024 (density=400.0) -> MUST NOT beat balanced!
        res_small = _build_track_results(
            compute_cycles=[1579], control_cycles=[1579], memory_cycles=[1579], text_bytes=1024
        )
        _, cmp_doc = runner.build_comparison_report(cfgs, [res_base, res_bal, res_skew, res_small])
        lb_map = {e["core"]: e for e in cmp_doc["leaderboard"]}

        self.assertAlmostEqual(lb_map["balanced"]["overall_perf_score"], 100.0, places=5)
        self.assertAlmostEqual(lb_map["skewed"]["overall_perf_score"], (150.0 * 50.0 * 100.0) ** (1.0 / 3.0), places=4)
        self.assertLess(lb_map["skewed"]["overall_perf_score"], lb_map["balanced"]["overall_perf_score"])
        # Code density 400.0 must NOT allow small_slow (95.0) to overtake balanced (100.0)
        self.assertGreater(lb_map["small_slow"]["code_density_score"], 390.0)
        self.assertLess(lb_map["small_slow"]["overall_perf_score"], lb_map["balanced"]["overall_perf_score"])
        self.assertLess(lb_map["balanced"]["rank"], lb_map["small_slow"]["rank"])

    def test_zero_track_anti_cherry_picking_guard(self) -> None:
        cfgs = [_make_cfg("base"), _make_cfg("cherry")]
        res_base = _build_track_results(compute_cycles=[1000], control_cycles=[1000], memory_cycles=[1000])
        res_cherry = _build_track_results(
            compute_cycles=[250],  # 400 pts in compute
            control_cycles=[1000],
            memory_cycles=[1000],
            fail_tracks={"control", "memory"},
        )
        _, cmp_doc = runner.build_comparison_report(cfgs, [res_base, res_cherry])
        lb_map = {e["core"]: e for e in cmp_doc["leaderboard"]}
        self.assertEqual(lb_map["cherry"]["overall_perf_score"], 0.0)
        self.assertEqual(lb_map["cherry"]["composite_score"], 0.0)
        self.assertFalse(lb_map["cherry"]["scoring_complete"])
        self.assertEqual(lb_map["cherry"]["missing_scoring_tracks"], ["control", "memory"])
        self.assertEqual(lb_map["cherry"]["certification"], runner.CERT_DISQUALIFIED)


class TestParetoBadgesAndPresets(unittest.TestCase):
    """验证帕累托前沿判定、赛道冠军徽章、Min-Track、离线 HTML 零 CDN 及前端 JS 与后端几何平均严格一致。"""

    def test_pareto_frontier_dominance_non_dominance_and_disqualified_exclusion(self) -> None:
        cfgs = [
            _make_cfg("base"),
            _make_cfg("dom_winner"),
            _make_cfg("dom_loser"),
            _make_cfg("spec_compute"),
            _make_cfg("spec_memory", has_cache=True),
            _make_cfg("disq_monster"),
        ]
        res_base = _build_track_results(compute_cycles=[1000], control_cycles=[1000], memory_cycles=[1000])
        # dom_winner: (120, 120, 120) strictly dominates base (100,100,100) and dom_loser (110,115,110)
        res_win = _build_track_results(compute_cycles=[833], control_cycles=[833], memory_cycles=[833])
        res_lose = _build_track_results(compute_cycles=[909], control_cycles=[870], memory_cycles=[909])
        # spec_compute: (200, 90, 90) -> #1 in compute, non-dominated
        res_sc = _build_track_results(compute_cycles=[500], control_cycles=[1111], memory_cycles=[1111])
        # spec_memory: (90, 90, 250) -> #1 in memory, non-dominated
        res_sm = _build_track_results(compute_cycles=[1111], control_cycles=[1111], memory_cycles=[400])
        # disq_monster: (500, 500, 500) but failed L1 functional gate -> MUST NOT be Pareto or dominate anyone!
        res_dq = _build_track_results(
            compute_cycles=[200], control_cycles=[200], memory_cycles=[200], func_pass=False
        )

        md, cmp_doc = runner.build_comparison_report(
            cfgs, [res_base, res_win, res_lose, res_sc, res_sm, res_dq]
        )
        lb_map = {e["core"]: e for e in cmp_doc["leaderboard"]}

        self.assertTrue(lb_map["dom_winner"]["pareto_optimal"])
        self.assertTrue(lb_map["spec_compute"]["pareto_optimal"])
        self.assertTrue(lb_map["spec_memory"]["pareto_optimal"])
        self.assertFalse(lb_map["base"]["pareto_optimal"])
        self.assertFalse(lb_map["dom_loser"]["pareto_optimal"])
        self.assertFalse(lb_map["disq_monster"]["pareto_optimal"])
        self.assertIsNone(lb_map["disq_monster"]["rank"])

        # Champion badges must belong to certified #1 cores only
        self.assertIn("compute", [b["track"] for b in lb_map["spec_compute"]["track_badges"]])
        self.assertIn("control", [b["track"] for b in lb_map["dom_winner"]["track_badges"]])
        self.assertIn("memory", [b["track"] for b in lb_map["spec_memory"]["track_badges"]])
        self.assertEqual(lb_map["disq_monster"]["track_badges"], [])

        # Profile tags & Min-Track
        self.assertEqual(lb_map["dom_winner"]["arch_profile_tag"], "⚖️ 均衡通用型")
        self.assertEqual(lb_map["spec_compute"]["arch_profile_tag"], "🧮 算力特化型")
        self.assertEqual(lb_map["spec_memory"]["arch_profile_tag"], "💾 访存优势型")
        self.assertEqual(lb_map["spec_compute"]["min_track_name"], "control")
        self.assertAlmostEqual(lb_map["dom_winner"]["balance_ratio"], 1.0, places=2)

        # Markdown & PR Scorecard output checks
        self.assertIn("帕累托", md)
        self.assertIn("Min-Track", md)
        sc_md = format_pr_scorecard.render_scorecard(cmp_doc, "spec_compute")
        self.assertIn("帕累托最优", sc_md)
        self.assertIn("Min-Track", sc_md)
        self.assertIn("计算赛道 #1", sc_md)

    def test_offline_html_zero_cdn_and_js_preset_exact_parity(self) -> None:
        cfgs = [_make_cfg("picorv32"), _make_cfg("ibex_yq"), _make_cfg("vexriscv_yq", has_cache=True)]
        res_a = _build_track_results(
            compute_cycles=[2000], control_cycles=[2000], memory_cycles=[2000],
            memory_delayed_cycles=[6000], memory_delay_n=6, e2e_cycles=[4000, 4000, 4000, 4000],
        )
        res_b = _build_track_results(
            compute_cycles=[1000], control_cycles=[1250], memory_cycles=[1500],
            memory_delayed_cycles=[4500], memory_delay_n=6, e2e_cycles=[2000, 2200, 2400, 2600],
        )
        res_c = _build_track_results(
            compute_cycles=[1200], control_cycles=[1000], memory_cycles=[1600],
            memory_delayed_cycles=[2000], memory_delay_n=6, e2e_cycles=[1800, 1900, 2100, 2200],
        )
        _, cmp_doc = runner.build_comparison_report(cfgs, [res_a, res_b, res_c])

        with tempfile.TemporaryDirectory() as td:
            cmp_path = Path(td) / "compare.json"
            html_path = Path(td) / "report.html"
            cmp_path.write_text(json.dumps(cmp_doc, ensure_ascii=False), encoding="utf-8")
            report.generate_report_file(cmp_path, html_path, enable_history=False)
            html = html_path.read_text(encoding="utf-8")

            # Zero external CDN
            self.assertIsNone(re.search(r"<(script|link)[^>]*(src|href)=[\"']https?://", html, re.I))
            # Check new scenario presets & 3-track sliders exist
            for needle in ('data-preset="dsp"', 'data-preset="iot"', 'data-preset="cache"', 'id="w-compute"', 'id="w-control"', 'id="w-memory"'):
                self.assertIn(needle, html)

            # Extract JS blocks and check syntax + exact weighted geometric mean parity via Node (if installed)
            js_blocks = [
                body
                for attrs, body in re.findall(r"<script([^>]*)>(.*?)</script>", html, re.S | re.I)
                if not re.search(r'type=["\']application/json["\']', attrs, re.I)
            ]
            node_bin = shutil.which("node") or shutil.which("node.exe")
            if node_bin:
                js_src = "\n".join(js_blocks)
                subprocess.run(
                    [node_bin, "-e", "const fs=require('fs'),vm=require('vm');new vm.Script(fs.readFileSync(0,'utf8'));"],
                    input=js_src,
                    text=True,
                    check=True,
                )

                # Verify JS computeWeightedTrackGeomean matches Python across all 4 scenario presets
                m_fn = re.search(
                    r"(function computeWeightedTrackGeomean\(item, normW\)\s*\{.*?\n  \})",
                    "\n".join(js_blocks),
                    re.S,
                )
                self.assertIsNotNone(m_fn)
                probe_js = (
                    m_fn.group(1)
                    + "\nconst lb = "
                    + json.dumps(cmp_doc["leaderboard"])
                    + ";\nconst presets = {\n"
                    + "  balanced: {compute: 1/3, control: 1/3, memory: 1/3},\n"
                    + "  dsp: {compute: 0.6, control: 0.2, memory: 0.2},\n"
                    + "  iot: {compute: 0.2, control: 0.6, memory: 0.2},\n"
                    + "  cache: {compute: 0.2, control: 0.2, memory: 0.6},\n"
                    + "};\nconst out = {};\n"
                    + "for (const [pk, w] of Object.entries(presets)) {\n"
                    + "  out[pk] = {};\n"
                    + "  for (const it of lb) out[pk][it.core] = computeWeightedTrackGeomean(it, w);\n"
                    + "}\nconsole.log(JSON.stringify(out));\n"
                )
                proc = subprocess.run([node_bin, "-e", probe_js], capture_output=True, text=True, check=True)
                js_out = json.loads(proc.stdout)
                py_presets = {
                    "balanced": (1 / 3, 1 / 3, 1 / 3),
                    "dsp": (0.6, 0.2, 0.2),
                    "iot": (0.2, 0.6, 0.2),
                    "cache": (0.2, 0.2, 0.6),
                }
                for pk, (wc, wk, wm) in py_presets.items():
                    for e in cmp_doc["leaderboard"]:
                        cn = e["core"]
                        td_map = e["perf_track_details"]
                        py_val = math.exp(
                            wc * math.log(td_map["compute"]["raw_score"])
                            + wk * math.log(td_map["control"]["raw_score"])
                            + wm * math.log(td_map["memory"]["raw_score"])
                        )
                        self.assertLess(abs(js_out[pk][cn] - py_val), 1e-6)
                        if pk == "balanced":
                            self.assertLess(abs(js_out[pk][cn] - e["overall_perf_score"]), 1e-5)


class TestDualLatencyMemoryTrack(unittest.TestCase):
    """验证访存赛道双存储延迟调度、几何合成、延迟失败门禁及 history.py diff 跨延迟拦截。"""

    def test_dual_latency_synthesis_and_cached_core_advantage(self) -> None:
        cfgs = [_make_cfg("nocache_core", has_cache=False), _make_cfg("cached_core", has_cache=True)]
        # nocache: ideal=1000, delayed=3000 (slowdown 3.0x)
        # cached:  ideal=1250 (score 80.0), delayed=1500 (score 200.0, slowdown 1.2x)
        # synthesized memory score for cached = sqrt(80 * 200) = 126.4911... > 100.0!
        res_nc = _build_track_results(
            compute_cycles=[1000], control_cycles=[1000],
            memory_cycles=[1000, 1000], memory_delayed_cycles=[3000, 3000], memory_delay_n=6,
        )
        res_cc = _build_track_results(
            compute_cycles=[1000], control_cycles=[1000],
            memory_cycles=[1250, 1250], memory_delayed_cycles=[1500, 1500], memory_delay_n=6,
        )
        md, cmp_doc = runner.build_comparison_report(cfgs, [res_nc, res_cc])
        lb_map = {e["core"]: e for e in cmp_doc["leaderboard"]}
        mem_cc = lb_map["cached_core"]["perf_track_details"]["memory"]
        mem_nc = lb_map["nocache_core"]["perf_track_details"]["memory"]

        self.assertEqual(cmp_doc["memory_delay_cycles"], 6)
        self.assertEqual(cmp_doc["fairness_contract"]["memory_delay_cycles"], 6)
        self.assertTrue(mem_cc["dual_latency"])
        self.assertAlmostEqual(mem_cc["ideal_score"], 80.0, places=1)
        self.assertAlmostEqual(mem_cc["delayed_score"], 200.0, places=1)
        self.assertAlmostEqual(mem_cc["score"], round(math.sqrt(80.0 * 200.0), 1), places=1)
        self.assertAlmostEqual(mem_cc["slowdown_ratio"], 1.2, places=2)
        self.assertAlmostEqual(mem_nc["slowdown_ratio"], 3.0, places=2)
        self.assertIn("访存赛道双存储延迟子项明细", md)

        sc_md = format_pr_scorecard.render_scorecard(cmp_doc, "cached_core")
        self.assertIn("访存赛道双存储延迟子项", sc_md)

    def test_delayed_memory_failure_disqualifies_and_zeroes_memory(self) -> None:
        cfgs = [_make_cfg("base"), _make_cfg("bad_axi_core")]
        res_base = _build_track_results(
            compute_cycles=[1000], control_cycles=[1000],
            memory_cycles=[1000], memory_delayed_cycles=[2500], memory_delay_n=6,
        )
        res_bad = _build_track_results(
            compute_cycles=[800], control_cycles=[800],
            memory_cycles=[800], memory_delayed_cycles=[2000], memory_delay_n=6,
            fail_delayed_memory=True,
        )
        _, cmp_doc = runner.build_comparison_report(cfgs, [res_base, res_bad])
        lb_map = {e["core"]: e for e in cmp_doc["leaderboard"]}
        self.assertEqual(lb_map["bad_axi_core"]["certification"], runner.CERT_DISQUALIFIED)
        self.assertEqual(lb_map["bad_axi_core"]["perf_track_scores"]["memory"], 0.0)
        self.assertEqual(lb_map["bad_axi_core"]["overall_perf_score"], 0.0)

    def test_run_single_core_schedules_only_memory_track_for_delayed_pass(self) -> None:
        cfg = _make_cfg("picorv32")
        tasks = [
            (Path("/fake/comp/test.yaml"), {"name": "b_comp", "suite": "bench", "perf_track": "compute", "visibility": "hidden"}),
            (Path("/fake/mem/test.yaml"), {"name": "b_mem", "suite": "bench", "perf_track": "memory", "visibility": "hidden"}),
        ]
        calls: list[tuple[list[str], int | None]] = []

        def fake_batch(core_cfg, batch, out_root, jobs, timeout_s, no_run, ibex_trace, mem_latency, *rest):
            names = [d["name"] for _, d in batch]
            calls.append((names, mem_latency))
            return [
                runner.TestResult(
                    name=d["name"],
                    suite=d["suite"],
                    rel_dir=f"<hidden>/{d['name']}",
                    status=runner.ST_PASS,
                    cycles=3000 if (mem_latency and mem_latency > 0) else 1000,
                    visibility=runner.VIS_HIDDEN,
                    perf_track=d["perf_track"],
                )
                for _, d in batch
            ]

        with mock.patch.object(runner, "_run_task_batch", side_effect=fake_batch):
            res, _, _ = runner.run_single_core(
                cfg, tasks, [], Path("/tmp/out_test"), 2, 60.0, False, False, memory_delay_cycles=6
            )
        self.assertEqual(len(calls), 2)
        self.assertEqual(calls[0], (["b_comp", "b_mem"], None))
        self.assertEqual(calls[1], (["b_mem"], 6))
        by_n = {r.name: r for r in res}
        self.assertIsNone(by_n["b_comp"].memory_delay_cycles)
        self.assertEqual(by_n["b_mem"].cycles, 1000)
        self.assertEqual(by_n["b_mem"].delayed_cycles, 3000)
        self.assertEqual(by_n["b_mem"].delayed_status, runner.ST_PASS)
        self.assertEqual(by_n["b_mem"].memory_delay_cycles, 6)

        # memory_delay_cycles=0 disables second pass
        calls.clear()
        with mock.patch.object(runner, "_run_task_batch", side_effect=fake_batch):
            runner.run_single_core(
                cfg, tasks, [], Path("/tmp/out_test"), 2, 60.0, False, False, memory_delay_cycles=0
            )
        self.assertEqual(len(calls), 1)

    def test_history_diff_flags_memory_delay_and_scoring_version_mismatch(self) -> None:
        cfgs = [_make_cfg("picorv32"), _make_cfg("ibex_yq")]
        res_a_lat0 = _build_track_results(compute_cycles=[1000], control_cycles=[1000], memory_cycles=[1000])
        res_b_lat0 = _build_track_results(compute_cycles=[800], control_cycles=[800], memory_cycles=[800])
        _, cmp_lat0 = runner.build_comparison_report(cfgs, [res_a_lat0, res_b_lat0])

        res_a_lat6 = _build_track_results(
            compute_cycles=[1000], control_cycles=[1000],
            memory_cycles=[1000], memory_delayed_cycles=[2800], memory_delay_n=6,
        )
        res_b_lat6 = _build_track_results(
            compute_cycles=[800], control_cycles=[800],
            memory_cycles=[800], memory_delayed_cycles=[1200], memory_delay_n=6,
        )
        _, cmp_lat6 = runner.build_comparison_report(cfgs, [res_a_lat6, res_b_lat6])

        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            p0 = td_p / "cmp_lat0.json"
            p6 = td_p / "cmp_lat6.json"
            hfile = td_p / "history.jsonl"
            p0.write_text(json.dumps(cmp_lat0, ensure_ascii=False), encoding="utf-8")
            p6.write_text(json.dumps(cmp_lat6, ensure_ascii=False), encoding="utf-8")

            rec0, _ = history.record_snapshot(p0, history_path=hfile, label="lat0-run")
            rec6, _ = history.record_snapshot(p6, history_path=hfile, label="lat6-run")
            self.assertEqual(rec0["fairness"]["memory_delay_cycles"], 0)
            self.assertEqual(rec6["fairness"]["memory_delay_cycles"], 6)
            self.assertEqual(rec6["fairness"]["scoring_version"], "v2_hierarchical_geomean")

            v_ok, v_checks = history.verify_history(hfile, strict=True)
            self.assertTrue(v_ok, msg=f"verify failed: {v_checks}")

            diff = history.diff_snapshots(rec0, rec6)
            self.assertFalse(diff["comparability"]["comparable"])
            warnings = diff["comparability"]["warnings"]
            self.assertTrue(any("memory_delay_cycles=0 vs 6" in w for w in warnings), msg=f"warnings={warnings}")

            # Simulate legacy v1 snapshot vs v2 snapshot
            rec_v1 = json.loads(json.dumps(rec0))
            rec_v1["fairness"]["scoring_version"] = "v1_linear_65_25_10"
            diff_ver = history.diff_snapshots(rec_v1, rec6)
            self.assertFalse(diff_ver["comparability"]["comparable"])
            self.assertTrue(
                any(
                    "v1_linear_65_25_10 vs v2_hierarchical_geomean" in w
                    for w in diff_ver["comparability"]["warnings"]
                ),
                msg=f"warnings={diff_ver['comparability']['warnings']}",
            )


class TestDualEnvCacheTrackAndBusStalls(unittest.TestCase):
    """验证 ibus/dbus 停顿解析、独立双环境缓存分榜（不改变三赛道主榜权重）、HTML/PR 渲染与历史入账。"""

    def test_parse_ibus_dbus_stalls_and_dual_env_cache_track_isolation(self) -> None:
        mc_dual = runner.parse_sim_microarch_counters(
            "Executed cycles: 50000\nBus stall cycles: ibus=31000 dbus=9000 total=40000\n"
        )
        self.assertEqual(mc_dual["bus_wait_cycles"], 40000)
        self.assertEqual(mc_dual["ibus_stall_cycles"], 31000)
        self.assertEqual(mc_dual["dbus_stall_cycles"], 9000)

        mc_single = runner.parse_sim_microarch_counters("Bus stall cycles: total=12345\n")
        self.assertEqual(mc_single["bus_wait_cycles"], 12345)
        self.assertIsNone(mc_single["ibus_stall_cycles"])
        self.assertIsNone(mc_single["dbus_stall_cycles"])

        cfgs = [_make_cfg("nocache_fast"), _make_cfg("cached_core", has_cache=True)]
        # On lat=0, nocache_fast beats cached_core (1000 vs 1250); on lat=6, cached_core flips to #1!
        res_nc = _build_track_results(
            compute_cycles=[1000], control_cycles=[1000], memory_cycles=[1000],
            memory_delayed_cycles=[3000], memory_delay_n=6, e2e_cycles=[1000, 1000],
        )
        res_cc = _build_track_results(
            compute_cycles=[1000], control_cycles=[1000], memory_cycles=[1000],
            memory_delayed_cycles=[1500], memory_delay_n=6, e2e_cycles=[1250, 1250],
        )
        # First compute baseline Overall score WITHOUT dual_env_cache_track
        _, cmp_before = runner.build_comparison_report(cfgs, [res_nc, res_cc])
        ov_before = {e["core"]: e["overall_perf_score"] for e in cmp_before["leaderboard"]}

        # Now mark e2e items + control item as dual_env_cache_track=True with lat=6 delayed data
        for r in res_nc:
            if r.perf_track in ("e2e_ref", "control"):
                r.dual_env_cache_track = True
                r.delayed_cycles = r.cycles * 4  # 4.0x slowdown without cache
                r.delayed_status = runner.ST_PASS
                r.memory_delay_cycles = 6
                r.delayed_bus_wait_cycles = 1000
                r.delayed_ibus_stall_cycles = 750
                r.delayed_dbus_stall_cycles = 250
        for r in res_cc:
            if r.perf_track in ("e2e_ref", "control"):
                r.dual_env_cache_track = True
                r.delayed_cycles = int(r.cycles * 1.1)  # 1.1x slowdown with cache
                r.delayed_status = runner.ST_PASS
                r.memory_delay_cycles = 6
                r.delayed_bus_wait_cycles = 200
                r.delayed_ibus_stall_cycles = 80
                r.delayed_dbus_stall_cycles = 120

        md, cmp_after = runner.build_comparison_report(cfgs, [res_nc, res_cc])
        ov_after = {e["core"]: e["overall_perf_score"] for e in cmp_after["leaderboard"]}
        # 主榜三赛道 Overall 绝对不能被独立双环境缓存赛道改写
        self.assertEqual(ov_before, ov_after)

        de = cmp_after["dual_env_cache_track"]
        self.assertIsNotNone(de)
        self.assertTrue(de["enabled"])
        self.assertEqual(de["total"], 3)
        nc_ce = de["cores"]["nocache_fast"]
        cc_ce = de["cores"]["cached_core"]
        self.assertEqual(nc_ce["ideal_rank"], 1)
        self.assertEqual(cc_ce["ideal_rank"], 2)
        self.assertEqual(cc_ce["delayed_rank"], 1)
        self.assertEqual(nc_ce["delayed_rank"], 2)
        self.assertEqual(cc_ce["rank_delta"], 1)
        self.assertEqual(nc_ce["rank_delta"], -1)
        self.assertAlmostEqual(nc_ce["retention_pct"], 25.0, places=1)
        self.assertGreater(cc_ce["retention_pct"], 85.0)
        self.assertAlmostEqual(nc_ce["ibus_stall_share_pct"], 75.0, places=1)
        self.assertAlmostEqual(nc_ce["dbus_stall_share_pct"], 25.0, places=1)

        # Markdown, PR scorecard, HTML, and history schema verification
        self.assertIn("缓存效益独立双环境分榜", md)
        sc_md = format_pr_scorecard.render_scorecard(cmp_after, "cached_core")
        self.assertIn("缓存效益独立双环境分榜", sc_md)
        with tempfile.TemporaryDirectory() as td:
            cmp_p = Path(td) / "cmp.json"
            html_p = Path(td) / "report.html"
            h_p = Path(td) / "hist.jsonl"
            cmp_p.write_text(json.dumps(cmp_after, ensure_ascii=False), encoding="utf-8")
            report.generate_report_file(cmp_p, html_p, enable_history=False)
            html = html_p.read_text(encoding="utf-8")
            self.assertIn("缓存效益独立双环境分榜", html)
            node_bin = shutil.which("node") or shutil.which("node.exe")
            if node_bin:
                js_blocks = [
                    body
                    for attrs, body in re.findall(r"<script([^>]*)>(.*?)</script>", html, re.S | re.I)
                    if not re.search(r'type=["\']application/json["\']', attrs, re.I)
                ]
                subprocess.run(
                    [node_bin, "-e", "const fs=require('fs'),vm=require('vm');new vm.Script(fs.readFileSync(0,'utf8'));"],
                    input="\n".join(js_blocks),
                    text=True,
                    check=True,
                )
            rec, _ = history.record_snapshot(cmp_p, history_path=h_p, label="dual-env-check")
            v_ok, v_checks = history.verify_history(h_p, strict=True)
            self.assertTrue(v_ok, msg=f"verify failed: {v_checks}")
            cc_hist = next(c for c in rec["cores"] if c["core"] == "cached_core")
            self.assertEqual(cc_hist["dual_env_cache"]["delayed_rank"], 1)


class TestE2eRefConsistencyDiagnostics(unittest.TestCase):
    """验证 Δ_e2e 偏离率、>25% 中性微架构诊断提示与正式核 >=5 才输出 Spearman ρ 的边界逻辑。"""

    def test_divergence_notice_neutral_and_spearman_sample_gate(self) -> None:
        # 1) 3 颗正式核（< 5）：计算 Δ_e2e 与中性提示，但抑制 Spearman ρ 避免小样本噪声
        cfgs3 = [_make_cfg("base"), _make_cfg("balanced"), _make_cfg("divergent")]
        # base: overall=100, e2e=100 -> Δ=0%
        # balanced: overall=200, e2e=180 -> Δ=11.1% (<= 25%, 无提示)
        # divergent: overall=200, e2e=125 -> Δ=60.0% (> 25%, 触发中性微架构提示)
        res3 = [
            _build_track_results(compute_cycles=[1000], control_cycles=[1000], memory_cycles=[1000], e2e_cycles=[1000, 1000]),
            _build_track_results(compute_cycles=[500], control_cycles=[500], memory_cycles=[500], e2e_cycles=[556, 556]),
            _build_track_results(compute_cycles=[500], control_cycles=[500], memory_cycles=[500], e2e_cycles=[800, 800]),
        ]
        md3, cmp3 = runner.build_comparison_report(cfgs3, res3)
        e2e3 = cmp3["e2e_consistency"]
        self.assertIsNotNone(e2e3)
        self.assertEqual(e2e3["formal_sample_count"], 3)
        self.assertFalse(e2e3["spearman_eligible"])
        self.assertIsNone(e2e3["spearman_rho"])
        self.assertEqual(e2e3["flagged_cores"], ["divergent"])
        self.assertAlmostEqual(e2e3["cores"]["base"]["divergence_pct"], 0.0, places=1)
        self.assertFalse(e2e3["cores"]["balanced"]["notice"])
        self.assertTrue(e2e3["cores"]["divergent"]["notice"])
        self.assertAlmostEqual(e2e3["cores"]["divergent"]["divergence_pct"], 60.0, places=1)
        hint = e2e3["cores"]["divergent"]["hint"]
        self.assertIn("排查微架构瓶颈", hint)
        self.assertNotIn("刷分", hint)
        self.assertNotIn("作弊", hint)
        self.assertNotIn("Spearman", md3)

        sc3 = format_pr_scorecard.render_scorecard(cmp3, "divergent")
        self.assertIn("Δ_e2e = 60.0%", sc3)
        self.assertIn("排查微架构瓶颈", sc3)
        self.assertNotIn("刷分", sc3)

        # 2) 5 颗正式核（>= 5）：计算精确 Spearman ρ 并在 Markdown / HTML / Scorecard 中展示
        cfgs5 = [_make_cfg(f"core_{i}") for i in range(5)]
        # overall 单调递增 (100, 125, 166.7, 200, 250)，e2e 同步单调递增 -> Spearman ρ = 1.0
        cyc_list = [1000, 800, 600, 500, 400]
        res5 = [
            _build_track_results(compute_cycles=[c], control_cycles=[c], memory_cycles=[c], e2e_cycles=[c, c])
            for c in cyc_list
        ]
        md5, cmp5 = runner.build_comparison_report(cfgs5, res5)
        e2e5 = cmp5["e2e_consistency"]
        self.assertTrue(e2e5["spearman_eligible"])
        self.assertEqual(e2e5["formal_sample_count"], 5)
        self.assertAlmostEqual(e2e5["spearman_rho"], 1.0, places=4)
        self.assertIn("Spearman ρ", md5)
        self.assertIn("1.0000", md5)

        sc5 = format_pr_scorecard.render_scorecard(cmp5, "core_4")
        self.assertIn("Spearman", sc5)
        with tempfile.TemporaryDirectory() as td:
            cmp_p = Path(td) / "cmp5.json"
            html_p = Path(td) / "rep5.html"
            cmp_p.write_text(json.dumps(cmp5, ensure_ascii=False), encoding="utf-8")
            report.generate_report_file(cmp_p, html_p, enable_history=False)
            html5 = html_p.read_text(encoding="utf-8")
            self.assertIn("端到端一致性微架构诊断", html5)
            self.assertIn("Spearman", html5)
            node_bin = shutil.which("node") or shutil.which("node.exe")
            if node_bin:
                js_blocks = [
                    body
                    for attrs, body in re.findall(r"<script([^>]*)>(.*?)</script>", html5, re.S | re.I)
                    if not re.search(r'type=["\']application/json["\']', attrs, re.I)
                ]
                subprocess.run(
                    [node_bin, "-e", "const fs=require('fs'),vm=require('vm');new vm.Script(fs.readFileSync(0,'utf8'));"],
                    input="\n".join(js_blocks),
                    text=True,
                    check=True,
                )

        # 3) 反向单调验证 Spearman ρ = -1.0 以及并列秩稳定性
        self.assertAlmostEqual(runner._compute_spearman_rho([1, 2, 3, 4, 5], [5, 4, 3, 2, 1]), -1.0, places=4)
        rho_ties = runner._compute_spearman_rho([100, 100, 80, 60, 40], [100, 100, 80, 60, 40])
        self.assertAlmostEqual(rho_ties, 1.0, places=4)


if __name__ == "__main__":
    unittest.main()
