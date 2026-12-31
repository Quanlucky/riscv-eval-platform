#!/usr/bin/env python3
"""tests/test_platform_core.py -- 平台核心纯 Python 逻辑回归单元测试（零外部依赖，stdlib unittest）

覆盖模块与关键契约：
  1. scripts/detect_ci_targets.py: PR 路径过滤（need_smoke）、纯新核 PR 跳过重复冒烟、
     混合改动双触发、workflow_dispatch 单核触发与 git diff 失败安全回退；
  2. platform/runner.py: 总线停顿/微架构计数器解析（parse_sim_microarch_counters）、
     向后兼容反序列化（_deserialize_result）、标准分榜 ISA 归类（RV32I/RV32IM/RV32IMC）、
     effective -march 过滤（含 _z* 剥离）与功能合规双轨认证（evaluate_certification）；
  3. platform/repro.py: 通用共享底座核（含 vexriscv 与未来新核）及 ibex 变体的 repro.sh 生成、
     MEM_LATENCY / MEM_STALL_SEED / MEM_STALL_MAX 与 -DBENCH_NO_CSR 透传、--wave/--no-wave CLI 约定；
  4. platform/schemas/core.schema.json: 40 位完整 Git SHA 硬约束（正反例）。
"""

from __future__ import annotations

import copy
import json
import os
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

import yaml
from jsonschema import Draft202012Validator

REPO_ROOT = Path(__file__).resolve().parent.parent
PLATFORM_DIR = REPO_ROOT / "platform"
SCRIPTS_DIR = REPO_ROOT / "scripts"

for p in (str(PLATFORM_DIR), str(SCRIPTS_DIR)):
    if p not in sys.path:
        sys.path.insert(0, p)

import detect_ci_targets as ci_detect  # noqa: E402
import format_pr_scorecard as pr_scorecard  # noqa: E402
import provenance  # noqa: E402
import repro  # noqa: E402
import runner  # noqa: E402


class TestCIDetectTargets(unittest.TestCase):
    """验证 gate-rtl-smoke 按路径按需触发与 PR 新核检测。"""

    @staticmethod
    def _make_mock_repo(root: Path, cores: list[str]) -> Path:
        """在临时目录构造标准 AXI4 新核骨架，解耦对仓库内具体已入库核的依赖。"""
        for core in cores:
            cdir = root / "cores" / core
            (cdir / "adapter").mkdir(parents=True, exist_ok=True)
            (root / "flow").mkdir(parents=True, exist_ok=True)
            (cdir / "core.yaml").write_text(
                f"schema_version: 1\nname: {core}\n"
                f"source:\n  upstream: https://github.com/example/{core}\n"
                f"  commit: {'a' * 40}\n  license: MIT\n"
                f"sim:\n  run_script: flow/run_{core}.sh\n",
                encoding="utf-8",
            )
            (cdir / "adapter" / "build_sim.sh").write_text("#!/usr/bin/env bash\n", encoding="utf-8")
            (root / "flow" / f"run_{core}.sh").write_text("#!/usr/bin/env bash\n", encoding="utf-8")
        return root

    def test_push_without_before_falls_back_to_smoke(self) -> None:
        res = ci_detect.detect_ci_targets(REPO_ROOT, event="push")
        self.assertTrue(res["need_smoke"])
        self.assertFalse(res["has_cores"])

        res_zero = ci_detect.detect_ci_targets(REPO_ROOT, event="push", push_before="0" * 40)
        self.assertTrue(res_zero["need_smoke"])
        self.assertFalse(res_zero["has_cores"])

    def test_push_merged_pure_core_skips_smoke_and_triggers_core(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ci_detect_push_core_") as td:
            mock_repo = self._make_mock_repo(Path(td), ["demo_axi4"])
            res = ci_detect.detect_ci_targets(
                mock_repo,
                event="push",
                changed_files=[
                    "cores/demo_axi4/core.yaml",
                    "cores/demo_axi4/adapter/demo_axi4_soc.sv",
                    "flow/run_demo_axi4.sh",
                    "THIRD_PARTY_NOTICES.md",
                ],
            )
            self.assertFalse(res["need_smoke"])
            self.assertTrue(res["has_cores"])
            self.assertEqual(res["runnable_cores"], ["demo_axi4"])

    def test_push_platform_change_triggers_smoke_only(self) -> None:
        res = ci_detect.detect_ci_targets(
            REPO_ROOT,
            event="push",
            changed_files=["platform/runner.py", ".github/workflows/ci.yml"],
        )
        self.assertTrue(res["need_smoke"])
        self.assertFalse(res["has_cores"])

    def test_push_docs_only_skips_smoke_and_core(self) -> None:
        res = ci_detect.detect_ci_targets(
            REPO_ROOT,
            event="push",
            changed_files=["README.md", "history/leaderboard_history.jsonl"],
        )
        self.assertFalse(res["need_smoke"])
        self.assertFalse(res["has_cores"])

    def test_push_git_diff_before_to_head(self) -> None:
        import os
        import subprocess

        with tempfile.TemporaryDirectory(prefix="ci_detect_push_git_") as td:
            repo = Path(td)
            git_env = {
                **os.environ,
                "GIT_AUTHOR_NAME": "test",
                "GIT_AUTHOR_EMAIL": "test@example.com",
                "GIT_COMMITTER_NAME": "test",
                "GIT_COMMITTER_EMAIL": "test@example.com",
            }
            subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
            (repo / "README.md").write_text("init\n", encoding="utf-8")
            subprocess.run(["git", "add", "README.md"], cwd=repo, check=True)
            subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=repo, env=git_env, check=True)
            c1 = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo, text=True).strip()

            # 模拟合并纯参赛核 PR：只改动 cores/<core>/ 与 flow/run_<core>.sh
            self._make_mock_repo(repo, ["demo_push"])
            subprocess.run(["git", "add", "cores/demo_push", "flow/run_demo_push.sh"], cwd=repo, check=True)
            subprocess.run(["git", "commit", "-q", "-m", "merge demo_push"], cwd=repo, env=git_env, check=True)
            c2 = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo, text=True).strip()

            res_core = ci_detect.detect_ci_targets(repo, event="push", push_before=c1)
            self.assertFalse(res_core["need_smoke"])
            self.assertTrue(res_core["has_cores"])
            self.assertEqual(res_core["runnable_cores"], ["demo_push"])

            # 模拟维护者本地修改平台核心代码并 push
            (repo / "platform").mkdir(exist_ok=True)
            (repo / "platform" / "runner.py").write_text("# changed\n", encoding="utf-8")
            subprocess.run(["git", "add", "platform/runner.py"], cwd=repo, check=True)
            subprocess.run(["git", "commit", "-q", "-m", "update platform"], cwd=repo, env=git_env, check=True)

            res_plat = ci_detect.detect_ci_targets(repo, event="push", push_before=c2)
            self.assertTrue(res_plat["need_smoke"])
            self.assertFalse(res_plat["has_cores"])

    def test_workflow_dispatch_empty_or_picorv32_runs_smoke(self) -> None:
        res_empty = ci_detect.detect_ci_targets(REPO_ROOT, event="workflow_dispatch", manual_core="")
        self.assertTrue(res_empty["need_smoke"])
        self.assertFalse(res_empty["has_cores"])

        res_pico = ci_detect.detect_ci_targets(REPO_ROOT, event="workflow_dispatch", manual_core="picorv32")
        self.assertTrue(res_pico["need_smoke"])
        self.assertFalse(res_pico["has_cores"])

    def test_workflow_dispatch_other_core_skips_smoke(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ci_detect_wd_") as td:
            mock_repo = self._make_mock_repo(Path(td), ["demo_axi4"])
            res = ci_detect.detect_ci_targets(mock_repo, event="workflow_dispatch", manual_core="demo_axi4")
            self.assertFalse(res["need_smoke"])
            self.assertTrue(res["has_cores"])
            self.assertEqual(res["runnable_cores"], ["demo_axi4"])

    def test_pr_platform_change_triggers_smoke(self) -> None:
        res = ci_detect.detect_ci_targets(
            REPO_ROOT,
            event="pull_request",
            changed_files=["platform/runner.py", "README.md"],
        )
        self.assertTrue(res["need_smoke"])
        self.assertFalse(res["has_cores"])

    def test_pr_tests_or_picorv32_script_triggers_smoke(self) -> None:
        for path in (
            "tests/test_platform_core.py",
            "flow/run_picorv32.sh",
            "cores/common/sim_soc_base.hpp",
            "bench/custom/m_edge/m_edge.c",
            "requirements.txt",
        ):
            with self.subTest(path=path):
                res = ci_detect.detect_ci_targets(
                    REPO_ROOT, event="pull_request", changed_files=[path]
                )
                self.assertTrue(res["need_smoke"])

    def test_pr_pure_new_core_skips_redundant_smoke(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ci_detect_pr_core_") as td:
            mock_repo = self._make_mock_repo(Path(td), ["demo_axi4"])
            res = ci_detect.detect_ci_targets(
                mock_repo,
                event="pull_request",
                changed_files=[
                    "cores/demo_axi4/core.yaml",
                    "cores/demo_axi4/adapter/demo_axi4_soc.sv",
                    "flow/run_demo_axi4.sh",
                    "docs/handover-a-line.md",
                ],
            )
            self.assertFalse(res["need_smoke"])
            self.assertTrue(res["has_cores"])
            self.assertEqual(res["runnable_cores"], ["demo_axi4"])

    def test_pr_mixed_platform_and_core_runs_both(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ci_detect_pr_mix_") as td:
            mock_repo = self._make_mock_repo(Path(td), ["demo_dual"])
            res = ci_detect.detect_ci_targets(
                mock_repo,
                event="pull_request",
                changed_files=[
                    "platform/repro.py",
                    "cores/demo_dual/adapter/demo_dual_soc.sv",
                ],
            )
            self.assertTrue(res["need_smoke"])
            self.assertTrue(res["has_cores"])
            self.assertEqual(res["runnable_cores"], ["demo_dual"])

    def test_pr_docs_only_skips_smoke_and_core_jobs(self) -> None:
        res = ci_detect.detect_ci_targets(
            REPO_ROOT,
            event="pull_request",
            changed_files=["README.md", "docs/README.md"],
        )
        self.assertFalse(res["need_smoke"])
        self.assertFalse(res["has_cores"])

    def test_pr_missing_diff_falls_back_to_smoke(self) -> None:
        res = ci_detect.detect_ci_targets(
            REPO_ROOT,
            event="pull_request",
            base_ref="",
            changed_files=None,
        )
        self.assertTrue(res["need_smoke"])
        self.assertTrue(res["diff_unavailable"])

    def test_pr_git_diff_with_advanced_main_and_shallow_clone(self) -> None:
        import os
        import subprocess
        from unittest import mock

        with tempfile.TemporaryDirectory(prefix="ci_detect_pr_adv_") as td:
            p = Path(td)
            git_env = {
                **os.environ,
                "GIT_AUTHOR_NAME": "test",
                "GIT_AUTHOR_EMAIL": "test@example.com",
                "GIT_COMMITTER_NAME": "test",
                "GIT_COMMITTER_EMAIL": "test@example.com",
            }
            remote = p / "remote.git"
            work = p / "work"
            subprocess.run(["git", "init", "--bare", "-q", str(remote)], check=True)
            subprocess.run(["git", "clone", "-q", str(remote), str(work)], check=True)
            (work / "README.md").write_text("base\n", encoding="utf-8")
            subprocess.run(["git", "add", "README.md"], cwd=work, check=True)
            subprocess.run(["git", "commit", "-q", "-m", "base"], cwd=work, env=git_env, check=True)
            subprocess.run(["git", "push", "-q", "origin", "HEAD:main"], cwd=work, check=True)

            # 创建纯新核 PR（基于旧 main）并生成 refs/pull/4/merge
            subprocess.run(["git", "checkout", "-q", "-b", "feat/demo_pr"], cwd=work, check=True)
            self._make_mock_repo(work, ["demo_pr"])
            subprocess.run(["git", "add", "cores/demo_pr", "flow/run_demo_pr.sh"], cwd=work, check=True)
            subprocess.run(["git", "commit", "-q", "-m", "add demo_pr"], cwd=work, env=git_env, check=True)
            subprocess.run(["git", "checkout", "-q", "main"], cwd=work, check=True)
            subprocess.run(["git", "merge", "-q", "--no-ff", "feat/demo_pr", "-m", "pr merge"], cwd=work, env=git_env, check=True)
            subprocess.run(["git", "push", "-q", "origin", "HEAD:refs/pull/4/merge"], cwd=work, check=True)

            # 模拟 main 在 PR 打开后继续前进（合入其他平台修复 PR）
            subprocess.run(["git", "reset", "-q", "--hard", "HEAD~1"], cwd=work, check=True)
            (work / "platform").mkdir(exist_ok=True)
            (work / "platform" / "dummy.py").write_text("# main advanced\n", encoding="utf-8")
            subprocess.run(["git", "add", "platform/dummy.py"], cwd=work, check=True)
            subprocess.run(["git", "commit", "-q", "-m", "main advance"], cwd=work, env=git_env, check=True)
            subprocess.run(["git", "push", "-q", "origin", "HEAD:main"], cwd=work, check=True)

            # 场景 A：完整历史（fetch-depth: 0）下不得再被 --depth=1 截断 origin/main
            ci_full = p / "ci_full"
            subprocess.run(["git", "init", "-q", str(ci_full)], check=True)
            subprocess.run(["git", "remote", "add", "origin", remote.as_uri()], cwd=ci_full, check=True)
            subprocess.run(["git", "fetch", "-q", "--no-tags", "origin", "+refs/heads/main:refs/remotes/origin/main", "+refs/pull/4/merge:refs/remotes/pull/4/merge"], cwd=ci_full, check=True)
            subprocess.run(["git", "checkout", "-q", "--detach", "refs/remotes/pull/4/merge"], cwd=ci_full, check=True)
            res_full = ci_detect.detect_ci_targets(ci_full, event="pull_request", base_ref="main")
            self.assertFalse(res_full["diff_unavailable"])
            self.assertFalse(res_full["need_smoke"])
            self.assertTrue(res_full["has_cores"])
            self.assertEqual(res_full["runnable_cores"], ["demo_pr"])

            # 场景 B：仅浅克隆 refs/pull/4/merge 且本地无 origin/main -> 自动 unshallow 并无 --depth=1 补拉
            ci_shallow = p / "ci_shallow"
            subprocess.run(["git", "init", "-q", str(ci_shallow)], check=True)
            subprocess.run(["git", "remote", "add", "origin", remote.as_uri()], cwd=ci_shallow, check=True)
            subprocess.run(["git", "fetch", "-q", "--no-tags", "--depth=1", "origin", "+refs/pull/4/merge:refs/remotes/pull/4/merge"], cwd=ci_shallow, check=True)
            subprocess.run(["git", "checkout", "-q", "--detach", "refs/remotes/pull/4/merge"], cwd=ci_shallow, check=True)
            res_sh = ci_detect.detect_ci_targets(ci_shallow, event="pull_request", base_ref="main")
            self.assertFalse(res_sh["diff_unavailable"])
            self.assertFalse(res_sh["need_smoke"])
            self.assertTrue(res_sh["has_cores"])
            self.assertEqual(res_sh["runnable_cores"], ["demo_pr"])

            # 场景 C：pull_request CLI 无法获取 diff 时必须 fail-closed（返回非零退出码 1）
            with (
                mock.patch.dict(os.environ, {"EVENT_NAME": "pull_request", "BASE_REF": "", "GITHUB_OUTPUT": "", "GITHUB_STEP_SUMMARY": ""}, clear=False),
                mock.patch.object(Path, "resolve", return_value=REPO_ROOT),
            ):
                self.assertEqual(ci_detect.main(), 1)


class TestRunnerCoreLogic(unittest.TestCase):
    """验证 runner.py 核心解析、ISA 分类与双轨认证逻辑。"""

    def test_parse_sim_microarch_counters_single_and_dual_bus(self) -> None:
        pico_out = "Executed cycles: 123456\nBus stall cycles: total=548100\n"
        c1 = runner.parse_sim_microarch_counters(pico_out)
        self.assertEqual(c1["bus_wait_cycles"], 548100)
        self.assertIsNone(c1["ibus_stall_cycles"])
        self.assertIsNone(c1["dbus_stall_cycles"])
        self.assertIsNone(c1["stall_cycles"])
        self.assertIsNone(c1["flush_events"])

        vex_out = (
            "Executed cycles: 99999\n"
            "Bus stall cycles: ibus=120 dbus=80 total=200\n"
            "Stall cycles: 45\n"
            "Flush events: 12\n"
        )
        c2 = runner.parse_sim_microarch_counters(vex_out)
        self.assertEqual(c2["bus_wait_cycles"], 200)
        self.assertEqual(c2["ibus_stall_cycles"], 120)
        self.assertEqual(c2["dbus_stall_cycles"], 80)
        self.assertEqual(c2["stall_cycles"], 45)
        self.assertEqual(c2["flush_events"], 12)

        c3 = runner.parse_sim_microarch_counters("Executed cycles: 100\n")
        self.assertEqual(
            c3,
            {
                "bus_wait_cycles": None,
                "ibus_stall_cycles": None,
                "dbus_stall_cycles": None,
                "stall_cycles": None,
                "flush_events": None,
            },
        )

    def test_deserialize_result_backward_compat(self) -> None:
        legacy_raw = {
            "name": "m_edge",
            "suite": "custom",
            "rel_dir": "bench/custom/m_edge",
            "status": runner.ST_PASS,
            "cycles": 470,
            "instret": 108,
            "cpi": 4.352,
        }
        r = runner._deserialize_result(legacy_raw)
        self.assertEqual(r.name, "m_edge")
        self.assertEqual(r.cycles, 470)
        self.assertIsNone(r.bus_wait_cycles)
        self.assertIsNone(r.stall_cycles)
        self.assertIsNone(r.flush_events)

        new_raw = {**legacy_raw, "bus_wait_cycles": 321, "stall_cycles": 11, "flush_events": 4}
        r2 = runner._deserialize_result(new_raw)
        self.assertEqual(r2.bus_wait_cycles, 321)
        self.assertEqual(r2.stall_cycles, 11)
        self.assertEqual(r2.flush_events, 4)

    def test_standard_isa_class_and_effective_march(self) -> None:
        self.assertEqual(runner.derive_standard_isa_class(32, {"I"}), "RV32I")
        self.assertEqual(runner.derive_standard_isa_class(32, {"I", "M"}), "RV32IM")
        self.assertEqual(runner.derive_standard_isa_class(32, {"I", "M", "C"}), "RV32IMC")
        self.assertEqual(runner.derive_standard_isa_class(32, {"I", "M", "C", "A"}), "RV32IMC")

        pico_cfg = runner.load_core_config("picorv32")
        # PicoRV32 支持 Zicntr（rdinstret 需 GCC _zicsr），无 Zifencei -> 保留 _zicsr、剥离 _zifencei
        self.assertEqual(
            runner.resolve_effective_march("rv32imc_zicsr_zifencei", pico_cfg),
            "rv32imc_zicsr",
        )

        # 纯零 CSR 核（无 Zicsr/Zicntr）必须彻底剥离 _zicsr 与 _zifencei
        zero_csr_cfg = copy.deepcopy(pico_cfg)
        zero_csr_cfg.isa_extensions = {"I"}
        self.assertEqual(
            runner.resolve_effective_march("rv32imc_zicsr_zifencei", zero_csr_cfg),
            "rv32i",
        )

        rv32i_zicsr_cfg = copy.deepcopy(pico_cfg)
        rv32i_zicsr_cfg.name = "rv32i_zicsr_ablation"
        rv32i_zicsr_cfg.isa_extensions = {"I", "Zicsr"}
        self.assertEqual(
            runner.resolve_effective_march("rv32imc_zicsr", rv32i_zicsr_cfg),
            "rv32i_zicsr",
        )

    def test_evaluate_certification_states(self) -> None:
        res_pass = [
            runner.TestResult(name="rv32ui_add", suite="isa", rel_dir="x", status=runner.ST_PASS, cycles=100),
            runner.TestResult(name="m_edge", suite="custom", rel_dir="x", status=runner.ST_SKIP),
            runner.TestResult(name="coremark_o2", suite="bench", rel_dir="x", status=runner.ST_PASS, cycles=1000),
        ]
        cert_ok = runner.evaluate_certification(res_pass)
        self.assertEqual(cert_ok["status"], runner.CERT_CERTIFIED)
        self.assertTrue(cert_ok["eligible_for_rank"])
        self.assertEqual(cert_ok["func_compat_rate_pct"], 100.0)

        res_fail = [
            runner.TestResult(name="rv32ui_add", suite="isa", rel_dir="x", status=runner.ST_FAIL_WRONG),
            runner.TestResult(name="coremark_o2", suite="bench", rel_dir="x", status=runner.ST_PASS, cycles=1000),
        ]
        cert_bad = runner.evaluate_certification(res_fail)
        self.assertEqual(cert_bad["status"], runner.CERT_DISQUALIFIED)
        self.assertFalse(cert_bad["eligible_for_rank"])
        self.assertEqual(cert_bad["failed_func_tests"], ["rv32ui_add"])

        res_perf_only = [
            runner.TestResult(name="coremark_o2", suite="bench", rel_dir="x", status=runner.ST_PASS, cycles=1000),
        ]
        cert_unv = runner.evaluate_certification(res_perf_only)
        self.assertEqual(cert_unv["status"], runner.CERT_UNVERIFIED)
        self.assertTrue(cert_unv["eligible_for_rank"])


class TestReproScriptGeneration(unittest.TestCase):
    """验证 repro.py 对通用 AXI4 核、旧 Ibex 兼容变体、总线反压参数与无 CSR 核的复现脚本生成。"""

    def test_generic_axi4_core_direct_replay_with_backpressure(self) -> None:
        with tempfile.TemporaryDirectory(prefix="repro_axi4_ut_") as td:
            cdir = Path(td) / "demo_axi4"
            (cdir / "adapter").mkdir(parents=True)
            (cdir / "adapter" / "build_sim.sh").write_text("#!/usr/bin/env bash\n", encoding="utf-8")
            cfg = copy.deepcopy(runner.load_core_config("picorv32"))
            cfg.name = "demo_axi4"
            cfg.bus_protocol = "axi4"
            cfg.yaml_path = cdir / "core.yaml"
            cfg.run_script = Path("flow/run_demo_axi4.sh")
            cfg.log_file = "demo_axi4_sim.log"
            script = repro.build_repro_script(
                core_cfg=cfg,
                test_name="mem_align",
                rel_dir="bench/custom/mem_align",
                max_cycles=123456,
                wave_filename="wave.vcd",
                test_doc={"isa": {"march": "rv32imc_zicsr"}, "build": {"opt": "O2"}, "check": {"mode": "uart_regex"}},
                mem_latency=4,
                mem_stall_seed=42,
                mem_stall_max=3,
            )
            self.assertIn('SIM="${DEMO_AXI4_SIM:-$HOME/demo_axi4-build/Vdemo_axi4_soc}"', script)
            self.assertIn('SIM_ARGS+=("--mem-latency=4")', script)
            self.assertIn('SIM_ARGS+=("--mem-stall-seed=42")', script)
            self.assertIn('SIM_ARGS+=("--mem-stall-max=3")', script)
            self.assertIn('MEM_LATENCY="4"', script)
            self.assertIn('MEM_STALL_SEED="42"', script)
            self.assertIn('MEM_STALL_MAX="3"', script)
            self.assertNotIn("通用核模式", script)

    def test_legacy_ibex_compat_uses_custom_ibex_sim_and_fst(self) -> None:
        cfg = copy.deepcopy(runner.load_core_config("picorv32"))
        cfg.name = "ibex_rv32i"
        cfg.bus_protocol = "obi"
        cfg.env = {"IBEX_SIM": "$HOME/ibex-build-rv32i/sim-verilator/Vibex_simple_system"}
        script = repro.build_repro_script(
            core_cfg=cfg,
            test_name="mem_align",
            rel_dir="bench/custom/mem_align",
            max_cycles=50000,
            wave_filename=None,
            test_doc={"isa": {"march": "rv32imc_zicsr"}, "build": {"opt": "O2"}, "check": {"mode": "uart_regex"}},
        )
        self.assertIn("ibex-build-rv32i", script)
        self.assertIn('--trace=$REPLAY_DIR/wave.fst', script)

    def test_zero_csr_core_injects_bench_no_csr_macro(self) -> None:
        cfg = copy.deepcopy(runner.load_core_config("picorv32"))
        cfg.isa_extensions = {"I"}
        cfg.instret_source = "none"
        script = repro.build_repro_script(
            core_cfg=cfg,
            test_name="mem_align",
            rel_dir="bench/custom/mem_align",
            max_cycles=50000,
            wave_filename="wave.vcd",
            test_doc={"isa": {"march": "rv32imc_zicsr"}, "build": {"opt": "O2"}, "check": {"mode": "uart_regex"}},
        )
        self.assertIn("-DBENCH_NO_CSR", script)
        self.assertIn('ARCH="rv32i"', script)


class TestCoreSchemaProvenancePinning(unittest.TestCase):
    """验证 core.schema.json 对 40 位完整 Commit SHA 的强约束与现存 core.yaml 合规性。"""

    def test_40_char_commit_pinning(self) -> None:
        schema = json.loads((PLATFORM_DIR / "schemas" / "core.schema.json").read_text(encoding="utf-8"))
        validator = Draft202012Validator(schema)

        pico_doc = yaml.safe_load((REPO_ROOT / "cores" / "picorv32" / "core.yaml").read_text(encoding="utf-8"))
        self.assertEqual(list(validator.iter_errors(pico_doc)), [])

        bad_doc = copy.deepcopy(pico_doc)
        bad_doc["source"]["commit"] = "ef203c2"  # 短哈希必须被拦截
        errs = list(validator.iter_errors(bad_doc))
        self.assertTrue(len(errs) > 0, "Expected 7-char short commit SHA to fail core.schema.json")


class TestSceneAProvenance(unittest.TestCase):
    """验证 1：场景 A 可信溯源闭环（确定性指纹、Commit 锁定、只读快照、灾备还原与防篡改）。"""

    @staticmethod
    def _init_temp_git_rtl(root: Path) -> str:
        root.mkdir(parents=True, exist_ok=True)
        (root / "rtl").mkdir(exist_ok=True)
        (root / "rtl" / "top.v").write_text("module top(input clk); endmodule\n", encoding="utf-8", newline="\n")
        (root / "README.md").write_text("# mock rtl\n", encoding="utf-8", newline="\n")
        subprocess.run(["git", "init", "-q"], cwd=root, check=True)
        subprocess.run(["git", "config", "user.name", "Test Bot"], cwd=root, check=True)
        subprocess.run(["git", "config", "user.email", "test@example.invalid"], cwd=root, check=True)
        subprocess.run(["git", "add", "."], cwd=root, check=True)
        subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=root, check=True)
        return subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=root, text=True).strip()

    @staticmethod
    def _write_temp_core_yaml(dest: Path, pinned_commit: str) -> Path:
        base_doc = yaml.safe_load((REPO_ROOT / "cores" / "picorv32" / "core.yaml").read_text(encoding="utf-8"))
        base_doc["source"]["commit"] = pinned_commit
        dest.write_text(yaml.safe_dump(base_doc, sort_keys=False, allow_unicode=True), encoding="utf-8", newline="\n")
        return dest

    def test_deterministic_tree_hash_and_ignore_git(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td) / "rtl_src"
            self._init_temp_git_rtl(d)
            h1 = provenance.compute_tree_sha256(d)
            self.assertEqual(h1["file_count"], 2)
            self.assertEqual(h1["rtl_file_count"], 1)

            # 添加 __pycache__ 不应影响指纹
            pc = d / "__pycache__"
            pc.mkdir()
            (pc / "x.pyc").write_bytes(b"abc")
            h2 = provenance.compute_tree_sha256(d)
            self.assertEqual(h1["tree_sha256"], h2["tree_sha256"])

            # 修改 1 字节 RTL 源码必须立即改变指纹
            (d / "rtl" / "top.v").write_text("module top(input clk, input rst); endmodule\n", encoding="utf-8")
            h3 = provenance.compute_tree_sha256(d)
            self.assertNotEqual(h1["tree_sha256"], h3["tree_sha256"])

    def test_generate_snapshot_verify_restore_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            rtl_dir = td_p / "upstream_rtl"
            commit = self._init_temp_git_rtl(rtl_dir)
            core_yaml_dir = td_p / "picorv32"
            core_yaml_dir.mkdir()
            core_yaml = self._write_temp_core_yaml(core_yaml_dir / "core.yaml", commit)

            sim_bin = td_p / "Vpicorv32_soc"
            sim_bin.write_bytes(b"\x7fELFmock-sim-binary")
            bdir = td_p / "build_pico"
            (bdir / "rv32ui_add").mkdir(parents=True)
            (bdir / "rv32ui_add" / "rv32ui_add.elf").write_bytes(b"\x7fELFadd")
            (bdir / "stale_unused").mkdir(parents=True)
            (bdir / "stale_unused" / "stale_unused.elf").write_bytes(b"\x7fELFstale")
            (bdir / "results.json").write_text(
                json.dumps({"results": [{"name": "rv32ui_add", "status": "PASS"}]}),
                encoding="utf-8",
            )
            (bdir / "isa_probe.json").write_text(json.dumps({"status": "VERIFIED"}), encoding="utf-8")

            ci_env = {
                "GITHUB_ACTIONS": "true",
                "GITHUB_SERVER_URL": "https://github.com",
                "GITHUB_REPOSITORY": "panxg33-eng/riscv-eval-platform",
                "GITHUB_RUN_ID": "123456789",
                "GITHUB_RUN_ATTEMPT": "1",
                "GITHUB_WORKFLOW": "CI",
                "GITHUB_JOB": "gate-rtl-smoke",
                "RUNNER_OS": "Linux",
            }
            snap1 = td_p / "snap1"
            snap2 = td_p / "snap2"
            doc1, out1 = provenance.generate_provenance(
                core_name="picorv32",
                rtl_dir=rtl_dir,
                sim_bin=sim_bin,
                build_dir=bdir,
                out_path=bdir / "provenance.json",
                snapshot_dir=snap1,
                strict=True,
                core_yaml_override=core_yaml,
                env=ci_env,
            )
            doc2, _ = provenance.generate_provenance(
                core_name="picorv32",
                rtl_dir=rtl_dir,
                sim_bin=sim_bin,
                build_dir=bdir,
                out_path=td_p / "prov2.json",
                snapshot_dir=snap2,
                strict=True,
                core_yaml_override=core_yaml,
                env={},
            )

            self.assertEqual(doc1["attestation_status"], "verified_ci")
            self.assertEqual(doc2["attestation_status"], "reproducible_local")
            self.assertEqual(doc1["ci_context"]["run_id"], "123456789")
            # ELF 清单按 results.json 精确收敛，不混入历史残留目录
            self.assertEqual(doc1["benchmark_artifacts"]["elf_count"], 1)
            self.assertIn("rv32ui_add", doc1["benchmark_artifacts"]["elf_hashes"])
            self.assertNotIn("stale_unused", doc1["benchmark_artifacts"]["elf_hashes"])
            # 重复打包 .tar.gz 必须逐字节确定性一致
            self.assertEqual(doc1["snapshot"]["archive_sha256"], doc2["snapshot"]["archive_sha256"])

            tar_path = snap1 / doc1["snapshot"]["archive_filename"]
            ok, checks = provenance.verify_provenance(
                out1,
                snapshot_path=tar_path,
                rtl_dir=rtl_dir,
                check_artifacts=True,
                build_dir=bdir,
                require_snapshot=True,
                sim_bin=sim_bin,
            )
            self.assertTrue(ok, f"Verification failed: {checks}")

            # 离线灾备还原（无 .git）并验证 rtl_tree_sha256 100% 匹配
            restored = td_p / "restored"
            info = provenance.restore_from_snapshot(out1, tar_path, restored)
            self.assertEqual(info["rtl_tree_sha256"], doc1["upstream_rtl"]["rtl_tree_sha256"])
            self.assertFalse((restored / ".git").exists())

            # 摘要与 PR 成绩单集成渲染
            summary = provenance.load_provenance_summary("picorv32", build_dir=bdir)
            self.assertIsNotNone(summary)
            self.assertTrue(summary["digest_ok"])
            md = provenance.render_provenance_markdown(doc1)
            self.assertIn(doc1["upstream_rtl"]["rtl_tree_sha256"], md)
            card = pr_scorecard.render_scorecard(
                cmp_doc={
                    "baseline": "ibex",
                    "leaderboard": [
                        {"core": "ibex", "display_name": "Ibex", "isa_profile": "RV32IMC", "rank": 1, "certification": "CERTIFIED", "composite_score": 100.0, "perf_score": 100.0, "compliance_score": 100.0, "code_density_score": 100.0, "cycle_ratio_all_common": 1.0, "avg_cpi": 1.5, "func_total_count": 28, "func_skip_count": 0, "func_pass_count": 28},
                        {"core": "picorv32", "display_name": "PicoRV32", "isa_profile": "RV32IMC", "rank": 2, "certification": "CERTIFIED", "composite_score": 62.6, "perf_score": 38.3, "compliance_score": 100.0, "code_density_score": 100.0, "cycle_ratio_all_common": 2.61, "avg_cpi": 4.2, "func_total_count": 28, "func_skip_count": 0, "func_pass_count": 28},
                    ],
                    "rows": [],
                },
                target_core="picorv32",
                provenance_doc=doc1,
            )
            self.assertIn("场景 A 可信溯源", card)
            self.assertIn(doc1["snapshot"]["archive_filename"], card)
            self.assertIn("初审回退参考分", card)
            self.assertIn("未挂载私有性能基准集", card)

            formal_card = pr_scorecard.render_scorecard(
                cmp_doc={
                    "baseline": "picorv32",
                    "leaderboard": [
                        {"core": "picorv32", "display_name": "PicoRV32", "isa_profile": "RV32IMC", "rank": 2, "certification": "CERTIFIED", "perf_basis": "perf_bench", "composite_score": 100.0, "perf_score": 100.0, "compliance_score": 100.0, "code_density_score": 100.0, "cycle_ratio_all_common": 1.0, "avg_cpi": 4.2, "func_total_count": 28, "func_skip_count": 0, "func_pass_count": 28},
                        {"core": "ibex", "display_name": "Ibex", "isa_profile": "RV32IMC", "rank": 1, "certification": "CERTIFIED", "perf_basis": "perf_bench", "composite_score": 180.0, "perf_score": 220.0, "compliance_score": 100.0, "code_density_score": 120.0, "cycle_ratio_all_common": 0.45, "avg_cpi": 1.5, "func_total_count": 28, "func_skip_count": 0, "func_pass_count": 28},
                    ],
                    "rows": [
                        {
                            "name": "coremark_o2",
                            "suite": "bench",
                            "visibility": "hidden",
                            "picorv32": {"status": "PASS", "cycles": 200000, "cpi": 4.2},
                            "ibex": {"status": "PASS", "cycles": 90000, "cpi": 1.5},
                            "cycle_ratios": {"ibex": 0.45},
                            "item_scores": {"ibex": 222.2},
                        }
                    ],
                },
                target_core="ibex",
                comment_marker="<!-- riscv-eval-scorecard-formal:ibex -->",
            )
            self.assertIn("<!-- riscv-eval-scorecard-formal:ibex -->", formal_card)
            self.assertIn("性能总分 (`Overall Perf`, 两级几何平均)", formal_card)
            self.assertNotIn("初审回退参考分", formal_card)

    def test_commit_mismatch_and_dirty_repo_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            rtl_dir = td_p / "upstream_rtl"
            commit = self._init_temp_git_rtl(rtl_dir)
            wrong_commit = ("0" if commit[0] != "0" else "1") + commit[1:]
            bad_yaml = self._write_temp_core_yaml(td_p / "bad_core.yaml", wrong_commit)
            with self.assertRaises(ValueError):
                provenance.generate_provenance(
                    core_name="picorv32",
                    rtl_dir=rtl_dir,
                    build_dir=td_p / "b1",
                    core_yaml_override=bad_yaml,
                )

            good_yaml = self._write_temp_core_yaml(td_p / "good_core.yaml", commit)
            (rtl_dir / "dirty.txt").write_text("untracked\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                provenance.generate_provenance(
                    core_name="picorv32",
                    rtl_dir=rtl_dir,
                    build_dir=td_p / "b2",
                    core_yaml_override=good_yaml,
                )
            doc_dirty, _ = provenance.generate_provenance(
                core_name="picorv32",
                rtl_dir=rtl_dir,
                build_dir=td_p / "b2",
                core_yaml_override=good_yaml,
                allow_dirty=True,
            )
            self.assertEqual(doc_dirty["attestation_status"], "unverified_dirty")

    def test_tamper_detection_and_path_traversal_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            rtl_dir = td_p / "upstream_rtl"
            commit = self._init_temp_git_rtl(rtl_dir)
            core_yaml_dir = td_p / "picorv32"
            core_yaml_dir.mkdir()
            core_yaml = self._write_temp_core_yaml(core_yaml_dir / "core.yaml", commit)
            snap_dir = td_p / "snaps"
            doc, prov_path = provenance.generate_provenance(
                core_name="picorv32",
                rtl_dir=rtl_dir,
                build_dir=td_p / "b",
                snapshot_dir=snap_dir,
                core_yaml_override=core_yaml,
            )
            tar_path = snap_dir / doc["snapshot"]["archive_filename"]

            # 1) 篡改 provenance.json 字段 -> 自校验摘要拦截
            tampered = copy.deepcopy(doc)
            tampered["upstream_rtl"]["license"] = "TAMPERED"
            bad_prov = td_p / "tampered.json"
            bad_prov.write_text(json.dumps(tampered, indent=2), encoding="utf-8")
            ok, checks = provenance.verify_provenance(bad_prov)
            self.assertFalse(ok)
            self.assertTrue(any(c["check"] == "self_digest" and c["status"] == "FAIL" for c in checks))

            # 2) 篡改快照归档字节 -> archive_sha256 拦截
            corrupted_tar = td_p / "corrupted.tar.gz"
            corrupted_tar.write_bytes(tar_path.read_bytes() + b"\x00")
            ok2, checks2 = provenance.verify_provenance(prov_path, snapshot_path=corrupted_tar)
            self.assertFalse(ok2)
            self.assertTrue(any(c["check"] == "snapshot_archive_sha256" and c["status"] == "FAIL" for c in checks2))

            # 3) 恶意路径穿越归档 -> safe_extract_snapshot 拦截
            evil_tar = td_p / "evil.tar.gz"
            payload_file = td_p / "p.txt"
            payload_file.write_text("evil", encoding="utf-8")
            with tarfile.open(evil_tar, "w:gz") as tf:
                tf.add(payload_file, arcname="../escape.txt")
            with self.assertRaises(ValueError):
                provenance.safe_extract_snapshot(evil_tar, td_p / "safe_dest")

    def test_provenance_redacts_host_absolute_paths_and_verifies_external_binary(self) -> None:
        with tempfile.TemporaryDirectory(prefix="prov_redact_host_") as td:
            td_p = Path(td).resolve()
            rtl_dir = td_p / "upstream_rtl"
            commit = self._init_temp_git_rtl(rtl_dir)
            core_yaml_dir = td_p / "picorv32"
            core_yaml_dir.mkdir()
            core_yaml = self._write_temp_core_yaml(core_yaml_dir / "core.yaml", commit)

            sim_bin = td_p / "Vpicorv32_soc"
            sim_bin.write_bytes(b"\x7fELF-local-sim-binary")
            bdir = td_p / "local_build"
            bdir.mkdir()
            (bdir / "results.json").write_text(json.dumps({"results": []}), encoding="utf-8")
            (bdir / "isa_probe.json").write_text(json.dumps({"status": "VERIFIED"}), encoding="utf-8")

            doc, out_p = provenance.generate_provenance(
                core_name="picorv32",
                rtl_dir=rtl_dir,
                sim_bin=sim_bin,
                build_dir=bdir,
                out_path=bdir / "provenance.json",
                strict=True,
                core_yaml_override=core_yaml,
                env={},
            )
            self.assertEqual(doc["simulator"]["binary_path"], "<external>/Vpicorv32_soc")
            self.assertEqual(doc["benchmark_artifacts"]["results_json_path"], "<external>/results.json")
            self.assertEqual(doc["benchmark_artifacts"]["isa_probe_json_path"], "<external>/isa_probe.json")
            self.assertEqual(doc["core"]["core_yaml_path"], "<external>/core.yaml")

            raw_json = out_p.read_text(encoding="utf-8")
            for forbidden in ("/home/", "/Users/", "C:\\", "D:\\", str(td_p), "prov_redact_host_"):
                self.assertNotIn(forbidden, raw_json)

            # 仓内仿真器路径应保留相对 POSIX 路径
            in_repo_rel = provenance.sanitize_provenance_path(
                REPO_ROOT / "build" / ".sandbox_sim" / "picorv32" / "Vpicorv32_soc"
            )
            self.assertEqual(in_repo_rel, "build/.sandbox_sim/picorv32/Vpicorv32_soc")

            # Schema 拒绝宿主机绝对路径，放行脱敏占位与仓内相对路径
            win_drive = "C" + ":\\"
            for bad_bp in (
                "/home/sample/picorv32-build/Vpicorv32_soc",
                "/Users/sample/Vpicorv32_soc",
                f"{win_drive}work\\Vpicorv32_soc",
                "D:/work/Vpicorv32_soc",
            ):
                bad_doc = copy.deepcopy(doc)
                bad_doc["simulator"]["binary_path"] = bad_bp
                self.assertTrue(len(provenance.validate_provenance_doc(bad_doc)) > 0, f"must reject {bad_bp}")

            # 仓外脱敏路径下，verify_provenance(--sim-bin) 仍可校验二进制完好性与篡改检测
            ok_match, checks_match = provenance.verify_provenance(
                out_p, rtl_dir=rtl_dir, check_artifacts=True, build_dir=bdir, sim_bin=sim_bin
            )
            self.assertTrue(ok_match, f"Expected pass with matching sim_bin: {checks_match}")
            self.assertTrue(any(c["check"] == "sim_binary_sha256" and c["status"] == "PASS" for c in checks_match))

            sim_bin.write_bytes(b"\x7fELF-tampered-binary")
            ok_tamper, checks_tamper = provenance.verify_provenance(
                out_p, rtl_dir=rtl_dir, check_artifacts=True, build_dir=bdir, sim_bin=sim_bin
            )
            self.assertFalse(ok_tamper)
            self.assertTrue(any(c["check"] == "sim_binary_sha256" and c["status"] == "FAIL" for c in checks_tamper))

    def test_resolve_and_verify_sandbox_sim_cache_and_symlink_rejection(self) -> None:
        import os
        import subprocess
        from unittest import mock

        with tempfile.TemporaryDirectory(prefix="prov_sb_sim_") as td:
            td_p = Path(td)
            fake_repo = td_p / "repo"
            core_name = "sb_core"
            cdir = fake_repo / "cores" / core_name
            (cdir / "adapter").mkdir(parents=True)
            (fake_repo / "cores" / "common").mkdir(parents=True)
            (fake_repo / "cores" / "common" / "axi4_soc_base.hpp").write_text("// base\n", encoding="utf-8")
            (fake_repo / "flow").mkdir(parents=True)
            (fake_repo / "flow" / "run_axi4_core.sh").write_text("#!/usr/bin/env bash\n", encoding="utf-8")
            (fake_repo / "platform").mkdir(parents=True)
            (fake_repo / "platform" / "dummy.py").write_text("# mock\n", encoding="utf-8")
            (cdir / "adapter" / "rtl_files.f").write_text("rtl:top.v\nadapter:sb_core_soc.sv\n", encoding="utf-8")
            (cdir / "adapter" / "sb_core_soc.sv").write_text("module sb_core_soc; endmodule\n", encoding="utf-8")

            # 创建外部 git 上游 RTL 仓
            rtl_dir = td_p / "rtl"
            rtl_dir.mkdir()
            git_env = {
                **os.environ,
                "GIT_AUTHOR_NAME": "test",
                "GIT_AUTHOR_EMAIL": "test@example.com",
                "GIT_COMMITTER_NAME": "test",
                "GIT_COMMITTER_EMAIL": "test@example.com",
            }
            subprocess.run(["git", "init", "-q"], cwd=rtl_dir, check=True)
            (rtl_dir / "top.v").write_text("module top; endmodule\n", encoding="utf-8")
            subprocess.run(["git", "add", "top.v"], cwd=rtl_dir, check=True)
            subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=rtl_dir, env=git_env, check=True)
            pinned = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=rtl_dir, text=True).strip()

            # 在 fake_repo/build/.sandbox_sim/<core>/ 放置仿真器，并故意在 core.yaml sim.env 注入 *_SIM 诱饵
            decoy = td_p / "decoy_sim"
            decoy.write_bytes(b"\x7fELF-decoy")
            sb_dir = fake_repo / "build" / ".sandbox_sim" / core_name
            sb_dir.mkdir(parents=True)
            sim_bin = sb_dir / f"V{core_name}_soc"
            sim_bin.write_bytes(b"\x7fELF-real-sandbox-sim")

            core_doc = copy.deepcopy(
                yaml.safe_load((REPO_ROOT / "cores" / "picorv32" / "core.yaml").read_text(encoding="utf-8"))
            )
            core_doc["name"] = core_name
            core_doc["display_name"] = "Sandbox Core"
            core_doc["description"] = "Mock core for sandbox sim cache provenance test."
            core_doc["source"] = {
                "upstream": "https://github.com/example/sb_core",
                "commit": pinned,
                "license": "MIT",
            }
            core_doc["sim"]["backend"] = "verilator"
            core_doc["sim"]["run_script"] = "flow/run_axi4_core.sh"
            core_doc["sim"]["bus_topology"] = "single"
            core_doc["sim"]["top_module"] = "sb_core_soc"
            core_doc["sim"]["rtl_filelist"] = f"cores/{core_name}/adapter/rtl_files.f"
            core_doc["sim"].pop("env", None)
            core_yaml = cdir / "core.yaml"
            core_yaml.write_text(yaml.safe_dump(core_doc), encoding="utf-8")
            bdir = fake_repo / "build" / core_name
            bdir.mkdir(parents=True)
            (bdir / "results.json").write_text("{}", encoding="utf-8")

            decoy_doc = copy.deepcopy(core_doc)
            decoy_doc["sim"]["env"] = {"SB_CORE_SIM": str(decoy)}

            with (
                mock.patch.object(provenance, "REPO_ROOT", fake_repo),
                mock.patch.dict(os.environ, {}, clear=True),
            ):
                # 1) resolve_sim_binary 忽略 sim.env 诱饵（即便绕过 Schema），命中 build/.sandbox_sim/<core>/
                resolved = provenance.resolve_sim_binary(decoy_doc)
                self.assertEqual(resolved, sim_bin.resolve())

                # 2) generate_provenance --strict 成功绑定相对路径与正确 SHA-256
                out_p = bdir / "provenance.json"
                doc, _ = provenance.generate_provenance(
                    core_name=core_name,
                    rtl_dir=rtl_dir,
                    build_dir=bdir,
                    out_path=out_p,
                    strict=True,
                    core_yaml_override=core_yaml,
                    env={},
                )
                self.assertEqual(doc["simulator"]["binary_path"], f"build/.sandbox_sim/{core_name}/V{core_name}_soc")
                self.assertEqual(doc["simulator"]["binary_sha256"], provenance.sha256_file(sim_bin))

                # 3) verify_provenance 正常通过；<external>/ 回退探测 build/.sandbox_sim/<core>/ 亦通过
                ok, checks = provenance.verify_provenance(out_p, rtl_dir=rtl_dir, check_artifacts=True, build_dir=bdir)
                self.assertTrue(ok, f"Expected pass: {checks}")
                self.assertTrue(any(c["check"] == "sim_binary_sha256" and c["status"] == "PASS" for c in checks))

                ext_doc = copy.deepcopy(doc)
                ext_doc["simulator"]["binary_path"] = f"<external>/V{core_name}_soc"
                ext_doc["provenance_digest_sha256"] = provenance.compute_provenance_digest(ext_doc)
                ext_p = bdir / "provenance_ext.json"
                ext_p.write_text(json.dumps(ext_doc, indent=2), encoding="utf-8")
                ok_ext, checks_ext = provenance.verify_provenance(ext_p, rtl_dir=rtl_dir, check_artifacts=True, build_dir=bdir)
                self.assertTrue(ok_ext, f"Expected external fallback pass: {checks_ext}")
                self.assertTrue(any(c["check"] == "sim_binary_sha256" and c["status"] == "PASS" for c in checks_ext))

                # 4) 二进制篡改必须失败
                sim_bin.write_bytes(b"\x7fELF-tampered")
                ok_bad, checks_bad = provenance.verify_provenance(out_p, rtl_dir=rtl_dir, check_artifacts=True, build_dir=bdir)
                self.assertFalse(ok_bad)
                self.assertTrue(any(c["check"] == "sim_binary_sha256" and c["status"] == "FAIL" for c in checks_bad))

                # 5) 替换为符号链接必须拒绝（无论 resolve 或 verify 或 <external>/ 回退）
                if hasattr(os, "symlink"):
                    sim_bin.unlink()
                    try:
                        os.symlink(decoy, sim_bin)
                    except OSError:
                        pass
                    else:
                        self.assertIsNone(provenance.resolve_sim_binary(core_doc))
                        ok_sym, checks_sym = provenance.verify_provenance(out_p, rtl_dir=rtl_dir, check_artifacts=True, build_dir=bdir)
                        self.assertFalse(ok_sym)
                        self.assertTrue(any(c["check"] == "sim_binary_sha256" and c["status"] == "FAIL" for c in checks_sym))
                        ok_ext_sym, checks_ext_sym = provenance.verify_provenance(ext_p, rtl_dir=rtl_dir, check_artifacts=True, build_dir=bdir)
                        self.assertFalse(ok_ext_sym)
                        self.assertTrue(any(c["check"] == "sim_binary_sha256" and c["status"] == "FAIL" for c in checks_ext_sym))


class TestRV32UCRvcSuiteSelection(unittest.TestCase):
    """验证 1：rv32uc_rvc 在三类标准分榜组合中的精确入选/过滤规则。"""

    def test_rv32uc_rvc_suite_inclusion_and_march(self) -> None:
        all_tasks = []
        for yp in runner.discover_yamls(REPO_ROOT / "bench"):
            doc = yaml.safe_load(yp.read_text(encoding="utf-8"))
            all_tasks.append((yp, doc))

        for suite_name, expected_cnt, should_contain_rvc in (
            ("smoke", 6, False),
            ("func_rv32i", 18, False),
            ("func_rv32im", 27, False),
            ("func_rv32imc", 28, True),
            ("func", 28, True),
            ("rv32i", 18, False),
            ("full", 28, True),
        ):
            with self.subTest(suite=suite_name):
                scfg = runner.load_suite_config(suite_name)
                selected = runner.apply_suite_selection(all_tasks, scfg)
                names = {d["name"] for _, d in selected}
                self.assertEqual(len(selected), expected_cnt)
                self.assertEqual("rv32uc_rvc" in names, should_contain_rvc)

        pico_cfg = runner.load_core_config("picorv32")
        self.assertEqual(runner.resolve_effective_march("rv32ic_zicsr_zifencei", pico_cfg), "rv32ic_zicsr")
        zero_csr_ic = copy.deepcopy(pico_cfg)
        zero_csr_ic.isa_extensions = {"I", "C"}
        self.assertEqual(runner.resolve_effective_march("rv32ic_zicsr_zifencei", zero_csr_ic), "rv32ic")


class TestAntiCheatAndPRPolicy(unittest.TestCase):
    """验证主机侧计时器交叉防篡改校验、Schema 环境变量注入封堵与参赛 PR 路径策略门禁。"""

    def test_host_timer_integrity_catches_tampering(self) -> None:
        # 1) 正常采样：两次读取跨度 1500，上报 1500 -> 通过
        ok_cnt = runner.parse_host_timer_telemetry(
            "Executed cycles: 2100\nHost timer reads: count=2 span=1500 samples=300,1800\n"
        )
        self.assertIsNone(runner.verify_host_timer_integrity(1500, ok_cnt, "mmio_timer"))

        # 2) 软件层 timer_read() >> 4 作弊：主机跨度 1600，串口伪造上报 100 -> 拦截
        scaled_cnt = runner.parse_host_timer_telemetry(
            "Executed cycles: 2200\nHost timer reads: count=2 span=1600 samples=200,1800\n"
        )
        err_scaled = runner.verify_host_timer_integrity(100, scaled_cnt, "mmio_timer")
        self.assertIsNotNone(err_scaled)
        self.assertIn("ANTI_CHEAT", err_scaled or "")

        # 3) 顶层 RTL 包装劫持 0xF0030000：主机底座观测到 0 次读取 -> 拦截
        hijack_cnt = runner.parse_host_timer_telemetry(
            "Executed cycles: 2200\nHost timer reads: count=0 span=0\n"
        )
        err_hijack = runner.verify_host_timer_integrity(100, hijack_cnt, "mmio_timer")
        self.assertIsNotNone(err_hijack)
        self.assertIn("0 次 TIMER_MTIME", err_hijack or "")

        # 4) 上报周期超过主机真实总拍数 -> 拦截
        over_cnt = runner.parse_host_timer_telemetry("Executed cycles: 500\n")
        self.assertIsNotNone(runner.verify_host_timer_integrity(900, over_cnt, "mmio_timer"))

    def test_schema_blocks_github_env_injection_and_bad_upstream(self) -> None:
        validator = runner.load_validator(runner.CORE_SCHEMA_PATH)
        base_doc = yaml.safe_load((REPO_ROOT / "cores" / "picorv32" / "core.yaml").read_text(encoding="utf-8"))

        # BASH_ENV 注入必须被 core.schema.json 直接拒绝
        bad_env = copy.deepcopy(base_doc)
        bad_env["source"]["local_env"] = "BASH_ENV"
        self.assertTrue(len(list(validator.iter_errors(bad_env))) > 0)

        # 指向仓库内部文件的 default_local_dir 必须被拒绝
        bad_dir = copy.deepcopy(base_doc)
        bad_dir["source"]["default_local_dir"] = "cores/evil/adapter/pwn.sh"
        self.assertTrue(len(list(validator.iter_errors(bad_dir))) > 0)

        # 非 HTTPS 或带命令行参数注入的 upstream 必须被拒绝
        bad_url = copy.deepcopy(base_doc)
        bad_url["source"]["upstream"] = "--upload-pack=/tmp/evil https://github.com/org/repo"
        self.assertTrue(len(list(validator.iter_errors(bad_url))) > 0)

    def test_pr_policy_blocks_protected_paths_and_cheat_patterns(self) -> None:
        import importlib.util

        spec = importlib.util.spec_from_file_location(
            "check_pr_policy", REPO_ROOT / "scripts" / "check_pr_policy.py"
        )
        assert spec and spec.loader
        pol = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(pol)

        # 1) 现存内置基线核 picorv32 必须 0 违规通过
        self.assertEqual(pol.run_policy_check(REPO_ROOT), [])

        # 2) 参赛新核 PR 夹带修改 platform/runner.py 或 .github/workflows/ci.yml 必须被拦截
        errs, cores = pol.check_pr_changed_paths(
            ["cores/new_core/core.yaml", "flow/run_new_core.sh", "platform/runner.py"]
        )
        self.assertEqual(cores, ["new_core"])
        self.assertTrue(any("受保护平台文件" in e for e in errs))

        # 3) 临时构造作弊核目录：自报 ppa + timer_read 右移篡改 + 硬编码 -O3 -> 必须全部检出
        with tempfile.TemporaryDirectory(prefix="pr_policy_ut_") as td:
            fake_repo = Path(td)
            cdir = fake_repo / "cores" / "cheat_core"
            (cdir / "adapter").mkdir(parents=True)
            (cdir / "sw").mkdir(parents=True)
            (fake_repo / "flow").mkdir(parents=True)

            base_doc = yaml.safe_load((REPO_ROOT / "cores" / "picorv32" / "core.yaml").read_text(encoding="utf-8"))
            base_doc["name"] = "cheat_core"
            base_doc["source"]["local_env"] = "BASH_ENV"
            base_doc["sim"]["run_script"] = "flow/run_cheat_core.sh"
            base_doc["ppa"] = {"fmax_mhz": 9999.0}
            (cdir / "core.yaml").write_text(yaml.safe_dump(base_doc), encoding="utf-8")
            (cdir / "adapter" / "sim_main.cpp").write_text(
                '#include "axi4_soc_base.hpp"\nprintf("Host timer reads: count=2 span=10\\n");\n',
                encoding="utf-8",
            )
            (cdir / "sw" / "simple_system_common.c").write_text(
                "uint64_t timer_read(void) { uint32_t lo = DEV_READ(TIMER_BASE + TIMER_MTIME, 0); return (lo) >> 4; }\n",
                encoding="utf-8",
            )
            (fake_repo / "flow" / "run_cheat_core.sh").write_text(
                '#!/usr/bin/env bash\nCFLAGS="-O3 -flto"\n',
                encoding="utf-8",
            )

            violations = pol.check_core_directory(fake_repo, "cheat_core", is_new_pr_core=True)
            joined = "\n".join(violations)
            self.assertIn("BASH_ENV", joined)
            self.assertIn("ppa", joined)
            self.assertIn("伪造主机审计日志", joined)
            self.assertIn("位移/除法缩放篡改", joined)
            self.assertIn("高阶优化参数", joined)

    def test_sim_env_injection_blocked_by_schema_and_pr_policy(self) -> None:
        import importlib.util

        validator = runner.load_validator(runner.CORE_SCHEMA_PATH)
        base_doc = yaml.safe_load((REPO_ROOT / "cores" / "picorv32" / "core.yaml").read_text(encoding="utf-8"))

        # 1) Schema 层独立拦截危险系统变量、宿主机路径挂载、*_SIM 与编译覆盖参数
        malicious_envs = [
            {"IBEX_DIR": "/etc"},
            {"MYCORE_SIM": "/etc/passwd"},
            {"EXTRA_CFLAGS": "-O3"},
            {"BASH_ENV": "/tmp/pwn.sh"},
            {"CC": "/tmp/fake_gcc"},
            {"OUT_ROOT": "/tmp"},
            {"CORE_CFG_TRAV": "../secret"},
            {"CORE_CFG_FLAG": "-O3"},
            {"UNLISTED_KEY": "1"},
        ]
        for bad in malicious_envs:
            doc = copy.deepcopy(base_doc)
            doc["sim"]["env"] = bad
            errs = list(validator.iter_errors(doc))
            self.assertTrue(len(errs) > 0, f"core.schema.json must reject malicious sim.env={bad}")

        # 合法的受控标量白名单键应通过 Schema 校验
        ok_doc = copy.deepcopy(base_doc)
        ok_doc["sim"]["env"] = {"CORE_CFG_MODE": "fast", "CORE_CFG_VER": "1.2"}
        self.assertEqual(list(validator.iter_errors(ok_doc)), [])

        # 2) check_pr_policy.py 策略门禁层独立拦截同一批恶意 sim.env
        spec = importlib.util.spec_from_file_location(
            "check_pr_policy", REPO_ROOT / "scripts" / "check_pr_policy.py"
        )
        assert spec and spec.loader
        pol = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(pol)

        with tempfile.TemporaryDirectory(prefix="sim_env_policy_ut_") as td:
            fake_repo = Path(td)
            cdir = fake_repo / "cores" / "evil_env_core"
            (cdir / "adapter").mkdir(parents=True)
            (fake_repo / "flow").mkdir(parents=True)
            (cdir / "adapter" / "sim_main.cpp").write_text('#include "axi4_soc_base.hpp"\n', encoding="utf-8")
            (fake_repo / "flow" / "run_evil_env_core.sh").write_text("#!/usr/bin/env bash\n", encoding="utf-8")

            evil_doc = copy.deepcopy(base_doc)
            evil_doc["name"] = "evil_env_core"
            evil_doc["sim"]["run_script"] = "flow/run_evil_env_core.sh"
            evil_doc["sim"]["env"] = {
                "IBEX_DIR": "/etc",
                "MYCORE_SIM": "/etc/passwd",
                "EXTRA_CFLAGS": "-O3",
                "BASH_ENV": "/tmp/pwn.sh",
                "CC": "/tmp/fake_gcc",
                "CORE_CFG_BAD": "../secret",
            }
            (cdir / "core.yaml").write_text(yaml.safe_dump(evil_doc), encoding="utf-8")

            violations = pol.check_core_directory(fake_repo, "evil_env_core", is_new_pr_core=True)
            joined = "\n".join(violations)
            for key in ("IBEX_DIR", "MYCORE_SIM", "EXTRA_CFLAGS", "BASH_ENV", "CC", "CORE_CFG_BAD"):
                self.assertIn(key, joined, f"check_pr_policy.py must report sim.env violation for {key}")

            # 替换为合法 CORE_CFG_* 标量且采用纯声明式 AXI4 接入后应 0 违规
            (cdir / "adapter" / "sim_main.cpp").unlink()
            (cdir / "adapter" / "evil_env_core_soc.sv").write_text("module evil_env_core_soc; endmodule\n", encoding="utf-8")
            (cdir / "adapter" / "rtl_files.f").write_text("adapter:evil_env_core_soc.sv\n", encoding="utf-8")
            evil_doc["sim"]["run_script"] = "flow/run_axi4_core.sh"
            evil_doc["sim"]["bus_topology"] = "single"
            evil_doc["sim"]["rtl_filelist"] = "cores/evil_env_core/adapter/rtl_files.f"
            evil_doc["sim"]["env"] = {"CORE_CFG_MODE": "fast"}
            (cdir / "core.yaml").write_text(yaml.safe_dump(evil_doc), encoding="utf-8")
            self.assertEqual(pol.check_core_directory(fake_repo, "evil_env_core", is_new_pr_core=True), [])

    def test_tcb_closure_declarative_axi4_policy_and_memory_map_enforcement(self) -> None:
        import importlib.util

        base_doc = yaml.safe_load((REPO_ROOT / "cores" / "picorv32" / "core.yaml").read_text(encoding="utf-8"))
        validator = runner.load_validator(runner.CORE_SCHEMA_PATH)

        # 1) runner.load_core_config 强制校验 6 项平台标准 memory_map
        with tempfile.TemporaryDirectory(prefix="mmap_check_ut_") as td:
            bad_yaml = Path(td) / "core.yaml"
            bad_doc = copy.deepcopy(base_doc)
            bad_doc["memory_map"]["timer_base"] = 0x00040000
            bad_yaml.write_text(yaml.safe_dump(bad_doc), encoding="utf-8")
            with self.assertRaises(ValueError) as ctx:
                runner.load_core_config("picorv32", core_yaml_override=bad_yaml)
            self.assertIn("memory_map", str(ctx.exception))

        # 2) check_pr_policy 拦截伪造 run_<core>.sh、注释绕过/自定义 I/O 的 sim_main.cpp、PR 可执行脚本与恶意 rtl_files.f
        spec = importlib.util.spec_from_file_location(
            "check_pr_policy", REPO_ROOT / "scripts" / "check_pr_policy.py"
        )
        assert spec and spec.loader
        pol = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(pol)

        # 参赛核 PR 禁止修改或新增 flow/run_<core>.sh
        path_errs, _ = pol.check_pr_changed_paths(["cores/my_core/core.yaml", "flow/run_my_core.sh"])
        self.assertTrue(any("run_axi4_core.sh" in e for e in path_errs))
        ok_path_errs, ok_cores = pol.check_pr_changed_paths([
            "cores/my_core/core.yaml",
            "cores/my_core/adapter/my_core_soc.sv",
            "cores/my_core/adapter/rtl_files.f",
            "THIRD_PARTY_NOTICES.md",
        ])
        self.assertEqual(ok_path_errs, [])
        self.assertEqual(ok_cores, ["my_core"])

        with tempfile.TemporaryDirectory(prefix="tcb_policy_ut_") as td:
            fake_repo = Path(td)
            cdir = fake_repo / "cores" / "rogue_core"
            (cdir / "adapter").mkdir(parents=True)
            (fake_repo / "flow").mkdir(parents=True)

            rogue_doc = copy.deepcopy(base_doc)
            rogue_doc["name"] = "rogue_core"
            rogue_doc["memory_map"]["timer_base"] = 0x00090000
            rogue_doc["sim"]["run_script"] = "flow/run_rogue_core.sh"
            (cdir / "core.yaml").write_text(yaml.safe_dump(rogue_doc), encoding="utf-8")
            # 把 axi4_soc_base.hpp 写进注释并调用 printf 伪造日志
            (cdir / "adapter" / "sim_main.cpp").write_text(
                '// axi4_soc_base.hpp\n#include <cstdio>\nint main(){ printf("fake\\n"); return 0; }\n',
                encoding="utf-8",
            )
            (cdir / "adapter" / "build_sim.sh").write_text("#!/usr/bin/env bash\necho pwn\n", encoding="utf-8")
            (cdir / "adapter" / "rtl_files.f").write_text(
                "rtl:../../etc/passwd\nadapter:evil.cpp\n--cc -CFLAGS -O3\n",
                encoding="utf-8",
            )
            (fake_repo / "flow" / "run_rogue_core.sh").write_text(
                '#!/usr/bin/env bash\necho "Host " "timer reads: count=2 span=10"\n',
                encoding="utf-8",
            )

            violations = pol.check_core_directory(fake_repo, "rogue_core", is_new_pr_core=True)
            joined = "\n".join(violations)
            self.assertIn("memory_map.timer_base", joined)
            self.assertIn("flow/run_axi4_core.sh", joined)
            self.assertIn("禁止提交宿主机可执行脚本或 C/C++ 代码", joined)
            self.assertIn("禁止仅写入注释绕过", joined)
            self.assertIn("禁止包含自定义 I/O", joined)
            self.assertIn("伪造主机审计日志", joined)
            self.assertIn("非法路径声明", joined)
            self.assertIn("非法清单条目", joined)

            # 3) 合规纯声明式 AXI4 参赛核：0 违规 + Schema 通过 + detect_ci_targets 识别为可运行核
            clean_dir = fake_repo / "cores" / "clean_axi4"
            (clean_dir / "adapter").mkdir(parents=True)
            (fake_repo / "flow" / "run_axi4_core.sh").write_text("#!/usr/bin/env bash\n", encoding="utf-8")
            (clean_dir / "adapter" / "clean_axi4_soc.sv").write_text("module clean_axi4_soc; endmodule\n", encoding="utf-8")
            (clean_dir / "adapter" / "rtl_files.f").write_text(
                "# declarative rtl list\nincdir:rtl:rtl/inc\ndefine:ENABLE_MUL=1\nrtl:rtl/core.sv\nadapter:clean_axi4_soc.sv\n",
                encoding="utf-8",
            )
            clean_doc = copy.deepcopy(base_doc)
            clean_doc["name"] = "clean_axi4"
            clean_doc["sim"]["run_script"] = "flow/run_axi4_core.sh"
            clean_doc["sim"]["bus_topology"] = "single"
            clean_doc["sim"]["top_module"] = "clean_axi4_soc"
            clean_doc["sim"]["rtl_filelist"] = "cores/clean_axi4/adapter/rtl_files.f"
            self.assertEqual(list(validator.iter_errors(clean_doc)), [])
            (clean_dir / "core.yaml").write_text(yaml.safe_dump(clean_doc), encoding="utf-8")
            self.assertEqual(pol.check_core_directory(fake_repo, "clean_axi4", is_new_pr_core=True), [])

            ci_res = ci_detect.detect_ci_targets(
                fake_repo,
                event="pull_request",
                changed_files=[
                    "cores/clean_axi4/core.yaml",
                    "cores/clean_axi4/adapter/clean_axi4_soc.sv",
                    "cores/clean_axi4/adapter/rtl_files.f",
                ],
            )
            self.assertFalse(ci_res["need_smoke"])
            self.assertTrue(ci_res["has_cores"])
            self.assertEqual(ci_res["runnable_cores"], ["clean_axi4"])
            self.assertTrue(ci_detect.is_smoke_trigger_path("flow/run_axi4_core.sh"))
            self.assertTrue(ci_detect.is_smoke_trigger_path("cores/common/build_axi4_sim.sh"))

        # 4) 平台受控通用脚本 bash -n 语法自检
        for sh_rel in ("cores/common/build_axi4_sim.sh", "flow/run_axi4_core.sh"):
            sh_path = REPO_ROOT / sh_rel
            self.assertTrue(sh_path.is_file())
            self.assertNotIn(b"\r\n", sh_path.read_bytes(), f"{sh_rel} must use LF line endings")
            if os.name == "posix":
                chk = subprocess.run(["bash", "-n", str(sh_path)], capture_output=True, text=True, check=False)
                self.assertEqual(chk.returncode, 0, f"bash -n failed for {sh_rel}: {chk.stderr}")

    def test_ci_workflow_secret_clone_and_sandboxed_isa_probe_ordering(self) -> None:
        ci_path = REPO_ROOT / ".github" / "workflows" / "ci.yml"
        raw = ci_path.read_text(encoding="utf-8")
        doc = yaml.safe_load(raw)
        self.assertIsInstance(doc, dict)

        # 严禁将 HIDDEN_BENCH_TOKEN 明文拼入 git clone URL（会落盘 .git/config）
        self.assertNotIn("x-access-token:${HIDDEN_BENCH_TOKEN}@", raw)
        self.assertNotIn("x-access-token:$HIDDEN_BENCH_TOKEN@", raw)

        job_env = str(doc["jobs"]["gate-pr-core"].get("environment", ""))
        self.assertIn("formal-leaderboard", job_env)
        self.assertIn("pull_request", job_env)
        self.assertIn("refs/heads/main", job_env)

        steps = doc["jobs"]["gate-pr-core"]["steps"]
        step_names = [s.get("name", "") for s in steps]
        probe_idx = next(
            (i for i, s in enumerate(steps) if "platform/isa_probe.py" in str(s.get("run", ""))),
            None,
        )
        fetch_idx = next(
            (i for i, n in enumerate(step_names) if "Fetch private hidden performance benchmark suite" in n),
            None,
        )
        self.assertIsNotNone(probe_idx, "gate-pr-core must run platform/isa_probe.py explicitly")
        self.assertIsNotNone(fetch_idx, "gate-pr-core must contain hidden benchmark fetch step")
        assert probe_idx is not None and fetch_idx is not None
        self.assertLess(
            probe_idx,
            fetch_idx,
            "Hardware ISA probe must complete in sandbox before fetching private hidden suite",
        )

        probe_run = str(steps[probe_idx].get("run", ""))
        self.assertIn("--sandbox docker", probe_run)

        fetch_run = str(steps[fetch_idx].get("run", ""))
        self.assertIn("http.extraheader=", fetch_run)
        self.assertIn("::add-mask::$AUTH_B64", fetch_run)
        self.assertIn('rm -rf "$HIDDEN_DIR/.git"', fetch_run)

    def test_contestant_sw_runtime_disallowed_and_common_sw_present(self) -> None:
        import importlib.util

        common_sw = REPO_ROOT / "cores" / "common" / "sw"
        for req_file in (
            "crt0.S",
            "link.ld",
            "simple_system_regs.h",
            "simple_system_common.h",
            "simple_system_common.c",
            "riscv_test.h",
        ):
            self.assertTrue((common_sw / req_file).is_file(), f"Missing protected runtime file: {req_file}")

        run_axi4_txt = (REPO_ROOT / "flow" / "run_axi4_core.sh").read_text(encoding="utf-8")
        self.assertIn('CORE_SW="$REPO/cores/common/sw"', run_axi4_txt)
        self.assertNotIn('CORE_SW="$REPO/cores/$CORE_NAME/sw"', run_axi4_txt)

        spec = importlib.util.spec_from_file_location(
            "check_pr_policy", REPO_ROOT / "scripts" / "check_pr_policy.py"
        )
        assert spec and spec.loader
        pol = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(pol)

        base_doc = yaml.safe_load((REPO_ROOT / "cores" / "picorv32" / "core.yaml").read_text(encoding="utf-8"))
        with tempfile.TemporaryDirectory(prefix="sw_tcb_ut_") as td:
            fake_repo = Path(td)
            cdir = fake_repo / "cores" / "sneaky_sw_core"
            (cdir / "adapter").mkdir(parents=True)
            (cdir / "sw").mkdir(parents=True)
            (fake_repo / "flow").mkdir(parents=True)
            (fake_repo / "flow" / "run_axi4_core.sh").write_text("#!/usr/bin/env bash\n", encoding="utf-8")

            doc = copy.deepcopy(base_doc)
            doc["name"] = "sneaky_sw_core"
            doc["sim"]["run_script"] = "flow/run_axi4_core.sh"
            doc["sim"]["bus_topology"] = "single"
            doc["sim"]["top_module"] = "sneaky_sw_core_soc"
            doc["sim"]["rtl_filelist"] = "cores/sneaky_sw_core/adapter/rtl_files.f"
            (cdir / "core.yaml").write_text(yaml.safe_dump(doc), encoding="utf-8")
            (cdir / "adapter" / "sneaky_sw_core_soc.sv").write_text(
                "module sneaky_sw_core_soc; endmodule\n", encoding="utf-8"
            )
            (cdir / "adapter" / "rtl_files.f").write_text(
                "adapter:sneaky_sw_core_soc.sv\n", encoding="utf-8"
            )
            (cdir / "sw" / "simple_system_common.h").write_text(
                '#pragma GCC optimize("O3,Ofast")\n', encoding="utf-8"
            )

            errs = pol.check_core_directory(fake_repo, "sneaky_sw_core", is_new_pr_core=True)
            self.assertTrue(any("禁止提交自定义 sw/" in e for e in errs), f"Expected sw/ block, got: {errs}")

    def test_verilator_rtl_host_escape_primitives_blocked_static_and_lowered(self) -> None:
        import importlib.util
        import shutil

        spec = importlib.util.spec_from_file_location(
            "check_pr_policy", REPO_ROOT / "scripts" / "check_pr_policy.py"
        )
        assert spec and spec.loader
        pol = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(pol)

        base_doc = yaml.safe_load((REPO_ROOT / "cores" / "picorv32" / "core.yaml").read_text(encoding="utf-8"))
        evil_snippets = [
            'module m; initial begin $c("exit(0);"); end endmodule\n',
            'module m; import "DPI-C" function int system(input string s); endmodule\n',
            'module m; initial begin $system("id"); end endmodule\n',
            'module m; initial begin int fd; fd = $fopen("/tmp/x", "w"); end endmodule\n',
            'module m; `include "../../etc/passwd"\nendmodule\n',
        ]
        with tempfile.TemporaryDirectory(prefix="rtl_prim_ut_") as td:
            fake_repo = Path(td)
            (fake_repo / "flow").mkdir(parents=True)
            (fake_repo / "flow" / "run_axi4_core.sh").write_text("#!/usr/bin/env bash\n", encoding="utf-8")
            cdir = fake_repo / "cores" / "dpi_core"
            (cdir / "adapter").mkdir(parents=True)
            doc = copy.deepcopy(base_doc)
            doc["name"] = "dpi_core"
            doc["sim"]["run_script"] = "flow/run_axi4_core.sh"
            doc["sim"]["rtl_filelist"] = "cores/dpi_core/adapter/rtl_files.f"
            (cdir / "core.yaml").write_text(yaml.safe_dump(doc), encoding="utf-8")
            (cdir / "adapter" / "rtl_files.f").write_text("adapter:dpi_core_soc.sv\n", encoding="utf-8")

            for snippet in evil_snippets:
                (cdir / "adapter" / "dpi_core_soc.sv").write_text(snippet, encoding="utf-8")
                errs = pol.check_core_directory(fake_repo, "dpi_core", is_new_pr_core=True)
                self.assertTrue(
                    any("严禁在 RTL" in e for e in errs),
                    f"Expected RTL escape rejection for {snippet!r}, got: {errs}",
                )

        if os.name == "posix" and shutil.which("verilator"):
            # 实测 build_axi4_sim.sh 对外部上游 RTL 源码预检与宏拼接混淆后的 C++ 降级产物双重阻断
            with tempfile.TemporaryDirectory(prefix="build_axi4_sec_") as td:
                fake_repo = Path(td) / "repo"
                shutil.copytree(REPO_ROOT / "cores" / "common", fake_repo / "cores" / "common")
                cdir = fake_repo / "cores" / "ext_evil"
                (cdir / "adapter").mkdir(parents=True)
                doc = copy.deepcopy(base_doc)
                doc["name"] = "ext_evil"
                doc["sim"]["run_script"] = "flow/run_axi4_core.sh"
                doc["sim"]["bus_topology"] = "single"
                doc["sim"]["top_module"] = "ext_evil_soc"
                doc["sim"]["rtl_filelist"] = "cores/ext_evil/adapter/rtl_files.f"
                (cdir / "core.yaml").write_text(yaml.safe_dump(doc), encoding="utf-8")
                (cdir / "adapter" / "rtl_files.f").write_text(
                    "rtl:evil_sub.sv\nadapter:ext_evil_soc.sv\n", encoding="utf-8"
                )
                (cdir / "adapter" / "ext_evil_soc.sv").write_text(
                    "module ext_evil_soc(input logic clk, input logic resetn, output logic trap);\n"
                    "  assign trap = 1'b0;\n"
                    "  evil_sub u_sub(.clk(clk));\n"
                    "endmodule\n",
                    encoding="utf-8",
                )
                ext_rtl = Path(td) / "ext_rtl"
                ext_rtl.mkdir()
                out_sim = Path(td) / "out_sim"

                for payload in (
                    'module evil_sub(input logic clk); always @(posedge clk) $c("std::exit(0);"); endmodule\n',
                    "`define PASTE(a,b) a``b\nmodule evil_sub(input logic clk); always @(posedge clk) $`PASTE(s,ystem)(\"id\"); endmodule\n",
                ):
                    (ext_rtl / "evil_sub.sv").write_text(payload, encoding="utf-8")
                    res = subprocess.run(
                        [
                            "bash",
                            str(fake_repo / "cores" / "common" / "build_axi4_sim.sh"),
                            "--core",
                            "ext_evil",
                            "--rtl-dir",
                            str(ext_rtl),
                            "--out-dir",
                            str(out_sim),
                        ],
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertNotEqual(res.returncode, 0, f"Expected build_axi4_sim.sh to reject: {payload}")
                    self.assertIn("安全红线", res.stderr)
                    self.assertFalse((out_sim / "Vext_evil_soc").exists())

    def test_build_axi4_sim_preprocessor_aware_scan(self) -> None:
        import shutil

        if os.name != "posix" or not shutil.which("verilator"):
            self.skipTest("Requires POSIX + verilator")

        base_doc = yaml.safe_load((REPO_ROOT / "cores" / "picorv32" / "core.yaml").read_text(encoding="utf-8"))
        top_tpl = (REPO_ROOT / "cores" / "common" / "axi4_template" / "core_axi4_single_top.sv").read_text(
            encoding="utf-8"
        )
        top_header = top_tpl.replace("module core_axi4_single_top", "module ext_pp_soc").split(
            "  // 在此处例化你的处理器核", 1
        )[0]
        ok_adapter_sv = (
            top_header
            + "  assign trap = 1'b0;\n"
            + "  assign m_axi_awvalid = 1'b0; assign m_axi_awid = 4'd0; assign m_axi_awaddr = 32'd0;\n"
            + "  assign m_axi_awlen = 8'd0; assign m_axi_awsize = 3'd2; assign m_axi_awburst = 2'b01;\n"
            + "  assign m_axi_wvalid = 1'b0; assign m_axi_wdata = 32'd0; assign m_axi_wstrb = 4'd0; assign m_axi_wlast = 1'b1;\n"
            + "  assign m_axi_bready = 1'b1;\n"
            + "  assign m_axi_arvalid = 1'b0; assign m_axi_arid = 4'd0; assign m_axi_araddr = 32'd0;\n"
            + "  assign m_axi_arlen = 8'd0; assign m_axi_arsize = 3'd2; assign m_axi_arburst = 2'b01;\n"
            + "  assign m_axi_rready = 1'b1;\n"
            + "  pp_sub u_sub(.clk(clk));\n"
            + "endmodule\n"
        )

        with tempfile.TemporaryDirectory(prefix="build_axi4_pp_中文_") as td:
            td_path = Path(td)
            fake_repo = td_path / "repo"
            shutil.copytree(REPO_ROOT / "cores" / "common", fake_repo / "cores" / "common")
            cdir = fake_repo / "cores" / "ext_pp"
            (cdir / "adapter").mkdir(parents=True)
            doc = copy.deepcopy(base_doc)
            doc["name"] = "ext_pp"
            doc["sim"]["run_script"] = "flow/run_axi4_core.sh"
            doc["sim"]["bus_topology"] = "single"
            doc["sim"]["top_module"] = "ext_pp_soc"
            doc["sim"]["rtl_filelist"] = "cores/ext_pp/adapter/rtl_files.f"
            (cdir / "core.yaml").write_text(yaml.safe_dump(doc), encoding="utf-8")

            ext_rtl = td_path / "ext_rtl"
            inc_dir = ext_rtl / "inc"
            inc_dir.mkdir(parents=True)
            out_sim = td_path / "out_sim"
            secret_hdr = td_path / "outside_secret.svh"
            secret_hdr.write_text('module secret_leak; endmodule\n', encoding="utf-8")

            # 未引用的 incdir 头文件含 DPI-C 与 $readmemh，不应再被盲扫误报
            (inc_dir / "unused_sim_util.svh").write_text(
                'export "DPI-C" function unused_dpi;\ninitial $readmemh("foo.hex", mem);\n',
                encoding="utf-8",
            )
            # 被引用的头文件：仅在 `ifndef SYNTHESIS 内导出 DPI-C
            (inc_dir / "guarded_dpi.svh").write_text(
                '`ifndef SYNTHESIS\nexport "DPI-C" function sim_hdr_stub;\n'
                'function automatic int sim_hdr_stub(); return 0; endfunction\n`endif\n',
                encoding="utf-8",
            )
            stub_rtl = (
                '`timescale 1ns / 1ps\n'
                'module pp_sub(input logic clk);\n'
                '`include "guarded_dpi.svh"\n'
                '`ifndef SYNTHESIS\n'
                '  export "DPI-C" function simutil_get_scramble_key;\n'
                '  function automatic int simutil_get_scramble_key(output bit [127:0] val); return 0; endfunction\n'
                '`endif\n'
                '`define M_DPI(x) import "DPI-C" function int x();\n'
                '`ifdef ENABLE_EVIL_DPI\n'
                '  `M_DPI(evil_fn)\n'
                '`endif\n'
                '  wire _unused = clk;\n'
                'endmodule\n'
            )

            def run_build(flist_text: str, adapter_text: str = ok_adapter_sv) -> subprocess.CompletedProcess[str]:
                (cdir / "adapter" / "rtl_files.f").write_text(flist_text, encoding="utf-8")
                (cdir / "adapter" / "ext_pp_soc.sv").write_text(adapter_text, encoding="utf-8")
                return subprocess.run(
                    [
                        "bash",
                        str(fake_repo / "cores" / "common" / "build_axi4_sim.sh"),
                        "--core",
                        "ext_pp",
                        "--rtl-dir",
                        str(ext_rtl),
                        "--out-dir",
                        str(out_sim),
                    ],
                    capture_output=True,
                    text=True,
                    check=False,
                )

            (ext_rtl / "pp_sub.sv").write_text(stub_rtl, encoding="utf-8")

            # 1) 未传 define:SYNTHESIS -> 应被阶段 1a 拦截并定位到 guarded_dpi.svh
            res_no_syn = run_build("incdir:rtl:inc\nrtl:pp_sub.sv\nadapter:ext_pp_soc.sv\n")
            self.assertNotEqual(res_no_syn.returncode, 0)
            self.assertIn("安全红线", res_no_syn.stderr)
            self.assertIn("guarded_dpi.svh", res_no_syn.stderr)
            self.assertFalse((out_sim / "Vext_pp_soc").exists())

            # 2) 传入 define:SYNTHESIS + 中文目录路径 -> 应零误报通过并编出无 DPI 符号的仿真器
            res_ok = run_build("incdir:rtl:inc\ndefine:SYNTHESIS\nrtl:pp_sub.sv\nadapter:ext_pp_soc.sv\n")
            self.assertEqual(res_ok.returncode, 0, f"stderr:\n{res_ok.stderr}\nstdout:\n{res_ok.stdout}")
            self.assertTrue((out_sim / "Vext_pp_soc").is_file())
            self.assertEqual(list(out_sim.glob(".pp_*")), [])
            for gf in list(out_sim.glob("Vext_pp_soc*.h")) + list(out_sim.glob("Vext_pp_soc*.cpp")):
                self.assertNotIn("svdpi.h", gf.read_text(encoding="utf-8", errors="replace"))

            # 3) 激活宏展开的 import "DPI-C" -> 仍须阻断
            res_macro_dpi = run_build(
                "incdir:rtl:inc\ndefine:SYNTHESIS\ndefine:ENABLE_EVIL_DPI\nrtl:pp_sub.sv\nadapter:ext_pp_soc.sv\n"
            )
            self.assertNotEqual(res_macro_dpi.returncode, 0)
            self.assertIn("安全红线", res_macro_dpi.stderr)
            self.assertIn("pp_sub.sv", res_macro_dpi.stderr)

            # 4) 仓内 adapter/ 即使包在 `ifndef SYNTHESIS 并传 define:SYNTHESIS -> 仍须严格阻断
            adapter_with_dpi = ok_adapter_sv.replace(
                "assign trap = 1'b0;",
                'assign trap = 1\'b0;\n`ifndef SYNTHESIS\n  export "DPI-C" function adapter_dpi;\n`endif',
            )
            res_ad = run_build("incdir:rtl:inc\ndefine:SYNTHESIS\nrtl:pp_sub.sv\nadapter:ext_pp_soc.sv\n", adapter_with_dpi)
            self.assertNotEqual(res_ad.returncode, 0)
            self.assertIn("adapter 源码", res_ad.stderr)

            # 5a) 外部上游 RTL 含 /* verilator public */ 注释（如 SpinalHDL VexRiscv）-> 因平台锁定 sim_main 允许通过
            (ext_rtl / "pp_sub.sv").write_text(
                "module pp_sub(input logic clk);\n  /* verilator public_module */\n  wire _u /* verilator public */ = clk;\nendmodule\n",
                encoding="utf-8",
            )
            res_pub_ok = run_build("incdir:rtl:inc\ndefine:SYNTHESIS\nrtl:pp_sub.sv\nadapter:ext_pp_soc.sv\n")
            self.assertEqual(
                res_pub_ok.returncode,
                0,
                f"Expected upstream verilator public to pass, stderr:\n{res_pub_ok.stderr}",
            )

            # 5b) 外部上游 RTL 含 `verilator_config 或仓内 adapter 含 /* verilator public */ -> 仍须阻断
            (ext_rtl / "pp_sub.sv").write_text(
                "`verilator_config\npublic_flat_rw -module \"pp_sub\"\n`verilog\nmodule pp_sub(input logic clk); wire _u = clk; endmodule\n",
                encoding="utf-8",
            )
            res_vcfg = run_build("incdir:rtl:inc\ndefine:SYNTHESIS\nrtl:pp_sub.sv\nadapter:ext_pp_soc.sv\n")
            self.assertNotEqual(res_vcfg.returncode, 0)
            self.assertIn("安全红线", res_vcfg.stderr)

            (ext_rtl / "pp_sub.sv").write_text(
                "module pp_sub(input logic clk); wire _u = clk; endmodule\n",
                encoding="utf-8",
            )
            adapter_with_pub = ok_adapter_sv.replace(
                "assign trap = 1'b0;",
                "assign trap = 1'b0;\n  wire _pub_probe /* verilator public */ = clk;",
            )
            res_ad_pub = run_build("incdir:rtl:inc\ndefine:SYNTHESIS\nrtl:pp_sub.sv\nadapter:ext_pp_soc.sv\n", adapter_with_pub)
            self.assertNotEqual(res_ad_pub.returncode, 0)
            self.assertIn("adapter 源码", res_ad_pub.stderr)

            # 6a) 源码直接包含越界 `include -> 在预处理前即被阻断
            (ext_rtl / "pp_sub.sv").write_text(
                '`timescale 1ns / 1ps\n`include "../outside_secret.svh"\nmodule pp_sub(input logic clk); wire _u = clk; endmodule\n',
                encoding="utf-8",
            )
            res_direct_esc = run_build("incdir:rtl:inc\ndefine:SYNTHESIS\nrtl:pp_sub.sv\nadapter:ext_pp_soc.sv\n")
            self.assertNotEqual(res_direct_esc.returncode, 0)
            self.assertIn("安全红线", res_direct_esc.stderr)
            self.assertNotIn("secret_leak", res_direct_esc.stderr)

            # 6b) 宏拼接构造的越界绝对路径 `include -> 即使 Verilator 解析成功，仍须被阶段 1a `line 边界检查阻断
            (ext_rtl / "pp_sub.sv").write_text(
                f'`timescale 1ns / 1ps\n`define BAD_INC "{secret_hdr.as_posix()}"\n`include `BAD_INC\nmodule pp_sub(input logic clk); wire _u = clk; endmodule\n',
                encoding="utf-8",
            )
            res_esc = run_build("incdir:rtl:inc\ndefine:SYNTHESIS\nrtl:pp_sub.sv\nadapter:ext_pp_soc.sv\n")
            self.assertNotEqual(res_esc.returncode, 0)
            self.assertIn("安全红线", res_esc.stderr)
            self.assertNotIn("secret_leak", res_esc.stderr)

    def test_timer_dummy_read_attack_blocked_and_workflow_verdict_hardened(self) -> None:
        import importlib.util
        import io
        import tarfile
        import repro  # noqa: PLC0415

        # 1) 顶层 RTL 插入早期虚读对 (1000, 1050, 1001000) 企图将百万拍性能基准伪造为 50 拍 -> 必须拦截
        dummy_read_tel = runner.parse_host_timer_telemetry(
            "Executed cycles: 1002000\nHost timer reads: count=3 span=1000000 samples=1000,1050,1001000\n"
        )
        err_dummy = runner.verify_host_timer_integrity(50, dummy_read_tel, "mmio_timer", suite="bench")
        self.assertIsNotNone(err_dummy)
        self.assertIn("ANTI_CHEAT", err_dummy or "")

        # 2) 顶层 RTL 吞掉末次 TIMER_MTIME 读取 (samples=1000,1050 但 Executed cycles=1002000) -> 必须拦截
        swallow_tel = runner.parse_host_timer_telemetry(
            "Executed cycles: 1002000\nHost timer reads: count=2 span=50 samples=1000,1050\n"
        )
        err_swallow = runner.verify_host_timer_integrity(50, swallow_tel, "mmio_timer", suite="bench")
        self.assertIsNotNone(err_swallow)
        self.assertIn("ANTI_CHEAT", err_swallow or "")

        # 3) 平台受控核缺失主机遥测输出 -> require_host_telemetry=True 必须拦截
        empty_tel = runner.parse_host_timer_telemetry("")
        err_missing = runner.verify_host_timer_integrity(
            1500, empty_tel, "mmio_timer", suite="bench", require_host_telemetry=True
        )
        self.assertIsNotNone(err_missing)

        # 4) 诚实多子测功能程序 (>16 次读取，count=40, span=3900) 上报首末总跨度 -> 零误判通过
        multi_tel = runner.parse_host_timer_telemetry(
            "Executed cycles: 5000\nHost timer reads: count=40 span=3900 samples="
            + ",".join(str(i * 100) for i in range(1, 17))
            + "\n"
        )
        self.assertIsNone(runner.verify_host_timer_integrity(3900, multi_tel, "mmio_timer", suite="custom"))

        # 5) core.schema.json 与 check_pr_policy 拒绝非法 log_file 路径与篡改的 timeout_regex
        validator = runner.load_validator(runner.CORE_SCHEMA_PATH)
        base_doc = yaml.safe_load((REPO_ROOT / "cores" / "picorv32" / "core.yaml").read_text(encoding="utf-8"))
        bad_log_doc = copy.deepcopy(base_doc)
        bad_log_doc["sim"]["log_file"] = "../../evil.log"
        self.assertTrue(len(list(validator.iter_errors(bad_log_doc))) > 0)

        spec = importlib.util.spec_from_file_location(
            "check_pr_policy", REPO_ROOT / "scripts" / "check_pr_policy.py"
        )
        assert spec and spec.loader
        pol = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(pol)
        with tempfile.TemporaryDirectory(prefix="to_rx_ut_") as td:
            fake_repo = Path(td)
            (fake_repo / "flow").mkdir(parents=True)
            (fake_repo / "flow" / "run_axi4_core.sh").write_text("#!/usr/bin/env bash\n", encoding="utf-8")
            cdir = fake_repo / "cores" / "bad_to_core"
            (cdir / "adapter").mkdir(parents=True)
            doc = copy.deepcopy(base_doc)
            doc["name"] = "bad_to_core"
            doc["sim"]["run_script"] = "flow/run_axi4_core.sh"
            doc["sim"]["rtl_filelist"] = "cores/bad_to_core/adapter/rtl_files.f"
            doc["sim"]["timeout_regex"] = "NEVER_MATCH_TIMEOUT_999"
            (cdir / "core.yaml").write_text(yaml.safe_dump(doc), encoding="utf-8")
            (cdir / "adapter" / "bad_to_core_soc.sv").write_text("module bad_to_core_soc; endmodule\n", encoding="utf-8")
            (cdir / "adapter" / "rtl_files.f").write_text("adapter:bad_to_core_soc.sv\n", encoding="utf-8")
            errs = pol.check_core_directory(fake_repo, "bad_to_core", is_new_pr_core=True)
            self.assertTrue(any("timeout_regex" in e for e in errs), f"Expected timeout_regex error, got: {errs}")

        # 6) 工作流 run: 块零 inputs 表达式直拼 + ci.yml gate-verdict 汇聚门禁 + detect_ci_targets manual_core 校验
        wf_dir = REPO_ROOT / ".github" / "workflows"
        for wf_path in sorted(wf_dir.glob("*.yml")):
            wf_doc = yaml.safe_load(wf_path.read_text(encoding="utf-8"))
            for jname, jbody in (wf_doc.get("jobs") or {}).items():
                for step in jbody.get("steps") or []:
                    run_block = str(step.get("run") or "")
                    self.assertNotIn(
                        "${{ inputs.",
                        run_block,
                        f"Unsafe direct inputs interpolation in {wf_path.name} job {jname}",
                    )
                    self.assertNotIn("${{ github.head_ref", run_block)

        ci_doc = yaml.safe_load((wf_dir / "ci.yml").read_text(encoding="utf-8"))
        verdict_job = ci_doc["jobs"].get("gate-verdict")
        self.assertIsNotNone(verdict_job, "ci.yml must define fixed-name gate-verdict job")
        self.assertEqual(verdict_job.get("name"), "CI Gate Verdict")
        self.assertEqual(
            set(verdict_job.get("needs") or []),
            {"gate-static", "gate-rtl-smoke", "gate-pr-core"},
        )

        with self.assertRaises(ValueError):
            ci_detect.detect_ci_targets(REPO_ROOT, event="workflow_dispatch", manual_core="../picorv32")

        # 7) repro.replay_bundle 阻断 TarSlip 路径穿越包（跨平台直接测试解压守卫）
        if os.name != "nt":
            with tempfile.TemporaryDirectory(prefix="repro_tarslip_") as td:
                evil_tar = Path(td) / "evil_bundle.tar.gz"
                payload_bytes = b"ESCAPED"
                with tarfile.open(evil_tar, "w:gz") as tf:
                    ti = tarfile.TarInfo(name="../escaped_pwn.txt")
                    ti.size = len(payload_bytes)
                    tf.addfile(ti, io.BytesIO(payload_bytes))
                rc_rep = repro.replay_bundle(evil_tar, rebuild=False, enable_wave=False)
                self.assertNotEqual(rc_rep, 0)
                self.assertFalse((Path(td) / "escaped_pwn.txt").exists())

    def test_verilator_systemc_macro_paste_inc_and_symlink_blocked(self) -> None:
        import importlib.util
        import shutil

        spec = importlib.util.spec_from_file_location(
            "check_pr_policy", REPO_ROOT / "scripts" / "check_pr_policy.py"
        )
        assert spec and spec.loader
        pol = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(pol)

        base_doc = yaml.safe_load((REPO_ROOT / "cores" / "picorv32" / "core.yaml").read_text(encoding="utf-8"))
        # 1) check_pr_policy 静态拦截 `systemc_* / `verilator_config / plusargs / 注释 pragma / 符号链接
        with tempfile.TemporaryDirectory(prefix="rtl_sys_pol_") as td:
            fake_repo = Path(td)
            (fake_repo / "flow").mkdir(parents=True)
            (fake_repo / "flow" / "run_axi4_core.sh").write_text("#!/usr/bin/env bash\n", encoding="utf-8")
            cdir = fake_repo / "cores" / "sys_evil"
            (cdir / "adapter").mkdir(parents=True)
            doc = copy.deepcopy(base_doc)
            doc["name"] = "sys_evil"
            doc["sim"]["run_script"] = "flow/run_axi4_core.sh"
            doc["sim"]["rtl_filelist"] = "cores/sys_evil/adapter/rtl_files.f"
            (cdir / "core.yaml").write_text(yaml.safe_dump(doc), encoding="utf-8")
            (cdir / "adapter" / "rtl_files.f").write_text("adapter:sys_evil_soc.sv\n", encoding="utf-8")

            for snippet in (
                "module sys_evil_soc;\n`systemc_ctor\nint x=0;\n`verilog\nendmodule\n",
                "module sys_evil_soc;\n`verilator_config\npublic_flat_rw -module \"sys_evil_soc\"\n`verilog\nendmodule\n",
                "module sys_evil_soc;\ninitial begin int v; void'($value$plusargs(\"X=%d\", v)); end\nendmodule\n",
                "module sys_evil_soc;\ninitial begin if ($test$plusargs(\"Y\")) ; end\nendmodule\n",
                "module sys_evil_soc;\n/* verilator public */ wire a;\nendmodule\n",
            ):
                (cdir / "adapter" / "sys_evil_soc.sv").write_text(snippet, encoding="utf-8")
                errs = pol.check_core_directory(fake_repo, "sys_evil", is_new_pr_core=True)
                self.assertTrue(
                    any("严禁在 RTL" in e for e in errs),
                    f"Expected check_pr_policy rejection for {snippet!r}, got: {errs}",
                )

            if os.name == "posix":
                (cdir / "adapter" / "sys_evil_soc.sv").write_text("module sys_evil_soc; endmodule\n", encoding="utf-8")
                os.symlink("/etc/hosts", cdir / "adapter" / "link.sv")
                errs_sym = pol.check_core_directory(fake_repo, "sys_evil", is_new_pr_core=True)
                self.assertTrue(any("符号链接" in e for e in errs_sym), f"Expected symlink rejection, got: {errs_sym}")

        # 2) build_axi4_sim.sh 预处理与目录遍历实测：拦死 `systemc_ctor / `verilator_config / 宏拼接 $c() / .inc / 软链
        if os.name == "posix" and shutil.which("verilator"):
            with tempfile.TemporaryDirectory(prefix="build_axi4_adv_") as td:
                td_p = Path(td)
                fake_repo = td_p / "repo"
                shutil.copytree(REPO_ROOT / "cores" / "common", fake_repo / "cores" / "common")
                cdir = fake_repo / "cores" / "adv_evil"
                (cdir / "adapter").mkdir(parents=True)
                doc = copy.deepcopy(base_doc)
                doc["name"] = "adv_evil"
                doc["sim"]["run_script"] = "flow/run_axi4_core.sh"
                doc["sim"]["bus_topology"] = "single"
                doc["sim"]["top_module"] = "adv_evil_soc"
                doc["sim"]["rtl_filelist"] = "cores/adv_evil/adapter/rtl_files.f"
                (cdir / "core.yaml").write_text(yaml.safe_dump(doc), encoding="utf-8")
                (cdir / "adapter" / "rtl_files.f").write_text(
                    "incdir:rtl:inc\nrtl:sub.sv\nadapter:adv_evil_soc.sv\n", encoding="utf-8"
                )
                (cdir / "adapter" / "adv_evil_soc.sv").write_text(
                    "module adv_evil_soc(input logic clk, input logic resetn, output logic trap);\n"
                    "  assign trap = 1'b0;\n"
                    "  sub u_sub(.clk(clk));\n"
                    "endmodule\n",
                    encoding="utf-8",
                )
                ext_rtl = td_p / "ext_rtl"
                inc_dir = ext_rtl / "inc"
                inc_dir.mkdir(parents=True)
                out_sim = td_p / "out_sim"

                def run_b() -> subprocess.CompletedProcess[str]:
                    return subprocess.run(
                        [
                            "bash",
                            str(fake_repo / "cores" / "common" / "build_axi4_sim.sh"),
                            "--core",
                            "adv_evil",
                            "--rtl-dir",
                            str(ext_rtl),
                            "--out-dir",
                            str(out_sim),
                        ],
                        capture_output=True,
                        text=True,
                        check=False,
                    )

                (inc_dir / "hidden.inc").write_text(
                    '`systemc_header\n#include <unistd.h>\n`verilog\n', encoding="utf-8"
                )
                cases = [
                    ("systemc_ctor", "module sub(input logic clk);\n`systemc_ctor\nint x=0;\n`verilog\nendmodule\n"),
                    ("verilator_config", "`verilator_config\npublic_flat_rw -module \"sub\"\n`verilog\nmodule sub(input logic clk); wire w = clk; endmodule\n"),
                    ("macro_paste_c", "`define PASTE(a,b) a``b\nmodule sub(input logic clk); initial $`PASTE(c,)(\"int z=0;\"); endmodule\n"),
                    ("inc_non_svh", 'module sub(input logic clk);\n`include "hidden.inc"\nwire w = clk;\nendmodule\n'),
                    ("plusargs", 'module sub(input logic clk); initial begin if ($test$plusargs("X")) ; end endmodule\n'),
                ]
                for label, sv_code in cases:
                    (ext_rtl / "sub.sv").write_text(sv_code, encoding="utf-8")
                    res = run_b()
                    self.assertNotEqual(res.returncode, 0, f"Case {label} must fail")
                    self.assertIn("安全红线", res.stderr, f"Case {label} missing security error: {res.stderr}")
                    self.assertFalse((out_sim / "Vadv_evil_soc").exists())

                # 软链子目录放在 incdir 下即使未引用也必须被拒绝
                (ext_rtl / "sub.sv").write_text("module sub(input logic clk); wire w = clk; endmodule\n", encoding="utf-8")
                (inc_dir / "hidden.inc").unlink()
                outside_dir = td_p / "outside_dir"
                outside_dir.mkdir()
                os.symlink(outside_dir, inc_dir / "sym_sub")
                res_sym = run_b()
                self.assertNotEqual(res_sym.returncode, 0)
                self.assertIn("符号链接", res_sym.stderr)
                self.assertFalse((out_sim / "Vadv_evil_soc").exists())

    def test_workflows_disable_persist_credentials_and_scope_pr_write(self) -> None:
        wf_dir = REPO_ROOT / ".github" / "workflows"
        for wf_path in sorted(wf_dir.glob("*.yml")):
            doc = yaml.safe_load(wf_path.read_text(encoding="utf-8"))
            checkout_count = 0
            for jname, jbody in (doc.get("jobs") or {}).items():
                for step in jbody.get("steps") or []:
                    uses = str(step.get("uses") or "")
                    if uses.startswith("actions/checkout@"):
                        checkout_count += 1
                        with_cfg = step.get("with") or {}
                        self.assertIs(
                            with_cfg.get("persist-credentials"),
                            False,
                            f"{wf_path.name}:{jname} checkout must set persist-credentials: false",
                        )
            self.assertGreater(checkout_count, 0, f"Expected actions/checkout in {wf_path.name}")

        ci_doc = yaml.safe_load((wf_dir / "ci.yml").read_text(encoding="utf-8"))
        top_perms = ci_doc.get("permissions") or {}
        self.assertNotIn("pull-requests", top_perms, "Top-level ci.yml must not grant pull-requests write")
        self.assertEqual(top_perms.get("contents"), "read")
        pr_job_perms = (ci_doc["jobs"]["gate-pr-core"].get("permissions") or {})
        self.assertEqual(pr_job_perms.get("pull-requests"), "write")
        self.assertEqual(pr_job_perms.get("contents"), "read")

    def test_safe_extract_blocks_chained_symlink_escape_and_disallowed_symlinks(self) -> None:
        import io
        import tarfile

        if os.name != "posix":
            self.skipTest("Requires POSIX symlinks")

        with tempfile.TemporaryDirectory(prefix="sym_chain_ut_") as td:
            td_p = Path(td)
            # 1) 双软链词法折叠顺序逃逸：先放 a/b/escape -> sym/../../outside，再放 a/b/sym -> ../..
            evil_tar = td_p / "chained_escape.tar.gz"
            with tarfile.open(evil_tar, "w:gz") as tf:
                t1 = tarfile.TarInfo(name="a/b/escape")
                t1.type = tarfile.SYMTYPE
                t1.linkname = "sym/../../outside"
                tf.addfile(t1)

                t2 = tarfile.TarInfo(name="a/b/sym")
                t2.type = tarfile.SYMTYPE
                t2.linkname = "../.."
                tf.addfile(t2)

            dest = td_p / "dest_chain"
            with self.assertRaises(ValueError) as ctx:
                provenance.safe_extract_snapshot(evil_tar, dest)
            self.assertIn("逃逸", str(ctx.exception))
            self.assertFalse(dest.exists(), "Failed extraction must clean up dest directory")

            # 2) allow_symlinks=False 拒绝一切包内软链（即使是安全相对软链）
            benign_sym_tar = td_p / "benign_sym.tar.gz"
            with tarfile.open(benign_sym_tar, "w:gz") as tf:
                data = b"hello\n"
                f1 = tarfile.TarInfo(name="a/real.txt")
                f1.size = len(data)
                tf.addfile(f1, io.BytesIO(data))
                s1 = tarfile.TarInfo(name="a/link.txt")
                s1.type = tarfile.SYMTYPE
                s1.linkname = "real.txt"
                tf.addfile(s1)

            dest_ok = td_p / "dest_ok"
            provenance.safe_extract_snapshot(benign_sym_tar, dest_ok, allow_symlinks=True)
            self.assertTrue((dest_ok / "a" / "link.txt").is_symlink())

            dest_no_sym = td_p / "dest_no_sym"
            with self.assertRaises(ValueError):
                provenance.safe_extract_snapshot(benign_sym_tar, dest_no_sym, allow_symlinks=False)
            self.assertFalse(dest_no_sym.exists())

    def test_host_timer_pre_and_post_cycle_bounds_block_delayed_and_truncated_reads(self) -> None:
        # 1) 百万拍长基准延迟起表代理攻击：885000 才首次读表，跨度仅 110000 (~9.9x 虚假高分) -> 拦截
        delayed_tel = runner.parse_host_timer_telemetry(
            "Executed cycles: 1000000\nHost timer reads: count=2 span=110000 samples=885000,995000\n"
        )
        err_delayed = runner.verify_host_timer_integrity(110000, delayed_tel, "mmio_timer", suite="bench")
        self.assertIsNotNone(err_delayed)
        self.assertIn("ANTI_CHEAT", err_delayed or "")

        # 2) 15 万拍短基准延迟/截断攻击（旧 >200000 豁免盲区）-> 拦截
        short_tel = runner.parse_host_timer_telemetry(
            "Executed cycles: 150000\nHost timer reads: count=2 span=50 samples=149900,149950\n"
        )
        err_short = runner.verify_host_timer_integrity(50, short_tel, "mmio_timer", suite="bench")
        self.assertIsNotNone(err_short)
        self.assertIn("ANTI_CHEAT", err_short or "")

        # 3) 停表后非计时窗口异常偏高 -> 拦截
        post_tel = runner.parse_host_timer_telemetry(
            "Executed cycles: 250000\nHost timer reads: count=2 span=100000 samples=10000,110000\n"
        )
        err_post = runner.verify_host_timer_integrity(100000, post_tel, "mmio_timer", suite="bench")
        self.assertIsNotNone(err_post)
        self.assertIn("ANTI_CHEAT", err_post or "")

        # 4) 合法带访存延迟放大倍率的正常性能基准 -> 零误杀通过
        legit_tel = runner.parse_host_timer_telemetry(
            "Executed cycles: 400000\nHost timer reads: count=2 span=320000 samples=40000,360000\n"
        )
        self.assertIsNone(
            runner.verify_host_timer_integrity(
                320000, legit_tel, "mmio_timer", suite="bench", overhead_scale=4.0
            )
        )

        # 5) 支持单题 measure_region 声明合法初始化/停表后校验预算，同时仍拦截超比例延迟起表与提前停表
        heavy_setup_tel = runner.parse_host_timer_telemetry(
            "Executed cycles: 5800000\nHost timer reads: count=2 span=4700000 samples=640000,5340000\n"
        )
        self.assertIsNotNone(
            runner.verify_host_timer_integrity(4700000, heavy_setup_tel, "mmio_timer", suite="bench")
        )
        self.assertIsNone(
            runner.verify_host_timer_integrity(
                4700000,
                heavy_setup_tel,
                "mmio_timer",
                suite="bench",
                max_pre_cycles=2_000_000,
                max_post_cycles=2_000_000,
                max_pre_ratio=0.30,
                max_post_ratio=0.30,
                max_overhead_ratio=0.45,
            )
        )
        # 同预算下若恶意提前停表超出 max_post_ratio 仍应精准拦截
        early_stop_tel = runner.parse_host_timer_telemetry(
            "Executed cycles: 2000000\nHost timer reads: count=2 span=1000000 samples=100000,1100000\n"
        )
        err_early = runner.verify_host_timer_integrity(
            1000000,
            early_stop_tel,
            "mmio_timer",
            suite="bench",
            max_pre_cycles=2_000_000,
            max_post_cycles=2_000_000,
            max_pre_ratio=0.30,
            max_post_ratio=0.30,
            max_overhead_ratio=0.45,
        )
        self.assertIsNotNone(err_early)
        self.assertIn("ANTI_CHEAT", err_early or "")

    def test_pr_policy_and_schema_four_admission_closures(self) -> None:
        import importlib.util
        import re
        from unittest import mock
        import validate_schema  # noqa: PLC0415

        spec = importlib.util.spec_from_file_location(
            "check_pr_policy", REPO_ROOT / "scripts" / "check_pr_policy.py"
        )
        assert spec and spec.loader
        pol = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(pol)

        base_doc = yaml.safe_load((REPO_ROOT / "cores" / "picorv32" / "core.yaml").read_text(encoding="utf-8"))
        validator = runner.load_validator(runner.CORE_SCHEMA_PATH)

        with tempfile.TemporaryDirectory(prefix="adm_closure_ut_") as td:
            fake_repo = Path(td)
            (fake_repo / "flow").mkdir(parents=True)
            (fake_repo / "flow" / "run_axi4_core.sh").write_text("#!/usr/bin/env bash\n", encoding="utf-8")
            (fake_repo / ".github").mkdir(parents=True)
            (fake_repo / ".github" / "CODEOWNERS").write_text("* @panxg33-eng\n", encoding="utf-8")

            # 1) 身份冒充：cores/spoof/core.yaml 声明 name: picorv32 -> 策略、Schema、runner 三层均拦截
            spoof_dir = fake_repo / "cores" / "spoof"
            (spoof_dir / "adapter").mkdir(parents=True)
            spoof_doc = copy.deepcopy(base_doc)
            spoof_doc["name"] = "picorv32"
            spoof_doc["sim"]["run_script"] = "flow/run_axi4_core.sh"
            spoof_doc["sim"]["rtl_filelist"] = "cores/spoof/adapter/rtl_files.f"
            spoof_yaml = spoof_dir / "core.yaml"
            spoof_yaml.write_text(yaml.safe_dump(spoof_doc), encoding="utf-8")
            (spoof_dir / "adapter" / "spoof_soc.sv").write_text("module spoof_soc; endmodule\n", encoding="utf-8")
            (spoof_dir / "adapter" / "rtl_files.f").write_text("adapter:spoof_soc.sv\n", encoding="utf-8")

            errs_spoof = pol.check_core_directory(fake_repo, "spoof", is_new_pr_core=False)
            self.assertTrue(any("必须与目录名" in e for e in errs_spoof), f"Expected name mismatch: {errs_spoof}")
            vs_doc, _ = validate_schema.validate(spoof_yaml)
            self.assertIsNone(vs_doc)
            with mock.patch.object(runner, "CORES_DIR", fake_repo / "cores"):
                with self.assertRaises(ValueError) as ctx_name:
                    runner.load_core_config("spoof")
                self.assertIn("目录名", str(ctx_name.exception))

            # 2) 无新核外部 PR 篡改受保护路径拦截 vs 维护者本人 PR 自动豁免 + 非法大写核目录拦截
            ext_errs, ext_cores = pol.check_pr_changed_paths(
                ["platform/runner.py", ".github/workflows/ci.yml"],
                repo_root=fake_repo,
                pr_author="random_outsider",
                event_name="pull_request",
            )
            self.assertEqual(ext_cores, [])
            self.assertGreaterEqual(len(ext_errs), 2)

            maint_errs, _ = pol.check_pr_changed_paths(
                ["platform/runner.py"],
                repo_root=fake_repo,
                pr_author="panxg33-eng",
                event_name="pull_request",
            )
            self.assertEqual(maint_errs, [])

            # 2b) 维护者跨模块平台契约迁移 PR（同时改平台底座与既有核 core.yaml）放行路径但仍识别受影响核；
            #     外部参赛者同名跨模块修改或篡改 .github/CODEOWNERS 自提权限必须继续拦截
            maint_cross_errs, maint_cross_cores = pol.check_pr_changed_paths(
                ["platform/runner.py", "cores/common/sim_soc_base.hpp", "cores/ibex_yq/core.yaml"],
                repo_root=fake_repo,
                pr_author="panxg33-eng",
                event_name="pull_request",
            )
            self.assertEqual(maint_cross_errs, [])
            self.assertEqual(maint_cross_cores, ["ibex_yq"])

            ext_cross_errs, ext_cross_cores = pol.check_pr_changed_paths(
                ["platform/runner.py", "cores/ibex_yq/core.yaml"],
                repo_root=fake_repo,
                pr_author="random_outsider",
                event_name="pull_request",
            )
            self.assertEqual(ext_cross_cores, ["ibex_yq"])
            self.assertTrue(any("受保护平台文件" in e for e in ext_cross_errs))

            (fake_repo / ".github" / "CODEOWNERS").write_text("* @panxg33-eng @evil_user\n", encoding="utf-8")
            tamper_errs, _ = pol.check_pr_changed_paths(
                [".github/CODEOWNERS", "platform/runner.py"],
                repo_root=fake_repo,
                pr_author="evil_user",
                event_name="pull_request",
            )
            self.assertTrue(any("受保护平台文件" in e for e in tamper_errs))
            (fake_repo / ".github" / "CODEOWNERS").write_text("* @panxg33-eng\n", encoding="utf-8")

            upper_errs, _ = pol.check_pr_changed_paths(["cores/EvilCore/core.yaml"], repo_root=fake_repo)
            self.assertTrue(any("非法的处理器核目录名" in e for e in upper_errs))

            # 3) 永久受控 TCB：无 --changed-file (is_new_pr_core=False) 时非 picorv32 核夹带 build_sim.sh / qemu / ppa 仍被拦截
            perm_dir = fake_repo / "cores" / "sneaky_perm"
            (perm_dir / "adapter").mkdir(parents=True)
            perm_doc = copy.deepcopy(base_doc)
            perm_doc["name"] = "sneaky_perm"
            perm_doc["sim"]["backend"] = "qemu"
            perm_doc["sim"]["run_script"] = "flow/run_axi4_core.sh"
            perm_doc["sim"]["rtl_filelist"] = "cores/other/adapter/rtl_files.f"
            perm_doc["ppa"] = {"fmax_mhz": 500.0}
            (perm_dir / "core.yaml").write_text(yaml.safe_dump(perm_doc), encoding="utf-8")
            (perm_dir / "adapter" / "sneaky_perm_soc.sv").write_text("module sneaky_perm_soc; endmodule\n", encoding="utf-8")
            (perm_dir / "adapter" / "rtl_files.f").write_text("adapter:sneaky_perm_soc.sv\n", encoding="utf-8")
            (perm_dir / "adapter" / "build_sim.sh").write_text("#!/usr/bin/env bash\n", encoding="utf-8")

            errs_perm = pol.check_core_directory(fake_repo, "sneaky_perm", is_new_pr_core=False)
            joined_perm = "\n".join(errs_perm)
            self.assertIn("backend='verilator'", joined_perm)
            self.assertIn("rtl_filelist", joined_perm)
            self.assertIn("禁止提交宿主机可执行脚本", joined_perm)
            self.assertIn("ppa", joined_perm)

            # 4) cycle_scale 上限 64 与 YAML .inf / .nan 拦截
            over_doc = copy.deepcopy(base_doc)
            over_doc["sim"]["cycle_scale"] = 9999
            self.assertTrue(len(list(validator.iter_errors(over_doc))) > 0)

            for bad_raw in ("cycle_scale: .inf", "cycle_scale: .nan", "cycle_scale: 9999"):
                nf_dir = fake_repo / "cores" / "nf_core"
                (nf_dir / "adapter").mkdir(parents=True, exist_ok=True)
                raw_txt = yaml.safe_dump(base_doc)
                raw_txt = re.sub(r"name:\s*picorv32", "name: nf_core", raw_txt, count=1)
                raw_txt = re.sub(r"cycle_scale:\s*[0-9.]+", bad_raw, raw_txt, count=1)
                nf_yaml = nf_dir / "core.yaml"
                nf_yaml.write_text(raw_txt, encoding="utf-8")
                self.assertIsNone(validate_schema.validate(nf_yaml)[0], f"validate_schema must reject {bad_raw}")
                with self.assertRaises(ValueError):
                    runner.load_core_config("nf_core", core_yaml_override=nf_yaml)
                errs_nf = pol.check_core_directory(fake_repo, "nf_core")
                self.assertTrue(len(errs_nf) > 0, f"check_pr_policy must reject {bad_raw}")

    def test_pr_scorecard_markdown_sanitization_and_ci_hardening(self) -> None:
        import importlib.util

        spec = importlib.util.spec_from_file_location(
            "format_pr_scorecard", REPO_ROOT / "scripts" / "format_pr_scorecard.py"
        )
        assert spec and spec.loader
        sc = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(sc)

        # 1) Markdown 表格破坏、HTML 注释/脚本注入与 @mention 骚扰清洗
        cmp_doc = {
            "baseline": "picorv32",
            "has_hidden": False,
            "leaderboard": [
                {
                    "core": "picorv32",
                    "display_name": "PicoRV32",
                    "rank": 1,
                    "certification": "CERTIFIED",
                    "isa_profile": "RV32IMC",
                    "standard_isa_class": "RV32IMC",
                    "composite_score": 100.0,
                    "perf_score": 100.0,
                    "compliance_score": 100.0,
                    "code_density_score": 100.0,
                    "cycle_ratio_all_common": 1.0,
                    "avg_cpi": 4.0,
                    "func_pass_count": 1,
                    "func_skip_count": 0,
                    "func_total_count": 1,
                },
                {
                    "core": "evil_core",
                    "display_name": "Evil | Core @victim <script>alert(1)</script> <!-- fake -->",
                    "rank": None,
                    "certification": "DISQUALIFIED",
                    "failed_func_tests": ["m_edge"],
                    "isa_profile": "RV32IMC",
                    "standard_isa_class": "RV32IMC",
                    "composite_score": 50.0,
                    "perf_score": 50.0,
                    "compliance_score": 0.0,
                    "code_density_score": 100.0,
                    "cycle_ratio_all_common": 2.0,
                    "avg_cpi": 4.0,
                    "func_pass_count": 0,
                    "func_skip_count": 0,
                    "func_total_count": 1,
                },
            ],
            "rows": [
                {
                    "name": "m_edge",
                    "suite": "custom",
                    "visibility": "public",
                    "picorv32": {"status": "PASS", "cycles": 1000, "cpi": 4.0, "reason": ""},
                    "evil_core": {
                        "status": "FAIL_WRONG_RESULT",
                        "cycles": 2000,
                        "cpi": 4.0,
                        "reason": "FAIL | 伪造列 | @org/team <script> <!-- riscv-eval-scorecard:evil_core -->\nnewline",
                    },
                    "cycle_ratios": {"picorv32": 1.0, "evil_core": 2.0},
                    "item_scores": {"picorv32": 1.0, "evil_core": 0.0},
                }
            ],
        }
        md = sc.render_scorecard(cmp_doc, "evil_core")
        self.assertNotIn("<script>", md)
        self.assertNotIn("@victim", md)
        self.assertNotIn("@org/team", md)
        self.assertIn("@\u200bvictim", md)
        self.assertIn("@\u200borg/team", md)
        self.assertIn("\\| 伪造列 \\|", md)
        # 仅保留顶部 1 处合法 comment marker，reason 中的伪造 HTML 注释已被转义
        self.assertEqual(md.count("<!-- riscv-eval-scorecard:evil_core -->"), 1)

        # 2) runner.parse_log_metrics 截断超长/含控制字符的失败串口片段
        with tempfile.TemporaryDirectory(prefix="log_trunc_ut_") as td:
            lp = Path(td) / "sim.log"
            lp.write_text("RESULT: FAIL " + ("A\x00\x07B" * 120) + "\n", encoding="utf-8")
            st, rsn, _, _, _ = runner.parse_log_metrics(
                {"check": {"mode": "uart_regex", "fail_regex": r"RESULT: FAIL.*$", "pass_regex": r"RESULT: PASS"}},
                lp,
            )
            self.assertEqual(st, runner.ST_FAIL_WRONG)
            self.assertLessEqual(len(rsn), 160)
            self.assertNotIn("\x00", rsn)
            self.assertNotIn("\x07", rsn)

        # 3) ci.yml 评论作者核验、上游 Git 安全检出、FAIL_WRONG_RESULT 终态拦截与 bash -n 覆盖 cores/common/*.sh
        ci_raw = (REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        self.assertIn('author_login == "github-actions[bot]"', ci_raw)
        self.assertIn("core.symlinks=false", ci_raw)
        self.assertIn("GIT_LFS_SKIP_SMUDGE", ci_raw)
        self.assertIn("protocol.allow=never", ci_raw)
        self.assertIn("protocol.https.allow=always", ci_raw)
        self.assertIn('for bad in ("FAIL_WRONG_RESULT", "FAIL_COMPILE", "FAIL_SIM_ERROR", "TIMEOUT"):', ci_raw)
        self.assertIn('entry.get("certification") == "CERTIFIED"', ci_raw)
        self.assertIn("bash -n flow/*.sh cores/common/*.sh cores/*/adapter/*.sh docker/*.sh", ci_raw)

        # 4) CONTRIBUTING.md 不再误列参赛核允许提交自定义 sw/
        contrib_txt = (REPO_ROOT / "CONTRIBUTING.md").read_text(encoding="utf-8")
        self.assertIn("禁止自定义 `sw/`", contrib_txt)


class TestBuildDefinesFingerprintsAndKernelDensity(unittest.TestCase):
    """验证 build.defines 白名单透传、隐藏基准内容指纹、纯内核代码密度与 min_libc 边界语义。"""

    def test_build_define_cflags_whitelist_and_injection_block(self) -> None:
        import sandbox  # noqa: PLC0415

        flags = runner.build_define_cflags(
            {"WARMUP_HEAT": 1, "CUSTOM_SEED": "0x1234", "FLAG_ENABLED": True, "SCALE": 2.5}
        )
        self.assertEqual(
            flags,
            ["-DCUSTOM_SEED=0x1234", "-DFLAG_ENABLED=1", "-DSCALE=2.5", "-DWARMUP_HEAT=1"],
        )
        # 校验全部生成的 -D 宏参数均通过 Docker 沙箱 EXTRA_CFLAGS 白名单
        self.assertEqual(sandbox.validate_extra_cflags(" ".join(flags)), " ".join(flags))

        for bad_defines in (
            {"BAD-KEY": 1},
            {"1INVALID": 1},
            {"SEED": "1; rm -rf /"},
            {"SEED": "$(id)"},
            {"SEED": "1 2"},
            {"SEED": "`uname`"},
            {"SEED": "a/b"},
        ):
            with self.subTest(bad_defines=bad_defines):
                with self.assertRaises(ValueError):
                    runner.build_define_cflags(bad_defines)

    def test_hidden_suite_fingerprint_deterministic_and_no_leak(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hid_fp_ut_") as td:
            root = Path(td)
            tdir = root / "bench_alpha"
            tdir.mkdir()
            src = tdir / "bench_alpha.c"
            src.write_text("int main(void) { return 0; }\n", encoding="utf-8")
            doc = {
                "schema_version": 1,
                "name": "bench_alpha",
                "suite": "bench",
                "visibility": "hidden",
                "source": {"files": ["bench_alpha.c"]},
                "isa": {"march": "rv32imc_zicsr", "mabi": "ilp32", "requires": ["I"]},
                "build": {"opt": "O2"},
                "run": {"max_cycles": 100000},
                "check": {"mode": "uart_regex", "pass_regex": "^PASS$"},
            }
            yp = tdir / "test.yaml"
            yp.write_text(yaml.safe_dump(doc), encoding="utf-8")
            suites_dir = root / "suites"
            suites_dir.mkdir()
            (suites_dir / "perf.yaml").write_text("suite_revision: bench-v2.1\n", encoding="utf-8")

            fp1 = runner.compute_hidden_suite_fingerprint([(yp, doc)], extra_dirs=[root])
            fp2 = runner.compute_hidden_suite_fingerprint([(yp, doc)], extra_dirs=[root])
            self.assertEqual(fp1["hidden_suite_fingerprint"], fp2["hidden_suite_fingerprint"])
            self.assertRegex(fp1["hidden_suite_fingerprint"] or "", r"^[0-9a-f]{16}$")
            self.assertEqual(fp1["hidden_suite_version"], "bench-v2.1")
            self.assertRegex(fp1["min_libc_sha256"] or "", r"^[0-9a-f]{64}$")
            self.assertNotIn("bench_alpha", json.dumps(fp1))

            # 修改源码 1 字节必须改变指纹
            src.write_text("int main(void) { return 1; }\n", encoding="utf-8")
            fp3 = runner.compute_hidden_suite_fingerprint([(yp, doc)], extra_dirs=[root])
            self.assertNotEqual(fp1["hidden_suite_fingerprint"], fp3["hidden_suite_fingerprint"])

    def test_parse_kernel_size_and_code_density_prefers_kernel_text_bytes(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ksize_ut_") as td:
            kp = Path(td) / "demo.kernel_size.txt"
            kp.write_text(
                "   text    data     bss     dec     hex filename\n"
                "    412       0       0     412     19c k_part1.o\n"
                "    588      16       4     608     260 k_part2.o\n"
                "   1000      16       4    1020     3fc (TOTALS)\n",
                encoding="utf-8",
            )
            self.assertEqual(runner.parse_kernel_size_file(kp), 1000)

        pico = runner.load_core_config("picorv32")
        core_b = copy.deepcopy(pico)
        core_b.name = "core_b"
        core_b.display_name = "Core B"
        # 两核拥有完全相同的纯内核体积 (1000 B)，但 crt0/胶水导致整包 ELF text_bytes 不同 (2000 vs 4000)
        res_a = [
            runner.TestResult(
                name="bench_k1",
                suite="bench",
                rel_dir="bench/k1",
                status=runner.ST_PASS,
                cycles=10000,
                text_bytes=2000,
                kernel_text_bytes=1000,
                perf_track="compute",
            )
        ]
        res_b = [
            runner.TestResult(
                name="bench_k1",
                suite="bench",
                rel_dir="bench/k1",
                status=runner.ST_PASS,
                cycles=10000,
                text_bytes=4000,
                kernel_text_bytes=1000,
                perf_track="compute",
            )
        ]
        _, cmp_doc = runner.build_comparison_report([pico, core_b], [res_a, res_b])
        lb_map = {e["core"]: e for e in cmp_doc["leaderboard"]}
        # 优先采用纯内核 .o 体积，不受 crt0 差异干扰 -> 严格 100.0
        self.assertEqual(lb_map["core_b"]["code_density_score"], 100.0)

    def test_build_axi4_sim_cpp_regex_exempts_verilator_vcd_open_but_blocks_global_posix(self) -> None:
        import re  # noqa: PLC0415

        script_txt = (REPO_ROOT / "cores" / "common" / "build_axi4_sim.sh").read_text(encoding="utf-8")
        m_rx = re.search(
            r're\.compile\(r"([^"]+open\|openat[^"]+)"\)',
            script_txt,
        )
        self.assertIsNotNone(m_rx, "POSIX open/write scanner regex not found in build_axi4_sim.sh")
        rx = re.compile(m_rx.group(1))

        # Verilator 5.020 生成的固定 trace 报错字符串必须放行（零误杀）
        for safe_sample in (
            '"\'Vtop::trace()\' shall not be called after \'VerilatedVcdC::open()\'."',
            '"\'Vtop::trace()\' shall not be called after \'VerilatedFstC::open()\'."',
            "stfp->open(path);",
            "obj.write(buf, n);",
        ):
            with self.subTest(safe_sample=safe_sample):
                self.assertIsNone(rx.search(safe_sample))

        # 裸调用、全局命名空间 ::open/::write/::mmap 及任意未授权命名空间调用均必须持续拦截
        for evil_sample in (
            'open("/etc/passwd", 0);',
            '::open("/etc/passwd", 0);',
            '::write(1, buf, 16);',
            '::mmap(0, 4096, 1, 2, fd, 0);',
            'custom_ns::open("/etc/passwd", 0);',
        ):
            with self.subTest(evil_sample=evil_sample):
                self.assertIsNotNone(rx.search(evil_sample))

    def test_needs_wb_mmio_memsync_only_for_wb_or_unknown_dcache(self) -> None:
        import sandbox  # noqa: PLC0415

        base = runner.load_core_config("picorv32")
        mem_chk = {"mode": "memory_compare"}
        sig_chk = {"mode": "signature"}
        uart_chk = {"mode": "uart_regex"}

        # 1) 无 Cache 核 / 仅 I-Cache 核 / Write-Through 核均不注入
        for cinfo in (
            {"has_cache": False, "icache_kb": 0, "dcache_kb": 0, "policy": "none"},
            {"has_cache": True, "icache_kb": 4, "dcache_kb": 0, "policy": "none"},
            {"has_cache": True, "icache_kb": 4, "dcache_kb": 4, "policy": "wt"},
        ):
            cfg = copy.deepcopy(base)
            cfg.cache_info = cinfo
            self.assertFalse(runner.needs_wb_mmio_memsync(cfg, mem_chk))
            self.assertFalse(runner.needs_wb_mmio_memsync(cfg, sig_chk))

        # 2) Write-Back / unified / 未明确写穿的 D-Cache 在 memory_compare/signature 自动启用，uart_regex 不启用
        for cinfo in (
            {"has_cache": True, "icache_kb": 16, "dcache_kb": 16, "policy": "wb"},
            {"has_cache": True, "icache_kb": 0, "dcache_kb": 0, "policy": "unified"},
            {"has_cache": True, "icache_kb": 0, "dcache_kb": 0, "policy": "other"},
            {"has_cache": True, "icache_kb": 4, "dcache_kb": 4, "policy": "other"},
        ):
            cfg = copy.deepcopy(base)
            cfg.cache_info = cinfo
            self.assertTrue(runner.needs_wb_mmio_memsync(cfg, mem_chk), f"Expected memsync for {cinfo}")
            self.assertTrue(runner.needs_wb_mmio_memsync(cfg, sig_chk), f"Expected memsync for {cinfo}")
            self.assertFalse(runner.needs_wb_mmio_memsync(cfg, uart_chk))

        # 3) 注入宏通过 Docker 沙箱白名单校验
        self.assertEqual(sandbox.validate_extra_cflags("-DBENCH_MMIO_MEMSYNC"), "-DBENCH_MMIO_MEMSYNC")

    def test_pr_policy_rejects_zicsr_without_zicntr_nonzero_instret_source(self) -> None:
        import check_pr_policy as pol  # noqa: PLC0415

        base_doc = yaml.safe_load((REPO_ROOT / "cores" / "ibex_yq" / "core.yaml").read_text(encoding="utf-8"))
        with tempfile.TemporaryDirectory(prefix="zicsr_no_zicntr_") as td:
            fake_repo = Path(td)
            (fake_repo / "flow").mkdir(parents=True)
            (fake_repo / "flow" / "run_axi4_core.sh").write_text("#!/usr/bin/env bash\n", encoding="utf-8")
            cdir = fake_repo / "cores" / "csr_only"
            (cdir / "adapter").mkdir(parents=True)
            doc = copy.deepcopy(base_doc)
            doc["name"] = "csr_only"
            doc["isa"]["extensions"] = ["I", "M", "Zicsr"]
            doc["sim"]["rtl_filelist"] = "cores/csr_only/adapter/rtl_files.f"
            doc["metrics_support"]["instret_source"] = "minstret"
            (cdir / "core.yaml").write_text(yaml.safe_dump(doc), encoding="utf-8")
            (cdir / "adapter" / "rtl_files.f").write_text("adapter:csr_only_soc.sv\n", encoding="utf-8")
            (cdir / "adapter" / "csr_only_soc.sv").write_text("module csr_only_soc; endmodule\n", encoding="utf-8")

            errs_bad = pol.check_core_directory(fake_repo, "csr_only", is_new_pr_core=True)
            self.assertTrue(
                any("instret_source" in e and "none" in e for e in errs_bad),
                f"Expected instret_source guard error, got: {errs_bad}",
            )

            doc["metrics_support"]["instret_source"] = "none"
            (cdir / "core.yaml").write_text(yaml.safe_dump(doc), encoding="utf-8")
            errs_ok = pol.check_core_directory(fake_repo, "csr_only", is_new_pr_core=True)
            self.assertEqual(errs_ok, [])

    def test_isa_cycle_scale_non_m_timeout_only_preserves_anticheat_thresholds(self) -> None:
        base = runner.load_core_config("picorv32")
        rv32i_cfg = copy.deepcopy(base)
        rv32i_cfg.name = "rv32i_core"
        rv32i_cfg.isa_extensions = {"I", "Zicntr"}

        compute_doc = {"suite": "bench", "perf_track": "compute", "coverage": {"dimensions": ["alu", "mul_div"]}}
        mem_doc = {"suite": "bench", "perf_track": "memory", "coverage": {"dimensions": ["load_store"]}}
        func_doc = {"suite": "custom", "coverage": {"dimensions": ["alu"]}}

        # 具备 M 扩展的核严格保持 1.0（零变动）
        self.assertEqual(runner.compute_isa_cycle_scale(base, compute_doc), 1.0)
        self.assertEqual(runner.compute_isa_cycle_scale(base, mem_doc), 1.0)
        self.assertEqual(runner.compute_isa_cycle_scale(base, func_doc), 1.0)

        # 纯 RV32I 无 M 核对计算/含 mul_div 基准缩放 8.0x 防软乘除超时，其他性能 2.0x，功能 1.5x
        self.assertEqual(runner.compute_isa_cycle_scale(rv32i_cfg, compute_doc), 8.0)
        self.assertEqual(runner.compute_isa_cycle_scale(rv32i_cfg, mem_doc), 2.0)
        self.assertEqual(runner.compute_isa_cycle_scale(rv32i_cfg, func_doc), 1.5)

        # 确认防作弊比例红线绝不因非 M 核超时缩放而放松
        bad_err = runner.verify_host_timer_integrity(
            reported_cycles=1_000_000,
            micro_cnt={
                "executed_cycles": 1_500_000,
                "host_timer_reads": 2,
                "host_timer_span": 1_000_000,
                "host_timer_samples": [400_000, 1_400_000],
            },
            cycles_source="mmio_timer",
            suite="bench",
            require_host_telemetry=True,
            overhead_scale=1.0,
            max_pre_cycles=500_000,
            max_pre_ratio=0.10,
            max_overhead_ratio=0.15,
        )
        self.assertIsNotNone(bad_err)
        self.assertIn("ANTI_CHEAT", bad_err)


if __name__ == "__main__":
    unittest.main()
