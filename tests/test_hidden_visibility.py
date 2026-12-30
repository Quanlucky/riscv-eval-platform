#!/usr/bin/env python3
"""tests/test_hidden_visibility.py -- 公开/隐藏测试分离与防作弊脱敏专项单元测试

覆盖：
  1. test.schema.json 对 visibility: public | hidden 的合法性校验与非法值拦截；
  2. runner.py sanitize_hidden_reason 对 FAIL_WRONG / FAIL_COMPILE / FAIL_SIM / TIMEOUT 的强脱敏，
     以及公开/隐藏双维计分（public_score / hidden_score）与 visibility_summary；
  3. repro.py 对隐藏用例强制走 _create_redacted_hidden_bundle，严禁外泄黄金答案、输入向量、
     test.yaml、二进制、反汇编、波形与原始日志；
  4. report.py 对隐藏用例严禁调用日志读取，生成 0-CDN 且零日志泄漏的离线 HTML。
"""

from __future__ import annotations

import copy
import io
import json
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

from jsonschema import Draft202012Validator

REPO_ROOT = Path(__file__).resolve().parent.parent
PLATFORM_DIR = REPO_ROOT / "platform"
SCRIPTS_DIR = REPO_ROOT / "scripts"
for _p in (PLATFORM_DIR, SCRIPTS_DIR):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import format_pr_scorecard  # noqa: E402
import provenance  # noqa: E402
import report  # noqa: E402
import repro  # noqa: E402
import runner  # noqa: E402
import validate_schema  # noqa: E402


def _make_ref_core_cfg(name: str = "ibex") -> runner.CoreConfig:
    """构造不依赖已清理旧非 AXI4 核目录的合成对比基准 CoreConfig。"""
    cfg = copy.deepcopy(runner.load_core_config("picorv32"))
    cfg.name = name
    cfg.display_name = "Reference AXI4 Core (RV32IMC)"
    cfg.bus_protocol = "axi4"
    cfg.isa_extensions = {"I", "M", "C", "Zicsr", "Zifencei", "Zicntr"}
    cfg.priv_modes = ["M", "U"]
    cfg.instret_source = "minstret"
    return cfg


class TestHiddenVisibilityAntiCheat(unittest.TestCase):
    def test_schema_visibility_enum(self) -> None:
        schema = json.loads((PLATFORM_DIR / "schemas" / "test.schema.json").read_text(encoding="utf-8"))
        validator = Draft202012Validator(schema)
        base = {
            "schema_version": 1,
            "name": "hidden_sample",
            "suite": "custom",
            "description": "sample hidden test",
            "isa": {"march": "rv32i", "mabi": "ilp32", "requires": ["I"]},
            "build": {"opt": "O2"},
            "run": {"max_cycles": 50000},
            "check": {"mode": "uart_regex", "pass_regex": "^RESULT: PASS$"},
        }
        self.assertEqual(list(validator.iter_errors(base)), [])
        self.assertEqual(list(validator.iter_errors({**base, "visibility": "public"})), [])
        self.assertEqual(list(validator.iter_errors({**base, "visibility": "hidden"})), [])
        errs = list(validator.iter_errors({**base, "visibility": "secret"}))
        self.assertTrue(len(errs) > 0, "Invalid visibility enum must fail schema validation")

    def test_sanitize_hidden_reason_strips_all_secrets(self) -> None:
        secret_cases = [
            (runner.ST_FAIL_WRONG, "mem mismatch @0x0018000c (off=12): got=0xaa exp=0xde"),
            (runner.ST_FAIL_WRONG, "sig mismatch line 3 @0x00180108: got=11223344 exp=deadbeef"),
            (runner.ST_FAIL_WRONG, "RESULT: FAIL 0x1337 TOHOST=0x0000000b"),
            (runner.ST_FAIL_COMPILE, "/private/secret_repo/hidden_01.c:12: error: secret_symbol"),
            (runner.ST_FAIL_SIM, "missing expected_file: /private/golden.dat"),
            (runner.ST_TIMEOUT, "Simulation timeout of 50000 cycles reached"),
        ]
        for st, raw in secret_cases:
            red = runner.sanitize_hidden_reason(st, raw)
            self.assertIn("redacted", red.lower())
            for token in ("deadbeef", "0xde", "0x1337", "0x0018", "secret_repo", "golden.dat", "50000"):
                self.assertNotIn(token, red.lower())

        # SKIP_INCOMPATIBLE 仅暴露公开 ISA 扩展需求，允许保留
        self.assertEqual(runner.sanitize_hidden_reason(runner.ST_SKIP, "missing ISA: M"), "missing ISA: M")
        self.assertEqual(runner.sanitize_hidden_reason(runner.ST_PASS, "ignored"), "")

    def test_dual_public_hidden_leaderboard_scores(self) -> None:
        cfg_a = _make_ref_core_cfg("ibex")
        cfg_b = runner.load_core_config("picorv32")
        res_a = [
            runner.TestResult(name="rv32ui_add", suite="isa", rel_dir="bench/riscv_tests/rv32ui_add", status=runner.ST_PASS, cycles=200, instret=100, cpi=2.0, visibility="public"),
            runner.TestResult(name="coremark_o2", suite="bench", rel_dir="bench/coremark/coremark_o2", status=runner.ST_PASS, cycles=1000, instret=500, cpi=2.0, text_bytes=10000, visibility="public"),
            runner.TestResult(name="hid_func_1", suite="custom", rel_dir="<hidden>/hid_func_1", status=runner.ST_PASS, cycles=300, instret=150, cpi=2.0, visibility="hidden"),
            runner.TestResult(name="hid_perf_1", suite="bench", rel_dir="<hidden>/hid_perf_1", status=runner.ST_PASS, cycles=2000, instret=1000, cpi=2.0, text_bytes=5000, visibility="hidden"),
        ]
        res_b = [
            runner.TestResult(name="rv32ui_add", suite="isa", rel_dir="bench/riscv_tests/rv32ui_add", status=runner.ST_PASS, cycles=400, instret=100, cpi=4.0, visibility="public"),
            runner.TestResult(name="coremark_o2", suite="bench", rel_dir="bench/coremark/coremark_o2", status=runner.ST_PASS, cycles=2000, instret=500, cpi=4.0, text_bytes=10000, visibility="public"),
            runner.TestResult(name="hid_func_1", suite="custom", rel_dir="<hidden>/hid_func_1", status=runner.ST_FAIL_WRONG, reason="hidden test failed (details redacted)", cycles=350, instret=150, cpi=2.333, visibility="hidden"),
            runner.TestResult(name="hid_perf_1", suite="bench", rel_dir="<hidden>/hid_perf_1", status=runner.ST_PASS, cycles=4000, instret=1000, cpi=4.0, text_bytes=5000, visibility="hidden"),
        ]

        md, cmp_json = runner.build_comparison_report([cfg_a, cfg_b], [res_a, res_b])
        self.assertTrue(cmp_json["has_hidden"])
        self.assertTrue(cmp_json["hidden_rows_omitted"])
        self.assertIn("公开门禁", md)
        self.assertIn("隐藏总分", md)
        # 默认对外输出不暴露任何隐藏逐题行（仅留公开行），严禁暴露真实题名或单题代号
        self.assertEqual([r["name"] for r in cmp_json["rows"]], ["rv32ui_add", "coremark_o2"])
        self.assertNotIn("hidden_func_01", md)
        dumped_cmp = json.dumps(cmp_json, ensure_ascii=False)
        for real_name in ("hid_func_1", "hid_perf_1"):
            self.assertNotIn(real_name, md)
            self.assertNotIn(real_name, dumped_cmp)

        lb_map = {e["core"]: e for e in cmp_json["leaderboard"]}
        self.assertEqual(lb_map["ibex"]["public_pass_count"], 2)
        self.assertEqual(lb_map["ibex"]["hidden_pass_count"], 2)
        self.assertEqual(lb_map["ibex"]["public_score"], 100.0)
        self.assertEqual(lb_map["ibex"]["hidden_score"], 100.0)
        self.assertEqual(lb_map["ibex"]["certification"], runner.CERT_CERTIFIED)
        # 验证代码密度分基于原始 .text 体积正确计算（绝不因隐藏行裁剪而归零）
        self.assertEqual(lb_map["ibex"]["code_density_score"], 100.0)
        self.assertEqual(lb_map["picorv32"]["code_density_score"], 100.0)

        # picorv32 隐藏功能失败 -> DISQUALIFIED 且隐藏分明显低于 ibex
        self.assertEqual(lb_map["picorv32"]["certification"], runner.CERT_DISQUALIFIED)
        self.assertEqual(lb_map["picorv32"]["public_pass_count"], 2)
        self.assertEqual(lb_map["picorv32"]["hidden_pass_count"], 1)
        self.assertEqual(lb_map["picorv32"]["hidden_compliance_score"], 0.0)
        self.assertLess(lb_map["picorv32"]["hidden_score"], lb_map["ibex"]["hidden_score"])

    def test_repro_redacts_hidden_bundle_and_golden_answers(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hidden_vis_repro_ut_") as tmp:
            tmp_path = Path(tmp)
            priv_dir = tmp_path / "private_secret_bench" / "hid_mem"
            priv_dir.mkdir(parents=True)
            (priv_dir / "expected_mem.dat").write_bytes(b"SECRET_GOLDEN_ANSWER_DEADBEEF")
            (priv_dir / "input_vec.dat").write_bytes(b"SECRET_INPUT_CAFEBABE")
            (priv_dir / "test.yaml").write_text(
                "schema_version: 1\nname: hid_mem\nsuite: custom\nvisibility: hidden\n"
                "description: secret\nisa:\n  march: rv32i\n  mabi: ilp32\n  requires: [I]\n"
                "build:\n  opt: O2\nrun:\n  max_cycles: 50000\n"
                "check:\n  mode: memory_compare\n  dump_addr: 0x00180000\n  dump_length: 29\n  expected_file: expected_mem.dat\n",
                encoding="utf-8",
            )
            test_map = repro.find_test_yaml_map(REPO_ROOT / "bench", extra_bench_dirs=[tmp_path / "private_secret_bench"])
            target = repro.ReproTarget(
                core="picorv32",
                test_name="hid_mem",
                suite="custom",
                rel_dir="<hidden>/hid_mem",
                original_status=runner.ST_FAIL_WRONG,
                original_reason="mem mismatch got=0x00 exp=0xde",
                visibility="hidden",
                cycles=999,
                instret=123,
                cpi=8.122,
            )
            out_dir = tmp_path / "repro_out"
            bdir, tpath, manifest = repro.create_repro_bundle(
                target=target,
                test_map=test_map,
                out_parent=out_dir,
                enable_wave=True,
                rerun=False,
                create_tar=True,
                timeout_s=30.0,
            )
            self.assertTrue(manifest["redacted"])
            self.assertEqual(manifest["visibility"], "hidden")
            self.assertIsNone(manifest["wave_file"])
            self.assertIn("redacted", manifest["repro_reason"])
            self.assertNotIn("0xde", manifest["repro_reason"])

            # 归档目录与 tar.gz 中仅允许存在 manifest.json 与 README_REPRO.md，严禁包含黄金文件/输入/脚本/日志
            rel_files = sorted(p.relative_to(bdir).as_posix() for p in bdir.rglob("*") if p.is_file())
            self.assertEqual(rel_files, ["README_REPRO.md", "manifest.json"])

            assert tpath is not None and tpath.is_file()
            with tarfile.open(tpath, "r:gz") as tf:
                names = [m.name for m in tf.getmembers() if m.isfile()]
                self.assertEqual(len(names), 2)
                for m in tf.getmembers():
                    if m.isfile():
                        raw = tf.extractfile(m).read().decode("utf-8", errors="replace")
                        for forbidden in ("SECRET_GOLDEN_ANSWER", "SECRET_INPUT", "private_secret_bench", "expected_mem.dat", "0xde"):
                            self.assertNotIn(forbidden, raw)

    def test_report_blocks_hidden_log_excerpt_and_renders_valid_html(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hidden_vis_rep_ut_") as tmp:
            tmp_path = Path(tmp)
            # 即使存在同名伪造串口日志，report.py 对 visibility=hidden 也绝不可读取或嵌入 HTML
            fake_log_dir = REPO_ROOT / "build" / "picorv32" / "_ut_hidden_leak_probe" / "run"
            fake_log_dir.mkdir(parents=True, exist_ok=True)
            (fake_log_dir / "picorv32_sim.log").write_text("SECRET_UART_GOLDEN_99887766\nRESULT: FAIL\n", encoding="utf-8")
            try:
                single_data = {
                    "core": "picorv32",
                    "display_name": "PicoRV32",
                    "counts": {"PASS": 1, "FAIL_WRONG_RESULT": 1},
                    "visibility_summary": {
                        "has_hidden": True,
                        "public": {"total": 1, "pass": 1, "fail": 0, "skip": 0, "compat_pass_rate_pct": 100.0},
                        "hidden": {"total": 1, "pass": 0, "fail": 1, "skip": 0, "compat_pass_rate_pct": 0.0},
                    },
                    "results": [
                        {"name": "m_edge", "suite": "custom", "rel_dir": "bench/custom/m_edge", "status": "PASS", "cycles": 1000, "instret": 112, "cpi": 8.929, "visibility": "public"},
                        {"name": "_ut_hidden_leak_probe", "suite": "custom", "rel_dir": "<hidden>/_ut_hidden_leak_probe", "status": "FAIL_WRONG_RESULT", "reason": "hidden test failed (details redacted)", "cycles": 500, "instret": 80, "cpi": 6.25, "visibility": "hidden"},
                    ],
                }
                single_json = tmp_path / "results.json"
                single_json.write_text(json.dumps(single_data), encoding="utf-8")
                payload = report.build_report_payload("single", single_data, single_json, None)
                self.assertEqual(len(payload["diagnostics"]), 1)
                self.assertIsNone(payload["diagnostics"][0]["log"])
                self.assertEqual(payload["diagnostics"][0]["visibility"], "hidden")
                html = report.render_html(payload)
                self.assertNotIn("SECRET_UART_GOLDEN_99887766", html)
                self.assertIn("隐藏评测防作弊脱敏", html)
            finally:
                shutil.rmtree(REPO_ROOT / "build" / "picorv32" / "_ut_hidden_leak_probe", ignore_errors=True)

    def test_hidden_perf_failure_cannot_game_hidden_score_and_rows_sanitized(self) -> None:
        cfg_a = _make_ref_core_cfg("ibex")
        cfg_b = runner.load_core_config("picorv32")
        res_a = [
            runner.TestResult(name="rv32ui_add", suite="isa", rel_dir="bench/riscv_tests/rv32ui_add", status=runner.ST_PASS, cycles=200, instret=100, cpi=2.0, visibility="public"),
            runner.TestResult(name="coremark_o2", suite="bench", rel_dir="bench/coremark/coremark_o2", status=runner.ST_PASS, cycles=1000, instret=500, cpi=2.0, text_bytes=10000, visibility="public"),
            runner.TestResult(name="hid_func_1", suite="custom", rel_dir="<hidden>/hid_func_1", status=runner.ST_PASS, cycles=300, instret=150, cpi=2.0, visibility="hidden"),
            runner.TestResult(name="hid_perf_1", suite="bench", rel_dir="<hidden>/hid_perf_1", status=runner.ST_PASS, cycles=2000, instret=1000, cpi=2.0, text_bytes=5000, visibility="hidden"),
        ]
        # Core B passes hid_func_1 (100% func) but FAILS hid_perf_1 with raw secret reason
        res_b = [
            runner.TestResult(name="rv32ui_add", suite="isa", rel_dir="bench/riscv_tests/rv32ui_add", status=runner.ST_PASS, cycles=400, instret=100, cpi=4.0, visibility="public"),
            runner.TestResult(name="coremark_o2", suite="bench", rel_dir="bench/coremark/coremark_o2", status=runner.ST_PASS, cycles=2000, instret=500, cpi=4.0, text_bytes=10000, visibility="public"),
            runner.TestResult(name="hid_func_1", suite="custom", rel_dir="/secret/abs/path/hid_func_1", status=runner.ST_PASS, cycles=350, instret=150, cpi=2.333, visibility="hidden"),
            runner.TestResult(name="hid_perf_1", suite="bench", rel_dir="/secret/abs/path/hid_perf_1", status=runner.ST_FAIL_WRONG, reason="RAW_LEAK_EXP=0xdeadbeef", visibility="hidden"),
        ]
        md, cmp_json = runner.build_comparison_report([cfg_a, cfg_b], [res_a, res_b])
        lb_map = {e["core"]: e for e in cmp_json["leaderboard"]}
        # 失败了全部隐藏性能项，hidden_perf_score 与 hidden_score 必须归零（合规回归纯门禁不再送 25 分）
        self.assertEqual(lb_map["picorv32"]["hidden_perf_score"], 0.0)
        self.assertEqual(lb_map["picorv32"]["hidden_score"], 0.0)
        self.assertLess(lb_map["picorv32"]["hidden_score"], lb_map["ibex"]["hidden_score"])
        # 防御性脱敏：compare JSON 与 Markdown 中均严禁出现原始路径与期望值
        dumped = json.dumps(cmp_json, ensure_ascii=False)
        for secret in ("RAW_LEAK_EXP", "0xdeadbeef", "/secret/abs/path"):
            self.assertNotIn(secret, dumped)
            self.assertNotIn(secret, md)

    def test_runner_extra_bench_dir_suite_filtering_and_duplicate_rejection(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hidden_vis_suite_ut_") as tmp:
            priv = Path(tmp) / "priv_bench"
            for tname, suite in (("hid_custom_u1", "custom"), ("hid_perf_u1", "bench")):
                d = priv / tname
                d.mkdir(parents=True)
                (d / "test.yaml").write_text(
                    f"schema_version: 1\nname: {tname}\nsuite: {suite}\n"
                    "description: hidden ut\nisa:\n  march: rv32i\n  mabi: ilp32\n  requires: [I]\n"
                    "build:\n  opt: O2\nrun:\n  max_cycles: 50000\n"
                    "check:\n  mode: uart_regex\n  pass_regex: '^RESULT: PASS$'\n",
                    encoding="utf-8",
                )

            def _run_list(suite_file: str) -> subprocess.CompletedProcess[str]:
                return subprocess.run(
                    [
                        sys.executable,
                        str(PLATFORM_DIR / "runner.py"),
                        "--suite-file",
                        suite_file,
                        "--extra-bench-dir",
                        str(priv),
                        "--list-tests",
                    ],
                    cwd=REPO_ROOT,
                    capture_output=True,
                    text=True,
                    check=False,
                )

            # 在外部隐藏目录内建立 perf 隐藏组合，验证外部套件可直接命中隐藏 bench 且不污染公开集
            priv_suites = priv / "suites"
            priv_suites.mkdir()
            priv_perf_yaml = priv_suites / "perf.yaml"
            priv_perf_yaml.write_text(
                "schema_version: 1\nname: perf_priv\ndisplay_name: 'Private Perf'\ncategory: performance\n"
                "description: 'Hidden perf suite test'\nselection:\n  include_suites: [bench]\nexpect:\n  exact_tests: 1\n",
                encoding="utf-8",
            )

            p_func = _run_list("func")
            self.assertEqual(p_func.returncode, 0, p_func.stderr)
            self.assertIn("[hidden] hid_custom_u1", p_func.stdout)
            self.assertIn("<hidden>/hid_custom_u1", p_func.stdout)
            self.assertNotIn("hid_perf_u1", p_func.stdout)
            self.assertNotIn("priv_bench", p_func.stdout)

            p_perf = _run_list(str(priv_perf_yaml))
            self.assertEqual(p_perf.returncode, 0, p_perf.stderr)
            self.assertIn("[hidden] hid_perf_u1", p_perf.stdout)
            self.assertNotIn("hid_custom_u1", p_perf.stdout)

            p_full = _run_list("full")
            self.assertEqual(p_full.returncode, 0, p_full.stderr)
            self.assertIn("[hidden] hid_custom_u1", p_full.stdout)
            self.assertIn("[hidden] hid_perf_u1", p_full.stdout)
            self.assertIn("TOTAL=30", p_full.stdout)

            p_smoke = _run_list("smoke")
            self.assertEqual(p_smoke.returncode, 0, p_smoke.stderr)
            self.assertIn("[hidden] hid_custom_u1", p_smoke.stdout)
            self.assertIn("[hidden] hid_perf_u1", p_smoke.stdout)
            self.assertIn("TOTAL=8", p_smoke.stdout)

            # 重名冲突拦截（覆盖公开 m_edge 必须报错退出）
            dup = priv / "m_edge"
            dup.mkdir()
            (dup / "test.yaml").write_text(
                "schema_version: 1\nname: m_edge\nsuite: custom\nvisibility: hidden\n"
                "description: dup\nisa:\n  march: rv32i\n  mabi: ilp32\n  requires: [I]\n"
                "build:\n  opt: O2\nrun:\n  max_cycles: 50000\n"
                "check:\n  mode: uart_regex\n  pass_regex: '^RESULT: PASS$'\n",
                encoding="utf-8",
            )
            p_dup = _run_list("smoke")
            self.assertNotEqual(p_dup.returncode, 0)
            self.assertIn("重名", p_dup.stderr)

    def test_repro_cli_from_results_list_and_replay_redacted(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hidden_vis_repro_cli_") as tmp:
            tmp_path = Path(tmp)
            res_json = tmp_path / "results.json"
            res_json.write_text(
                json.dumps(
                    {
                        "core": "picorv32",
                        "results": [
                            {
                                "name": "hid_secret_fail",
                                "suite": "custom",
                                "rel_dir": "<hidden>/hid_secret_fail",
                                "status": "FAIL_WRONG_RESULT",
                                "reason": "UNSANITIZED_CANARY_0xCAFEBABE",
                                "cycles": 777,
                                "instret": 111,
                                "cpi": 7.0,
                                "visibility": "hidden",
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            # 1) --list 不泄漏原始原因并标 [hidden]
            p_list = subprocess.run(
                [sys.executable, str(PLATFORM_DIR / "repro.py"), "--from", str(res_json), "--list"],
                cwd=REPO_ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p_list.returncode, 0, p_list.stderr)
            self.assertIn("[hidden]", p_list.stdout)
            self.assertIn("redacted", p_list.stdout.lower())
            self.assertNotIn("UNSANITIZED_CANARY", p_list.stdout)

            # 2) 不传 --extra-bench-dir 时，仍能仅凭 results.json 识别隐藏用例并生成脱敏包
            out_dir = tmp_path / "repro_out"
            p_pack = subprocess.run(
                [
                    sys.executable,
                    str(PLATFORM_DIR / "repro.py"),
                    "--from",
                    str(res_json),
                    "--out-dir",
                    str(out_dir),
                    "--wave",
                ],
                cwd=REPO_ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p_pack.returncode, 0, p_pack.stderr)
            self.assertIn("[REDACTED]", p_pack.stdout)
            tars = list(out_dir.glob("*_redacted.tar.gz"))
            self.assertEqual(len(tars), 1)

            # 3) --replay 脱敏归档应安全返回 0 并声明不可重放
            p_rep = subprocess.run(
                [sys.executable, str(PLATFORM_DIR / "repro.py"), "--replay", str(tars[0])],
                cwd=REPO_ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p_rep.returncode, 0, p_rep.stderr)
            self.assertIn("[REDACTED]", p_rep.stdout)

    def test_report_compare_html_pr_scorecard_and_validate_schema_redaction(self) -> None:
        cfg_a = _make_ref_core_cfg("ibex")
        cfg_b = runner.load_core_config("picorv32")
        res_a = [
            runner.TestResult(name="rv32ui_add", suite="isa", rel_dir="bench/riscv_tests/rv32ui_add", status=runner.ST_PASS, cycles=200, instret=100, cpi=2.0, visibility="public"),
            runner.TestResult(name="coremark_o2", suite="bench", rel_dir="bench/coremark/coremark_o2", status=runner.ST_PASS, cycles=1000, instret=500, cpi=2.0, text_bytes=10000, visibility="public"),
            runner.TestResult(name="hid_case_1", suite="custom", rel_dir="<hidden>/hid_case_1", status=runner.ST_PASS, cycles=300, instret=150, cpi=2.0, visibility="hidden"),
        ]
        res_b = [
            runner.TestResult(name="rv32ui_add", suite="isa", rel_dir="bench/riscv_tests/rv32ui_add", status=runner.ST_PASS, cycles=400, instret=100, cpi=4.0, visibility="public"),
            runner.TestResult(name="coremark_o2", suite="bench", rel_dir="bench/coremark/coremark_o2", status=runner.ST_PASS, cycles=2000, instret=500, cpi=4.0, text_bytes=10000, visibility="public"),
            runner.TestResult(name="hid_case_1", suite="custom", rel_dir="<hidden>/hid_case_1", status=runner.ST_FAIL_WRONG, reason="hidden test failed (details redacted)", cycles=350, instret=150, cpi=2.333, visibility="hidden"),
        ]
        _, cmp_json = runner.build_comparison_report([cfg_a, cfg_b], [res_a, res_b])
        # 人为注入未脱敏字段与真实题名，验证 report.py 与 format_pr_scorecard.py 的防御性二次盲测脱敏
        for row in cmp_json["rows"]:
            if row.get("visibility") == "hidden":
                row["name"] = "hid_case_1"
                row["picorv32"]["name"] = "hid_case_1"
                row["picorv32"]["reason"] = "LEAK_INJECTED_GOLDEN_778899"
                row["picorv32"]["rel_dir"] = "/private/secret/hid_case_1"

        with tempfile.TemporaryDirectory(prefix="hidden_vis_html_sc_") as tmp:
            # 模拟即使有人向 report.py / scorecard 喂入含隐藏行的 JSON，参赛者视角仍纵深裁剪全部隐藏逐题行
            md_dbg, cmp_dbg = runner.build_comparison_report(
                [cfg_a, cfg_b], [res_a, res_b], include_hidden_rows=True
            )
            for row in cmp_dbg["rows"]:
                if row.get("visibility") == "hidden":
                    row["name"] = "hid_case_1"
                    row["picorv32"]["name"] = "hid_case_1"
                    row["picorv32"]["reason"] = "LEAK_INJECTED_GOLDEN_778899"
                    row["picorv32"]["rel_dir"] = "/private/secret/hid_case_1"

            cmp_path = Path(tmp) / "compare_ibex_vs_picorv32.json"
            cmp_path.write_text(json.dumps(cmp_dbg), encoding="utf-8")
            payload = report.build_report_payload("compare", cmp_dbg, cmp_path, None)
            self.assertTrue(all(r.get("visibility") != "hidden" for r in payload["rows"]))
            html = report.render_html(payload)
            self.assertNotIn("LEAK_INJECTED_GOLDEN_778899", html)
            self.assertNotIn("/private/secret/hid_case_1", html)
            self.assertNotIn("hid_case_1", html)
            self.assertIn("公开 / 隐藏测试分离与正交赛道聚合脱敏", html)
            self.assertIn("tbl-vis-pills", html)
            # 0-CDN 检查
            self.assertNotRegex(html, r'<(script|link)[^>]+https?://')

            # PR Scorecard 双维展示与严格禁出隐藏逐题行
            sc_md = format_pr_scorecard.render_scorecard(cmp_dbg, "picorv32")
            self.assertIn("公开门禁集 (`Public`)", sc_md)
            self.assertIn("🔒 隐藏性能集 (`Hidden`)", sc_md)
            self.assertNotIn("hid_case_1", sc_md)
            self.assertNotIn("hidden_func_01", sc_md)
            self.assertNotIn("LEAK_INJECTED_GOLDEN_778899", sc_md)

            # validate_schema.py --dump 对隐藏 signature 用例严禁写 actual.sig 且脱敏报错
            sig_dir = Path(tmp) / "hid_sig"
            sig_dir.mkdir()
            (sig_dir / "expected.sig").write_text("deadbeef\ncafebabe\n", encoding="utf-8")
            (sig_dir / "test.yaml").write_text(
                "schema_version: 1\nname: hid_sig\nsuite: custom\nvisibility: hidden\n"
                "description: hidden sig\nisa:\n  march: rv32i\n  mabi: ilp32\n  requires: [I]\n"
                "build:\n  opt: O2\nrun:\n  max_cycles: 50000\n"
                "check:\n  mode: signature\n  dump_addr: 0x00180000\n  dump_length: 8\n  signature_ref: expected.sig\n",
                encoding="utf-8",
            )
            dump_bin = Path(tmp) / "mem_dump.bin"
            dump_bin.write_bytes(bytes.fromhex("0100000002000000"))
            p_vs = subprocess.run(
                [sys.executable, str(PLATFORM_DIR / "validate_schema.py"), str(sig_dir / "test.yaml"), "--dump", str(dump_bin)],
                cwd=REPO_ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p_vs.returncode, 1)
            self.assertIn("hidden test failed (details redacted)", p_vs.stdout)
            self.assertNotIn("deadbeef", p_vs.stdout)
            self.assertFalse((dump_bin.parent / "actual.sig").exists(), "hidden signature check must not write actual.sig")

    def test_provenance_excludes_hidden_tests_from_elf_manifest(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hidden_vis_prov_hid_") as tmp:
            tmp_path = Path(tmp)
            rtl_dir = tmp_path / "rtl"
            rtl_dir.mkdir()
            (rtl_dir / "picorv32.v").write_text("module picorv32; endmodule\n", encoding="utf-8")
            bdir = tmp_path / "build"
            for tn, data in (("m_edge", b"PUBLIC_ELF"), ("hid_secret_1", b"HIDDEN_SECRET_ELF")):
                d = bdir / tn
                d.mkdir(parents=True)
                (d / f"{tn}.elf").write_bytes(data)
            rjson = bdir / "results.json"
            rjson.write_text(
                json.dumps(
                    {
                        "core": "picorv32",
                        "results": [
                            {"name": "m_edge", "suite": "custom", "rel_dir": "bench/custom/m_edge", "status": "PASS", "visibility": "public"},
                            {"name": "hid_secret_1", "suite": "custom", "rel_dir": "<hidden>/hid_secret_1", "status": "PASS", "visibility": "hidden"},
                        ],
                    }
                ),
                encoding="utf-8",
            )
            doc, _ = provenance.generate_provenance(
                core_name="picorv32",
                rtl_dir=rtl_dir,
                build_dir=bdir,
                results_json=rjson,
                out_path=bdir / "provenance.json",
                strict=False,
            )
            elf_hashes = doc["benchmark_artifacts"]["elf_hashes"]
            self.assertIn("m_edge", elf_hashes)
            self.assertNotIn("hid_secret_1", elf_hashes)
            self.assertEqual(doc["benchmark_artifacts"]["elf_count"], 1)

    def test_hidden_timer_integrity_failure_redacts_without_crash(self) -> None:
        core_cfg = runner.load_core_config("picorv32")
        with tempfile.TemporaryDirectory(prefix="hidden_timer_ut_") as tmp:
            tmp_path = Path(tmp)
            test_dir = tmp_path / "priv_suite" / "hid_timer_tamper"
            test_dir.mkdir(parents=True)
            yaml_path = test_dir / "test.yaml"
            doc = {
                "schema_version": 1,
                "name": "hid_timer_tamper",
                "suite": "bench",
                "visibility": runner.VIS_HIDDEN,
                "description": "timer integrity redaction regression",
                "isa": {"march": "rv32i", "mabi": "ilp32", "requires": ["I"]},
                "build": {"opt": "O2"},
                "run": {"max_cycles": 50000},
                "check": {"mode": "uart_regex", "pass_regex": r"RESULT:\s*PASS"},
                "metrics": {
                    "cycles_regex": r"CYCLES:\s*0x([0-9a-fA-F]+)",
                    "instret_regex": r"INSTRET:\s*0x([0-9a-fA-F]+)",
                    "score_regex": r"SCORE:\s*([0-9.]+)",
                },
            }
            yaml_path.write_text("schema_version: 1\n", encoding="utf-8")

            out_root = tmp_path / "out"
            run_dir = out_root / "hid_timer_tamper" / "run"
            run_dir.mkdir(parents=True)
            # 0x64 = 100 拍，与下方主机跨度 1600 严重不符
            (run_dir / core_cfg.log_file).write_text(
                "CYCLES: 0x00000064\nINSTRET: 0x00000050\nSCORE: 99.9\nRESULT: PASS\n",
                encoding="utf-8",
            )
            # 模拟软件层缩放篡改：主机真实采样跨度 1600，串口伪造上报 100
            (run_dir / "sim_stdout.txt").write_text(
                "Executed cycles: 2200\nHost timer reads: count=2 span=1600 samples=200,1800\n",
                encoding="utf-8",
            )

            res_hid = runner.run_one(
                yaml_path, doc, core_cfg, out_root, 30.0, no_run=True, ibex_trace=False
            )
            self.assertEqual(res_hid.status, runner.ST_FAIL_SIM)
            self.assertEqual(res_hid.reason, "hidden test sim error (details redacted)")
            self.assertIsNone(res_hid.cycles)
            self.assertIsNone(res_hid.score)
            self.assertEqual(res_hid.rel_dir, "<hidden>/hid_timer_tamper")
            for leak in ("ANTI_CHEAT", "1600", "2200", "TIMER_MTIME", "priv_suite"):
                self.assertNotIn(leak, res_hid.reason)

            # 模拟顶层劫持 0x00030000（0 次主机计时器读取）在隐藏用例下同样安全脱敏
            (run_dir / "sim_stdout.txt").write_text(
                "Executed cycles: 2200\nHost timer reads: count=0 span=0\n",
                encoding="utf-8",
            )
            res_hid_zero = runner.run_one(
                yaml_path, doc, core_cfg, out_root, 30.0, no_run=True, ibex_trace=False
            )
            self.assertEqual(res_hid_zero.status, runner.ST_FAIL_SIM)
            self.assertEqual(res_hid_zero.reason, "hidden test sim error (details redacted)")
            self.assertIsNone(res_hid_zero.cycles)

            # 对照：公开用例触发同一拦截时应保留完整 ANTI_CHEAT 诊断原因
            pub_doc = dict(doc, visibility=runner.VIS_PUBLIC)
            res_pub = runner.run_one(
                yaml_path, pub_doc, core_cfg, out_root, 30.0, no_run=True, ibex_trace=False
            )
            self.assertEqual(res_pub.status, runner.ST_FAIL_SIM)
            self.assertIn("[ANTI_CHEAT]", res_pub.reason)

    def test_strict_blind_anonymization_and_score_validation_across_outputs(self) -> None:
        # 1) score 严格数值格式校验：允许合法有限十进制，拒绝科学计数法/NaN/Inf/超限/超高精度侧信道/非法文本
        self.assertEqual(runner.validate_score_value("0.625"), "0.625")
        self.assertEqual(runner.validate_score_value("2.5000"), "2.5")
        self.assertEqual(runner.validate_score_value("0"), "0")
        for bad_score in ("NaN", "inf", "-1.5", "1e308", "999999999", "0.1234567890123", "0.5;id", "abc"):
            self.assertIsNone(runner.validate_score_value(bad_score), f"must reject score={bad_score!r}")

        # 2) parse_log_metrics 拒绝非法 score
        with tempfile.TemporaryDirectory(prefix="hidden_vis_score_") as tmp:
            lp = Path(tmp) / "sim.log"
            lp.write_text("SCORE: 1e308\nRESULT: PASS\n", encoding="utf-8")
            doc = {
                "check": {"mode": "uart_regex", "pass_regex": r"RESULT:\s*PASS"},
                "metrics": {"score_regex": r"SCORE:\s*(\S+)"},
            }
            st, _, _, _, sc = runner.parse_log_metrics(doc, lp)
            self.assertEqual(st, runner.ST_PASS)
            self.assertIsNone(sc)

            # 3) write_outputs 默认裁剪全部隐藏逐题行，仅保留四赛道聚合汇总；显式 include_hidden_rows=True 才输出剥离指纹后的匿名行
            core_cfg = runner.load_core_config("picorv32")
            raw_results = [
                runner.TestResult(name="m_edge", suite="custom", rel_dir="bench/custom/m_edge", status=runner.ST_PASS, cycles=500, instret=100, cpi=5.0, visibility="public"),
                runner.TestResult(name="secret_bench_alpha", suite="bench", rel_dir="<hidden>/secret_bench_alpha", status=runner.ST_PASS, cycles=12000, instret=3000, cpi=4.0, time_100mhz_us=120.0, text_bytes=4096, score="1.234", visibility="hidden", perf_track="compute"),
                runner.TestResult(name="secret_bench_beta", suite="bench", rel_dir="<hidden>/secret_bench_beta", status=runner.ST_FAIL_WRONG, reason="RAW_EXP=0xdead", visibility="hidden", perf_track="memory"),
            ]
            j_path = Path(tmp) / "results.json"
            c_path = Path(tmp) / "summary.csv"
            m_path = Path(tmp) / "summary.md"
            runner.write_outputs(raw_results, core_cfg, 1.0, j_path, c_path, m_path)

            all_out = "\n".join([
                j_path.read_text(encoding="utf-8"),
                c_path.read_text(encoding="utf-8"),
                m_path.read_text(encoding="utf-8"),
            ])
            j_doc = json.loads(j_path.read_text(encoding="utf-8"))
            self.assertTrue(j_doc["hidden_rows_omitted"])
            self.assertEqual([r["name"] for r in j_doc["results"]], ["m_edge"])
            self.assertEqual(j_doc["counts"]["PASS"], 2)
            self.assertEqual(j_doc["counts"]["FAIL_WRONG_RESULT"], 1)
            self.assertEqual(j_doc["hidden_perf_summary"]["tracks"]["compute"]["pass"], 1)
            self.assertEqual(j_doc["hidden_perf_summary"]["tracks"]["memory"]["fail"], 1)
            for secret in ("secret_bench_alpha", "secret_bench_beta", "hidden_perf_01", "1.234", "RAW_EXP", "4096", "12000"):
                self.assertNotIn(secret, all_out)

            # 单核 report.py 也零泄漏且总题数准确
            payload_s = report.build_report_payload("single", j_doc, j_path, None)
            self.assertEqual(payload_s["total_programs"], 3)
            self.assertEqual(len(payload_s["rows"]), 1)
            html_s = report.render_html(payload_s)
            self.assertNotIn("secret_bench_alpha", html_s)
            self.assertNotIn("secret_bench_beta", html_s)

            # 维护者调试模式 include_hidden_rows=True：匿名化且剥离全部单题指纹字段
            j_dbg = Path(tmp) / "results_dbg.json"
            runner.write_outputs(raw_results, core_cfg, 1.0, j_dbg, None, None, include_hidden_rows=True)
            dbg_doc = json.loads(j_dbg.read_text(encoding="utf-8"))
            hid_rows = [r for r in dbg_doc["results"] if r["visibility"] == "hidden"]
            self.assertEqual(len(hid_rows), 2)
            for hr in hid_rows:
                self.assertRegex(hr["name"], r"^hidden_perf_(?:\d{2,}|[0-9a-f]{8})$")
                for fp in ("instret", "cpi", "time_100mhz_us", "text_bytes", "data_bytes", "bss_bytes", "score", "bus_wait_cycles", "stall_cycles", "flush_events"):
                    self.assertIsNone(hr[fp], f"hidden row must strip fingerprint field {fp}")

    def test_hidden_four_track_aggregation_and_disqualified_isolation(self) -> None:
        cfg_base = runner.load_core_config("picorv32")
        cfg_good = _make_ref_core_cfg("good_core")
        cfg_broken = _make_ref_core_cfg("broken_core")

        # 构造 1 项公开功能 + 四赛道隐藏性能集（使用合成抽象题名，不含真实隐藏题名）
        compute_list = [f"bench_c{i:02d}" for i in range(1, 13)]
        control_list = [f"bench_k{i:02d}" for i in range(1, 10)]
        memory_list = [f"bench_m{i:02d}" for i in range(1, 6)]

        def _make_suite(
            cm_cyc: int,
            cm_score: str,
            comp_cyc: int,
            ctrl_cyc: int,
            mem_cyc: int,
            *,
            fail_all_but_first_compute: bool = False,
        ) -> list[runner.TestResult]:
            out = [
                runner.TestResult(
                    name="rv32ui_add",
                    suite="isa",
                    rel_dir="bench/riscv_tests/rv32ui_add",
                    status=runner.ST_PASS,
                    cycles=200,
                    instret=100,
                    cpi=2.0,
                    visibility="public",
                ),
                runner.TestResult(
                    name="coremark_o2",
                    suite="bench",
                    rel_dir="<hidden>/coremark_o2",
                    status=runner.ST_FAIL_WRONG if fail_all_but_first_compute else runner.ST_PASS,
                    cycles=None if fail_all_but_first_compute else cm_cyc,
                    text_bytes=10000,
                    score=None if fail_all_but_first_compute else cm_score,
                    visibility="hidden",
                    perf_track="composite",
                ),
            ]
            for idx, cname in enumerate(compute_list):
                ok = (not fail_all_but_first_compute) or (idx == 0)
                out.append(
                    runner.TestResult(
                        name=cname,
                        suite="bench",
                        rel_dir=f"<hidden>/{cname}",
                        status=runner.ST_PASS if ok else runner.ST_FAIL_WRONG,
                        cycles=comp_cyc if ok else None,
                        text_bytes=4000,
                        visibility="hidden",
                        perf_track="compute",
                    )
                )
            for kname in control_list:
                out.append(
                    runner.TestResult(
                        name=kname,
                        suite="bench",
                        rel_dir=f"<hidden>/{kname}",
                        status=runner.ST_FAIL_WRONG if fail_all_but_first_compute else runner.ST_PASS,
                        cycles=None if fail_all_but_first_compute else ctrl_cyc,
                        text_bytes=3000,
                        visibility="hidden",
                        perf_track="control",
                    )
                )
            for mname in memory_list:
                out.append(
                    runner.TestResult(
                        name=mname,
                        suite="bench",
                        rel_dir=f"<hidden>/{mname}",
                        status=runner.ST_FAIL_WRONG if fail_all_but_first_compute else runner.ST_PASS,
                        cycles=None if fail_all_but_first_compute else mem_cyc,
                        text_bytes=5000,
                        visibility="hidden",
                        perf_track="memory",
                    )
                )
            return out

        res_base = _make_suite(10000, "1.000", 2000, 2000, 4000)
        # good_core: compute 2.0x (200分), control 1.25x (125分), memory 4.0x (400分), composite 1.0x (100分)
        res_good = _make_suite(10000, "2.500", 1000, 1600, 1000)
        # broken_core: 仅过 1 题 compute (500 cycles, 4x faster)，其余 26 项全挂 -> DISQUALIFIED
        res_broken = _make_suite(10000, "9.999", 500, 2000, 4000, fail_all_but_first_compute=True)

        md, cmp_json = runner.build_comparison_report(
            [cfg_base, cfg_good, cfg_broken], [res_base, res_good, res_broken]
        )
        lb_map = {e["core"]: e for e in cmp_json["leaderboard"]}

        # 1) 默认对外产物仅含公开行（0 条隐藏逐题明细），严禁暴露任何隐藏题名与单题周期
        self.assertTrue(cmp_json["hidden_rows_omitted"])
        self.assertEqual([r["name"] for r in cmp_json["rows"]], ["rv32ui_add"])
        dumped_rows = json.dumps(cmp_json["rows"], ensure_ascii=False)
        for real_n in ("coremark_o2", "bench_c01", "bench_k01", "bench_m01"):
            self.assertNotIn(real_n, dumped_rows)
            self.assertNotIn(real_n, md)

        # 2) 四赛道聚合分精确计算，移除 embench_perf_score，代码密度分不归零，核级 coremark_o2 正常保留
        self.assertNotIn("embench_perf_score", lb_map["good_core"])
        self.assertAlmostEqual(lb_map["good_core"]["perf_track_scores"]["compute"], 200.0, places=1)
        self.assertAlmostEqual(lb_map["good_core"]["perf_track_scores"]["control"], 125.0, places=1)
        self.assertAlmostEqual(lb_map["good_core"]["perf_track_scores"]["memory"], 400.0, places=1)
        self.assertAlmostEqual(lb_map["good_core"]["perf_track_scores"]["composite"], 100.0, places=1)
        self.assertEqual(lb_map["good_core"]["code_density_score"], 100.0)
        self.assertAlmostEqual(lb_map["picorv32"]["coremark_o2"], 1.0, places=3)
        self.assertAlmostEqual(lb_map["good_core"]["coremark_o2"], 2.5, places=3)
        self.assertIsNone(lb_map["broken_core"]["coremark_o2"])

        # 3) DISQUALIFIED 故障核绝不坍缩正常核的 27 题共同性能交集；整赛道零通过时两级几何总分归零防刷分
        self.assertEqual(lb_map["good_core"]["perf_common_count"], 27)
        self.assertEqual(lb_map["picorv32"]["perf_common_count"], 27)
        self.assertEqual(lb_map["broken_core"]["certification"], runner.CERT_DISQUALIFIED)
        self.assertEqual(lb_map["broken_core"]["perf_score"], 0.0)
        self.assertEqual(lb_map["broken_core"]["overall_perf_score"], 0.0)
        self.assertAlmostEqual(lb_map["broken_core"]["perf_track_scores"]["compute"], round(400.0 / 12.0, 1), places=1)
        self.assertEqual(lb_map["broken_core"]["perf_track_scores"]["control"], 0.0)
        self.assertEqual(lb_map["broken_core"]["perf_track_scores"]["memory"], 0.0)
        self.assertEqual(lb_map["broken_core"]["perf_track_scores"]["composite"], 0.0)

        # 4) PR Scorecard 正确渲染正交赛道汇总表且无隐藏单题明细
        sc_md = format_pr_scorecard.render_scorecard(cmp_json, "good_core")
        self.assertIn("正交三赛道与端到端参考组聚合得分", sc_md)
        self.assertIn("计算赛道 (`compute`)", sc_md)
        self.assertIn("控制流赛道 (`control`)", sc_md)
        self.assertIn("访存赛道 (`memory`)", sc_md)
        self.assertIn("综合赛道 (`composite`", sc_md)
        self.assertNotIn("PR 初审评测成绩单", sc_md)
        self.assertNotIn("hidden_perf_", sc_md)

    def test_salted_hidden_alias_stable_and_insertion_invariant(self) -> None:
        base_items = [
            ("bench_a", "bench", runner.VIS_HIDDEN),
            ("bench_b", "bench", runner.VIS_HIDDEN),
            ("bench_c", "bench", runner.VIS_HIDDEN),
        ]
        m1 = runner.build_hidden_alias_map(base_items, salt="salt-alpha")
        m2 = runner.build_hidden_alias_map(base_items, salt="salt-alpha")
        m_other = runner.build_hidden_alias_map(base_items, salt="salt-beta")
        self.assertEqual(m1, m2)
        self.assertNotEqual(m1, m_other)
        for alias in m1.values():
            self.assertRegex(alias, r"^hidden_perf_[0-9a-f]{8}$")

        # 增删题目后已有题目的加盐代号绝不顺移
        expanded = [("bench_0_new", "bench", runner.VIS_HIDDEN)] + base_items
        m_exp = runner.build_hidden_alias_map(expanded, salt="salt-alpha")
        for k in ("bench_a", "bench_b", "bench_c"):
            self.assertEqual(m_exp[k], m1[k])

    def test_hidden_run_one_disables_csr_instret_and_discards_reported_instret(self) -> None:
        from unittest import mock

        core_cfg = runner.load_core_config("picorv32")
        with tempfile.TemporaryDirectory(prefix="hidden_instret_ut_") as tmp:
            tmp_path = Path(tmp)
            test_dir = tmp_path / "priv_suite" / "bench_secret_1"
            test_dir.mkdir(parents=True)
            yaml_path = test_dir / "test.yaml"
            yaml_path.write_text("schema_version: 1\n", encoding="utf-8")
            doc = {
                "schema_version": 1,
                "name": "bench_secret_1",
                "suite": "bench",
                "visibility": runner.VIS_HIDDEN,
                "perf_track": "compute",
                "description": "hidden instret closure test",
                "isa": {"march": "rv32i", "mabi": "ilp32", "requires": ["I"]},
                "build": {"opt": "O2"},
                "run": {"max_cycles": 50000},
                "check": {"mode": "uart_regex", "pass_regex": r"RESULT:\s*PASS"},
                "metrics": {
                    "cycles_regex": r"CYCLES:\s*0x([0-9a-fA-F]+)",
                    "instret_regex": r"INSTRET:\s*0x([0-9a-fA-F]+)",
                },
            }
            out_root = tmp_path / "out"
            run_dir = out_root / "bench_secret_1" / "run"
            run_dir.mkdir(parents=True)
            (run_dir / core_cfg.log_file).write_text(
                "CYCLES: 0x00000640\nINSTRET: 0xDEADBEEF\nRESULT: PASS\n",
                encoding="utf-8",
            )
            (run_dir / "sim_stdout.txt").write_text(
                "Executed cycles: 2200\nHost timer reads: count=2 span=1600 samples=200,1800\n",
                encoding="utf-8",
            )
            # 1) no_run 模式下即使串口打印了伪造 INSTRET，隐藏题也必须丢弃
            res_h = runner.run_one(yaml_path, doc, core_cfg, out_root, 30.0, no_run=True, ibex_trace=False)
            self.assertEqual(res_h.status, runner.ST_PASS)
            self.assertEqual(res_h.perf_track, "compute")
            self.assertIsNone(res_h.instret)
            self.assertIsNone(res_h.cpi)

            # 2) 公开题对照：照常保留 instret 与 cpi
            pub_doc = dict(doc, visibility=runner.VIS_PUBLIC)
            res_p = runner.run_one(yaml_path, pub_doc, core_cfg, out_root, 30.0, no_run=True, ibex_trace=False)
            self.assertEqual(res_p.status, runner.ST_PASS)
            self.assertEqual(res_p.instret, 0xDEADBEEF)
            self.assertIsNotNone(res_p.cpi)

            # 3) 真实编译路径下隐藏题自动注入 -DBENCH_NO_CSR
            captured_envs: list[dict[str, str]] = []

            def fake_subproc(cmd, **kwargs):
                captured_envs.append(dict(kwargs.get("env") or {}))
                return subprocess.CompletedProcess(cmd, 0, "", "")

            with mock.patch.object(runner.os, "name", "posix"), mock.patch.object(
                runner.subprocess, "run", side_effect=fake_subproc
            ):
                runner.run_one(yaml_path, doc, core_cfg, out_root, 30.0, no_run=False, ibex_trace=False)
            self.assertTrue(captured_envs)
            self.assertIn("-DBENCH_NO_CSR", captured_envs[0].get("EXTRA_CFLAGS", ""))

    def test_print_terminal_comparison_omits_hidden_rows_by_default(self) -> None:
        import io
        from contextlib import redirect_stdout

        cfg_a = runner.load_core_config("picorv32")
        cfg_b = _make_ref_core_cfg("ref_core")
        res_a = [
            runner.TestResult(name="m_edge", suite="custom", rel_dir="bench/custom/m_edge", status=runner.ST_PASS, cycles=500, instret=100, cpi=5.0, visibility="public"),
            runner.TestResult(name="secret_bench_z", suite="bench", rel_dir="<hidden>/secret_bench_z", status=runner.ST_PASS, cycles=123456, visibility="hidden", perf_track="compute"),
        ]
        res_b = [
            runner.TestResult(name="m_edge", suite="custom", rel_dir="bench/custom/m_edge", status=runner.ST_PASS, cycles=250, instret=100, cpi=2.5, visibility="public"),
            runner.TestResult(name="secret_bench_z", suite="bench", rel_dir="<hidden>/secret_bench_z", status=runner.ST_PASS, cycles=61728, visibility="hidden", perf_track="compute"),
        ]
        _, cmp_json = runner.build_comparison_report([cfg_a, cfg_b], [res_a, res_b])
        buf = io.StringIO()
        with redirect_stdout(buf):
            runner.print_terminal_comparison([cfg_a, cfg_b], [res_a, res_b], cmp_json=cmp_json)
        out = buf.getvalue()
        self.assertIn("m_edge", out)
        self.assertNotIn("secret_bench_z", out)
        self.assertNotIn("123456", out)
        self.assertNotIn("hidden_perf_", out)

    def test_ci_workflow_and_sensitive_blocklist_guards(self) -> None:
        import check_sensitive_files

        ci_text = (REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        self.assertNotIn("--include-hidden-rows", ci_text)
        self.assertIn("Invalid suite_file input", ci_text)

        bl = check_sensitive_files.load_name_blocklist(env_value="secret_kernel_x, other_bench\n# comment\n")
        self.assertEqual(bl, ["secret_kernel_x", "other_bench"])
        with tempfile.TemporaryDirectory(prefix="bl_guard_ut_") as td:
            root = Path(td)
            f_bad = root / "leak.py"
            f_bad.write_text('TESTS = ["secret-kernel-x"]\n', encoding="utf-8")
            f_ok = root / "clean.py"
            f_ok.write_text('TESTS = ["bench_a"]\n', encoding="utf-8")
            self.assertEqual(len(check_sensitive_files.check_file_name_blocklist(f_bad, root, bl)), 1)
            self.assertEqual(check_sensitive_files.check_file_name_blocklist(f_ok, root, bl), [])

    def test_rerun_failed_validates_core_yaml_boundary_and_maps_hidden_alias(self) -> None:
        from unittest import mock

        with tempfile.TemporaryDirectory(prefix="rerun_hid_ut_") as td:
            td_p = Path(td)
            # 1) 越界 core_yaml 必须被 --rerun-failed 直接拦截
            evil_json = td_p / "evil_results.json"
            evil_json.write_text(
                json.dumps({
                    "core": "picorv32",
                    "core_yaml": "../outside_evil.yaml",
                    "results": [
                        {"name": "m_edge", "suite": "custom", "rel_dir": "bench/custom/m_edge", "status": "FAIL_WRONG_RESULT", "visibility": "public"},
                    ],
                }),
                encoding="utf-8",
            )
            rc_evil = runner.main(["--rerun-failed", str(evil_json), "--no-html"])
            self.assertEqual(rc_evil, 1)

            # 2) 含 hidden_perf_01 失败的 results.json + --extra-bench-dir 反向映射重跑并原地覆盖合并
            priv_dir = td_p / "priv_bench"
            for tname in ("alpha_perf", "beta_perf"):
                d = priv_dir / tname
                d.mkdir(parents=True)
                (d / "test.yaml").write_text(
                    f"schema_version: 1\nname: {tname}\nsuite: bench\nvisibility: hidden\n"
                    "description: hidden perf\nisa:\n  march: rv32i\n  mabi: ilp32\n  requires: [I]\n"
                    "build:\n  opt: O2\nrun:\n  max_cycles: 50000\n"
                    "check:\n  mode: uart_regex\n  pass_regex: '^RESULT: PASS$'\n",
                    encoding="utf-8",
                )

            res_json = td_p / "results.json"
            res_json.write_text(
                json.dumps({
                    "core": "picorv32",
                    "core_yaml": "cores/picorv32/core.yaml",
                    "results": [
                        {
                            "name": "hidden_perf_01",
                            "suite": "bench",
                            "rel_dir": "<hidden>/hidden_perf_01",
                            "status": "FAIL_WRONG_RESULT",
                            "reason": "hidden test failed (details redacted)",
                            "visibility": "hidden",
                        },
                        {
                            "name": "hidden_perf_02",
                            "suite": "bench",
                            "rel_dir": "<hidden>/hidden_perf_02",
                            "status": "PASS",
                            "cycles": 1000,
                            "visibility": "hidden",
                        },
                    ],
                }),
                encoding="utf-8",
            )

            seen_task_names: list[str] = []

            def fake_run_single(core_cfg, tasks, schema_errs, *args, **kwargs):
                seen_task_names.extend(doc["name"] for _, doc in tasks)
                return (
                    [
                        runner.TestResult(
                            name=doc["name"],
                            suite=doc["suite"],
                            rel_dir=f"<hidden>/{doc['name']}",
                            status=runner.ST_PASS,
                            cycles=900,
                            visibility="hidden",
                        )
                        for _, doc in tasks
                    ],
                    0.5,
                    None,
                )

            with mock.patch.object(runner, "run_single_core", side_effect=fake_run_single):
                rc_ok = runner.main([
                    "--rerun-failed",
                    str(res_json),
                    "--extra-bench-dir",
                    str(priv_dir),
                    "--out-root",
                    str(td_p / "out"),
                    "--include-hidden-rows",
                    "--no-html",
                    "--no-history",
                ])
            self.assertEqual(rc_ok, 0)
            self.assertEqual(seen_task_names, ["alpha_perf"])
            merged_doc = json.loads(res_json.read_text(encoding="utf-8"))
            self.assertEqual(len(merged_doc["results"]), 2)
            by_name = {r["name"]: r for r in merged_doc["results"]}
            self.assertEqual(by_name["hidden_perf_01"]["status"], "PASS")
            self.assertEqual(by_name["hidden_perf_01"]["cycles"], 900)
            self.assertNotIn("alpha_perf", res_json.read_text(encoding="utf-8"))

            # 3) 默认省略隐藏行模式下，--rerun-failed 根据 hidden_perf_summary.failed_tracks 自动重跑失败赛道
            for tname, trk in (("alpha_perf", "compute"), ("beta_perf", "memory")):
                (priv_dir / tname / "test.yaml").write_text(
                    f"schema_version: 1\nname: {tname}\nsuite: bench\nvisibility: hidden\nperf_track: {trk}\n"
                    "description: hidden perf\nisa:\n  march: rv32i\n  mabi: ilp32\n  requires: [I]\n"
                    "build:\n  opt: O2\nrun:\n  max_cycles: 50000\n"
                    "check:\n  mode: uart_regex\n  pass_regex: '^RESULT: PASS$'\n",
                    encoding="utf-8",
                )
            omitted_json = td_p / "results_omitted.json"
            omitted_json.write_text(
                json.dumps({
                    "core": "picorv32",
                    "core_yaml": "cores/picorv32/core.yaml",
                    "hidden_rows_omitted": True,
                    "hidden_perf_summary": {
                        "has_hidden": True,
                        "total": 2,
                        "pass": 1,
                        "fail": 1,
                        "skip": 0,
                        "gated": 0,
                        "tracks": {"compute": {"total": 1, "pass": 0, "fail": 1, "skip": 0, "gated": 0}},
                        "failed_tracks": ["compute"],
                    },
                    "results": [],
                }),
                encoding="utf-8",
            )
            seen_track_rerun: list[str] = []

            def fake_run_track(core_cfg, tasks, schema_errs, *args, **kwargs):
                seen_track_rerun.extend(doc["name"] for _, doc in tasks)
                return (
                    [
                        runner.TestResult(
                            name=doc["name"],
                            suite=doc["suite"],
                            rel_dir=f"<hidden>/{doc['name']}",
                            status=runner.ST_PASS,
                            cycles=850,
                            visibility="hidden",
                            perf_track=doc.get("perf_track"),
                        )
                        for _, doc in tasks
                    ],
                    0.3,
                    None,
                )

            with mock.patch.object(runner, "run_single_core", side_effect=fake_run_track):
                rc_trk = runner.main([
                    "--rerun-failed",
                    str(omitted_json),
                    "--extra-bench-dir",
                    str(priv_dir),
                    "--out-root",
                    str(td_p / "out2"),
                    "--no-html",
                    "--no-history",
                ])
            self.assertEqual(rc_trk, 0)
            self.assertEqual(seen_track_rerun, ["alpha_perf"])
            omitted_merged = json.loads(omitted_json.read_text(encoding="utf-8"))
            self.assertEqual(omitted_merged["results"], [])
            self.assertEqual(omitted_merged["counts"]["PASS"], 1)

    def test_hidden_func_split_gate_redaction_and_disqualification(self) -> None:
        """L1.5 隐藏功能门禁须与隐藏性能汇总严格拆分，公开全绿但隐藏功能失败必判 DISQUALIFIED 且零泄密。"""
        cfg_a = _make_ref_core_cfg("picorv32")
        cfg_b = _make_ref_core_cfg("ibex_yq")

        res_a = [
            runner.TestResult(name="pub_add", suite="isa", rel_dir="bench/riscv_tests/rv32ui_add", status=runner.ST_PASS, cycles=100, visibility="public"),
            runner.TestResult(name="secret_func_fwd", suite="custom", rel_dir="<hidden>/secret_func_fwd", status=runner.ST_PASS, cycles=300, visibility="hidden"),
            runner.TestResult(name="secret_func_isa", suite="custom", rel_dir="<hidden>/secret_func_isa", status=runner.ST_PASS, cycles=250, visibility="hidden"),
            runner.TestResult(name="secret_perf_c", suite="bench", rel_dir="<hidden>/secret_perf_c", status=runner.ST_PASS, cycles=4000, visibility="hidden", perf_track="compute"),
            runner.TestResult(name="secret_perf_k", suite="bench", rel_dir="<hidden>/secret_perf_k", status=runner.ST_PASS, cycles=4000, visibility="hidden", perf_track="control"),
            runner.TestResult(name="secret_perf_m", suite="bench", rel_dir="<hidden>/secret_perf_m", status=runner.ST_PASS, cycles=4000, visibility="hidden", perf_track="memory"),
        ]
        # 核 B 公开 L1 与隐藏性能全绿，但隐藏功能测试失败 1 项 -> 必须 DISQUALIFIED 且零泄密
        res_b = [
            runner.TestResult(name="pub_add", suite="isa", rel_dir="bench/riscv_tests/rv32ui_add", status=runner.ST_PASS, cycles=90, visibility="public"),
            runner.TestResult(name="secret_func_fwd", suite="custom", rel_dir="<hidden>/secret_func_fwd", status=runner.ST_FAIL_WRONG, reason="SIG_MISMATCH word[3] exp=deadbeef", visibility="hidden"),
            runner.TestResult(name="secret_func_isa", suite="custom", rel_dir="<hidden>/secret_func_isa", status=runner.ST_PASS, cycles=200, visibility="hidden"),
            runner.TestResult(name="secret_perf_c", suite="bench", rel_dir="<hidden>/secret_perf_c", status=runner.ST_PASS, cycles=2000, visibility="hidden", perf_track="compute"),
            runner.TestResult(name="secret_perf_k", suite="bench", rel_dir="<hidden>/secret_perf_k", status=runner.ST_PASS, cycles=2000, visibility="hidden", perf_track="control"),
            runner.TestResult(name="secret_perf_m", suite="bench", rel_dir="<hidden>/secret_perf_m", status=runner.ST_PASS, cycles=2000, visibility="hidden", perf_track="memory"),
        ]

        # 1) hidden_perf_summary 严格拆分 hidden_func 与 hidden_perf，禁止把 hidden_func 计入性能总题数
        hs_b = runner.compute_hidden_perf_summary(res_b)
        self.assertTrue(hs_b["has_hidden"])
        self.assertEqual(hs_b["total"], 3)
        self.assertEqual(hs_b["pass"], 3)
        self.assertEqual(hs_b["fail"], 0)
        self.assertEqual(hs_b["hidden_perf"]["total"], 3)
        self.assertEqual(hs_b["hidden_perf"]["pass"], 3)
        self.assertTrue(hs_b["hidden_func"]["has_hidden_func"])
        self.assertEqual(hs_b["hidden_func"]["total"], 2)
        self.assertEqual(hs_b["hidden_func"]["pass"], 1)
        self.assertEqual(hs_b["hidden_func"]["fail"], 1)
        self.assertEqual(hs_b["hidden_func"]["compat_pass_rate_pct"], 50.0)

        # 2) evaluate_certification 拆分公开/隐藏功能统计且对失败隐藏功能仅报 hidden_func (1)
        cert_b = runner.evaluate_certification(res_b)
        self.assertEqual(cert_b["status"], runner.CERT_DISQUALIFIED)
        self.assertFalse(cert_b["eligible_for_rank"])
        self.assertEqual(cert_b["public_func_total"], 1)
        self.assertEqual(cert_b["public_func_pass"], 1)
        self.assertEqual(cert_b["hidden_func_total"], 2)
        self.assertEqual(cert_b["hidden_func_pass"], 1)
        self.assertEqual(cert_b["hidden_func_fail"], 1)
        self.assertEqual(cert_b["failed_func_tests"], ["hidden_func (1)"])

        # 3) --gate-func 拦截隐藏功能失败时，stdout 与 SKIP_GATED 原因绝不泄露真实隐藏题名
        fake_tasks = [
            (Path("bench/custom/pub_add/test.yaml"), {"name": "pub_add", "suite": "isa", "visibility": "public"}),
            (Path("priv/secret_func_fwd/test.yaml"), {"name": "secret_func_fwd", "suite": "custom", "visibility": "hidden"}),
            (Path("priv/secret_perf_c/test.yaml"), {"name": "secret_perf_c", "suite": "bench", "visibility": "hidden", "perf_track": "compute"}),
        ]

        def _fake_batch(_cfg, batch, *_a, **_kw):
            out = []
            for _yp, doc in batch:
                st = runner.ST_FAIL_WRONG if doc["name"] == "secret_func_fwd" else runner.ST_PASS
                out.append(runner.TestResult(
                    name=doc["name"],
                    suite=doc["suite"],
                    rel_dir=f"<hidden>/{doc['name']}" if doc["visibility"] == "hidden" else "bench/pub_add",
                    status=st,
                    reason="SIG_MISMATCH" if st != runner.ST_PASS else "",
                    cycles=100 if st == runner.ST_PASS else None,
                    visibility=doc["visibility"],
                    perf_track=doc.get("perf_track"),
                ))
            return out

        buf = io.StringIO()
        with mock.patch.object(runner, "_run_task_batch", side_effect=_fake_batch), redirect_stdout(buf):
            g_res, _wall, g_info = runner.run_single_core(
                cfg_b, fake_tasks, [], Path("/tmp/dummy_gate"), 1, 10.0, False, False, gate_func=True
            )
        gate_stdout = buf.getvalue()
        self.assertNotIn("secret_func_fwd", gate_stdout)
        self.assertIn("hidden_func (1)", gate_stdout)
        self.assertTrue(g_info["blocked"])
        gated_rows = [r for r in g_res if r.status == runner.ST_SKIP_GATED]
        self.assertEqual(len(gated_rows), 1)
        self.assertNotIn("secret_func_fwd", gated_rows[0].reason)
        self.assertIn("hidden_func (1)", gated_rows[0].reason)

        # 4) 对比报告、HTML 与 PR 成绩单正确呈现 hidden_func 门禁汇总且零泄密
        md, cmp_doc = runner.build_comparison_report([cfg_a, cfg_b], [res_a, res_b])
        lb_map = {e["core"]: e for e in cmp_doc["leaderboard"]}
        self.assertEqual(lb_map["picorv32"]["certification"], runner.CERT_CERTIFIED)
        self.assertEqual(lb_map["picorv32"]["hidden_func_pass_count"], 2)
        self.assertEqual(lb_map["picorv32"]["hidden_func_total_count"], 2)
        self.assertEqual(lb_map["ibex_yq"]["certification"], runner.CERT_DISQUALIFIED)
        self.assertIsNone(lb_map["ibex_yq"]["rank"])
        self.assertEqual(lb_map["ibex_yq"]["hidden_func_pass_count"], 1)
        self.assertEqual(lb_map["ibex_yq"]["hidden_func_fail_count"], 1)
        self.assertEqual(lb_map["ibex_yq"]["failed_func_tests"], ["hidden_func (1)"])

        payload = report.build_report_payload("compare", cmp_doc, Path("build/cmp.json"), None)
        html_cmp = report.render_html(payload)
        sc_md = format_pr_scorecard.render_scorecard(cmp_doc, "ibex_yq")
        self.assertIn("hidden_func", sc_md)
        self.assertIn("L1.5 隐藏功能门禁", sc_md)
        self.assertIn("L1.5 隐藏功能防过拟合门禁", html_cmp)
        for secret in ("secret_func_fwd", "secret_func_isa", "secret_perf_c", "deadbeef"):
            self.assertNotIn(secret, md)
            self.assertNotIn(secret, json.dumps(cmp_doc, ensure_ascii=False))
            self.assertNotIn(secret, html_cmp)
            self.assertNotIn(secret, sc_md)


if __name__ == "__main__":
    unittest.main()
