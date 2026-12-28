#!/usr/bin/env python3
"""敏感文件与构建产物防泄密扫描脚本 (check_sensitive_files.py)

用途：
  1. 本地提交前自检：python3 scripts/check_sensitive_files.py
  2. GitHub Actions CI 门禁：每次 Push/PR 自动拦截误提交的敏感工艺库(PDK/EDA)与大体积二进制产物

退出码：
  0 - 检查通过，无违规文件
  1 - 发现禁止提交的敏感后缀、敏感目录名或超限二进制文件
"""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
from pathlib import Path

# 【安全红线】严禁上传公网 GitHub 的敏感 EDA / 工艺库 / 密钥文件后缀
FORBIDDEN_EXTENSIONS = {
    ".lib", ".db", ".ldb", ".ccs",
    ".gds", ".gds2", ".gdsii", ".oas", ".oasis",
    ".lef", ".tlef", ".tf",
    ".spef", ".sdf", ".spi", ".sp", ".cdl", ".cir", ".netlist",
    ".def", ".ddc", ".mw", ".ndm", ".pdk", ".tech",
    ".drc", ".lvs", ".erc",
    ".key", ".pem",
}

# 禁止提交的编译与波形大文件后缀
FORBIDDEN_ARTIFACT_EXTENSIONS = {
    ".vcd", ".fst", ".ghw", ".fsdb", ".wlf", ".vvp",
    ".elf", ".bin", ".o", ".a", ".so",
}

# 禁止出现在路径中的敏感或非项目交付目录/文件关键字（不区分大小写）
FORBIDDEN_PATH_KEYWORDS = (
    "pdk", "foundry", "stdcell", "nda", "secret",
    "handoff", "handover",
    ".agents", ".agent", "_agents", ".claude", ".codex",
)

FORBIDDEN_EXACT_FILENAMES = {
    "agents.md", "claude.md", "gemini.md", "progress.md", "deliverable.md",
}

# 单个被跟踪文件的最大体积上限（默认 5 MB，防止大波形/归档污染仓库）
DEFAULT_MAX_FILE_BYTES = 5 * 1024 * 1024


def list_target_files(repo_root: Path, mode: str) -> list[Path]:
    """根据检查模式获取待扫描文件列表。"""
    if mode == "git":
        # 同时检查已跟踪文件与暂存区新增文件
        res = subprocess.run(
            ["git", "ls-files", "--cached", "--others", "--exclude-standard"],
            cwd=repo_root,
            capture_output=True,
            text=True,
            check=False,
        )
        if res.returncode == 0:
            return [repo_root / line for line in res.stdout.splitlines() if line.strip()]
    # 回退：遍历工作区（跳过 .git 目录）
    files: list[Path] = []
    for root, dirs, filenames in os.walk(repo_root):
        dirs[:] = [d for d in dirs if d != ".git"]
        for name in filenames:
            files.append(Path(root) / name)
    return files


def check_file(path: Path, repo_root: Path, max_bytes: int) -> list[str]:
    """检查单个文件是否触犯安全红线或大文件规则。"""
    rel = path.relative_to(repo_root)
    rel_posix = rel.as_posix()
    lower_parts = [p.lower() for p in rel.parts[:-1]]
    suffixes = [s.lower() for s in path.suffixes]
    reasons: list[str] = []

    # 1. 检查敏感 EDA/PDK 后缀（支持 .lib.gz 等双后缀）
    for suf in suffixes:
        if suf in FORBIDDEN_EXTENSIONS:
            reasons.append(f"命中敏感 EDA/PDK/密钥后缀 '{suf}'")
            break

    # 2. 检查误入仓库的编译/波形产物后缀
    if suffixes and suffixes[-1] in FORBIDDEN_ARTIFACT_EXTENSIONS:
        reasons.append(f"命中禁止提交的构建/波形产物后缀 '{suffixes[-1]}'")

    # 3. 检查路径或文件名中是否包含敏感/无关文档关键字
    lower_all_parts = [p.lower() for p in rel.parts]
    if path.name.lower() in FORBIDDEN_EXACT_FILENAMES:
        reasons.append(f"命中禁止入仓的本地规则或过程记录文件名 '{path.name}'")
    for kw in FORBIDDEN_PATH_KEYWORDS:
        if any(kw in part for part in lower_all_parts):
            reasons.append(f"路径包含禁止入仓的敏感或内部过程关键字 '{kw}'")
            break

    # 4. 检查单个文件大小上限
    if path.is_file():
        size = path.stat().st_size
        if size > max_bytes:
            mb = size / (1024 * 1024)
            limit_mb = max_bytes / (1024 * 1024)
            reasons.append(f"文件体积超限 ({mb:.2f} MB > {limit_mb:.1f} MB)")

    return [f"{rel_posix}: {r}" for r in reasons]


def load_name_blocklist(
    *,
    blocklist_file: Path | None = None,
    env_value: str | None = None,
) -> list[str]:
    """加载隐藏测试题名黑名单（通过 CI Secret 环境变量或外部文件动态注入，不入公开仓）。"""
    raw_lines: list[str] = []
    if blocklist_file is not None and blocklist_file.is_file():
        raw_lines.extend(blocklist_file.read_text(encoding="utf-8", errors="ignore").splitlines())
    raw_env = env_value if env_value is not None else os.environ.get("HIDDEN_BENCH_NAME_BLOCKLIST", "")
    if raw_env:
        raw_lines.extend(raw_env.splitlines())
    cleaned: list[str] = []
    seen: set[str] = set()
    for line in raw_lines:
        body = line.split("#", 1)[0].strip()
        if not body:
            continue
        for tok in re.split(r"[\s,;]+", body):
            tok = tok.strip()
            if len(tok) < 2:
                continue
            low = tok.lower()
            if low not in seen:
                seen.add(low)
                cleaned.append(low)
    return cleaned


def check_file_name_blocklist(
    path: Path,
    repo_root: Path,
    blocklist: list[str],
    *,
    max_text_bytes: int = 2 * 1024 * 1024,
) -> list[str]:
    """检查公开仓库文本文件是否包含受控黑名单中的隐藏测试题名。"""
    if not blocklist or not path.is_file() or path.is_symlink():
        return []
    try:
        if path.stat().st_size > max_text_bytes:
            return []
        raw = path.read_bytes()
    except OSError:
        return []
    if b"\x00" in raw[:4096]:
        return []
    text = raw.decode("utf-8", errors="ignore")
    rel_posix = path.relative_to(repo_root).as_posix()
    hits: list[str] = []
    for name in blocklist:
        variants = {name, name.replace("_", "-"), name.replace("-", "_")}
        pat = re.compile(
            r"(?<![A-Za-z0-9_])(?:" + "|".join(re.escape(v) for v in sorted(variants)) + r")(?![A-Za-z0-9_])",
            re.IGNORECASE,
        )
        if pat.search(text):
            hits.append(f"{rel_posix}: 命中受控隐藏测试题名黑名单 '{name}'")
    return hits


def main() -> int:
    parser = argparse.ArgumentParser(description="检查仓库是否存在敏感工艺库或违规大文件")
    parser.add_argument(
        "--mode",
        choices=("git", "all"),
        default="git",
        help="git: 仅扫描未忽略的跟踪/新增文件（默认，用于提交与 CI）；all: 扫描目录内所有文件",
    )
    parser.add_argument(
        "--max-mb",
        type=float,
        default=5.0,
        help="单文件体积上限 (MB)，默认 5.0",
    )
    parser.add_argument(
        "--name-blocklist-file",
        type=Path,
        default=None,
        help="可选：外部隐藏题名黑名单文件路径（一行一个；也可通过 HIDDEN_BENCH_NAME_BLOCKLIST 环境变量注入）",
    )
    args = parser.parse_args()

    repo_root = Path(__file__).resolve().parent.parent
    max_bytes = int(args.max_mb * 1024 * 1024)
    targets = list_target_files(repo_root, args.mode)
    blocklist = load_name_blocklist(blocklist_file=args.name_blocklist_file)

    violations: list[str] = []
    for f in targets:
        if f.exists():
            violations.extend(check_file(f, repo_root, max_bytes))
            if blocklist:
                violations.extend(check_file_name_blocklist(f, repo_root, blocklist))

    if violations:
        print("[FAIL] 发现违规文件，已拦截！请立即移出仓库或检查 .gitignore：")
        for v in violations:
            print(f"  - {v}")
        return 1

    extra = f"，黑名单守卫 ({len(blocklist)} 项) 通过" if blocklist else ""
    print(f"[PASS] 安全扫描通过：已检查 {len(targets)} 个文件，未发现敏感工艺库或违规产物{extra}。")
    return 0


if __name__ == "__main__":
    sys.exit(main())
