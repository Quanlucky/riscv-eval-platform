# RISC-V 处理器核接入与 PR 评测指南 (`core-onboarding.md`)

本文档说明如何将一款开源或自研 RISC-V 处理器核接入 `riscv-eval-platform`，并通过自动化硬件探针、统一总线契约与 GitHub Actions 评测门禁参与横向打榜。

---

## 一、提交边界与不可变源码溯源机制

为保持公开主仓库轻量、协议清晰并防止评测环境污染，平台采用 **外部上游锁定溯源模式（`open_upstream_pinned`）**：

1. **严禁将整份处理器 RTL 源码直接拷入本仓库**：被测核源码应托管于独立的公开 GitHub 仓库，并在 `cores/<core_name>/core.yaml` 的 `source.upstream` 与 `source.commit` 中**锁定 40 位完整 Git Commit SHA**（禁止填写分支名、浮动 Tag 或短哈希）。
2. **严禁提交编译产物与涉密工艺文件**：任何 `.elf`、`.bin`、`.vcd`、`build/` 目录以及商业 PDK/EDA 文件（`.lib`、`.db`、`.gds`、`.lef`、`.spef`、`.sdf`）均会被安全扫描门禁直接拦截。
3. **构建期确定性指纹与快照溯源**：云端 CI 拉取锁定的 40 位 Commit 源码后，自动计算整棵 RTL 源码树的确定性内容哈希 `rtl_tree_sha256`，并与适配器哈希、仿真器二进制哈希、测试集指纹绑定生成 `provenance.json` 随成绩单归档。

---

## 二、新核接入必备目录结构（平台受控纯声明式 AXI4 接入）

所有新提交参评核统一通过平台受保护的 **Full AXI4 / AXI4-Lite 通用构建与运行入口**（[`cores/common/build_axi4_sim.sh`](../cores/common/build_axi4_sim.sh) + [`flow/run_axi4_core.sh`](../flow/run_axi4_core.sh) + [`cores/common/axi4_template/`](../cores/common/axi4_template/README.md)）接入，**严禁参赛 PR 提交任何宿主机可执行 Shell 或 C/C++ 代码**（内置基线核 [`cores/picorv32/`](../cores/picorv32/) 保留传统范例兼容）：

```text
cores/<core_name>/
├── core.yaml               # 处理器声明文件（sim.run_script 固定填 flow/run_axi4_core.sh）
└── adapter/
    ├── <core>_soc.sv       # 顶层 RTL 桥接包装（对齐单口 m_axi_* 或双口 i_axi_* + d_axi_* 标准端口）
    └── rtl_files.f         # 纯声明式 RTL 清单（rtl:/adapter:/incdir:/define:，由平台 build_axi4_sim.sh 解析）
```

> **提交路径白名单与防作弊 TCB 约束**：裸机启动代码与标准 MMIO 运行时由平台受保护的 [`cores/common/sw/`](../cores/common/sw/) 统一提供并锁定编译；参赛 PR 仅允许新增或修改所属 `cores/<core_name>/`（仅含 `core.yaml`、可选 `README.md`、`adapter/rtl_files.f` 与 `.v/.vh/.sv/.svh` 硬件包装）及 [`THIRD_PARTY_NOTICES.md`](../THIRD_PARTY_NOTICES.md) 中的许可证声明，严禁提交自定义 `sw/` 目录、`flow/run_<core_name>.sh`、宿主机可执行脚本/C++ 代码，亦严禁在 RTL 中使用 `$c()`、`DPI-C`、`$system()`、`$fopen()` 等宿主机交互原语或修改 `platform/`、`cores/common/`、`bench/`、`scripts/`、`history/`、`.github/`。
>
> **上游 RTL 条件编译与构建兼容性说明**：`build_axi4_sim.sh` 对仓内 `adapter/` 包装始终执行严格文本扫描，对外部上游 RTL 则先按 `rtl_files.f` 中的 `incdir:`/`define:` 参数执行 `verilator -E` 预处理并审计实际生效源码（不会误报未引用头文件或未激活条件分支），最后再审计 Verilator 生成的 C++ 模型产物。若锁定版本的官方上游核仅在 `` `ifndef SYNTHESIS `` 分支内含仿真空桩（如 DPI-C `export` stub），无需修改上游源码，只需在 `rtl_files.f` 添加 `define:SYNTHESIS` 且不引入含 `$fopen` 的仿真 tracer 源文件即可；外部上游 RTL 中常见的 `/* verilator public */` 注释（因平台锁死 `sim_main` 不可访问内部符号）会被自动兼容，但 `$c()`、`DPI-C`、`$system()`、`$fopen()`、`$readmem[bh]`、`` `systemc_* `` 与 `` `verilator_config `` 仍一律拦截。

---

## 二之二、平台正式准入标准与适配边界

为保证横向对比的公平性与防作弊信任基（TCB）收敛，平台制定以下 5 条明确准入标准，超纲架构特性由参评核在 `adapter/` 中对齐，不由平台单独特化：

1. **指令集与位宽范围**：当前仅接受 **32 位 RISC-V（`RV32` / `ilp32`）** 核（暂不开放 `RV64`），最低须完整实现标准 `RV32I`（含 `fence`），所有声明扩展与特权级均须通过硬件 `isa_probe` 实测验真；若支持 `Zicsr` 但未实现 `Zicntr`，须在 `core.yaml` 显式填写 `metrics_support.instret_source: none`。
2. **源码交付形态**：受控构建仅接受静态可综合 `.v`/`.vh`/`.sv`/`.svh` 源码与声明式 `rtl_files.f`；**Chisel / SpinalHDL / VHDL / FuseSoC** 生成型开源核须由参赛者离线导出静态 Verilog/SV 并锁定仓库 Commit 提交（建议附生成脚本便于复现），且生效 RTL 中禁止使用 `$readmem[bh]` 初始化外部文件。
3. **统一 32-bit Full AXI4 总线标准（单/双口按原生架构二选一）**：
   - 允许按核原生架构自由选择 **单口统一总线（`m_axi_*`）** 或 **哈佛双口（`i_axi_*` + `d_axi_*`）**；
   - 数据位宽统一锁定 **32-bit**（保证片外存储延迟下的外部带宽上限公平），底座支持 `FIXED`/`INCR`/`WRAP` 突发、读写并发、AW/W 乱序解耦，默认单笔在途（Outstanding = 1），不含总线级 `EXOKAY`/外部 AMO；
   - 原生 OBI / Wishbone / AHB-Lite / TileLink / 64-bit 核由参赛者在 `adapter/<core>_soc.sv` 中完成零组合环路桥接与位宽转换，并严守 AXI4 `A3.2.1`（反压不撤 `VALID`）与 `A3.4.1`（不跨 4KB 边界、合法 `WRAP` 拍数）。
4. **带 Cache 核复位使能要求**：平台公共 `crt0.S` 保持 100% 架构中立、不写入厂商私有 CSR，参评带 Cache 核在复位释放后须处于**默认可工作使能状态**。
5. **沙箱构建与仿真配额**：核须在平台 Docker 断网沙箱与 Verilator 5.020+ 下通过编译（`build-sim` 默认分配 `4 GB` 内存与 `make -j 2` 防大核 OOM）并在单测 `cycle_scale`（`<=64`）与墙钟超时限额内完成。

`cores/<core_name>/adapter/rtl_files.f` 声明式示例：

```text
# 引入上游 RTL 目录（相对上游仓库根）与适配器顶层包装（相对 adapter/）
incdir:rtl:rtl/include
define:ENABLE_MUL=1
rtl:rtl/my_core_pkg.sv
rtl:rtl/my_core_top.sv
adapter:my_core_soc.sv
```

---

## 三、平台统一公平底座契约（所有参评核必须对齐）

为确保多核横向打榜具备**同内存布局、同编译器优化、同计时基准**，所有接入核必须严格遵循以下 6 项内存地址映射（调度器与主机仿真底座在运行时执行双向核验）：

| 外设 / 区域 | 地址 / 大小 | 行为规范 |
| :--- | :--- | :--- |
| **统一 SRAM 起始 (`ram_base`)** | `0x0010_0000` | 1 MB 读写内存，加载裸机 `.bin` 镜像 |
| **统一 SRAM 大小 (`ram_size`)** | `0x0010_0000` (1 MB) | 容纳 `.text`、`.rodata`、`.data`、`.bss` 与栈空间 |
| **程序复位入口 (`entry`)** | `0x0010_0080` | 复位释放后首条指令 PC（`0x0010_0000`~`0x0010_007F` 预留给异常入口） |
| **虚拟串口 (`uart_out`)** | `0xF002_0000` | 高位非缓存外设区，写低 8 位字符直接追加输出至串口日志 |
| **仿真停机 (`halt_addr`)** | `0xF002_0008` | 写最低位为 `1` 的非零值触发正常停机并返回退出码 `0` |
| **硬件计时器 (`timer_base`)** | `0xF003_0000` | `0xF003_0000`=`MTIME` 低 32 位、`0xF003_0004`=`MTIMEH` 高 32 位（由平台 C++ 底座每拍自增，**全平台唯一权威周期计时源**，主机底座自动交叉校验上报周期防篡改） |

> **带 Cache 处理器核（I-Cache / Write-Through / Write-Back D-Cache）PMA 与总线接入契约**：
> 1. **MMIO 高位段天然非缓存**：平台将全部 MMIO 置于 **`0xF002_0000`**（UART/HALT/结果镜像 `0xF002_0010`/`0xF002_0014`）与 **`0xF003_0000`**（`TIMER_MTIME`），同时满足 `addr[31]==1` 与 `addr[31:28]==4'hF`（且避开 `< 0xFFE0_0000`），与低址可缓存 SRAM（`0x0010_0000~0x001F_FFFF`，`addr[31:28]==4'h0`）彻底分离——VexRiscv（`_.msb`）、NEORV32（`UC_BEGIN=4'hF`）、VeeR（Region 15）及任意粗粒度 PMA 带 Cache 核均可**开箱即用**，严禁让 `0xF002_0000`/`0xF003_0000` 进入 D-Cache。
> 2. **Write-Back D-Cache 与宿主机结果区**：推荐将 **`0x0010_0000 ~ 0x0017_FFFF`**（`addr[31:19] == 13'h0002`）设为 Cacheable，将 **`0x0018_0000 ~ 0x001F_FFFF`**（`--dump-mem` 结果导出区）设为 Non-Cacheable / Write-Through；若 Write-Back（或统一缓存）核无法拆分 1 MB SRAM 的 PMA，只需在 `core.yaml` 如实声明 `microarch.cache.policy: wb`（或 `unified`），调度器会在 `memory_compare`/`signature` 测试停表后自动经高位非缓存 MMIO（`0xF002_0010`/`0xF002_0014`）将结果镜像至宿主机 SRAM，零改动上游 RTL 即可通过全部 L1/L1.5 内存校验。
> 3. **投机越界读兼容（单口与双口统一对齐）**：单口 `m_axi` 与哈佛双口 `i_axi`/`d_axi` 对越界**读**均按标准 AXI4 返回 `RRESP=DECERR` + `RDATA=0`（不强杀仿真，由 CPU 自行冲刷错误投机路径），同时对所有越界**写**及全部 AXI4 协议违例（`A3.2.1` / `A3.4.1` / `WLAST` / `WRAP`）继续严格拦截。

**Verilator 仿真器标准命令行参数**（复用 [`cores/common/axi4_template/`](../cores/common/axi4_template/README.md) 即可自动获得，无需手写 C++ 解析）：
- `--bin=<prog.bin>`：加载原始二进制镜像至 `0x0010_0000`；
- `--log=<uart.log>`：串口输出文件路径；
- `-c <max_cycles>`：最大仿真周期上限；
- `--vcd=<wave.vcd>`（可选）：当 `WAVE=1` 时导出 VCD 波形供失败诊断；
- `--load-data <file>@<addr>` / `--dump-mem <addr>:<len>:<out_file>`：外部测试向量加载与内存结果区/签名导出；
- `--mem-latency <N>` / `--mem-stall-seed <seed>` / `--mem-stall-max <M>`：统一 AXI4 底座内置的固定访存等待与确定性随机总线反压门禁参数；
- `--pc-hist=<out.txt>`（可选）：顶层暴露只读退休指令观测信号 `retire_valid` / `retire_pc` 时，导出零侵入退休 PC 直方图。

---

## 四、`core.yaml` 标准模板

新建 `cores/<core_name>/core.yaml` 后，请运行 `python3 platform/validate_schema.py cores/<core_name>/core.yaml` 校验：

```yaml
schema_version: 1
name: my_core
display_name: "Example RISC-V Core (RV32IMC)"
description: "简述微架构流水线级数、分支预测、乘除法单元与总线特征。"
role: standard  # standard=正式参评核；ablation=同核扩展消融对照配置
microarch:
  architecture: "3-stage in-order pipeline"
  language: SystemVerilog  # SystemVerilog | Verilog | Chisel | VHDL
  bus_protocol: axi4       # axi4 | axi4_lite
  params:
    ENABLE_MUL: 1
    ENABLE_COMPRESSED: 1
  cache:
    has_cache: false
    icache_kb: 0
    dcache_kb: 0
    policy: none
    label: "无 Cache"      # 如具备缓存可填 `4KB I$ + 4KB WT D$`
source:
  upstream: "https://github.com/org/my_core"
  commit: "0123456789abcdef0123456789abcdef01234567"  # 必填 40 位完整 Git Commit SHA
  license: "Apache-2.0"
  local_env: MY_CORE_DIR                              # 必须以 _DIR 结尾的大写环境变量名
  default_local_dir: "../_my_core_local"              # 必须指向主仓同级 ../_<name>_local 目录
isa:
  xlen: 32
  default_march: rv32imc_zicsr
  mabi: ilp32
  extensions: [I, M, C, Zicsr, Zifencei, Zicntr]
  priv_modes: [M]  # 如实声明硬件实现的特权模式（无特权填 []；平台硬件探针会实测拦截虚报）
memory_map:
  ram_base: 0x00100000
  ram_size: 0x00100000
  entry: 0x00100080
  uart_out: 0xF0020000
  halt_addr: 0xF0020008
  timer_base: 0xF0030000
sim:
  backend: verilator
  run_script: flow/run_axi4_core.sh
  bus_topology: single       # single (单口 m_axi_*) | dual (哈佛双口 i_axi_* + d_axi_*)
  top_module: my_core_soc
  rtl_filelist: cores/my_core/adapter/rtl_files.f
  log_file: my_core_sim.log
  timeout_regex: 'Simulation timeout of \d+ cycles reached'
  cycle_scale: 1
metrics_support:
  cycles_source: mmio_timer
  instret_source: minstret  # minstret | rdinstr | none
provenance:
  submission_mode: open_upstream_pinned
```

---

## 五、本地自检与 GitHub Pull Request 提交流程

在发起 PR 前，请在本地 Linux 环境依次验证以下 4 项准入门禁：

```bash
# 1. 克隆锁定版本的上游 RTL 到同级目录并通过平台统一受控脚本构建 Verilator 仿真器
git clone https://github.com/org/my_core.git ../_my_core_local
git -C ../_my_core_local checkout <40位Commit_SHA>
bash cores/common/build_axi4_sim.sh --core my_core

# 2. 运行安全扫描、PR 策略门禁与 Schema 校验
python3 scripts/check_sensitive_files.py --mode git
python3 scripts/check_pr_policy.py --core my_core
python3 platform/validate_schema.py cores/*/core.yaml platform/suites/*.yaml bench/*/*/test.yaml

# 3. 硬件 ISA 真伪探针核验（确认无扩展或特权级虚报；第三方核推荐启用 --sandbox docker）
python3 platform/isa_probe.py --core my_core --sandbox docker

# 4. 公开 28 项 L1 功能合规全集 + 随机总线反压准入测试
python3 platform/runner.py --core my_core --suite-file platform/suites/full.yaml --verify-isa --sandbox docker -j 4
python3 platform/runner.py --core my_core --suite-file platform/suites/smoke.yaml --sandbox docker --mem-stall-seed 42 --mem-stall-max 3 -j 4
```

若任一公开测试出现失败，可运行 `python3 platform/repro.py --core my_core --wave` 自动打包带 `.vcd` 波形、反汇编与串口日志的独立复现包进行定位；全部通过后推送特性分支 `feat/cores-<core_name>` 并向 `main` 发起 Pull Request。
