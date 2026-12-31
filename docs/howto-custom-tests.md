# 自编测试程序编写与校验指南 (`howto-custom-tests.md`)

> 本文说明如何为 `bench/custom/` 编写新的自编微架构与边界合规测试程序，以及如何通过 `test.yaml` 与 `platform/validate_schema.py` 接入统一评测流水线。

## 1. 整条评测流水线（从源码到判定结果）

```text
xxx.c ──gcc──► xxx.o ─┐
crt0.S ─gcc──► crt0.o ├─ld(link.ld)─► xxx.elf ──► Verilator 仿真器 (PicoRV32 及各接入参评核)
simple_system_common.c┘                                   │
                                                          └─► 串口日志 (BENCH_BEGIN / CYCLES / INSTRET / RESULT)
test.yaml ──validate_schema.py / runner.py──► Schema 校验 + 正则解析日志 + 主机计时交叉核验 ──► 6 态分类
```

- **统一裸机底座**：所有接入核遵循相同的 SRAM/MMIO 契约（RAM `0x0010_0000` 1 MB、入口 `0x0010_0080`、高位非缓存串口 `0xF002_0000`、停机 `0xF002_0008`、计时器 `0xF003_0000`），详见 [`docs/core-onboarding.md`](core-onboarding.md)。
- **源码隔离原则**：仓库不直接拷贝第三方处理器 RTL，统一通过环境变量（如 `PICORV32_DIR`）引用主仓同级目录。

## 2. 为什么边界测试必须用 `asm volatile`

编译器在 `-O2` 优化下会对纯 C 代码做常量折叠与未定义行为消除（例如 `7 / 0`、`INT_MIN / -1`、移位量超过 31 位），导致目标硬件指令根本没有生成。

推荐写法：通过内联汇编把操作数约束在通用寄存器中：

```c
asm volatile("div %0, %1, %2" : "=r"(r) : "r"(a), "r"(b));
```

- `volatile`：禁止编译器删除或重排该条指令；
- `"=r"(r)` / `"r"(a)`：强制走寄存器输入输出，阻止编译期常量折叠；
- 链式依赖场景使用 `"=&r"`（early-clobber），避免输出与输入复用同一寄存器破坏相关链；
- 涉及固定 4 字节指令偏移（如 `auipc`）时，用 `.option push` / `.option norvc` / `.option pop` 局部关闭压缩指令。

## 3. 统一输出协议与自检宏

使用 [`bench/common/bench_ibex.h`](../bench/common/bench_ibex.h) 提供的公共无特权测试宏，保证所有自编程序输出同构日志：

```text
BENCH_BEGIN <name>
CHECK_FAIL <id>        (0 行或多行；id 对应源码中的检查点编号)
CYCLES=0x........      (MMIO TIMER_MTIME 周期差值)
INSTRET=0x........     (可选退休指令差值；无计数器核可配置 -DBENCH_NO_CSR)
RESULT: PASS | FAIL <n>
```

- `CHECK_EQ(id, got, expect)`：失败时打印编号并累计失败数，不中断后续检查，单次仿真即可定位全部异常点；
- `MEASURE_START()` / `MEASURE_STOP()`：包裹核心测试区间，内部含编译器内存屏障，避免串口打印或代码重排污染计时；
- `BENCH_REPORT()`：在停表之后统一输出计时指标与 `RESULT: PASS | FAIL`。

## 4. 公开自编合规专项一览（8 项）

| 程序 | 主要考察点 |
| :--- | :--- |
| `branch_stress` | 全跳 / 全不跳 / 交替 / LFSR 伪随机四种分支模式（验证跳转控制流与冲刷正确性） |
| `hazard_chain` | ALU 数据相关链、Load-Use 停顿、Store→Load 紧邻转发与分支数据冒险 |
| `jump_link` | `jal`/`jalr` 链接地址、`jalr` 清最低位、`rd==rs1`、`lui`/`auipc` PC 相对寻址 |
| `m_edge` | RV32M 除零全 1、`INT_MIN / -1` 溢出、`mulh/mulhsu/mulhu` 有无符号高位乘边界 |
| `mem_align` | `lb/lbu/lh/lhu` 符号与零扩展、小端字节序、`sb/sh` 字节选通不破坏相邻字节 |
| `mem_io_checksum` | 外部测试向量 `--load-data` 注入与 `--dump-mem` 内存结果区逐字节二进制比对 |
| `shift_cmp` | 移位量仅取低 5 位、`sra` 算术右移符号填充、`slt` vs `sltu`、`sltiu` 符号扩展 |
| `sig_stream` | 外部种子加载、多轮非线性状态变换与 `.sig` 32 位十六进制架构签名校验 |

## 5. 编写 `test.yaml` 并校验 Schema

每个测试目录必须包含一份 `test.yaml`，严格对齐 [`platform/schemas/test.schema.json`](../platform/schemas/test.schema.json)（启用了 `additionalProperties: false` 强校验）：

```bash
# 校验 test.yaml 格式
python3 platform/validate_schema.py bench/custom/<name>/test.yaml

# 结合仿真日志离线校验 PASS/FAIL 与指标提取
python3 platform/validate_schema.py \
  bench/custom/<name>/test.yaml \
  --log build/<core>/<name>/run/<log_file>
```

## 6. 新增测试必须通过“变异检验”

为确保测试不会出现“恒为 PASS”的假阳性，提交新测试前请执行一次变异检验：
1. 临时将源码中的一个预期结果改错；
2. 运行仿真，确认日志准确输出对应的 `CHECK_FAIL <id>` 且 `runner.py` 归类为 `FAIL_WRONG_RESULT`；
3. 恢复正确预期值并复测通过。

## 7. 快速运行与提交前自检命令

```bash
# 运行单个自编程序（以内置基线核 picorv32 为例）
bash flow/run_picorv32.sh bench/custom/m_edge

# 通过统一调度器按正则过滤运行
python3 platform/runner.py --core picorv32 --filter '^m_edge$'

# 提交 PR 前执行安全扫描与全仓 Schema 校验
python3 scripts/check_sensitive_files.py --mode git
python3 platform/validate_schema.py cores/*/core.yaml platform/suites/*.yaml bench/*/*/test.yaml
```

## 8. 外部输入校验、双环境延迟、端到端诊断与非 M 核缩放说明

1. **外部输入与宿主机内存/签名校验（含沙箱参考答案物理遮蔽）**
   - 自编测试可在 `test.yaml` 中声明 `inputs:`（仿真启动前经 `--load-data` 加载至 `0x0014_0000` 可缓存数据区）与 `check.mode: memory_compare` 或 `signature`（停机后经 `--dump-mem` 导出 `0x0018_0000` 结果区，在宿主机比对黄金文件）。
   - 参考答案建议统一放在测试目录下的 `expected/` 子目录；当启用 `--sandbox docker` 时，`platform/sandbox.py` 会对容器内 `expected/` 叠加只读空 `tmpfs`（以及对根层单文件参考答案挂载只读 0 字节遮罩），从内核挂载层阻断被测仿真进程读取参考答案。
2. **独立 I/D 总线延迟消融与独立双环境/缓存效益分榜**
   - 统一 AXI4/SRAM 仿真底座支持 `--ibus-latency <N>` 与 `--dbus-latency <N>`（缺省继承 `--mem-latency`），调度器自动解析并落库 `ibus_stall_cycles` 与 `dbus_stall_cycles`，用于量化区分取指停顿与数据访存停顿。
   - 在 `test.yaml` 中标记 `dual_env_cache_track: true` 的性能基准会自动纳入独立双环境/缓存效益分榜（所有核均必跑 `lat=0` 片上零等待与 `lat=N` 片外延迟，并排展示两套排名、名次反转 `Δ`、性能保持率与 `i_axi`/`d_axi` 停顿占比），严格不改变计算/控制/访存三赛道等权主榜公式。
3. **隐藏功能与隐藏性能拆分汇总及门禁脱敏**
   - 挂载外部私有测试集时，`runner.py` 显式拆分 `hidden_func`（纳入 `CERTIFIED`/`DISQUALIFIED` 准入硬门禁）与 `hidden_perf`（分赛道性能统计），避免隐藏功能用例混入隐藏性能汇总；开启 `--gate-func` 时，若隐藏功能项失败则自动拦停后续性能组，且终端日志与报告中仅输出脱敏聚合计数 `hidden_func (N)`。
4. **端到端一致性中性微架构诊断（`Δ_e2e` 与 Spearman `ρ`）**
   - 当对比报告同时包含三赛道合成总分与端到端参考组 (`e2e_ref`) 时，自动计算偏离率 `Δ_e2e = |S_overall - S_e2e_ref| / S_e2e_ref × 100%`；若 `Δ_e2e > 25%`，输出中性微架构排查提示引导结合双环境与各赛道分定位瓶颈。仅当参与对比的正式核数 `≥ 5` 时展示 Spearman 秩相关系数 `ρ`，避免小样本统计噪声。
5. **纯 `RV32I`（无 `M` 扩展）仿真周期超时缩放**
   - 对于未声明硬件 `M` 扩展（依赖软件 `__mulsi3`/`__divsi3`）的核，`runner.py` 自动按 `compute_isa_cycle_scale()` 放大 `run.max_cycles` 防止超时（计算/含乘除负载 `8.0×`、其他性能 `2.0×`、功能 `1.5×`），但**绝不放宽** `verify_host_timer_integrity()` 的起停表前后非计时窗口比例红线。

