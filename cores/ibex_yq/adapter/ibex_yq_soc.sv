// cores/ibex_yq/adapter/ibex_yq_soc.sv
// lowRISC Ibex-YQ (RV32IMC, 无 Cache) 双口 AXI4-Lite 顶层桥接包装：
//   - 例化官方 lowRISC/ibex (Apache-2.0, commit 743aa1ac) 的 ibex_top（上游 RTL 零改动）
//   - boot_addr_i = 32'h0010_0000 -> 复位自动从 0x0010_0080 取首条指令（对齐平台统一入口）
//   - 内置零额外延迟的 OBI -> 双口 AXI4-Lite 桥接（含读写严格保序保护，兼容随机总线反压）
//   - 直接引出 Ibex 原生性能与瓶颈事件脉冲（perf_instret_inc / perf_stall_inc / perf_flush_inc）

module ibex_yq_soc #(
  parameter ibex_pkg::rv32m_e RV32M           = ibex_pkg::RV32MFast,
  parameter bit               BRANCH_TARGET   = 1'b0,
  parameter bit               WRITEBACK_STAGE = 1'b0,
  parameter bit               BRANCH_PRED     = 1'b0
) (
  input  wire        clk,
  input  wire        resetn,          // 低有效复位（上电拉低 10 拍后释放）
  output wire        trap,            // 致命错误/非法指令标志（无则恒置 1'b0）

  // ================ Instruction Bus (Read-Only AXI4) ================
  output wire        i_axi_arvalid,
  input  wire        i_axi_arready,
  output wire [ 3:0] i_axi_arid,      // AXI4-Lite 置 4'd0
  output wire [31:0] i_axi_araddr,
  output wire [ 7:0] i_axi_arlen,     // AXI4-Lite 置 8'd0；8 字 I$ 回填置 8'd7
  output wire [ 2:0] i_axi_arsize,    // 置 3'd2（4 字节）
  output wire [ 1:0] i_axi_arburst,   // 2'b01=INCR 或 2'b10=WRAP（Cache 关键字优先回填）

  input  wire        i_axi_rvalid,
  output wire        i_axi_rready,
  input  wire [ 3:0] i_axi_rid,
  input  wire [31:0] i_axi_rdata,
  input  wire [ 1:0] i_axi_rresp,
  input  wire        i_axi_rlast,

  // ================ Data Bus (Read/Write AXI4) ======================
  output wire        d_axi_awvalid,
  input  wire        d_axi_awready,
  output wire [ 3:0] d_axi_awid,
  output wire [31:0] d_axi_awaddr,
  output wire [ 7:0] d_axi_awlen,
  output wire [ 2:0] d_axi_awsize,
  output wire [ 1:0] d_axi_awburst,

  output wire        d_axi_wvalid,
  input  wire        d_axi_wready,
  output wire [31:0] d_axi_wdata,
  output wire [ 3:0] d_axi_wstrb,
  output wire        d_axi_wlast,

  input  wire        d_axi_bvalid,
  output wire        d_axi_bready,
  input  wire [ 3:0] d_axi_bid,
  input  wire [ 1:0] d_axi_bresp,

  output wire        d_axi_arvalid,
  input  wire        d_axi_arready,
  output wire [ 3:0] d_axi_arid,
  output wire [31:0] d_axi_araddr,
  output wire [ 7:0] d_axi_arlen,
  output wire [ 2:0] d_axi_arsize,
  output wire [ 1:0] d_axi_arburst,

  input  wire        d_axi_rvalid,
  output wire        d_axi_rready,
  input  wire [ 3:0] d_axi_rid,
  input  wire [31:0] d_axi_rdata,
  input  wire [ 1:0] d_axi_rresp,
  input  wire        d_axi_rlast,

  // 统一微架构瓶颈与性能脉冲
  output logic        perf_instret_inc,
  output logic        perf_stall_inc,
  output logic        perf_flush_inc
);

  // Single 32-bit transfer, fixed ID, no bursts.
  assign i_axi_arid = 4'd0;
  assign i_axi_arlen = 8'd0;
  assign i_axi_arsize = 3'd2;
  assign i_axi_arburst = 2'b01;
  assign d_axi_arid = 4'd0;
  assign d_axi_arlen = 8'd0;
  assign d_axi_arsize = 3'd2;
  assign d_axi_arburst = 2'b01;
  assign d_axi_awid = 4'd0;
  assign d_axi_awlen = 8'd0;
  assign d_axi_awsize = 3'd2;
  assign d_axi_awburst = 2'b01;
  assign d_axi_wlast = 1'b1;

  // The platform starts resetn low. Register it so the core's
  // asynchronous reset sees a falling edge on the first clock.
  logic ibex_resetn = 1'b1;
  always_ff @(posedge clk) begin
    ibex_resetn <= resetn;
  end

  // Ibex 原生 OBI 双总线信号
  logic        instr_req, instr_gnt, instr_rvalid, instr_err;
  logic [31:0] instr_addr, instr_rdata;

  logic        data_req, data_gnt, data_rvalid, data_we, data_err;
  logic [ 3:0] data_be;
  logic [31:0] data_addr, data_wdata, data_rdata;

  // =========================================================================
  // 1. I-Bus OBI -> M_AXI_I 零额外延迟直通桥
  // =========================================================================
  assign i_axi_arvalid = instr_req;
  assign i_axi_araddr  = instr_addr;
  assign instr_gnt       = i_axi_arready;

  assign i_axi_rready  = 1'b1;
  assign instr_rvalid    = i_axi_rvalid;
  assign instr_rdata     = i_axi_rdata;
  assign instr_err       = (i_axi_rresp != 2'b00);

  // =========================================================================
  // 2. D-Bus OBI -> M_AXI_D 保序桥接（零延迟基线 + 随机反压下严格不乱序）
  //    Ibex LSU 要求所有 data_rvalid 严格按 data_gnt 顺序返回：
  //      - 写后读：等在途写 BVALID 到达当拍即可放行读（0 额外惩罚）；
  //      - 读后写：等在途读全部 RVALID 到达当拍即可放行写（0 额外惩罚）；
  //      - 因而 RVALID 与 BVALID 永不同拍冲突，随机等待周期下仍严格保序。
  // =========================================================================
  logic       d_aw_ack;
  logic       d_w_ack;
  logic       d_write_pending;
  logic [1:0] d_read_cnt;

  wire d_is_read  = data_req && !data_we;
  wire d_is_write = data_req &&  data_we;

  wire d_reads_clear = (d_read_cnt == 2'd0) || ((d_read_cnt == 2'd1) && d_axi_rvalid);
  wire read_ok       = !d_write_pending || d_axi_bvalid;
  wire write_ok      = (!d_write_pending || d_axi_bvalid) && d_reads_clear;

  // 读通道（AR + R）
  assign d_axi_arvalid = d_is_read && read_ok;
  assign d_axi_araddr  = {data_addr[31:2], 2'b00};

  // 写通道（AW + W + B），支持 AW/W 同拍或分拍握手
  assign d_axi_awvalid = d_is_write && write_ok && !d_aw_ack;
  assign d_axi_awaddr  = {data_addr[31:2], 2'b00};

  assign d_axi_wvalid  = d_is_write && write_ok && !d_w_ack;
  assign d_axi_wdata   = data_wdata;
  assign d_axi_wstrb   = data_be;

  wire d_aw_done    = d_aw_ack || (d_axi_awvalid && d_axi_awready);
  wire d_w_done     = d_w_ack  || (d_axi_wvalid  && d_axi_wready);
  wire d_write_fire = d_is_write && write_ok && d_aw_done && d_w_done;
  wire d_read_fire  = d_axi_arvalid && d_axi_arready;

  assign data_gnt = d_is_read ? d_read_fire : d_write_fire;

  assign d_axi_rready = 1'b1;
  assign d_axi_bready = 1'b1;
  assign data_rvalid    = d_axi_rvalid || d_axi_bvalid;
  assign data_rdata     = d_axi_rdata;
  assign data_err       = (d_axi_rvalid && (d_axi_rresp != 2'b00)) ||
                          (d_axi_bvalid && (d_axi_bresp != 2'b00));

  wire d_r_resp_fire = d_axi_rvalid && d_axi_rready;
  wire d_b_resp_fire = d_axi_bvalid && d_axi_bready;

  always_ff @(posedge clk) begin
    if (!resetn) begin
      d_aw_ack        <= 1'b0;
      d_w_ack         <= 1'b0;
      d_write_pending <= 1'b0;
      d_read_cnt      <= 2'd0;
    end else begin
      if (d_write_fire) begin
        d_aw_ack <= 1'b0;
        d_w_ack  <= 1'b0;
      end else if (d_is_write && write_ok) begin
        if (d_axi_awvalid && d_axi_awready) d_aw_ack <= 1'b1;
        if (d_axi_wvalid  && d_axi_wready)  d_w_ack  <= 1'b1;
      end else begin
        d_aw_ack <= 1'b0;
        d_w_ack  <= 1'b0;
      end

      if (d_write_fire) begin
        d_write_pending <= 1'b1;
      end else if (d_b_resp_fire) begin
        d_write_pending <= 1'b0;
      end

      d_read_cnt <= d_read_cnt + {1'b0, d_read_fire} - {1'b0, d_r_resp_fire};
    end
  end

  // =========================================================================
  // 3. 例化官方 lowRISC Ibex 顶层 (无 Cache、boot_addr=0x0010_0000 -> 0x0010_0080)
  // =========================================================================
  ibex_top #(
    .PMPEnable       (1'b0),
    .MHPMCounterNum  (0),
    .RV32E           (1'b0),
    .RV32M           (RV32M),
    .RV32B           (ibex_pkg::RV32BNone),
    .RegFile         (ibex_pkg::RegFileFF),
    .BranchTargetALU (BRANCH_TARGET),
    .WritebackStage  (WRITEBACK_STAGE),
    .ICache          (1'b0),
    .ICacheECC       (1'b0),
    .BranchPredictor (BRANCH_PRED),
    .DbgTriggerEn    (1'b0),
    .SecureIbex      (1'b0)
  ) u_ibex (
    .clk_i                    (clk),
    .rst_ni                   (ibex_resetn),

    .test_en_i                (1'b0),
    .scan_rst_ni              (1'b1),
    .ram_cfg_icache_tag_i     ('{default: prim_ram_1p_pkg::RAM_1P_CFG_REQ_DEFAULT}),
    .ram_cfg_icache_tag_o     (),
    .ram_cfg_icache_data_i    ('{default: prim_ram_1p_pkg::RAM_1P_CFG_REQ_DEFAULT}),
    .ram_cfg_icache_data_o    (),

    .cheriot_enable_i         (ibex_pkg::IbexMuBiOff),
    .cheriot_enable_shadow_i  (ibex_pkg::IbexMuBiOff),
    .cheriot_enable_cmp_i     (ibex_pkg::IbexMuBiOff),

    .hart_id_i                (32'h0000_0000),
    .boot_addr_i              (32'h0010_0000),
    .trvk_heap_base_addr_i    (32'h0000_0000),

    .instr_req_o              (instr_req),
    .instr_gnt_i              (instr_gnt),
    .instr_rvalid_i           (instr_rvalid),
    .instr_addr_o             (instr_addr),
    .instr_rdata_i            (instr_rdata),
    .instr_rdata_intg_i       (7'b0),
    .instr_err_i              (instr_err),

    .data_req_o               (data_req),
    .data_gnt_i               (data_gnt),
    .data_rvalid_i            (data_rvalid),
    .data_we_o                (data_we),
    .data_be_o                (data_be),
    .data_addr_o              (data_addr),
    .data_wdata_o             (data_wdata),
    .data_wdata_intg_o        (),
    .data_tag_o               (),
    .data_rdata_i             (data_rdata),
    .data_rdata_intg_i        (7'b0),
    .data_tag_i               (ibex_pkg::IbexMuBiOff),
    .data_err_i               (data_err),

    .trvk_revbm_req_o         (),
    .trvk_revbm_gnt_i         (1'b0),
    .trvk_revbm_rvalid_i      (1'b0),
    .trvk_revbm_addr_o        (),
    .trvk_revbm_rdata_i       (32'h0),
    .trvk_revbm_rdata_intg_i  (7'b0),
    .trvk_revbm_err_i         (1'b0),

    .irq_software_i           (1'b0),
    .irq_timer_i              (1'b0),
    .irq_external_i           (1'b0),
    .irq_fast_i               (15'b0),
    .irq_nm_i                 (1'b0),

    .scramble_key_valid_i     (1'b0),
    .scramble_key_i           ('0),
    .scramble_nonce_i         ('0),
    .scramble_req_o           (),

    .debug_req_i              (1'b0),
    .crash_dump_o             (),
    .double_fault_seen_o      (trap),

    .fetch_enable_i           (ibex_pkg::IbexMuBiOn),
    .mcounteren_writable_i    (ibex_pkg::IbexMuBiOn),
    .alert_minor_o            (),
    .alert_major_internal_o   (),
    .alert_major_bus_o        (),
    .core_sleep_o             (),

    .lockstep_cmp_en_o        (),
    .data_req_shadow_o        (),
    .data_we_shadow_o         (),
    .data_be_shadow_o         (),
    .data_addr_shadow_o       (),
    .data_wdata_shadow_o      (),
    .data_wdata_intg_shadow_o (),
    .instr_req_shadow_o       (),
    .instr_addr_shadow_o      (),
    .trvk_revbm_req_shadow_o  (),
    .trvk_revbm_addr_shadow_o ()
  );

  // =========================================================================
  // 4. 精准引出 Ibex 原生退休指令、流水线停顿与分支冲刷脉冲
  // =========================================================================
  assign perf_instret_inc = resetn && u_ibex.u_ibex_core.perf_instr_ret_wb;
  assign perf_stall_inc   = resetn && (u_ibex.u_ibex_core.perf_iside_wait ||
                                       u_ibex.u_ibex_core.perf_dside_wait ||
                                       u_ibex.u_ibex_core.perf_mul_wait   ||
                                       u_ibex.u_ibex_core.perf_div_wait);
  assign perf_flush_inc   = resetn && (u_ibex.u_ibex_core.perf_tbranch ||
                                       u_ibex.u_ibex_core.perf_jump);

  wire _unused_ok = &{1'b0, data_addr[1:0]};

endmodule
