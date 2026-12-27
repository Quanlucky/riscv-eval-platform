// cores/vexriscv_yq/adapter/vexriscv_yq_soc.sv
// VexRiscv-YQ (RV32IMC, 无 Cache) 双口 AXI4-Lite 顶层桥接包装：
//   - 例化由 SpinalHDL/VexRiscv 官方源码通过 GenVexRiscvYq.scala 生成的 VexRiscv_yq
//   - 将原生 IBusSimple / DBusSimple 零额外延迟桥接为标准双口 AXI4-Lite (M_AXI_I / M_AXI_D)
//   - 严格保证 AXI4-Lite 握手稳定性与写后读（RAW）顺序，兼容固定多周期等待与随机总线反压
`timescale 1ns/1ps

module vexriscv_yq_soc (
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
  assign trap = 1'b0; // No fatal trap output on this generated core.

  // VexRiscv 原生 IBusSimple / DBusSimple 信号
  wire        iBus_cmd_valid;
  wire        iBus_cmd_ready;
  wire [31:0] iBus_cmd_payload_pc;
  wire        iBus_rsp_valid;
  wire        iBus_rsp_payload_error;
  wire [31:0] iBus_rsp_payload_inst;

  wire        dBus_cmd_valid;
  wire        dBus_cmd_ready;
  wire        dBus_cmd_payload_wr;
  wire [ 3:0] dBus_cmd_payload_mask;
  wire [31:0] dBus_cmd_payload_address;
  wire [31:0] dBus_cmd_payload_data;
  wire [ 1:0] dBus_cmd_payload_size;
  wire        dBus_rsp_ready;
  wire        dBus_rsp_error;
  wire [31:0] dBus_rsp_data;

  wire        vex_instret_inc;
  wire        vex_stall_inc;
  wire        vex_flush_inc;

  // 1) I-Bus (IBusSimple) -> M_AXI_I 零额外延迟直通桥
  assign i_axi_arvalid        = iBus_cmd_valid;
  assign i_axi_araddr         = iBus_cmd_payload_pc;
  assign iBus_cmd_ready         = i_axi_arready;

  assign i_axi_rready         = 1'b1;
  assign iBus_rsp_valid         = i_axi_rvalid;
  assign iBus_rsp_payload_inst  = i_axi_rdata;
  assign iBus_rsp_payload_error = (i_axi_rresp != 2'b00);

  // 2) D-Bus (DBusSimple) -> M_AXI_D 桥接（保证 RAW 顺序与 AW/W 分拍/同拍兼容）
  logic d_aw_ack;
  logic d_w_ack;
  logic d_write_pending;

  wire d_is_read  = dBus_cmd_valid && !dBus_cmd_payload_wr;
  wire d_is_write = dBus_cmd_valid &&  dBus_cmd_payload_wr;

  wire read_ok  = !d_write_pending || d_axi_bvalid;
  wire write_ok = !d_write_pending;

  assign d_axi_arvalid = d_is_read && read_ok;
  assign d_axi_araddr  = {dBus_cmd_payload_address[31:2], 2'b00};

  assign d_axi_awvalid = d_is_write && write_ok && !d_aw_ack;
  assign d_axi_awaddr  = {dBus_cmd_payload_address[31:2], 2'b00};

  assign d_axi_wvalid  = d_is_write && write_ok && !d_w_ack;
  assign d_axi_wdata   = dBus_cmd_payload_data;
  assign d_axi_wstrb   = dBus_cmd_payload_mask;

  wire d_aw_done    = d_aw_ack || (d_axi_awvalid && d_axi_awready);
  wire d_w_done     = d_w_ack  || (d_axi_wvalid  && d_axi_wready);
  wire d_write_fire = d_is_write && write_ok && d_aw_done && d_w_done;
  wire d_read_fire  = d_axi_arvalid && d_axi_arready;

  assign dBus_cmd_ready = dBus_cmd_payload_wr ? d_write_fire : d_read_fire;

  assign d_axi_rready = 1'b1;
  assign d_axi_bready = 1'b1;

  assign dBus_rsp_ready = d_axi_rvalid;
  assign dBus_rsp_data  = d_axi_rdata;
  assign dBus_rsp_error = (d_axi_rresp != 2'b00);

  always_ff @(posedge clk) begin
    if (!resetn) begin
      d_aw_ack        <= 1'b0;
      d_w_ack         <= 1'b0;
      d_write_pending <= 1'b0;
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
      end else if (d_axi_bvalid && d_axi_bready) begin
        d_write_pending <= 1'b0;
      end
    end
  end

  // 3) 例化由 SpinalHDL 官方源码生成的无 Cache 核 VexRiscv_yq
  VexRiscv_yq u_vex (
    .iBus_cmd_valid           (iBus_cmd_valid),
    .iBus_cmd_ready           (iBus_cmd_ready),
    .iBus_cmd_payload_pc      (iBus_cmd_payload_pc),
    .iBus_rsp_valid           (iBus_rsp_valid),
    .iBus_rsp_payload_error   (iBus_rsp_payload_error),
    .iBus_rsp_payload_inst    (iBus_rsp_payload_inst),
    .timerInterrupt           (1'b0),
    .externalInterrupt        (1'b0),
    .softwareInterrupt        (1'b0),
    .dBus_cmd_valid           (dBus_cmd_valid),
    .dBus_cmd_ready           (dBus_cmd_ready),
    .dBus_cmd_payload_wr      (dBus_cmd_payload_wr),
    .dBus_cmd_payload_mask    (dBus_cmd_payload_mask),
    .dBus_cmd_payload_address (dBus_cmd_payload_address),
    .dBus_cmd_payload_data    (dBus_cmd_payload_data),
    .dBus_cmd_payload_size    (dBus_cmd_payload_size),
    .dBus_rsp_ready           (dBus_rsp_ready),
    .dBus_rsp_error           (dBus_rsp_error),
    .dBus_rsp_data            (dBus_rsp_data),
    .perf_instret_inc         (vex_instret_inc),
    .perf_stall_inc           (vex_stall_inc),
    .perf_flush_inc           (vex_flush_inc),
    .clk                      (clk),
    .reset                    (~resetn)
  );

  assign perf_instret_inc = resetn && vex_instret_inc;
  assign perf_stall_inc   = resetn && vex_stall_inc;
  assign perf_flush_inc   = resetn && vex_flush_inc;

  wire _unused_ok = &{1'b0, dBus_cmd_payload_address[1:0], dBus_cmd_payload_size, d_axi_bresp};

endmodule
