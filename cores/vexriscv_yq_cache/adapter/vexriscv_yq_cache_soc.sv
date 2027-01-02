// cores/vexriscv_yq_cache/adapter/vexriscv_yq_cache_soc.sv
// VexRiscv-YQ-Cache (RV32IMC, 4KB 2-way I-Cache + 4KB 2-way WT D-Cache) 双口 Full AXI4 顶层包装：
//   - 例化由 SpinalHDL/VexRiscv 官方源码 (baf7dc82) 通过 GenVexRiscvYqCache.scala 生成的 VexRiscv_yq_cache
//   - 原生双口 Full AXI4 直连平台底座（I$ 8-beat INCR 读突发 + D$ 8-beat INCR 读回填与单拍写穿/Uncached IO）
//   - 仅 0x0010_0000~0x001F_FFFF SRAM 可缓存，高位非缓存 MMIO (0xF002_0000 / 0xF003_0000) 及越界地址自动 Uncached 透传
`timescale 1ns/1ps

module vexriscv_yq_cache_soc (
  input  wire        clk,
  input  wire        resetn,          // 低有效复位（上电拉低 10 拍后释放）
  output wire        trap,            // 致命错误/非法指令标志（无则恒置 1'b0）

  // ================ Instruction Bus (Read-Only AXI4) ================
  output wire        i_axi_arvalid,
  input  wire        i_axi_arready,
  output wire [ 3:0] i_axi_arid,
  output wire [31:0] i_axi_araddr,
  output wire [ 7:0] i_axi_arlen,     // 8 字 32B I-Cache 行突发回填 (8'd7)
  output wire [ 2:0] i_axi_arsize,    // 3'd2（4 字节）
  output wire [ 1:0] i_axi_arburst,   // 2'b01=INCR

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

  assign trap = 1'b0;

  wire [0:0] i_arid_1b;
  wire [0:0] d_awid_1b;
  wire [0:0] d_arid_1b;

  assign i_axi_arid = {3'b000, i_arid_1b};
  assign d_axi_awid = {3'b000, d_awid_1b};
  assign d_axi_arid = {3'b000, d_arid_1b};

  wire vex_instret_inc;
  wire vex_stall_inc;
  wire vex_flush_inc;

  VexRiscv_yq_cache u_vex (
    .timerInterrupt             (1'b0),
    .externalInterrupt          (1'b0),
    .softwareInterrupt          (1'b0),

    .perf_instret_inc           (vex_instret_inc),
    .perf_stall_inc             (vex_stall_inc),
    .perf_flush_inc             (vex_flush_inc),

    // I-Bus Full AXI4 Read-Only
    .iBusAxi_ar_valid           (i_axi_arvalid),
    .iBusAxi_ar_ready           (i_axi_arready),
    .iBusAxi_ar_payload_addr    (i_axi_araddr),
    .iBusAxi_ar_payload_id      (i_arid_1b),
    .iBusAxi_ar_payload_region  (),
    .iBusAxi_ar_payload_len     (i_axi_arlen),
    .iBusAxi_ar_payload_size    (i_axi_arsize),
    .iBusAxi_ar_payload_burst   (i_axi_arburst),
    .iBusAxi_ar_payload_lock    (),
    .iBusAxi_ar_payload_cache   (),
    .iBusAxi_ar_payload_qos     (),
    .iBusAxi_ar_payload_prot    (),

    .iBusAxi_r_valid            (i_axi_rvalid),
    .iBusAxi_r_ready            (i_axi_rready),
    .iBusAxi_r_payload_data     (i_axi_rdata),
    .iBusAxi_r_payload_id       (i_axi_rid[0]),
    .iBusAxi_r_payload_resp     (i_axi_rresp),
    .iBusAxi_r_payload_last     (i_axi_rlast),

    // D-Bus Full AXI4 Read/Write
    .dBusAxi_aw_valid           (d_axi_awvalid),
    .dBusAxi_aw_ready           (d_axi_awready),
    .dBusAxi_aw_payload_addr    (d_axi_awaddr),
    .dBusAxi_aw_payload_id      (d_awid_1b),
    .dBusAxi_aw_payload_region  (),
    .dBusAxi_aw_payload_len     (d_axi_awlen),
    .dBusAxi_aw_payload_size    (d_axi_awsize),
    .dBusAxi_aw_payload_burst   (d_axi_awburst),
    .dBusAxi_aw_payload_lock    (),
    .dBusAxi_aw_payload_cache   (),
    .dBusAxi_aw_payload_qos     (),
    .dBusAxi_aw_payload_prot    (),

    .dBusAxi_w_valid            (d_axi_wvalid),
    .dBusAxi_w_ready            (d_axi_wready),
    .dBusAxi_w_payload_data     (d_axi_wdata),
    .dBusAxi_w_payload_strb     (d_axi_wstrb),
    .dBusAxi_w_payload_last     (d_axi_wlast),

    .dBusAxi_b_valid            (d_axi_bvalid),
    .dBusAxi_b_ready            (d_axi_bready),
    .dBusAxi_b_payload_id       (d_axi_bid[0]),
    .dBusAxi_b_payload_resp     (d_axi_bresp),

    .dBusAxi_ar_valid           (d_axi_arvalid),
    .dBusAxi_ar_ready           (d_axi_arready),
    .dBusAxi_ar_payload_addr    (d_axi_araddr),
    .dBusAxi_ar_payload_id      (d_arid_1b),
    .dBusAxi_ar_payload_region  (),
    .dBusAxi_ar_payload_len     (d_axi_arlen),
    .dBusAxi_ar_payload_size    (d_axi_arsize),
    .dBusAxi_ar_payload_burst   (d_axi_arburst),
    .dBusAxi_ar_payload_lock    (),
    .dBusAxi_ar_payload_cache   (),
    .dBusAxi_ar_payload_qos     (),
    .dBusAxi_ar_payload_prot    (),

    .dBusAxi_r_valid            (d_axi_rvalid),
    .dBusAxi_r_ready            (d_axi_rready),
    .dBusAxi_r_payload_data     (d_axi_rdata),
    .dBusAxi_r_payload_id       (d_axi_rid[0]),
    .dBusAxi_r_payload_resp     (d_axi_rresp),
    .dBusAxi_r_payload_last     (d_axi_rlast),

    .clk                        (clk),
    .reset                      (~resetn)
  );

  assign perf_instret_inc = resetn && vex_instret_inc;
  assign perf_stall_inc   = resetn && vex_stall_inc;
  assign perf_flush_inc   = resetn && vex_flush_inc;

  wire _unused_ok = &{1'b0, i_axi_rid[3:1], d_axi_bid[3:1], d_axi_rid[3:1]};

endmodule
