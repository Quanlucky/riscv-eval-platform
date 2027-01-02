// cores/ibex_yq_icache/adapter/prim_ram_1p.sv
// Clean synthesizable synchronous single-port RAM primitive for Ibex I-Cache
// Matches OpenTitan prim_ram_1p interface without simulation-only $readmemh/DPI backdoors.

module prim_ram_1p import prim_ram_1p_pkg::*; #(
  parameter  int Width           = 32,
  parameter  int Depth           = 128,
  parameter  int DataBitsPerMask = 1,
  parameter      MemInitFile     = "",

  localparam int Aw              = $clog2(Depth)
) (
  input  logic             clk_i,
  input  logic             rst_ni,

  input  logic             req_i,
  input  logic             write_i,
  input  logic [Aw-1:0]    addr_i,
  input  logic [Width-1:0] wdata_i,
  input  logic [Width-1:0] wmask_i,
  output logic [Width-1:0] rdata_o,
  input  ram_1p_cfg_req_t  cfg_i,
  output ram_1p_cfg_rsp_t  cfg_o
);

  logic unused_signals;
  assign unused_signals = ^{cfg_i, rst_ni};
  assign cfg_o          = RAM_1P_CFG_RSP_DEFAULT;

  logic [Width-1:0] mem [Depth];
  logic [Width-1:0] wdata;
  assign wdata = (wdata_i & wmask_i) | (mem[addr_i] & ~wmask_i);

  always_ff @(posedge clk_i) begin
    if (req_i) begin
      if (write_i) begin
        mem[addr_i] <= wdata;
      end else begin
        rdata_o <= mem[addr_i];
      end
    end
  end

endmodule
