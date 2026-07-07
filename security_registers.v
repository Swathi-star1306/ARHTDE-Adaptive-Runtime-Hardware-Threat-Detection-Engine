//=============================================================================
// File   : security_registers.v
// Module : security_registers
// Function:
//   Memory-mapped configuration/status block, accessed via a minimal
//   APB-like interface (psel, penable, pwrite, paddr, pwdata/prdata).
//   Holds: global enable, threat thresholds (warning/secure/lockdown),
//   per-event weight table, memory-firewall region table, control-flow
//   code-region bounds, legal-opcode table, and status (current score,
//   secure-mode state, log status) readback.
//=============================================================================
`include "arhtde_defines.vh"

module security_registers #(
    parameter NUM_REGIONS    = 4,
    parameter NUM_LEGAL_OPS  = 8
)(
    input  wire                              clk,
    input  wire                              rst_n,

    // ---- simple APB-like CSR interface ----
    input  wire                              psel,
    input  wire                              penable,
    input  wire                              pwrite,
    input  wire [11:0]                       paddr,
    input  wire [31:0]                       pwdata,
    output reg  [31:0]                       prdata,

    // ---- live status inputs (for readback) ----
    input  wire [`SCORE_WIDTH-1:0]           threat_score_in,
    input  wire [1:0]                        secure_state_in,
    input  wire                              log_empty_in,
    input  wire                              log_overflow_in,
    input  wire [`LOG_DEPTH_LOG2:0]          log_count_in,

    // ---- configuration outputs ----
    output reg                               global_enable,
    output reg  [`SCORE_WIDTH-1:0]           thr_warning,
    output reg  [`SCORE_WIDTH-1:0]           thr_secure,
    output reg  [`SCORE_WIDTH-1:0]           thr_lockdown,
    output reg  [8*`WEIGHT_WIDTH-1:0]        weight_table,
    output reg                               score_clear,

    output reg  [NUM_REGIONS*`ADDR_WIDTH-1:0] region_base,
    output reg  [NUM_REGIONS*`ADDR_WIDTH-1:0] region_limit,
    output reg  [NUM_REGIONS-1:0]             region_wr_allow,
    output reg  [NUM_REGIONS-1:0]             region_priv_only,
    output reg  [NUM_REGIONS-1:0]             region_valid,

    output reg  [`PC_WIDTH-1:0]               code_base,
    output reg  [`PC_WIDTH-1:0]               code_limit,

    output reg  [NUM_LEGAL_OPS*7-1:0]         legal_opcode_table
);

    // ---- address map (word-aligned, byte addresses) ------------------------
    localparam ADDR_CTRL        = 12'h000; // [0]=global_enable, [1]=score_clear(self-clearing)
    localparam ADDR_THR_WARN    = 12'h004;
    localparam ADDR_THR_SECURE  = 12'h008;
    localparam ADDR_THR_LOCK    = 12'h00C;
    localparam ADDR_WEIGHT_LO   = 12'h010; // weights 0-3 (8b each)
    localparam ADDR_WEIGHT_HI   = 12'h014; // weights 4-7 (8b each)
    localparam ADDR_CODE_BASE   = 12'h018;
    localparam ADDR_CODE_LIMIT  = 12'h01C;
    localparam ADDR_STATUS      = 12'h020; // RO: {log_overflow,log_empty,secure_state,score}
    localparam ADDR_LOG_COUNT   = 12'h024; // RO
    // Region table base offset: 0x100 + region*0x10 -> {base, limit, attr}
    localparam ADDR_REGION_BASE = 12'h100;
    // Legal opcode table base offset
    localparam ADDR_OPCODE_BASE = 12'h200;

    wire apb_write = psel && penable && pwrite;
    wire apb_read  = psel && penable && !pwrite;

    integer ri, oi;

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            global_enable      <= 1'b1;
            score_clear        <= 1'b0;
            thr_warning        <= 16'd64;
            thr_secure         <= 16'd128;
            thr_lockdown       <= 16'd200;
            weight_table       <= {8{8'd16}}; // default weight=16 for every event class
            code_base          <= {`PC_WIDTH{1'b0}};
            code_limit         <= {`PC_WIDTH{1'b1}};
            region_base        <= {NUM_REGIONS*`ADDR_WIDTH{1'b0}};
            region_limit       <= {NUM_REGIONS*`ADDR_WIDTH{1'b1}};
            region_wr_allow    <= {NUM_REGIONS{1'b1}};
            region_priv_only   <= {NUM_REGIONS{1'b0}};
            region_valid       <= {NUM_REGIONS{1'b1}};
            legal_opcode_table <= {NUM_LEGAL_OPS*7{1'b0}};
        end else begin
            score_clear <= 1'b0; // self-clearing pulse
            if (apb_write) begin
                if (paddr == ADDR_CTRL) begin
                    global_enable <= pwdata[0];
                    score_clear   <= pwdata[1];
                end else if (paddr == ADDR_THR_WARN)   thr_warning  <= pwdata[`SCORE_WIDTH-1:0];
                else if (paddr == ADDR_THR_SECURE)     thr_secure   <= pwdata[`SCORE_WIDTH-1:0];
                else if (paddr == ADDR_THR_LOCK)       thr_lockdown <= pwdata[`SCORE_WIDTH-1:0];
                else if (paddr == ADDR_WEIGHT_LO)      weight_table[4*`WEIGHT_WIDTH-1:0] <= pwdata;
                else if (paddr == ADDR_WEIGHT_HI)      weight_table[8*`WEIGHT_WIDTH-1:4*`WEIGHT_WIDTH] <= pwdata;
                else if (paddr == ADDR_CODE_BASE)      code_base  <= pwdata[`PC_WIDTH-1:0];
                else if (paddr == ADDR_CODE_LIMIT)      code_limit <= pwdata[`PC_WIDTH-1:0];
                else if (paddr >= ADDR_REGION_BASE && paddr < ADDR_REGION_BASE + NUM_REGIONS*16) begin
                    ri = (paddr - ADDR_REGION_BASE) >> 4;
                    case (paddr[3:0])
                        4'h0: region_base [ri*`ADDR_WIDTH +: `ADDR_WIDTH] <= pwdata;
                        4'h4: region_limit[ri*`ADDR_WIDTH +: `ADDR_WIDTH] <= pwdata;
                        4'h8: begin
                            region_wr_allow [ri] <= pwdata[0];
                            region_priv_only[ri] <= pwdata[1];
                            region_valid    [ri] <= pwdata[2];
                        end
                        default: ;
                    endcase
                end else if (paddr >= ADDR_OPCODE_BASE && paddr < ADDR_OPCODE_BASE + NUM_LEGAL_OPS*4) begin
                    oi = (paddr - ADDR_OPCODE_BASE) >> 2;
                    legal_opcode_table[oi*7 +: 7] <= pwdata[6:0];
                end
            end
        end
    end

    // ---- readback ----
    always @(*) begin
        prdata = 32'h0;
        if (apb_read) begin
            if (paddr == ADDR_CTRL)        prdata = {30'b0, score_clear, global_enable};
            else if (paddr == ADDR_THR_WARN)   prdata = {16'b0, thr_warning};
            else if (paddr == ADDR_THR_SECURE) prdata = {16'b0, thr_secure};
            else if (paddr == ADDR_THR_LOCK)   prdata = {16'b0, thr_lockdown};
            else if (paddr == ADDR_WEIGHT_LO)  prdata = weight_table[4*`WEIGHT_WIDTH-1:0];
            else if (paddr == ADDR_WEIGHT_HI)  prdata = weight_table[8*`WEIGHT_WIDTH-1:4*`WEIGHT_WIDTH];
            else if (paddr == ADDR_CODE_BASE)  prdata = code_base;
            else if (paddr == ADDR_CODE_LIMIT) prdata = code_limit;
            else if (paddr == ADDR_STATUS)
                prdata = {13'b0, log_overflow_in, log_empty_in, secure_state_in, threat_score_in};
            else if (paddr == ADDR_LOG_COUNT)  prdata = {{(32-(`LOG_DEPTH_LOG2+1)){1'b0}}, log_count_in};
        end
    end

endmodule
