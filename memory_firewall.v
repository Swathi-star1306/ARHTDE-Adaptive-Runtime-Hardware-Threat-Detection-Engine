//=============================================================================
// File   : memory_firewall.v
// Module : memory_firewall
// Detects:
//   1) Out-of-bounds memory access (address outside any defined region)
//   2) Permission violation (write to read-only region, access to a region
//      not allowed for current privilege level)
//
// Supports up to NUM_REGIONS programmable address windows, each with a
// base, limit, and permission attribute (R/W/priv-only).
//=============================================================================
`include "arhtde_defines.vh"

module memory_firewall #(
    parameter NUM_REGIONS = 4
)(
    input  wire                              clk,
    input  wire                              rst_n,
    input  wire                              enable,

    input  wire                              mem_req,     // valid memory access this cycle
    input  wire                              mem_we,      // 1 = write, 0 = read
    input  wire                              priv_mode,
    input  wire [`ADDR_WIDTH-1:0]            mem_addr,
    input  wire [`DATA_WIDTH-1:0]            mem_wdata,
    input  wire [`PC_WIDTH-1:0]              pc,

    // Region configuration (programmable via Security Registers block)
    input  wire [NUM_REGIONS*`ADDR_WIDTH-1:0] region_base,
    input  wire [NUM_REGIONS*`ADDR_WIDTH-1:0] region_limit,
    input  wire [NUM_REGIONS-1:0]             region_wr_allow,   // 1 = writes allowed
    input  wire [NUM_REGIONS-1:0]             region_priv_only,  // 1 = privileged access only
    input  wire [NUM_REGIONS-1:0]             region_valid,      // 1 = region active

    output reg                                event_valid,
    output reg  [2:0]                         event_type,
    output reg  [`PC_WIDTH-1:0]               event_pc,
    output reg  [`DATA_WIDTH-1:0]             event_data
);

    integer i;
    reg in_any_region;
    reg perm_ok;
    reg [`ADDR_WIDTH-1:0] base_i, limit_i;

    always @(*) begin
        in_any_region = 1'b0;
        perm_ok       = 1'b0;
        for (i = 0; i < NUM_REGIONS; i = i + 1) begin
            base_i  = region_base [i*`ADDR_WIDTH +: `ADDR_WIDTH];
            limit_i = region_limit[i*`ADDR_WIDTH +: `ADDR_WIDTH];
            if (region_valid[i] &&
                mem_addr >= base_i && mem_addr <= limit_i) begin
                in_any_region = 1'b1;
                // permission check for the matching region
                if ((mem_we && !region_wr_allow[i]) ||
                    (region_priv_only[i] && !priv_mode)) begin
                    perm_ok = 1'b0;
                end else begin
                    perm_ok = 1'b1;
                end
            end
        end
    end

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            event_valid <= 1'b0;
            event_type  <= `EVT_NONE;
            event_pc    <= {`PC_WIDTH{1'b0}};
            event_data  <= {`DATA_WIDTH{1'b0}};
        end else if (enable && mem_req) begin
            if (!in_any_region) begin
                event_valid <= 1'b1;
                event_type  <= `EVT_MEM_OOB;
                event_pc    <= pc;
                event_data  <= mem_addr;
            end else if (!perm_ok) begin
                event_valid <= 1'b1;
                event_type  <= `EVT_MEM_PERM;
                event_pc    <= pc;
                event_data  <= mem_we ? mem_wdata : mem_addr;
            end else begin
                event_valid <= 1'b0;
                event_type  <= `EVT_NONE;
            end
        end else begin
            event_valid <= 1'b0;
            event_type  <= `EVT_NONE;
        end
    end

endmodule
