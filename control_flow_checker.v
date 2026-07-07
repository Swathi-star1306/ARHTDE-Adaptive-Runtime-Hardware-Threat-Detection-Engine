//=============================================================================
// File   : control_flow_checker.v
// Module : control_flow_checker
// Detects:
//   1) Illegal jump/branch target (target address outside the valid code
//      region, e.g. jump into data/stack memory -> classic ROP/code-injection
//      indicator)
//   2) Abnormal repeated jump to the SAME target address within a short
//      window -> possible fault-injection / glitching attack signature
//=============================================================================
`include "arhtde_defines.vh"

module control_flow_checker #(
    parameter REPEAT_THRESHOLD = 4,   // # of identical jumps within window -> flag
    parameter WINDOW_CYCLES    = 64   // observation window length in cycles
)(
    input  wire                       clk,
    input  wire                       rst_n,
    input  wire                       enable,

    input  wire                       branch_taken,   // asserted when a branch/jump executes
    input  wire [`PC_WIDTH-1:0]       branch_target,
    input  wire [`PC_WIDTH-1:0]       pc,

    // Valid code region (programmable)
    input  wire [`PC_WIDTH-1:0]       code_base,
    input  wire [`PC_WIDTH-1:0]       code_limit,

    output reg                        event_valid,
    output reg  [2:0]                 event_type,
    output reg  [`PC_WIDTH-1:0]       event_pc,
    output reg  [`DATA_WIDTH-1:0]     event_data
);

    wire target_in_range = (branch_target >= code_base) &&
                            (branch_target <= code_limit);

    // ---- repeated-jump detector -------------------------------------------
    reg [`PC_WIDTH-1:0] last_target;
    reg [7:0]           repeat_count;
    reg [15:0]          window_cnt;

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            last_target  <= {`PC_WIDTH{1'b0}};
            repeat_count <= 8'd0;
            window_cnt   <= 16'd0;
        end else if (enable) begin
            if (window_cnt >= WINDOW_CYCLES) begin
                window_cnt   <= 16'd0;
                repeat_count <= 8'd0;
            end else if (branch_taken) begin
                window_cnt <= window_cnt + 1'b1;
                if (branch_target == last_target)
                    repeat_count <= repeat_count + 1'b1;
                else begin
                    repeat_count <= 8'd1;
                    last_target  <= branch_target;
                end
            end else begin
                window_cnt <= window_cnt + 1'b1;
            end
        end
    end

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            event_valid <= 1'b0;
            event_type  <= `EVT_NONE;
            event_pc    <= {`PC_WIDTH{1'b0}};
            event_data  <= {`DATA_WIDTH{1'b0}};
        end else if (enable && branch_taken) begin
            if (!target_in_range) begin
                event_valid <= 1'b1;
                event_type  <= `EVT_CTRL_FLOW;
                event_pc    <= pc;
                event_data  <= branch_target;
            end else if (repeat_count >= REPEAT_THRESHOLD) begin
                event_valid <= 1'b1;
                event_type  <= `EVT_CTRL_REPEAT;
                event_pc    <= pc;
                event_data  <= branch_target;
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
