//=============================================================================
// File   : threat_score_engine.v
// Module : threat_score_engine
// Function:
//   - Accepts simultaneous event flags from Instruction Monitor, Memory
//     Firewall and Control Flow Checker.
//   - Arbitrates (fixed priority: ctrl-flow > mem > instr) when more than
//     one fires in the same cycle, so exactly one event/cycle is forwarded
//     to the Attack Logger.
//   - Looks up a programmable per-event-type weight and adds it to a
//     saturating cumulative score register.
//   - Applies a slow periodic decay so transient/old events age out and the
//     score reflects *recent* behaviour (adaptive scoring, not just a
//     monotonic counter).
//=============================================================================
`include "arhtde_defines.vh"

module threat_score_engine #(
    parameter DECAY_PERIOD = 4096   // cycles between -1 decay steps
)(
    input  wire                       clk,
    input  wire                       rst_n,
    input  wire                       enable,

    // Instruction Monitor
    input  wire                       im_evt_valid,
    input  wire [2:0]                 im_evt_type,
    input  wire [`PC_WIDTH-1:0]        im_evt_pc,
    input  wire [`DATA_WIDTH-1:0]      im_evt_data,

    // Memory Firewall
    input  wire                       mf_evt_valid,
    input  wire [2:0]                 mf_evt_type,
    input  wire [`PC_WIDTH-1:0]        mf_evt_pc,
    input  wire [`DATA_WIDTH-1:0]      mf_evt_data,

    // Control Flow Checker
    input  wire                       cf_evt_valid,
    input  wire [2:0]                 cf_evt_type,
    input  wire [`PC_WIDTH-1:0]        cf_evt_pc,
    input  wire [`DATA_WIDTH-1:0]      cf_evt_data,

    // Programmable per-event weights, indexed by event_type (8 entries)
    input  wire [8*`WEIGHT_WIDTH-1:0] weight_table,

    input  wire                       score_clear,     // software clear (from Security Registers)

    output reg  [`SCORE_WIDTH-1:0]    threat_score,
    output reg                        log_evt_valid,   // arbitrated single event, to logger
    output reg  [2:0]                 log_evt_type,
    output reg  [`PC_WIDTH-1:0]       log_evt_pc,
    output reg  [`DATA_WIDTH-1:0]     log_evt_data,
    output reg  [`SCORE_WIDTH-1:0]    log_evt_score
);

    // ---- arbitration (combinational, fixed priority) ----------------------
    reg                    arb_valid;
    reg  [2:0]             arb_type;
    reg  [`PC_WIDTH-1:0]   arb_pc;
    reg  [`DATA_WIDTH-1:0] arb_data;

    always @(*) begin
        if (cf_evt_valid) begin
            arb_valid = 1'b1; arb_type = cf_evt_type; arb_pc = cf_evt_pc; arb_data = cf_evt_data;
        end else if (mf_evt_valid) begin
            arb_valid = 1'b1; arb_type = mf_evt_type; arb_pc = mf_evt_pc; arb_data = mf_evt_data;
        end else if (im_evt_valid) begin
            arb_valid = 1'b1; arb_type = im_evt_type; arb_pc = im_evt_pc; arb_data = im_evt_data;
        end else begin
            arb_valid = 1'b0; arb_type = `EVT_NONE; arb_pc = {`PC_WIDTH{1'b0}}; arb_data = {`DATA_WIDTH{1'b0}};
        end
    end

    wire [`WEIGHT_WIDTH-1:0] sel_weight = weight_table[arb_type*`WEIGHT_WIDTH +: `WEIGHT_WIDTH];

    // ---- decay timer --------------------------------------------------------
    reg [15:0] decay_cnt;
    wire       decay_tick = (decay_cnt == DECAY_PERIOD-1);

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n)
            decay_cnt <= 16'd0;
        else if (!enable || score_clear)
            decay_cnt <= 16'd0;
        else if (decay_tick)
            decay_cnt <= 16'd0;
        else
            decay_cnt <= decay_cnt + 1'b1;
    end

    // ---- score accumulation (saturating add, with decay) -------------------
    wire [`SCORE_WIDTH-1:0] add_val   = {{(`SCORE_WIDTH-`WEIGHT_WIDTH){1'b0}}, sel_weight};
    wire [`SCORE_WIDTH:0]   sum_ext   = {1'b0, threat_score} + {1'b0, add_val};
    wire [`SCORE_WIDTH-1:0] sum_sat   = sum_ext[`SCORE_WIDTH] ? {`SCORE_WIDTH{1'b1}} : sum_ext[`SCORE_WIDTH-1:0];

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            threat_score <= {`SCORE_WIDTH{1'b0}};
        end else if (score_clear) begin
            threat_score <= {`SCORE_WIDTH{1'b0}};
        end else if (enable) begin
            if (arb_valid)
                threat_score <= sum_sat;
            else if (decay_tick && threat_score != 0)
                threat_score <= threat_score - 1'b1;
        end
    end

    // ---- pipeline arbitrated event + resulting score to the logger ---------
    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            log_evt_valid <= 1'b0;
            log_evt_type  <= `EVT_NONE;
            log_evt_pc    <= {`PC_WIDTH{1'b0}};
            log_evt_data  <= {`DATA_WIDTH{1'b0}};
            log_evt_score <= {`SCORE_WIDTH{1'b0}};
        end else if (enable && arb_valid) begin
            log_evt_valid <= 1'b1;
            log_evt_type  <= arb_type;
            log_evt_pc    <= arb_pc;
            log_evt_data  <= arb_data;
            log_evt_score <= sum_sat;
        end else begin
            log_evt_valid <= 1'b0;
        end
    end

endmodule
