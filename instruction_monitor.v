//=============================================================================
// File   : instruction_monitor.v
// Module : instruction_monitor
// Detects:
//   1) Illegal / undefined opcodes (opcode not present in legal_opcode table)
//   2) Privileged instruction executed while processor is in user mode
//=============================================================================
`include "arhtde_defines.vh"

module instruction_monitor #(
    parameter NUM_LEGAL_OPS = 8
)(
    input  wire                          clk,
    input  wire                          rst_n,
    input  wire                          enable,

    input  wire [`INSTR_WIDTH-1:0]       instr,        // fetched instruction
    input  wire [`PC_WIDTH-1:0]          pc,
    input  wire                          instr_valid,
    input  wire                          priv_mode,     // 1 = privileged/kernel, 0 = user
    input  wire                          instr_is_priv, // decoded: this instr requires priv mode

    // configuration: bitmap is not scalable for real opcode space, so instead
    // we accept a "legal opcode class" check via a simple range/whitelist port
    input  wire [6:0]                    opcode_field,  // e.g. instr[6:0] for RISC-V-like encoding
    input  wire [NUM_LEGAL_OPS*7-1:0]    legal_opcode_table,

    output reg                           event_valid,
    output reg  [2:0]                    event_type,
    output reg  [`PC_WIDTH-1:0]          event_pc,
    output reg  [`DATA_WIDTH-1:0]        event_data
);

    integer i;
    reg opcode_match;

    always @(*) begin
        opcode_match = 1'b0;
        for (i = 0; i < NUM_LEGAL_OPS; i = i + 1) begin
            if (opcode_field == legal_opcode_table[i*7 +: 7])
                opcode_match = 1'b1;
        end
    end

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            event_valid <= 1'b0;
            event_type  <= `EVT_NONE;
            event_pc    <= {`PC_WIDTH{1'b0}};
            event_data  <= {`DATA_WIDTH{1'b0}};
        end else if (enable && instr_valid) begin
            if (!opcode_match) begin
                event_valid <= 1'b1;
                event_type  <= `EVT_ILLEGAL_INSTR;
                event_pc    <= pc;
                event_data  <= instr;
            end else if (instr_is_priv && !priv_mode) begin
                event_valid <= 1'b1;
                event_type  <= `EVT_PRIV_VIOL;
                event_pc    <= pc;
                event_data  <= instr;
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
