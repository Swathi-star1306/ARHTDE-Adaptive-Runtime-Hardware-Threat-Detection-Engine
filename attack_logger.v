//=============================================================================
// File   : attack_logger.v
// Module : attack_logger
// Function:
//   Circular log buffer (depth = LOG_DEPTH) that records every event
//   forwarded by the Threat Score Engine: {timestamp, score, evt_type, pc,
//   data}. Software reads entries out one at a time via a simple
//   read-pointer + read_en handshake (register-mapped by Security Registers
//   / top-level CSR block). Overflow simply wraps (oldest entry overwritten)
//   and is flagged so software knows history was lost.
//=============================================================================
`include "arhtde_defines.vh"

module attack_logger (
    input  wire                          clk,
    input  wire                          rst_n,
    input  wire                          enable,

    input  wire                          log_evt_valid,
    input  wire [2:0]                    log_evt_type,
    input  wire [`PC_WIDTH-1:0]          log_evt_pc,
    input  wire [`DATA_WIDTH-1:0]        log_evt_data,
    input  wire [`SCORE_WIDTH-1:0]       log_evt_score,

    // Software read interface
    input  wire                          rd_en,
    output reg  [`LOG_ENTRY_WIDTH-1:0]   rd_data,
    output reg                           log_empty,
    output reg                           log_overflow,
    output reg  [`LOG_DEPTH_LOG2:0]      log_count
);

    reg [`LOG_ENTRY_WIDTH-1:0] mem [0:`LOG_DEPTH-1];
    reg [`LOG_DEPTH_LOG2-1:0]  wr_ptr, rd_ptr;
    reg [15:0]                 timestamp_cnt;

    // free running timestamp counter
    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) timestamp_cnt <= 16'd0;
        else if (enable) timestamp_cnt <= timestamp_cnt + 1'b1;
    end

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            wr_ptr       <= {`LOG_DEPTH_LOG2{1'b0}};
            rd_ptr       <= {`LOG_DEPTH_LOG2{1'b0}};
            log_count    <= {(`LOG_DEPTH_LOG2+1){1'b0}};
            log_overflow <= 1'b0;
            log_empty    <= 1'b1;
            rd_data      <= {`LOG_ENTRY_WIDTH{1'b0}};
        end else if (enable) begin
            // ---- write side ----
            if (log_evt_valid) begin
                mem[wr_ptr] <= {timestamp_cnt, log_evt_score, log_evt_type,
                                 log_evt_pc, log_evt_data};
                wr_ptr <= wr_ptr + 1'b1;
                if (log_count == `LOG_DEPTH) begin
                    log_overflow <= 1'b1;
                    rd_ptr <= rd_ptr + 1'b1; // drop oldest
                end else begin
                    log_count <= log_count + 1'b1;
                end
            end
            // ---- read side ----
            if (rd_en && log_count != 0) begin
                rd_data <= mem[rd_ptr];
                rd_ptr  <= rd_ptr + 1'b1;
                log_count <= log_evt_valid ? log_count : log_count - 1'b1;
            end
            log_empty <= (log_count == 0);
        end
    end

endmodule
