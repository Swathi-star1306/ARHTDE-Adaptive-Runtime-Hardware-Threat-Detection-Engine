//=============================================================================
// File   : interrupt_controller.v
// Module : interrupt_controller
// Function:
//   Latches and prioritizes interrupt sources from the security engine into
//   a single processor IRQ line plus a readable/clearable cause register,
//   so the embedded core's existing interrupt input can be reused without
//   any architectural modification.
//   Sources (bit position = priority, bit3 highest):
//     [0] new attack log entry available
//     [1] WARNING state entered
//     [2] SECURE state entered
//     [3] LOCKDOWN state entered (highest priority, non-maskable)
//=============================================================================
`include "arhtde_defines.vh"

module interrupt_controller (
    input  wire        clk,
    input  wire         rst_n,
    input  wire         enable,

    input  wire         log_evt_valid,
    input  wire         warning_level,
    input  wire         secure_level,
    input  wire         lockdown_level,

    // software CSR interface
    input  wire [3:0]   irq_mask,     // 1 = enabled (bit3 ignored, lockdown is NMI)
    input  wire [3:0]   irq_clear,    // write-1-to-clear pulse per source

    output reg  [3:0]   irq_cause,    // sticky cause bits, level-detected (rising edge latched)
    output reg          irq_o
);

    reg log_evt_valid_d, warning_d, secure_d, lockdown_d;

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            log_evt_valid_d <= 1'b0;
            warning_d       <= 1'b0;
            secure_d        <= 1'b0;
            lockdown_d      <= 1'b0;
        end else if (enable) begin
            log_evt_valid_d <= log_evt_valid;
            warning_d       <= warning_level;
            secure_d        <= secure_level;
            lockdown_d      <= lockdown_level;
        end
    end

    wire pulse_log   = log_evt_valid; // already a single-cycle pulse
    wire pulse_warn  = warning_level  && !warning_d;
    wire pulse_sec   = secure_level   && !secure_d;
    wire pulse_lock  = lockdown_level && !lockdown_d;

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            irq_cause <= 4'b0;
        end else if (enable) begin
            irq_cause[0] <= (irq_cause[0] | pulse_log)  & ~irq_clear[0];
            irq_cause[1] <= (irq_cause[1] | pulse_warn) & ~irq_clear[1];
            irq_cause[2] <= (irq_cause[2] | pulse_sec)  & ~irq_clear[2];
            irq_cause[3] <= (irq_cause[3] | pulse_lock) & ~irq_clear[3]; // NMI, mask ignored
        end
    end

    always @(*) begin
        irq_o = irq_cause[3] | // lockdown is non-maskable
                (|(irq_cause[2:0] & irq_mask[2:0]));
    end

endmodule
