//=============================================================================
// File   : secure_mode_controller.v
// Module : secure_mode_controller
// Function:
//   4-state FSM (NORMAL -> WARNING -> SECURE -> LOCKDOWN) driven by the
//   cumulative threat score against three programmable thresholds.
//   - NORMAL    : score < thr_warning
//   - WARNING   : thr_warning <= score < thr_secure        (raise IRQ only)
//   - SECURE    : thr_secure  <= score < thr_lockdown       (assert secure_mode,
//                                                             restrict ops)
//   - LOCKDOWN  : score >= thr_lockdown                     (assert system
//                                                             reset/halt request,
//                                                             sticky until SW ack)
//   LOCKDOWN is sticky: only a software-issued sm_ack (after score_clear)
//   can return the FSM to NORMAL, to prevent an attacker from simply waiting
//   out the decay to escape lockdown.
//=============================================================================
`include "arhtde_defines.vh"

module secure_mode_controller (
    input  wire                     clk,
    input  wire                     rst_n,
    input  wire                     enable,

    input  wire [`SCORE_WIDTH-1:0]  threat_score,
    input  wire [`SCORE_WIDTH-1:0]  thr_warning,
    input  wire [`SCORE_WIDTH-1:0]  thr_secure,
    input  wire [`SCORE_WIDTH-1:0]  thr_lockdown,

    input  wire                     sm_ack,        // software acknowledge to leave LOCKDOWN

    output reg  [1:0]               state,
    output reg                      secure_mode_o,     // 1 in SECURE or LOCKDOWN
    output reg                      lockdown_req_o,    // 1 in LOCKDOWN (drive system reset/halt)
    output reg                      warning_o          // 1 in WARNING or above
);

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            state <= `SM_NORMAL;
        end else if (enable) begin
            case (state)
                `SM_NORMAL:
                    if (threat_score >= thr_lockdown)      state <= `SM_LOCKDOWN;
                    else if (threat_score >= thr_secure)   state <= `SM_SECURE;
                    else if (threat_score >= thr_warning)  state <= `SM_WARNING;
                    else                                    state <= `SM_NORMAL;

                `SM_WARNING:
                    if (threat_score >= thr_lockdown)      state <= `SM_LOCKDOWN;
                    else if (threat_score >= thr_secure)   state <= `SM_SECURE;
                    else if (threat_score < thr_warning)   state <= `SM_NORMAL;
                    else                                    state <= `SM_WARNING;

                `SM_SECURE:
                    if (threat_score >= thr_lockdown)      state <= `SM_LOCKDOWN;
                    else if (threat_score < thr_secure)    state <= `SM_WARNING;
                    else                                    state <= `SM_SECURE;

                `SM_LOCKDOWN:
                    // sticky: requires explicit software ack to exit
                    if (sm_ack)                             state <= `SM_NORMAL;
                    else                                     state <= `SM_LOCKDOWN;

                default: state <= `SM_NORMAL;
            endcase
        end
    end

    always @(*) begin
        secure_mode_o  = (state == `SM_SECURE) || (state == `SM_LOCKDOWN);
        lockdown_req_o = (state == `SM_LOCKDOWN);
        warning_o      = (state != `SM_NORMAL);
    end

endmodule
