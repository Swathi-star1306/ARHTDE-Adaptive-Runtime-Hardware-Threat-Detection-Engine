//=============================================================================
// File   : arhtde_top.v
// Module : arhtde_top  (Adaptive Runtime Hardware Threat Detection Engine)
// Function:
//   Top-level integration of all ARHTDE sub-blocks. Connects non-intrusively
//   to an embedded processor's instruction/data/branch monitor taps, and to
//   the system bus via a CSR (APB-like) port for configuration/status.
//=============================================================================
`include "arhtde_defines.vh"

module arhtde_top #(
    parameter NUM_REGIONS   = 4,
    parameter NUM_LEGAL_OPS = 8
)(
    input  wire                          clk,
    input  wire                          rst_n,

    // ---------------- Processor monitor taps (read-only, non-intrusive) ----
    input  wire [`INSTR_WIDTH-1:0]       instr,
    input  wire [`PC_WIDTH-1:0]          pc,
    input  wire                          instr_valid,
    input  wire                          priv_mode,
    input  wire                          instr_is_priv,
    input  wire [6:0]                    opcode_field,

    input  wire                          mem_req,
    input  wire                          mem_we,
    input  wire [`ADDR_WIDTH-1:0]        mem_addr,
    input  wire [`DATA_WIDTH-1:0]        mem_wdata,

    input  wire                          branch_taken,
    input  wire [`PC_WIDTH-1:0]          branch_target,

    // ---------------- CSR / configuration bus (APB-like) --------------------
    input  wire                          psel,
    input  wire                          penable,
    input  wire                          pwrite,
    input  wire [11:0]                   paddr,
    input  wire [31:0]                   pwdata,
    output wire [31:0]                   prdata,

    // ---------------- Attack log readout ------------------------------------
    input  wire                          log_rd_en,
    output wire [`LOG_ENTRY_WIDTH-1:0]   log_rd_data,
    output wire                          log_empty,
    output wire                          log_overflow,

    // ---------------- IRQ control -------------------------------------------
    input  wire [3:0]                    irq_mask,
    input  wire [3:0]                    irq_clear,
    output wire                          irq_o,

    // ---------------- Software ack to exit LOCKDOWN -------------------------
    input  wire                          sm_ack,

    // ---------------- System-facing outputs ----------------------------------
    output wire                          secure_mode_o,
    output wire                          lockdown_req_o, // tie to system reset/halt logic
    output wire [`SCORE_WIDTH-1:0]       threat_score_o
);

    // ---- config wires from security_registers ----
    wire                               global_enable;
    wire [`SCORE_WIDTH-1:0]            thr_warning, thr_secure, thr_lockdown;
    wire [8*`WEIGHT_WIDTH-1:0]         weight_table;
    wire                               score_clear;
    wire [NUM_REGIONS*`ADDR_WIDTH-1:0] region_base, region_limit;
    wire [NUM_REGIONS-1:0]             region_wr_allow, region_priv_only, region_valid;
    wire [`PC_WIDTH-1:0]               code_base, code_limit;
    wire [NUM_LEGAL_OPS*7-1:0]         legal_opcode_table;

    wire [`SCORE_WIDTH-1:0]            threat_score;
    wire [1:0]                         sm_state;
    wire [`LOG_DEPTH_LOG2:0]           log_count;

    assign threat_score_o = threat_score;

    // ---- Instruction Monitor ----
    wire im_evt_valid; wire [2:0] im_evt_type;
    wire [`PC_WIDTH-1:0] im_evt_pc; wire [`DATA_WIDTH-1:0] im_evt_data;

    instruction_monitor #(.NUM_LEGAL_OPS(NUM_LEGAL_OPS)) u_instr_mon (
        .clk(clk), .rst_n(rst_n), .enable(global_enable),
        .instr(instr), .pc(pc), .instr_valid(instr_valid),
        .priv_mode(priv_mode), .instr_is_priv(instr_is_priv),
        .opcode_field(opcode_field), .legal_opcode_table(legal_opcode_table),
        .event_valid(im_evt_valid), .event_type(im_evt_type),
        .event_pc(im_evt_pc), .event_data(im_evt_data)
    );

    // ---- Memory Firewall ----
    wire mf_evt_valid; wire [2:0] mf_evt_type;
    wire [`PC_WIDTH-1:0] mf_evt_pc; wire [`DATA_WIDTH-1:0] mf_evt_data;

    memory_firewall #(.NUM_REGIONS(NUM_REGIONS)) u_mem_fw (
        .clk(clk), .rst_n(rst_n), .enable(global_enable),
        .mem_req(mem_req), .mem_we(mem_we), .priv_mode(priv_mode),
        .mem_addr(mem_addr), .mem_wdata(mem_wdata), .pc(pc),
        .region_base(region_base), .region_limit(region_limit),
        .region_wr_allow(region_wr_allow), .region_priv_only(region_priv_only),
        .region_valid(region_valid),
        .event_valid(mf_evt_valid), .event_type(mf_evt_type),
        .event_pc(mf_evt_pc), .event_data(mf_evt_data)
    );

    // ---- Control Flow Checker ----
    wire cf_evt_valid; wire [2:0] cf_evt_type;
    wire [`PC_WIDTH-1:0] cf_evt_pc; wire [`DATA_WIDTH-1:0] cf_evt_data;

    control_flow_checker u_cf_chk (
        .clk(clk), .rst_n(rst_n), .enable(global_enable),
        .branch_taken(branch_taken), .branch_target(branch_target), .pc(pc),
        .code_base(code_base), .code_limit(code_limit),
        .event_valid(cf_evt_valid), .event_type(cf_evt_type),
        .event_pc(cf_evt_pc), .event_data(cf_evt_data)
    );

    // ---- Threat Score Engine ----
    wire log_evt_valid; wire [2:0] log_evt_type;
    wire [`PC_WIDTH-1:0] log_evt_pc; wire [`DATA_WIDTH-1:0] log_evt_data;
    wire [`SCORE_WIDTH-1:0] log_evt_score;

    threat_score_engine u_score_eng (
        .clk(clk), .rst_n(rst_n), .enable(global_enable),
        .im_evt_valid(im_evt_valid), .im_evt_type(im_evt_type), .im_evt_pc(im_evt_pc), .im_evt_data(im_evt_data),
        .mf_evt_valid(mf_evt_valid), .mf_evt_type(mf_evt_type), .mf_evt_pc(mf_evt_pc), .mf_evt_data(mf_evt_data),
        .cf_evt_valid(cf_evt_valid), .cf_evt_type(cf_evt_type), .cf_evt_pc(cf_evt_pc), .cf_evt_data(cf_evt_data),
        .weight_table(weight_table), .score_clear(score_clear),
        .threat_score(threat_score),
        .log_evt_valid(log_evt_valid), .log_evt_type(log_evt_type),
        .log_evt_pc(log_evt_pc), .log_evt_data(log_evt_data), .log_evt_score(log_evt_score)
    );

    // ---- Attack Logger ----
    attack_logger u_logger (
        .clk(clk), .rst_n(rst_n), .enable(global_enable),
        .log_evt_valid(log_evt_valid), .log_evt_type(log_evt_type),
        .log_evt_pc(log_evt_pc), .log_evt_data(log_evt_data), .log_evt_score(log_evt_score),
        .rd_en(log_rd_en), .rd_data(log_rd_data),
        .log_empty(log_empty), .log_overflow(log_overflow), .log_count(log_count)
    );

    // ---- Secure Mode Controller ----
    wire warning_lvl, secure_lvl, lockdown_lvl;

    secure_mode_controller u_sm_ctrl (
        .clk(clk), .rst_n(rst_n), .enable(global_enable),
        .threat_score(threat_score),
        .thr_warning(thr_warning), .thr_secure(thr_secure), .thr_lockdown(thr_lockdown),
        .sm_ack(sm_ack),
        .state(sm_state),
        .secure_mode_o(secure_mode_o), .lockdown_req_o(lockdown_req_o), .warning_o(warning_lvl)
    );
    assign secure_lvl   = (sm_state == `SM_SECURE)   || (sm_state == `SM_LOCKDOWN);
    assign lockdown_lvl = (sm_state == `SM_LOCKDOWN);

    // ---- Interrupt Controller ----
    interrupt_controller u_irq_ctrl (
        .clk(clk), .rst_n(rst_n), .enable(global_enable),
        .log_evt_valid(log_evt_valid),
        .warning_level(warning_lvl), .secure_level(secure_lvl), .lockdown_level(lockdown_lvl),
        .irq_mask(irq_mask), .irq_clear(irq_clear),
        .irq_cause(), .irq_o(irq_o)
    );

    // ---- Security Registers (CSR block) ----
    security_registers #(.NUM_REGIONS(NUM_REGIONS), .NUM_LEGAL_OPS(NUM_LEGAL_OPS)) u_sec_regs (
        .clk(clk), .rst_n(rst_n),
        .psel(psel), .penable(penable), .pwrite(pwrite), .paddr(paddr),
        .pwdata(pwdata), .prdata(prdata),
        .threat_score_in(threat_score), .secure_state_in(sm_state),
        .log_empty_in(log_empty), .log_overflow_in(log_overflow), .log_count_in(log_count),
        .global_enable(global_enable),
        .thr_warning(thr_warning), .thr_secure(thr_secure), .thr_lockdown(thr_lockdown),
        .weight_table(weight_table), .score_clear(score_clear),
        .region_base(region_base), .region_limit(region_limit),
        .region_wr_allow(region_wr_allow), .region_priv_only(region_priv_only), .region_valid(region_valid),
        .code_base(code_base), .code_limit(code_limit),
        .legal_opcode_table(legal_opcode_table)
    );

endmodule
