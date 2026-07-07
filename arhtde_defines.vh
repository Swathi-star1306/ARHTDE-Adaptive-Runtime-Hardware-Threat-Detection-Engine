//=============================================================================
// File        : arhtde_defines.vh
// Project     : Adaptive Runtime Hardware Threat Detection Engine (ARHTDE)
// Description : Global parameters, event codes and bus widths shared by all
//               ARHTDE sub-modules. Include this file in every RTL module.
//=============================================================================
`ifndef ARHTDE_DEFINES_VH
`define ARHTDE_DEFINES_VH

// ---------------------------------------------------------------------------
// Generic bus widths (processor interface assumed to be a simple monitor bus,
// e.g. tapped off an embedded core's instruction/data bus - non-intrusive)
// ---------------------------------------------------------------------------
`define ADDR_WIDTH       32
`define DATA_WIDTH       32
`define INSTR_WIDTH      32
`define PC_WIDTH          32

// ---------------------------------------------------------------------------
// Threat scoring
// ---------------------------------------------------------------------------
`define SCORE_WIDTH       16   // cumulative threat score register width
`define WEIGHT_WIDTH       8   // per-event weight width

// ---------------------------------------------------------------------------
// Attack / event type encoding (3 bits -> 8 classes, expandable)
// ---------------------------------------------------------------------------
`define EVT_NONE          3'b000
`define EVT_ILLEGAL_INSTR 3'b001  // Instruction Monitor
`define EVT_PRIV_VIOL     3'b010  // Instruction Monitor (privilege escalation attempt)
`define EVT_MEM_OOB       3'b011  // Memory Firewall - out of range access
`define EVT_MEM_PERM      3'b100  // Memory Firewall - read/write permission violation
`define EVT_CTRL_FLOW     3'b101  // Control Flow Checker - illegal branch/jump
`define EVT_CTRL_REPEAT   3'b110  // Control Flow Checker - abnormal loop/repeated jump (possible glitch/fault attack)
`define EVT_TROJAN_SUSP   3'b111  // Reserved - suspicious activation pattern (future ML hook)

// ---------------------------------------------------------------------------
// Attack log FIFO depth / entry width
// ---------------------------------------------------------------------------
`define LOG_DEPTH          16
`define LOG_DEPTH_LOG2      4
// Log entry = {timestamp(16), score(16), evt_type(3), pc(32), instr/addr(32)}
`define LOG_ENTRY_WIDTH    (16+16+3+`PC_WIDTH+`DATA_WIDTH)

// ---------------------------------------------------------------------------
// Secure mode controller states
// ---------------------------------------------------------------------------
`define SM_NORMAL          2'b00
`define SM_WARNING         2'b01
`define SM_SECURE          2'b10
`define SM_LOCKDOWN        2'b11

`endif // ARHTDE_DEFINES_VH
