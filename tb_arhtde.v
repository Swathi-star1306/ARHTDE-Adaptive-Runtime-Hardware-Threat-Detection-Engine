`timescale 1ns/1ps
`include "arhtde_defines.vh"

module tb_arhtde;

    reg clk = 0;
    reg rst_n = 0;

    reg [`INSTR_WIDTH-1:0] instr;
    reg [`PC_WIDTH-1:0]    pc;
    reg                    instr_valid;
    reg                    priv_mode;
    reg                    instr_is_priv;
    reg [6:0]              opcode_field;

    reg                    mem_req, mem_we;
    reg [`ADDR_WIDTH-1:0]  mem_addr;
    reg [`DATA_WIDTH-1:0]  mem_wdata;

    reg                    branch_taken;
    reg [`PC_WIDTH-1:0]    branch_target;

    reg            psel, penable, pwrite;
    reg [11:0]     paddr;
    reg [31:0]     pwdata;
    wire [31:0]    prdata;

    reg            log_rd_en;
    wire [`LOG_ENTRY_WIDTH-1:0] log_rd_data;
    wire           log_empty, log_overflow;

    reg  [3:0]     irq_mask, irq_clear;
    wire           irq_o;
    reg            sm_ack;

    wire           secure_mode_o, lockdown_req_o;
    wire [`SCORE_WIDTH-1:0] threat_score_o;

    always #5 clk = ~clk;

    arhtde_top dut (
        .clk(clk), .rst_n(rst_n),
        .instr(instr), .pc(pc), .instr_valid(instr_valid),
        .priv_mode(priv_mode), .instr_is_priv(instr_is_priv), .opcode_field(opcode_field),
        .mem_req(mem_req), .mem_we(mem_we), .mem_addr(mem_addr), .mem_wdata(mem_wdata),
        .branch_taken(branch_taken), .branch_target(branch_target),
        .psel(psel), .penable(penable), .pwrite(pwrite), .paddr(paddr), .pwdata(pwdata), .prdata(prdata),
        .log_rd_en(log_rd_en), .log_rd_data(log_rd_data), .log_empty(log_empty), .log_overflow(log_overflow),
        .irq_mask(irq_mask), .irq_clear(irq_clear), .irq_o(irq_o),
        .sm_ack(sm_ack),
        .secure_mode_o(secure_mode_o), .lockdown_req_o(lockdown_req_o), .threat_score_o(threat_score_o)
    );

    task apb_write(input [11:0] addr, input [31:0] data);
    begin
        @(posedge clk);
        psel = 1; pwrite = 1; paddr = addr; pwdata = data; penable = 0;
        @(posedge clk);
        penable = 1;
        @(posedge clk);
        psel = 0; penable = 0; pwrite = 0;
    end
    endtask

    initial begin
        instr=0; pc=0; instr_valid=0; priv_mode=0; instr_is_priv=0; opcode_field=0;
        mem_req=0; mem_we=0; mem_addr=0; mem_wdata=0;
        branch_taken=0; branch_target=0;
        psel=0; penable=0; pwrite=0; paddr=0; pwdata=0;
        log_rd_en=0; irq_mask=4'hF; irq_clear=4'h0; sm_ack=0;

        rst_n = 0;
        repeat (5) @(posedge clk);
        rst_n = 1;
        repeat (2) @(posedge clk);

        // configure: legal opcode 0 = 7'b0110011 (e.g. R-type), raise weights for fast test
        apb_write(12'h200, 32'h00000033); // legal_opcode_table[0] = 7'h33
        apb_write(12'h010, {8'd64,8'd64,8'd64,8'd64});  // weights[3:0] = 64 each
        apb_write(12'h014, {8'd64,8'd64,8'd64,8'd64});  // weights[7:4] = 64 each
        apb_write(12'h004, 32'd60);   // thr_warning
        apb_write(12'h008, 32'd120);  // thr_secure
        apb_write(12'h00C, 32'd180);  // thr_lockdown
        apb_write(12'h018, 32'h0000_0000); // code_base
        apb_write(12'h01C, 32'h0000_0FFF); // code_limit
        // Restrict region 0 to [0x0, 0x1000) so the OOB test address is rejected
        apb_write(12'h100, 32'h0000_0000); // region0 base
        apb_write(12'h104, 32'h0000_0FFF); // region0 limit
        apb_write(12'h108, 32'h0000_0007); // region0 attr: wr_allow=1,priv_only=1,valid=1
        apb_write(12'h118, 32'h0000_0000); // region1 attr: valid=0 (disable default-open region)
        apb_write(12'h128, 32'h0000_0000); // region2 attr: valid=0
        apb_write(12'h138, 32'h0000_0000); // region3 attr: valid=0

        // ---- Test 1: illegal instruction ----
        @(posedge clk); #1;
        instr = 32'h0000_0001; opcode_field = 7'h7F; instr_valid = 1; pc = 32'h100;
        @(posedge clk); #1;
        instr_valid = 0;
        repeat (3) @(posedge clk);
        $display("[T=%0t] After illegal instr: threat_score=%0d secure_mode=%0d", $time, threat_score_o, secure_mode_o);

        // ---- Test 2: memory out-of-bounds access ----
        @(posedge clk); #1;
        mem_req = 1; mem_we = 0; mem_addr = 32'hFFFF_0000; pc = 32'h104;
        @(posedge clk); #1;
        mem_req = 0;
        repeat (3) @(posedge clk);
        $display("[T=%0t] After mem OOB: threat_score=%0d secure_mode=%0d", $time, threat_score_o, secure_mode_o);

        // ---- Test 3: illegal control-flow jump (target outside code region) ----
        @(posedge clk); #1;
        branch_taken = 1; branch_target = 32'h0002_0000; pc = 32'h108;
        @(posedge clk); #1;
        branch_taken = 0;
        repeat (3) @(posedge clk);
        $display("[T=%0t] After ctrl-flow attack: threat_score=%0d secure_mode=%0d lockdown=%0d",
                  $time, threat_score_o, secure_mode_o, lockdown_req_o);

        // ---- Test 4: drain attack log ----
        log_rd_en = 1;
        repeat (4) @(posedge clk);
        log_rd_en = 0;
        $display("[T=%0t] log_empty=%0d log_overflow=%0d", $time, log_empty, log_overflow);

        // ---- Test 5: push score into LOCKDOWN, then ack to recover ----
        repeat (2) begin
            @(posedge clk); #1;
            branch_taken = 1; branch_target = 32'h0003_0000; pc = 32'h10C;
            @(posedge clk); #1;
            branch_taken = 0;
            repeat (2) @(posedge clk);
        end
        $display("[T=%0t] threat_score=%0d secure_mode=%0d lockdown_req=%0d irq=%0d",
                  $time, threat_score_o, secure_mode_o, lockdown_req_o, irq_o);

        if (lockdown_req_o) begin
            apb_write(12'h000, 32'h0000_0003); // global_enable=1, score_clear=1
            @(posedge clk); #1;
            sm_ack = 1;
            @(posedge clk); #1;
            sm_ack = 0;
            repeat (3) @(posedge clk);
            $display("[T=%0t] After SW ack/clear: threat_score=%0d secure_mode=%0d lockdown_req=%0d",
                      $time, threat_score_o, secure_mode_o, lockdown_req_o);
        end

        $display("TESTBENCH COMPLETE");
        $finish;
    end

    initial begin
        $dumpfile("tb_arhtde.vcd");
        $dumpvars(0, tb_arhtde);
    end



endmodule
