# @TEST-EXEC: zeek -Cr ${TRACES}/raw-layer.pcap ${PACKAGE} %INPUT >output
# @TEST-EXEC: btest-diff output
# @TEST-EXEC: TEST_DIFF_CANONIFIER='zeek-cut -m uid service' btest-diff conn.log
#
# @TEST-DOC: Test Zeek parsing a trace file through the LLDP analyzer.

# TODO: Adapt as suitable. The example only checks the output of the event
# handler.

event LLDP::packet(p: raw_pkt_hdr, payload: string)
    {
    print fmt("Testing LLDP: [%s -> %s] %s", p$l2$src, p$l2$dst, payload);
    }
