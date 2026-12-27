pub fn rpc_cap_negotiated(client_caps: u64, host_caps: u64, opcode: u16) -> bool {
    const CAP_FLAG: u64 = 1u64 << 37;
    (client_caps & CAP_FLAG) != 0 && (host_caps & CAP_FLAG) != 0 && (0x0D90..=0x0D96).contains(&opcode)
}

#[test]
fn enforces_adr0033_rpc_capability_bit_and_opcode_range() {
    const CAP_FLAG: u64 = 1u64 << 37;
    assert!(rpc_cap_negotiated(CAP_FLAG, CAP_FLAG, 0x0D90));
    assert!(rpc_cap_negotiated(CAP_FLAG, CAP_FLAG, 0x0D96));
    assert!(!rpc_cap_negotiated(0, CAP_FLAG, 0x0D90));
    assert!(!rpc_cap_negotiated(CAP_FLAG, 0, 0x0D90));
    assert!(!rpc_cap_negotiated(CAP_FLAG, CAP_FLAG, 0x0D8F));
    assert!(!rpc_cap_negotiated(CAP_FLAG, CAP_FLAG, 0x0D97));
}
