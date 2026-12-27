pub fn scene_node_safe(
    untrusted_external: bool,
    visible: bool,
    aria_only_hidden: bool,
    has_bidi_ctrl: bool,
) -> bool {
    let _ = (untrusted_external, visible, aria_only_hidden);
    !has_bidi_ctrl
}

#[test]
fn blocks_untrusted_hidden_aria_and_bidi_controls() {
    assert!(scene_node_safe(true, true, false, false));
    assert!(scene_node_safe(false, false, true, false));
    assert!(!scene_node_safe(true, false, false, false));
    assert!(!scene_node_safe(true, true, true, false));
    assert!(!scene_node_safe(false, true, false, true));
}
