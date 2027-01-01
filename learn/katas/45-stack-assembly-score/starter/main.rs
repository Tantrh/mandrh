/// Computes Summit Chef assembly score from seated slabs, completed stacks, and pepper reserve.
pub fn burger_assembly_score(slabs_seated: u32, stacks_complete: u32, pepper_left: u32) -> u32 {
    let _ = (slabs_seated, stacks_complete, pepper_left);
    0
}

#[cfg(test)]
mod tests {
    use super::burger_assembly_score;

    #[test]
    fn scores_chef_stack_assembly_and_pepper_reserve() {
        assert_eq!(burger_assembly_score(0, 0, 0), 0);
        assert_eq!(burger_assembly_score(4, 1, 2), 1180);
        assert_eq!(burger_assembly_score(u32::MAX, u32::MAX, u32::MAX), u32::MAX);
    }
}

fn main() {}
