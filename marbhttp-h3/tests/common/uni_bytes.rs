pub fn uni_bytes(uni: &[(u64, Vec<u8>)], id: u64) -> Vec<u8> {
    uni.iter().filter(|(s, _)| *s == id).flat_map(|(_, b)| b.iter().copied()).collect()
}
