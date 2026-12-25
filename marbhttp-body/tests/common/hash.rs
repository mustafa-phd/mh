use core::hash::{Hash, Hasher};

pub fn assert_hash_eq<T: Hash + Eq + Clone + core::fmt::Debug>(v: T) {
    let mut h1 = std::collections::hash_map::DefaultHasher::new();
    let mut h2 = std::collections::hash_map::DefaultHasher::new();
    v.hash(&mut h1);
    v.clone().hash(&mut h2);
    assert_eq!(h1.finish(), h2.finish());
}
