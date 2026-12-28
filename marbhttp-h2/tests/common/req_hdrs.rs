pub fn get4<'a>(auth: &'a [u8], path: &'a [u8]) -> [(&'a [u8], &'a [u8]); 4] {
    [(b":method", b"GET"), (b":scheme", b"https"), (b":authority", auth), (b":path", path)]
}

pub fn get5<'a>(auth: &'a [u8], path: &'a [u8], k: &'a [u8], v: &'a [u8]) -> [(&'a [u8], &'a [u8]); 5] {
    [(b":method", b"GET"), (b":scheme", b"https"), (b":authority", auth), (b":path", path), (k, v)]
}
