pub fn bidi_stream(bidi: &[(u64, Vec<u8>, bool)], id: u64) -> (Vec<u8>, bool) {
    bidi.iter().filter(|(s, _, _)| *s == id).fold((Vec::new(), false), |(mut o, f), (_, b, fin)| {
        o.extend_from_slice(b);
        (o, f || *fin)
    })
}
