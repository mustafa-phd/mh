use marbhttp_header_secure::SliceSink;
use std::hint::black_box;

fn main() {
    let mut vec_sink = Vec::with_capacity(1024);
    let n1 = bench::bytesink_mono::exercise_bytesink_encoders(black_box(&mut vec_sink));

    let mut raw = [0u8; 2048];
    let mut slice_sink = SliceSink::new(&mut raw);
    let n2 = bench::bytesink_mono::exercise_bytesink_encoders(black_box(&mut slice_sink));

    let mut wrap_sink = bench::bytesink_mono::WrapperSink::new();
    let n3 = bench::bytesink_mono::exercise_bytesink_encoders(black_box(&mut wrap_sink));

    assert_eq!(n1, n2);
    assert_eq!(n1, n3);
    assert_eq!(vec_sink.as_slice(), slice_sink.as_slice());
    assert_eq!(vec_sink.as_slice(), wrap_sink.as_slice());
    println!("bytesink_3sinks written={n1} len={} writes={}", black_box(vec_sink.len()), wrap_sink.writes());
}
