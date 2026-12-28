use std::hint::black_box;

fn main() {
    let mut sink = Vec::with_capacity(1024);
    let written = bench::bytesink_mono::exercise_bytesink_encoders(black_box(&mut sink));
    println!("bytesink_1sink written={written} len={}", black_box(sink.len()));
}
