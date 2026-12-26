use marbhttp_body::form::{FormError, FormStep, FormStreamDecoder};

pub type Fields = Vec<(Vec<u8>, Vec<u8>)>;

pub fn drive_form_chunked<D: FormStreamDecoder>(dec: &mut D, input: &[u8], chunk_size: usize) -> Result<Fields, FormError> {
    let (mut fields, mut name, mut val, mut pos) = (Vec::new(), Vec::new(), Vec::new(), 0usize);
    while pos < input.len() {
        let (end, mut cur) = ((pos + chunk_size).min(input.len()), pos);
        while cur < end {
            match dec.step(&input[cur..end])? {
                FormStep::Name { data, consumed } => {
                    name.extend_from_slice(data);
                    cur += consumed;
                }
                FormStep::Value { data, consumed } => {
                    val.extend_from_slice(data);
                    cur += consumed;
                }
                FormStep::FieldEnd { consumed } => {
                    fields.push((core::mem::take(&mut name), core::mem::take(&mut val)));
                    cur += consumed;
                }
                FormStep::End { .. } => break,
                FormStep::Incomplete { consumed } => {
                    cur += consumed;
                    assert_eq!(cur, end, "Incomplete must consume to end of chunk");
                    break;
                }
            }
        }
        pos = end;
    }
    loop {
        match dec.finish()? {
            FormStep::Name { data, .. } => name.extend_from_slice(data),
            FormStep::Value { data, .. } => val.extend_from_slice(data),
            FormStep::FieldEnd { .. } => fields.push((core::mem::take(&mut name), core::mem::take(&mut val))),
            FormStep::End { .. } => break,
            FormStep::Incomplete { .. } => panic!("unexpected Incomplete from finish"),
        }
    }
    assert!(dec.is_done());
    Ok(fields)
}
