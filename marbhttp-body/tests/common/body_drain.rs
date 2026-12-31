use alloc::vec::Vec;
use marbhttp_body::{Body, BodyFrame};

pub fn assert_send<T: Send>() {}

pub fn drain_body_data<B: Body>(mut body: B) -> Result<Vec<u8>, B::Error>
where
    B::Data: AsRef<[u8]>,
{
    let mut out = Vec::new();
    while let Some(frame) = body.next_frame()? {
        if let BodyFrame::Data(d) = frame {
            out.extend_from_slice(d.as_ref());
        }
    }
    Ok(out)
}
