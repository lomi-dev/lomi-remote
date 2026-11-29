use crate::PROFILE;
use serde::{Deserialize, Serialize};
pub type Id = [u8; 16];
pub(crate) type Encoder = minicbor::Encoder<Vec<u8>>;
pub(crate) fn encoder() -> Encoder {
    minicbor::Encoder::new(Vec::new())
}
pub(crate) fn bytes(e: &mut Encoder, b: &[u8]) {
    e.bytes(b).unwrap();
}
pub(crate) fn number(e: &mut Encoder, n: u64) {
    e.u64(n).unwrap();
}
pub(crate) fn domain(e: &mut Encoder, n: u64, name: &str) {
    e.array(n).unwrap();
    e.str(PROFILE).unwrap();
    e.str(name).unwrap();
}
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Host,
    Device,
}
impl Role {
    pub(crate) fn code(self) -> u64 {
        match self {
            Self::Host => 1,
            Self::Device => 2,
        }
    }
}
