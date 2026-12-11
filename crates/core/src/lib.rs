//! irohmerge core: CRDT storage, encryption and peer-to-peer sync.

pub mod crypto;
pub mod ical;
pub mod ids;
pub mod model;
pub mod net;
pub mod node;
pub mod store;
pub mod vault;

pub use ids::{Collection, DeviceId, DocId};
pub use node::{Node, NodeConfig};
