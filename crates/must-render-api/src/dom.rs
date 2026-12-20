//! Generational Arena DOM Node Contract (target <= 32 bytes/node).

#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub struct NodeId {
    pub idx: u32,
    pub generation: u32,
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct Node {
    pub kind: u8,
    pub flags: u8,
    pub _pad: u16,
    pub parent: u32,
    pub first_child: u32,
    pub last_child: u32,
    pub next: u32,
    pub prev: u32,
    pub atom: u32,
    pub payload: u32,
}
