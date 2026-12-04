use creusot_std::prelude::{vec, *};

pub enum ArenaNode {
    Leaf(u8),
    Node {
        first: usize,
        len: usize,
    },
}

pub struct Tree {
    pub nodes: Vec<ArenaNode>,
}

#[logic(open)]
pub fn leaf_ok(v: u8) -> bool {
    pearlite! { v@ < 10 }
}

#[logic(open)]
pub fn wf(s: Seq<ArenaNode>) -> bool {
    pearlite! {
        forall<k> 0 <= k && k < s.len() ==> match s[k] {
            ArenaNode::Leaf(_) => true,
            ArenaNode::Node { first, len } => k < first@ && first@ + len@ <= s.len(),
        }
    }
}

#[logic(open)]
#[requires(wf(s))]
#[requires(0 <= k && k < s.len())]
#[variant(s.len() - k)]
pub fn ok_at(s: Seq<ArenaNode>, k: Int) -> bool {
    pearlite! {
        match s[k] {
            ArenaNode::Leaf(v) => leaf_ok(v),
            ArenaNode::Node { first, len } =>
                forall<c> first@ <= c && c < first@ + len@ ==> ok_at(s, c),
        }
    }
}

#[logic]
#[requires(wf(s))]
#[requires(0 <= k && k < s.len())]
#[requires(ok_at(s, k))]
#[ensures(match s[k] {
    ArenaNode::Leaf(_) => true,
    ArenaNode::Node { first, len } => forall<c> first@ <= c && c < first@ + len@ ==> ok_at(s, c),
})]
pub fn lemma_child_ok(s: Seq<ArenaNode>, k: Int) {}

/// Not `#[check(terminates)]`: `vec![false; n]` calls `std::vec::from_elem`,
/// which 0.14 rejects in a terminates context. The loop variants are still proved.
#[requires(wf(tree.nodes@))]
#[requires(tree.nodes@.len() > 0)]
#[ensures(result == ok_at(tree.nodes@, 0))]
#[must_use]
pub fn check(tree: &Tree) -> bool {
    let nodes = &tree.nodes;
    let n = nodes.len();
    let mut good: Vec<bool> = vec![false; n];
    let mut k = n;
    #[variant(k@)]
    #[invariant(k@ <= n@)]
    #[invariant(good@.len() == n@)]
    #[invariant(forall<j> k@ <= j && j < n@ ==> good@[j] == ok_at(nodes@, j))]
    while k > 0 {
        k -= 1;
        let g = match &nodes[k] {
            ArenaNode::Leaf(v) => *v < 10,
            ArenaNode::Node { first, len } => {
                let end = *first + *len;
                let mut c = *first;
                let mut all = true;
                #[variant(end@ - c@)]
                #[invariant(first@ <= c@ && c@ <= end@)]
                #[invariant(all == (forall<d> first@ <= d && d < c@ ==> ok_at(nodes@, d)))]
                while c < end {
                    all = all && good[c];
                    c += 1;
                }
                all
            }
        };
        good[k] = g;
    }
    good[0]
}
