//! Offline heuristics; no password or hash leaves the process.
use std::collections::HashMap;
use crate::credential::Credential;
#[derive(Debug,PartialEq,Eq)]
pub struct Health { pub total:usize, pub short:usize, pub reused:usize, pub obvious:usize }
pub fn review(items:&[Credential])->Health{
    let mut counts=HashMap::<&str,usize>::new();
    for item in items { *counts.entry(item.password.as_str()).or_default()+=1; }
    let mut out=Health{total:items.len(),short:0,reused:0,obvious:0};
    for item in items {
        let p=item.password.as_str();
        out.short+=usize::from(p.chars().count()<15);
        out.reused+=usize::from(counts.get(p).copied().unwrap_or(0)>1);
        // Small demonstration blocklist, not a breach corpus.
        out.obvious+=usize::from(["password","password123","123456789","qwerty123","letmein","admin123","123456789012345"].iter().any(|v|p.eq_ignore_ascii_case(v)) || (p.chars().count()>0 && p.chars().all(|c|Some(c)==p.chars().next())));
    }
    out
}
