//! Boa calls and result conversion are synchronous on a dedicated worker.
//! A command can serve overlapping forks on that worker. A weak reference
//! alone only tells us that the host object is alive, not who may use it.
use crate::{CollectionValue, Env, EnvRef, MapCollectionRef};
use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Weak};

thread_local! {
    static ACTIVE: RefCell<Option<Execution>> = const { RefCell::new(None) };
}

struct Execution {
    // Every executor fork owns a distinct global environment, shared by
    // its blocks and chains. Weak keeps its address unique after expiry.
    owner: Weak<Env>,
    // A temporary argument such as {req: $REQ} may have no other owner.
    // Keep it alive until result conversion, never until Boa collects it.
    borrowed: HashMap<usize, MapCollectionRef>,
}

pub(super) struct CallGuard(Option<Execution>);

impl CallGuard {
    pub(super) fn enter(global: &EnvRef) -> Self {
        Self(ACTIVE.replace(Some(Execution {
            owner: Arc::downgrade(global),
            borrowed: HashMap::new(),
        })))
    }
}

impl Drop for CallGuard {
    fn drop(&mut self) {
        ACTIVE.replace(self.0.take());
    }
}

pub(super) fn current_owner() -> Weak<Env> {
    ACTIVE.with_borrow(|active| {
        active
            .as_ref()
            .map(|call| call.owner.clone())
            .unwrap_or_default()
    })
}

pub(super) fn is_current(owner: &Weak<Env>) -> bool {
    ACTIVE.with_borrow(|active| active.as_ref().is_some_and(|call| call.owner.ptr_eq(owner)))
}

pub(super) fn borrow_map(map: MapCollectionRef) -> Weak<Env> {
    ACTIVE.with_borrow_mut(|active| {
        let Some(call) = active else {
            return Weak::new();
        };
        // Repeated lookups of the same request should not grow the lease.
        call.borrowed
            .entry(Arc::as_ptr(&map) as usize)
            .or_insert(map);
        call.owner.clone()
    })
}

// Only inspect in-memory edges at the JS boundary. A container can alias
// another container (or itself). Never call get/dump on an external provider.
async fn walk_maps(
    mut pending: Vec<CollectionValue>,
    mut visit: impl FnMut(&MapCollectionRef) -> bool,
) -> bool {
    let mut seen = HashSet::new();
    while let Some(value) = pending.pop() {
        match value {
            CollectionValue::Map(map) if seen.insert(Arc::as_ptr(&map) as usize) => {
                if visit(&map) {
                    return true;
                }
                map.collect_nested_handles(&mut pending).await;
            }
            CollectionValue::List(list) if seen.insert(Arc::as_ptr(&list) as usize) => {
                list.collect_nested_handles(&mut pending).await;
            }
            _ => {}
        }
    }
    false
}

pub(super) async fn contains_request(root: &MapCollectionRef) -> bool {
    // Direct arguments such as $REQ.ext and env.get("REQ.ext") arrive
    // without a parent wrapper. Match their identity, not their key name.
    let global = ACTIVE.with_borrow(|active| active.as_ref()?.owner.upgrade());
    let mut children = Vec::new();
    if let Some(global) = global {
        for view in global.request_views().await {
            view.collect_nested_handles(&mut children).await;
        }
    }
    let mut scoped = HashSet::new();
    if walk_maps(children, |map| {
        scoped.insert(Arc::as_ptr(map) as usize);
        Arc::ptr_eq(root, map)
    })
    .await
    {
        return true;
    }
    let mut nested = Vec::new();
    root.collect_nested_handles(&mut nested).await;
    walk_maps(nested, |map| {
        map.is_request_scoped() || scoped.contains(&(Arc::as_ptr(map) as usize))
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        EnvLevel, MemoryListCollection, MemoryMapCollection, StreamRequest, StreamRequestMap,
    };

    #[tokio::test]
    async fn nested_request_detection_follows_aliases_and_stops_at_cycles() -> Result<(), String> {
        let parent = MemoryMapCollection::new_ref();
        let list = MemoryListCollection::new_ref();
        parent
            .insert("nested", CollectionValue::List(list.clone()))
            .await?;
        list.push(CollectionValue::Map(parent.clone())).await?;
        let before = contains_request(&parent).await;
        // Break the deliberate cycle before asserting or leaving the test.
        list.remove(0).await?;
        assert!(!before);
        let req: MapCollectionRef =
            Arc::new(Box::new(StreamRequestMap::new(StreamRequest::default())));
        list.push(CollectionValue::Map(req)).await?;
        assert!(contains_request(&parent).await);
        Ok(())
    }

    #[test]
    fn unwinding_restores_the_previous_owner_and_releases_arguments() {
        let first = Arc::new(Env::new(EnvLevel::Global, None));
        let owner = Arc::downgrade(&first);
        let map = MemoryMapCollection::new_ref();
        let weak = Arc::downgrade(&map);
        let outer = CallGuard::enter(&first);
        let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
            let second = Arc::new(Env::new(EnvLevel::Global, None));
            let _guard = CallGuard::enter(&second);
            borrow_map(map);
            panic!("unwind JS callback");
        }));
        assert!(panic.is_err());
        assert!(weak.upgrade().is_none());
        assert!(is_current(&owner));
        drop(outer);
        assert!(!is_current(&owner));
    }
}
