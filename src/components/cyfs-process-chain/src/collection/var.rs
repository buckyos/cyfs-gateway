use super::coll::CollectionValue;
use std::any::Any;
use std::collections::HashMap;
use std::sync::Arc;

#[async_trait::async_trait]
pub trait VariableVisitor: Any + Send + Sync {
    /// Visits variable with the given id.
    async fn get(&self, id: &str) -> Result<CollectionValue, String>;

    /// Sets the value for the variable with the given id.
    /// Returns the previous value if it exists.
    /// If the variable is read-only, it should return an error.
    async fn set(
        &self,
        id: &str,
        value: CollectionValue,
    ) -> Result<Option<CollectionValue>, String>;
}

pub type VariableVisitorRef = Arc<Box<dyn VariableVisitor>>;

use crate::collection::MapCollectionRef;

#[derive(Debug, Clone)]
pub struct VariableVisitorItem {
    pub id: String,
    pub key: String,
    pub read_only: bool,
}

pub struct VariableVisitorWrapperForMapCollection {
    collection: MapCollectionRef,
    vars: Option<HashMap<String, VariableVisitorItem>>,
    defaults: &'static [(&'static str, &'static str, bool)],
}

impl VariableVisitorWrapperForMapCollection {
    pub fn new(collection: MapCollectionRef) -> Self {
        Self {
            collection,
            vars: None,
            defaults: &[],
        }
    }

    // A short constant table needs no owned keys or buckets. Explicit
    // registrations still take precedence, as with repeated add_variable.
    pub(crate) fn with_defaults(
        collection: MapCollectionRef,
        defaults: &'static [(&'static str, &'static str, bool)],
    ) -> Self {
        Self {
            defaults,
            ..Self::new(collection)
        }
    }

    fn lookup(&self, id: &str) -> Result<(&str, bool), String> {
        if let Some(item) = self.vars.as_ref().and_then(|vars| vars.get(id)) {
            return Ok((&item.key, item.read_only));
        }
        if let Some(&(_, key, read_only)) = self.defaults.iter().rev().find(|entry| entry.0 == id) {
            return Ok((key, read_only));
        }
        let msg = format!("Variable '{}' not registered", id);
        warn!("{}", msg);
        Err(msg)
    }

    pub fn add_variable(&mut self, id: &str, key: &str, read_only: bool) {
        self.vars.get_or_insert_with(HashMap::new).insert(
            id.to_string(),
            VariableVisitorItem {
                id: id.to_string(),
                key: key.to_string(),
                read_only,
            },
        );
    }
}

#[async_trait::async_trait]
impl VariableVisitor for VariableVisitorWrapperForMapCollection {
    async fn get(&self, id: &str) -> Result<CollectionValue, String> {
        let (key, _) = self.lookup(id)?;
        self.collection.get(key).await?.ok_or_else(|| {
            let msg = format!("Variable '{}' not found in visitor collection", id);
            warn!("{}", msg);
            msg
        })
    }

    async fn set(
        &self,
        id: &str,
        value: CollectionValue,
    ) -> Result<Option<CollectionValue>, String> {
        let (key, read_only) = self.lookup(id)?;
        if read_only {
            let msg = format!("Cannot set read-only variable '{}'", id);
            warn!("{}", msg);
            return Err(msg);
        }
        self.collection.insert(key, value).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::MemoryMapCollection;

    #[tokio::test]
    async fn dynamic_aliases_override_defaults_without_changing_other_visitors()
    -> Result<(), String> {
        const DEFAULTS: &[(&str, &str, bool)] = &[("alias", "original", true)];
        let map = MemoryMapCollection::new_ref();
        map.insert("original", CollectionValue::String("old".into()))
            .await?;
        let mut visitor =
            VariableVisitorWrapperForMapCollection::with_defaults(map.clone(), DEFAULTS);
        let other = VariableVisitorWrapperForMapCollection::with_defaults(map.clone(), DEFAULTS);
        visitor.add_variable("alias", "replaced", false);
        visitor
            .set("alias", CollectionValue::String("new".into()))
            .await?;
        assert_eq!(map.get("replaced").await?.unwrap().as_str(), Some("new"));
        assert_eq!(visitor.get("alias").await?.as_str(), Some("new"));
        assert_eq!(other.get("alias").await?.as_str(), Some("old"));
        assert_eq!(
            other
                .set("alias", CollectionValue::String("bad".into()))
                .await
                .unwrap_err(),
            "Cannot set read-only variable 'alias'"
        );
        let dynamic = VariableVisitorWrapperForMapCollection::new(map);
        assert_eq!(
            dynamic.get("alias").await.unwrap_err(),
            "Variable 'alias' not registered"
        );
        Ok(())
    }
}
