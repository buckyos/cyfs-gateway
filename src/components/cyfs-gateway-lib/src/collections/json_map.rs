use cyfs_process_chain::{
    CollectionValue, MapCollection, MapCollectionRef, MapCollectionTraverseCallBackRef,
    MemoryListCollection, MemoryMapCollection,
};
use std::collections::HashMap;
use std::future::Future;
use std::ops::Deref;
use std::path::Path;
use std::pin::Pin;
use std::sync::{Arc, RwLock};

/// JSON 到 MapCollection 的转换错误
#[derive(Debug)]
pub enum JsonCollectionError {
    NotObject,
    InsertFailed(String),
    DumpFailed(String),
}

impl std::fmt::Display for JsonCollectionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            JsonCollectionError::NotObject => write!(f, "JSON value is not an object"),
            JsonCollectionError::InsertFailed(e) => write!(f, "Failed to insert into map: {}", e),
            JsonCollectionError::DumpFailed(e) => write!(f, "Failed to dump map: {}", e),
        }
    }
}

impl std::error::Error for JsonCollectionError {}

/// 为 MapCollectionRef 提供 JSON 转换功能的 trait
#[async_trait::async_trait]
pub trait JsonMapCollection {
    /// 从 JSON Value 创建 MapCollection
    ///
    /// # Arguments
    /// * `json` - JSON 对象值
    ///
    /// # Returns
    /// * `Ok(MapCollectionRef)` - 成功时返回新的 map collection
    /// * `Err(JsonCollectionError)` - 失败时返回错误
    async fn from_json(json: &serde_json::Value) -> Result<MapCollectionRef, JsonCollectionError>;

    /// 将 MapCollection 转换为 JSON Value
    ///
    /// # Returns
    /// * `Ok(serde_json::Value)` - 成功时返回 JSON 对象
    /// * `Err(JsonCollectionError)` - 失败时返回错误
    async fn to_json(&self) -> Result<serde_json::Value, JsonCollectionError>;
}

/// 为任意 MapCollectionRef 实现 JSON 转换
#[async_trait::async_trait]
impl JsonMapCollection for MapCollectionRef {
    async fn from_json(json: &serde_json::Value) -> Result<MapCollectionRef, JsonCollectionError> {
        let obj = json.as_object().ok_or(JsonCollectionError::NotObject)?;

        let map = MemoryMapCollection::new_ref();

        for (key, value) in obj {
            let coll_value = json_value_to_collection_value(value).await;
            map.insert(key, coll_value)
                .await
                .map_err(|e| JsonCollectionError::InsertFailed(e))?;
        }

        Ok(map)
    }

    async fn to_json(&self) -> Result<serde_json::Value, JsonCollectionError> {
        let map_dump = self
            .dump()
            .await
            .map_err(|e| JsonCollectionError::DumpFailed(e))?;

        let mut json_obj = serde_json::Map::new();
        for (key, value) in map_dump {
            let json_value = collection_value_to_json_value(&value).await;
            json_obj.insert(key, json_value);
        }

        Ok(serde_json::Value::Object(json_obj))
    }
}

/// 将 JSON Value 转换为 CollectionValue
///
/// 转换规则：
/// - String -> CollectionValue::String
/// - Number -> CollectionValue::String (保留精度)
/// - Bool -> CollectionValue::String
/// - Null -> CollectionValue::String ("null")
/// - Object -> CollectionValue::Map
/// - Array -> CollectionValue::List
pub fn json_value_to_collection_value<'a>(
    value: &'a serde_json::Value,
) -> Pin<Box<dyn Future<Output = CollectionValue> + Send + 'a>> {
    Box::pin(async move {
        match value {
            serde_json::Value::String(s) => CollectionValue::String(s.clone()),
            serde_json::Value::Number(n) => CollectionValue::String(n.to_string()),
            serde_json::Value::Bool(b) => CollectionValue::String(b.to_string()),
            serde_json::Value::Null => CollectionValue::String("null".to_string()),
            serde_json::Value::Array(items) => {
                let list = MemoryListCollection::new_ref();
                for item in items {
                    let value = json_value_to_collection_value(item).await;
                    list.push(value).await.expect(
                        "MemoryListCollection::push should not fail during json conversion",
                    );
                }
                CollectionValue::List(list)
            }
            serde_json::Value::Object(entries) => {
                let map = MemoryMapCollection::new_ref();
                for (key, item) in entries {
                    let value = json_value_to_collection_value(item).await;
                    map.insert(key, value).await.expect(
                        "MemoryMapCollection::insert should not fail during json conversion",
                    );
                }
                CollectionValue::Map(map)
            }
        }
    })
}

/// 将 CollectionValue 转换为 JSON Value
///
/// 转换规则：
/// - 尝试解析字符串为数字（i64, f64）
/// - 尝试解析字符串为布尔值
/// - 尝试解析字符串为 JSON（如果是对象或数组）
/// - 其他情况保持为字符串
pub fn collection_value_to_json_value<'a>(
    value: &'a CollectionValue,
) -> Pin<Box<dyn Future<Output = serde_json::Value> + Send + 'a>> {
    Box::pin(async move {
        match value {
            CollectionValue::Null => serde_json::Value::Null,
            CollectionValue::Bool(v) => serde_json::Value::Bool(*v),
            CollectionValue::Number(v) => {
                if let Ok(n) = v.to_string().parse::<i64>() {
                    serde_json::Value::Number(serde_json::Number::from(n))
                } else if let Ok(f) = v.to_string().parse::<f64>() {
                    match serde_json::Number::from_f64(f) {
                        Some(n) => serde_json::Value::Number(n),
                        None => serde_json::Value::String(v.to_string()),
                    }
                } else {
                    serde_json::Value::String(v.to_string())
                }
            }
            CollectionValue::String(s) => {
                // 尝试解析为数字
                if let Ok(n) = s.parse::<i64>() {
                    return serde_json::Value::Number(serde_json::Number::from(n));
                }

                // 尝试解析为浮点数
                if let Ok(f) = s.parse::<f64>() {
                    if let Some(n) = serde_json::Number::from_f64(f) {
                        return serde_json::Value::Number(n);
                    }
                }

                // 尝试解析为布尔值
                if let Ok(b) = s.parse::<bool>() {
                    return serde_json::Value::Bool(b);
                }

                // 尝试解析为 JSON（支持嵌套对象/数组）
                if s.starts_with('{') || s.starts_with('[') {
                    if let Ok(json) = serde_json::from_str::<serde_json::Value>(s) {
                        return json;
                    }
                }

                // 默认返回字符串
                serde_json::Value::String(s.clone())
            }
            CollectionValue::Set(set) => match set.dump().await {
                Ok(values) => serde_json::Value::Array(
                    values.into_iter().map(serde_json::Value::String).collect(),
                ),
                Err(e) => {
                    warn!("Failed to dump set for json conversion: {}", e);
                    serde_json::Value::String("[Set]".to_string())
                }
            },
            CollectionValue::List(list) => match list.dump().await {
                Ok(values) => {
                    let mut arr = Vec::with_capacity(values.len());
                    for item in values {
                        arr.push(collection_value_to_json_value(&item).await);
                    }
                    serde_json::Value::Array(arr)
                }
                Err(e) => {
                    warn!("Failed to dump list for json conversion: {}", e);
                    serde_json::Value::String("[List]".to_string())
                }
            },
            CollectionValue::Map(map) => match map.dump().await {
                Ok(entries) => {
                    let mut obj = serde_json::Map::new();
                    for (key, item) in entries {
                        obj.insert(key, collection_value_to_json_value(&item).await);
                    }
                    serde_json::Value::Object(obj)
                }
                Err(e) => {
                    warn!("Failed to dump map for json conversion: {}", e);
                    serde_json::Value::String("[Map]".to_string())
                }
            },
            CollectionValue::MultiMap(multi_map) => match multi_map.dump().await {
                Ok(entries) => {
                    let mut obj = serde_json::Map::new();
                    for (key, values) in entries {
                        obj.insert(
                            key,
                            serde_json::Value::Array(
                                values.into_iter().map(serde_json::Value::String).collect(),
                            ),
                        );
                    }
                    serde_json::Value::Object(obj)
                }
                Err(e) => {
                    warn!("Failed to dump multi map for json conversion: {}", e);
                    serde_json::Value::String("[MultiMap]".to_string())
                }
            },
            CollectionValue::Visitor(_) => serde_json::Value::String("[Visitor]".to_string()),
            CollectionValue::Any(_) => serde_json::Value::String("[Any]".to_string()),
        }
    })
}

/// 简化版本：只将 JSON 转为 MapCollection，不尝试智能类型转换
pub async fn json_to_map_simple(
    json: &serde_json::Value,
) -> Result<MapCollectionRef, JsonCollectionError> {
    let obj = json.as_object().ok_or(JsonCollectionError::NotObject)?;

    let map = MemoryMapCollection::new_ref();

    for (key, value) in obj {
        let coll_value = CollectionValue::String(value.to_string());
        map.insert(key, coll_value)
            .await
            .map_err(|e| JsonCollectionError::InsertFailed(e))?;
    }

    Ok(map)
}

/// 简化版本：只将 MapCollection 转为 JSON，不尝试智能类型转换
pub async fn map_to_json_simple(
    map: &MapCollectionRef,
) -> Result<serde_json::Value, JsonCollectionError> {
    let map_dump = map
        .dump()
        .await
        .map_err(|e| JsonCollectionError::DumpFailed(e))?;

    let mut json_obj = serde_json::Map::new();
    for (key, value) in map_dump {
        if let CollectionValue::String(s) = value {
            json_obj.insert(key, serde_json::Value::String(s));
        } else {
            json_obj.insert(key, serde_json::Value::String(value.to_string()));
        }
    }

    Ok(serde_json::Value::Object(json_obj))
}

// Keep one immutable parse per source in a collection manager. Always read the
// file again: writers may replace or rewrite it in place, even at the same size.
#[derive(Default)]
pub(crate) struct JsonFileCache {
    latest: RwLock<Option<Arc<JsonDocument>>>,
}

struct JsonDocument {
    text: String,
    root: serde_json::Value,
}

impl JsonFileCache {
    // Avoid retaining arbitrarily large input and its parsed tree between reads.
    const MAX_CACHED_BYTES: usize = 4 * 1024 * 1024;

    async fn read_text(path: &str) -> Result<String, String> {
        if Path::new(path).exists() {
            tokio::fs::read_to_string(path)
                .await
                .map_err(|e| e.to_string())
        } else {
            Ok(String::new())
        }
    }

    async fn read(&self, path: &str) -> Result<Arc<JsonDocument>, String> {
        let previous = self.latest.read().unwrap().clone();
        let text = Self::read_text(path).await?;
        if let Some(doc) = &previous
            && doc.text == text
        {
            return Ok(doc.clone());
        }

        let doc = Arc::new(JsonDocument::parse(text)?);

        // A concurrent read may have already published a different version.
        // Return our own read in either case and drop the old tree outside the lock.
        let mut latest = self.latest.write().unwrap();
        if latest.as_ref().map(Arc::as_ptr) == previous.as_ref().map(Arc::as_ptr) {
            *latest = (doc.text.len() <= Self::MAX_CACHED_BYTES).then(|| doc.clone());
        }
        Ok(doc)
    }
}

impl JsonDocument {
    fn parse(text: String) -> Result<Self, String> {
        let root = if text.is_empty() {
            serde_json::Value::Object(serde_json::Map::new())
        } else {
            serde_json::from_str(&text).map_err(|e| e.to_string())?
        };
        Ok(Self { text, root })
    }

    // Borrow the selected object, matching buckyos_kit::get_by_json_path,
    // which would otherwise clone the entire selected subtree on every lookup.
    fn object(
        &self,
        file: &str,
        path: Option<&str>,
    ) -> Result<&serde_json::Map<String, serde_json::Value>, String> {
        let target = if let Some(path) = path
            && !self.text.is_empty()
        {
            path.trim_start_matches('/')
                .split('/')
                .try_fold(&self.root, |value, part| match part.parse::<usize>() {
                    Ok(index) => value.get(index),
                    Err(_) => value.get(part),
                })
                .filter(|value| !value.is_null())
                .ok_or_else(|| format!("json_map {} cannot find json_path {}", file, path))?
        } else {
            &self.root
        };
        target.as_object().ok_or_else(|| {
            let suffix = path.map(|p| format!("#{p}")).unwrap_or_default();
            format!("json_map {file}{suffix} target is not a JSON object")
        })
    }
}

pub struct JsonMap {
    file_path: String,
    source_file_path: String,
    json_path: Option<String>,
    read_only: Option<Arc<JsonFileCache>>,
    map: RwLock<HashMap<String, serde_json::Value>>,
}

impl JsonMap {
    pub async fn load_from(file_path: impl Into<String>) -> Result<Self, String> {
        Self::open(file_path, false).await
    }

    pub async fn open(file_path: impl Into<String>, only_read_file: bool) -> Result<Self, String> {
        Self::open_with_sources(file_path.into(), only_read_file, &mut HashMap::new()).await
    }

    pub(crate) async fn open_with_sources(
        file_path: String,
        only_read_file: bool,
        sources: &mut HashMap<String, Arc<JsonFileCache>>,
    ) -> Result<Self, String> {
        let (source_file_path, json_path) = Self::parse_file_spec(&file_path);
        if json_path.is_some() && !only_read_file {
            return Err(format!(
                "json_map {} with #json_path requires only_read_file=true",
                file_path
            ));
        }
        let (read_only, map) = if only_read_file {
            let source = sources.entry(source_file_path.clone()).or_default().clone();
            let doc = source.read(&source_file_path).await?;
            doc.object(&source_file_path, json_path.as_deref())?;
            (Some(source), HashMap::new())
        } else {
            let text = JsonFileCache::read_text(&source_file_path).await?;
            let serde_json::Value::Object(map) = JsonDocument::parse(text)?.root else {
                return Err(format!(
                    "json_map {source_file_path} target is not a JSON object"
                ));
            };
            (None, map.into_iter().collect())
        };
        Ok(JsonMap {
            file_path,
            source_file_path,
            json_path,
            read_only,
            map: RwLock::new(map),
        })
    }

    fn parse_file_spec(file_path: &str) -> (String, Option<String>) {
        if let Some((source_file_path, json_path)) = file_path.split_once('#') {
            let json_path = json_path.trim();
            if json_path.is_empty() {
                (source_file_path.to_string(), None)
            } else {
                (source_file_path.to_string(), Some(json_path.to_string()))
            }
        } else {
            (file_path.to_string(), None)
        }
    }

    async fn read_snapshot(&self) -> Result<HashMap<String, serde_json::Value>, String> {
        if let Some(source) = &self.read_only {
            let doc = source.read(&self.source_file_path).await?;
            let object = doc.object(&self.source_file_path, self.json_path.as_deref())?;
            Ok(object.iter().map(|(k, v)| (k.clone(), v.clone())).collect())
        } else {
            Ok(self.map.read().unwrap().clone())
        }
    }

    fn read_only_err(&self) -> String {
        format!(
            "json_map {} is read-only because only_read_file is enabled",
            self.file_path
        )
    }

    pub async fn save(&self) -> Result<(), String> {
        if self.read_only.is_some() {
            return Err(self.read_only_err());
        }
        let content = {
            let map = self.map.read().unwrap();
            serde_json::to_string(map.deref()).map_err(|e| e.to_string())?
        };
        tokio::fs::write(self.source_file_path.as_str(), content)
            .await
            .map_err(|e| e.to_string())?;
        Ok(())
    }
}
#[async_trait::async_trait]
impl MapCollection for JsonMap {
    async fn len(&self) -> Result<usize, String> {
        if let Some(source) = &self.read_only {
            let doc = source.read(&self.source_file_path).await?;
            Ok(doc
                .object(&self.source_file_path, self.json_path.as_deref())?
                .len())
        } else {
            Ok(self.map.read().unwrap().len())
        }
    }

    async fn insert_new(&self, key: &str, value: CollectionValue) -> Result<bool, String> {
        if self.read_only.is_some() {
            return Err(self.read_only_err());
        }
        let json_value = collection_value_to_json_value(&value).await;
        {
            let mut map = self.map.write().unwrap();
            if map.contains_key(key) {
                return Ok(false);
            }
            map.insert(key.to_string(), json_value);
        }
        self.save().await?;
        Ok(true)
    }

    async fn insert(
        &self,
        key: &str,
        value: CollectionValue,
    ) -> Result<Option<CollectionValue>, String> {
        if self.read_only.is_some() {
            return Err(self.read_only_err());
        }
        let json_value = collection_value_to_json_value(&value).await;
        let old = {
            let mut map = self.map.write().unwrap();
            map.insert(key.to_string(), json_value)
        };
        self.save().await?;
        Ok(match old {
            Some(v) => Some(json_value_to_collection_value(&v).await),
            None => None,
        })
    }

    async fn get(&self, key: &str) -> Result<Option<CollectionValue>, String> {
        let doc;
        let owned;
        let value = if let Some(source) = &self.read_only {
            doc = source.read(&self.source_file_path).await?;
            doc.object(&self.source_file_path, self.json_path.as_deref())?
                .get(key)
        } else {
            // Release the synchronous lock before converting nested collections.
            owned = self.map.read().unwrap().get(key).cloned();
            owned.as_ref()
        };
        if let Some(value) = value {
            Ok(Some(json_value_to_collection_value(value).await))
        } else {
            Ok(None)
        }
    }

    async fn contains_key(&self, key: &str) -> Result<bool, String> {
        if let Some(source) = &self.read_only {
            let doc = source.read(&self.source_file_path).await?;
            Ok(doc
                .object(&self.source_file_path, self.json_path.as_deref())?
                .contains_key(key))
        } else {
            Ok(self.map.read().unwrap().contains_key(key))
        }
    }

    async fn remove(&self, key: &str) -> Result<Option<CollectionValue>, String> {
        if self.read_only.is_some() {
            return Err(self.read_only_err());
        }
        let value = {
            let mut map = self.map.write().unwrap();
            if !map.contains_key(key) {
                return Ok(None);
            }
            map.remove(key)
        };
        self.save().await?;
        Ok(match value {
            Some(v) => Some(json_value_to_collection_value(&v).await),
            None => None,
        })
    }

    async fn traverse(&self, callback: MapCollectionTraverseCallBackRef) -> Result<(), String> {
        let map = self.read_snapshot().await?;
        for (key, value) in map {
            let value = json_value_to_collection_value(&value).await;
            callback.call(key.as_str(), &value).await?;
        }
        Ok(())
    }

    async fn dump(&self) -> Result<Vec<(String, CollectionValue)>, String> {
        let map = self.read_snapshot().await?;
        let mut result = Vec::with_capacity(map.len());
        for (key, value) in map {
            result.push((key, json_value_to_collection_value(&value).await));
        }

        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cyfs_process_chain::MemorySetCollection;
    use serde_json::json;
    use std::io::Write;

    #[tokio::test]
    async fn test_json_to_map() {
        let json = json!({
            "name": "test",
            "count": 42,
            "enabled": true,
            "score": 3.14
        });

        let map = MapCollectionRef::from_json(&json).await.unwrap();

        let name = map.get("name").await.unwrap().unwrap();
        assert_eq!(name.to_string(), "test");

        let count = map.get("count").await.unwrap().unwrap();
        assert_eq!(count.to_string(), "42");

        let enabled = map.get("enabled").await.unwrap().unwrap();
        assert_eq!(enabled.to_string(), "true");
    }

    #[tokio::test]
    async fn test_map_to_json() {
        let map = MemoryMapCollection::new_ref();
        map.insert("name", CollectionValue::String("test".to_string()))
            .await
            .unwrap();
        map.insert("count", CollectionValue::String("42".to_string()))
            .await
            .unwrap();
        map.insert("enabled", CollectionValue::String("true".to_string()))
            .await
            .unwrap();

        let json = map.to_json().await.unwrap();

        assert_eq!(json["name"], "test");
        assert_eq!(json["count"], 42); // 应该被解析为数字
        assert_eq!(json["enabled"], true); // 应该被解析为布尔值
    }

    #[tokio::test]
    async fn test_nested_json() {
        let json = json!({
            "user": {
                "name": "Alice",
                "age": 30
            },
            "tags": ["rust", "programming"]
        });

        let map = MapCollectionRef::from_json(&json).await.unwrap();

        let user = map.get("user").await.unwrap().unwrap();
        let user = match user {
            CollectionValue::Map(user) => user,
            other => panic!("expected map, got {}", other.get_type()),
        };
        assert_eq!(
            user.get("name").await.unwrap().unwrap().to_string(),
            "Alice"
        );
        assert_eq!(user.get("age").await.unwrap().unwrap().to_string(), "30");

        let tags = map.get("tags").await.unwrap().unwrap();
        let tags = match tags {
            CollectionValue::List(tags) => tags,
            other => panic!("expected list, got {}", other.get_type()),
        };
        assert_eq!(tags.get(0).await.unwrap().unwrap().to_string(), "rust");
        assert_eq!(
            tags.get(1).await.unwrap().unwrap().to_string(),
            "programming"
        );
    }

    #[tokio::test]
    async fn test_round_trip() {
        let original_json = json!({
            "name": "test",
            "count": 42,
            "enabled": true
        });

        let map = MapCollectionRef::from_json(&original_json).await.unwrap();
        let result_json = map.to_json().await.unwrap();

        assert_eq!(result_json["name"], "test");
        assert_eq!(result_json["count"], 42);
        assert_eq!(result_json["enabled"], true);
    }

    #[tokio::test]
    async fn test_collection_value_to_json_value_all_types() {
        let set = MemorySetCollection::new_ref();
        set.insert("a").await.unwrap();
        set.insert("b").await.unwrap();

        let nested_map = MemoryMapCollection::new_ref();
        nested_map
            .insert("k", CollectionValue::String("1".to_string()))
            .await
            .unwrap();

        let set_json = collection_value_to_json_value(&CollectionValue::Set(set)).await;
        assert!(set_json.as_array().is_some());

        let map_json = collection_value_to_json_value(&CollectionValue::Map(nested_map)).await;
        assert_eq!(map_json["k"], 1);
    }

    #[tokio::test]
    async fn test_new_json_map() {
        let file = tempfile::NamedTempFile::new().unwrap();
        let path = file.path().to_string_lossy().to_string();
        let map = JsonMap::load_from(path).await.unwrap();

        assert_eq!(map.len().await.unwrap(), 0);
        assert!(!map.contains_key("test").await.unwrap());

        let value = CollectionValue::String("value".to_string());
        assert!(map.insert("test", value).await.unwrap().is_none());
        assert_eq!(map.len().await.unwrap(), 1);
        assert!(map.contains_key("test").await.unwrap());

        let old_value = map.remove("test").await.unwrap();
        assert!(old_value.is_some());
        assert_eq!(old_value.unwrap().to_string(), "value");
        assert_eq!(map.len().await.unwrap(), 0);
    }

    #[tokio::test]
    async fn test_reopen_json_map() {
        let file = tempfile::NamedTempFile::new().unwrap();
        let path = file.path().to_string_lossy().to_string();
        {
            let map = JsonMap::load_from(path.as_str()).await.unwrap();

            assert_eq!(map.len().await.unwrap(), 0);
            assert!(!map.contains_key("test").await.unwrap());

            let value = CollectionValue::String("value".to_string());
            assert!(map.insert("test", value).await.unwrap().is_none());
            assert_eq!(map.len().await.unwrap(), 1);
            assert!(map.contains_key("test").await.unwrap());
        }
        {
            let map = JsonMap::load_from(path).await.unwrap();

            assert_eq!(map.len().await.unwrap(), 1);
            assert!(map.contains_key("test").await.unwrap());

            let old_value = map.remove("test").await.unwrap();
            assert!(old_value.is_some());
            assert_eq!(old_value.unwrap().to_string(), "value");
            assert_eq!(map.len().await.unwrap(), 0);
        }
    }

    #[tokio::test]
    async fn test_open_json_map() {
        let mut file = tempfile::NamedTempFile::new().unwrap();
        file.write_all(br#"{"test": "value"}"#).unwrap();
        let path = file.path().to_string_lossy().to_string();

        let map = JsonMap::load_from(path).await.unwrap();
        assert_eq!(map.len().await.unwrap(), 1);

        let value = map.get("test").await.unwrap().unwrap();
        assert_eq!(value.to_string(), "value");
        assert!(map.contains_key("test").await.unwrap());

        let old_value = map.remove("test").await.unwrap();
        assert!(old_value.is_some());
        assert_eq!(old_value.unwrap().to_string(), "value");
        assert_eq!(map.len().await.unwrap(), 0);
    }

    #[tokio::test]
    async fn test_json_map_operations() {
        let file = tempfile::NamedTempFile::new().unwrap();
        let path = file.path().to_string_lossy().to_string();
        let map = JsonMap::load_from(&path).await.unwrap();

        // 插入键值对
        let value1 = CollectionValue::String("first".to_string());
        assert!(map.insert("key1", value1).await.unwrap().is_none());

        // 插入另一个键值对
        let value2 = CollectionValue::String("second".to_string());
        assert!(map.insert("key2", value2).await.unwrap().is_none());

        // 验证长度
        assert_eq!(map.len().await.unwrap(), 2);

        // 更新已存在的键
        let new_value = CollectionValue::String("updated".to_string());
        let old_value = map.insert("key1", new_value).await.unwrap();
        assert!(old_value.is_some());
        assert_eq!(old_value.unwrap().to_string(), "first");

        // 验证更新后的值
        let value = map.get("key1").await.unwrap().unwrap();
        assert_eq!(value.to_string(), "updated");

        // 验证dump功能
        let all_entries = map.dump().await.unwrap();
        assert_eq!(all_entries.len(), 2);
        let mut entries_map = std::collections::HashMap::new();
        for (key, value) in all_entries {
            entries_map.insert(key, value.to_string());
        }
        assert_eq!(entries_map.get("key1"), Some(&"updated".to_string()));
        assert_eq!(entries_map.get("key2"), Some(&"second".to_string()));
    }

    #[tokio::test]
    async fn test_json_map_only_read_file_reload_on_every_read() {
        let mut file = tempfile::NamedTempFile::new().unwrap();
        file.write_all(br#"{"test": "value1"}"#).unwrap();
        file.flush().unwrap();
        let path = file.path().to_string_lossy().to_string();

        let map = JsonMap::open(path.as_str(), true).await.unwrap();
        let value = map.get("test").await.unwrap().unwrap();
        assert_eq!(value.to_string(), "value1");

        std::fs::write(path.as_str(), br#"{"test": "value2", "new_key": 1}"#).unwrap();

        let value = map.get("test").await.unwrap().unwrap();
        assert_eq!(value.to_string(), "value2");
        assert!(map.contains_key("new_key").await.unwrap());
        assert_eq!(map.len().await.unwrap(), 2);
    }

    #[test]
    fn test_json_map_borrowed_path_matches_kit() {
        let root = json!({
            "nested": [{"a": 1}, {"b": 2}],
            "other": {"": {"x": 1}, "0": {"y": 2}},
            "null": null, "scalar": 42, "a~1b": {"literal": 1}
        });
        let doc = JsonDocument::parse(root.to_string()).unwrap();
        for path in [
            "nested/0",
            "//nested/01",
            "other",
            "other/",
            "other/0",
            "other/no",
            "a~1b",
            "null",
            "scalar",
            "nested",
            "nested/2",
        ] {
            let expected = buckyos_kit::get_by_json_path(&root, path);
            assert_eq!(
                doc.object("test", Some(path)).ok(),
                expected.as_ref().and_then(serde_json::Value::as_object),
                "selector {path}"
            );
        }
    }

    #[tokio::test]
    async fn test_json_map_reuses_only_unchanged_source() {
        let file = tempfile::NamedTempFile::new().unwrap();
        let path = file.path().to_str().unwrap();
        std::fs::write(path, r#"{"a":{},"b":{}}"#).unwrap();
        let mut sources = HashMap::new();
        let a = JsonMap::open_with_sources(format!("{path}#a"), true, &mut sources)
            .await
            .unwrap();
        let first = sources[path].read(path).await.unwrap();
        let b = JsonMap::open_with_sources(format!("{path}#b"), true, &mut sources)
            .await
            .unwrap();
        assert!(Arc::ptr_eq(
            a.read_only.as_ref().unwrap(),
            b.read_only.as_ref().unwrap()
        ));
        assert!(Arc::ptr_eq(
            &first,
            &sources[path].read(path).await.unwrap()
        ));
        std::fs::write(path, r#"{"a":{},"b":{"new":true}}"#).unwrap();
        assert!(b.contains_key("new").await.unwrap());
        assert!(!a.contains_key("new").await.unwrap());
        assert!(!Arc::ptr_eq(
            &first,
            &sources[path].read(path).await.unwrap()
        ));
    }

    #[tokio::test]
    async fn test_json_map_read_only_update_and_recovery() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("route.json");
        let write = |data: &str| std::fs::write(&path, data).unwrap();
        let before = r#"{"nodes":[{"route":"before"}]}"#;
        let after = r#"{"nodes":[{"route":"latest"}]}"#;
        assert_eq!(before.len(), after.len());
        write(before);
        let map = JsonMap::open(format!("{}#/nodes/0", path.display()), true)
            .await
            .unwrap();
        assert_eq!(
            map.get("route").await.unwrap().unwrap().to_string(),
            "before"
        );

        write(after);
        assert_eq!(
            map.get("route").await.unwrap().unwrap().to_string(),
            "latest"
        );
        write("{");
        assert!(map.get("route").await.is_err());
        write(r#"{"nodes":[null]}"#);
        assert!(
            map.contains_key("route")
                .await
                .unwrap_err()
                .contains("cannot find json_path")
        );
        write(r#"{"nodes":[1]}"#);
        assert!(map.len().await.unwrap_err().contains("not a JSON object"));
        write("");
        assert!(map.dump().await.unwrap().is_empty());
        std::fs::remove_file(&path).unwrap();
        assert!(map.get("route").await.unwrap().is_none());

        let replacement = dir.path().join("next");
        std::fs::write(&replacement, after).unwrap();
        std::fs::rename(&replacement, &path).unwrap();
        assert_eq!(
            map.get("route").await.unwrap().unwrap().to_string(),
            "latest"
        );
        std::fs::write(&replacement, before).unwrap();
        std::fs::rename(&replacement, &path).unwrap();
        assert_eq!(
            map.get("route").await.unwrap().unwrap().to_string(),
            "before"
        );
    }

    #[tokio::test]
    async fn test_json_map_nested_values_are_independent() {
        let file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(file.path(), r#"{"app":{"port":80},"other":true}"#).unwrap();
        for read_only in [false, true] {
            let map = JsonMap::open(file.path().to_str().unwrap(), read_only)
                .await
                .unwrap();
            let CollectionValue::Map(app) = map.get("app").await.unwrap().unwrap() else {
                panic!("expected nested map");
            };
            app.remove("port").await.unwrap();
            let CollectionValue::Map(fresh) = map.get("app").await.unwrap().unwrap() else {
                panic!("expected nested map");
            };
            assert_eq!(fresh.get("port").await.unwrap().unwrap().to_string(), "80");
            assert_eq!(map.len().await.unwrap(), 2);
            assert!(map.contains_key("other").await.unwrap());
            assert!(map.get("missing").await.unwrap().is_none());
        }
    }

    #[tokio::test]
    async fn test_json_map_shared_file_selectors_follow_updates() {
        use crate::{CollectionConfig, CollectionType, GlobalCollectionManager};

        let file = tempfile::NamedTempFile::new().unwrap();
        let write = |a: &str, b: &str| {
            std::fs::write(
                file.path(),
                json!({"a":{"key":a}, "b":{"key":b}}).to_string(),
            )
            .unwrap();
        };
        let configs = || {
            ["a", "b"]
                .map(|name| CollectionConfig {
                    name: name.to_string(),
                    collection_type: CollectionType::JsonMap,
                    file_path: Some(format!("{}#{name}", file.path().display())),
                    only_read_file: true,
                    data: None,
                })
                .into()
        };
        write("one", "two");
        let mut manager = GlobalCollectionManager::create(configs()).await.unwrap();
        for (left, right) in [("one", "two"), ("two", "one")] {
            let a = manager.get_map("a").unwrap();
            let b = manager.get_map("b").unwrap();
            write(left, right);
            let (av, bv) = tokio::join!(a.get("key"), b.get("key"));
            assert_eq!(av.unwrap().unwrap().to_string(), left);
            assert_eq!(bv.unwrap().unwrap().to_string(), right);
            assert_eq!(a.dump().await.unwrap()[0].1.to_string(), left);
            std::sync::Arc::get_mut(&mut manager)
                .unwrap()
                .update(configs())
                .await
                .unwrap();
        }
    }

    #[tokio::test]
    async fn test_json_map_only_read_file_rejects_write_operations() {
        let mut file = tempfile::NamedTempFile::new().unwrap();
        file.write_all(br#"{"test": "value"}"#).unwrap();
        file.flush().unwrap();
        let path = file.path().to_string_lossy().to_string();

        let map = JsonMap::open(path.as_str(), true).await.unwrap();

        let err = map
            .insert("test", CollectionValue::String("changed".to_string()))
            .await
            .unwrap_err();
        assert!(err.contains("only_read_file"));

        let err = map
            .insert_new("new_key", CollectionValue::String("value".to_string()))
            .await
            .unwrap_err();
        assert!(err.contains("only_read_file"));

        let err = map.remove("test").await.unwrap_err();
        assert!(err.contains("only_read_file"));

        let content = std::fs::read_to_string(path).unwrap();
        assert_eq!(content, r#"{"test": "value"}"#);
    }

    #[tokio::test]
    async fn test_json_map_reads_object_as_map() {
        let mut file = tempfile::NamedTempFile::new().unwrap();
        file.write_all(br#"{"app":{"appid":"filebrowser","url":"http://127.0.0.1:10160"}}"#)
            .unwrap();
        file.flush().unwrap();
        let path = file.path().to_string_lossy().to_string();

        let map = JsonMap::open(path.as_str(), true).await.unwrap();
        let app = map.get("app").await.unwrap().unwrap();
        assert_eq!(app.get_type(), "Map");

        let app = match app {
            CollectionValue::Map(app) => app,
            other => panic!("expected map, got {}", other.get_type()),
        };

        let appid = app.get("appid").await.unwrap().unwrap();
        assert_eq!(appid.to_string(), "filebrowser");
        let url = app.get("url").await.unwrap().unwrap();
        assert_eq!(url.to_string(), "http://127.0.0.1:10160");
    }

    #[tokio::test]
    async fn test_json_map_reads_object_from_json_path() {
        let mut file = tempfile::NamedTempFile::new().unwrap();
        file.write_all(
            br#"{"app_info":{"appid":"filebrowser","url":"http://127.0.0.1:10160"},"other":{"k":"v"}}"#,
        )
        .unwrap();
        file.flush().unwrap();
        let path = format!("{}#app_info", file.path().to_string_lossy());

        let map = JsonMap::open(path.as_str(), true).await.unwrap();
        let appid = map.get("appid").await.unwrap().unwrap();
        assert_eq!(appid.to_string(), "filebrowser");
        let url = map.get("url").await.unwrap().unwrap();
        assert_eq!(url.to_string(), "http://127.0.0.1:10160");
        assert!(!map.contains_key("other").await.unwrap());
    }

    #[tokio::test]
    async fn test_json_map_json_path_requires_only_read_file() {
        let file = tempfile::NamedTempFile::new().unwrap();
        let path = format!("{}#app_info", file.path().to_string_lossy());

        let err = JsonMap::open(path.as_str(), false).await.err().unwrap();
        assert!(err.contains("only_read_file=true"));
    }
}
