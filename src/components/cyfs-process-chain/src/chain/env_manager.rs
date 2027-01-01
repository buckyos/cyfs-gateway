use log::{Level, log};

use super::env::{Env, EnvLevel, EnvRef};
use super::external::EnvExternalRef;
use crate::collection::*;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, OnceLock, RwLock, Weak};

enum PathCollection {
    Root(EnvRef),
    List(ListCollectionRef),
    Map(MapCollectionRef),
    Set(SetCollectionRef),           // Only for the last part of the path
    MultiMap(MultiMapCollectionRef), // Only for the last part of the path
}

impl PathCollection {
    fn parse_list_index(key: &str) -> Result<usize, String> {
        key.parse::<usize>().map_err(|e| {
            let msg = format!("Invalid list index '{}': {}", key, e);
            warn!("{}", msg);
            msg
        })
    }

    pub async fn get(&self, key: &str) -> Result<Option<CollectionValue>, String> {
        match self {
            PathCollection::Root(env) => env.get(key).await,
            PathCollection::List(list) => {
                let index = Self::parse_list_index(key)?;
                list.get(index).await
            }
            PathCollection::Map(map) => map.get(key).await,
            PathCollection::Set(set) => match set.contains(key).await? {
                true => Ok(Some(CollectionValue::String(key.to_string()))),
                false => Ok(None),
            },
            PathCollection::MultiMap(multi_map) => multi_map
                .get_many(key)
                .await
                .map(|value| value.map(CollectionValue::Set)),
        }
    }

    pub async fn insert_new(&self, key: &str, value: CollectionValue) -> Result<bool, String> {
        match self {
            PathCollection::Root(env) => env.create(key, value).await,
            PathCollection::List(list) => {
                let index = Self::parse_list_index(key)?;
                let len = list.len().await?;
                if index > len {
                    let msg = format!("List index out of bounds for create: {} > {}", index, len);
                    warn!("{}", msg);
                    return Err(msg);
                }

                if index == len {
                    list.insert(index, value).await?;
                    Ok(true)
                } else {
                    Ok(false)
                }
            }
            PathCollection::Map(map) => map.insert_new(key, value).await,
            PathCollection::Set(set) => {
                if let CollectionValue::String(s) = value {
                    set.insert(&s).await
                } else {
                    let msg = format!("Expected a string value for Set collection at '{}'", key);
                    warn!("{}", msg);
                    Err(msg)
                }
            }
            PathCollection::MultiMap(_multi_map) => {
                let msg = format!(
                    "Cannot insert new value into MultiMap collection at '{}'",
                    key
                );
                warn!("{}", msg);
                Err(msg)
            }
        }
    }

    pub async fn insert(
        &self,
        key: &str,
        value: CollectionValue,
    ) -> Result<Option<CollectionValue>, String> {
        match self {
            PathCollection::Root(env) => env.set(key, value).await,
            PathCollection::List(list) => {
                let index = Self::parse_list_index(key)?;
                let len = list.len().await?;
                if index < len {
                    list.set(index, value).await
                } else if index == len {
                    list.insert(index, value).await?;
                    Ok(None)
                } else {
                    let msg = format!("List index out of bounds for set: {} > {}", index, len);
                    warn!("{}", msg);
                    Err(msg)
                }
            }
            PathCollection::Map(map) => map.insert(key, value).await,
            PathCollection::Set(set) => {
                if let CollectionValue::String(s) = value {
                    match set.insert(&s).await? {
                        true => Ok(None),
                        false => Ok(Some(CollectionValue::String(s))),
                    }
                } else {
                    let msg = format!("Expected a string value for Set collection at '{}'", key);
                    warn!("{}", msg);
                    Err(msg)
                }
            }
            PathCollection::MultiMap(multi_map) => {
                if let CollectionValue::String(s) = value {
                    match multi_map.insert(key, &s).await? {
                        true => Ok(None),
                        false => Ok(Some(CollectionValue::String(s))),
                    }
                } else {
                    let msg = format!("Expected a Set value for MultiMap collection at '{}'", key);
                    warn!("{}", msg);
                    Err(msg)
                }
            }
        }
    }

    pub async fn remove(&self, key: &str) -> Result<Option<CollectionValue>, String> {
        match self {
            PathCollection::Root(env) => env.remove(key).await,
            PathCollection::List(list) => {
                let index = Self::parse_list_index(key)?;
                list.remove(index).await
            }
            PathCollection::Map(map) => map.remove(key).await,
            PathCollection::Set(set) => {
                if set.contains(key).await? {
                    set.remove(key).await?;
                    Ok(Some(CollectionValue::String(key.to_string())))
                } else {
                    Ok(None)
                }
            }
            PathCollection::MultiMap(multi_map) => {
                let ret = multi_map.remove_all(key).await?;
                Ok(ret.map(CollectionValue::Set))
            }
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum MissingVarPolicy {
    #[default]
    Lenient,
    Strict,
}

impl MissingVarPolicy {
    pub fn as_str(&self) -> &'static str {
        match self {
            MissingVarPolicy::Lenient => "lenient",
            MissingVarPolicy::Strict => "strict",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CoercionPolicy {
    #[default]
    Legacy,
    Warn,
    Strict,
}

impl CoercionPolicy {
    pub fn as_str(&self) -> &'static str {
        match self {
            CoercionPolicy::Legacy => "legacy",
            CoercionPolicy::Warn => "warn",
            CoercionPolicy::Strict => "strict",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExecutionPolicy {
    pub missing_var: MissingVarPolicy,
    pub coercion: CoercionPolicy,
}

impl Default for ExecutionPolicy {
    fn default() -> Self {
        Self {
            missing_var: MissingVarPolicy::Lenient,
            coercion: CoercionPolicy::Legacy,
        }
    }
}

// Keep both fields in a single snapshot, including when another thread changes
// only one field. The encoding is private and independent of enum discriminants.
pub(crate) struct AtomicExecutionPolicy(AtomicU8);

impl Default for AtomicExecutionPolicy {
    fn default() -> Self {
        Self(AtomicU8::new(Self::encode(ExecutionPolicy::default())))
    }
}

impl AtomicExecutionPolicy {
    const STRICT_MISSING: u8 = 0b100;
    const COERCION_MASK: u8 = 0b011;

    fn encode(policy: ExecutionPolicy) -> u8 {
        let missing = match policy.missing_var {
            MissingVarPolicy::Lenient => 0,
            MissingVarPolicy::Strict => Self::STRICT_MISSING,
        };
        let coercion = match policy.coercion {
            CoercionPolicy::Legacy => 0,
            CoercionPolicy::Warn => 1,
            CoercionPolicy::Strict => 2,
        };
        missing | coercion
    }

    fn decode(bits: u8) -> ExecutionPolicy {
        ExecutionPolicy {
            missing_var: if bits & Self::STRICT_MISSING != 0 {
                MissingVarPolicy::Strict
            } else {
                MissingVarPolicy::Lenient
            },
            coercion: match bits & Self::COERCION_MASK {
                0 => CoercionPolicy::Legacy,
                1 => CoercionPolicy::Warn,
                2 => CoercionPolicy::Strict,
                _ => unreachable!("invalid coercion policy"),
            },
        }
    }

    pub(crate) fn load(&self) -> ExecutionPolicy {
        Self::decode(self.0.load(Ordering::Acquire))
    }

    // Reapply the edit on contention. Return only the committed change so a
    // retry never duplicates logging. Most forks already have the default.
    pub(crate) fn update(
        &self,
        edit: impl Fn(&mut ExecutionPolicy),
    ) -> Option<(ExecutionPolicy, ExecutionPolicy)> {
        let mut bits = self.0.load(Ordering::Acquire);
        loop {
            let old = Self::decode(bits);
            let mut new = old;
            edit(&mut new);
            let next = Self::encode(new);
            if bits == next {
                return None;
            }
            match self
                .0
                .compare_exchange_weak(bits, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return Some((old, new)),
                Err(actual) => bits = actual,
            }
        }
    }
}

#[derive(Clone)]
pub struct EnvManager {
    global: EnvRef,
    chain: EnvRef,
    scope: Arc<ScopeState>,
}

// A JS object can outlive the request (even just until the next GC).
// Keep access to this exact fork while its Rust owner is alive.
#[derive(Clone)]
pub(crate) struct WeakEnvManager {
    global: Weak<Env>,
    chain: Weak<Env>,
    scope: Weak<ScopeState>,
}

impl WeakEnvManager {
    pub(crate) fn owner(&self) -> &Weak<Env> {
        &self.global
    }

    pub(crate) fn upgrade(&self, level: Option<EnvLevel>) -> Option<EnvManager> {
        let global = self.global.upgrade()?;
        let chain = match self.chain.upgrade() {
            Some(chain) => chain,
            None if level == Some(EnvLevel::Global) => global.create_child_env(EnvLevel::Chain),
            None => return None,
        };
        // A saved handle belongs to its original block. Once that block
        // ends, implicit lookup starts at the surviving chain (and then
        // global). Never bind to a later block or revive its local values.
        let scope = match self.scope.upgrade() {
            Some(scope) => scope,
            None if level == Some(EnvLevel::Block) => return None,
            None => Arc::new(ScopeState::default()),
        };
        Some(EnvManager {
            global,
            chain,
            scope,
        })
    }
}

// Cloning an EnvManager shares all three fields, even before the first
// access to a block variable. Forks get a fresh ScopeState.
#[derive(Default)]
struct ScopeState {
    block: OnceLock<EnvRef>,
    var_level_tracker: RwLock<HashMap<String, EnvLevel>>,
    policy: AtomicExecutionPolicy,
}

impl EnvManager {
    pub(crate) fn downgrade(&self) -> WeakEnvManager {
        WeakEnvManager {
            global: Arc::downgrade(&self.global),
            chain: Arc::downgrade(&self.chain),
            scope: Arc::downgrade(&self.scope),
        }
    }

    pub(crate) fn is_simple_root_key(key: &str) -> bool {
        !key.is_empty()
            && key
                .chars()
                .all(|ch| !matches!(ch, '.' | '[' | ']' | '\\' | '(' | ')') && !ch.is_whitespace())
    }

    pub fn get_log_level(&self) -> Level {
        let level = self.global.log_level().max(self.chain.log_level());
        // Looking up the log level must not create a block scope.
        match self.scope.block.get() {
            Some(block) => level.max(block.log_level()),
            None => level,
        }
    }

    pub fn new(global_env: EnvRef, chain_env: EnvRef) -> Self {
        assert!(
            global_env.level() == EnvLevel::Global,
            "Global environment must be at global level"
        );
        assert!(
            chain_env.level() == EnvLevel::Chain,
            "Chain environment must be at chain level"
        );

        Self {
            global: global_env,
            chain: chain_env,
            scope: Arc::new(ScopeState::default()),
        }
    }

    pub fn policy(&self) -> ExecutionPolicy {
        self.scope.policy.load()
    }

    fn update_policy(&self, edit: impl Fn(&mut ExecutionPolicy)) {
        if let Some((old, new)) = self.scope.policy.update(edit) {
            log!(
                self.get_log_level(),
                "Execution policy changed from '{:?}' to '{:?}'",
                old,
                new
            );
        }
    }

    pub fn set_policy(&self, policy: ExecutionPolicy) {
        self.update_policy(|current| *current = policy);
    }

    pub fn missing_var_policy(&self) -> MissingVarPolicy {
        self.policy().missing_var
    }

    pub fn set_missing_var_policy(&self, policy: MissingVarPolicy) {
        self.update_policy(|current| current.missing_var = policy);
    }

    pub fn coercion_policy(&self) -> CoercionPolicy {
        self.policy().coercion
    }

    pub fn set_coercion_policy(&self, policy: CoercionPolicy) {
        self.update_policy(|current| current.coercion = policy);
    }

    pub fn create_chain_env(&self) -> EnvRef {
        Arc::new(Env::new(EnvLevel::Chain, Some(self.global.clone())))
    }

    pub async fn add_env_external(
        &self,
        level: EnvLevel,
        id: &str,
        external: EnvExternalRef,
    ) -> Result<(), String> {
        let env = self.get_env(level);
        env.env_external_manager().add_external(id, external).await
    }

    pub async fn remove_env_external(
        &self,
        level: EnvLevel,
        id: &str,
    ) -> Result<Option<EnvExternalRef>, String> {
        let env = self.get_env(level);
        env.env_external_manager().remove_external(id).await
    }

    pub async fn get_env_external(
        &self,
        level: EnvLevel,
        id: &str,
    ) -> Result<Option<EnvExternalRef>, String> {
        let env = self.get_env(level);
        env.env_external_manager().get_external(id).await
    }

    fn get_env(&self, level: EnvLevel) -> &EnvRef {
        match level {
            EnvLevel::Global => &self.global,
            EnvLevel::Chain => &self.chain,
            EnvLevel::Block => self.get_block(),
        }
    }

    fn normalize_path_part(part: String) -> String {
        let part = part.trim();
        if part.len() >= 2 && part.starts_with('(') && part.ends_with(')') {
            part[1..part.len() - 1].trim().to_string()
        } else {
            part.to_string()
        }
    }

    fn parse_bracket_part(key: &str, start: usize) -> Result<(String, usize), String> {
        let mut i = start + '['.len_utf8();
        if i >= key.len() {
            return Err(format!("Unclosed bracket segment in key: {}", key));
        }

        while i < key.len() {
            let ch = key[i..].chars().next().unwrap();
            if ch.is_whitespace() {
                i += ch.len_utf8();
                continue;
            }
            break;
        }

        if i >= key.len() {
            return Err(format!("Unclosed bracket segment in key: {}", key));
        }

        let first = key[i..].chars().next().unwrap();
        if first == '"' || first == '\'' {
            let quote = first;
            i += quote.len_utf8();

            let mut content = String::new();
            let mut escaped = false;
            let mut closed = false;

            while i < key.len() {
                let ch = key[i..].chars().next().unwrap();
                i += ch.len_utf8();

                if escaped {
                    content.push(ch);
                    escaped = false;
                    continue;
                }

                if ch == '\\' {
                    escaped = true;
                    continue;
                }

                if ch == quote {
                    closed = true;
                    break;
                }

                content.push(ch);
            }

            if !closed {
                return Err(format!("Unclosed quoted bracket segment in key: {}", key));
            }

            while i < key.len() {
                let ch = key[i..].chars().next().unwrap();
                if ch.is_whitespace() {
                    i += ch.len_utf8();
                    continue;
                }
                break;
            }

            if i >= key.len() || !key[i..].starts_with(']') {
                return Err(format!("Missing closing ']' in key: {}", key));
            }

            return Ok((content, i + ']'.len_utf8()));
        }

        let mut depth = 1usize;
        let mut content = String::new();
        while i < key.len() {
            let ch = key[i..].chars().next().unwrap();
            i += ch.len_utf8();

            if ch == '[' {
                depth += 1;
                content.push(ch);
                continue;
            }

            if ch == ']' {
                depth -= 1;
                if depth == 0 {
                    return Ok((content.trim().to_string(), i));
                }
                content.push(ch);
                continue;
            }

            content.push(ch);
        }

        Err(format!("Unclosed bracket segment in key: {}", key))
    }

    fn parse_var(key: &str) -> Vec<String> {
        let mut parts = Vec::new();
        let mut current = String::new();
        let mut i = 0usize;
        while i < key.len() {
            let ch = key[i..].chars().next().unwrap();

            if ch == '\\' {
                i += ch.len_utf8();
                if i < key.len() {
                    let escaped = key[i..].chars().next().unwrap();
                    current.push(escaped);
                    i += escaped.len_utf8();
                } else {
                    current.push('\\');
                }
                continue;
            }

            if ch == '.' {
                if !current.is_empty() {
                    parts.push(Self::normalize_path_part(std::mem::take(&mut current)));
                }
                i += ch.len_utf8();
                continue;
            }

            if ch == '[' {
                if !current.is_empty() {
                    parts.push(Self::normalize_path_part(std::mem::take(&mut current)));
                }

                match Self::parse_bracket_part(key, i) {
                    Ok((part, next)) => {
                        parts.push(Self::normalize_path_part(part));
                        i = next;
                    }
                    Err(_e) => {
                        // Keep backward compatible behavior: treat unmatched '[' as a normal character.
                        current.push(ch);
                        i += ch.len_utf8();
                    }
                }
                continue;
            }

            current.push(ch);
            i += ch.len_utf8();
        }

        if !current.is_empty() || parts.is_empty() {
            parts.push(Self::normalize_path_part(current));
        }

        parts
    }

    fn get_var_level_for_root(&self, key: &str) -> EnvLevel {
        let tracker = self.scope.var_level_tracker.read().unwrap();
        tracker.get(key).cloned().unwrap_or_default()
    }

    pub fn get_var_level(&self, key: &str) -> EnvLevel {
        if Self::is_simple_root_key(key) {
            return self.get_var_level_for_root(key);
        }

        let key_list = Self::parse_var(key);
        self.get_var_level_for_root(key_list[0].as_str())
    }

    // Get the exact tracked level entry for a variable.
    // Returns None when there is no tracker entry (different from get_var_level defaulting).
    fn var_level_entry_for_root(&self, key: &str) -> Option<EnvLevel> {
        let tracker = self.scope.var_level_tracker.read().unwrap();
        tracker.get(key).cloned()
    }

    pub fn var_level_entry(&self, key: &str) -> Option<EnvLevel> {
        if Self::is_simple_root_key(key) {
            return self.var_level_entry_for_root(key);
        }

        let key_list = Self::parse_var(key);
        self.var_level_entry_for_root(key_list[0].as_str())
    }

    // Restore tracked level entry precisely.
    // Some(level) => set entry, None => remove entry.
    fn restore_var_level_entry_for_root(&self, key: &str, level: Option<EnvLevel>) {
        let mut tracker = self.scope.var_level_tracker.write().unwrap();
        match level {
            Some(level) => {
                let prev = tracker.insert(key.to_string(), level);
                if prev != Some(level) {
                    log!(
                        self.get_log_level(),
                        "Variable '{}' tracker restored from '{:?}' to '{}'",
                        key,
                        prev,
                        level.as_str()
                    );
                }
            }
            None => {
                let prev = tracker.remove(key);
                if prev.is_some() {
                    log!(
                        self.get_log_level(),
                        "Variable '{}' tracker entry removed (previous: '{:?}')",
                        key,
                        prev
                    );
                }
            }
        }
    }

    pub fn restore_var_level_entry(&self, key: &str, level: Option<EnvLevel>) {
        if Self::is_simple_root_key(key) {
            self.restore_var_level_entry_for_root(key, level);
            return;
        }

        let key_list = Self::parse_var(key);
        self.restore_var_level_entry_for_root(key_list[0].as_str(), level);
    }

    fn change_var_level_for_root(&self, key: &str, level: Option<EnvLevel>) {
        let level = level.unwrap_or_default();
        let mut tracker = self.scope.var_level_tracker.write().unwrap();
        match tracker.entry(key.to_string()) {
            std::collections::hash_map::Entry::Occupied(mut entry) => {
                if entry.get() != &level {
                    log!(
                        self.get_log_level(),
                        "Variable '{}' level changed from '{}' to '{}'",
                        key,
                        entry.get().as_str(),
                        level.as_str()
                    );
                    entry.insert(level);
                } else {
                    debug!("Variable '{}' already at level '{}'", key, level.as_str());
                }
            }
            std::collections::hash_map::Entry::Vacant(entry) => {
                if level != EnvLevel::default() {
                    entry.insert(level);
                    log!(
                        self.get_log_level(),
                        "Variable '{}' set to level '{}'",
                        key,
                        level.as_str()
                    );
                }
            }
        }
    }

    pub fn change_var_level(&self, key: &str, level: Option<EnvLevel>) {
        if Self::is_simple_root_key(key) {
            self.change_var_level_for_root(key, level);
            return;
        }

        let key_list = Self::parse_var(key);
        self.change_var_level_for_root(key_list[0].as_str(), level);
    }

    fn should_change_var_level_for_root(&self, key: &str, level: EnvLevel) -> bool {
        match self.var_level_entry_for_root(key) {
            Some(current_level) => current_level != level,
            None => level != EnvLevel::default(),
        }
    }

    fn resolve_level(&self, key: &str, level: Option<EnvLevel>) -> EnvLevel {
        level.unwrap_or_else(|| self.get_var_level_for_root(key))
    }

    /*
    // FIXME: Should we allow moving variables between levels? or just track their level?
    fn move_var_level(&self, key: &str, from: EnvLevel, to: EnvLevel) {
        let from_env = self.get_env(from);
        let value = from_env.delete(key);
        if let Some(value) = value {
            let to_end = self.get_env(to);
            if let Some(prev) = to_end.set(key, &value) {
                log!(
                    self.get_log_level(),
                    "Moved variable '{}' from '{}' to '{}', replaced value: {}",
                    key,
                    from.as_str(),
                    to.as_str(),
                    prev
                );
            } else {
                log!(
                    self.get_log_level(),
                    "Moved variable '{}' from '{}' to '{}'",
                    key,
                    from.as_str(),
                    to.as_str()
                );
            }
        } else {
            warn!(
                "Variable '{}' not found in '{}' environment, cannot move to '{}'",
                key, from.as_str(), to.as_str()
            );
        }
    }
    */

    pub fn get_global(&self) -> &EnvRef {
        &self.global
    }

    pub fn get_chain(&self) -> &EnvRef {
        &self.chain
    }

    pub fn get_block(&self) -> &EnvRef {
        self.scope
            .block
            .get_or_init(|| self.chain.create_child_env(EnvLevel::Block))
    }

    pub async fn create(
        &self,
        key: &str,
        value: CollectionValue,
        level: EnvLevel,
    ) -> Result<bool, String> {
        if Self::is_simple_root_key(key) {
            let ret = self.get_env(level).create(key, value).await?;
            if ret && self.should_change_var_level_for_root(key, level) {
                self.change_var_level_for_root(key, Some(level));
            }

            return Ok(ret);
        }

        let key_list = Self::parse_var(key);
        let root_key = key_list[0].as_str();

        let ret = self.create_inner(level, &key_list, value).await?;

        if ret && self.should_change_var_level_for_root(root_key, level) {
            self.change_var_level_for_root(root_key, Some(level));
        }

        Ok(ret)
    }

    // Get the parent collection by path, returns None if not found
    // The middle part of the key_list must be a map collection
    async fn get_parent_collection_by_path(
        &self,
        key_list: &[String],
        level: EnvLevel,
    ) -> Result<Option<PathCollection>, String> {
        let mut current = PathCollection::Root(self.get_env(level).clone());
        let sub_key_list = &key_list[0..key_list.len() - 1];
        for (i, part) in sub_key_list.iter().enumerate() {
            if let Some(value) = current.get(part.as_str()).await? {
                if let CollectionValue::Map(map) = value {
                    current = PathCollection::Map(map);
                } else if let CollectionValue::List(list) = value {
                    current = PathCollection::List(list);
                } else {
                    if let CollectionValue::MultiMap(multi_map) = &value {
                        if i == sub_key_list.len() - 1 {
                            // Last part can be a multi-map
                            return Ok(Some(PathCollection::MultiMap(multi_map.clone())));
                        }
                    } else if let CollectionValue::Set(set) = &value
                        && i == sub_key_list.len() - 1
                    {
                        // Last part can be a set
                        return Ok(Some(PathCollection::Set(set.clone())));
                    }

                    let msg = format!("Expected a map at '{}', found: {}", part, value);
                    warn!("{}", msg);
                    return Err(msg);
                }
            } else {
                return Ok(None); // Not found, return None
            }
        }

        Ok(Some(current))
    }

    async fn create_inner(
        &self,
        level: EnvLevel,
        key_list: &[String],
        value: CollectionValue,
    ) -> Result<bool, String> {
        let Some(coll) = self.get_parent_collection_by_path(key_list, level).await? else {
            // If parent is None, caller need to create the collection on the path
            let msg = format!(
                "Parent collection not found for key list '{:?}', please create the collection first",
                key_list
            );
            warn!("{}", msg);
            return Err(msg);
        };
        let key = key_list.last().unwrap().as_str();
        coll.insert_new(key, value).await
    }

    pub async fn create_collection(
        &self,
        key: &str,
        collection_type: CollectionType,
        level: EnvLevel,
    ) -> Result<Option<CollectionValue>, String> {
        let value = match collection_type {
            CollectionType::List => {
                let collection =
                    Arc::new(Box::new(MemoryListCollection::new()) as Box<dyn ListCollection>);
                CollectionValue::List(collection)
            }
            CollectionType::Set => {
                let collection =
                    Arc::new(Box::new(MemorySetCollection::new()) as Box<dyn SetCollection>);
                CollectionValue::Set(collection)
            }
            CollectionType::Map => {
                let collection =
                    Arc::new(Box::new(MemoryMapCollection::new()) as Box<dyn MapCollection>);
                CollectionValue::Map(collection)
            }

            CollectionType::MultiMap => {
                let collection = Arc::new(
                    Box::new(MemoryMultiMapCollection::new()) as Box<dyn MultiMapCollection>
                );
                CollectionValue::MultiMap(collection)
            }
        };

        match self.create(key, value.clone(), level).await? {
            true => Ok(Some(value)),
            false => Ok(None),
        }
    }

    // Set a value in the environment, level can be specified or depends on the variable's current level in the tracker
    pub async fn set(
        &self,
        key: &str,
        value: CollectionValue,
        level: Option<EnvLevel>,
    ) -> Result<Option<CollectionValue>, String> {
        log!(
            self.get_log_level(),
            "Setting variable '{}' to value: {:?}",
            key,
            value
        );

        if Self::is_simple_root_key(key) {
            let level = self.resolve_level(key, level);
            return self.set_simple_root_at_level(key, value, level).await;
        }

        let key_list = Self::parse_var(key);
        let root_key = key_list[0].as_str();
        let level = self.resolve_level(root_key, level);

        let ret = self.set_inner(level, &key_list, value).await?;
        if self.should_change_var_level_for_root(root_key, level) {
            self.change_var_level_for_root(root_key, Some(level));
        }

        Ok(ret)
    }

    pub(crate) async fn set_simple_root_at_level(
        &self,
        key: &str,
        value: CollectionValue,
        level: EnvLevel,
    ) -> Result<Option<CollectionValue>, String> {
        debug_assert!(Self::is_simple_root_key(key));

        let ret = self.get_env(level).set(key, value).await?;
        if self.should_change_var_level_for_root(key, level) {
            self.change_var_level_for_root(key, Some(level));
        }

        Ok(ret)
    }

    pub(crate) async fn set_simple_root_at_explicit_level(
        &self,
        key: &str,
        value: CollectionValue,
        level: EnvLevel,
    ) -> Result<Option<CollectionValue>, String> {
        debug_assert!(Self::is_simple_root_key(key));

        let ret = self.get_env(level).set(key, value).await?;
        self.change_var_level_for_root(key, Some(level));

        Ok(ret)
    }

    async fn set_inner(
        &self,
        level: EnvLevel,
        key_list: &[String],
        value: CollectionValue,
    ) -> Result<Option<CollectionValue>, String> {
        let parent = self.get_parent_collection_by_path(key_list, level).await?;
        if parent.is_none() {
            let msg = format!(
                "Parent collection not found for key list '{:?}', please create the collection first",
                key_list
            );
            warn!("{}", msg);
            return Err(msg);
        }

        let coll = parent.unwrap();
        let key = key_list.last().unwrap().as_str();
        coll.insert(key, value).await
    }

    // The caller has classified the key, but its binding can change between
    // calls (including after a local assignment in the current block).
    pub(crate) fn simple_root_scope(&self, key: &str, level: Option<EnvLevel>) -> &Env {
        debug_assert!(Self::is_simple_root_key(key));
        self.get_env(self.resolve_level(key, level))
    }

    pub async fn get(
        &self,
        key: &str,
        level: Option<EnvLevel>,
    ) -> Result<Option<CollectionValue>, String> {
        if Self::is_simple_root_key(key) {
            return self.simple_root_scope(key, level).get(key).await;
        }

        let key_list = Self::parse_var(key);
        let level = self.resolve_level(key_list[0].as_str(), level);

        self.get_inner(level, &key_list).await
    }

    async fn get_inner(
        &self,
        level: EnvLevel,
        key_list: &[String],
    ) -> Result<Option<CollectionValue>, String> {
        log!(
            self.get_log_level(),
            "Getting variable '{}' at level '{}'",
            key_list.join("."),
            level.as_str()
        );
        let parent = self.get_parent_collection_by_path(key_list, level).await?;
        if parent.is_none() {
            debug!(
                "Parent collection not found while getting key list '{:?}', returning None",
                key_list
            );
            return Ok(None);
        }

        let coll = parent.unwrap();
        let key = key_list.last().unwrap().as_str();
        coll.get(key).await
    }

    pub async fn remove(
        &self,
        key: &str,
        level: Option<EnvLevel>,
    ) -> Result<Option<CollectionValue>, String> {
        if Self::is_simple_root_key(key) {
            let level = self.resolve_level(key, level);
            return self.get_env(level).remove(key).await;
        }

        let key_list = Self::parse_var(key);
        let level = self.resolve_level(key_list[0].as_str(), level);

        self.remove_inner(level, &key_list).await
    }

    async fn remove_inner(
        &self,
        level: EnvLevel,
        key_list: &[String],
    ) -> Result<Option<CollectionValue>, String> {
        let parent = self.get_parent_collection_by_path(key_list, level).await?;
        if parent.is_none() {
            let msg = format!(
                "Parent collection not found for key list '{:?}', please create the collection first",
                key_list
            );
            warn!("{}", msg);
            return Err(msg);
        }

        let coll = parent.unwrap();
        let key = key_list.last().unwrap().as_str();
        coll.remove(key).await
    }
}

#[cfg(test)]
mod tests {
    use super::{EnvLevel, EnvManager};
    use crate::chain::Env;
    use crate::collection::{
        CollectionValue, ListCollection, MapCollection, MemoryListCollection, MemoryMapCollection,
    };
    use std::sync::Arc;

    #[test]
    fn policy_retry_preserves_the_intervening_update() {
        use super::{AtomicExecutionPolicy, CoercionPolicy, ExecutionPolicy, MissingVarPolicy};
        use std::cell::Cell;

        let policy = AtomicExecutionPolicy::default();
        let initial = ExecutionPolicy::default();
        assert_eq!(policy.update(|p| *p = initial), None);
        let intervening = ExecutionPolicy {
            coercion: CoercionPolicy::Warn,
            ..initial
        };
        let expected = ExecutionPolicy {
            missing_var: MissingVarPolicy::Strict,
            ..intervening
        };
        // Force a competing write between the load and the first CAS without
        // depending on how the OS schedules the concurrent setter tests.
        let first = Cell::new(true);
        let change = policy.update(|p| {
            if first.replace(false) {
                assert_eq!(
                    policy.update(|p| *p = intervening),
                    Some((initial, intervening))
                );
            }
            p.missing_var = MissingVarPolicy::Strict;
        });
        assert_eq!(change, Some((intervening, expected)));
        assert_eq!(policy.load(), expected);
    }

    #[test]
    fn test_parse_var_dynamic_segments() {
        assert_eq!(
            EnvManager::parse_var("test1.test2"),
            vec!["test1".to_string(), "test2".to_string()]
        );

        assert_eq!(
            EnvManager::parse_var("test1.(key2)"),
            vec!["test1".to_string(), "key2".to_string()]
        );

        assert_eq!(
            EnvManager::parse_var("a.(b).(c)"),
            vec!["a".to_string(), "b".to_string(), "c".to_string()]
        );

        assert_eq!(
            EnvManager::parse_var("geoByIp.1\\.2\\.3\\.4.country"),
            vec![
                "geoByIp".to_string(),
                "1.2.3.4".to_string(),
                "country".to_string()
            ]
        );

        assert_eq!(
            EnvManager::parse_var("geoByIp[\"1.2.3.4\"].country"),
            vec![
                "geoByIp".to_string(),
                "1.2.3.4".to_string(),
                "country".to_string()
            ]
        );

        assert_eq!(
            EnvManager::parse_var("REQ.headers['x-forwarded-for']"),
            vec![
                "REQ".to_string(),
                "headers".to_string(),
                "x-forwarded-for".to_string()
            ]
        );

        assert_eq!(
            EnvManager::parse_var("geoByIp[$REQ.clientIp].country"),
            vec![
                "geoByIp".to_string(),
                "$REQ.clientIp".to_string(),
                "country".to_string()
            ]
        );

        assert_eq!(
            EnvManager::parse_var("records[0].payload.key"),
            vec![
                "records".to_string(),
                "0".to_string(),
                "payload".to_string(),
                "key".to_string()
            ]
        );

        assert_eq!(
            EnvManager::parse_var("matrix[1][0]"),
            vec!["matrix".to_string(), "1".to_string(), "0".to_string()]
        );
    }

    async fn make_record_entry(key: &str, name: &str) -> Arc<Box<dyn MapCollection>> {
        let map = Arc::new(Box::new(MemoryMapCollection::new()) as Box<dyn MapCollection>);
        map.insert("key", CollectionValue::String(key.to_string()))
            .await
            .unwrap();
        map.insert("name", CollectionValue::String(name.to_string()))
            .await
            .unwrap();
        map
    }

    async fn make_route_config(prefix: &str, target: &str) -> Arc<Box<dyn MapCollection>> {
        let route = Arc::new(Box::new(MemoryMapCollection::new()) as Box<dyn MapCollection>);
        route
            .insert("prefix", CollectionValue::String(prefix.to_string()))
            .await
            .unwrap();
        route
            .insert("target", CollectionValue::String(target.to_string()))
            .await
            .unwrap();

        let config = Arc::new(Box::new(MemoryMapCollection::new()) as Box<dyn MapCollection>);
        config
            .insert("route", CollectionValue::Map(route))
            .await
            .unwrap();
        config
    }

    #[tokio::test]
    async fn test_list_path_supports_set_and_remove() {
        let global = Arc::new(Env::new(EnvLevel::Global, None));
        let chain = global.create_child_env(EnvLevel::Chain);
        let manager = EnvManager::new(global, chain);

        let records = Arc::new(Box::new(MemoryListCollection::new()) as Box<dyn ListCollection>);
        records
            .push(CollectionValue::Map(
                make_record_entry("alpha", "first").await,
            ))
            .await
            .unwrap();
        records
            .push(CollectionValue::Map(
                make_record_entry("beta", "second").await,
            ))
            .await
            .unwrap();
        records
            .push(CollectionValue::Map(
                make_record_entry("gamma", "third").await,
            ))
            .await
            .unwrap();

        manager
            .create("records", CollectionValue::List(records), EnvLevel::Chain)
            .await
            .unwrap();

        manager
            .set(
                "records[0].key",
                CollectionValue::String("updated".to_string()),
                Some(EnvLevel::Chain),
            )
            .await
            .unwrap();

        let first_key = manager
            .get("records[0].key", Some(EnvLevel::Chain))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(first_key.as_str(), Some("updated"));

        let removed = manager
            .remove("records[1]", Some(EnvLevel::Chain))
            .await
            .unwrap()
            .unwrap();
        assert!(removed.is_map(), "expected removed list item to be map");

        let shifted_name = manager
            .get("records[1].name", Some(EnvLevel::Chain))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(shifted_name.as_str(), Some("third"));
    }

    #[tokio::test]
    async fn test_simple_root_key_implicit_set_follows_tracked_level() {
        let global = Arc::new(Env::new(EnvLevel::Global, None));
        let chain = global.create_child_env(EnvLevel::Chain);
        let manager = EnvManager::new(global, chain);

        manager
            .create(
                "shared",
                CollectionValue::String("global".to_string()),
                EnvLevel::Global,
            )
            .await
            .unwrap();
        manager
            .create(
                "shared",
                CollectionValue::String("chain".to_string()),
                EnvLevel::Chain,
            )
            .await
            .unwrap();
        manager
            .create(
                "shared",
                CollectionValue::String("block".to_string()),
                EnvLevel::Block,
            )
            .await
            .unwrap();

        assert_eq!(manager.get_var_level("shared"), EnvLevel::Block);

        manager
            .set(
                "shared",
                CollectionValue::String("block-updated".to_string()),
                None,
            )
            .await
            .unwrap();

        assert_eq!(
            manager
                .get("shared", Some(EnvLevel::Block))
                .await
                .unwrap()
                .unwrap()
                .as_str(),
            Some("block-updated")
        );
        assert_eq!(
            manager
                .get("shared", Some(EnvLevel::Chain))
                .await
                .unwrap()
                .unwrap()
                .as_str(),
            Some("chain")
        );
        assert_eq!(
            manager
                .get("shared", Some(EnvLevel::Global))
                .await
                .unwrap()
                .unwrap()
                .as_str(),
            Some("global")
        );

        manager
            .set(
                "shared",
                CollectionValue::String("chain-updated".to_string()),
                Some(EnvLevel::Chain),
            )
            .await
            .unwrap();
        assert_eq!(manager.get_var_level("shared"), EnvLevel::Chain);

        manager
            .set(
                "shared",
                CollectionValue::String("chain-implicit".to_string()),
                None,
            )
            .await
            .unwrap();

        assert_eq!(
            manager
                .get("shared", Some(EnvLevel::Block))
                .await
                .unwrap()
                .unwrap()
                .as_str(),
            Some("block-updated")
        );
        assert_eq!(
            manager
                .get("shared", Some(EnvLevel::Chain))
                .await
                .unwrap()
                .unwrap()
                .as_str(),
            Some("chain-implicit")
        );
        assert_eq!(
            manager
                .get("shared", Some(EnvLevel::Global))
                .await
                .unwrap()
                .unwrap()
                .as_str(),
            Some("global")
        );
    }

    #[tokio::test]
    async fn test_path_set_follows_tracked_root_level_and_preserves_other_levels() {
        let global = Arc::new(Env::new(EnvLevel::Global, None));
        let chain = global.create_child_env(EnvLevel::Chain);
        let manager = EnvManager::new(global, chain);

        manager
            .create(
                "config",
                CollectionValue::Map(make_route_config("global-prefix", "global-target").await),
                EnvLevel::Global,
            )
            .await
            .unwrap();
        manager
            .create(
                "config",
                CollectionValue::Map(make_route_config("chain-prefix", "chain-target").await),
                EnvLevel::Chain,
            )
            .await
            .unwrap();
        manager
            .create(
                "config",
                CollectionValue::Map(make_route_config("block-prefix", "block-target").await),
                EnvLevel::Block,
            )
            .await
            .unwrap();

        assert_eq!(manager.get_var_level("config"), EnvLevel::Block);

        manager
            .set(
                "config.route.prefix",
                CollectionValue::String("block-prefix-updated".to_string()),
                None,
            )
            .await
            .unwrap();

        assert_eq!(
            manager
                .get("config.route.prefix", Some(EnvLevel::Block))
                .await
                .unwrap()
                .unwrap()
                .as_str(),
            Some("block-prefix-updated")
        );
        assert_eq!(
            manager
                .get("config.route.prefix", Some(EnvLevel::Chain))
                .await
                .unwrap()
                .unwrap()
                .as_str(),
            Some("chain-prefix")
        );
        assert_eq!(
            manager
                .get("config.route.prefix", Some(EnvLevel::Global))
                .await
                .unwrap()
                .unwrap()
                .as_str(),
            Some("global-prefix")
        );

        manager
            .set(
                "config.route.target",
                CollectionValue::String("chain-target-updated".to_string()),
                Some(EnvLevel::Chain),
            )
            .await
            .unwrap();
        assert_eq!(manager.get_var_level("config"), EnvLevel::Chain);

        manager
            .set(
                "config.route.prefix",
                CollectionValue::String("chain-prefix-implicit".to_string()),
                None,
            )
            .await
            .unwrap();

        assert_eq!(
            manager
                .get("config.route.prefix", Some(EnvLevel::Block))
                .await
                .unwrap()
                .unwrap()
                .as_str(),
            Some("block-prefix-updated")
        );
        assert_eq!(
            manager
                .get("config.route.target", Some(EnvLevel::Block))
                .await
                .unwrap()
                .unwrap()
                .as_str(),
            Some("block-target")
        );
        assert_eq!(
            manager
                .get("config.route.prefix", Some(EnvLevel::Chain))
                .await
                .unwrap()
                .unwrap()
                .as_str(),
            Some("chain-prefix-implicit")
        );
        assert_eq!(
            manager
                .get("config.route.target", Some(EnvLevel::Chain))
                .await
                .unwrap()
                .unwrap()
                .as_str(),
            Some("chain-target-updated")
        );
        assert_eq!(
            manager
                .get("config.route.prefix", Some(EnvLevel::Global))
                .await
                .unwrap()
                .unwrap()
                .as_str(),
            Some("global-prefix")
        );
        assert_eq!(
            manager
                .get("config.route.target", Some(EnvLevel::Global))
                .await
                .unwrap()
                .unwrap()
                .as_str(),
            Some("global-target")
        );
    }
}
