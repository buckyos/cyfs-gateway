use std::sync::Arc;

use crate::{
    CollectionValue, EnvRef, MapCollectionRef, VariableVisitorRef,
    VariableVisitorWrapperForMapCollection,
};

// Shared HTTP variable definitions used by request visitors.

pub const HTTP_REQUEST_HEADER_VARS: &[(&str, &str, bool)] = &[
    ("REQ_host", "host", true),
    ("REQ_method", "method", true),
    ("REQ_content_length", "content-length", true),
    ("REQ_content_type", "content-type", true),
    ("REQ_user_agent", "user-agent", true),
];

/// Register only the header aliases. Each visitor owns the live request map,
/// while all requests use the same read-only alias definitions.
pub async fn register_http_request_header_vars(
    env: &EnvRef,
    collection: MapCollectionRef,
) -> Result<(), String> {
    let wrapper =
        VariableVisitorWrapperForMapCollection::with_defaults(collection, HTTP_REQUEST_HEADER_VARS);
    let visitor: VariableVisitorRef = Arc::new(Box::new(wrapper));
    for &(id, _, _) in HTTP_REQUEST_HEADER_VARS {
        env.create(id, CollectionValue::Visitor(visitor.clone()))
            .await?;
    }
    Ok(())
}
