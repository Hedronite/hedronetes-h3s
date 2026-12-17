mod common;
use common::Server;
use http_body_util::BodyExt;
use prost::Message;
use serde_json::json;

#[derive(Clone, PartialEq, Message)]
struct OpenApiDocument {
    #[prost(string, tag = "1")]
    swagger: String,
}

#[tokio::test]
async fn openapi_v2_describes_core_objects_helm_validates() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(dir.path()).await;
    let (code, doc) = s.json(s.admin(), "GET", "/openapi/v2", json!({})).await;
    assert_eq!(code, 200, "{doc}");
    assert_eq!(doc["swagger"], "2.0");
    for kind in ["ConfigMap", "Secret", "Namespace"] {
        let key = format!("io.k8s.api.core.v1.{kind}");
        assert_eq!(
            doc["definitions"][&key]["x-kubernetes-group-version-kind"][0]["kind"], kind,
            "{key}: {doc}"
        );
    }
    let (code, _) = s
        .json(s.admin(), "GET", "/openapi/v2?timeout=32s", json!({}))
        .await;
    assert_eq!(code, 200);
}

#[tokio::test]
async fn openapi_v2_serves_the_protobuf_stock_helm_requests() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(dir.path()).await;
    let response = s
        .raw(
            s.admin(),
            "GET",
            "/openapi/v2",
            json!({}),
            &[(
                "Accept",
                "application/com.github.proto-openapi.spec.v2@v1.0+protobuf",
            )],
        )
        .await;
    assert_eq!(response.status(), 200);
    assert_eq!(
        response.headers()["content-type"],
        "application/com.github.proto-openapi.spec.v2.v1.0+protobuf"
    );
    assert_eq!(
        response.headers()["vary"]
            .to_str()
            .unwrap()
            .to_ascii_lowercase(),
        "accept"
    );
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let document = OpenApiDocument::decode(body).unwrap();
    assert_eq!(document.swagger, "2.0");
}

fn at<'a>(value: &'a serde_json::Value, path: &[&str]) -> &'a serde_json::Value {
    static NULL: serde_json::Value = serde_json::Value::Null;
    path.iter()
        .fold(value, |current, key| current.get(*key).unwrap_or(&NULL))
}

/// # Panics
/// Panics when the RuntimeClass GVK or top-level properties are missing.
fn assert_runtimeclass_membership(doc: &serde_json::Value) {
    let definition = at(doc, &["definitions", "io.k8s.api.node.v1.RuntimeClass"]);
    assert_eq!(
        at(definition, &["x-kubernetes-group-version-kind"]),
        &json!([{"group":"node.k8s.io","kind":"RuntimeClass","version":"v1"}]),
        "{doc}"
    );
    for property in ["handler", "overhead", "scheduling"] {
        assert!(
            at(definition, &["properties", property]).is_object(),
            "{property}: {definition}"
        );
    }
}

/// # Panics
/// Panics when RuntimeClass overhead or scheduling nested properties are wrong.
fn assert_runtimeclass_nested_properties(definition: &serde_json::Value) {
    let overhead = at(
        definition,
        &[
            "properties",
            "overhead",
            "properties",
            "podFixed",
            "additionalProperties",
        ],
    );
    assert!(overhead.is_object(), "overhead: {definition}");
    let selector = at(
        definition,
        &[
            "properties",
            "scheduling",
            "properties",
            "nodeSelector",
            "additionalProperties",
            "type",
        ],
    );
    assert_eq!(selector, "string", "nodeSelector: {definition}");
    let effect = at(
        definition,
        &[
            "properties",
            "scheduling",
            "properties",
            "tolerations",
            "items",
            "properties",
            "effect",
        ],
    );
    assert!(effect.is_object(), "effect: {definition}");
}

#[tokio::test]
/// # Panics
/// Panics when the OpenAPI endpoint fails or omits the RuntimeClass shape.
async fn openapi_v2_describes_runtimeclass() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(dir.path()).await;
    let (code, doc) = s.json(s.admin(), "GET", "/openapi/v2", json!({})).await;
    assert_eq!(code, 200, "{doc}");
    assert_runtimeclass_membership(&doc);
    let definition = at(&doc, &["definitions", "io.k8s.api.node.v1.RuntimeClass"]);
    assert_runtimeclass_nested_properties(definition);
}
