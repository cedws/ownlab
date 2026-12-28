//! The API's route table: axum routes that also say what they are.
//!
//! Every route is added with an [`Op`], which names it and says how much
//! access it takes, so there are no routes without either. What it takes and
//! answers is read off the handler's signature. [`Api::finish`] makes the
//! router and its `OpenAPI` description from the same table.

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::sync::Arc;

use axum::extract::{Extension, Path, Query, RawPathParams, Request, State, WebSocketUpgrade};
use axum::handler::Handler;
use axum::http::{Method, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::{MethodFilter, on};
use axum::{Json, Router};
use ownlab_api::auth::{Level, Scope};
use ownlab_api::name::Name;
use schemars::generate::{SchemaGenerator, SchemaSettings};
use schemars::{JsonSchema, Schema};
use serde_json::{Map, Value, json};

use super::ApiError;
use crate::daemon::Daemon;

/// Who a request comes from. Every way in to the API adds one; a request
/// without is refused.
#[derive(Debug, Clone)]
pub struct Caller {
    /// The signed-in client; none for the host's user and the web console.
    pub client: Option<String>,
    pub scope: Scope,
}

impl Caller {
    /// The host's user, or the web console.
    pub const OWNER: Self = Self {
        client: None,
        scope: Scope::ALL,
    };

    /// Refuse a caller with less than this access.
    pub fn need(&self, level: Level) -> Result<(), ApiError> {
        if self.scope.level >= level {
            return Ok(());
        }
        Err(ApiError::forbidden(format!(
            "this takes {level} access, and this client was given {} access",
            self.scope.level
        )))
    }
}

type SchemaFn = fn(&mut SchemaGenerator) -> Schema;

fn schema_of<T: JsonSchema>(g: &mut SchemaGenerator) -> Schema {
    g.subschema_for::<T>()
}

/// A body: its content type and schema.
type Content = (&'static str, SchemaFn);

/// What an operation takes and answers, from its handler's signature.
#[derive(Debug, Clone, Default)]
pub struct Shape {
    query: Option<SchemaFn>,
    body: Option<Content>,
    response: Option<Content>,
}

/// An argument of a handler.
pub trait Input {
    fn describe(_: &mut Shape) {}
}
impl<T> Input for State<T> {}
impl<T> Input for Extension<T> {}
/// Path parameters are described by the path itself.
impl<T> Input for Path<T> {}
impl Input for Request {}
impl Input for WebSocketUpgrade {}
impl Input for String {
    fn describe(s: &mut Shape) {
        s.body = Some(("text/plain", schema_of::<String>));
    }
}
impl<T: JsonSchema> Input for Query<T> {
    fn describe(s: &mut Shape) {
        s.query = Some(schema_of::<T>);
    }
}
impl<T: JsonSchema> Input for Json<T> {
    fn describe(s: &mut Shape) {
        s.body = Some(("application/json", schema_of::<T>));
    }
}

/// What a handler returns.
pub trait Output {
    fn describe(_: &mut Shape) {}
}
impl Output for StatusCode {}
/// Said by [`Op::returns`].
impl Output for Response {}
impl<T: JsonSchema> Output for Json<T> {
    fn describe(s: &mut Shape) {
        s.response = Some(("application/json", schema_of::<T>));
    }
}
impl<T: Output> Output for Result<T, ApiError> {
    fn describe(s: &mut Shape) {
        T::describe(s);
    }
}

/// A handler, by its arguments `A`.
pub trait Described<A> {
    fn shape() -> Shape;
}
macro_rules! described {
    ($($arg:ident)*) => {
        impl<F, Fut, $($arg),*> Described<($($arg,)*)> for F
        where
            F: Fn($($arg),*) -> Fut,
            Fut: Future,
            Fut::Output: Output,
            $($arg: Input),*
        {
            fn shape() -> Shape {
                let mut s = Shape::default();
                $($arg::describe(&mut s);)*
                Fut::Output::describe(&mut s);
                s
            }
        }
    };
}
described!();
described!(A);
described!(A B);
described!(A B C);
described!(A B C D);
described!(A B C D E);

/// An operation: a method of a path.
#[derive(Debug, Clone)]
pub struct Op {
    id: &'static str,
    summary: &'static str,
    need: Level,
    /// Clients limited to some projects may call it though its path names
    /// none: it only shows or takes what is theirs.
    any_project: bool,
    status: StatusCode,
    shape: Shape,
}

fn op(need: Level, id: &'static str, summary: &'static str) -> Op {
    Op {
        id,
        summary,
        need,
        any_project: false,
        status: StatusCode::OK,
        shape: Shape::default(),
    }
}

/// An operation that only looks.
pub fn read(id: &'static str, summary: &'static str) -> Op {
    op(Level::Read, id, summary)
}

/// An operation that changes something in a project, or gives access to it.
pub fn write(id: &'static str, summary: &'static str) -> Op {
    op(Level::Write, id, summary)
}

/// An operation on the daemon itself, or one that gives lasting access to
/// more than a project.
pub fn admin(id: &'static str, summary: &'static str) -> Op {
    op(Level::Admin, id, summary)
}

impl Op {
    /// See [`Op::any_project`]: the handler checks the caller's projects.
    pub fn any_project(mut self) -> Self {
        self.any_project = true;
        self
    }

    /// The status of success, when it isn't 200.
    pub fn status(mut self, status: StatusCode) -> Self {
        self.status = status;
        self
    }

    /// The body of a handler that builds its own response.
    pub fn returns<T: JsonSchema>(mut self, content_type: &'static str) -> Self {
        self.shape.response = Some((content_type, schema_of::<T>));
        self
    }
}

/// The API's routes.
#[derive(Debug, Default)]
pub struct Api {
    router: Router<Arc<Daemon>>,
    ops: Vec<(Method, String, Op)>,
}

impl Api {
    pub fn route<H, T, A>(mut self, method: Method, path: &str, mut op: Op, handler: H) -> Self
    where
        H: Handler<T, Arc<Daemon>> + Described<A>,
        T: 'static,
    {
        let shape = H::shape();
        op.shape = Shape {
            response: op.shape.response.or(shape.response),
            ..shape
        };
        if op.shape.response.is_none() && op.status == StatusCode::OK {
            op.status = StatusCode::NO_CONTENT;
        }
        let filter = MethodFilter::try_from(method.clone()).expect("a method axum routes");
        let (need, any_project) = (op.need, op.any_project);
        let route = on(filter, handler).layer(axum::middleware::from_fn(
            move |params: RawPathParams, req: Request, next: Next| async move {
                let project = params.iter().find(|(k, _)| *k == "project").map(|p| p.1);
                match authorize(req.extensions().get(), project, need, any_project) {
                    Ok(()) => next.run(req).await,
                    Err(e) => e.into_response(),
                }
            },
        ));
        self.router = self.router.route(path, route);
        self.ops.push((method, path.to_owned(), op));
        self
    }

    pub fn merge(mut self, other: Self) -> Self {
        self.router = self.router.merge(other.router);
        self.ops.extend(other.ops);
        self
    }

    pub fn into_router(self) -> Router<Arc<Daemon>> {
        self.router
    }

    /// The `OpenAPI` 3.1 description of the routes.
    pub fn openapi(&self) -> Value {
        let settings = || {
            SchemaSettings::draft2020_12().with(|s| {
                s.definitions_path = "/components/schemas".into();
                s.meta_schema = None;
            })
        };
        let mut takes = settings().for_deserialize().into_generator();
        let mut gives = settings().for_serialize().into_generator();
        // Fill the generators first: which schemas are shared is only known
        // once they all exist.
        let mut parts = Vec::new();
        for (_, _, op) in &self.ops {
            parts.push((
                op.shape.query.map(|f| takes.root_or_sub(f)),
                op.shape.body.map(|(t, f)| (t, f(&mut takes).to_value())),
                op.shape
                    .response
                    .map(|(t, f)| (t, f(&mut gives).to_value())),
            ));
        }
        let error = schema_of::<ownlab_api::api::ErrorBody>(&mut gives).to_value();
        let mut inputs = takes.take_definitions(true);
        let mut schemas = gives.take_definitions(true);
        schemas.values_mut().for_each(omit_null);
        // A type can differ by direction: what has a default may be left out
        // of a request, but is always in a response. Those (and what refers
        // to them) get a schema of their own for requests.
        let differing = differing(&inputs, &schemas);
        for (name, mut schema) in std::mem::take(&mut inputs) {
            rename_refs(&mut schema, &differing);
            if differing.contains(&name) {
                schemas.insert(format!("{name}Input"), schema);
            } else {
                schemas.entry(name).or_insert(schema);
            }
        }

        let mut paths: BTreeMap<&str, Map<String, Value>> = BTreeMap::new();
        for ((method, path, op), (query, body, response)) in self.ops.iter().zip(parts) {
            let mut o = json!({
                "operationId": op.id,
                "summary": op.summary,
                "tags": [tag(path)],
                "security": [{ "oauth": [op.need.as_str()] }],
            });
            let mut parameters: Vec<Value> = path
                .split('/')
                .filter_map(|s| s.strip_prefix('{')?.strip_suffix('}'))
                .map(|name| {
                    json!({ "name": name, "in": "path", "required": true, "schema": { "type": "string" } })
                })
                .collect();
            if let Some(q) = query {
                parameters.extend(query_parameters(&q));
            }
            if !parameters.is_empty() {
                o["parameters"] = parameters.into();
            }
            if let Some((content_type, mut schema)) = body {
                rename_refs(&mut schema, &differing);
                o["requestBody"] =
                    json!({ "required": true, "content": { content_type: { "schema": schema } } });
            }
            let mut ok = json!({ "description": op.status.canonical_reason().unwrap_or("OK") });
            if let Some((content_type, schema)) = response {
                ok["content"] = json!({ content_type: { "schema": schema } });
            }
            o["responses"] = json!({
                op.status.as_str(): ok,
                "default": {
                    "description": "Error",
                    "content": { "application/json": { "schema": error } },
                },
            });
            paths
                .entry(path)
                .or_default()
                .insert(method.as_str().to_ascii_lowercase(), o);
        }
        let mut doc = json!({
            "openapi": "3.1.0",
            "info": {
                "title": "ownlab",
                "description": "The API of the ownlab daemon. On its unix socket it needs no \
                                sign-in; on the tailnet, clients get a token with OAuth 2.",
                "version": env!("CARGO_PKG_VERSION"),
                "license": { "name": env!("CARGO_PKG_LICENSE") },
            },
            "servers": [
                { "url": "/api", "description": "On the tailnet, with the web console" },
                { "url": "/", "description": "The daemon's unix socket" },
            ],
            "paths": paths,
            "components": {
                "schemas": schemas,
                "securitySchemes": {
                    "oauth": {
                        "type": "oauth2",
                        "description": "Also the device flow, at `/oauth/device_authorization`. \
                                        Add `project:NAME` scopes to limit a token to projects.",
                        "flows": {
                            "authorizationCode": {
                                "authorizationUrl": "/authorize",
                                "tokenUrl": "/oauth/token",
                                "refreshUrl": "/oauth/token",
                                "scopes": {
                                    "read": "Look at everything but credentials and backups' contents",
                                    "write": "Change projects and what is in them, and get into workloads",
                                    "admin": "Change the daemon's settings and who has access",
                                },
                            },
                        },
                    },
                },
            },
        });
        plain_text(&mut doc);
        doc
    }
}

/// Whether `caller` may call an operation, on `project` if its path names one.
pub(crate) fn authorize(
    caller: Option<&Caller>,
    project: Option<&str>,
    need: Level,
    any_project: bool,
) -> Result<(), ApiError> {
    let forbidden = |msg| Err(ApiError(StatusCode::FORBIDDEN, msg));
    let Some(caller) = caller else {
        return forbidden("the request has no caller".into());
    };
    caller.need(need)?;
    let scope = &caller.scope;
    if scope.projects.is_empty() || any_project {
        return Ok(());
    }
    match project.map(str::parse::<Name>) {
        Some(Ok(p)) if scope.in_project(&p) => Ok(()),
        Some(_) => forbidden("this client wasn't given access to this project".into()),
        None => forbidden("this client was only given access to some projects".into()),
    }
}

// ---------------------------------------------------------------------------
// Schemas
// ---------------------------------------------------------------------------

trait Inline {
    /// The schema itself, not a reference to it: query parameters are its
    /// fields.
    fn root_or_sub(&mut self, f: SchemaFn) -> Value;
}
impl Inline for SchemaGenerator {
    fn root_or_sub(&mut self, f: SchemaFn) -> Value {
        // On a generator of its own, so that it isn't listed as a schema.
        let mut g = self.settings().clone().into_generator();
        let v = f(&mut g).to_value();
        match v["$ref"].as_str().and_then(|r| r.rsplit('/').next()) {
            Some(name) => g.definitions()[name].clone(),
            None => v,
        }
    }
}

fn query_parameters(schema: &Value) -> Vec<Value> {
    let required: Vec<&Value> = schema["required"]
        .as_array()
        .into_iter()
        .flatten()
        .collect();
    schema["properties"]
        .as_object()
        .into_iter()
        .flatten()
        .map(|(name, s)| {
            let mut s = s.clone();
            let description = s.as_object_mut().and_then(|s| s.remove("description"));
            drop_null(&mut s);
            let mut p = json!({ "name": name, "in": "query", "schema": s });
            if required.iter().any(|r| *r == name) {
                p["required"] = true.into();
            }
            if let Some(d) = description {
                p["description"] = d;
            }
            p
        })
        .collect()
}

/// Definitions whose schema isn't the same in both, or refers to one.
fn differing(a: &Map<String, Value>, b: &Map<String, Value>) -> BTreeSet<String> {
    let mut out: BTreeSet<String> = a
        .iter()
        .filter(|(k, v)| b.get(*k).is_some_and(|w| w != *v))
        .map(|(k, _)| k.clone())
        .collect();
    loop {
        let more: Vec<String> = a
            .iter()
            .filter(|(k, v)| b.contains_key(*k) && !out.contains(*k) && refers_to(v, &out))
            .map(|(k, _)| k.clone())
            .collect();
        if more.is_empty() {
            return out;
        }
        out.extend(more);
    }
}

fn reference(v: &Value) -> Option<&str> {
    v.get("$ref")?
        .as_str()?
        .strip_prefix("#/components/schemas/")
}

fn refers_to(v: &Value, names: &BTreeSet<String>) -> bool {
    reference(v).is_some_and(|r| names.contains(r))
        || match v {
            Value::Object(m) => m.values().any(|v| refers_to(v, names)),
            Value::Array(a) => a.iter().any(|v| refers_to(v, names)),
            _ => false,
        }
}

fn rename_refs(v: &mut Value, names: &BTreeSet<String>) {
    if let Some(r) = reference(v).filter(|r| names.contains(*r)) {
        v["$ref"] = format!("#/components/schemas/{r}Input").into();
    }
    each(v, &mut |v| rename_refs(v, names));
}

fn each(v: &mut Value, f: &mut impl FnMut(&mut Value)) {
    match v {
        Value::Object(m) => m.values_mut().for_each(f),
        Value::Array(a) => a.iter_mut().for_each(f),
        _ => {}
    }
}

/// `T | null` as `T`.
fn drop_null(s: &mut Value) {
    let Some(s) = s.as_object_mut() else { return };
    if let Some(Value::Array(types)) = s.get_mut("type") {
        types.retain(|t| t != "null");
        if let [one] = types.as_slice() {
            let one = one.clone();
            s.insert("type".into(), one);
        }
    }
    if let Some(Value::Array(any)) = s.get_mut("anyOf") {
        any.retain(|t| t["type"] != "null");
        if let [Value::Object(one)] = any.as_slice() {
            let one = one.clone();
            s.remove("anyOf");
            s.extend(one);
        }
    }
    s.retain(|k, v| k != "default" || !v.is_null());
}

/// In a response, an optional field is left out when there is nothing to
/// say: it is never null.
fn omit_null(s: &mut Value) {
    let required: Vec<String> = s["required"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|r| r.as_str().map(str::to_owned))
        .collect();
    if let Some(props) = s.get_mut("properties").and_then(Value::as_object_mut) {
        for (_, p) in props.iter_mut().filter(|(k, _)| !required.contains(k)) {
            drop_null(p);
        }
    }
    each(s, &mut omit_null);
}

/// Rustdoc's links mean nothing here: ``[`policy`](crate::policy)`` is
/// `` `policy` ``.
fn plain_text(v: &mut Value) {
    if let Some(Value::String(d)) = v.get_mut("description") {
        let mut out = String::new();
        let mut rest = d.as_str();
        while let Some(open) = rest.find('[') {
            let (before, link) = rest.split_at(open);
            let Some(close) = link.find(']') else { break };
            let (text, after) = (&link[1..close], &link[close + 1..]);
            let target = after.starts_with('(').then(|| after.find(')')).flatten();
            out.push_str(before);
            if target.is_some() || text.starts_with('`') {
                out.push_str(text);
            } else {
                out.push_str(&link[..=close]);
            }
            rest = target.map_or(after, |t| &after[t + 1..]);
        }
        out.push_str(rest);
        *d = out;
    }
    each(v, &mut plain_text);
}

/// The group of a path: `/v1/projects/{project}/volumes/{name}` is one of
/// `volumes`.
fn tag(path: &str) -> &str {
    let rest = path.trim_start_matches("/v1/");
    match rest.strip_prefix("projects/{project}/") {
        Some(inner) => inner.split('/').next().unwrap_or(inner),
        None if rest.starts_with("projects") => "projects",
        None if rest.starts_with("registry") => "registry",
        None if rest.starts_with("grants") || rest == "whoami" => "access",
        None => "daemon",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn callers_get_what_they_were_given() {
        let ok = |scope: &str, project, need, any_project| {
            let caller = Caller {
                client: Some("test".into()),
                scope: scope.parse().unwrap(),
            };
            authorize(Some(&caller), project, need, any_project).is_ok()
        };
        assert!(ok("write", Some("shop"), Level::Write, false));
        assert!(ok("write", None, Level::Read, false));
        assert!(!ok("write", None, Level::Admin, false));
        assert!(!ok("read", Some("shop"), Level::Write, false));

        let shop = "write project:shop";
        assert!(ok(shop, Some("shop"), Level::Write, false));
        assert!(!ok(shop, Some("blog"), Level::Read, false));
        assert!(!ok(shop, Some("not a name"), Level::Read, false));
        // The host's own things aren't in any project.
        assert!(!ok(shop, None, Level::Read, false));
        assert!(ok(shop, None, Level::Read, true));

        assert!(authorize(None, None, Level::Read, true).is_err());
        assert!(authorize(Some(&Caller::OWNER), None, Level::Admin, false).is_ok());
    }
}
