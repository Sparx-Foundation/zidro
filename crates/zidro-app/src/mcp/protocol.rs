//! JSON-RPC 2.0 and the MCP methods on top of it: `initialize`, `ping`,
//! `tools/list` and `tools/call`. Transport-independent; the HTTP server and
//! the stdio bridge both hand messages to [`handle`].

use serde_json::{Map, Value, json};

/// Protocol versions this server speaks, newest first.
pub const VERSIONS: &[&str] = &["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];

pub const PARSE_ERROR: i64 = -32700;
const INVALID_REQUEST: i64 = -32600;
const METHOD_NOT_FOUND: i64 = -32601;
const INVALID_PARAMS: i64 = -32602;

/// How `tools/call` is answered: the app's tools, or the bridge's message
/// that Zidro isn't running.
pub type Call<'a> = &'a dyn Fn(&str, &Map<String, Value>) -> Result<Value, String>;

/// Answers one message or a batch. Notifications and responses get no
/// answer: `None`.
pub fn handle(message: &Value, call: Call) -> Option<Value> {
    match message {
        Value::Array(batch) if batch.is_empty() => Some(error(Value::Null, INVALID_REQUEST, "empty batch")),
        Value::Array(batch) => {
            let answers: Vec<Value> = batch.iter().filter_map(|m| handle_one(m, call)).collect();
            (!answers.is_empty()).then_some(Value::Array(answers))
        }
        m => handle_one(m, call),
    }
}

/// Parses `body` and answers it.
pub fn handle_text(body: &str, call: Call) -> Option<Value> {
    match serde_json::from_str::<Value>(body) {
        Ok(message) => handle(&message, call),
        Err(e) => Some(error(Value::Null, PARSE_ERROR, &format!("invalid JSON: {e}"))),
    }
}

fn handle_one(message: &Value, call: Call) -> Option<Value> {
    let Some(m) = message.as_object() else {
        return Some(error(Value::Null, INVALID_REQUEST, "a message must be an object"));
    };
    let id = m.get("id").cloned();
    let Some(method) = m.get("method").and_then(Value::as_str) else {
        // A response to something we asked: we never ask, so ignore it.
        return match id {
            Some(_) if m.contains_key("result") || m.contains_key("error") => None,
            id => Some(error(id.unwrap_or(Value::Null), INVALID_REQUEST, "method is missing")),
        };
    };
    // Notifications (`notifications/initialized`, `notifications/cancelled` …) need no answer.
    let id = id?;
    let params = m.get("params").and_then(Value::as_object).cloned().unwrap_or_default();
    let result = match method {
        "initialize" => Ok(initialize(&params)),
        "ping" => Ok(json!({})),
        "tools/list" => Ok(super::tools::Tools::list()),
        "tools/call" => match params.get("name").and_then(Value::as_str) {
            Some(name) => {
                let args = params.get("arguments").and_then(Value::as_object).cloned().unwrap_or_default();
                call(name, &args).map_err(|e| (INVALID_PARAMS, e))
            }
            None => Err((INVALID_PARAMS, "name is missing".to_owned())),
        },
        // Clients may ask for these even though the capabilities don't offer them.
        "resources/list" => Ok(json!({ "resources": [] })),
        "resources/templates/list" => Ok(json!({ "resourceTemplates": [] })),
        "prompts/list" => Ok(json!({ "prompts": [] })),
        _ => Err((METHOD_NOT_FOUND, format!("method not found: {method}"))),
    };
    Some(match result {
        Ok(result) => json!({ "jsonrpc": "2.0", "id": id, "result": result }),
        Err((code, message)) => error(id, code, &message),
    })
}

fn initialize(params: &Map<String, Value>) -> Value {
    let asked = params.get("protocolVersion").and_then(Value::as_str);
    let version = asked.filter(|v| VERSIONS.contains(v)).unwrap_or(VERSIONS[0]);
    json!({
        "protocolVersion": version,
        "capabilities": { "tools": { "listChanged": false } },
        "serverInfo": {
            "name": "zidro",
            "title": "Zidro",
            "version": env!("CARGO_PKG_VERSION"),
        },
        "instructions": super::tools::INSTRUCTIONS,
    })
}

pub fn error(id: Value, code: i64, message: &str) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } })
}
