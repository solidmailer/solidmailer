//! Fixed destinations. No redirects, plugins, URL fetching, tools or fallback.
use super::*;
use reqwest::{Client, RequestBuilder};
use std::time::Duration;

pub(super) struct Response {
    pub text: String,
    pub usage: Option<(i64, i64)>,
}

pub(super) struct Prompt {
    pub risk: bool,
    pub system: String,
    pub input: String,
    pub output: i64,
}

fn request(client: &Client, r: &Route, key: &str, p: &Prompt) -> RequestBuilder {
    let chat = json!([{"role":"system","content":p.system},{"role":"user","content":p.input}]);
    match r.provider {
        Provider::Openai=>client.post("https://api.openai.com/v1/chat/completions").bearer_auth(key)
            .json(&json!({"model":r.model,"messages":chat,"max_completion_tokens":p.output,"store":false})),
        Provider::Venice=>client.post("https://api.venice.ai/api/v1/chat/completions").bearer_auth(key)
            .json(&json!({"model":r.model,"messages":chat,"max_tokens":p.output,
                "venice_parameters":{"include_venice_system_prompt":false,"enable_web_search":"off","enable_web_scraping":false}})),
        Provider::Anthropic=>client.post("https://api.anthropic.com/v1/messages")
            .header("x-api-key",key).header("anthropic-version","2023-06-01")
            .json(&json!({"model":r.model,"max_tokens":p.output,"system":p.system,"messages":[{"role":"user","content":p.input}]})),
        Provider::Gemini=>client.post(format!("https://generativelanguage.googleapis.com/v1beta/models/{}:generateContent",r.model))
            .header("x-goog-api-key",key)
            .json(&json!({"systemInstruction":{"parts":[{"text":p.system}]},
                "contents":[{"role":"user","parts":[{"text":p.input}]}],"generationConfig":{"maxOutputTokens":p.output}})),
        Provider::Ollama => {
            let mut body=json!({"model":r.model,"stream":false,"messages":chat,"options":{"num_predict":p.output}});
            if p.risk {
                body["format"] = json!({
                    "type":"object", "required":["evidence","risk"], "additionalProperties":false,
                    "properties":{
                        "evidence":{"type":"array","maxItems":7,"items":{
                            "type":"object","required":["quote","signal"],"additionalProperties":false,
                            "properties":{"quote":{"type":"string"},"signal":{"type":"string",
                                "enum":["credentials","payment_change","impersonation","urgency","reply_mismatch","suspicious_link","sensitive_data"]}}
                        }},
                        "risk":{"type":"string","enum":["low","medium","high"]}
                    }
                });
                body["options"]["temperature"] = json!(0);
            }
            client.post("http://127.0.0.1:11434/api/chat")
                // CPU-only models can take over a minute even for short mail.
                .timeout(Duration::from_secs(180))
                .json(&body)
        }
    }
}

fn read(provider: Provider, v: &Value) -> Result<Response> {
    let blocks = |arr: &Value| {
        arr.as_array()
            .into_iter()
            .flatten()
            .filter(|b| b["thought"] != true && (b["type"].is_null() || b["type"] == "text"))
            .filter_map(|b| b["text"].as_str())
            .collect::<Vec<_>>()
            .join("\n")
    };
    let usage = &v["usage"];
    let (text, stop, counts) = match provider {
        Provider::Openai | Provider::Venice => {
            let choice = &v["choices"][0];
            (
                choice["message"]["content"]
                    .as_str()
                    .unwrap_or_default()
                    .to_owned(),
                &choice["finish_reason"],
                usage["prompt_tokens"]
                    .as_i64()
                    .zip(usage["completion_tokens"].as_i64()),
            )
        }
        Provider::Anthropic => (
            blocks(&v["content"]),
            &v["stop_reason"],
            usage["input_tokens"]
                .as_i64()
                .zip(usage["output_tokens"].as_i64()),
        ),
        Provider::Gemini => {
            let choice = &v["candidates"][0];
            let u = &v["usageMetadata"];
            let counts = u["promptTokenCount"]
                .as_i64()
                .zip(u["totalTokenCount"].as_i64())
                .and_then(|(i, total)| total.checked_sub(i).map(|o| (i, o)));
            (
                blocks(&choice["content"]["parts"]),
                &choice["finishReason"],
                counts,
            )
        }
        Provider::Ollama => (
            v["message"]["content"]
                .as_str()
                .unwrap_or_default()
                .to_owned(),
            &v["done_reason"],
            v["prompt_eval_count"]
                .as_i64()
                .zip(v["eval_count"].as_i64()),
        ),
    };
    ensure!(
        !matches!(stop.as_str(), Some("length" | "max_tokens" | "MAX_TOKENS")),
        invalid("AI response incomplete. Try a shorter message or a different model.")
    );
    let text = text.trim();
    ensure!(
        !text.is_empty()
            && text.len() <= 32768
            && !text.contains('\0')
            && matches!(
                stop.as_str(),
                None | Some("stop" | "end_turn" | "STOP" | "stop_sequence")
            ),
        invalid("No usable response from this model")
    );
    Ok(Response {
        text: text.into(),
        usage: counts.filter(|(i, o)| (1..=1_000_000).contains(i) && (1..=1_000_000).contains(o)),
    })
}

pub(super) async fn connect(route: &Route) -> Result<Client> {
    let client = Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(40))
        .retry(reqwest::retry::never())
        .build()
        .map_err(|_| invalid("AI client unavailable"))?;
    if route.provider == Provider::Ollama {
        // A loopback host can serve a remote model under a local alias.
        // Inspect the model without sending any email or authentication data.
        let info = send(
            client
                .post("http://127.0.0.1:11434/api/show")
                .timeout(Duration::from_secs(5))
                .json(&json!({"model":route.model})),
        )
        .await?;
        ensure!(
            info["details"].is_object()
                && info["remote_host"].is_null()
                && info["remote_model"].is_null(),
            invalid(
                "Ollama must serve a local model. Disable cloud features on the Ollama server."
            )
        );
    }
    Ok(client)
}

pub(super) async fn call(
    client: &Client,
    route: &Route,
    key: &str,
    prompt: &Prompt,
) -> Result<Response> {
    let body = send(request(client, route, key, prompt)).await?;
    read(route.provider, &body)
}

async fn send(request: RequestBuilder) -> Result<Value> {
    let mut res = request
        .send()
        .await
        .map_err(|_| invalid("AI provider unavailable or timed out"))?;
    ensure!(
        res.status().is_success(),
        invalid(format!(
            "AI provider returned HTTP {}. Check the key, model and provider limits.",
            res.status().as_u16()
        ))
    );
    let mut data = Vec::new();
    while let Some(chunk) = res
        .chunk()
        .await
        .map_err(|_| invalid("AI response interrupted"))?
    {
        ensure!(
            data.len() + chunk.len() <= 256 * 1024,
            invalid("AI response too large")
        );
        data.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&data).map_err(|_| invalid("Invalid AI response"))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn provider_contracts() {
        crate::tls::ensure_crypto_provider();
        let client = Client::new();
        let prompt = Prompt {
            risk: false,
            system: "rules".into(),
            input: "sample".into(),
            output: 512,
        };
        let chat = json!({"choices":[{"message":{"content":"hi"},"finish_reason":"stop"}],"usage":{"prompt_tokens":12,"completion_tokens":9}});
        for (provider, host, auth, res) in [
            (
                Provider::Openai,
                "api.openai.com",
                "authorization",
                chat.clone(),
            ),
            (Provider::Venice, "api.venice.ai", "authorization", chat),
            (
                Provider::Anthropic,
                "api.anthropic.com",
                "x-api-key",
                json!({"content":[{"type":"thinking","text":"hidden"},{"type":"text","text":"hi"}],"usage":{"input_tokens":12,"output_tokens":9}}),
            ),
            (
                Provider::Gemini,
                "generativelanguage.googleapis.com",
                "x-goog-api-key",
                json!({"candidates":[{"content":{"parts":[{"thought":true,"text":"hidden"},{"text":"hi"}]}}],"usageMetadata":{"promptTokenCount":12,"totalTokenCount":21}}),
            ),
            (
                Provider::Ollama,
                "127.0.0.1",
                "",
                json!({"message":{"content":"hi"},"prompt_eval_count":12,"eval_count":9}),
            ),
        ] {
            let r = Route {
                provider,
                model: "example".into(),
                input_rate: 0,
                output_rate: 0,
            };
            let req = request(&client, &r, "test-key", &prompt).build().unwrap();
            assert_eq!(req.url().host_str(), Some(host));
            assert!(req.url().query().is_none());
            if auth.is_empty() {
                assert!(!req.headers().contains_key("authorization"))
            } else {
                assert_eq!(req.url().scheme(), "https");
                assert!(req.headers()[auth].to_str().unwrap().ends_with("test-key"))
            }
            let b = std::str::from_utf8(req.body().unwrap().as_bytes().unwrap()).unwrap();
            assert!(
                b.contains("sample")
                    && b.contains("rules")
                    && b.contains("512")
                    && !b.contains("test-key")
            );
            let parsed = read(provider, &res).unwrap();
            assert_eq!(parsed.text, "hi");
            assert_eq!(parsed.usage, Some((12, 9)));
            assert!(read(provider, &json!({"error":"private body"})).is_err());
        }
    }
}
