use axum::extract::Path;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use rust_embed::RustEmbed;

/// Strict zero-CDN Content-Security-Policy for the embedded Obsidian Studio web console.
pub const WEB_CSP_HEADER: &str = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'";

#[derive(RustEmbed)]
#[folder = "../../web/dist"]
struct WebAssets;

pub(crate) async fn serve_index() -> Response {
    serve_asset("index.html")
}

pub(crate) async fn serve_path(Path(path): Path<String>) -> Response {
    let clean = path.trim_start_matches('/');
    if clean.is_empty() {
        return serve_asset("index.html");
    }
    serve_asset(clean)
}

fn serve_asset(path: &str) -> Response {
    // Reject path traversal segments explicitly.
    if path.split('/').any(|seg| seg == ".." || seg.is_empty()) {
        return StatusCode::NOT_FOUND.into_response();
    }
    let Some(file) = WebAssets::get(path) else {
        return StatusCode::NOT_FOUND.into_response();
    };

    let content_type = mime_for_path(path);
    let cache_control = if path.starts_with("fonts/") || path.starts_with("assets/") {
        "public, max-age=86400"
    } else {
        "no-cache"
    };

    let mut resp = Response::new(axum::body::Body::from(file.data.into_owned()));
    *resp.status_mut() = StatusCode::OK;
    let headers = resp.headers_mut();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(WEB_CSP_HEADER),
    );
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static(cache_control),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    resp
}

fn mime_for_path(path: &str) -> &'static str {
    let ext = path.rsplit('.').next().unwrap_or("");
    match ext {
        "html" => "text/html; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "js" => "application/javascript; charset=utf-8",
        "svg" => "image/svg+xml",
        "woff2" => "font/woff2",
        "json" => "application/json; charset=utf-8",
        "txt" => "text/plain; charset=utf-8",
        "png" => "image/png",
        _ => "application/octet-stream",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_console_assets_exist_and_contain_zero_external_cdn_urls() {
        for required in [
            "index.html",
            "app.css",
            "app.js",
            "assets/governor-mark-dark.svg",
            "assets/governor-mark-light.svg",
            "fonts/figtree-400.woff2",
            "fonts/commit-mono-400.woff2",
            "fonts/big-shoulders-800.woff2",
            "fonts/LICENSE.txt",
        ] {
            assert!(
                WebAssets::get(required).is_some(),
                "missing embedded web asset `{required}`"
            );
        }

        for text_file in ["index.html", "app.css", "app.js"] {
            let content =
                String::from_utf8(WebAssets::get(text_file).unwrap().data.into_owned()).unwrap();
            assert!(
                !content.contains("http://") && !content.contains("https://"),
                "embedded console asset `{text_file}` must contain zero external CDN URLs"
            );
        }
    }
}
