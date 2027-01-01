//! Static templates, documents, ASCII art, OpenAPI spec, and binary image fixtures for `httpbin_mh`.

pub const ROBOTS_TXT: &[u8] = b"User-agent: *\nDisallow: /deny\n";

pub const DENY_TXT: &[u8] = concat!(
    "\n          .-''''''-.\n",
    "        .' _      _ '.\n",
    "       /   O      O   \\\n",
    "      :                :\n",
    "      |                |\n",
    "      :       __       :\n",
    "       \\  .-\"`  `\"-.  /\n",
    "        '.          .'\n",
    "          '-......-'\n",
    "     YOU SHOULDN'T BE HERE\n"
)
.as_bytes();

pub const TEAPOT_TXT: &[u8] = b"\n    -=[ teapot ]=-\n\n       _...._\n     .'  _ _ `.\n    | .\"` ^ `\". _,\n    \\_;`\"---\"`|//\n      |       ;/\n      \\_     _/\n        `\"\"\"`\n";

pub const INDEX_HTML: &[u8] = include_bytes!("assets/index_swagger.html");
pub const LEGACY_HTML: &[u8] = include_bytes!("assets/legacy.html");
pub const MOBY_HTML: &[u8] = include_bytes!("assets/moby.html");
pub const SAMPLE_XML: &[u8] = include_bytes!("assets/sample.xml");
pub const SAMPLE_JSON: &[u8] = include_bytes!("assets/sample.json");
pub const UTF8_HTML: &[u8] = include_bytes!("assets/utf8_demo.txt");
pub const FORMS_POST_HTML: &[u8] = include_bytes!("assets/forms_post.html");
pub const SPEC_JSON: &[u8] = include_bytes!("assets/spec.json");

pub const IMAGE_PNG: &[u8] = include_bytes!("assets/pig_icon.png");
pub const IMAGE_JPEG: &[u8] = include_bytes!("assets/jackal.jpg");
pub const IMAGE_WEBP: &[u8] = include_bytes!("assets/wolf_1.webp");
pub const IMAGE_SVG: &[u8] = include_bytes!("assets/svg_logo.svg");

pub const NOT_ACCEPTABLE_JSON: &[u8] = b"{\"message\": \"Client did not request a supported media type.\", \"accept\": [\"image/webp\", \"image/svg+xml\", \"image/jpeg\", \"image/png\", \"image/*\"]}";

pub const NOT_FOUND_HTML: &[u8] =
    b"<!doctype html>\n<html lang=en>\n<title>404 Not Found</title>\n<h1>Not Found</h1>\n<p>The requested URL was not found on the server. If you entered the URL manually please check your spelling and try again.</p>\n";

pub const METHOD_NOT_ALLOWED_HTML: &[u8] = b"<!doctype html>\n<html lang=en>\n<title>405 Method Not Allowed</title>\n<h1>Method Not Allowed</h1>\n<p>The method is not allowed for the requested URL.</p>\n";

pub const INTERNAL_SERVER_ERROR_HTML: &[u8] = concat!(
    "<!doctype html>\n<html lang=en>\n<title>500 Internal Server Error</title>\n",
    "<h1>Internal Server Error</h1>\n",
    "<p>The server encountered an internal error and was unable to complete your request. ",
    "Either the server is overloaded or there is an error in the application.</p>\n"
)
.as_bytes();
