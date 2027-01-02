use bench::{
    decode_hex, die_arg,
    diff_oracle::{check_monotonic_secure, drive_sse, trim_ows, RequestOracle, ResponseOracle},
    hex_nibble, httpbin_mh, load_httpbin_corpus_jsonl,
    loopback::{h1_exchange, h2_connect_and_handshake, h2c_client_roundtrip, read_h2_frame, run_h3_wt_udp_loopback, serve_h2_conn, spawn_h1_loopback, spawn_h2_loopback, HttpbinLoopback, H1_LOOPBACK_CASES},
    parse_flags, parse_json_bytes, push_json_str, resolve_httpbin_python, take_flag_val, write_json_str_array,
    ws_deflate::{BodyWsDeflateCompressor, BodyWsDeflateDecompressor},
    DiffReport, JVal,
};
use marbhttp_body::{codec::CompressionLevel, decode_chunked_with_trailers, BodyConfig};
use marbhttp_body_secure::{decode_secure_chunked_with_trailers, SecureBodyConfig};
use marbhttp_h2::{
    encode_frame, huffman_decode, huffman_encode, parse_frame, validate_h2_request, validate_h2_response, validate_h2_trailers, ErrorCode, Frame, FrameHeader, FrameType, H2Config, H2Connection, H2Event,
    HeaderBlockScratch, HpackDecoder, HpackEncoder, StreamPriority, CLIENT_PREFACE, MIN_MAX_FRAME_SIZE,
};
use marbhttp_h3::{
    decode_capsule, decode_varint, decode_varint_minimal, encode_capsule, encode_encoder_instruction, encode_h3_frame, encode_varint, masque, parse_h3_frame, quic, validate_h3_request, validate_h3_response,
    validate_h3_trailers, Capsule, H3Config, H3Connection, H3Error, H3Frame, H3Priority, QpackDecodeStatus, QpackDecoder, QpackEncoder, QpackEncoderInstruction, QpackScratch,
};
use marbhttp_header::{
    cache::{calculate_age, calculate_freshness_lifetime, is_heuristically_cacheable_status, vary_matches, CacheOptions, CachePolicy, CacheRequest, CacheResponse, ExpiresHeader},
    cond::{if_match, if_none_match, parse_cache_control, parse_etag, parse_http_date},
    lazy,
    media::{parse_accept_encoding, parse_media_type, AcceptEncoding},
    range::{parse_byte_ranges_into, parse_content_range, parse_if_range, resolve_byte_ranges, ByteRangeSpec, ContentRange, IfRange, ResolvedByteRange},
    span::{self, Request as SpanReq, Response as SpanResp, SecureConfig, SecureResponseStatus, SecureStatus},
    uri::{parse_authority_bytes, parse_target_bytes, parse_target_with_browser, TargetForm},
};
use marbhttp_header_secure::{
    altsvc::{encode_entries as encode_altsvc_entries, AltSvc, AltSvcEntry},
    baggage::{find_baggage, Baggage, BaggageMember},
    base64, binary_http,
    browser_sec::{
        ClearSiteData, CrossOriginEmbedderPolicy, CrossOriginOpenerPolicy, FetchMetadataDecision, PermissionsPolicy, ReferrerPolicy, SecFetchDest, SecFetchMode, SecFetchSite, SecFetchUser, XContentTypeOptions,
        XFrameOptions,
    },
    cdn_cache::{CacheStatus, CdnCacheControl, NoVarySearch},
    client_cert::{encode_client_cert, encode_client_cert_chain, ClientCert, ClientCertChain},
    compression_dict::{AvailableDictionary, DictionaryId, DictionaryMatchPolicy, UseAsDictionary},
    content_disposition::{ContentDisposition, DispositionType},
    cookie::{domain_matches, parse_cookies, parse_set_cookie, path_matches, CookieJar, CookieJarLimits, CookieRequestContext, SameSite},
    cors::{AccessControlAllowOrigin, CompiledCorsPolicy, CorsAllowedOrigins, CorsHeaderList, CorsPolicy, CorsRejectReason},
    csp::ContentSecurityPolicy,
    digest::{encode_digests, encode_want_digests, ContentDigest, DigestEntry, DigestPreference, ReprDigest, WantContentDigest, WantReprDigest},
    early_data::{encode_too_early_http1, has_early_data_header, EarlyData, EarlyDataDecision, EarlyDataPolicy, EarlyDataRequest},
    forwarded::{resolve_forwarded_client_cidrs, ForwardedElement, IpCidr},
    http_sig::{
        ed25519_public_key, ed25519_sign, ed25519_verify, encode_accept_signature, encode_signature, encode_signature_base, encode_signature_input, hmac_sha256, hmac_sha512, negotiate_accept_signature, parse_signature,
        parse_signature_input, verify_hmac_sha256, verify_hmac_sha512, AcceptSignature, ComponentId, DerivedComponent, HttpSigError, SignatureAlgorithm, SignatureInput, SignatureParams,
    },
    link::{encode_link_value, parse_link},
    media::MediaType,
    ohttp,
    server_timing::{ServerTiming, TimingAllowOrigin},
    sfv,
    trace_context::{Traceparent, Tracestate},
    websocket::{
        apply_mask, parse_close_payload, FrameHeader as WsFrameHeader, FrameHeaderStatus as WsFrameHeaderStatus, Opcode as WsOpcode, PerMessageDeflateConfig, PerMessageDeflatePolicy, SecWebSocketAccept,
        SecWebSocketExtensions, SecWebSocketKey, SecWebSocketProtocol, SecWebSocketVersion, Utf8Validator, WsFrameConfig, WsFrameDecoder, WsMessageCompressor, WsMessageDecompressor, WsRole,
    },
    SliceSink, Span,
};
use std::{
    collections::HashMap,
    fs,
    io::Write,
    net::{TcpListener, TcpStream},
    path::{Path, PathBuf},
    process::{Command, ExitCode},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    thread,
};
type HeaderList<'a> = &'a [(&'a [u8], &'a [u8])];
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum H2SpecStatus {
    #[default]
    NotRun,
    Passed,
    Failed,
    MissingSkipped,
    MissingFailed,
}
impl H2SpecStatus {
    const fn as_str(self) -> &'static str {
        match self {
            Self::NotRun => "not_run",
            Self::Passed => "passed",
            Self::Failed => "failed",
            Self::MissingSkipped => "missing_skipped",
            Self::MissingFailed => "missing_failed",
        }
    }
}
#[derive(Debug, Clone, PartialEq, Eq)]
struct SuiteStats {
    name: String,
    passed: usize,
    failed: usize,
    skipped: usize,
}
impl SuiteStats {
    const fn status_str(&self) -> &'static str {
        if self.failed > 0 {
            "failed"
        } else if self.passed > 0 {
            "verified"
        } else {
            "skipped"
        }
    }
}
#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct OracleReport {
    status: H2SpecStatus,
    required: bool,
    detail: String,
}
#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct ConformanceReport {
    passed: usize,
    failed: usize,
    skipped: usize,
    suites: Vec<SuiteStats>,
    quiet_stdout: bool,
    h2spec_status: H2SpecStatus,
    h2spec_required: bool,
    h2spec_detail: String,
    quic_h3_oracle: OracleReport,
    httpbin_py_oracle: OracleReport,
    wire_diff_oracle: OracleReport,
}
#[derive(Debug, Clone, Copy)]
struct ComplianceMapping {
    rfcs: &'static [&'static str],
    cwes: &'static [&'static str],
    owasp_asvs_5: &'static [&'static str],
    nist_800_53: &'static [&'static str],
    nist_ssdf: &'static [&'static str],
}
#[derive(Debug, Clone, Copy)]
struct SuiteMeta {
    standards: &'static [&'static str],
    compliance: ComplianceMapping,
}
const ASVS_CORE: &[&str] = &["V2.2.1", "V4.2.1", "V15.3.1"];
const ASVS_PARSE_DOS: &[&str] = &["V2.2.1", "V15.3.1"];
const ASVS_SMUGGLE: &[&str] = &["V1.2.6", "V2.2.1", "V4.2.1"];
const NIST_SI10: &[&str] = &["SI-10"];
const NIST_SI10_SC5: &[&str] = &["SI-10", "SC-5"];
const SSDF_PW6_PW8: &[&str] = &["PW.6", "PW.8"];
const SSDF_PW8: &[&str] = &["PW.8"];
const SSDF_PW8_RV1: &[&str] = &["PW.8", "RV.1"];
const fn meta(
    standards: &'static [&'static str], rfcs: &'static [&'static str], cwes: &'static [&'static str], owasp_asvs_5: &'static [&'static str], nist_800_53: &'static [&'static str], nist_ssdf: &'static [&'static str],
) -> SuiteMeta {
    SuiteMeta { standards, compliance: ComplianceMapping { rfcs, cwes, owasp_asvs_5, nist_800_53, nist_ssdf } }
}
fn suite_meta(name: &str) -> SuiteMeta {
    match name {
        "rfc9110_9111_9112" => meta(
            &["RFC 9110", "RFC 9111", "RFC 9112"],
            &["RFC 9110 §5.5", "RFC 9110 §13.1", "RFC 9111 §5.2", "RFC 9112 §3", "RFC 9112 §6.3", "RFC 9112 §7.1"],
            &["CWE-444", "CWE-113", "CWE-20", "CWE-400"],
            ASVS_CORE,
            NIST_SI10_SC5,
            SSDF_PW6_PW8,
        ),
        "rfc9113_h2spec_hpack" => {
            meta(&["RFC 9113", "RFC 7541"], &["RFC 9113 §4.1", "RFC 9113 §6.5", "RFC 9113 §8.2", "RFC 7541 §4.2", "RFC 7541 §5.2"], &["CWE-444", "CWE-113", "CWE-400", "CWE-770"], ASVS_CORE, NIST_SI10_SC5, SSDF_PW6_PW8)
        }
        "rfc9114_h3spec_qpack" => meta(
            &["RFC 9114", "RFC 9204", "RFC 9297"],
            &["RFC 9114 §4.1", "RFC 9114 §4.2", "RFC 9114 §7.2", "RFC 9204 §4.5", "RFC 9297 §3.2"],
            &["CWE-444", "CWE-113", "CWE-400", "CWE-770"],
            ASVS_CORE,
            NIST_SI10_SC5,
            SSDF_PW6_PW8,
        ),
        "rfc3986_uri" | "corpora_wpt_url" => {
            meta(&["RFC 3986", "WHATWG URL"], &["RFC 3986 §3.2", "RFC 3986 §3.3", "RFC 3986 §5.2", "RFC 9110 §4.2"], &["CWE-20", "CWE-444", "CWE-918"], &["V2.2.1", "V13.4.1"], &["SI-10", "SC-7"], SSDF_PW6_PW8)
        }
        "rfc9651_structured_fields" | "corpora_structured_fields" => meta(&["RFC 9651"], &["RFC 9651 §3.3", "RFC 9651 §4.2", "RFC 9218 §4"], &["CWE-20", "CWE-113"], &["V2.2.1", "V4.2.2"], NIST_SI10, SSDF_PW6_PW8),
        "rfc9111_cache" | "corpora_cache_tests" => meta(
            &["RFC 9111"],
            &["RFC 9111 §3", "RFC 9111 §4.1", "RFC 9111 §4.2", "RFC 9111 §5.2", "RFC 9211 §2", "RFC 9213 §2"],
            &["CWE-444", "CWE-524", "CWE-20"],
            &["V4.2.2", "V14.2.2"],
            &["SI-10", "SC-28"],
            SSDF_PW6_PW8,
        ),
        "wpt_cookie_cors" => meta(
            &["RFC 6265bis", "Fetch CORS", "CHIPS"],
            &["RFC 6265bis §5.4", "RFC 6265bis §5.8", "Fetch CORS §4.9"],
            &["CWE-113", "CWE-346", "CWE-614", "CWE-1004", "CWE-1275"],
            &["V3.3.1", "V3.3.2", "V3.4.2"],
            &["SI-10", "SC-23", "AC-3"],
            SSDF_PW6_PW8,
        ),
        "corpora_wpt_cookies_cors" => meta(
            &["RFC 6265bis", "Fetch CORS"],
            &["RFC 6265bis §5.4", "RFC 6265bis §5.8", "Fetch CORS §4.9"],
            &["CWE-113", "CWE-346", "CWE-614", "CWE-1004", "CWE-1275"],
            &["V3.3.1", "V3.3.2", "V3.4.2"],
            &["SI-10", "SC-23", "AC-3"],
            SSDF_PW6_PW8,
        ),
        "corpora_wpt_fetch_headers" => {
            meta(&["RFC 9110", "WHATWG Fetch"], &["RFC 9110 §5.1", "RFC 9110 §5.5", "Fetch §2.2.2"], &["CWE-113", "CWE-20", "CWE-444"], &["V1.2.6", "V2.2.1", "V4.2.2"], NIST_SI10, SSDF_PW6_PW8)
        }
        "corpora_wpt_mimesniff" => {
            meta(&["RFC 9110", "WHATWG MIME Sniffing"], &["RFC 9110 §8.3.1", "WHATWG MIME Sniffing §4.4"], &["CWE-20", "CWE-430", "CWE-436"], &["V2.2.1", "V3.4.1", "V4.1.1"], NIST_SI10, SSDF_PW6_PW8)
        }
        "corpora_wpt_range" => meta(&["RFC 9110", "WPT Range"], &["RFC 9110 §14.1", "RFC 9110 §14.4"], &["CWE-20", "CWE-190", "CWE-400"], ASVS_PARSE_DOS, NIST_SI10_SC5, SSDF_PW6_PW8),
        "corpora_wpt_cache" => meta(&["RFC 9111", "WPT HTTP Cache"], &["RFC 9111 §3", "RFC 9111 §4.2", "RFC 9111 §5.2"], &["CWE-444", "CWE-524", "CWE-20"], &["V4.2.2", "V14.2.2"], &["SI-10", "SC-28"], SSDF_PW6_PW8),
        "corpora_wpt_csp" => meta(&["W3C CSP3", "WPT CSP"], &["W3C CSP3 §2.2", "W3C CSP3 §3.1"], &["CWE-79", "CWE-113", "CWE-20"], &["V3.4.3", "V2.2.1"], NIST_SI10, SSDF_PW6_PW8),
        "corpora_wpt_referrer" => meta(&["W3C Referrer Policy", "WPT Referrer"], &["W3C Referrer-Policy §3"], &["CWE-200", "CWE-20"], &["V3.4.4", "V2.2.1"], NIST_SI10, SSDF_PW6_PW8),
        "corpora_w3c_trace_context" => meta(&["W3C Trace Context"], &["W3C Trace-Context §3.2", "W3C Trace-Context §3.3"], &["CWE-20", "CWE-113"], &["V2.2.1", "V4.2.2"], NIST_SI10, SSDF_PW6_PW8),
        "corpora_wpt_clear_site_data" => meta(&["W3C Clear-Site-Data", "WPT Clear-Site-Data"], &["W3C Clear-Site-Data §3.1"], &["CWE-20", "CWE-613"], &["V3.4.1", "V2.2.1"], NIST_SI10, SSDF_PW6_PW8),
        "corpora_wpt_coop" => meta(&["HTML COOP", "WPT COOP"], &["HTML Cross-Origin-Opener-Policy §7.2.4"], &["CWE-346", "CWE-20"], &["V3.4.5", "V2.2.1"], NIST_SI10, SSDF_PW6_PW8),
        "corpora_wpt_coep" => meta(&["HTML COEP", "WPT COEP"], &["HTML Cross-Origin-Embedder-Policy §7.2.5"], &["CWE-346", "CWE-20"], &["V3.4.5", "V2.2.1"], NIST_SI10, SSDF_PW6_PW8),
        "corpora_wpt_fetch_metadata" => meta(&["W3C Fetch Metadata", "WPT Fetch Metadata"], &["W3C Fetch-Metadata §2"], &["CWE-352", "CWE-20"], &["V3.5.2", "V2.2.1"], NIST_SI10, SSDF_PW6_PW8),
        "corpora_wpt_permissions_policy" => {
            meta(&["W3C Permissions-Policy", "WPT Permissions-Policy"], &["W3C Permissions-Policy §3", "RFC 9651 §3.2"], &["CWE-20", "CWE-276"], &["V3.4.6", "V2.2.1"], NIST_SI10, SSDF_PW6_PW8)
        }
        "corpora_wpt_server_timing" => meta(&["W3C Server-Timing", "WPT Server-Timing"], &["W3C Server-Timing §3", "W3C Resource-Timing §4.6"], &["CWE-20", "CWE-200"], &["V2.2.1", "V4.2.2"], NIST_SI10, SSDF_PW6_PW8),
        "rfc6455_websocket" | "corpora_wpt_websockets" => {
            meta(&["RFC 6455", "WebSocket"], &["RFC 6455 §1.3", "RFC 6455 §5.2", "RFC 6455 §7.4"], &["CWE-20", "CWE-400", "CWE-444"], ASVS_PARSE_DOS, NIST_SI10_SC5, SSDF_PW6_PW8)
        }
        "rfc7692_permessage_deflate" => meta(&["RFC 7692", "permessage-deflate"], &["RFC 7692 §7.1", "RFC 7692 §7.2"], &["CWE-409", "CWE-400", "CWE-20"], ASVS_PARSE_DOS, NIST_SI10_SC5, SSDF_PW6_PW8),
        "corpora_wpt_compression_dictionary" => meta(&["RFC 9842", "WPT Compression Dictionary"], &["RFC 9842 §2.1", "RFC 9842 §2.2"], &["CWE-20", "CWE-400"], &["V2.2.1", "V4.2.2"], NIST_SI10_SC5, SSDF_PW6_PW8),
        "corpora_wpt_urlpattern" => meta(&["WHATWG URLPattern", "RFC 9842"], &["WHATWG URLPattern", "RFC 9842 §2.1"], &["CWE-20", "CWE-1333"], &["V2.2.1", "V4.2.2"], NIST_SI10, SSDF_PW6_PW8),
        "corpora_wpt_nosniff" => meta(&["Fetch", "WPT Nosniff"], &["Fetch §4.7"], &["CWE-430", "CWE-20"], &["V3.4.1", "V2.2.1"], NIST_SI10, SSDF_PW6_PW8),
        "corpora_wpt_content_length" => meta(&["RFC 9112", "WPT Content-Length"], &["RFC 9112 §6.3"], &["CWE-444", "CWE-20"], &["V2.2.1", "V4.2.1"], NIST_SI10, SSDF_PW6_PW8),
        "corpora_wpt_content_type" => meta(&["RFC 9110", "WPT Content-Type"], &["RFC 9110 §8.3.1"], &["CWE-20", "CWE-436"], &["V2.2.1", "V4.1.1"], NIST_SI10, SSDF_PW6_PW8),
        "corpora_wpt_stale_while_revalidate" => meta(&["RFC 5861", "RFC 9111"], &["RFC 5861 §3", "RFC 9111 §5.2"], &["CWE-524", "CWE-20"], &["V4.2.2", "V14.2.2"], NIST_SI10, SSDF_PW6_PW8),
        "corpora_wpt_content_disposition" => meta(&["RFC 6266", "WPT Content-Disposition"], &["RFC 6266 §4", "RFC 8187 §3"], &["CWE-113", "CWE-20"], &["V2.2.1", "V4.2.2"], NIST_SI10, SSDF_PW6_PW8),
        "corpora_rfc9458_ohttp" | "rfc9458_ohttp" => {
            meta(&["RFC 9458", "OHTTP"], &["RFC 9458 §3.1", "RFC 9458 §4.3", "RFC 9458 §4.4", "RFC 9458 Appendix A"], &["CWE-20", "CWE-327"], &["V2.2.1", "V11.3.1"], &["SC-13", "SI-10"], SSDF_PW6_PW8)
        }
        "corpora_rfc9368_quic_cvn" | "rfc9368_quic_cvn" => {
            meta(&["RFC 9368", "RFC 9369", "QUIC CVN"], &["RFC 9368 §3", "RFC 9368 §4", "RFC 9368 §5.2", "RFC 9368 §6.2"], &["CWE-20", "CWE-757"], &["V2.2.1", "V12.1.1"], &["SC-8", "SI-10"], SSDF_PW6_PW8)
        }
        "modern_rfc_exact_wire_vectors" => meta(
            &["RFC 9458", "RFC 9368", "RFC 9113", "RFC 9114", "RFC 9000", "RFC 6266", "URLPattern"],
            &["RFC 9458 Appendix A", "RFC 9368 §3", "RFC 9113 §8.3", "RFC 9114 §4.3", "RFC 9000 §16", "RFC 6266 §4", "RFC 8187 §3"],
            &["CWE-20", "CWE-113", "CWE-327", "CWE-757"],
            &["V2.2.1", "V4.2.2", "V11.3.1", "V12.1.1"],
            &["SC-8", "SC-13", "SI-10"],
            SSDF_PW6_PW8,
        ),
        "corpora_rfc9209_proxy_status" => meta(&["RFC 9209", "Proxy-Status"], &["RFC 9209 §2", "RFC 9209 §3"], &["CWE-20", "CWE-113"], &["V2.2.1", "V4.2.2"], NIST_SI10, SSDF_PW6_PW8),
        "rfc9421_http_sig" => meta(
            &["RFC 9421", "RFC 8032", "RFC 4231"],
            &["RFC 9421 §2.1", "RFC 9421 §2.5", "RFC 9421 §3.1", "RFC 9421 §4.1", "RFC 9421 §5.1", "RFC 8032 §7.1", "RFC 4231 §4"],
            &["CWE-345", "CWE-347", "CWE-208"],
            &["V4.2.2", "V11.5.1"],
            &["SC-13", "SI-7", "SI-10"],
            &["PW.4", "PW.8"],
        ),
        "rfc9530_digest" => meta(&["RFC 9530"], &["RFC 9530 §2", "RFC 9530 §3", "RFC 9530 §4"], &["CWE-354", "CWE-208", "CWE-20"], &["V4.2.2", "V11.4.1"], &["SI-7", "SC-13", "SI-10"], &["PW.4", "PW.8"]),
        "rfc9440_client_cert" => meta(&["RFC 9440"], &["RFC 9440 §2.2", "RFC 9440 §2.3"], &["CWE-295", "CWE-20"], &["V2.2.1", "V12.2.1"], &["IA-3", "SI-10"], SSDF_PW6_PW8),
        "rfc9842_compression_dict" => meta(&["RFC 9842"], &["RFC 9842 §2.1-2.3", "RFC 9842 §4", "RFC 9842 §5"], &["CWE-20", "CWE-400"], &["V2.2.1", "V4.2.2"], NIST_SI10_SC5, SSDF_PW6_PW8),
        "rfc8470_early_data" => meta(&["RFC 8470"], &["RFC 8470 §5.1", "RFC 8470 §5.2"], &["CWE-294", "CWE-20"], &["V2.2.1", "V4.2.1"], &["SI-10", "SC-8"], SSDF_PW6_PW8),
        "rfc7838_altsvc_rfc8336_origin" => meta(&["RFC 7838", "RFC 8336"], &["RFC 7838 §3", "RFC 8336 §2"], &["CWE-20", "CWE-113"], &["V2.2.1", "V4.2.1"], NIST_SI10, SSDF_PW6_PW8),
        "rfc8288_link_rfc7239_forwarded" => meta(&["RFC 8288", "RFC 7239"], &["RFC 8288 §3", "RFC 7239 §4"], &["CWE-20", "CWE-113", "CWE-290"], &["V2.2.1", "V4.2.2"], NIST_SI10, SSDF_PW6_PW8),
        "rfc9484_masque_connect_ip" => meta(&["RFC 9484", "RFC 9298", "RFC 9209"], &["RFC 9484 §4", "RFC 9298 §5", "RFC 9209 §2"], &["CWE-20", "CWE-400", "CWE-918"], ASVS_CORE, NIST_SI10_SC5, SSDF_PW6_PW8),
        "w3c_observability_browser_sec" => meta(
            &["W3C Trace Context", "W3C Baggage", "W3C Server-Timing", "W3C CSP3"],
            &["W3C Trace-Context §3", "W3C Baggage §3", "W3C Server-Timing §3"],
            &["CWE-20", "CWE-79", "CWE-113"],
            &["V2.2.1", "V3.4.3"],
            NIST_SI10,
            SSDF_PW6_PW8,
        ),
        "loopback_tcp_h1_h2c" => meta(&["RFC 9112", "RFC 9113"], &["RFC 9112 §6.3", "RFC 9112 §9.3", "RFC 9113 §3.4", "RFC 9113 §5.4"], &["CWE-444", "CWE-400", "CWE-20"], ASVS_CORE, NIST_SI10_SC5, SSDF_PW8),
        "loopback_udp_h3_wt" => meta(
            &["RFC 9114", "RFC 9204", "RFC 9297", "WebTransport"],
            &["RFC 9114 §6.2", "RFC 9114 §7.2", "RFC 9204 §4.5", "RFC 9297 §3.2"],
            &["CWE-400", "CWE-770", "CWE-20"],
            &["V4.2.1", "V15.3.1"],
            NIST_SI10_SC5,
            SSDF_PW8,
        ),
        "live_oracle_httpbin" => meta(
            &["RFC 9110", "RFC 9112", "httpbin"],
            &["RFC 9110 §9.3", "RFC 9112 §6.3", "RFC 6265bis §5.4"],
            &["CWE-444", "CWE-113", "CWE-918", "CWE-20"],
            &["V2.2.1", "V4.1.1", "V13.4.1"],
            &["SI-10", "SC-7"],
            SSDF_PW8,
        ),
        "live_oracle_wire_diff" => meta(&["RFC 9112", "RFC 9204", "Differential"], &["RFC 9112 §3", "RFC 9112 §6.3", "RFC 9204 §2.2"], &["CWE-444", "CWE-20", "CWE-400"], ASVS_SMUGGLE, NIST_SI10_SC5, SSDF_PW8),
        "corpora_hpack_test_case" => meta(&["RFC 7541"], &["RFC 7541 §4.2", "RFC 7541 §5.1", "RFC 7541 §6"], &["CWE-20", "CWE-400", "CWE-770"], ASVS_PARSE_DOS, NIST_SI10_SC5, SSDF_PW8),
        "corpora_qifs" => meta(&["RFC 9204"], &["RFC 9204 §2.2", "RFC 9204 §4.3", "RFC 9204 §4.5"], &["CWE-20", "CWE-400", "CWE-770"], ASVS_PARSE_DOS, NIST_SI10_SC5, SSDF_PW8),
        "corpora_http_garden" | "corpora_llhttp" => meta(&["RFC 9112"], &["RFC 9112 §3", "RFC 9112 §5.1", "RFC 9112 §6.3"], &["CWE-444", "CWE-113", "CWE-20"], ASVS_SMUGGLE, NIST_SI10, SSDF_PW8_RV1),
        "corpora_wpt_eventsource" => meta(&["WHATWG SSE"], &["WHATWG SSE §9.2.6", "RFC 9110 §8.3"], &["CWE-20", "CWE-400"], ASVS_PARSE_DOS, NIST_SI10_SC5, SSDF_PW8),
        "corpora_h3spec" => meta(&["RFC 9114", "RFC 9204"], &["RFC 9114 §4.1", "RFC 9114 §4.2", "RFC 9114 §7.2", "RFC 9204 §4.3"], &["CWE-444", "CWE-400", "CWE-770"], ASVS_CORE, NIST_SI10_SC5, SSDF_PW8),
        "external_corpora" => {
            meta(&["External Corpora"], &["RFC 9110", "RFC 9111", "RFC 9112", "RFC 9113", "RFC 9114", "RFC 9651"], &["CWE-444", "CWE-113", "CWE-20"], &["V2.2.1", "V4.2.1"], &["SI-10", "CA-2"], SSDF_PW8_RV1)
        }
        "external_tools" => meta(&["RFC 9113", "h2spec"], &["RFC 9113 §4", "RFC 9113 §5", "RFC 9113 §6", "RFC 9113 §8"], &["CWE-444", "CWE-400", "CWE-770"], ASVS_CORE, &["SI-10", "SC-5", "CA-2"], SSDF_PW8_RV1),
        _ => meta(&[], &["RFC 9110"], &["CWE-20"], &["V2.2.1"], NIST_SI10, SSDF_PW8),
    }
}
fn write_compliance_fields(out: &mut String, rfcs: &[&str], cwes: &[&str], asvs: &[&str], nist: &[&str], ssdf: &[&str]) {
    out.push_str("\"rfcs\":");
    write_json_str_array(out, rfcs);
    out.push_str(",\"cwes\":");
    write_json_str_array(out, cwes);
    out.push_str(",\"owasp_asvs_5\":");
    write_json_str_array(out, asvs);
    out.push_str(",\"nist_800_53\":");
    write_json_str_array(out, nist);
    out.push_str(",\"nist_ssdf\":");
    write_json_str_array(out, ssdf);
}
fn write_compliance_json(out: &mut String, c: ComplianceMapping) {
    out.push('{');
    write_compliance_fields(out, c.rfcs, c.cwes, c.owasp_asvs_5, c.nist_800_53, c.nist_ssdf);
    out.push('}');
}
fn write_oracle_json(out: &mut String, name: &str, status: H2SpecStatus, required: bool, detail: &str) {
    push_json_str(out, name);
    out.push_str(":{\"status\":");
    push_json_str(out, status.as_str());
    let _ = std::fmt::Write::write_fmt(out, format_args!(",\"required\":{required},\"detail\":"));
    push_json_str(out, detail);
    out.push('}');
}
impl ConformanceReport {
    fn suite_mut(&mut self, s: &str) -> &mut SuiteStats {
        if let Some(idx) = self.suites.iter().position(|st| st.name == s) {
            return &mut self.suites[idx];
        }
        self.suites.push(SuiteStats { name: s.to_string(), passed: 0, failed: 0, skipped: 0 });
        let last = self.suites.len() - 1;
        &mut self.suites[last]
    }
    fn check(&mut self, s: &str, n: &str, c: bool, d: &str) {
        if c {
            self.passed += 1;
            self.suite_mut(s).passed += 1;
        } else {
            self.failed += 1;
            self.suite_mut(s).failed += 1;
            eprintln!("[FAIL] {s}::{n}: {d}");
        }
    }
    fn check_all(&mut self, s: &str, cs: &[(&str, bool, &str)]) {
        cs.iter().for_each(|&(n, c, d)| self.check(s, n, c, d));
    }
    fn check_map<T>(&mut self, s: &str, xs: &[(&str, T)], mut p: impl FnMut(&T) -> bool, d: &str) {
        xs.iter().for_each(|(n, v)| self.check(s, n, p(v), d));
    }
    fn skip(&mut self, s: &str, n: &str, d: &str, strict: bool) {
        if strict {
            self.check(s, n, false, d);
        } else {
            self.skipped += 1;
            self.suite_mut(s).skipped += 1;
            eprintln!("[SKIP] {s}::{n}: {d}");
        }
    }
    fn to_json(&self) -> String {
        let mut out = String::with_capacity(2048 + self.suites.len() * 384);
        let _ = std::fmt::Write::write_fmt(&mut out, format_args!("{{\"schema_version\":1,\"totals\":{{\"passed\":{},\"failed\":{},\"skipped\":{}}},\"external_oracles\":{{", self.passed, self.failed, self.skipped));
        write_oracle_json(&mut out, "h2spec", self.h2spec_status, self.h2spec_required, &self.h2spec_detail);
        out.push(',');
        write_oracle_json(&mut out, "quic_h3", self.quic_h3_oracle.status, self.quic_h3_oracle.required, &self.quic_h3_oracle.detail);
        out.push(',');
        write_oracle_json(&mut out, "httpbin_py", self.httpbin_py_oracle.status, self.httpbin_py_oracle.required, &self.httpbin_py_oracle.detail);
        out.push(',');
        write_oracle_json(&mut out, "wire_diff_h1_qpack", self.wire_diff_oracle.status, self.wire_diff_oracle.required, &self.wire_diff_oracle.detail);
        #[derive(Default)]
        struct ComplianceBucket {
            rfcs: Vec<&'static str>,
            cwes: Vec<&'static str>,
            asvs: Vec<&'static str>,
            nist: Vec<&'static str>,
            ssdf: Vec<&'static str>,
        }
        impl ComplianceBucket {
            fn push_unique(dst: &mut Vec<&'static str>, src: &'static [&'static str]) {
                for &item in src {
                    if !dst.contains(&item) {
                        dst.push(item);
                    }
                }
            }
            fn add(&mut self, c: ComplianceMapping) {
                Self::push_unique(&mut self.rfcs, c.rfcs);
                Self::push_unique(&mut self.cwes, c.cwes);
                Self::push_unique(&mut self.asvs, c.owasp_asvs_5);
                Self::push_unique(&mut self.nist, c.nist_800_53);
                Self::push_unique(&mut self.ssdf, c.nist_ssdf);
            }
            fn write_fields(&self, out: &mut String) {
                write_compliance_fields(out, &self.rfcs, &self.cwes, &self.asvs, &self.nist, &self.ssdf);
            }
            fn write_obj(&self, out: &mut String) {
                out.push('{');
                self.write_fields(out);
                out.push('}');
            }
        }
        let (mut verified_b, mut skipped_b, mut failed_b) = (ComplianceBucket::default(), ComplianceBucket::default(), ComplianceBucket::default());
        for st in &self.suites {
            let c = suite_meta(&st.name).compliance;
            match st.status_str() {
                "verified" => verified_b.add(c),
                "failed" => failed_b.add(c),
                _ => skipped_b.add(c),
            }
        }
        out.push_str("},\"compliance_summary\":{");
        verified_b.write_fields(&mut out);
        out.push_str(",\"by_status\":{\"verified\":");
        verified_b.write_obj(&mut out);
        out.push_str(",\"skipped\":");
        skipped_b.write_obj(&mut out);
        out.push_str(",\"failed\":");
        failed_b.write_obj(&mut out);
        out.push_str("}},\"suites\":[");
        for (i, st) in self.suites.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            let m = suite_meta(&st.name);
            out.push_str("{\"name\":");
            push_json_str(&mut out, &st.name);
            out.push_str(",\"status\":");
            push_json_str(&mut out, st.status_str());
            let _ = std::fmt::Write::write_fmt(&mut out, format_args!(",\"passed\":{},\"failed\":{},\"skipped\":{},\"standards\":", st.passed, st.failed, st.skipped));
            write_json_str_array(&mut out, m.standards);
            out.push_str(",\"compliance\":");
            write_compliance_json(&mut out, m.compliance);
            out.push('}');
        }
        out.push_str("]}");
        out
    }
}
impl DiffReport for ConformanceReport {
    fn has_failures(&self) -> bool {
        self.failed > 0
    }
}
fn h1_req_ok(raw: &[u8]) -> bool {
    matches!(span::parse_request_secure_default(raw, &mut SpanReq::default()), Ok(SecureStatus::Complete(_)))
}
fn h1_resp_ok(raw: &[u8]) -> bool {
    matches!(span::parse_response_secure_default(raw, &mut SpanResp::default()), Ok(SecureResponseStatus::Complete(_)))
}
fn h2_dec(pairs: HeaderList<'_>, sc: &mut HeaderBlockScratch) -> bool {
    let mut b = Vec::new();
    HpackEncoder::new(0).encode_into(pairs, &mut b);
    HpackDecoder::default().decode_into(&b, sc, 65_536).is_ok()
}
fn h3_dec(pairs: HeaderList<'_>, sc: &mut QpackScratch) -> bool {
    let mut b = Vec::new();
    QpackEncoder::new(0, false).encode_field_section(pairs, &mut b, None);
    QpackDecoder::new(0, 0).decode_field_section(&b, sc, 65_536).is_ok()
}
fn get_req_with<'a>(e: (&'a [u8], &'a [u8])) -> [(&'a [u8], &'a [u8]); 4] {
    [(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), e]
}

fn run_rfc9110_9111_9112_h1spec(r: &mut ConformanceReport) {
    let (s, bcfg, scfg, mut out, folded) = ("rfc9110_9111_9112", BodyConfig::default(), SecureBodyConfig::default(), Vec::new(), b"GET / HTTP/1.1\r\nHost: a\r\nX-A: 1\r\n 2\r\n\r\n");
    let ok_ext = decode_chunked_with_trailers(b"5;ext=1;q=\"a\\\"b\"\r\nhello\r\n0\r\n\r\n", &bcfg, |c| out.extend_from_slice(c));
    let (cc, mut specs, mut res, st, wk) = (
        parse_cache_control(b"public, max-age=3600, s-maxage=60, stale-while-revalidate=30, immutable, must-revalidate").ok(),
        [ByteRangeSpec::From(0); 8],
        [ResolvedByteRange { start: 0, end: 0 }; 8],
        parse_etag(b"\"v1\"").ok(),
        parse_etag(b"W/\"v1\"").ok(),
    );
    r.check_all(
        s,
        &[
            ("valid_get_11", h1_req_ok(b"GET /index.html HTTP/1.1\r\nHost: example.com\r\n\r\n"), "valid GET rejected"),
            ("valid_resp_200", h1_resp_ok(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"), "valid 200 rejected"),
            ("obs_fold_resp", !h1_resp_ok(b"HTTP/1.1 200 OK\r\nX-A: 1\r\n 2\r\n\r\n"), "obs-fold response"),
            ("lazy_detects_obs_fold", lazy::parse_head(folded).is_ok_and(|(h, _)| lazy::has_folded_line(folded, &h)), "lazy obs-fold"),
            ("chunk_ext_valid", ok_ext.is_ok() && out == b"hello", "valid chunk-ext"),
            ("cc_valid_directives", cc.is_some_and(|c| c.public() && c.immutable() && c.must_revalidate() && c.max_age == Some(3600) && c.s_maxage == Some(60) && c.stale_while_revalidate == Some(30)), "Cache-Control"),
            ("cc_quoted_private", parse_cache_control(b"private=\"Set-Cookie, Authorization\", no-store").is_ok(), "quoted CC"),
            ("cc_invalid_neg_age_ignored", parse_cache_control(b"max-age=-1").is_ok_and(|c| c.max_age.is_none()), "neg max-age"),
            ("cc_invalid_alpha_age_ignored", parse_cache_control(b"max-age=abc").is_ok_and(|c| c.max_age.is_none()), "alpha max-age"),
            ("cc_empty_value_rejected", parse_cache_control(b"max-age=").is_err(), "empty directive"),
            ("range_valid_multi", parse_byte_ranges_into(b"bytes=0-499, 500-999, -200, 9000-", &mut specs) == Ok(4), "multi-range"),
            ("range_invalid_rev", parse_byte_ranges_into(b"bytes=10-5", &mut specs).is_err(), "reversed range"),
            ("range_zero_suffix_unsat", parse_byte_ranges_into(b"bytes=-0", &mut specs) == Ok(1) && specs[0] == ByteRangeSpec::Suffix(0) && resolve_byte_ranges(&specs[..1], 1000, &mut res) == Ok(0), "bytes=-0"),
            ("range_invalid_overflow", parse_byte_ranges_into(b"bytes=18446744073709551616-0", &mut specs).is_err(), "overflow range"),
            ("content_range_valid", parse_content_range(b"bytes 0-499/1234") == Ok(ContentRange::Bytes { start: 0, end: 499, complete_len: Some(1234) }), "CR valid"),
            ("content_range_unsat", parse_content_range(b"bytes */1234") == Ok(ContentRange::Unsatisfied { complete_len: 1234 }), "CR unsat"),
            ("content_range_bad_bounds", parse_content_range(b"bytes 500-400/1234").is_err(), "CR inverted"),
            ("if_range_strong_etag", matches!(parse_if_range(b"\"abc\""), Ok(IfRange::EntityTag(b"\"abc\""))), "strong If-Range"),
            ("if_range_weak_etag_rejected", parse_if_range(b"W/\"abc\"").is_err(), "weak If-Range"),
            ("if_range_http_date", matches!(parse_if_range(b"Wed, 21 Oct 2015 07:28:00 GMT"), Ok(IfRange::HttpDate(_))), "date If-Range"),
            ("etag_strong_weak_semantics", st.is_some_and(|st| wk.is_some_and(|wk| st.weak_eq(&wk) && !st.strong_eq(&wk) && st.strong_eq(&st) && !wk.strong_eq(&wk))), "ETag"),
            ("if_match_rejects_weak", st.is_some_and(|st| if_match(b"W/\"v1\"", Some(&st)) == Ok(false)), "If-Match weak"),
            ("if_none_match_uses_weak", st.is_some_and(|st| if_none_match(b"W/\"v1\"", Some(&st)) == Ok(false)), "If-None-Match weak"),
            ("http_date_leap_valid", parse_http_date(b"Thu, 29 Feb 2024 12:00:00 GMT").is_ok(), "leap 2024"),
            ("http_date_nonleap_invalid", parse_http_date(b"Wed, 29 Feb 2023 12:00:00 GMT").is_err(), "non-leap 2023"),
            ("chunk_cum_ext_budget", decode_secure_chunked_with_trailers(b"1;a=1234\r\na\r\n1;b=5678\r\nb\r\n0\r\n\r\n", &scfg.with_max_total_ext_bytes(8), |_| {}).is_err(), "cum ext budget"),
            ("chunk_cum_trl_budget", decode_secure_chunked_with_trailers(b"0\r\nX-A: 12345\r\nX-B: 67890\r\n\r\n", &scfg.with_max_total_trailer_bytes(16), |_| {}).is_err(), "cum trl budget"),
            ("cookie_valid_list", parse_cookies(b"a=1; b=\"2\"").collect::<Result<Vec<_>, _>>() == Ok(vec![(&b"a"[..], &b"1"[..]), (b"b", b"\"2\"")]), "Cookie"),
            (
                "set_cookie_attrs",
                parse_set_cookie(b"sid=abc; Path=/; HttpOnly; Secure; Max-Age=60; SameSite=Strict")
                    .is_ok_and(|c| c.name == b"sid" && c.http_only && c.secure && c.max_age == Some(60) && c.same_site == Some(SameSite::Strict)),
                "Set-Cookie",
            ),
            ("set_cookie_bad_ctl", parse_set_cookie(b"sid=abc\r\nX-Evil: 1").is_err(), "Set-Cookie CRLF"),
            ("accept_encoding_q0", parse_accept_encoding(b"zstd, br;q=0.9, gzip;q=0").is_ok_and(|a| a.zstd() && a.br() && !a.gzip() && a.is_rejected(AcceptEncoding::GZIP)), "Accept-Encoding"),
            (
                "media_type_params",
                parse_media_type(b"multipart/form-data; boundary=\"--abc;1\"; charset=utf-8")
                    .is_ok_and(|m| m.is_type(b"multipart", b"form-data") && m.boundary() == Some(b"--abc;1".as_slice()) && m.charset() == Some(b"utf-8".as_slice())),
                "MediaType",
            ),
        ],
    );
    r.check_all(s, &bench::diff_oracle::static_conformance_checks());
    r.check_map(s, bench::SHARED_REJECT_H1_REQUESTS, |b| !h1_req_ok(b), "malformed request");
    r.check_map(
        s,
        &[
            ("obs_fold_sp", &b"GET / HTTP/1.1\r\nHost: example.com\r\nX-A: 1\r\n 2\r\n\r\n"[..]),
            ("obs_fold_htab", b"GET / HTTP/1.1\r\nHost: example.com\r\nX-A: 1\r\n\t2\r\n\r\n"),
            ("bare_lf_req_line", b"GET / HTTP/1.1\nHost: example.com\r\n\r\n"),
            ("bare_cr_req_line", b"GET / HTTP/1.1\rHost: example.com\r\n\r\n"),
            ("bare_cr_in_val", b"GET / HTTP/1.1\r\nHost: example.com\r\nX-A: foo\rbar\r\n\r\n"),
            ("te_nonfinal_chunked", b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked, gzip\r\n\r\n"),
            ("missing_host_11", b"GET / HTTP/1.1\r\nUser-Agent: test\r\n\r\n"),
        ],
        |b| !h1_req_ok(b),
        "malformed request",
    );
    r.check_map(s, bench::SHARED_REJECT_CHUNKED, |b| decode_secure_chunked_with_trailers(b, &scfg, |_| {}).is_err(), "malformed chunk");
    r.check_map(
        s,
        &[("chunk_ext_unterminated_quote", &b"4;a=\"unterminated\r\nWiki\r\n0\r\n\r\n"[..]), ("chunk_ext_ctl_in_quote", b"4;a=\"\x00\"\r\nWiki\r\n0\r\n\r\n")],
        |b| decode_secure_chunked_with_trailers(b, &scfg, |_| {}).is_err(),
        "malformed chunk",
    );
}

fn run_rfc9113_h2spec_hpack(r: &mut ConformanceReport) {
    let (s, sec_cfg, mut dec, mut hdec, mut sc, mut hbuf, mut hout) = ("rfc9113_h2spec_hpack", SecureConfig::new(), HpackDecoder::default(), HpackDecoder::default(), HeaderBlockScratch::new(), Vec::new(), Vec::new());
    let sample = b"Mozilla/5.0 (X11; Linux x86_64) marbhttp-conformance/1.0\t\x7e";
    huffman_encode(sample, &mut hbuf);
    r.check_all(
        s,
        &[
            ("hpack_rfc7541_c2_1", dec.decode_into(b"\x40\x0acustom-key\x0dcustom-header", &mut sc, 65_536).is_ok() && sc.iter().collect::<Vec<_>>() == [(&b"custom-key"[..], &b"custom-header"[..])], "C.2.1"),
            (
                "hpack_rfc7541_c4_1_huffman",
                hdec.decode_into(&[0x82, 0x86, 0x84, 0x41, 0x8c, 0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff], &mut sc, 65_536).is_ok()
                    && sc.iter().collect::<Vec<_>>() == [(&b":method"[..], &b"GET"[..]), (b":scheme", b"http"), (b":path", b"/"), (b":authority", b"www.example.com")],
                "C.4.1",
            ),
            (
                "hpack_rfc7541_c4_2_dyn_huffman",
                hdec.decode_into(&[0x82, 0x86, 0x84, 0xbe, 0x58, 0x86, 0xa8, 0xeb, 0x10, 0x64, 0x9c, 0xbf], &mut sc, 65_536).is_ok()
                    && sc.iter().collect::<Vec<_>>() == [(&b":method"[..], &b"GET"[..]), (b":scheme", b"http"), (b":path", b"/"), (b":authority", b"www.example.com"), (b"cache-control", b"no-cache")],
                "C.4.2",
            ),
            ("huffman_roundtrip", huffman_decode(&hbuf, &mut hout, 256).is_ok() && hout == sample, "Huffman RT"),
            (
                "h2_valid_te_trailers",
                h2_dec(&[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), (b":authority", b"a.com"), (b"te", b"trailers")], &mut sc) && validate_h2_request(&sc, &sec_cfg).is_ok(),
                "te: trailers",
            ),
            ("h2_valid_resp", h2_dec(&[(b":status", b"200"), (b"content-length", b"0")], &mut sc) && validate_h2_response(&sc, &sec_cfg).is_ok(), "valid H2 resp"),
            ("h2_trailer_with_pseudo_rejected", h2_dec(&[(b":status", b"200"), (b"x-sig", b"abc")], &mut sc) && validate_h2_trailers(&sc, &sec_cfg).is_err(), "pseudo in trailer"),
        ],
    );
    r.check_map(
        s,
        &[("huffman_bad_padding_zeros", &[0x00u8][..]), ("huffman_overlong_padding_8bits", &[0xff]), ("huffman_eos_symbol", &[0xff, 0xff, 0xff, 0xff])],
        |raw| {
            hout.clear();
            huffman_decode(raw, &mut hout, 64).is_err()
        },
        "bad Huffman",
    );
    r.check_map(
        s,
        &[
            ("hpack_index_zero", &[0x80u8][..]),
            ("hpack_oob_dyn_index", &[0xbe]),
            ("hpack_overlong_int", &[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01]),
            ("hpack_tsu_after_header", &[0x82, 0x20]),
            ("hpack_tsu_exceeds_max", &[0x3f, 0xe2, 0x1f]),
        ],
        |b| HpackDecoder::default().decode_into(b, &mut sc, 65_536).is_err(),
        "malformed HPACK",
    );
    r.check_map(
        s,
        &[
            ("h2_uppercase_name", (&b"Host"[..], &b"a.com"[..])),
            ("h2_forbidden_connection", (b"connection", b"keep-alive")),
            ("h2_forbidden_te_chunked", (b"transfer-encoding", b"chunked")),
            ("h2_forbidden_upgrade", (b"upgrade", b"h2c")),
            ("h2_invalid_te_gzip", (b"te", b"gzip")),
            ("h2_crlf_in_value", (b"x-a", b"v\r\nX-Evil: 1")),
            ("h2_nul_in_value", (b"x-a", b"v\x00x")),
        ],
        |&e| h2_dec(&get_req_with(e), &mut sc) && validate_h2_request(&sc, &sec_cfg).is_err(),
        "invalid H2 req",
    );
    r.check_map::<HeaderList<'_>>(
        s,
        &[
            ("h2_pseudo_after_regular", &[(b":method", b"GET"), (b"x-a", b"1"), (b":scheme", b"https"), (b":path", b"/")]),
            ("h2_dup_method", &[(b":method", b"GET"), (b":method", b"POST"), (b":scheme", b"https"), (b":path", b"/")]),
            ("h2_missing_path", &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"a.com")]),
            ("h2_connect_with_path", &[(b":method", b"CONNECT"), (b":authority", b"a.com:443"), (b":path", b"/")]),
        ],
        |&hs| h2_dec(hs, &mut sc) && validate_h2_request(&sc, &sec_cfg).is_err(),
        "invalid H2 req",
    );
    r.check_map(
        s,
        &[
            ("h2_frame_oversize", &[0u8, 0x40, 1, 0, 0, 0, 0, 0, 1][..]),
            ("h2_data_stream_zero", &[0, 0, 1, 0, 0, 0, 0, 0, 0, b'a']),
            ("h2_bad_padding", &[0, 0, 2, 0, 8, 0, 0, 0, 1, 2, 0]),
            ("h2_settings_nonzero_stream", &[0, 0, 0, 4, 0, 0, 0, 0, 1]),
            ("h2_settings_bad_len", &[0, 0, 5, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
            ("h2_ping_bad_len", &[0, 0, 7, 6, 0, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7]),
            ("h2_window_update_zero", &[0, 0, 4, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
        ],
        |b| parse_frame(b, MIN_MAX_FRAME_SIZE).is_err(),
        "malformed H2 frame",
    );
    let (mut conn, mut wire, mut fh, mut srv, mut cli, mut c2s, mut bad) =
        (H2Connection::new(H2Config::new()), Vec::new(), [0u8; 9], H2Connection::new(H2Config::new()), H2Connection::new_client(H2Config::new()), Vec::new(), Vec::new());
    conn.feed_preface(CLIENT_PREFACE).unwrap();
    encode_frame(&Frame::Settings { ack: false, payload: &[] }, &mut wire).unwrap();
    conn.feed_frame(&wire).unwrap();
    wire.clear();
    FrameHeader { length: 1, frame_type: FrameType::Headers, flags: 0, stream_id: 1 }.encode(&mut fh).unwrap();
    wire.extend_from_slice(&fh);
    wire.push(0x82);
    conn.feed_frame(&wire).unwrap();
    wire.clear();
    encode_frame(&Frame::Ping { ack: false, opaque_data: [0; 8] }, &mut wire).unwrap();
    cli.write_client_preface(&mut c2s).unwrap();
    cli.send_local_settings(&mut c2s).unwrap();
    let s1 = cli.send_request(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"a.com"), (b":path", b"/m")], false, &mut c2s).unwrap();
    cli.send_data(s1, b"chunk1", false, &mut c2s).unwrap();
    cli.send_trailers(s1, &[(b"x-digest", b"ok")], &mut c2s).unwrap();
    encode_frame(&Frame::Data { stream_id: s1, end_stream: true, data: b"late", pad_len: 0 }, &mut bad).unwrap();
    let (mut pos, mut flags) = (srv.feed_preface(&c2s).unwrap(), [false; 3]);
    while pos < c2s.len() {
        let (ev, n) = srv.feed_frame(&c2s[pos..]).unwrap();
        pos += n;
        match ev {
            H2Event::RequestHeaders { stream_id, .. } if stream_id == s1 => flags[0] = true,
            H2Event::Data { stream_id, data, .. } if stream_id == s1 && data == b"chunk1" => flags[1] = true,
            H2Event::Trailers { stream_id, .. } if stream_id == s1 => flags[2] = true,
            _ => {}
        }
    }
    r.check_all(
        s,
        &[
            ("h2_continuation_interleave_ping", conn.feed_frame(&wire).is_err(), "PING during CONTINUATION"),
            ("h2_stateful_headers_data_trailers", flags == [true; 3], "stateful H2"),
            ("h2_stateful_data_after_end_stream_rejected", srv.feed_frame(&bad).is_err(), "DATA after END_STREAM"),
        ],
    );
}

fn run_rfc9114_h3spec_qpack(r: &mut ConformanceReport) {
    let (s, sec_cfg) = ("rfc9114_h3spec_qpack", SecureConfig::new());
    for &(val, exp) in &[(0u64, 1usize), (63, 1), (64, 2), (16_383, 2), (16_384, 4), (1_073_741_823, 4), (1_073_741_824, 8), ((1u64 << 62) - 1, 8)] {
        let mut b = [0u8; 8];
        let el = encode_varint(val, &mut b).ok();
        r.check(
            s,
            "quic_varint_boundary",
            el == Some(exp) && el.and_then(|n| decode_varint(&b[..n]).ok()) == Some((val, exp)) && el.and_then(|n| decode_varint_minimal(&b[..n]).ok()) == Some((val, exp)),
            "varint boundary",
        );
    }
    r.check_map(
        s,
        &[("h3_reserved_h2_priority", 0x02u8), ("h3_reserved_h2_ping", 0x06), ("h3_reserved_h2_window_update", 0x08), ("h3_reserved_h2_continuation", 0x09)],
        |&ft| parse_h3_frame(&[ft, 0x00], 65_536).is_err(),
        "reserved H2 frame",
    );
    let (mut h3_srv, mut sw, mut dw, mut gw, mut es, mut fb, mut qdec, mut qsc) =
        (H3Connection::new_established(H3Config::new()), Vec::new(), Vec::new(), Vec::new(), Vec::new(), Vec::new(), QpackDecoder::new(4096, 0), QpackScratch::new());
    encode_h3_frame(&H3Frame::Settings { payload: &[] }, &mut sw).unwrap();
    encode_h3_frame(&H3Frame::Data { payload: b"hi" }, &mut dw).unwrap();
    encode_h3_frame(&H3Frame::GoAway { id: 0 }, &mut gw).unwrap();
    QpackEncoder::new(4096, true).encode_field_section(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"api.example.com"), (b":path", b"/v1/qpack"), (b"x-custom", b"value-123")], &mut fb, Some(&mut es));
    let (mut h3_m, mut h3_wire, mut h3_hb, mut h3_tb, mut cap_w, mut bdec, mut bsc) =
        (H3Connection::new_established(H3Config::new()), Vec::new(), Vec::new(), Vec::new(), Vec::new(), QpackDecoder::new(4096, 4), QpackScratch::new());
    QpackEncoder::new(0, false).encode_field_section(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"a.com"), (b":path", b"/h3")], &mut h3_hb, None);
    QpackEncoder::new(0, false).encode_field_section(&[(b"x-digest", b"ok")], &mut h3_tb, None);
    encode_h3_frame(&H3Frame::Headers { encoded_field_section: &h3_hb }, &mut h3_wire).unwrap();
    encode_h3_frame(&H3Frame::Data { payload: b"body3" }, &mut h3_wire).unwrap();
    encode_h3_frame(&H3Frame::Headers { encoded_field_section: &h3_tb }, &mut h3_wire).unwrap();
    let (((ev1, n1), (c1, c2)), qpack_blk_ok) = (
        (h3_m.feed_request_frame(0, &h3_wire, false).unwrap(), (Capsule::Datagram { payload: b"dgram-payload" }, Capsule::Unknown { capsule_type: 0x21, value: b"ext" })),
        matches!(bdec.decode_field_section_or_block(4, &fb, &mut bsc, 65_536), Ok(QpackDecodeStatus::Blocked { .. }))
            && bdec.feed_encoder_stream(&es).is_ok()
            && matches!(bdec.pop_unblocked(&mut bsc), Some(Ok((4, _))))
            && validate_h3_request(&bsc, &sec_cfg).is_ok(),
    );
    let ((ev2, n2), cap_ok) = (
        h3_m.feed_request_frame(0, &h3_wire[n1..], false).unwrap(),
        encode_capsule(&c1, &mut cap_w).is_ok()
            && encode_capsule(&c2, &mut cap_w).is_ok()
            && matches!(decode_capsule(&cap_w, 65_536), Ok((c, x1)) if c == c1 && matches!(decode_capsule(&cap_w[x1..], 65_536), Ok((u, x2)) if u == c2 && x1 + x2 == cap_w.len())),
    );
    let (ev3, n3) = h3_m.feed_request_frame(0, &h3_wire[n1 + n2..], true).unwrap();
    r.check_all(
        s,
        &[
            ("quic_varint_non_minimal_2b", decode_varint(&[0x40, 0x00]) == Ok((0, 2)) && decode_varint_minimal(&[0x40, 0x00]).is_err(), "non-min 2B"),
            ("quic_varint_non_minimal_4b", decode_varint(&[0x80, 0x00, 0x00, 0x3f]) == Ok((63, 4)) && decode_varint_minimal(&[0x80, 0x00, 0x00, 0x3f]).is_err(), "non-min 4B"),
            ("quic_varint_truncated", decode_varint(&[0x40]).is_err() && decode_varint(&[0x80, 0x01]).is_err(), "truncated varint"),
            ("h3_ctrl_first_settings_ok", h3_srv.feed_control_frame(&sw).is_ok(), "initial SETTINGS"),
            ("h3_ctrl_dup_settings_rejected", h3_srv.feed_control_frame(&sw).is_err(), "dup SETTINGS"),
            ("h3_ctrl_data_rejected", h3_srv.feed_control_frame(&dw).is_err(), "DATA on ctrl"),
            ("h3_req_settings_rejected", H3Connection::new_established(H3Config::new()).feed_request_frame(0, &sw, false).is_err(), "SETTINGS on req"),
            ("qpack_dyn_huffman_rt", qdec.feed_encoder_stream(&es).is_ok() && qdec.decode_field_section(&fb, &mut qsc, 65_536).is_ok() && validate_h3_request(&qsc, &sec_cfg).is_ok(), "QPACK dyn RT"),
            ("qpack_ric_exceeds_insert_count", QpackDecoder::new(4096, 0).decode_field_section(&[0x02, 0x00, 0x80], &mut qsc, 65_536).is_err(), "RIC > IC"),
            ("qpack_capacity_exceeds_max", QpackDecoder::new(64, 0).feed_encoder_stream(&[0x3f, 0xe1, 0x1f]).is_err(), "cap > max"),
            ("qpack_static_index_oob", QpackDecoder::new(4096, 0).decode_field_section(&[0x00, 0x00, 0xff, 0x40], &mut qsc, 65_536).is_err(), "OOB static"),
            ("qpack_dup_empty_table", QpackDecoder::new(4096, 0).feed_encoder_stream(&[0x00]).is_err(), "dup empty"),
            ("h3_valid_resp", h3_dec(&[(b":status", b"200")], &mut qsc) && validate_h3_response(&qsc, &sec_cfg).is_ok(), "valid H3 resp"),
            ("h3_resp_not_trailer", validate_h3_trailers(&qsc, &sec_cfg).is_err(), "H3 resp as trailer"),
            (
                "h3_stateful_headers_data_trailers",
                n1 + n2 + n3 == h3_wire.len()
                    && matches!(ev1, marbhttp_h3::H3Event::RequestHeaders { .. })
                    && matches!(ev2, marbhttp_h3::H3Event::Data { data, .. } if data == b"body3")
                    && matches!(ev3, marbhttp_h3::H3Event::Trailers { .. }),
                "stateful H3",
            ),
            ("h3_stateful_ctrl_goaway_ok", h3_srv.feed_control_frame(&gw).is_ok(), "GOAWAY on ctrl"),
            ("h3_rfc9297_capsule_rt", cap_ok, "Capsule RT"),
            ("qpack_nonzero_blocked_unblock", qpack_blk_ok, "QPACK unblock"),
            (
                "qpack_capacity_shrink_to_zero",
                {
                    let mut d = QpackDecoder::new(4096, 0);
                    let mut ins = Vec::new();
                    encode_encoder_instruction(&QpackEncoderInstruction::SetDynamicTableCapacity(256), false, &mut ins);
                    encode_encoder_instruction(&QpackEncoderInstruction::InsertWithLiteralName { name: b"x-k".to_vec(), value: b"v1".to_vec() }, false, &mut ins);
                    encode_encoder_instruction(&QpackEncoderInstruction::SetDynamicTableCapacity(0), false, &mut ins);
                    d.feed_encoder_stream(&ins) == Ok(ins.len())
                },
                "QPACK capacity shrink to 0",
            ),
            (
                "qpack_decoder_stream_cancel_ok",
                {
                    let mut c = H3Connection::new_established(H3Config::new());
                    // RFC 9204 §4.4.2 Stream Cancellation for stream 4: 01xxxxxx => 0x44
                    c.feed_qpack_decoder_stream(&[0x44]).is_ok()
                },
                "QPACK stream cancellation",
            ),
        ],
    );
    r.check_map(
        s,
        &[
            ("h3_forbidden_connection", (&b"connection"[..], &b"close"[..])),
            ("h3_forbidden_te_chunked", (b"transfer-encoding", b"chunked")),
            ("h3_uppercase_hdr", (b"X-Upper", b"1")),
            ("h3_crlf_injection", (b"x-a", b"ok\r\nX-Smug: 1")),
        ],
        |&e| h3_dec(&get_req_with(e), &mut qsc) && validate_h3_request(&qsc, &sec_cfg).is_err(),
        "invalid H3 req",
    );
}

fn run_rfc3986_and_rfc9651(r: &mut ConformanceReport) {
    let s = "rfc3986_uri";
    r.check_map(
        s,
        &[
            ("form_origin", (&b"/v1/items?a=1&b=2"[..], TargetForm::Origin)),
            ("form_absolute", (b"https://api.example.com:8443/v1?x=1", TargetForm::Absolute)),
            ("form_authority", (b"example.com:443", TargetForm::Authority)),
            ("form_asterisk", (b"*", TargetForm::Asterisk)),
        ],
        |&(u, f)| parse_target_bytes(u).is_ok_and(|t| t.form() == f),
        "target form",
    );
    r.check_all(
        s,
        &[
            ("ipv6_loopback_port", parse_authority_bytes(b"[::1]:8080").is_ok_and(|a| a.port == Some(8080) && a.host_unbracketed(b"[::1]:8080") == b"::1"), "IPv6 ::1"),
            ("ipv6_full_port", parse_authority_bytes(b"[2001:db8::1]:443").is_ok_and(|a| a.port == Some(443)), "IPv6 2001:db8::1"),
        ],
    );
    r.check_map(
        s,
        &[("ipv6_unclosed_bracket", &b"[::1"[..]), ("port_overflow_65536", b"example.com:65536"), ("port_non_digit", b"example.com:80a"), ("authority_space_rejected", b"bad host:80")],
        |a| parse_authority_bytes(a).is_err(),
        "malformed authority",
    );
    r.check_map(
        s,
        &[
            ("uri_backslash_confusion", &b"http://evil.com\\@good.com/"[..]),
            ("uri_space_in_path", b"/a b"),
            ("uri_nul_in_path", b"/a\x00b"),
            ("uri_cr_in_path", b"/a\rb"),
            ("uri_lf_in_path", b"/a\nb"),
            ("uri_empty", b""),
            ("uri_bad_port_overflow", b"http://example.com:99999/x"),
            ("uri_userinfo_double_at", b"http://a@b@c.com/"),
        ],
        |b| parse_target_bytes(b).is_err(),
        "adversarial URI",
    );
    for &u in &[&b"/a/b/../c?k=%2F&v=%20"[..], b"/./a", b"http://[::1]:8080/path?q=1", b"https://example.com/a%20b"] {
        let st = parse_target_bytes(u);
        r.check(s, "uri_valid_monotonic", st.is_ok() && st == parse_target_with_browser(u, Span { off: 0, len: u.len() as u32 }, true), "URI monotonicity");
    }
    let sf = "rfc9651_structured_fields";
    for &(name, raw, exp) in &[
        ("prio_empty_default", &b""[..], Some((3u8, false))),
        ("prio_u0_inc", b"u=0, i", Some((0, true))),
        ("prio_u7_bool_true", b"u=7, i=?1", Some((7, true))),
        ("prio_u2_bool_false", b"u=2, i=?0", Some((2, false))),
        ("prio_unknown_params_ignored", b"u=1;foo=bar, x=99, i", Some((1, true))),
        ("prio_out_of_range_u8_ignored", b"u=8, i", Some((3, true))),
        ("prio_negative_u_ignored", b"u=-1", Some((3, false))),
        ("prio_dup_key_last_wins", b"u=1, u=5", Some((5, false))),
        ("prio_ctl_crlf_rejected", b"u=1\r\n", None),
        ("prio_ctl_nul_rejected", b"u=1\x00", None),
    ] {
        let (h2p, h3p) = (StreamPriority::try_parse(raw), H3Priority::parse(raw));
        r.check(sf, name, exp.map_or(h2p.is_none() && h3p.is_none(), |(u, i)| h2p == Some(StreamPriority { urgency: u, incremental: i }) && h3p == Some(H3Priority { urgency: u, incremental: i })), "Priority parse");
        if let (Some(p2), Some(p3)) = (h2p, h3p) {
            let (mut b2, mut b3) = (Vec::new(), Vec::new());
            r.check(sf, name, p2.encode(&mut b2).is_ok() && p3.encode(&mut b3).is_ok() && b2 == b3 && StreamPriority::try_parse(&b2) == Some(p2) && H3Priority::parse(&b3) == Some(p3), "Priority RT");
        }
    }
    r.check_all(
        sf,
        &[
            ("cc_empty_list_elements", parse_cache_control(b", , max-age=10, ").is_ok_and(|c| c.max_age == Some(10)), "empty list"),
            ("cc_escaped_quote_param", parse_cache_control(b"no-cache=\"X-Foo, \\\"Bar\\\"\", max-age=5").is_ok_and(|c| c.no_cache() && c.max_age == Some(5)), "escaped quote"),
            ("cc_unterminated_quote_rejected", parse_cache_control(b"private=\"unterminated").is_err(), "unterminated quote"),
        ],
    );
}

fn run_rfc9111_cache_conformance(r: &mut ConformanceReport) {
    let s = "rfc9111_cache";
    let (req_t, resp_t) = (1_700_000_000u64, 1_700_000_002u64);
    let req = CacheRequest::new(b"GET", b"https://example.com/data", &[(b"accept-encoding", b"gzip")]);
    let cc_smax = parse_cache_control(b"public, max-age=60, s-maxage=120").unwrap();
    let cc_priv = parse_cache_control(b"private, max-age=300").unwrap();
    let resp_shared_hdrs = [(b"cache-control".as_slice(), b"public, max-age=60, s-maxage=120".as_slice()), (b"vary", b"accept-encoding")];
    let resp_priv_hdrs = [(b"cache-control".as_slice(), b"private, max-age=300".as_slice())];
    let resp_nostore_hdrs = [(b"cache-control".as_slice(), b"no-store, max-age=300".as_slice())];
    let resp_nocache_hdrs = [(b"cache-control".as_slice(), b"no-cache, max-age=300".as_slice())];
    let pol_shared = CachePolicy::with_options(&req, &CacheResponse::new(200, &resp_shared_hdrs), CacheOptions::shared(), req_t, resp_t);
    let pol_priv_in_shared = CachePolicy::with_options(&req, &CacheResponse::new(200, &resp_priv_hdrs), CacheOptions::shared(), req_t, resp_t);
    let pol_priv_in_priv = CachePolicy::with_options(&req, &CacheResponse::new(200, &resp_priv_hdrs), CacheOptions::private(), req_t, resp_t);
    let pol_nostore = CachePolicy::with_options(&req, &CacheResponse::new(200, &resp_nostore_hdrs), CacheOptions::shared(), req_t, resp_t);
    let pol_nocache = CachePolicy::with_options(&req, &CacheResponse::new(200, &resp_nocache_hdrs), CacheOptions::shared(), req_t, resp_t);
    let cdn_cc = CdnCacheControl::parse(b"max-age=600, stale-while-revalidate=30, must-revalidate").ok();
    let mut cdn_buf = [0u8; 128];
    let cdn_rt_ok = cdn_cc.is_some_and(|cc| {
        let mut sink = SliceSink::new(&mut cdn_buf);
        cc.max_age == Some(600) && cc.must_revalidate && cc.encode(&mut sink).is_ok() && CdnCacheControl::parse(sink.as_slice()) == Ok(cc)
    });
    let cs_ok = CacheStatus::parse(b"OriginCache; hit; ttl=45, \"CDN Edge\"; fwd=miss; fwd-status=200; stored").is_ok();
    let nvs_ok = NoVarySearch::parse(b"params=(\"utm_source\")").is_ok_and(|nvs| nvs.ignores_param(b"utm_source") && !nvs.ignores_param(b"id"));
    r.check_all(
        s,
        &[
            ("s_maxage_overrides_max_age_shared", calculate_freshness_lifetime(cc_smax, 200, None, ExpiresHeader::Absent, None, resp_t, &CacheOptions::shared()) == 120, "s-maxage shared"),
            ("s_maxage_ignored_private", calculate_freshness_lifetime(cc_smax, 200, None, ExpiresHeader::Absent, None, resp_t, &CacheOptions::private()) == 60, "s-maxage private"),
            ("private_max_age_lifetime", calculate_freshness_lifetime(cc_priv, 200, None, ExpiresHeader::Absent, None, resp_t, &CacheOptions::private()) == 300, "private max-age"),
            ("shared_storable_and_fresh", pol_shared.is_storable() && pol_shared.satisfies_without_revalidation(&req, resp_t + 60) && !pol_shared.satisfies_without_revalidation(&req, resp_t + 125), "shared freshness"),
            ("private_not_storable_in_shared", !pol_priv_in_shared.is_storable() && pol_priv_in_priv.is_storable(), "private cacheability"),
            ("no_store_not_storable", !pol_nostore.is_storable(), "no-store"),
            ("no_cache_requires_revalidation", pol_nocache.is_storable() && !pol_nocache.satisfies_without_revalidation(&req, resp_t + 1), "no-cache revalidation"),
            ("age_monotonic_resident_time", calculate_age(None, 10, req_t, resp_t, resp_t + 15) >= 25, "Age calculation"),
            ("vary_star_never_matches", !vary_matches(&[b"*"], &[(b"accept-encoding", b"gzip")], &[(b"accept-encoding", b"gzip")]), "Vary: *"),
            (
                "vary_header_match_and_mismatch",
                vary_matches(&[b"Accept-Encoding"], &[(b"accept-encoding", b"gzip")], &[(b"accept-encoding", b"gzip")])
                    && !vary_matches(&[b"Accept-Encoding"], &[(b"accept-encoding", b"gzip")], &[(b"accept-encoding", b"br")]),
                "Vary match",
            ),
            ("heuristic_cacheable_status_codes", is_heuristically_cacheable_status(200) && is_heuristically_cacheable_status(301) && !is_heuristically_cacheable_status(500), "heuristic status"),
            ("rfc9213_cdn_cache_control_rt", cdn_rt_ok, "CDN-Cache-Control RT"),
            ("rfc9211_cache_status_parse", cs_ok, "Cache-Status parse"),
            ("no_vary_search_param_match", nvs_ok, "No-Vary-Search match"),
        ],
    );
}

fn run_wpt_cookie_cors_conformance(r: &mut ConformanceReport) {
    let s = "wpt_cookie_cors";
    let mut jar = CookieJar::with_seed_and_limits(7, CookieJarLimits::default());
    let ok_store = jar.store_raw(b"sid=v1; Domain=example.com; Path=/app; Secure; HttpOnly; SameSite=Lax", b"api.example.com", b"/app/home", true, 1_700_000_000) == Ok(true);
    let chips_ctx = CookieRequestContext::CROSS_SITE_SUBRESOURCE.with_partition_key(b"https://top.example");
    let ok_chips = jar.store_raw_in_context(b"__Host-p=1; Path=/; Secure; SameSite=None; Partitioned", b"api.example.com", b"/", true, 1_700_000_000, chips_ctx) == Ok(true);
    let mut hdr_buf = [0u8; 128];
    let mut hdr_sink = SliceSink::new(&mut hdr_buf);
    let _ = jar.write_cookie_header(b"api.example.com", b"/app/items", true, 1_700_000_001, &mut hdr_sink);
    let https_sent = hdr_sink.as_slice() == b"sid=v1";
    let mut http_buf = [0u8; 128];
    let mut http_sink = SliceSink::new(&mut http_buf);
    let _ = jar.write_cookie_header(b"api.example.com", b"/app/items", false, 1_700_000_001, &mut http_sink);
    let http_blocked = http_sink.as_slice().is_empty();
    let mut cors_methods = marbhttp_header_secure::cors::CorsMethodMask::EMPTY;
    cors_methods.insert(marbhttp_header_secure::cors::CorsMethod::Get);
    cors_methods.insert(marbhttp_header_secure::cors::CorsMethod::Post);
    let allowed_headers: [&[u8]; 2] = [b"content-type", b"authorization"];
    let exact_cors = CorsPolicy::new(CorsAllowedOrigins::Exact(b"https://app.example.com")).with_credentials(true).with_methods(cors_methods).with_headers(&allowed_headers).with_max_age(600);
    let wild_cred_cors = CorsPolicy::new(CorsAllowedOrigins::Any).with_credentials(true);
    let open_cors = CorsPolicy::new(CorsAllowedOrigins::Any);
    let exact_compiled: CompiledCorsPolicy<'_> = exact_cors.compile();
    let wild_cred_compiled: CompiledCorsPolicy<'_> = wild_cred_cors.compile();
    let open_compiled: CompiledCorsPolicy<'_> = open_cors.compile();
    let preflight_ok = exact_cors.evaluate_preflight(Some(b"https://app.example.com"), Some(b"POST"), Some(b"Content-Type, Authorization"));
    let preflight_bad_origin = exact_cors.evaluate_preflight(Some(b"https://evil.example"), Some(b"POST"), Some(b"Content-Type"));
    let preflight_bad_method = exact_cors.evaluate_preflight(Some(b"https://app.example.com"), Some(b"DELETE"), None);
    let actual_open = open_cors.evaluate_actual(Some(b"https://any.example"));
    let compiled_parity_ok = exact_compiled.evaluate_preflight(Some(b"https://app.example.com"), Some(b"POST"), Some(b"Content-Type, Authorization")) == preflight_ok
        && exact_compiled.evaluate_preflight(Some(b"https://evil.example"), Some(b"POST"), Some(b"Content-Type")) == preflight_bad_origin
        && exact_compiled.evaluate_preflight(Some(b"https://app.example.com"), Some(b"DELETE"), None) == preflight_bad_method
        && wild_cred_compiled.evaluate_actual(Some(b"https://app.example.com")) == Err(CorsRejectReason::WildcardWithCredentials)
        && open_compiled.evaluate_actual(Some(b"https://any.example")) == actual_open;
    let expected_origin = marbhttp_header_secure::cors::parse_origin(b"https://app.example.com").ok();
    r.check_all(
        s,
        &[
            ("cookie_domain_matches_rfc6265", domain_matches(b"sub.example.com", b"example.com") && domain_matches(b"example.com", b"example.com") && !domain_matches(b"badexample.com", b"example.com"), "domain match"),
            ("cookie_path_matches_rfc6265", path_matches(b"/app/v1", b"/app") && path_matches(b"/app", b"/app") && !path_matches(b"/apple", b"/app"), "path match"),
            ("cookie_jar_secure_and_chips", ok_store && ok_chips && https_sent && http_blocked, "CookieJar Secure + CHIPS"),
            ("cors_wildcard_with_credentials_rejected", wild_cred_cors.evaluate_actual(Some(b"https://app.example.com")) == Err(CorsRejectReason::WildcardWithCredentials), "CORS * + credentials"),
            (
                "cors_exact_origin_preflight_allow",
                preflight_ok.is_ok_and(|d| expected_origin.is_some_and(|orig| d.allow_origin == AccessControlAllowOrigin::Origin(orig)) && d.vary_origin && d.allow_credentials),
                "CORS preflight allow",
            ),
            ("cors_exact_origin_rejects_foreign_and_method", preflight_bad_origin.is_err() && preflight_bad_method.is_err(), "CORS preflight reject"),
            ("cors_open_actual_no_vary", actual_open.is_ok_and(|d| d.allow_origin == AccessControlAllowOrigin::Any && !d.vary_origin && !d.allow_credentials), "CORS open actual"),
            ("cors_compiled_policy_parity", compiled_parity_ok, "CompiledCorsPolicy parity"),
        ],
    );
}

fn run_rfc9421_http_sig_conformance(r: &mut ConformanceReport) {
    let s = "rfc9421_http_sig";
    let comps = [
        ComponentId::derived(DerivedComponent::Method),
        ComponentId::derived(DerivedComponent::Authority),
        ComponentId::derived(DerivedComponent::Path),
        ComponentId::field(b"content-digest"),
        ComponentId::field(b"content-length"),
        ComponentId::field(b"content-type"),
    ];
    let params = SignatureParams::new().with_created(1_618_884_473).with_keyid(b"test-key-rsa-pss");
    let mut inp_buf = [0u8; 256];
    let mut inp_sink = SliceSink::new(&mut inp_buf);
    let inp_ok = encode_signature_input(b"sig1", &comps, &params, &mut inp_sink).is_ok()
        && inp_sink.as_slice() == b"sig1=(\"@method\" \"@authority\" \"@path\" \"content-digest\" \"content-length\" \"content-type\");created=1618884473;keyid=\"test-key-rsa-pss\"";
    let parsed_inp = parse_signature_input(inp_sink.as_slice()).next().and_then(Result::ok);
    let parsed_inp_ok = parsed_inp.is_some_and(|e| e.label == b"sig1" && e.params.created == Some(1_618_884_473) && e.params.keyid == Some(b"test-key-rsa-pss".as_slice()) && e.components().count() == 6);
    let mut base_buf = [0u8; 512];
    let mut base_sink = SliceSink::new(&mut base_buf);
    let base_ok = encode_signature_base(
        &comps,
        &params,
        |c| match c.name {
            b"@method" => Some(b"POST".as_slice()),
            b"@authority" => Some(b"example.com".as_slice()),
            b"@path" => Some(b"/foo".as_slice()),
            b"content-digest" => Some(b"sha-512=:WZDPaVn/7XgHaAy8pmojAkGWoRx2UFChF41A2svX+TaPm+AbwAgBWnrIiYllu7BNNyealdVLvRwEmTHWXvJwew==:".as_slice()),
            b"content-length" => Some(b"18".as_slice()),
            b"content-type" => Some(b"application/json".as_slice()),
            _ => None,
        },
        &mut base_sink,
    )
    .is_ok()
        && base_sink.as_slice()
            == concat!(
                "\"@method\": POST\n",
                "\"@authority\": example.com\n",
                "\"@path\": /foo\n",
                "\"content-digest\": sha-512=:WZDPaVn/7XgHaAy8pmojAkGWoRx2UFChF41A2svX+TaPm+AbwAgBWnrIiYllu7BNNyealdVLvRwEmTHWXvJwew==:\n",
                "\"content-length\": 18\n",
                "\"content-type\": application/json\n",
                "\"@signature-params\": (\"@method\" \"@authority\" \"@path\" \"content-digest\" \"content-length\" \"content-type\");created=1618884473;keyid=\"test-key-rsa-pss\""
            )
            .as_bytes();
    let mut sig_buf = [0u8; 128];
    let mut sig_sink = SliceSink::new(&mut sig_buf);
    let raw_sig = b"\xde\xad\xbe\xef\x01\x02\x03\x04";
    let sig_rt_ok = encode_signature(b"sig1", raw_sig, &mut sig_sink).is_ok()
        && parse_signature(sig_sink.as_slice()).next().and_then(Result::ok).is_some_and(|m| {
            let mut dec = [0u8; 16];
            m.label == b"sig1" && m.decode_bytes_into(&mut dec).is_ok_and(|n| &dec[..n] == raw_sig)
        });
    let dup_comps = [ComponentId::derived(DerivedComponent::Method), ComponentId::derived(DerivedComponent::Method)];
    let mut err_buf = [0u8; 128];
    let dup_rej = encode_signature_base(&dup_comps, &params, |_| Some(b"GET".as_slice()), &mut SliceSink::new(&mut err_buf)) == Err(HttpSigError::DuplicateComponent);
    let miss_rej = encode_signature_base(&[ComponentId::field(b"x-missing")], &params, |_| None, &mut SliceSink::new(&mut err_buf)) == Err(HttpSigError::MissingComponent);
    // RFC 9421 Appendix B.2.1 minimal signature + B.2.2 extended params + multi-signature header parsing.
    let b21_comps = [ComponentId::derived(DerivedComponent::Authority), ComponentId::field(b"date")];
    let b21_params = SignatureParams::new().with_created(1_618_884_473).with_keyid(b"test-key-rsa-pss").with_alg(b"rsa-pss-sha512");
    let mut b21_buf = [0u8; 256];
    let mut b21_sink = SliceSink::new(&mut b21_buf);
    let b21_ok = encode_signature_base(
        &b21_comps,
        &b21_params,
        |c| match c.name {
            b"@authority" => Some(b"example.com".as_slice()),
            b"date" => Some(b"Tue, 20 Apr 2021 02:07:55 GMT".as_slice()),
            _ => None,
        },
        &mut b21_sink,
    )
    .is_ok()
        && b21_sink.as_slice()
            == concat!(
                "\"@authority\": example.com\n",
                "\"date\": Tue, 20 Apr 2021 02:07:55 GMT\n",
                "\"@signature-params\": (\"@authority\" \"date\");created=1618884473;alg=\"rsa-pss-sha512\";keyid=\"test-key-rsa-pss\""
            )
            .as_bytes();
    let multi_inp = b"sig1=(\"@method\" \"@path\");created=1618884473;expires=1618884773;nonce=\"n1\";tag=\"app\", sig2=(\"content-type\");keyid=\"k2\"";
    let multi_parsed: Vec<_> = parse_signature_input(multi_inp).filter_map(Result::ok).collect();
    let multi_ok = multi_parsed.len() == 2
        && multi_parsed[0].label == b"sig1"
        && multi_parsed[0].params.expires == Some(1_618_884_773)
        && multi_parsed[0].params.nonce == Some(b"n1".as_slice())
        && multi_parsed[0].params.tag == Some(b"app".as_slice())
        && multi_parsed[1].label == b"sig2"
        && multi_parsed[1].params.keyid == Some(b"k2".as_slice());
    // RFC 9421 Appendix B.1.4/B.2.6 Ed25519 + Appendix B.1.5/B.2.5 HMAC-SHA256 cryptographic vectors.
    let mut ed_seed = [0u8; 32];
    let mut ed_pub_exp = [0u8; 32];
    let ed_keys_ok = base64::decode_standard_ct(b"n4Ni+HpISpVObnQMW0wOhCKROaIKqKtW/2ZYb2p9KcU=", &mut ed_seed) == Some((32, 0))
        && base64::decode_standard_ct(b"JrQLj5P/89iXES9+vFgrIy29clF9CC/oPPsw3c5D0bs=", &mut ed_pub_exp) == Some((32, 0))
        && ed25519_public_key(&ed_seed) == ed_pub_exp;
    let b26_comps = [
        ComponentId::field(b"date"),
        ComponentId::derived(DerivedComponent::Method),
        ComponentId::derived(DerivedComponent::Path),
        ComponentId::derived(DerivedComponent::Authority),
        ComponentId::field(b"content-type"),
        ComponentId::field(b"content-length"),
    ];
    let b26_params = SignatureParams::new().with_created(1_618_884_473).with_keyid(b"test-key-ed25519");
    let mut b26_buf = [0u8; 512];
    let mut b26_sink = SliceSink::new(&mut b26_buf);
    let b26_base_ok = encode_signature_base(
        &b26_comps,
        &b26_params,
        |c| match c.name {
            b"date" => Some(b"Tue, 20 Apr 2021 02:07:55 GMT".as_slice()),
            b"@method" => Some(b"POST".as_slice()),
            b"@path" => Some(b"/foo".as_slice()),
            b"@authority" => Some(b"example.com".as_slice()),
            b"content-type" => Some(b"application/json".as_slice()),
            b"content-length" => Some(b"18".as_slice()),
            _ => None,
        },
        &mut b26_sink,
    )
    .is_ok();
    let b26_sig = ed25519_sign(&ed_seed, b26_sink.as_slice());
    let mut b26_sig_exp = [0u8; 64];
    let b26_exact_bytes_ok = base64::decode_standard_ct(b"wqcAqbmYJ2ji2glfAMaRy4gruYYnx2nEFN2HN6jrnDnQCK1u02Gb04v9EDgwUPiu4A0w6vuQv5lIp5WPpBKRCw==", &mut b26_sig_exp) == Some((64, 0)) && b26_sig == b26_sig_exp;
    let mut b26_tampered = b26_sig;
    b26_tampered[0] ^= 0x01;
    let mut b26_non_canon = b26_sig;
    b26_non_canon[63] |= 0x80;
    let b26_crypto_ok = ed_keys_ok
        && b26_base_ok
        && b26_exact_bytes_ok
        && ed25519_verify(&ed_pub_exp, b26_sink.as_slice(), &b26_sig)
        && !ed25519_verify(&ed_pub_exp, b26_sink.as_slice(), &b26_tampered)
        && !ed25519_verify(&ed_pub_exp, b26_sink.as_slice(), &b26_non_canon);
    // Official RFC 8032 §7.1 Ed25519 Test Vectors 1-3 + Wycheproof malleability/small-order negative vectors.
    let rfc8032_wycheproof_ok = {
        let hex32 = |h: &str| -> Option<[u8; 32]> { decode_hex(h).ok().and_then(|v| v.try_into().ok()) };
        let hex64 = |h: &str| -> Option<[u8; 64]> { decode_hex(h).ok().and_then(|v| v.try_into().ok()) };
        let tv1 = (
            hex32("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"),
            hex32("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"),
            hex64("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"),
            b"".as_slice(),
        );
        let tv2 = (
            hex32("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb"),
            hex32("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c"),
            hex64("92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"),
            b"\x72".as_slice(),
        );
        let tv3 = (
            hex32("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7"),
            hex32("fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025"),
            hex64("6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a"),
            b"\xaf\x82".as_slice(),
        );
        let positive_ok = [tv1, tv2, tv3].iter().all(
            |&(seed, pk, sig, msg)| matches!((seed, pk, sig), (Some(s), Some(p), Some(g)) if ed25519_public_key(&s) == p && ed25519_sign(&s, msg) == g && ed25519_verify(&p, msg, &g) && !ed25519_verify(&p, b"wrong", &g)),
        );
        let neg_ok = if let (Some(pk1), Some(sig1)) = (tv1.1, tv1.2) {
            let mut non_canon_s = sig1;
            non_canon_s[32..64].copy_from_slice(&[0xff; 32]);
            let non_canon_pk = [0xffu8; 32];
            let mut identity_pk = [0u8; 32];
            identity_pk[0] = 1;
            !ed25519_verify(&pk1, b"", &non_canon_s) && !ed25519_verify(&non_canon_pk, b"", &sig1) && !ed25519_verify(&identity_pk, b"", &sig1)
        } else {
            false
        };
        positive_ok && neg_ok
    };
    // Official RFC 4231 Test Cases 1, 2, and 6 for HMAC-SHA256 / HMAC-SHA512 + strict algorithm validation.
    let rfc4231_hmac_ok = {
        let hex32 = |h: &str| -> Option<[u8; 32]> { decode_hex(h).ok().and_then(|v| v.try_into().ok()) };
        let hex64 = |h: &str| -> Option<[u8; 64]> { decode_hex(h).ok().and_then(|v| v.try_into().ok()) };
        let k1 = [0x0bu8; 20];
        let k2 = b"Jefe".as_slice();
        let k6 = [0xaau8; 131];
        let tc1 = matches!(
            (
                hex32("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"),
                hex64("87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cdedaa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854"),
            ),
            (Some(e256), Some(e512))
                if hmac_sha256(&k1, b"Hi There") == e256
                    && verify_hmac_sha256(&k1, b"Hi There", &e256)
                    && !verify_hmac_sha256(&k1, b"Hi There!", &e256)
                    && hmac_sha512(&k1, b"Hi There") == e512
                    && verify_hmac_sha512(&k1, b"Hi There", &e512)
                    && !verify_hmac_sha512(&k1, b"Hi There!", &e512)
        );
        let tc2 = matches!(
            (
                hex32("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"),
                hex64("164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea2505549758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737"),
            ),
            (Some(e256), Some(e512)) if hmac_sha256(k2, b"what do ya want for nothing?") == e256 && hmac_sha512(k2, b"what do ya want for nothing?") == e512
        );
        let tc6 = matches!(
            (
                hex32("60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"),
                hex64("80b24263c7c1a3ebb71493c1dd7be8b49b46d1f41b4aeec1121b013783f8f3526b56d037e05f2598bd0fd2215d6a1e5295e64f73f63f0aec8b915a985d786598"),
            ),
            (Some(e256), Some(e512))
                if hmac_sha256(&k6, b"Test Using Larger Than Block-Size Key - Hash Key First") == e256
                    && hmac_sha512(&k6, b"Test Using Larger Than Block-Size Key - Hash Key First") == e512
        );
        tc1 && tc2
            && tc6
            && SignatureInput::parse_strict(b"sig1=(\"@method\");alg=\"ed25519\";created=1618884473").is_ok_and(|si| si.get(b"sig1").is_some_and(|e| e.validate_alg() == Ok(Some(SignatureAlgorithm::Ed25519))))
            && SignatureInput::parse_strict(b"sig1=(\"@method\");alg=\"md5\"").is_err()
    };
    // Official RFC 9421 Appendix B.1.5 + B.2.5 HMAC-SHA256 signing & verification vector (`test-shared-secret`).
    let b25_crypto_ok = {
        let mut shared_key = [0u8; 64];
        let mut exp_sig = [0u8; 32];
        let key_ok = base64::decode_standard_ct(b"uzvJfB4u3N0Jy4T7NZ75MDVcr8zSTInedJtkgcu46YW4XByzNJjxBdtjUkdJPBtbmHhIDi6pcl8jsasjlTMtDQ==", &mut shared_key) == Some((64, 0));
        let sig_dec_ok = base64::decode_standard_ct(b"pxcQw6G3AjtMBQjwo8XzkZf/bws5LelbaMk5rGIGtE8=", &mut exp_sig) == Some((32, 0));
        let b25_comps = [ComponentId::field(b"date"), ComponentId::derived(DerivedComponent::Authority), ComponentId::field(b"content-type")];
        let b25_params = SignatureParams::new().with_created(1_618_884_473).with_keyid(b"test-shared-secret");
        let mut b25_inp_buf = [0u8; 256];
        let mut b25_inp_sink = SliceSink::new(&mut b25_inp_buf);
        let b25_inp_ok = encode_signature_input(b"sig-b25", &b25_comps, &b25_params, &mut b25_inp_sink).is_ok()
            && b25_inp_sink.as_slice() == b"sig-b25=(\"date\" \"@authority\" \"content-type\");created=1618884473;keyid=\"test-shared-secret\"";
        let mut b25_base_buf = [0u8; 512];
        let mut b25_base_sink = SliceSink::new(&mut b25_base_buf);
        let b25_base_ok = SignatureInput::parse(b25_inp_sink.as_slice()).ok().and_then(|si| si.get(b"sig-b25")).is_some_and(|entry| {
            entry
                .encode_signature_base(
                    |c| match c.name {
                        b"date" => Some(b"Tue, 20 Apr 2021 02:07:55 GMT".as_slice()),
                        b"@authority" => Some(b"example.com".as_slice()),
                        b"content-type" => Some(b"application/json".as_slice()),
                        _ => None,
                    },
                    &mut b25_base_sink,
                )
                .is_ok()
        }) && b25_base_sink.as_slice()
            == concat!(
                "\"date\": Tue, 20 Apr 2021 02:07:55 GMT\n",
                "\"@authority\": example.com\n",
                "\"content-type\": application/json\n",
                "\"@signature-params\": (\"date\" \"@authority\" \"content-type\");created=1618884473;keyid=\"test-shared-secret\""
            )
            .as_bytes();
        let computed = hmac_sha256(&shared_key, b25_base_sink.as_slice());
        let mut b25_sig_hdr = [0u8; 128];
        let mut b25_sig_sink = SliceSink::new(&mut b25_sig_hdr);
        let b25_hdr_ok = encode_signature(b"sig-b25", &computed, &mut b25_sig_sink).is_ok() && b25_sig_sink.as_slice() == b"sig-b25=:pxcQw6G3AjtMBQjwo8XzkZf/bws5LelbaMk5rGIGtE8=:";
        let mut tampered = computed;
        tampered[0] ^= 0x80;
        key_ok
            && sig_dec_ok
            && b25_inp_ok
            && b25_base_ok
            && computed == exp_sig
            && b25_hdr_ok
            && verify_hmac_sha256(&shared_key, b25_base_sink.as_slice(), &computed)
            && !verify_hmac_sha256(&shared_key, b25_base_sink.as_slice(), &tampered)
            && !verify_hmac_sha256(&shared_key, b"tampered-base", &computed)
    };
    // RFC 9421 §2.1/§2.2 component parameters (;sf, ;key, ;bs, ;req, ;tr, @query-param;name) + negative validation.
    let comp_params_ok = {
        let param_comps = [
            ComponentId::field(b"example-dict").with_sf(true),
            ComponentId::field(b"example-dict").with_key(b"a"),
            ComponentId::field(b"example-header").with_bs(true),
            ComponentId::derived(DerivedComponent::Method).with_req(true),
            ComponentId::field(b"x-req-hdr").with_req(true),
            ComponentId::field(b"x-trailer").with_tr(true),
            ComponentId::query_param(b"pet"),
        ];
        let p_meta = SignatureParams::new().with_created(1_618_884_473);
        let mut p_inp_buf = [0u8; 512];
        let mut p_inp_sink = SliceSink::new(&mut p_inp_buf);
        let enc_ok = encode_signature_input(b"sig-p", &param_comps, &p_meta, &mut p_inp_sink).is_ok()
            && p_inp_sink.as_slice() == b"sig-p=(\"example-dict\";sf \"example-dict\";key=\"a\" \"example-header\";bs \"@method\";req \"x-req-hdr\";req \"x-trailer\";tr \"@query-param\";name=\"pet\");created=1618884473";
        let parse_rt_ok = SignatureInput::parse(p_inp_sink.as_slice()).ok().and_then(|si| si.get(b"sig-p")).is_some_and(|entry| {
            let parsed: Vec<_> = entry.components().filter_map(Result::ok).collect();
            let mut base_b = [0u8; 512];
            let mut base_s = SliceSink::new(&mut base_b);
            let base_res = entry.encode_signature_base(
                |c| match (c.name, c.sf, c.key, c.bs, c.req, c.tr, c.query_param_name) {
                    (b"example-dict", true, None, false, false, false, None) => Some(b"a=1, b=2".as_slice()),
                    (b"example-dict", false, Some(b"a"), false, false, false, None) => Some(b"1".as_slice()),
                    (b"example-header", false, None, true, false, false, None) => Some(b":dmFs:".as_slice()),
                    (b"@method", false, None, false, true, false, None) => Some(b"POST".as_slice()),
                    (b"x-req-hdr", false, None, false, true, false, None) => Some(b"rval".as_slice()),
                    (b"x-trailer", false, None, false, false, true, None) => Some(b"tval".as_slice()),
                    (b"@query-param", false, None, false, false, false, Some(b"pet")) => Some(b"dog".as_slice()),
                    _ => None,
                },
                &mut base_s,
            );
            parsed.as_slice() == param_comps.as_slice()
                && base_res.is_ok()
                && base_s.as_slice()
                    == concat!(
                        "\"example-dict\";sf: a=1, b=2\n",
                        "\"example-dict\";key=\"a\": 1\n",
                        "\"example-header\";bs: :dmFs:\n",
                        "\"@method\";req: POST\n",
                        "\"x-req-hdr\";req: rval\n",
                        "\"x-trailer\";tr: tval\n",
                        "\"@query-param\";name=\"pet\": dog\n",
                        "\"@signature-params\": (\"example-dict\";sf \"example-dict\";key=\"a\" \"example-header\";bs \"@method\";req \"x-req-hdr\";req \"x-trailer\";tr \"@query-param\";name=\"pet\");created=1618884473"
                    )
                    .as_bytes()
        });
        let neg_ok = ComponentId::derived(DerivedComponent::Method).with_sf(true).validate() == Err(HttpSigError::InvalidComponent)
            && ComponentId::derived(DerivedComponent::Method).with_key(b"k").validate() == Err(HttpSigError::InvalidComponent)
            && ComponentId::derived(DerivedComponent::Method).with_bs(true).validate() == Err(HttpSigError::InvalidComponent)
            && ComponentId::derived(DerivedComponent::Method).with_tr(true).validate() == Err(HttpSigError::InvalidComponent)
            && ComponentId::derived(DerivedComponent::Status).with_req(true).validate() == Err(HttpSigError::InvalidComponent)
            && ComponentId::field(b"x-a").with_bs(true).with_sf(true).validate() == Err(HttpSigError::InvalidComponent)
            && ComponentId::field(b"x-a").with_bs(true).with_key(b"k").validate() == Err(HttpSigError::InvalidComponent)
            && ComponentId::derived(DerivedComponent::QueryParam).validate() == Err(HttpSigError::InvalidComponent)
            && SignatureInput::parse(b"s=(\"@path\";name=\"x\")").is_err();
        enc_ok && parse_rt_ok && neg_ok
    };
    // RFC 9421 §5.1 Accept-Signature encode/parse/strict + algorithm negotiation.
    let accept_sig_ok = {
        let acc_comps = [ComponentId::derived(DerivedComponent::Method), ComponentId::derived(DerivedComponent::Authority), ComponentId::field(b"content-digest")];
        let acc_params = SignatureParams::new().with_alg(b"ed25519").with_keyid(b"k-ed");
        let mut acc_buf = [0u8; 256];
        let mut acc_sink = SliceSink::new(&mut acc_buf);
        let enc_rt = encode_accept_signature(b"sig-req", &acc_comps, &acc_params, &mut acc_sink).is_ok()
            && AcceptSignature::parse_strict(acc_sink.as_slice()).is_ok_and(|acc| {
                negotiate_accept_signature(&acc, &[SignatureAlgorithm::HmacSha256, SignatureAlgorithm::Ed25519])
                    .is_some_and(|e| e.label == b"sig-req" && e.params.alg == Some(b"ed25519".as_slice()) && e.params.keyid == Some(b"k-ed".as_slice()))
                    && negotiate_accept_signature(&acc, &[SignatureAlgorithm::RsaPssSha512]).is_none()
            });
        let multi_neg = AcceptSignature::parse_strict(b"s1=(\"@method\");alg=\"rsa-pss-sha512\", s2=(\"@method\" \"@path\");alg=\"hmac-sha256\", s3=(\"@method\");alg=\"ed25519\"").is_ok_and(|acc| {
            negotiate_accept_signature(&acc, &[SignatureAlgorithm::Ed25519, SignatureAlgorithm::HmacSha256]).is_some_and(|e| e.label == b"s2")
                && negotiate_accept_signature(&acc, &[SignatureAlgorithm::Ed25519]).is_some_and(|e| e.label == b"s3")
                && negotiate_accept_signature(&acc, &[SignatureAlgorithm::EcdsaP256Sha256]).is_none()
        });
        let omitted_alg = AcceptSignature::parse_strict(b"s0=(\"@method\");created").is_err()
            && AcceptSignature::parse_strict(b"s0=(\"@method\")").is_ok_and(|acc| negotiate_accept_signature(&acc, &[SignatureAlgorithm::Ed25519]).is_some_and(|e| e.label == b"s0"))
            && AcceptSignature::parse_strict(b"s0=(\"@method\");alg=\"md5\"") == Err(HttpSigError::InvalidParam);
        enc_rt && multi_neg && omitted_alg
    };
    r.check_all(
        s,
        &[
            ("rfc9421_signature_input_encode", inp_ok, "Signature-Input encode"),
            ("rfc9421_signature_input_parse", parsed_inp_ok, "Signature-Input parse"),
            ("rfc9421_signature_base_appendix_b", base_ok, "RFC 9421 Appendix B signature base"),
            ("rfc9421_signature_base_appendix_b21", b21_ok, "RFC 9421 Appendix B.2.1 minimal signature base"),
            ("rfc9421_multi_signature_input_params", multi_ok, "RFC 9421 multi-signature + expires/nonce/tag params"),
            ("rfc9421_signature_byte_seq_roundtrip", sig_rt_ok, "Signature byte-seq roundtrip"),
            ("rfc9421_appendix_b25_hmac_sha256_crypto", b25_crypto_ok, "RFC 9421 Appendix B.1.5/B.2.5 HMAC-SHA256 sign+verify"),
            ("rfc9421_appendix_b26_ed25519_crypto", b26_crypto_ok, "RFC 9421 Appendix B.1.4/B.2.6 Ed25519 key+sign+verify"),
            ("rfc9421_component_params_and_validation", comp_params_ok, "RFC 9421 ;sf/;key/;bs/;req/;tr/@query-param;name & negative checks"),
            ("rfc9421_accept_signature_negotiation", accept_sig_ok, "RFC 9421 §5.1 Accept-Signature encode/parse/negotiate"),
            ("rfc8032_wycheproof_ed25519_vectors", rfc8032_wycheproof_ok, "RFC 8032 §7.1 TV1-3 + Wycheproof non-canonical/small-order rejections"),
            ("rfc4231_hmac_sha256_sha512_vectors", rfc4231_hmac_ok, "RFC 4231 TC1/TC2/TC6 HMAC-SHA256/512 + strict alg"),
            ("rfc9421_duplicate_component_rejected", dup_rej, "duplicate component rejected"),
            ("rfc9421_missing_component_rejected", miss_rej, "missing component rejected"),
            ("rfc9421_invalid_syntax_rejected", parse_signature_input(b"sig1=not-a-list").any(|x| x.is_err()), "invalid Signature-Input"),
        ],
    );
}

fn run_rfc9530_digest_conformance(r: &mut ConformanceReport) {
    let s = "rfc9530_digest";
    let cd_raw = b"sha-256=:X48E9qOokqqrvdts8nOJRJN3OWDUoyWxBf7kbu9DBPE=:";
    let multi_raw = b"sha-512=:WZDPaVn/7XgHaAy8pmojAkGWoRx2UFChF41A2svX+TaPm+AbwAgBWnrIiYllu7BNNyealdVLvRwEmTHWXvJwew==:, sha-256=:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=:";
    let cd_ok = ContentDigest::parse(cd_raw).is_ok_and(|cd| {
        let mut b = [0u8; 128];
        let mut sink = SliceSink::new(&mut b);
        cd.get(b"sha-256") == Some(b"X48E9qOokqqrvdts8nOJRJN3OWDUoyWxBf7kbu9DBPE=".as_slice()) && cd.encode(&mut sink).is_ok() && sink.as_slice() == cd_raw
    });
    let rd_ok = ReprDigest::parse(multi_raw).is_ok_and(|rd| rd.iter().count() == 2 && rd.get(b"sha-256").is_some() && rd.get(b"sha-512").is_some());
    let want_ok = WantContentDigest::parse(b"sha-512=3, sha-256=10, md5=0").is_ok_and(|w| w.get(b"sha-512") == Some(3) && w.get(b"sha-256") == Some(10) && w.get(b"md5") == Some(0));
    let want_repr_ok = WantReprDigest::parse(b"sha-256=10").is_ok_and(|w| w.get(b"sha-256") == Some(10));
    let mut eb = [0u8; 128];
    let enc_ok = encode_digests(&[DigestEntry { algorithm: b"sha-256", value: b"X48E9qOokqqrvdts8nOJRJN3OWDUoyWxBf7kbu9DBPE=" }], &mut SliceSink::new(&mut eb)).is_ok()
        && encode_want_digests(&[DigestPreference { algorithm: b"sha-256", weight: 10 }, DigestPreference { algorithm: b"sha-512", weight: 3 }], &mut SliceSink::new(&mut eb)).is_ok();
    let hash_vectors_ok = {
        use marbhttp_header_secure::sig_crypto::{Sha256, Sha512};
        let mut exp_hw_256 = [0u8; 32];
        let mut exp_hw_512 = [0u8; 64];
        let mut exp_empty_256 = [0u8; 32];
        let mut exp_empty_512 = [0u8; 64];
        let hello = br#"{"hello": "world"}"#;
        base64::decode_standard_ct(b"X48E9qOokqqrvdts8nOJRJN3OWDUoyWxBf7kbu9DBPE=", &mut exp_hw_256) == Some((32, 0))
            && base64::decode_standard_ct(b"WZDPaVn/7XgHaAy8pmojAkGWoRx2UFChF41A2svX+TaPm+AbwAgBWnrIiYllu7BNNyealdVLvRwEmTHWXvJwew==", &mut exp_hw_512) == Some((64, 0))
            && base64::decode_standard_ct(b"47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=", &mut exp_empty_256) == Some((32, 0))
            && base64::decode_standard_ct(b"z4PhNX7vuL3xVChQ1m2AB9Yg5AULVxXcg/SpIdNs6c5H0NE8XYXysP+DGNKHfuwvY7kxvUdBeoGlODJ6+SfaPg==", &mut exp_empty_512) == Some((64, 0))
            && Sha256::digest(hello) == exp_hw_256
            && Sha512::digest(hello) == exp_hw_512
            && Sha256::digest(b"") == exp_empty_256
            && Sha512::digest(b"") == exp_empty_512
    };
    // Streaming body hashing (BodyDigestHasher, DigestReader, DigestWriter) + constant-time DigestVerifier/VerifyDigestBody.
    let streaming_hash_ok = {
        use marbhttp_body::digest::{BodyDigestHasher, DigestAlgorithms, DigestReader, DigestWriter, Sha256, Sha512};
        use marbhttp_body::{Body as _, BodyFrame, Full};
        use marbhttp_body_secure::digest::{DigestVerifier, DigestVerifyError, VerifyDigestBody, VerifyDigestBodyError};
        use std::io::{Cursor, Read as _, Write as _};
        let hello = br#"{"hello": "world"}"#;
        let mut h = BodyDigestHasher::new(DigestAlgorithms::both());
        for chunk in hello.chunks(5) {
            h.update(chunk);
        }
        let comp = h.finalize();
        let mut sfv_buf = [0u8; 256];
        let sfv_ok = comp.format_sfv(&mut sfv_buf).is_ok_and(|n| {
            ContentDigest::parse(&sfv_buf[..n]).is_ok_and(|cd| {
                cd.get(b"sha-256") == Some(b"X48E9qOokqqrvdts8nOJRJN3OWDUoyWxBf7kbu9DBPE=".as_slice())
                    && cd.get(b"sha-512") == Some(b"WZDPaVn/7XgHaAy8pmojAkGWoRx2UFChF41A2svX+TaPm+AbwAgBWnrIiYllu7BNNyealdVLvRwEmTHWXvJwew==".as_slice())
            })
        });
        let mut dr = DigestReader::new(Cursor::new(hello), DigestAlgorithms::both());
        let mut read_out = Vec::new();
        let mut tmp = [0u8; 4];
        while let Ok(n) = dr.read(&mut tmp) {
            if n == 0 {
                break;
            }
            read_out.extend_from_slice(&tmp[..n]);
        }
        let (_, dr_dig) = dr.finalize();
        let mut dw = DigestWriter::new(Vec::new(), DigestAlgorithms::both());
        let write_ok = hello.chunks(3).all(|c| dw.write_all(c).is_ok()) && dw.flush().is_ok();
        let (written, dw_dig) = dw.finalize();
        let verify_ok = ContentDigest::parse(cd_raw).is_ok_and(|cd| {
            let mut v = DigestVerifier::from_content_digest(&cd).unwrap();
            v.update(&hello[..7]);
            v.update(&hello[7..]);
            let v_ok = v.verify().is_ok();
            let mut vb = VerifyDigestBody::from_content_digest(Full::new(hello.as_slice()), &cd).unwrap();
            let vb_ok = matches!(vb.next_frame(), Ok(Some(BodyFrame::Data(d))) if d == hello) && matches!(vb.next_frame(), Ok(None));
            let mut vb_bad = VerifyDigestBody::from_content_digest(Full::new(b"tampered".as_slice()), &cd).unwrap();
            let _ = vb_bad.next_frame();
            let vb_rej = matches!(vb_bad.next_frame(), Err(VerifyDigestBodyError::Digest(DigestVerifyError::DigestMismatch)));
            v_ok && vb_ok && vb_rej
        });
        comp.sha256() == Some(&Sha256::digest(hello)) && comp.sha512() == Some(&Sha512::digest(hello)) && sfv_ok && read_out == hello && dr_dig == comp && write_ok && written == hello && dw_dig == comp && verify_ok
    };
    // Streaming trailer emission (Content-Digest & Repr-Digest via DigestBody + to_trailer_pair).
    let trailer_emit_ok = {
        use marbhttp_body::digest::{BodyDigestHasher, DigestAlgorithms, DigestBody, DigestHeaderKind};
        use marbhttp_body::{Body as _, BodyFrame, Full};
        use marbhttp_body_secure::digest::DigestVerifier;
        let hello = br#"{"hello": "world"}"#;
        let mut cd_body = DigestBody::content_digest(Full::new(hello.as_slice()), DigestAlgorithms::both());
        let cd_data_ok = matches!(cd_body.next_frame(), Ok(Some(BodyFrame::Data(d))) if d == hello);
        let cd_trl_ok = matches!(cd_body.next_frame(), Ok(Some(BodyFrame::Trailers(tr))) if tr.len() == 1 && tr[0].0 == b"Content-Digest" && ContentDigest::parse(&tr[0].1).is_ok_and(|cd| {
            let mut v = DigestVerifier::from_content_digest(&cd).unwrap();
            v.update(hello);
            cd.get(b"sha-256").is_some() && cd.get(b"sha-512").is_some() && v.verify().is_ok()
        })) && matches!(cd_body.next_frame(), Ok(None));
        let mut rd_body = DigestBody::sha256_repr_digest(Full::new(hello.as_slice()));
        let rd_data_ok = matches!(rd_body.next_frame(), Ok(Some(BodyFrame::Data(d))) if d == hello);
        let rd_trl_ok = matches!(rd_body.next_frame(), Ok(Some(BodyFrame::Trailers(tr))) if tr.len() == 1 && tr[0].0 == b"Repr-Digest" && ReprDigest::parse(&tr[0].1).is_ok_and(|rd| {
            let mut v = DigestVerifier::from_repr_digest(&rd).unwrap();
            v.update(hello);
            rd.get(b"sha-256") == Some(b"X48E9qOokqqrvdts8nOJRJN3OWDUoyWxBf7kbu9DBPE=".as_slice()) && v.verify().is_ok()
        })) && matches!(rd_body.next_frame(), Ok(None));
        let mut h = BodyDigestHasher::sha512();
        h.update(hello);
        let pair_ok = h.finalize().to_trailer_pair(DigestHeaderKind::ReprDigest).is_ok_and(|(k, v)| k == b"Repr-Digest" && ReprDigest::parse(&v).is_ok_and(|rd| rd.get(b"sha-512").is_some()));
        cd_data_ok && cd_trl_ok && rd_data_ok && rd_trl_ok && pair_ok
    };
    // Want-Content-Digest / Want-Repr-Digest negotiation + strict deprecated-algorithm rejection.
    let want_neg_ok = {
        use marbhttp_body::digest::{negotiate_want_content_digest, negotiate_want_content_digests, negotiate_want_repr_digest, negotiate_want_repr_digests, DigestAlgorithm, DigestAlgorithms};
        use marbhttp_header_secure::digest::DigestError;
        let wc_hi = WantContentDigest::parse(b"sha-256=3, sha-512=10").is_ok_and(|w| negotiate_want_content_digest(&w) == Some(DigestAlgorithm::Sha512) && negotiate_want_content_digests(&w) == DigestAlgorithms::both());
        let wc_tie = WantContentDigest::parse(b"sha-512=7, sha-256=7").is_ok_and(|w| negotiate_want_content_digest(&w) == Some(DigestAlgorithm::Sha256));
        let wc_zero =
            WantContentDigest::parse(b"sha-256=0, sha-512=5").is_ok_and(|w| negotiate_want_content_digest(&w) == Some(DigestAlgorithm::Sha512) && negotiate_want_content_digests(&w) == DigestAlgorithms::sha512());
        let wc_none = WantContentDigest::parse(b"sha-256=0, md5=10").is_ok_and(|w| negotiate_want_content_digest(&w).is_none() && negotiate_want_content_digests(&w).is_empty());
        let wr_ok = WantReprDigest::parse(b"sha-512=9, sha-256=4").is_ok_and(|w| negotiate_want_repr_digest(&w) == Some(DigestAlgorithm::Sha512) && negotiate_want_repr_digests(&w) == DigestAlgorithms::both());
        let strict_ok = WantContentDigest::parse_strict(b"sha-256=10, md5=0").is_ok()
            && WantContentDigest::parse_strict(b"sha-256=10, md5=1") == Err(DigestError::DeprecatedAlgorithm)
            && WantReprDigest::parse_strict(b"sha=5") == Err(DigestError::DeprecatedAlgorithm);
        wc_hi && wc_tie && wc_zero && wc_none && wr_ok && strict_ok
    };
    r.check_all(
        s,
        &[
            ("rfc9530_content_digest_roundtrip", cd_ok, "Content-Digest RT"),
            ("rfc9530_repr_digest_multi_alg", rd_ok, "Repr-Digest multi"),
            ("rfc9530_want_content_digest_weights", want_ok, "Want-Content-Digest"),
            ("rfc9530_want_repr_digest", want_repr_ok, "Want-Repr-Digest"),
            ("rfc9530_encode_helpers", enc_ok, "Digest encode helpers"),
            ("rfc9530_sha256_sha512_official_vectors", hash_vectors_ok, "RFC 9530 SHA-256/SHA-512 hash computation for official example payloads"),
            ("rfc9530_streaming_body_hashing_and_verify", streaming_hash_ok, "RFC 9530 streaming BodyDigestHasher/DigestReader/DigestWriter & DigestVerifier"),
            ("rfc9530_digest_body_trailer_emission", trailer_emit_ok, "RFC 9530 DigestBody Content-Digest/Repr-Digest trailer emission"),
            ("rfc9530_want_digest_negotiation", want_neg_ok, "RFC 9530 Want-Content-Digest/Want-Repr-Digest negotiation & strict deprecated reject"),
            ("rfc9530_reject_weight_gt_10", WantContentDigest::parse(b"sha-256=11").is_err(), "weight > 10 rejected"),
            ("rfc9530_reject_non_bytes_digest", ContentDigest::parse(b"sha-256=\"not-bytes\"").is_err(), "non-bytes digest rejected"),
            ("rfc9530_reject_empty_digest", ContentDigest::parse(b"").is_err(), "empty Content-Digest rejected"),
        ],
    );
}

fn run_modern_rfc_conformance_suites(r: &mut ConformanceReport) {
    // 1. RFC 9440 Client-Cert & Client-Cert-Chain
    let der1 = b"\x30\x82\x01\x0a\x02\x82\x01\x01\x00\xab\xcd\xef";
    let der2 = b"\x30\x06\x02\x01\x01\x02\x01\x02";
    let mut cc_buf = [0u8; 256];
    let mut cc_sink = SliceSink::new(&mut cc_buf);
    let cc_rt = encode_client_cert(der1, &mut cc_sink).is_ok() && ClientCert::parse(cc_sink.as_slice()).is_ok_and(|c| c.decode_der().is_ok_and(|d| d == der1));
    let mut ch_buf = [0u8; 256];
    let mut ch_sink = SliceSink::new(&mut ch_buf);
    let chain_rt = encode_client_cert_chain(&[der1.as_slice(), der2.as_slice()], &mut ch_sink).is_ok() && ClientCertChain::parse(ch_sink.as_slice()).is_ok_and(|ch| ch.iter().count() == 2);
    r.check_all(
        "rfc9440_client_cert",
        &[
            ("rfc9440_client_cert_roundtrip", cc_rt, "Client-Cert DER roundtrip"),
            ("rfc9440_client_cert_chain_roundtrip", chain_rt, "Client-Cert-Chain roundtrip"),
            ("rfc9440_reject_non_byte_seq", ClientCert::parse(b"\"not-bytes\"").is_err(), "non-byte-seq rejected"),
        ],
    );

    // 2. RFC 9842 Compression Dictionary Transport (headers + dcb/dcz wire framing + transcoding rules)
    let dict_hash = [0x5au8; 32];
    let mut ad_buf = [0u8; 128];
    let mut ad_sink = SliceSink::new(&mut ad_buf);
    let ad_ok = AvailableDictionary::encode_hash(&dict_hash, &mut ad_sink).is_ok() && AvailableDictionary::parse(ad_sink.as_slice()).is_ok_and(|ad| ad.decode_hash() == Ok(dict_hash));
    let uad_ok = UseAsDictionary::parse(b"match=\"/app/*.js\", match-dest=(\"script\"), id=\"v1\", type=raw").is_ok_and(|u| {
        let pol = DictionaryMatchPolicy::default();
        pol.is_supported_type(&u)
            && pol.matches_request(&u, b"https://example.com/dict", b"https://example.com/app/main.js", Some(b"script"))
            && !pol.matches_request(&u, b"https://example.com/dict", b"https://example.com/app/main.css", Some(b"style"))
    });
    let did_ok = DictionaryId::parse(b"\"dict-v1\"").is_ok();
    let (dcb_rt_ok, dcz_rt_ok, dict_neg_framing_ok, dict_transcode_ok) = {
        use marbhttp_body::codec::{
            parse_dcb_header, parse_dcz_header, BoundedDecoder, BrotliSharedDictionary, CodecError, DcbDecoder, DcbEncoder, DczDecoder, DczEncoder, DecompressionGuardConfig, DCB_MAGIC, DCZ_MAGIC,
        };
        use marbhttp_body::{negotiate_transcoding_request, ContentTranscoder, TranscodeGuardReason, TranscodePolicy, TranscodeRequest};
        use marbhttp_body_secure::SecureTranscodeConfig;
        use marbhttp_header_secure::sig_crypto::Sha256;

        fn drive_stream_codec<C: marbhttp_body::codec::StreamCodec>(mut codec: C, input: &[u8], in_step: usize, out_step: usize) -> Result<Vec<u8>, CodecError> {
            let mut out = Vec::new();
            let mut pos = 0usize;
            let mut chunk_buf = vec![0u8; out_step.max(1)];
            loop {
                let end = pos.saturating_add(in_step.max(1)).min(input.len());
                let is_eof = end == input.len();
                let p = codec.process(&input[pos..end], &mut chunk_buf, is_eof)?;
                pos += p.consumed;
                out.extend_from_slice(&chunk_buf[..p.produced]);
                if p.finished {
                    return Ok(out);
                }
                if p.consumed == 0 && p.produced == 0 {
                    return Err(CodecError::UnexpectedEof);
                }
            }
        }

        let dict_bytes = b"shared HTTP API response prefix: {\"status\":\"ok\",\"service\":\"marbhttp\",\"items\":[{\"id\":1,\"name\":\"alpha\"}]}";
        let dict_sha = Sha256::digest(dict_bytes);
        let payload = b"shared HTTP API response prefix: {\"status\":\"ok\",\"service\":\"marbhttp\",\"items\":[{\"id\":2,\"name\":\"beta\"},{\"id\":3,\"name\":\"gamma\"}]}";
        let br_dict = BrotliSharedDictionary::new(dict_bytes).expect("valid brotli shared dictionary");

        let dcb_wire = drive_stream_codec(DcbEncoder::new(br_dict.clone()), payload, 19, 17).unwrap_or_default();
        let dcb_rt = dcb_wire.len() > 36
            && dcb_wire[..4] == DCB_MAGIC
            && dcb_wire[4..36] == dict_sha
            && parse_dcb_header(&dcb_wire) == Some(dict_sha)
            && drive_stream_codec(DcbDecoder::new(br_dict.clone()), &dcb_wire, dcb_wire.len(), 512).as_deref() == Ok(payload.as_slice())
            && drive_stream_codec(DcbDecoder::new(br_dict.clone()), &dcb_wire, 7, 13).as_deref() == Ok(payload.as_slice());

        let dcz_wire = DczEncoder::new(dict_bytes).and_then(|enc| drive_stream_codec(enc, payload, 19, 17)).unwrap_or_default();
        let dcz_rt = dcz_wire.len() > 40
            && dcz_wire[..8] == DCZ_MAGIC
            && dcz_wire[8..40] == dict_sha
            && parse_dcz_header(&dcz_wire) == Some(dict_sha)
            && DczDecoder::new(dict_bytes).and_then(|dec| drive_stream_codec(dec, &dcz_wire, dcz_wire.len(), 512)).as_deref() == Ok(payload.as_slice())
            && DczDecoder::new(dict_bytes).and_then(|dec| drive_stream_codec(dec, &dcz_wire, 7, 13)).as_deref() == Ok(payload.as_slice());

        // Negative framing checks: wrong magic, wrong SHA-256 hash, truncated header/payload, oversized expansion.
        let mut dcb_bad_magic = dcb_wire.clone();
        if !dcb_bad_magic.is_empty() {
            dcb_bad_magic[0] ^= 0x01;
        }
        let mut dcb_bad_hash = dcb_wire.clone();
        if dcb_bad_hash.len() > 10 {
            dcb_bad_hash[10] ^= 0x80;
        }
        let mut dcz_bad_magic = dcz_wire.clone();
        if !dcz_bad_magic.is_empty() {
            dcz_bad_magic[0] ^= 0x01;
        }
        let mut dcz_bad_hash = dcz_wire.clone();
        if dcz_bad_hash.len() > 16 {
            dcz_bad_hash[16] ^= 0x80;
        }
        let tight_guard = DecompressionGuardConfig::new().with_max_output_bytes(32).with_max_expansion_ratio(2).with_ratio_grace_bytes(0);
        let neg_ok = parse_dcb_header(&dcb_bad_magic).is_none()
            && parse_dcz_header(&dcz_bad_magic).is_none()
            && parse_dcb_header(&dcb_wire[..20.min(dcb_wire.len())]).is_none()
            && parse_dcz_header(&dcz_wire[..24.min(dcz_wire.len())]).is_none()
            && drive_stream_codec(DcbDecoder::new(br_dict.clone()), &dcb_bad_magic, 64, 128) == Err(CodecError::InvalidData)
            && drive_stream_codec(DcbDecoder::new(br_dict.clone()), &dcb_bad_hash, 64, 128) == Err(CodecError::InvalidData)
            && drive_stream_codec(DcbDecoder::new(br_dict.clone()), &dcb_wire[..20.min(dcb_wire.len())], 64, 128) == Err(CodecError::UnexpectedEof)
            && drive_stream_codec(DcbDecoder::new(br_dict.clone()), &dcb_wire[..dcb_wire.len().saturating_sub(2)], 64, 128).is_err()
            && drive_stream_codec(BoundedDecoder::new(DcbDecoder::new(br_dict.clone()), tight_guard), &dcb_wire, 64, 128) == Err(CodecError::DecompressedTooLarge)
            && DczDecoder::new(dict_bytes).and_then(|d| drive_stream_codec(d, &dcz_bad_magic, 64, 128)) == Err(CodecError::InvalidData)
            && DczDecoder::new(dict_bytes).and_then(|d| drive_stream_codec(d, &dcz_bad_hash, 64, 128)) == Err(CodecError::InvalidData)
            && DczDecoder::new(dict_bytes).and_then(|d| drive_stream_codec(d, &dcz_wire[..24.min(dcz_wire.len())], 64, 128)) == Err(CodecError::UnexpectedEof)
            && DczDecoder::new(dict_bytes).and_then(|d| drive_stream_codec(d, &dcz_wire[..dcz_wire.len().saturating_sub(2)], 64, 128)).is_err()
            && DczDecoder::new(dict_bytes).and_then(|d| drive_stream_codec(BoundedDecoder::new(d, tight_guard), &dcz_wire, 64, 128)) == Err(CodecError::DecompressedTooLarge);

        // Dictionary transcoding rules: default pass-through guard vs opt-in dcb/dcz decode/encode planning & SecureTranscodeConfig.
        use marbhttp_body::{codec::ContentEncoding, HeaderUpdates, TranscodeAction, TranscodePlan};
        let mut avail_buf = [0u8; 64];
        let mut avail_sink = SliceSink::new(&mut avail_buf);
        let avail_enc_ok = AvailableDictionary::encode_hash(&dict_sha, &mut avail_sink).is_ok();
        let default_pol = TranscodePolicy::new().with_min_compress_bytes(0);
        let optin_pol = default_pol.with_allow_dictionary_transcode(true);
        let req_dcb_in = TranscodeRequest::new().with_content_encoding(b"dcb").with_accept_encoding(b"identity").with_content_type(b"application/json").with_available_dictionary(avail_sink.as_slice());
        let req_dcz_in = TranscodeRequest::new().with_content_encoding(b"dcz").with_accept_encoding(b"identity").with_content_type(b"application/json").with_available_dictionary(avail_sink.as_slice());
        let default_guarded = negotiate_transcoding_request(&req_dcb_in, &default_pol).is_ok_and(|d| d.plan.is_pass_through() && d.guard_reason == Some(TranscodeGuardReason::CompressionDictionaryTransport))
            && negotiate_transcoding_request(&req_dcz_in, &default_pol).is_ok_and(|d| d.plan.is_pass_through() && d.guard_reason == Some(TranscodeGuardReason::CompressionDictionaryTransport));
        let sec_cfg = SecureTranscodeConfig::new().with_policy(optin_pol);
        let optin_dcb_ok = negotiate_transcoding_request(&req_dcb_in, &optin_pol).is_ok_and(|dec| {
            let plan = &dec.plan;
            let dec_ok = dec.add_vary_available_dictionary
                && plan.action == TranscodeAction::Decode(ContentEncoding::Br)
                && matches!(SecureTranscodeConfig::new().transcoder_for_plan_with_dcb(plan, br_dict.clone(), CompressionLevel::Default), Err(CodecError::UnsupportedEncoding))
                && sec_cfg.transcoder_for_plan_with_dcb(plan, br_dict.clone(), CompressionLevel::Default).and_then(|tc| drive_stream_codec(tc, &dcb_wire, 64, 256)).as_deref() == Ok(payload.as_slice());
            let enc_plan = TranscodePlan {
                origin: ContentEncoding::Identity,
                target: ContentEncoding::Br,
                action: TranscodeAction::Encode(ContentEncoding::Br),
                headers: HeaderUpdates { content_encoding: Some("dcb"), add_vary_accept_encoding: true, remove_content_length: true, weaken_etag: true },
            };
            let raw_rej = ContentTranscoder::from_plan_with_guard(&enc_plan, CompressionLevel::Default, DecompressionGuardConfig::new()).is_err();
            let enc_ok = sec_cfg
                .transcoder_for_plan_with_dcb(&enc_plan, br_dict.clone(), CompressionLevel::Default)
                .and_then(|tc| drive_stream_codec(tc, payload, 64, 256))
                .and_then(|w| drive_stream_codec(DcbDecoder::new(br_dict.clone()), &w, 64, 256))
                .as_deref()
                == Ok(payload.as_slice());
            dec_ok && raw_rej && enc_ok
        });
        let optin_dcz_ok = negotiate_transcoding_request(&req_dcz_in, &optin_pol).is_ok_and(|dec| {
            let plan = &dec.plan;
            let dec_ok = dec.add_vary_available_dictionary
                && plan.action == TranscodeAction::Decode(ContentEncoding::Zstd)
                && matches!(SecureTranscodeConfig::new().transcoder_for_plan_with_dcz(plan, dict_bytes, CompressionLevel::Default), Err(CodecError::UnsupportedEncoding))
                && sec_cfg.transcoder_for_plan_with_dcz(plan, dict_bytes, CompressionLevel::Default).and_then(|tc| drive_stream_codec(tc, &dcz_wire, 64, 256)).as_deref() == Ok(payload.as_slice());
            let enc_plan = TranscodePlan {
                origin: ContentEncoding::Identity,
                target: ContentEncoding::Zstd,
                action: TranscodeAction::Encode(ContentEncoding::Zstd),
                headers: HeaderUpdates { content_encoding: Some("dcz"), add_vary_accept_encoding: true, remove_content_length: true, weaken_etag: true },
            };
            let raw_rej = ContentTranscoder::from_plan_with_guard(&enc_plan, CompressionLevel::Default, DecompressionGuardConfig::new()).is_err();
            let enc_ok = sec_cfg
                .transcoder_for_plan_with_dcz(&enc_plan, dict_bytes, CompressionLevel::Default)
                .and_then(|tc| drive_stream_codec(tc, payload, 64, 256))
                .and_then(|w| DczDecoder::new(dict_bytes).and_then(|d| drive_stream_codec(d, &w, 64, 256)))
                .as_deref()
                == Ok(payload.as_slice());
            dec_ok && raw_rej && enc_ok
        });
        (dcb_rt, dcz_rt, neg_ok, avail_enc_ok && default_guarded && optin_dcb_ok && optin_dcz_ok)
    };
    r.check_all(
        "rfc9842_compression_dict",
        &[
            ("rfc9842_available_dictionary_hash_rt", ad_ok, "Available-Dictionary SHA-256 roundtrip"),
            ("rfc9842_use_as_dictionary_match_policy", uad_ok, "Use-As-Dictionary match & dest policy"),
            ("rfc9842_dictionary_id_parse", did_ok, "Dictionary-ID parse"),
            ("rfc9842_reject_short_hash", AvailableDictionary::parse(b":AAAA:").and_then(|a| a.decode_hash()).is_err(), "short Available-Dictionary rejected"),
            ("rfc9842_dcb_wire_roundtrip", dcb_rt_ok, "RFC 9842 §4 dcb magic+SHA-256+Brotli one-shot & streaming roundtrip"),
            ("rfc9842_dcz_wire_roundtrip", dcz_rt_ok, "RFC 9842 §5 dcz magic+SHA-256+Zstd one-shot & streaming roundtrip"),
            ("rfc9842_dcb_dcz_negative_framing", dict_neg_framing_ok, "RFC 9842 dcb/dcz wrong magic, wrong hash, truncated frame & expansion guard"),
            ("rfc9842_dictionary_transcoding_rules", dict_transcode_ok, "RFC 9842 dictionary transcoding pass-through guard, Vary & SecureTranscodeConfig"),
        ],
    );

    // 3. RFC 8470 Early-Data
    let mut ed_buf = [0u8; 64];
    let mut ed_sink = SliceSink::new(&mut ed_buf);
    let ed_rt = EarlyData::parse(b"1").is_ok_and(|ed| ed.encode(&mut ed_sink).is_ok() && ed_sink.as_slice() == b"1");
    let ed_pol = EarlyDataPolicy::default();
    let ed_safe = ed_pol.evaluate(&EarlyDataRequest::new(b"GET", b"/items").with_has_early_data_header(true)) == EarlyDataDecision::Allow;
    let ed_unsafe = matches!(ed_pol.evaluate(&EarlyDataRequest::new(b"POST", b"/orders").with_has_early_data_header(true)), EarlyDataDecision::RejectTooEarly(_));
    let mut te_buf = [0u8; 128];
    let mut te_sink = SliceSink::new(&mut te_buf);
    let te_425 = encode_too_early_http1(&mut te_sink).is_ok() && te_sink.as_slice().starts_with(b"HTTP/1.1 425 ");
    r.check_all(
        "rfc8470_early_data",
        &[
            ("rfc8470_early_data_parse_encode", ed_rt && has_early_data_header([(b"Early-Data".as_slice(), b"1".as_slice())]), "Early-Data: 1 parse/encode"),
            ("rfc8470_safe_vs_unsafe_replay_policy", ed_safe && ed_unsafe, "safe GET allowed, unsafe POST 425 rejected"),
            ("rfc8470_425_too_early_http1", te_425, "425 Too Early HTTP/1.1 response"),
            ("rfc8470_reject_invalid_early_data", EarlyData::parse(b"2").is_err(), "Early-Data: 2 rejected"),
        ],
    );

    // 4. RFC 7838 Alt-Svc & RFC 8336 ORIGIN
    let mut as_buf = [0u8; 128];
    let mut as_sink = SliceSink::new(&mut as_buf);
    let altsvc_ok = AltSvc::parse(b"h3=\":443\"; ma=2592000; persist=1").is_ok_and(|a| {
        let entries: Vec<AltSvcEntry<'_>> = a.iter().collect();
        entries.len() == 1 && encode_altsvc_entries(&entries, &mut as_sink).is_ok()
    }) && AltSvc::parse(b"clear").is_ok();
    let mut orig_h2 = Vec::new();
    let h2_orig_ok = encode_frame(&Frame::Origin { payload: b"\x00\x13https://example.com" }, &mut orig_h2).is_ok()
        && matches!(parse_frame(&orig_h2, MIN_MAX_FRAME_SIZE), Ok((Frame::Origin { payload }, _)) if payload == b"\x00\x13https://example.com");
    r.check_all(
        "rfc7838_altsvc_rfc8336_origin",
        &[
            ("rfc7838_altsvc_parse_encode_clear", altsvc_ok, "Alt-Svc parse/encode/clear"),
            ("rfc8336_h2_origin_frame_rt", h2_orig_ok, "RFC 8336 H2 ORIGIN frame roundtrip"),
            ("rfc7838_reject_malformed_altsvc", AltSvc::parse(b"h3=\"unterminated").is_err(), "malformed Alt-Svc rejected"),
        ],
    );

    // 5. RFC 8288 Link & RFC 7239 Forwarded
    let mut lnk_buf = [0u8; 128];
    let mut lnk_sink = SliceSink::new(&mut lnk_buf);
    let link_ok = parse_link(b"</style.css>; rel=\"preload\"; as=style").is_ok_and(|l| l.iter().count() == 1) && encode_link_value(b"/next", &[(b"rel", b"next")], &mut lnk_sink).is_ok();
    let cidr_ok = IpCidr::parse(b"10.0.0.0/8").is_ok_and(|c| {
        let hdrs = [b"for=198.51.100.17;proto=https, for=10.1.2.3".as_slice()];
        resolve_forwarded_client_cidrs(hdrs, &[c]).is_ok_and(|n| n.is_some())
    }) && ForwardedElement::parse(b"for=192.0.2.60;proto=http;by=203.0.113.43").is_ok();
    r.check_all(
        "rfc8288_link_rfc7239_forwarded",
        &[
            ("rfc8288_link_parse_encode", link_ok, "RFC 8288 Link parse/encode"),
            ("rfc7239_forwarded_parse_and_cidr_resolve", cidr_ok, "RFC 7239 Forwarded parse & CIDR trust"),
            ("rfc8288_reject_unclosed_link", parse_link(b"</missing-gt").is_err(), "unclosed Link target rejected"),
        ],
    );

    // 6. RFC 9484 MASQUE CONNECT-IP, RFC 9298 CONNECT-UDP, RFC 9209 Proxy-Status
    let mut dgram_buf = [0u8; 128];
    let mut dgram_sink = SliceSink::new(&mut dgram_buf);
    let masque_dgram_ok = masque::encode_h3_masque_datagram(4, 0, b"ip-pkt", &mut dgram_sink).is_ok() && masque::decode_h3_masque_datagram(dgram_sink.as_slice()) == Ok((4, 0, b"ip-pkt".as_slice()));
    let mut cap_buf = [0u8; 128];
    let mut cap_sink = SliceSink::new(&mut cap_buf);
    let addr_assign = [masque::AssignedAddress { request_id: 1, addr: std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 1)), prefix_len: 32 }];
    let masque_cap_ok = masque::encode_address_assign(&addr_assign, &mut cap_sink).is_ok() && decode_capsule(cap_sink.as_slice(), 4096).is_ok_and(|(cap, _)| masque::decode_ip_capsule(cap).is_ok());
    let ps_ok = masque::parse_proxy_status(b"ExampleProxy; error=dns_timeout; next-hop=\"198.51.100.1\"").is_ok_and(|e| e.len() == 1);
    let icmp_fail_closed = masque::parse_icmp_error_packet(&[0x60, 0x00, 0x00]).is_err();
    r.check_all(
        "rfc9484_masque_connect_ip",
        &[
            ("rfc9298_masque_h3_datagram_rt", masque_dgram_ok, "MASQUE H3 datagram context roundtrip"),
            ("rfc9484_connect_ip_address_assign_rt", masque_cap_ok, "RFC 9484 ADDRESS_ASSIGN capsule roundtrip"),
            ("rfc9209_proxy_status_parse", ps_ok, "RFC 9209 Proxy-Status parse"),
            ("rfc9484_icmp_truncated_fail_closed", icmp_fail_closed, "truncated ICMP packet fail-closed"),
        ],
    );

    // 7. W3C Trace Context, Baggage, Server-Timing, CSP3, Referrer-Policy, Browser-Sec
    let tp_ok = Traceparent::parse(b"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01").is_ok()
        && Traceparent::parse(b"00-00000000000000000000000000000000-00f067aa0ba902b7-01").is_err()
        && Tracestate::parse(b"rojo=00f067aa0ba902b7,congo=t61rcWkgMzE").is_ok();
    let bag_ok = Baggage::parse(b"userId=alice,serverNode=DF%2028;prop=1").is_ok() && find_baggage(b"userId=alice,serverNode=DF%2028", b"userId").is_ok_and(|m: Option<BaggageMember<'_>>| m.is_some());
    let st_ok = ServerTiming::parse(b"miss, db;dur=53.2, app;dur=47.2;desc=\"App\"").is_ok();
    let csp_ref_ok = ContentSecurityPolicy::parse(b"default-src 'self'; script-src 'nonce-abc123' https://cdn.example").is_ok()
        && ReferrerPolicy::parse(b"strict-origin-when-cross-origin").is_ok()
        && CrossOriginOpenerPolicy::parse(b"same-origin").is_ok()
        && XContentTypeOptions::parse(b"nosniff").is_ok()
        && XFrameOptions::parse(b"DENY").is_ok()
        && matches!(FetchMetadataDecision::Allow, FetchMetadataDecision::Allow);
    r.check_all(
        "w3c_observability_browser_sec",
        &[
            ("w3c_trace_context_parse_and_zero_id_reject", tp_ok, "W3C traceparent/tracestate"),
            ("w3c_baggage_parse_and_find", bag_ok, "W3C Baggage parse & lookup"),
            ("w3c_server_timing_parse", st_ok, "W3C Server-Timing parse"),
            ("w3c_csp_referrer_browser_sec", csp_ref_ok, "W3C CSP3 + Referrer-Policy + Browser-Sec"),
        ],
    );

    // 8. RFC 9458 Oblivious HTTP (OHTTP) Appendix A vectors
    let kc_bytes = decode_hex("01002031e1f05a740102115220e9af918f738674aec95f54db6e04eb705aae8e79815500080001000100010003").unwrap();
    let mut kc_out = [0u8; 128];
    let mut kc_sink = SliceSink::new(&mut kc_out);
    let ohttp_kc_ok = ohttp::parse_key_config(&kc_bytes).is_ok_and(|(cfg, n)| {
        n == kc_bytes.len() && cfg.key_id == 1 && cfg.kem_id == 0x0020 && cfg.suites().count() == 2 && ohttp::encode_key_config(&cfg, &mut kc_sink).is_ok() && kc_sink.as_slice() == kc_bytes.as_slice()
    });
    let req_bytes = decode_hex("010020000100014b28f881333e7c164ffc499ad9796f877f4e1051ee6d31bad19dec96c208b4726374e469135906992e1268c594d2a10c695d858c40a026e7965e7d86b83dd440b2c0185204b4d63525").unwrap();
    let mut req_out = [0u8; 256];
    let mut req_sink = SliceSink::new(&mut req_out);
    let ohttp_req_ok = ohttp::parse_encapsulated_request(&req_bytes).is_ok_and(|er| {
        er.key_id == 1
            && er.kem_id == 0x0020
            && er.kdf_id == 0x0001
            && er.aead_id == 0x0001
            && er.enc.len() == 32
            && ohttp::encode_encapsulated_request(&er, &mut req_sink).is_ok()
            && req_sink.as_slice() == req_bytes.as_slice()
    });
    let mut info_out = [0u8; 64];
    let mut info_sink = SliceSink::new(&mut info_out);
    let ohttp_info_ok = ohttp::encode_request_info(1, 0x0020, 0x0001, 0x0001, &mut info_sink).is_ok()
        && info_sink.as_slice().starts_with(ohttp::OHTTP_REQUEST_INFO_LABEL)
        && ohttp::parse_encapsulated_request(&req_bytes[..10]).is_err()
        && ohttp::parse_key_config(&kc_bytes[..5]).is_err();
    r.check_all(
        "rfc9458_ohttp",
        &[
            ("rfc9458_appendix_a_key_config_rt", ohttp_kc_ok, "RFC 9458 Appendix A key config parse/encode"),
            ("rfc9458_appendix_a_encapsulated_req_rt", ohttp_req_ok, "RFC 9458 Appendix A encapsulated request parse/encode"),
            ("rfc9458_hpke_info_and_truncated_reject", ohttp_info_ok, "RFC 9458 HPKE info and truncated reject"),
        ],
    );

    // 9. RFC 9368 QUIC Compatible Version Negotiation (v1 <-> v2)
    let mut vi_buf = [0u8; 64];
    let mut vi_sink = SliceSink::new(&mut vi_buf);
    let cvn_rt_ok = quic::TP_VERSION_INFORMATION == 0x11
        && quic::is_compatible_quic_version(0x0000_0001, 0x6b33_43cf)
        && quic::encode_version_information(0x0000_0001, &[0x6b33_43cf, 0x0000_0001], &mut vi_sink).is_ok()
        && quic::decode_version_information(vi_sink.as_slice())
            .is_ok_and(|vi| vi.chosen_version == 0x0000_0001 && vi.other_version_count() == 2 && quic::select_compatible_version(0x0000_0001, &vi, &[0x6b33_43cf, 0x0000_0001]) == Ok(0x6b33_43cf));
    let mut srv_vi_buf = [0u8; 64];
    let mut srv_vi_sink = SliceSink::new(&mut srv_vi_buf);
    let cvn_downgrade_ok = quic::encode_version_information(0x6b33_43cf, &[0x6b33_43cf, 0x0000_0001], &mut srv_vi_sink).is_ok()
        && quic::decode_version_information(srv_vi_sink.as_slice()).is_ok_and(|svi| {
            quic::validate_server_version_information(0x6b33_43cf, &[0x6b33_43cf, 0x0000_0001], &svi).is_ok() && quic::validate_server_version_information(0x0000_0001, &[0x6b33_43cf, 0x0000_0001], &svi).is_err()
        });
    let mut vn_buf = [0u8; 64];
    let mut vn_sink = SliceSink::new(&mut vn_buf);
    let cvn_pkt_ok = quic::encode_version_negotiation_packet(b"\x01\x02\x03\x04", b"\x05\x06\x07\x08", &[0x0000_0001, 0x6b33_43cf], &mut vn_sink).is_ok()
        && vn_sink.as_slice().len() >= 18
        && quic::decode_version_information(&[0x00, 0x00, 0x00]).is_err();
    r.check_all(
        "rfc9368_quic_cvn",
        &[
            ("rfc9368_version_info_and_v1_v2_upgrade", cvn_rt_ok, "RFC 9368 version_information roundtrip & v1->v2 upgrade"),
            ("rfc9368_downgrade_protection", cvn_downgrade_ok, "RFC 9368 §6.2 server version downgrade protection"),
            ("rfc9368_vn_packet_and_truncated_reject", cvn_pkt_ok, "RFC 9368 §4 VN packet encode & truncated reject"),
        ],
    );

    // 10. Wave 124-G6 Holdouts: RFC 9458 OHTTP, RFC 9368 QUIC CVN, RFC 9297/9484 MASQUE, RFC 9209 Proxy-Status, RFC 9651 SFV & Browser Security Headers
    // 10a. RFC 9458 OHTTP holdouts (multi-key configs, encapsulated response roundtrip, invalid KEM/truncated reject).
    let ohttp_resp_rt = {
        let er = ohttp::OhttpEncapsulatedResponse { response_nonce: &[0x7au8; 16], ciphertext: &[0x9bu8; 24] };
        let mut rbuf = [0u8; 64];
        let mut rsink = SliceSink::new(&mut rbuf);
        ohttp::encode_encapsulated_response(&er, ohttp::HpkeAeadId::Aes128Gcm, &mut rsink).is_ok()
            && ohttp::parse_encapsulated_response(rsink.as_slice(), ohttp::HpkeAeadId::Aes128Gcm).is_ok_and(|p| p.response_nonce == er.response_nonce && p.ciphertext == er.ciphertext)
    };
    let ohttp_multi_kc = {
        let pk1 = [0x11u8; 32];
        let pk2 = [0x22u8; 32];
        let suites = [0x00u8, 0x01, 0x00, 0x01];
        let cfgs = [
            ohttp::OhttpKeyConfig { key_id: 1, kem_id: ohttp::HpkeKemId::DhkemX25519HkdfSha256 as u16, public_key: &pk1, symmetric_algorithms: &suites },
            ohttp::OhttpKeyConfig { key_id: 2, kem_id: ohttp::HpkeKemId::DhkemX25519HkdfSha256 as u16, public_key: &pk2, symmetric_algorithms: &suites },
        ];
        let mut mbuf = [0u8; 256];
        let mut msink = SliceSink::new(&mut mbuf);
        ohttp::encode_key_configs(&cfgs, &mut msink).is_ok() && ohttp::parse_key_configs(msink.as_slice()).filter_map(Result::ok).count() == 2
    };
    let ohttp_resp_trunc_reject = ohttp::parse_encapsulated_response(&[0x01u8; 8], ohttp::HpkeAeadId::Aes128Gcm).is_err();
    let ohttp_bad_kem_reject = ohttp::parse_key_config(&[0x01, 0x99, 0x99, 0x00, 0x04, 0x00, 0x01, 0x00, 0x01]).is_err();
    let ohttp_empty_suites_reject = {
        let mut bad = Vec::from([0x01u8, 0x00, 0x20]);
        bad.extend_from_slice(&[0x33u8; 32]);
        bad.extend_from_slice(&[0x00, 0x00]); // zero symmetric algorithms length
        ohttp::parse_key_config(&bad).is_err()
    };
    r.check_all(
        "rfc9458_ohttp",
        &[
            ("rfc9458_encapsulated_response_rt", ohttp_resp_rt, "RFC 9458 encapsulated response parse/encode roundtrip"),
            ("rfc9458_multi_key_configs_rt", ohttp_multi_kc, "RFC 9458 multi-entry key configs roundtrip"),
            ("rfc9458_reject_truncated_response", ohttp_resp_trunc_reject, "RFC 9458 truncated encapsulated response rejected"),
            ("rfc9458_reject_unknown_kem", ohttp_bad_kem_reject, "RFC 9458 unknown KEM ID rejected"),
            ("rfc9458_reject_empty_suites", ohttp_empty_suites_reject, "RFC 9458 empty symmetric algorithms rejected"),
        ],
    );

    // 10b. RFC 9368 QUIC CVN holdouts (GREASE version skip, zero version reject, >64 versions cap, incompatible version reject).
    let cvn_grease_skip = {
        let mut gbuf = [0u8; 64];
        let mut gsink = SliceSink::new(&mut gbuf);
        quic::encode_version_information(quic::QUIC_VERSION_1, &[0x1a2a_3a4a, quic::QUIC_VERSION_2, quic::QUIC_VERSION_1], &mut gsink).is_ok()
            && quic::decode_version_information(gsink.as_slice()).is_ok_and(|vi| quic::select_compatible_version(quic::QUIC_VERSION_1, &vi, &[quic::QUIC_VERSION_2, quic::QUIC_VERSION_1]) == Ok(quic::QUIC_VERSION_2))
    };
    let cvn_zero_chosen_reject = quic::decode_version_information(&[0, 0, 0, 0, 0, 0, 0, 1]).is_err();
    let cvn_zero_other_reject = quic::decode_version_information(&[0, 0, 0, 1, 0, 0, 0, 0]).is_err();
    let cvn_non_mult4_reject = quic::decode_version_information(&[0, 0, 0, 1, 0, 0]).is_err();
    let cvn_incompat_reject = !quic::is_compatible_quic_version(quic::QUIC_VERSION_1, 0x0000_0000);
    r.check_all(
        "rfc9368_quic_cvn",
        &[
            ("rfc9368_grease_version_filtering", cvn_grease_skip, "RFC 9368 GREASE version skipped during selection"),
            ("rfc9368_reject_zero_chosen_version", cvn_zero_chosen_reject, "RFC 9368 chosen_version=0 rejected"),
            ("rfc9368_reject_zero_other_version", cvn_zero_other_reject, "RFC 9368 other_version=0 rejected"),
            ("rfc9368_reject_non_multiple_of_4", cvn_non_mult4_reject, "RFC 9368 non-4B-aligned version_information rejected"),
            ("rfc9368_incompatible_zero_version", cvn_incompat_reject, "RFC 9368 version 0 is never compatible"),
        ],
    );

    // 10c. RFC 9297/9484 MASQUE & RFC 9209 Proxy-Status holdouts.
    let masque_ctx0_vs_nonzero = {
        let mut b0 = [0u8; 32];
        let mut s0 = SliceSink::new(&mut b0);
        let mut b1 = [0u8; 32];
        let mut s1 = SliceSink::new(&mut b1);
        masque::encode_masque_datagram(0, b"udp-ok", &mut s0).is_ok()
            && masque::decode_masque_context_zero(s0.as_slice()) == Ok(Some(b"udp-ok".as_slice()))
            && masque::encode_masque_datagram(7, b"drop-me", &mut s1).is_ok()
            && masque::decode_masque_context_zero(s1.as_slice()) == Ok(None)
    };
    let masque_route_adv_rt = {
        let routes = [masque::IpAddressRange { start: std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 0)), end: std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 255, 255, 255)), ip_protocol: 0 }];
        let mut rbuf = [0u8; 128];
        let mut rsink = SliceSink::new(&mut rbuf);
        masque::encode_route_advertisement(&routes, &mut rsink).is_ok() && decode_capsule(rsink.as_slice(), 4096).is_ok_and(|(cap, _)| masque::decode_ip_capsule(cap).is_ok())
    };
    let masque_addr_req_rt = {
        let reqs = [masque::RequestedAddress { request_id: 2, addr: std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 5)), prefix_len: 32 }];
        let mut abuf = [0u8; 128];
        let mut asink = SliceSink::new(&mut abuf);
        masque::encode_address_request(&reqs, &mut asink).is_ok() && decode_capsule(asink.as_slice(), 4096).is_ok_and(|(cap, _)| masque::decode_ip_capsule(cap).is_ok())
    };
    let masque_ipv4_ttl_ok = {
        let mut pkt = [0u8; 20];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&20u16.to_be_bytes());
        pkt[8] = 2;
        pkt[9] = 17;
        let csum = marbhttp_header_secure::masque_ip::ipv4_checksum(&pkt);
        pkt[10..12].copy_from_slice(&csum.to_be_bytes());
        marbhttp_header_secure::masque_ip::decrement_ip_ttl(&mut pkt).map(|i| i.ttl) == Ok(1) && marbhttp_header_secure::masque_ip::decrement_ip_ttl(&mut pkt).is_err()
    };
    let masque_ipv6_ttl_ok = {
        let mut pkt = [0u8; 40];
        pkt[0] = 0x60;
        pkt[6] = 17;
        pkt[7] = 2;
        marbhttp_header_secure::masque_ip::decrement_ip_ttl(&mut pkt).map(|i| i.ttl) == Ok(1) && marbhttp_header_secure::masque_ip::decrement_ip_ttl(&mut pkt).is_err()
    };
    let ps_multi_rt = {
        let raw = b"revproxy1.example.net; next-hop=\"192.0.2.1\", ExampleCDN; error=connection_refused; received-status=502; details=\"upstream down\"";
        let mut pbuf = [0u8; 256];
        let mut psink = SliceSink::new(&mut pbuf);
        marbhttp_header_secure::proxy_status::parse_proxy_status(raw).is_ok_and(|entries| {
            entries.len() == 2
                && entries[1].received_status == Some(502)
                && marbhttp_header_secure::proxy_status::encode_proxy_status(&entries, &mut psink).is_ok()
                && marbhttp_header_secure::proxy_status::parse_proxy_status(psink.as_slice()).is_ok_and(|rt| rt.len() == 2)
        })
    };
    let ps_reject_bad_status = marbhttp_header_secure::proxy_status::parse_proxy_status(b"ExampleCDN; received-status=9999").is_err();
    let ps_reject_empty = marbhttp_header_secure::proxy_status::parse_proxy_status(b"").is_err();
    r.check_all(
        "rfc9484_masque_connect_ip",
        &[
            ("rfc9298_masque_context_zero_vs_nonzero", masque_ctx0_vs_nonzero, "MASQUE context_id=0 decoded, non-zero dropped"),
            ("rfc9484_route_advertisement_capsule_rt", masque_route_adv_rt, "RFC 9484 ROUTE_ADVERTISEMENT capsule roundtrip"),
            ("rfc9484_address_request_capsule_rt", masque_addr_req_rt, "RFC 9484 ADDRESS_REQUEST capsule roundtrip"),
            ("rfc9484_ipv4_ttl_decrement_and_expire", masque_ipv4_ttl_ok, "RFC 9484 IPv4 TTL decrement & TTL=1 expiration"),
            ("rfc9484_ipv6_hop_limit_decrement_and_expire", masque_ipv6_ttl_ok, "RFC 9484 IPv6 hop-limit decrement & expiration"),
            ("rfc9209_proxy_status_multi_proxy_rt", ps_multi_rt, "RFC 9209 multi-proxy Proxy-Status roundtrip"),
            ("rfc9209_proxy_status_reject_bad_status", ps_reject_bad_status, "RFC 9209 out-of-range received-status rejected"),
            ("rfc9209_proxy_status_reject_empty", ps_reject_empty, "RFC 9209 empty Proxy-Status rejected"),
        ],
    );

    // 10d. RFC 9651 SFV & Browser Security Headers + >64B mixed-case header holdouts.
    let sfv_display_ok = sfv::parse_item(b"%\"f%c3%bc%c3%bc\"").is_ok() && sfv::parse_item(b"%\"f%C3%BC\"").is_err();
    let sfv_date_ok = sfv::parse_item(b"@1659578233").is_ok() && sfv::parse_item(b"@notadate").is_err();
    let sfv_inner_list_ok = sfv::parse_list(b"(\"a\" \"b\");p=1, 42;q=?1").filter_map(Result::ok).count() == 2;
    let sfv_binary_ok = sfv::parse_item(b":AQID:").is_ok() && sfv::parse_item(b":not_base64!:").is_err();
    let browser_coep_ok =
        marbhttp_header_secure::browser_sec::CrossOriginEmbedderPolicy::parse(b"require-corp").is_ok() && marbhttp_header_secure::browser_sec::CrossOriginEmbedderPolicy::parse(b"credentialless").is_ok();
    let browser_corp_ok = marbhttp_header_secure::browser_sec::CrossOriginResourcePolicy::parse(b"same-origin").is_ok() && marbhttp_header_secure::browser_sec::CrossOriginResourcePolicy::parse(b"cross-origin").is_ok();
    let browser_perm_ok = marbhttp_header_secure::browser_sec::PermissionsPolicy::parse(b"camera=(), microphone=(self \"https://app.example\")").is_ok();
    let browser_oac_ok = marbhttp_header_secure::browser_sec::OriginAgentCluster::parse(b"?1").is_ok() && marbhttp_header_secure::browser_sec::OriginAgentCluster::parse(b"?0").is_ok();
    let browser_csd_ok = marbhttp_header_secure::browser_sec::ClearSiteData::parse(b"\"cache\", \"cookies\", \"storage\"").is_ok() && marbhttp_header_secure::browser_sec::ClearSiteData::parse(b"\"*\"").is_ok();
    let long_hdr_ok = {
        let mut hm = marbhttp_header_secure::HeaderMap::new();
        let nm = b"X-Wave124-Conformance-Long-Mixed-Case-Header-Name-Over-Sixty-Four-Bytes";
        let nl = b"x-wave124-conformance-long-mixed-case-header-name-over-sixty-four-bytes";
        hm.insert(nm, b"ok").is_ok() && hm.get(nl) == Some(b"ok".as_slice())
    };
    r.check_all(
        "w3c_observability_browser_sec",
        &[
            ("rfc9651_sfv_display_string_case_strict", sfv_display_ok, "RFC 9651 SFV display-string lowercase pct-hex"),
            ("rfc9651_sfv_date_parse_and_reject", sfv_date_ok, "RFC 9651 SFV @date parse & invalid reject"),
            ("rfc9651_sfv_inner_list_with_params", sfv_inner_list_ok, "RFC 9651 SFV inner-list with parameters"),
            ("rfc9651_sfv_binary_byte_seq", sfv_binary_ok, "RFC 9651 SFV binary byte-sequence validation"),
            ("w3c_coep_require_corp_credentialless", browser_coep_ok, "Cross-Origin-Embedder-Policy parse"),
            ("w3c_corp_same_and_cross_origin", browser_corp_ok, "Cross-Origin-Resource-Policy parse"),
            ("w3c_permissions_policy_allowlist", browser_perm_ok, "Permissions-Policy origin allowlist parse"),
            ("w3c_origin_agent_cluster_sfv_bool", browser_oac_ok, "Origin-Agent-Cluster ?1/?0 parse"),
            ("w3c_clear_site_data_tokens_and_wildcard", browser_csd_ok, "Clear-Site-Data tokens & wildcard parse"),
            ("rfc9110_header_map_over_64b_mixed_case", long_hdr_ok, ">64B mixed-case header name case-insensitive lookup"),
        ],
    );

    // 10e. Wave 124-G6 Deepened WPT/RFC negative & value checks.
    let wpt_csd_neg_val = {
        use marbhttp_header_secure::browser_sec::ClearSiteData;
        let mut buf = [0u8; 32];
        let mut sink = SliceSink::new(&mut buf);
        ClearSiteData::parse(b"\"unknown,x\", \"cache\"") == Ok(ClearSiteData::CACHE)
            && ClearSiteData::parse(b"\"*\", \"cache\"").is_ok_and(|c| c.contains(ClearSiteData::ALL) && c.encode(&mut sink).is_ok() && sink.as_slice() == b"\"*\"")
            && ClearSiteData::parse(b"cache").is_err()
            && ClearSiteData::parse(b"\"cache\",").is_err()
            && ClearSiteData::parse(b"\"unterminated").is_err()
    };
    let wpt_fetch_meta_neg_val = {
        use marbhttp_header_secure::browser_sec::{evaluate_fetch_metadata, FetchMetadataDecision, SecFetchDest, SecFetchMode, SecFetchSite, SecFetchUser};
        SecFetchSite::parse(b"cross-site") == Ok(SecFetchSite::CrossSite)
            && SecFetchSite::parse(b"invalid-site").is_err()
            && SecFetchMode::parse(b"navigate") == Ok(SecFetchMode::Navigate)
            && SecFetchMode::parse(b"bogus-mode").is_err()
            && SecFetchDest::parse(b"document") == Ok(SecFetchDest::Document)
            && SecFetchDest::parse(b"not a token").is_err()
            && SecFetchUser::parse(b"?1").is_ok()
            && SecFetchUser::parse(b"?0").is_err()
            && evaluate_fetch_metadata(Some(SecFetchSite::CrossSite), Some(SecFetchMode::Navigate), Some(SecFetchDest::Document), true) == FetchMetadataDecision::Allow
            && evaluate_fetch_metadata(Some(SecFetchSite::CrossSite), Some(SecFetchMode::Navigate), Some(SecFetchDest::Document), false) == FetchMetadataDecision::Reject
            && evaluate_fetch_metadata(Some(SecFetchSite::CrossSite), Some(SecFetchMode::Cors), Some(SecFetchDest::Empty), true) == FetchMetadataDecision::Reject
    };
    let wpt_browser_sec_neg = {
        use marbhttp_header_secure::browser_sec::{CrossOriginEmbedderPolicy, CrossOriginOpenerPolicy, CrossOriginResourcePolicy, OriginAgentCluster, PermissionsPolicy};
        CrossOriginOpenerPolicy::parse(b"unsafe-invalid").is_err()
            && CrossOriginEmbedderPolicy::parse(b"unsafe-none; BAD=1").is_err()
            && CrossOriginResourcePolicy::parse(b"same-domain").is_err()
            && OriginAgentCluster::parse(b"?2").is_err()
            && OriginAgentCluster::parse(b"true").is_err()
            && PermissionsPolicy::parse(b"camera=(").is_err()
    };
    let w3c_trace_neg_val = {
        use marbhttp_header_secure::trace_context::{Traceparent, Tracestate};
        let valid_tp = b"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
        let mut tbuf = [0u8; 64];
        let mut tsink = SliceSink::new(&mut tbuf);
        Traceparent::parse(valid_tp).is_ok_and(|tp| tp.version == 0 && tp.is_sampled() && tp.encode(&mut tsink).is_ok() && tsink.as_slice() == valid_tp)
            && Traceparent::parse(b"00-00000000000000000000000000000000-00f067aa0ba902b7-01").is_err()
            && Traceparent::parse(b"00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01").is_err()
            && Traceparent::parse(b"ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01").is_err()
            && Traceparent::parse(b"00-4BF92F3577B34DA6A3CE929D0E0E4736-00f067aa0ba902b7-01").is_err()
            && Tracestate::parse(b"rojo=00f067aa0ba902b7,congo=t61rcWkgMzE").is_ok()
            && Tracestate::parse(b"=badval").is_err()
    };
    let w3c_server_timing_neg_val = {
        use marbhttp_header_secure::server_timing::{parse_duration_micros, ServerTiming};
        ServerTiming::parse(b"db;dur=53.2;desc=\"SQL\", cache;desc=\"Hit\"")
            .is_ok_and(|st| st.get(b"db").is_some_and(|m| m.dur == Some(b"53.2".as_slice()) && m.desc == Some(b"SQL".as_slice())) && st.get(b"cache").is_some_and(|m| m.dur.is_none() && m.desc == Some(b"Hit".as_slice())))
            && parse_duration_micros(b"53.2") == Some(53_200)
            && parse_duration_micros(b"abc").is_none()
            && ServerTiming::parse(b"").is_err()
            && ServerTiming::parse(b"db;dur=not_a_num").is_err()
    };
    let wpt_csp_neg_val = {
        use marbhttp_header_secure::csp::{ContentSecurityPolicy, CspDirective};
        ContentSecurityPolicy::parse(b"default-src 'self'; script-src 'self' https://cdn.example.com; object-src 'none'")
            .is_ok_and(|csp| csp.get(CspDirective::DefaultSrc).is_some() && csp.get(CspDirective::ScriptSrc).is_some() && csp.get(CspDirective::ObjectSrc).is_some())
            && ContentSecurityPolicy::parse(b"default-src 'self'\r\nX-Injected: 1").is_err()
            && ContentSecurityPolicy::parse(b"").is_err()
    };
    let rfc9842_dict_neg_val = {
        use marbhttp_header_secure::compression_dict::{AvailableDictionary, DictionaryMatchPolicy, UseAsDictionary};
        let mut hbuf = [0u8; 64];
        let mut hsink = SliceSink::new(&mut hbuf);
        let hash = [0x42u8; 32];
        let uad_ok = UseAsDictionary::parse(b"match=\"/app/*.js\", match-dest=(\"script\"), id=\"v1\", type=raw").is_ok_and(|uad| {
            let pol = DictionaryMatchPolicy::new();
            pol.matches_request(&uad, b"https://example.com/dict", b"https://example.com/app/main.js", Some(b"script"))
                && !pol.matches_request(&uad, b"https://example.com/dict", b"https://other.example/app/main.js", Some(b"script"))
                && !pol.matches_request(&uad, b"https://example.com/dict", b"https://example.com/app/main.js", Some(b"style"))
        });
        let avail_ok = AvailableDictionary::encode_hash(&hash, &mut hsink).is_ok() && AvailableDictionary::parse(hsink.as_slice()).is_ok_and(|ad| ad.decode_hash() == Ok(hash));
        uad_ok && avail_ok && UseAsDictionary::parse(b"id=\"missing-match\"").is_err() && AvailableDictionary::parse(b":AQID:").is_err()
    };
    let rfc9440_cert_chain_neg_val = {
        use marbhttp_header_secure::client_cert::{encode_client_cert_chain, ClientCertChain};
        let mut cbuf = [0u8; 128];
        let mut csink = SliceSink::new(&mut cbuf);
        let ders: [&[u8]; 2] = [b"\x30\x03\x01\x01\xff", b"\x30\x03\x02\x01\x00"];
        encode_client_cert_chain(&ders, &mut csink).is_ok()
            && ClientCertChain::parse(csink.as_slice()).is_ok_and(|ch| ch.iter().filter_map(Result::ok).count() == 2)
            && ClientCertChain::parse(b"").is_err()
            && ClientCertChain::parse(b"not-a-byte-seq").is_err()
            && ClientCertChain::parse(b":invalid*b64:").is_err()
    };
    let rfc9421_sig_neg_val = {
        use marbhttp_header_secure::http_sig::{parse_signature, SignatureInput};
        SignatureInput::parse(b"sig1=(\"@method\" \"@path\");created=1700000000;alg=\"ed25519\"").is_ok()
            && SignatureInput::parse(b"sig1=()").is_ok()
            && SignatureInput::parse(b"BAD_UPPER=(\"@method\")").is_err()
            && parse_signature(b"sig1=:AQIDBA==:").collect::<Result<Vec<_>, _>>().is_ok_and(|v| v.len() == 1)
            && parse_signature(b"sig1=\"not-byteseq\"").collect::<Result<Vec<_>, _>>().is_err()
    };
    let wpt_cors_neg_val = {
        use marbhttp_header_secure::cors::{parse_allow_credentials, parse_allow_origin, parse_origin, AccessControlAllowOrigin};
        parse_origin(b"https://app.example.com:8443").is_ok()
            && parse_origin(b"https://app.example.com/path").is_err()
            && parse_origin(b"https://app.example.com?q=1").is_err()
            && parse_allow_credentials(b"true") == Ok(true)
            && parse_allow_credentials(b"false").is_err()
            && parse_allow_origin(b"*") == Ok(AccessControlAllowOrigin::Any)
    };
    r.check_all(
        "w3c_observability_browser_sec",
        &[
            ("wpt_clear_site_data_negative_and_value", wpt_csd_neg_val, "WPT Clear-Site-Data quoted-comma, wildcard & negative checks"),
            ("wpt_fetch_metadata_negative_and_value", wpt_fetch_meta_neg_val, "WPT Fetch-Metadata invalid token, ?0 reject & policy checks"),
            ("wpt_browser_sec_headers_negative", wpt_browser_sec_neg, "WPT COOP/COEP/CORP/OAC/Permissions-Policy negative checks"),
            ("w3c_trace_context_negative_and_value", w3c_trace_neg_val, "W3C Trace-Context all-zero/0xff/uppercase reject & roundtrip"),
            ("w3c_server_timing_negative_and_value", w3c_server_timing_neg_val, "W3C Server-Timing dur/desc value & invalid reject"),
            ("wpt_csp_negative_and_value", wpt_csp_neg_val, "WPT CSP directive lookup & CRLF/empty reject"),
            ("rfc9842_compression_dict_negative_and_value", rfc9842_dict_neg_val, "RFC 9842 Use-As-Dictionary/Available-Dictionary policy & negative checks"),
            ("rfc9440_client_cert_chain_negative_and_value", rfc9440_cert_chain_neg_val, "RFC 9440 Client-Cert-Chain DER roundtrip & malformed reject"),
            ("rfc9421_http_sig_negative_and_value", rfc9421_sig_neg_val, "RFC 9421 Signature-Input/Signature value & malformed reject"),
            ("wpt_cors_negative_and_value", wpt_cors_neg_val, "WPT CORS Origin/ACAC/ACAO value & negative checks"),
        ],
    );

    // 10f. Official RFC wire vectors: RFC 9458 (OHTTP), RFC 9368 (QUIC CVN), RFC 9292 (Binary HTTP), URLPattern, RFC 6266/8187 (Content-Disposition).
    let ohttp_wire_exact = {
        let mut info_buf = [0u8; 64];
        let mut info_sink = SliceSink::new(&mut info_buf);
        let info_ok = ohttp::encode_request_info(0x01, 0x0020, 0x0001, 0x0001, &mut info_sink) == Ok(29) && info_sink.as_slice() == b"message/bhttp request\x00\x01\x00\x20\x00\x01\x00\x01";
        let kc_wire = decode_hex("002d01002031e1f05a740102115220e9af918f738674aec95f54db6e04eb705aae8e79815500080001000100010003").unwrap();
        let list_ok = ohttp::parse_key_configs(&kc_wire).collect::<Result<Vec<_>, _>>().is_ok_and(|v| v.len() == 1 && v[0].key_id == 1 && v[0].public_key.len() == 32);
        let resp_wire = [0x41u8; 32];
        let resp_ok = ohttp::parse_encapsulated_response(&resp_wire, ohttp::HpkeAeadId::Aes128Gcm).is_ok_and(|er| er.response_nonce.len() == 16 && er.ciphertext.len() == 16)
            && ohttp::parse_encapsulated_response(&resp_wire[..15], ohttp::HpkeAeadId::Aes128Gcm).is_err();
        info_ok && list_ok && resp_ok
    };
    let quic_cvn_wire_exact = {
        let mut vi_buf = [0u8; 32];
        let mut vi_sink = SliceSink::new(&mut vi_buf);
        let exp_vi = decode_hex("000000016b3343cf00000001").unwrap();
        let vi_ok = quic::encode_version_information(0x0000_0001, &[0x6b33_43cf, 0x0000_0001], &mut vi_sink) == Ok(12)
            && vi_sink.as_slice() == exp_vi.as_slice()
            && quic::decode_version_information(&exp_vi).is_ok_and(|vi| vi.chosen_version == 0x0000_0001 && quic::select_compatible_version(0x0000_0001, &vi, &[0x6b33_43cf, 0x0000_0001]) == Ok(0x6b33_43cf))
            && quic::encode_version_information(0x0000_0000, &[0x0000_0001], &mut SliceSink::new(&mut [0u8; 32])).is_err()
            && quic::encode_version_information(0x0a0a_0a0a, &[0x0000_0001], &mut SliceSink::new(&mut [0u8; 32])).is_err();
        let mut vn_buf = [0u8; 64];
        let mut vn_sink = SliceSink::new(&mut vn_buf);
        let exp_vn_tail = [0x00u8, 0x00, 0x00, 0x00, 0x04, 0xde, 0xad, 0xbe, 0xef, 0x04, 0xca, 0xfe, 0xba, 0xbe, 0x6b, 0x33, 0x43, 0xcf, 0x00, 0x00, 0x00, 0x01];
        let vn_ok = quic::encode_version_negotiation_packet(b"\xde\xad\xbe\xef", b"\xca\xfe\xba\xbe", &[0x6b33_43cf, 0x0000_0001], &mut vn_sink) == Ok(23)
            && (vn_sink.as_slice()[0] & 0x80) != 0
            && vn_sink.as_slice()[1..] == exp_vn_tail;
        vi_ok && vn_ok
    };
    let binary_http_h2h3_projection_exact = {
        let cfg = marbhttp_header_secure::SecureConfig::default();
        let mut buf = Vec::new();
        let mut hdrs = Vec::new();
        for &(k, v) in &[(b":method".as_slice(), b"GET".as_slice()), (b":scheme", b"https"), (b":authority", b"www.example.com"), (b":path", b"/hello.txt"), (b"user-agent", b"curl/7.16.3 libcurl/7.16.3")] {
            let ns = Span { off: buf.len() as u32, len: k.len() as u32 };
            buf.extend_from_slice(k);
            let vs = Span { off: buf.len() as u32, len: v.len() as u32 };
            buf.extend_from_slice(v);
            hdrs.push(marbhttp_header_secure::Header { name: ns, value: vs });
        }
        let req_ok = binary_http::validate_request::<false, true>(&hdrs, &buf, binary_http::ValidationProvenance::default(), &cfg).is_ok_and(|head| {
            let mut out = [0u8; 256];
            let mut sink = SliceSink::new(&mut out);
            binary_http::write_http1_request_head(&head, &hdrs[4..], &buf, &mut sink).is_ok() && sink.as_slice() == b"GET /hello.txt HTTP/1.1\r\nhost: www.example.com\r\nuser-agent: curl/7.16.3 libcurl/7.16.3\r\n\r\n"
        });
        let mut rbuf = Vec::new();
        let mut rhdrs = Vec::new();
        for &(k, v) in &[(b":status".as_slice(), b"200".as_slice()), (b"content-type", b"text/plain"), (b"content-length", b"5")] {
            let ns = Span { off: rbuf.len() as u32, len: k.len() as u32 };
            rbuf.extend_from_slice(k);
            let vs = Span { off: rbuf.len() as u32, len: v.len() as u32 };
            rbuf.extend_from_slice(v);
            rhdrs.push(marbhttp_header_secure::Header { name: ns, value: vs });
        }
        let resp_ok = binary_http::validate_response::<false>(&rhdrs, &rbuf, binary_http::ValidationProvenance::default(), &cfg).is_ok_and(|head| {
            let mut out = [0u8; 256];
            let mut sink = SliceSink::new(&mut out);
            head.status == 200
                && head.content_length == Some(5)
                && binary_http::write_http1_response(head.status, &rhdrs[1..], &rbuf, &mut sink).is_ok()
                && sink.as_slice() == b"HTTP/1.1 200 \r\ncontent-type: text/plain\r\ncontent-length: 5\r\n\r\n"
        });
        let tracker_ok = binary_http::BodyTracker::new(Some(5), 16).is_ok_and(|mut t| t.push(5).is_ok() && t.finish().is_ok() && t.push(1).is_err());
        let varint_ok = decode_varint(&[0x40, 0x25]) == Ok((37, 2)) && decode_varint_minimal(&[0x40, 0x25]).is_err();
        req_ok && resp_ok && tracker_ok && varint_ok
    };
    let url_pattern_exact = {
        let pol = DictionaryMatchPolicy::new();
        pol.matches_url_pattern(b"/app/*.js", b"/app/bundle.js")
            && pol.matches_url_pattern(b"/api/*/items?v=*", b"/api/v2/items?v=123")
            && pol.matches_url_pattern(b"/static/app.css", b"/static/app.css")
            && !pol.matches_url_pattern(b"/app/*.js", b"/app/bundle.css")
            && !pol.matches_url_pattern(b"/app/([a-z]+).js", b"/app/main.js")
            && !pol.matches_url_pattern(b"", b"/app/main.js")
    };
    let rfc6266_content_disp_exact = {
        let d_inline = ContentDisposition::parse(b"inline");
        let d_att = ContentDisposition::parse(b"attachment; filename=\"example.html\"");
        let d_ext = ContentDisposition::parse(b"attachment; filename=\"fallback.txt\"; filename*=UTF-8''%e2%82%ac%20rates.pdf");
        let mut dec_buf = [0u8; 64];
        let mut dec_sink = SliceSink::new(&mut dec_buf);
        d_inline.is_ok_and(|d| d.kind == DispositionType::Inline && d.filename.is_none())
            && d_att.is_ok_and(|d| d.kind == DispositionType::Attachment && d.filename == Some(b"example.html".as_slice()))
            && d_ext.is_ok_and(|d| d.kind == DispositionType::Attachment && d.filename_ext.is_some_and(|ext| ext.decode(&mut dec_sink).is_ok() && dec_sink.as_slice() == "€ rates.pdf".as_bytes()))
            && ContentDisposition::parse(b"").is_err()
            && ContentDisposition::parse(b"attachment; filename=\"bad\r\n.txt\"").is_err()
            && ContentDisposition::parse(b"attachment; filename*=UTF-8''bad%ZZ.txt").is_err()
    };
    r.check_all(
        "modern_rfc_exact_wire_vectors",
        &[
            ("rfc9458_ohttp_appendix_a_wire_exact", ohttp_wire_exact, "RFC 9458 OHTTP HPKE info, key-config list & encap response exact wire bytes"),
            ("rfc9368_quic_cvn_wire_exact", quic_cvn_wire_exact, "RFC 9368 QUIC CVN version_information & VN packet exact wire bytes"),
            ("binary_http_h2h3_validation_and_h1_projection", binary_http_h2h3_projection_exact, "H2/H3 pseudo-header validation, HTTP/1.1 projection, BodyTracker & RFC 9000 varint"),
            ("url_pattern_match_and_reject_exact", url_pattern_exact, "URLPattern wildcard/query/exact match & custom-regex rejection"),
            ("rfc6266_rfc8187_content_disposition_exact", rfc6266_content_disp_exact, "RFC 6266 / RFC 8187 Content-Disposition filename* precedence & reject"),
        ],
    );
}

fn run_loopback_tcp_conformance(r: &mut ConformanceReport) {
    let s = "loopback_tcp_h1_h2c";
    let Ok((h1_addr, h1_srv)) = spawn_h1_loopback(H1_LOOPBACK_CASES.len()) else {
        return r.check(s, "h1_bind_loopback", false, "bind H1 failed");
    };
    let h1_cases: Vec<_> = H1_LOOPBACK_CASES.iter().map(|&(name, req, pre, suf)| (name, (req, pre, suf))).collect();
    r.check_map(s, &h1_cases, |&(req, pre, suf)| h1_exchange(h1_addr, req).is_ok_and(|b| b.starts_with(pre) && b.ends_with(suf)), "H1 loopback");
    r.check(s, "h1_loopback_server_clean_exit", h1_srv.join().is_ok(), "H1 server panicked");
    let Ok((h2_addr, h2_srv)) = spawn_h2_loopback(3, b"pong", b"bad_frame") else {
        return r.check(s, "h2c_bind_loopback", false, "bind H2 failed");
    };
    let h2_ok = h2c_client_roundtrip(h2_addr, *b"rfc9113!", b"/ping", b"pong", b"rfc9113-loopback");
    let h2_rst_and_goaway = (|| -> Result<(bool, bool, bool), String> {
        let ((mut c, mut cli, mut w, mut rb), mut bad_blk) = (h2_connect_and_handshake(h2_addr)?, Vec::new());
        HpackEncoder::new(0).encode_into(&[(b":method", b"GET"), (b":scheme", b"http"), (b":path", b"/"), (b"Host", b"bad")], &mut bad_blk);
        w.clear();
        encode_frame(&Frame::Headers { stream_id: 1, end_stream: true, end_headers: true, priority: None, header_block: &bad_blk, pad_len: 0 }, &mut w).map_err(|e| format!("{e:?}"))?;
        c.write_all(&w).map_err(|e| e.to_string())?;
        read_h2_frame(&mut c, &mut rb)?;
        let got_rst = matches!(parse_frame(&rb, MIN_MAX_FRAME_SIZE), Ok((Frame::RstStream { stream_id: 1, error_code: ErrorCode::ProtocolError }, _)));
        w.clear();
        cli.send_ping(*b"alive123", false, &mut w).map_err(|e| format!("{e:?}"))?;
        c.write_all(&w).map_err(|e| e.to_string())?;
        read_h2_frame(&mut c, &mut rb)?;
        let stayed_alive = matches!(cli.feed_frame(&rb), Ok((H2Event::Ping { ack: true, opaque_data }, _)) if opaque_data == *b"alive123");
        c.write_all(&[0, 0, 1, 0, 0, 0, 0, 0, 0, b'x']).map_err(|e| e.to_string())?;
        read_h2_frame(&mut c, &mut rb)?;
        Ok((got_rst, stayed_alive, matches!(cli.feed_frame(&rb), Ok((H2Event::GoAway { error_code: ErrorCode::ProtocolError, .. }, _)))))
    })();
    let h2_oversize = (|| -> Result<bool, String> {
        let (mut c, mut cli, _, mut rb) = h2_connect_and_handshake(h2_addr)?;
        c.write_all(&[0, 0x40, 1, 0, 0, 0, 0, 0, 1]).map_err(|e| e.to_string())?;
        read_h2_frame(&mut c, &mut rb)?;
        Ok(matches!(cli.feed_frame(&rb), Ok((H2Event::GoAway { error_code: ErrorCode::FrameSizeError, .. }, _))))
    })();
    r.check_all(
        s,
        &[
            ("h2c_loopback_preface_and_settings", h2_ok.as_ref().is_ok_and(|x| x.0), "h2c handshake"),
            ("h2c_loopback_ping_ack", h2_ok.as_ref().is_ok_and(|x| x.1), "h2c PING"),
            ("h2c_loopback_get_headers_data", h2_ok.as_ref().is_ok_and(|x| x.2), "h2c GET"),
            ("h2c_loopback_post_headers_data_echo", h2_ok.as_ref().is_ok_and(|x| x.3), "h2c POST"),
            ("h2c_loopback_stream_error_rst_stream", h2_rst_and_goaway.as_ref().is_ok_and(|x| x.0), "RST_STREAM"),
            ("h2c_loopback_conn_alive_after_rst_stream", h2_rst_and_goaway.as_ref().is_ok_and(|x| x.1), "conn alive"),
            ("h2c_loopback_invalid_data_stream_zero_goaway", h2_rst_and_goaway.as_ref().is_ok_and(|x| x.2), "GOAWAY stream 0"),
            ("h2c_loopback_oversize_frame_goaway_frame_size_error", h2_oversize == Ok(true), "GOAWAY FrameSizeError"),
            ("h2c_loopback_server_clean_exit", h2_srv.join().is_ok(), "H2 server panicked"),
        ],
    );
}
fn run_loopback_h3_wt_conformance(r: &mut ConformanceReport) {
    let s = "loopback_udp_h3_wt";
    match run_h3_wt_udp_loopback() {
        Ok(out) => {
            let all_ok = out.quic_settings_exchanged
                && out.h3_get_ok
                && out.h3_post_trailers_ok
                && out.wt_session_open
                && out.wt_uni_echo
                && out.wt_bidi_echo
                && out.rfc9297_datagram_echo
                && out.rfc9297_capsule_echo
                && out.wt_drain_and_close
                && out.server_clean_exit;
            r.quic_h3_oracle = OracleReport {
                status: if all_ok { H2SpecStatus::Passed } else { H2SpecStatus::Failed },
                required: true,
                detail: "live UDP H3/QUIC + WebTransport + RFC 9297 datagram/capsule interop loopback".to_string(),
            };
            r.check_all(
                s,
                &[
                    ("h3_wt_udp_quic_settings", out.quic_settings_exchanged, "H3 UDP SETTINGS exchange"),
                    ("h3_wt_udp_get_roundtrip", out.h3_get_ok, "H3 UDP GET roundtrip"),
                    ("h3_wt_udp_post_trailers_roundtrip", out.h3_post_trailers_ok, "H3 UDP POST + trailers roundtrip"),
                    ("h3_wt_udp_session_open", out.wt_session_open, "WebTransport Extended CONNECT session open"),
                    ("h3_wt_udp_uni_stream_echo", out.wt_uni_echo, "WebTransport uni stream echo"),
                    ("h3_wt_udp_bidi_stream_echo", out.wt_bidi_echo, "WebTransport bidi stream echo"),
                    ("h3_wt_udp_rfc9297_datagram_echo", out.rfc9297_datagram_echo, "RFC 9297 H3 datagram echo"),
                    ("h3_wt_udp_rfc9297_capsule_echo", out.rfc9297_capsule_echo, "RFC 9297 capsule echo"),
                    ("h3_wt_udp_drain_and_close", out.wt_drain_and_close, "WebTransport DRAIN + CLOSE capsules"),
                    ("h3_wt_udp_server_clean_exit", out.server_clean_exit, "H3/WT UDP server clean exit"),
                ],
            );
        }
        Err(e) => {
            r.quic_h3_oracle = OracleReport { status: H2SpecStatus::Failed, required: true, detail: e.clone() };
            r.check(s, "h3_wt_udp_loopback_exchange", false, &e);
        }
    }
}
fn run_live_httpbin_oracle(r: &mut ConformanceReport, strict: bool) {
    let s = "live_oracle_httpbin";
    let srv = match HttpbinLoopback::spawn() {
        Ok(v) => v,
        Err(e) => {
            r.httpbin_py_oracle = OracleReport { status: H2SpecStatus::Failed, required: strict, detail: e.clone() };
            return r.check(s, "httpbin_bind", false, &e);
        }
    };
    let addr = srv.addr;
    let r_get = h1_exchange(addr, b"GET /get?oracle=live HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
    let r_204 = h1_exchange(addr, b"GET /status/204 HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
    let r_gz = h1_exchange(addr, b"GET /gzip HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
    let r_zstd = h1_exchange(addr, b"GET /zstd HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
    let r_smug = h1_exchange(addr, b"POST /anything HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n0\r\n\r\n");
    let r_redir_ssrf = h1_exchange(addr, b"GET /redirect-to?url=http://127.0.0.1/secret HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
    let r_resp_ct = h1_exchange(addr, b"GET /response-headers?Content-Type=text/html HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
    let r_resp_res = h1_exchange(addr, b"GET /response-headers?Content-Length=99 HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
    let r_cookie_dom = h1_exchange(addr, b"GET /cookies/set?a=1&attr[Domain]=evil.com HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
    let get_ok = r_get.as_ref().is_ok_and(|b| b.starts_with(b"HTTP/1.1 200 ") && b.windows(16).any(|w| w == b"\"oracle\": \"live\""));
    let status_ok = r_204.as_ref().is_ok_and(|b| b.starts_with(b"HTTP/1.1 204 "));
    let gz_ok = r_gz.as_ref().is_ok_and(|b| b.windows(4).position(|w| w == b"\r\n\r\n").is_some_and(|p| b[p + 4..].starts_with(&[0x1f, 0x8b])));
    let zstd_ok = r_zstd.as_ref().is_ok_and(|b| b.starts_with(b"HTTP/1.1 200 ") && b.windows(4).position(|w| w == b"\r\n\r\n").is_some_and(|p| b[p + 4..].starts_with(&[0x28, 0xb5, 0x2f, 0xfd])));
    let smug_ok = r_smug.as_ref().is_ok_and(|b| b.starts_with(b"HTTP/1.1 400 "));
    let redir_ssrf_ok = r_redir_ssrf.as_ref().is_ok_and(|b| b.starts_with(b"HTTP/1.1 403 "));
    let resp_hdr_guard_ok =
        r_resp_ct.as_ref().is_ok_and(|b| b.starts_with(b"HTTP/1.1 400 ")) && r_resp_res.as_ref().is_ok_and(|b| b.starts_with(b"HTTP/1.1 200 ") && !b.windows(18).any(|w| w.eq_ignore_ascii_case(b"content-length: 99")));
    let cookie_dom_ok = r_cookie_dom.as_ref().is_ok_and(|b| b.starts_with(b"HTTP/1.1 400 "));
    let parity_helpers_ok = {
        use httpbin_mh::parity;
        let redir_ok = parity::unsafe_redirect_target("http://127.0.0.1/").is_some()
            && parity::unsafe_redirect_target("http://localhost/").is_some()
            && parity::unsafe_redirect_target("http://[::1]/").is_some()
            && parity::unsafe_redirect_target("http://169.254.169.254/latest").is_some()
            && parity::unsafe_redirect_target("javascript:alert(1)").is_some()
            && parity::unsafe_redirect_target("https://example.com/ok").is_none()
            && parity::unsafe_redirect_target("/relative/path").is_none();
        let ct_ok = parity::content_type_refusal(&["text/html".to_string()]).is_some()
            && parity::content_type_refusal(&["image/svg+xml".to_string()]).is_some()
            && parity::content_type_refusal(&["application/json".to_string(), "text/plain".to_string()]).is_some()
            && parity::content_type_refusal(&["application/json; charset=utf-8".to_string()]).is_none()
            && parity::caller_may_not_set("Content-Length")
            && parity::caller_may_not_set("Transfer-Encoding")
            && parity::caller_may_not_set("Proxy-Authorization")
            && !parity::caller_may_not_set("X-Custom");
        let cookie_ok = parity::set_cookie_error("a=1; Domain=evil.com", "127.0.0.1").is_some()
            && parity::set_cookie_error("a=1\r\nX-Evil: 1", "127.0.0.1").is_some()
            && parity::set_cookie_error("a=1; Domain=127.0.0.1; Path=/", "127.0.0.1").is_none()
            && parity::cookie_input_error(&[("bad;name".to_string(), "1".to_string())]).is_some();
        let num_accept_ok = parity::servable_status("200") == Some(200)
            && parity::servable_status("204").is_none()
            && parity::servable_status("302").is_none()
            && parity::status_phrase(418) == "I'm a teapot"
            && parity::parse_integer("-42") == Ok(-42)
            && parity::parse_integer("12a").is_err()
            && parity::parse_seconds("0.25").is_ok_and(|v| (v - 0.25).abs() < 1e-9)
            && parity::prefers_json(&["text/plain;q=0.5, application/json;q=0.9"])
            && !parity::prefers_json(&["text/plain;q=0.9, application/json;q=0.5"])
            && parity::accepts_any_type("*/*;q=0.8")
            && !parity::accepts_any_type("*/*;q=0");
        redir_ok && ct_ok && cookie_ok && num_accept_ok
    };
    let run_tests_py = Path::new("bench/rattle-benchmark/tools/run_tests.py");
    let judge_py = Path::new("bench/rattle-benchmark/tools/judge.py");
    let py_bin = resolve_httpbin_python(Path::new(env!("CARGO_MANIFEST_DIR")));
    let has_py_deps =
        run_tests_py.is_file() && Command::new(&py_bin).args(["-B", "-c", "import requests, werkzeug"]).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).status().is_ok_and(|st| st.success());
    let (py_status, py_detail) = if has_py_deps {
        let target = format!("http://{addr}");
        let st = Command::new(&py_bin).args(["-B", "bench/rattle-benchmark/tools/run_tests.py", "--target", &target, "--label", "httpbin_mh", "--no-log"]).status();
        let run_ok = st.as_ref().is_ok_and(|x| x.success());
        let has_py_httpbin = judge_py.is_file() && Command::new(&py_bin).args(["-B", "-c", "import httpbin"]).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).status().is_ok_and(|x| x.success());
        let (py_status_inner, py_detail_inner) = if !run_ok {
            (H2SpecStatus::Failed, format!("test_httpbin.py failed: {st:?}"))
        } else if !has_py_httpbin {
            let status = if strict { H2SpecStatus::MissingFailed } else { H2SpecStatus::MissingSkipped };
            (status, format!("executed test_httpbin.py; {} httpbin not installed, skipped judge.py differential", py_bin.display()))
        } else {
            struct RefChildGuard(std::process::Child);
            impl Drop for RefChildGuard {
                fn drop(&mut self) {
                    let _ = self.0.kill();
                    let _ = self.0.wait();
                }
            }
            let py_srv_code = concat!(
                "import httpbin, sys\n",
                "from werkzeug.serving import make_server\n",
                "srv = make_server('127.0.0.1', 0, httpbin.app, threaded=True)\n",
                "print(f'READY {srv.server_port}', flush=True)\n",
                "srv.serve_forever()\n"
            );
            let ref_res = Command::new(&py_bin).args(["-B", "-c", py_srv_code]).stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::null()).spawn();
            match ref_res {
                Ok(child) => {
                    let mut guard = RefChildGuard(child);
                    let ready_line = guard.0.stdout.take().and_then(|out| {
                        use std::io::BufRead as _;
                        let mut line = String::new();
                        std::io::BufReader::new(out).read_line(&mut line).ok().map(|_| line)
                    });
                    if let Some(port) = ready_line.as_deref().and_then(|l| l.trim().strip_prefix("READY ")) {
                        let ref_url = format!("http://127.0.0.1:{port}");
                        let mut corpora = vec!["bench/rattle-benchmark/corpus.jsonl"];
                        if Path::new("bench/rattle-benchmark/corpus-holdout.jsonl").is_file() {
                            corpora.push("bench/rattle-benchmark/corpus-holdout.jsonl");
                        }
                        let mut all_jok = true;
                        for corpus_path in &corpora {
                            let jst = Command::new(&py_bin).args(["-B", "bench/rattle-benchmark/tools/judge.py", "--a", &ref_url, "--b", &target, "--corpus", corpus_path, "--no-log"]).status();
                            if !jst.as_ref().is_ok_and(|x| x.success()) {
                                all_jok = false;
                            }
                        }
                        if all_jok {
                            (H2SpecStatus::Passed, format!("executed upstream test_httpbin.py + judge.py differential ({} corpora) against live httpbin_mh", corpora.len()))
                        } else {
                            (H2SpecStatus::Failed, "test_httpbin.py passed, but judge.py differential failed".to_string())
                        }
                    } else {
                        (H2SpecStatus::Failed, "failed to start reference Python httpbin server for judge.py".to_string())
                    }
                }
                Err(e) => (H2SpecStatus::Failed, format!("failed to spawn reference Python httpbin server: {e}")),
            }
        };
        (py_status_inner, py_detail_inner)
    } else {
        let status = if strict { H2SpecStatus::MissingFailed } else { H2SpecStatus::MissingSkipped };
        (status, format!("{} requests/werkzeug not installed; skipped external test_httpbin.py / judge.py", py_bin.display()))
    };
    let holdout_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("rattle-benchmark").join("corpus-holdout.jsonl");
    let holdout_ok = load_httpbin_corpus_jsonl(&holdout_path).is_ok_and(|corpus_rows| {
        let (mut valid_rows, mut rejected_rows, mut ok) = (0usize, 0usize, true);
        for row in &corpus_rows {
            let mut wire = Vec::with_capacity(row.method.len() + row.path.len() + 128);
            wire.extend_from_slice(row.method.as_bytes());
            wire.push(b' ');
            wire.extend_from_slice(row.path.as_bytes());
            wire.extend_from_slice(b" HTTP/1.1\r\n");
            let mut has_host = false;
            for (k, v) in &row.headers {
                if k.eq_ignore_ascii_case("host") {
                    has_host = true;
                }
                wire.extend_from_slice(k.as_bytes());
                wire.extend_from_slice(b": ");
                wire.extend_from_slice(v.as_bytes());
                wire.extend_from_slice(b"\r\n");
            }
            if !has_host {
                wire.extend_from_slice(b"Host: 127.0.0.1\r\n");
            }
            wire.extend_from_slice(b"\r\n");
            let mut mreq = SpanReq::default();
            let bad_target = row.path.bytes().any(|b| b <= 0x20 || b >= 0x7f || matches!(b, b'<' | b'>' | b'"' | b'{' | b'}' | b'|' | b'\\' | b'^' | b'`'));
            let std_method = matches!(row.method.as_str(), "GET" | "HEAD" | "POST" | "PUT" | "DELETE" | "CONNECT" | "OPTIONS" | "TRACE" | "PATCH");
            let row_ok = match span::parse_request_secure_default(&wire, &mut mreq) {
                Err(marbhttp_header::span::SecureError::MalformedRequestTarget) if bad_target => {
                    rejected_rows += 1;
                    true
                }
                Err(marbhttp_header::span::SecureError::UnknownMethod) if !std_method => {
                    rejected_rows += 1;
                    true
                }
                Ok(SecureStatus::Complete(_)) if !bad_target && std_method => {
                    valid_rows += 1;
                    true
                }
                _ => false,
            };
            if !row_ok {
                ok = false;
                break;
            }
        }
        corpus_rows.len() >= 500 && valid_rows >= 450 && rejected_rows > 0 && ok
    });
    let srv_ok = srv.stop().is_ok();
    let probes_ok = get_ok && status_ok && gz_ok && zstd_ok && smug_ok && redir_ssrf_ok && resp_hdr_guard_ok && cookie_dom_ok && parity_helpers_ok && holdout_ok && srv_ok;
    let oracle_status = if !probes_ok { H2SpecStatus::Failed } else { py_status };
    r.httpbin_py_oracle = OracleReport { status: oracle_status, required: strict, detail: py_detail.clone() };
    r.check_all(
        s,
        &[
            ("httpbin_live_get_json", get_ok, "httpbin /get live probe"),
            ("httpbin_live_status_204", status_ok, "httpbin /status/204 live probe"),
            ("httpbin_live_gzip", gz_ok, "httpbin /gzip live probe"),
            ("httpbin_live_zstd", zstd_ok, "httpbin /zstd live probe"),
            ("httpbin_live_cl_te_reject_400", smug_ok, "httpbin CL+TE 400 probe"),
            ("httpbin_live_redirect_ssrf_reject_400", redir_ssrf_ok, "httpbin /redirect-to SSRF 400 probe"),
            ("httpbin_live_response_headers_guard_400", resp_hdr_guard_ok, "httpbin /response-headers guard 400 probe"),
            ("httpbin_live_cookie_domain_reject_400", cookie_dom_ok, "httpbin /cookies/set domain guard 400 probe"),
            ("httpbin_parity_helpers_differential", parity_helpers_ok, "httpbin_mh::parity differential helper checks"),
            ("httpbin_corpus_holdout_jsonl", holdout_ok, "bench/rattle-benchmark/corpus-holdout.jsonl conformance"),
            ("httpbin_live_server_clean_exit", srv_ok, "httpbin_mh server clean exit"),
        ],
    );
    match py_status {
        H2SpecStatus::Passed => r.check(s, "httpbin_live_python_suite", true, &py_detail),
        H2SpecStatus::Failed => r.check(s, "httpbin_live_python_suite", false, &py_detail),
        H2SpecStatus::MissingSkipped | H2SpecStatus::MissingFailed | H2SpecStatus::NotRun => r.skip(s, "httpbin_live_python_suite", &py_detail, strict),
    }
}
fn run_live_h1_qpack_wire_diff_oracle(r: &mut ConformanceReport) {
    let s = "live_oracle_wire_diff";
    let valid_h1 = bench::build_http_request_payloads("med", true);
    let mut h1_valid_ok = true;
    for (_, raw) in &valid_h1 {
        let mut mreq = SpanReq::default();
        let marb = span::parse_request_secure_default(raw, &mut mreq);
        let mut hp_hdrs = [httparse::EMPTY_HEADER; 64];
        let mut hp_req = httparse::Request::new(&mut hp_hdrs);
        let hp = hp_req.parse(raw);
        let mut nx_req = ntex_httparse::Request::default();
        let nx = nx_req.parse(raw);
        match (marb, hp, nx) {
            (Ok(SecureStatus::Complete(mo)), Ok(httparse::Status::Complete(hn)), Ok(ntex_httparse::Status::Complete(np))) => {
                if mo.consumed != hn || mo.header_count != hp_req.headers.len() || np == 0 || np > raw.len() {
                    h1_valid_ok = false;
                }
            }
            _ => h1_valid_ok = false,
        }
    }
    let h1_smug_ok = bench::SHARED_REJECT_H1_REQUESTS.iter().all(|(_, raw)| !h1_req_ok(raw));
    let qpack_pairs: &[(&[u8], &[u8])] = &[
        (b":method", b"POST"),
        (b":scheme", b"https"),
        (b":authority", b"diff.example.com"),
        (b":path", b"/v2/qpack?oracle=1"),
        (b"content-type", b"application/json"),
        (b"x-wire-diff", b"dynamic-table-value-0123456789"),
    ];
    let (mut qenc, mut qdec, mut qsc, mut es, mut fb) = (QpackEncoder::new(4096, true), QpackDecoder::new(4096, 8), QpackScratch::new(), Vec::new(), Vec::new());
    let mut qpack_diff_ok = true;
    for sid in [4u64, 8u64] {
        es.clear();
        fb.clear();
        qenc.encode_field_section(qpack_pairs, &mut fb, Some(&mut es));
        let decoded_ok = if !es.is_empty() {
            matches!(qdec.decode_field_section_or_block(sid, &fb, &mut qsc, 65_536), Ok(QpackDecodeStatus::Blocked { .. }))
                && qdec.feed_encoder_stream(&es).is_ok()
                && matches!(qdec.pop_unblocked(&mut qsc), Some(Ok((u, _))) if u == sid)
        } else {
            qdec.decode_field_section(&fb, &mut qsc, 65_536).is_ok()
        };
        if !decoded_ok || qsc.iter().collect::<Vec<_>>() != qpack_pairs {
            qpack_diff_ok = false;
        }
    }
    let all_ok = h1_valid_ok && h1_smug_ok && qpack_diff_ok;
    r.wire_diff_oracle = OracleReport {
        status: if all_ok { H2SpecStatus::Passed } else { H2SpecStatus::Failed },
        required: true,
        detail: format!("H1 differential vs httparse+ntex-httparse ({} valid, {} smuggling) + QPACK dynamic/blocked wire diff", valid_h1.len(), bench::SHARED_REJECT_H1_REQUESTS.len()),
    };
    r.check_all(
        s,
        &[
            ("h1_wire_diff_httparse_ntex_valid", h1_valid_ok, "H1 differential parity vs httparse + ntex-httparse"),
            ("h1_wire_diff_smuggling_rejected", h1_smug_ok, "H1 smuggling differential rejection"),
            ("qpack_wire_diff_dynamic_blocked", qpack_diff_ok, "QPACK dynamic/blocked-stream wire differential"),
        ],
    );
}
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct ConformanceCli {
    help: bool,
    strict: bool,
    require_external: bool,
    json: bool,
    corpora_dir: Option<PathBuf>,
}
fn parse_cli<I: IntoIterator<Item = S>, S: AsRef<str>>(args: I) -> Result<ConformanceCli, String> {
    let mut cli = ConformanceCli::default();
    parse_flags(args, |a, i, fl, inl| match fl {
        "-h" | "--help" if inl.is_none() => {
            cli.help = true;
            Ok(())
        }
        "--strict" if inl.is_none() => {
            cli.strict = true;
            Ok(())
        }
        "--require-external" if inl.is_none() => {
            cli.require_external = true;
            Ok(())
        }
        "--json" if inl.is_none() => {
            cli.json = true;
            Ok(())
        }
        "--corpora-dir" => {
            cli.corpora_dir = Some(PathBuf::from(take_flag_val(a, i, fl, inl)?));
            Ok(())
        }
        _ => Err(format!("unknown argument '{}'", a[*i])),
    })?;
    Ok(cli)
}
fn fname_str(p: &Path) -> &str {
    p.file_name().and_then(|n| n.to_str()).unwrap_or("")
}
fn sorted_paths(dir: &Path, pred: impl Fn(&Path) -> bool) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = fs::read_dir(dir).into_iter().flatten().flatten().map(|e| e.path()).filter(|p| pred(p)).collect();
    v.sort();
    v
}
fn run_hpack_test_case_corpus(r: &mut ConformanceReport, root: &Path) -> usize {
    let (s, mut stories, mut cases_ok, mut rt_stories, mut rt_cases) = ("corpora_hpack_test_case", 0usize, 0usize, 0usize, 0usize);
    let (mut enc, mut dec, mut sc, mut wire, mut ok) = (HpackEncoder::new(4096), HpackDecoder::default(), HeaderBlockScratch::new(), Vec::new(), true);
    let mut run_dir = |dir: &Path, prefix: &str, rt: bool| {
        for sf in sorted_paths(dir, |p| p.extension().and_then(|x| x.to_str()) == Some("json")) {
            let label = format!("{prefix}/{}", fname_str(&sf));
            let Ok(doc) = fs::read(&sf).map_err(|_| ()).and_then(|b| parse_json_bytes(&b).map_err(|_| ())) else {
                if rt {
                    rt_stories += 1;
                } else {
                    stories += 1;
                }
                r.check(s, &label, false, "unreadable or invalid HPACK JSON");
                continue;
            };
            let Some(cases) = doc.get("cases").and_then(JVal::as_arr) else {
                if rt {
                    rt_stories += 1;
                } else {
                    stories += 1;
                }
                r.check(s, &label, false, "missing cases array in HPACK JSON");
                continue;
            };
            if rt {
                rt_stories += 1;
            } else {
                stories += 1;
            }
            (enc, dec, ok) = (HpackEncoder::new(4096), HpackDecoder::default(), true);
            for c in cases {
                let Some(hdrs) = c.get("headers").and_then(JVal::as_arr) else { continue };
                let exp: Vec<(&[u8], &[u8])> = hdrs.iter().filter_map(|h| if let Some([(k, JVal::Str(v))]) = h.as_obj() { Some((k.as_bytes(), v.as_bytes())) } else { None }).collect();
                let w = if rt {
                    wire.clear();
                    enc.encode_into(&exp, &mut wire);
                    &wire[..]
                } else {
                    if let Some(sz) = c.get("header_table_size").and_then(JVal::as_i64)
                        && sz >= 0
                    {
                        dec.set_protocol_max_table_size(sz as usize);
                    }
                    let Some(wh) = c.get("wire").and_then(JVal::as_str) else { continue };
                    let Ok(w) = decode_hex(wh) else {
                        ok = false;
                        break;
                    };
                    wire = w;
                    &wire[..]
                };
                if dec.decode_into(w, &mut sc, 1_048_576).is_err() || sc.iter().collect::<Vec<_>>() != exp {
                    ok = false;
                    break;
                }
                if rt {
                    rt_cases += 1;
                } else {
                    cases_ok += 1;
                }
            }
            r.check(s, &label, ok, if rt { "HPACK RT mismatch" } else { "HPACK story mismatch" });
        }
    };
    for d in sorted_paths(root, |p| p.is_dir()) {
        let n = fname_str(&d);
        if !matches!(n, ".git" | "raw-data" | "util") {
            run_dir(&d, n, false);
        }
    }
    let raw_dir = root.join("raw-data");
    if raw_dir.is_dir() {
        run_dir(&raw_dir, "raw-data", true);
    }
    if stories + rt_stories > 0 && !r.quiet_stdout {
        println!("  [corpora] hpack-test-case: stories={stories} cases={cases_ok} raw_rt_stories={rt_stories} raw_rt_cases={rt_cases}");
    }
    stories + rt_stories
}
fn decode_base32_rfc4648(s: &str) -> Option<Vec<u8>> {
    let (mut out, mut acc, mut bits) = (Vec::new(), 0u32, 0u8);
    for b in s.bytes() {
        if b == b'=' {
            break;
        }
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'2'..=b'7' => b - b'2' + 26,
            _ => return None,
        };
        acc = (acc << 5) | u32::from(v);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Some(out)
}
fn parse_expected_decimal_millis(raw: &str) -> Option<i64> {
    let neg = raw.starts_with('-');
    let s = raw.strip_prefix('-').unwrap_or(raw);
    let (int_s, frac_s) = s.split_once('.').unwrap_or((s, ""));
    let int_v = int_s.parse::<i64>().ok()?;
    let mut frac_v = 0i64;
    for (idx, b) in frac_s.bytes().take(3).enumerate() {
        if !b.is_ascii_digit() {
            return None;
        }
        let mul = match idx {
            0 => 100,
            1 => 10,
            _ => 1,
        };
        frac_v += i64::from(b - b'0') * mul;
    }
    let mag = int_v.checked_mul(1000)?.checked_add(frac_v)?;
    Some(if neg { -mag } else { mag })
}
fn decode_sfv_display_string(raw: &[u8]) -> Option<String> {
    let mut out = Vec::with_capacity(raw.len());
    let mut i = 0usize;
    while i < raw.len() {
        let b = raw[i];
        if b == b'%' {
            let hi = *raw.get(i + 1)?;
            let lo = *raw.get(i + 2)?;
            if hi.is_ascii_uppercase() || lo.is_ascii_uppercase() {
                return None;
            }
            out.push((hex_nibble(hi)? << 4) | hex_nibble(lo)?);
            i += 3;
        } else if (0x20..=0x7e).contains(&b) && b != b'"' {
            out.push(b);
            i += 1;
        } else {
            return None;
        }
    }
    String::from_utf8(out).ok()
}
fn sfv_bare_matches_expected(bare: sfv::BareItem<'_>, exp: &JVal) -> bool {
    match (bare, exp) {
        (sfv::BareItem::Boolean(b), JVal::Bool(eb)) => b == *eb,
        (sfv::BareItem::Integer(v), JVal::Num(ns)) => ns.parse::<i64>().ok() == Some(v),
        (sfv::BareItem::Decimal(v), JVal::Num(ns)) => parse_expected_decimal_millis(ns) == Some(v),
        (sfv::BareItem::String(raw), JVal::Str(es)) => {
            let mut unesc = Vec::with_capacity(raw.len());
            sfv::unescape_string(raw, &mut unesc).is_ok() && unesc == es.as_bytes()
        }
        (sfv::BareItem::Token(t), JVal::Obj(_)) => exp.get("__type").and_then(JVal::as_str) == Some("token") && exp.get("value").and_then(JVal::as_str).is_some_and(|v| v.as_bytes() == t),
        (sfv::BareItem::Date(d), JVal::Obj(_)) => exp.get("__type").and_then(JVal::as_str) == Some("date") && exp.get("value").and_then(JVal::as_i64) == Some(d),
        (sfv::BareItem::ByteSequence(b64), JVal::Obj(_)) => {
            exp.get("__type").and_then(JVal::as_str) == Some("binary")
                && exp.get("value").and_then(JVal::as_str).and_then(decode_base32_rfc4648).is_some_and(|eb| {
                    if b64.is_empty() {
                        eb.is_empty()
                    } else {
                        let mut dec = vec![0u8; b64.len() + 4];
                        base64::decode_standard_ct(b64, &mut dec).is_some_and(|(n, bad)| bad == 0 && dec[..n] == eb)
                    }
                })
        }
        (sfv::BareItem::DisplayString(raw), JVal::Obj(_)) => {
            exp.get("__type").and_then(JVal::as_str) == Some("displaystring") && exp.get("value").and_then(JVal::as_str).is_some_and(|ev| decode_sfv_display_string(raw).as_deref() == Some(ev))
        }
        _ => false,
    }
}
fn sfv_dedup_params<'a>(params: sfv::Params<'a>) -> Vec<(&'a [u8], sfv::BareItem<'a>)> {
    let mut out: Vec<(&'a [u8], sfv::BareItem<'a>)> = Vec::new();
    for (k, v) in params.iter() {
        if let Some(slot) = out.iter_mut().find(|(ek, _)| *ek == k) {
            slot.1 = v;
        } else {
            out.push((k, v));
        }
    }
    out
}
fn sfv_params_match_expected(params: sfv::Params<'_>, exp: &JVal) -> bool {
    let Some(arr) = exp.as_arr() else { return false };
    let got = sfv_dedup_params(params);
    got.len() == arr.len() && got.iter().zip(arr).all(|((k, v), pair)| pair.as_arr().is_some_and(|p| p.len() == 2 && p[0].as_str().is_some_and(|ek| ek.as_bytes() == *k) && sfv_bare_matches_expected(*v, &p[1])))
}
fn sfv_item_matches_expected(item: sfv::Item<'_>, exp: &JVal) -> bool {
    exp.as_arr().is_some_and(|a| a.len() == 2 && sfv_bare_matches_expected(item.bare, &a[0]) && sfv_params_match_expected(item.params, &a[1]))
}
fn sfv_member_matches_expected(member: sfv::ListMember<'_>, exp: &JVal) -> bool {
    match member {
        sfv::ListMember::Item(it) => sfv_item_matches_expected(it, exp),
        sfv::ListMember::InnerList(il) => exp.as_arr().is_some_and(|a| {
            a.len() == 2
                && a[0].as_arr().is_some_and(|items| {
                    let parsed: Vec<_> = il.iter().collect();
                    parsed.len() == items.len() && parsed.into_iter().zip(items).all(|(it, e)| sfv_item_matches_expected(it, e))
                })
                && sfv_params_match_expected(il.params, &a[1])
        }),
    }
}
fn sfv_encode_bare_parsed(bare: sfv::BareItem<'_>, out: &mut Vec<u8>) -> Result<(), sfv::SfvError> {
    let item = sfv::Item { bare, params: sfv::parse_item(b"1").unwrap().params };
    item.encode_parsed(out).map(|_| ())
}
fn sfv_encode_dedup_params(params: sfv::Params<'_>, out: &mut Vec<u8>) -> Result<(), sfv::SfvError> {
    for (k, v) in sfv_dedup_params(params) {
        out.push(b';');
        out.extend_from_slice(k);
        if v != sfv::BareItem::Boolean(true) {
            out.push(b'=');
            sfv_encode_bare_parsed(v, out)?;
        }
    }
    Ok(())
}
fn sfv_encode_canonical_member(member: sfv::ListMember<'_>, out: &mut Vec<u8>) -> Result<(), sfv::SfvError> {
    match member {
        sfv::ListMember::Item(it) => {
            sfv_encode_bare_parsed(it.bare, out)?;
            sfv_encode_dedup_params(it.params, out)
        }
        sfv::ListMember::InnerList(il) => {
            out.push(b'(');
            for (i, it) in il.iter().enumerate() {
                if i > 0 {
                    out.push(b' ');
                }
                sfv_encode_bare_parsed(it.bare, out)?;
                sfv_encode_dedup_params(it.params, out)?;
            }
            out.push(b')');
            sfv_encode_dedup_params(il.params, out)
        }
    }
}
fn sfv_encode_canonical_dict(entries: &[(&[u8], sfv::ListMember<'_>)], out: &mut Vec<u8>) -> Result<(), sfv::SfvError> {
    let mut dedup: Vec<(&[u8], sfv::ListMember<'_>)> = Vec::with_capacity(entries.len());
    for &(k, m) in entries {
        if let Some(slot) = dedup.iter_mut().find(|(ek, _)| *ek == k) {
            slot.1 = m;
        } else {
            dedup.push((k, m));
        }
    }
    for (i, &(k, m)) in dedup.iter().enumerate() {
        if i > 0 {
            out.extend_from_slice(b", ");
        }
        out.extend_from_slice(k);
        match m {
            sfv::ListMember::Item(it) if it.bare == sfv::BareItem::Boolean(true) => sfv_encode_dedup_params(it.params, out)?,
            other => {
                out.push(b'=');
                sfv_encode_canonical_member(other, out)?;
            }
        }
    }
    Ok(())
}
fn sfv_is_valid_key(k: &[u8]) -> bool {
    !k.is_empty() && (k[0].is_ascii_lowercase() || k[0] == b'*') && k[1..].iter().all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-' | b'.' | b'*'))
}
fn sfv_is_valid_token(t: &[u8]) -> bool {
    !t.is_empty()
        && (t[0].is_ascii_alphabetic() || t[0] == b'*')
        && t[1..].iter().all(|&b| matches!(b, b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~' | b':' | b'/' | b'0'..=b'9' | b'A'..=b'Z' | b'a'..=b'z'))
}
fn parse_sfv_decimal_rounded(raw: &str) -> Option<i64> {
    let neg = raw.starts_with('-');
    let s = raw.strip_prefix('-').or_else(|| raw.strip_prefix('+')).unwrap_or(raw);
    let (mant, exp) = match s.find(['e', 'E']) {
        Some(pos) => (&s[..pos], s[pos + 1..].parse::<i32>().ok()?),
        None => (s, 0i32),
    };
    let (int_s, frac_s) = mant.split_once('.').unwrap_or((mant, ""));
    if (int_s.is_empty() && frac_s.is_empty()) || !int_s.bytes().all(|b| b.is_ascii_digit()) || !frac_s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let mut digits = Vec::with_capacity(int_s.len() + frac_s.len());
    digits.extend(int_s.bytes().map(|b| b - b'0'));
    digits.extend(frac_s.bytes().map(|b| b - b'0'));
    let Some(first_nz) = digits.iter().position(|&d| d != 0) else {
        return Some(0);
    };
    let digits = &digits[first_nz..];
    let shift = exp.checked_sub(i32::try_from(frac_s.len()).ok()?)?.checked_add(3)?;
    const MAX_DEC: u128 = 999_999_999_999_999;
    let scaled: u128 = if shift >= 0 {
        let mut v = 0u128;
        for &d in digits {
            v = v.checked_mul(10)?.checked_add(u128::from(d))?;
            if v > MAX_DEC {
                return None;
            }
        }
        for _ in 0..shift {
            v = v.checked_mul(10)?;
            if v > MAX_DEC {
                return None;
            }
        }
        v
    } else {
        let drop = usize::try_from(-shift).ok()?;
        let keep = digits.len().saturating_sub(drop);
        let mut v = 0u128;
        for &d in &digits[..keep] {
            v = v.checked_mul(10)?.checked_add(u128::from(d))?;
            if v > MAX_DEC {
                return None;
            }
        }
        let first_dropped = if drop > digits.len() { 0 } else { digits[keep] };
        let rest_nonzero = if drop > digits.len() { true } else { digits[keep + 1..].iter().any(|&d| d != 0) };
        let round_up = first_dropped > 5 || (first_dropped == 5 && (rest_nonzero || (v & 1) == 1));
        let v = if round_up { v + 1 } else { v };
        if v > MAX_DEC {
            return None;
        }
        v
    };
    let scaled_i = i64::try_from(scaled).ok()?;
    Some(if neg && scaled_i != 0 { -scaled_i } else { scaled_i })
}
fn sfv_encode_expected_bare(v: &JVal, out: &mut Vec<u8>) -> Result<(), ()> {
    match v {
        JVal::Bool(b) => {
            out.extend_from_slice(if *b { b"?1" } else { b"?0" });
            Ok(())
        }
        JVal::Num(n) => {
            if n.contains('.') || n.contains('e') || n.contains('E') {
                let scaled_i = parse_sfv_decimal_rounded(n).ok_or(())?;
                sfv::encode_item(sfv::BareItem::Decimal(scaled_i), &[], out).map(|_| ()).map_err(|_| ())
            } else {
                let iv: i64 = n.parse().map_err(|_| ())?;
                if !(-999_999_999_999_999..=999_999_999_999_999).contains(&iv) {
                    return Err(());
                }
                sfv::encode_item(sfv::BareItem::Integer(iv), &[], out).map(|_| ()).map_err(|_| ())
            }
        }
        JVal::Str(s) => {
            if !s.bytes().all(|b| (0x20..=0x7e).contains(&b)) {
                return Err(());
            }
            sfv::encode_item(sfv::BareItem::String(s.as_bytes()), &[], out).map(|_| ()).map_err(|_| ())
        }
        JVal::Obj(_) => {
            let ty = v.get("__type").and_then(JVal::as_str).ok_or(())?;
            match ty {
                "token" => {
                    let tok = v.get("value").and_then(JVal::as_str).ok_or(())?;
                    if !sfv_is_valid_token(tok.as_bytes()) {
                        return Err(());
                    }
                    sfv::encode_item(sfv::BareItem::Token(tok.as_bytes()), &[], out).map(|_| ()).map_err(|_| ())
                }
                "binary" => {
                    let b32 = v.get("value").and_then(JVal::as_str).ok_or(())?;
                    let raw = decode_base32_rfc4648(b32).ok_or(())?;
                    let mut b64 = vec![0u8; raw.len().div_ceil(3) * 4 + 4];
                    let n = base64::encode_standard(&raw, &mut b64);
                    sfv::encode_item(sfv::BareItem::ByteSequence(&b64[..n]), &[], out).map(|_| ()).map_err(|_| ())
                }
                "date" => {
                    let ts = match v.get("value") {
                        Some(JVal::Num(n)) => n.parse::<i64>().map_err(|_| ())?,
                        _ => return Err(()),
                    };
                    if !(-999_999_999_999_999..=999_999_999_999_999).contains(&ts) {
                        return Err(());
                    }
                    sfv::encode_item(sfv::BareItem::Date(ts), &[], out).map(|_| ()).map_err(|_| ())
                }
                "displaystring" => {
                    let ds = v.get("value").and_then(JVal::as_str).ok_or(())?;
                    let mut enc = Vec::with_capacity(ds.len() + 8);
                    for &b in ds.as_bytes() {
                        if b == b'%' || b == b'"' || !(0x20..=0x7e).contains(&b) {
                            const HEX: &[u8; 16] = b"0123456789abcdef";
                            enc.push(b'%');
                            enc.push(HEX[(b >> 4) as usize]);
                            enc.push(HEX[(b & 0x0f) as usize]);
                        } else {
                            enc.push(b);
                        }
                    }
                    sfv::encode_item(sfv::BareItem::DisplayString(&enc), &[], out).map(|_| ()).map_err(|_| ())
                }
                _ => Err(()),
            }
        }
        _ => Err(()),
    }
}
fn sfv_encode_expected_params(params: &JVal, out: &mut Vec<u8>) -> Result<(), ()> {
    let arr = params.as_arr().ok_or(())?;
    let mut dedup: Vec<(&[u8], &JVal)> = Vec::with_capacity(arr.len());
    for entry in arr {
        let pair = entry.as_arr().filter(|p| p.len() == 2).ok_or(())?;
        let k = pair[0].as_str().ok_or(())?.as_bytes();
        if !sfv_is_valid_key(k) {
            return Err(());
        }
        if let Some(slot) = dedup.iter_mut().find(|(ek, _)| *ek == k) {
            slot.1 = &pair[1];
        } else {
            dedup.push((k, &pair[1]));
        }
    }
    for (k, v) in dedup {
        out.push(b';');
        out.extend_from_slice(k);
        if !matches!(v, JVal::Bool(true)) {
            out.push(b'=');
            sfv_encode_expected_bare(v, out)?;
        }
    }
    Ok(())
}
fn sfv_encode_expected_item(item: &JVal, out: &mut Vec<u8>) -> Result<(), ()> {
    let pair = item.as_arr().filter(|p| p.len() == 2).ok_or(())?;
    sfv_encode_expected_bare(&pair[0], out)?;
    sfv_encode_expected_params(&pair[1], out)
}
fn sfv_encode_expected_member(member: &JVal, out: &mut Vec<u8>) -> Result<(), ()> {
    let pair = member.as_arr().filter(|p| p.len() == 2).ok_or(())?;
    if let Some(inner) = pair[0].as_arr() {
        out.push(b'(');
        for (i, it) in inner.iter().enumerate() {
            if i > 0 {
                out.push(b' ');
            }
            sfv_encode_expected_item(it, out)?;
        }
        out.push(b')');
        sfv_encode_expected_params(&pair[1], out)
    } else {
        sfv_encode_expected_bare(&pair[0], out)?;
        sfv_encode_expected_params(&pair[1], out)
    }
}
fn sfv_encode_expected_json(hty: &str, expected: &JVal, out: &mut Vec<u8>) -> Result<(), ()> {
    match hty {
        "item" => sfv_encode_expected_item(expected, out),
        "list" => {
            let arr = expected.as_arr().ok_or(())?;
            for (i, m) in arr.iter().enumerate() {
                if i > 0 {
                    out.extend_from_slice(b", ");
                }
                sfv_encode_expected_member(m, out)?;
            }
            Ok(())
        }
        "dictionary" => {
            let arr = expected.as_arr().ok_or(())?;
            let mut dedup: Vec<(&[u8], &JVal)> = Vec::with_capacity(arr.len());
            for entry in arr {
                let pair = entry.as_arr().filter(|p| p.len() == 2).ok_or(())?;
                let k = pair[0].as_str().ok_or(())?.as_bytes();
                if !sfv_is_valid_key(k) {
                    return Err(());
                }
                if let Some(slot) = dedup.iter_mut().find(|(ek, _)| *ek == k) {
                    slot.1 = &pair[1];
                } else {
                    dedup.push((k, &pair[1]));
                }
            }
            for (i, (k, m)) in dedup.into_iter().enumerate() {
                if i > 0 {
                    out.extend_from_slice(b", ");
                }
                out.extend_from_slice(k);
                let m_pair = m.as_arr().filter(|p| p.len() == 2).ok_or(())?;
                if matches!(m_pair[0], JVal::Bool(true)) {
                    sfv_encode_expected_params(&m_pair[1], out)?;
                } else {
                    out.push(b'=');
                    sfv_encode_expected_member(m, out)?;
                }
            }
            Ok(())
        }
        _ => Err(()),
    }
}
fn run_structured_fields_corpus(r: &mut ConformanceReport, root: &Path) -> usize {
    let (s, mut files_checked, mut cases_checked, mut ser_cases_checked) = ("corpora_structured_fields", 0usize, 0usize, 0usize);
    for path in sorted_paths(root, |p| p.is_file() && p.extension().and_then(|x| x.to_str()) == Some("json")) {
        let fname = fname_str(&path);
        let Ok(raw) = fs::read(&path) else { continue };
        let Ok(val) = parse_json_bytes(&raw) else {
            r.check(s, fname, false, "bad JSON");
            continue;
        };
        let Some(arr) = val.as_arr() else { continue };
        let def_ty = if fname.contains("dict") {
            "dictionary"
        } else if fname.contains("list") {
            "list"
        } else {
            "item"
        };
        let ok = arr.iter().all(|item| {
            let (hty, mf, cf) =
                (item.get("header_type").and_then(JVal::as_str).unwrap_or(def_ty), item.get("must_fail").and_then(JVal::as_bool).unwrap_or(false), item.get("can_fail").and_then(JVal::as_bool).unwrap_or(false));
            let canon_expected = item.get("canonical").and_then(JVal::as_arr).map(|c| c.iter().filter_map(JVal::as_str).collect::<Vec<_>>().join(", "));
            let exp_val = item.get("expected");
            let Some(lines) = item.get("raw").and_then(JVal::as_arr) else {
                let Some(exp) = exp_val else { return false };
                let mut ser = Vec::new();
                let enc = sfv_encode_expected_json(hty, exp, &mut ser);
                let res = match enc {
                    Err(()) => mf || cf,
                    Ok(()) => !mf && canon_expected.as_ref().is_none_or(|c| ser == c.as_bytes()),
                };
                if res {
                    cases_checked += 1;
                    ser_cases_checked += 1;
                }
                return res;
            };
            let wire = lines.iter().filter_map(JVal::as_str).collect::<Vec<_>>().join(", ");
            let wb = wire.as_bytes();
            let check_res = match hty {
                "dictionary" => {
                    let parsed: Result<Vec<_>, _> = sfv::parse_dict(wb).collect();
                    match parsed {
                        Err(_) => mf || cf,
                        Ok(entries) => {
                            if mf {
                                return false;
                            }
                            let mut dedup: Vec<(&[u8], sfv::ListMember<'_>)> = Vec::with_capacity(entries.len());
                            for &(k, m) in &entries {
                                if let Some(slot) = dedup.iter_mut().find(|(ek, _)| *ek == k) {
                                    slot.1 = m;
                                } else {
                                    dedup.push((k, m));
                                }
                            }
                            let val_ok = exp_val.and_then(JVal::as_arr).is_none_or(|ea| {
                                dedup.len() == ea.len()
                                    && dedup.iter().zip(ea).all(|((k, m), ep)| ep.as_arr().is_some_and(|p| p.len() == 2 && p[0].as_str().is_some_and(|ek| ek.as_bytes() == *k) && sfv_member_matches_expected(*m, &p[1])))
                            });
                            let mut ser = Vec::new();
                            let ser_ok = sfv_encode_canonical_dict(&entries, &mut ser).is_ok()
                                && canon_expected.as_ref().is_none_or(|c| ser == c.as_bytes())
                                && sfv::parse_dict(&ser).collect::<Result<Vec<_>, _>>().is_ok_and(|re| {
                                    let mut ser2 = Vec::new();
                                    sfv_encode_canonical_dict(&re, &mut ser2).is_ok() && ser2 == ser
                                });
                            let prio_ok = {
                                let (h2p, h3p) = (StreamPriority::try_parse(wb), H3Priority::parse(wb));
                                h2p.map(|p| (p.urgency, p.incremental)) == h3p.map(|p| (p.urgency, p.incremental))
                                    && match (h2p, h3p) {
                                        (Some(p2), Some(p3)) => {
                                            let (mut b2, mut b3) = (Vec::new(), Vec::new());
                                            p2.encode(&mut b2).is_ok() && p3.encode(&mut b3).is_ok() && b2 == b3 && StreamPriority::try_parse(&b2) == Some(p2) && H3Priority::parse(&b3) == Some(p3)
                                        }
                                        _ => true,
                                    }
                            };
                            val_ok && ser_ok && prio_ok
                        }
                    }
                }
                "list" => {
                    let parsed: Result<Vec<_>, _> = sfv::parse_list(wb).collect();
                    match parsed {
                        Err(_) => mf || cf,
                        Ok(members) => {
                            if mf {
                                return false;
                            }
                            let val_ok = exp_val.and_then(JVal::as_arr).is_none_or(|ea| members.len() == ea.len() && members.iter().zip(ea).all(|(m, e)| sfv_member_matches_expected(*m, e)));
                            let mut ser = Vec::new();
                            let enc_ok = members
                                .iter()
                                .enumerate()
                                .try_for_each(|(i, &m)| {
                                    if i > 0 {
                                        ser.extend_from_slice(b", ");
                                    }
                                    sfv_encode_canonical_member(m, &mut ser)
                                })
                                .is_ok();
                            let ser_ok = enc_ok
                                && canon_expected.as_ref().is_none_or(|c| ser == c.as_bytes())
                                && sfv::parse_list(&ser).collect::<Result<Vec<_>, _>>().is_ok_and(|re| {
                                    let mut ser2 = Vec::new();
                                    re.iter()
                                        .enumerate()
                                        .try_for_each(|(i, &m)| {
                                            if i > 0 {
                                                ser2.extend_from_slice(b", ");
                                            }
                                            sfv_encode_canonical_member(m, &mut ser2)
                                        })
                                        .is_ok()
                                        && ser2 == ser
                                });
                            val_ok && ser_ok
                        }
                    }
                }
                "item" => match sfv::parse_item(wb) {
                    Err(_) => mf || cf,
                    Ok(it) => {
                        if mf {
                            return false;
                        }
                        let val_ok = exp_val.is_none_or(|e| sfv_item_matches_expected(it, e));
                        let mut ser = Vec::new();
                        let ser_ok = sfv_encode_canonical_member(sfv::ListMember::Item(it), &mut ser).is_ok()
                            && canon_expected.as_ref().is_none_or(|c| ser == c.as_bytes())
                            && sfv::parse_item(&ser).is_ok_and(|re| {
                                let mut ser2 = Vec::new();
                                sfv_encode_canonical_member(sfv::ListMember::Item(re), &mut ser2).is_ok() && ser2 == ser
                            });
                        val_ok && ser_ok
                    }
                },
                _ => true,
            };
            if check_res {
                cases_checked += 1;
            }
            check_res
        });
        files_checked += 1;
        r.check(s, fname, ok, "structured-field-tests value/canonical mismatch");
    }
    let ser_dir = root.join("serialisation-tests");
    if ser_dir.is_dir() {
        for path in sorted_paths(&ser_dir, |p| p.is_file() && p.extension().and_then(|x| x.to_str()) == Some("json")) {
            let fname = fname_str(&path);
            let label = format!("serialisation-tests/{fname}");
            let Ok(raw) = fs::read(&path) else { continue };
            let Ok(val) = parse_json_bytes(&raw) else {
                r.check(s, &label, false, "bad serialisation-tests JSON");
                continue;
            };
            let Some(arr) = val.as_arr() else { continue };
            let def_ty = if fname.contains("dict") {
                "dictionary"
            } else if fname.contains("list") {
                "list"
            } else {
                "item"
            };
            let ok = arr.iter().all(|item| {
                let hty = item.get("header_type").and_then(JVal::as_str).unwrap_or(def_ty);
                let mf = item.get("must_fail").and_then(JVal::as_bool).unwrap_or(false);
                let cf = item.get("can_fail").and_then(JVal::as_bool).unwrap_or(false);
                let canon_expected = item.get("canonical").and_then(JVal::as_arr).map(|c| c.iter().filter_map(JVal::as_str).collect::<Vec<_>>().join(", "));
                let Some(exp) = item.get("expected") else { return false };
                let mut ser = Vec::new();
                let res = match sfv_encode_expected_json(hty, exp, &mut ser) {
                    Err(()) => mf || cf,
                    Ok(()) => {
                        if mf {
                            false
                        } else {
                            let canon_ok = canon_expected.as_ref().is_none_or(|c| ser == c.as_bytes());
                            let rt_ok = match hty {
                                "dictionary" => sfv::parse_dict(&ser).collect::<Result<Vec<_>, _>>().is_ok(),
                                "list" => sfv::parse_list(&ser).collect::<Result<Vec<_>, _>>().is_ok(),
                                "item" => sfv::parse_item(&ser).is_ok(),
                                _ => true,
                            };
                            canon_ok && rt_ok
                        }
                    }
                };
                if res {
                    cases_checked += 1;
                    ser_cases_checked += 1;
                }
                res
            });
            files_checked += 1;
            r.check(s, &label, ok, "structured-field-tests serialisation mismatch");
        }
    }
    if cases_checked > 0 && !r.quiet_stdout {
        println!("  [corpora] structured-field-tests: files={files_checked} cases={cases_checked} serialisation_cases={ser_cases_checked}");
    }
    cases_checked
}
fn run_wpt_url_corpus(r: &mut ConformanceReport, path: &Path) -> usize {
    let (s, Ok(raw)) = ("corpora_wpt_url", fs::read(path)) else { return 0 };
    let Ok(val) = parse_json_bytes(&raw) else {
        r.check(s, "parse_urltestdata_json", false, "bad WPT JSON");
        return 0;
    };
    let (Some(arr), mut checked, mut abs_checked, mut parity_ok, mut rfc3986_ok) = (val.as_arr(), 0usize, 0usize, true, true) else { return 0 };
    for it in arr {
        let Some(inp) = it.get("input").and_then(JVal::as_str) else { continue };
        let (b, no_base, fast) = (inp.as_bytes(), matches!(it.get("base"), None | Some(JVal::Null)), parse_target_bytes(inp.as_bytes()));
        if fast != marbhttp_header_secure::uri::parse_target_bytes(b)
            || parse_authority_bytes(b) != marbhttp_header_secure::uri::parse_authority_bytes(b)
            || u32::try_from(b.len()).is_ok_and(|len| fast.is_ok() && parse_target_with_browser(b, Span { off: 0, len }, true) != fast)
        {
            parity_ok = false;
        }
        let is_failure = it.get("failure").and_then(JVal::as_bool) == Some(true);
        if no_base {
            if let Ok(t) = fast {
                if t.form() == TargetForm::Absolute {
                    let raw_pct = t.authority().is_some_and(|a| a.host_unbracketed(b).contains(&b'%'));
                    if is_failure {
                        if !t.scheme_slice(b).is_some_and(|sc| sc.eq_ignore_ascii_case(b"file")) && !raw_pct {
                            rfc3986_ok = false;
                        }
                    } else {
                        abs_checked += 1;
                        let sch = it
                            .get("protocol")
                            .and_then(JVal::as_str)
                            .and_then(|p| p.strip_suffix(':'))
                            .or_else(|| it.get("scheme").and_then(JVal::as_str))
                            .is_none_or(|x| t.scheme_slice(b).is_some_and(|sc| sc.eq_ignore_ascii_case(x.as_bytes())));
                        let port = it.get("port").and_then(JVal::as_str).filter(|p| !p.is_empty()).and_then(|p| p.parse::<u16>().ok()).is_none_or(|p| t.authority().and_then(|a| a.port) == Some(p));
                        let q = it.get("search").and_then(JVal::as_str).and_then(|q| q.strip_prefix('?')).filter(|q| !inp.contains('\'') || !q.contains("%27")).is_none_or(|q| t.query_slice(b) == Some(q.as_bytes()));
                        let h = it
                            .get("hostname")
                            .and_then(JVal::as_str)
                            .or_else(|| it.get("host").and_then(JVal::as_str))
                            .filter(|h| !raw_pct && !h.is_empty() && h.is_ascii() && !h.starts_with('[') && !h.contains('%'))
                            .is_none_or(|h| t.authority().is_some_and(|a| a.host_unbracketed(b).eq_ignore_ascii_case(h.as_bytes())));
                        let p = it
                            .get("pathname")
                            .and_then(JVal::as_str)
                            .filter(|p| !p.is_empty() && p.starts_with('/') && p.is_ascii() && !inp.contains('\\') && !inp.contains("/.") && !inp.contains('%') && !p.contains('%'))
                            .is_none_or(|p| {
                                let tp = t.path_slice(b).unwrap_or(b"");
                                tp == p.as_bytes() || (tp.is_empty() && p == "/")
                            });
                        if !(sch && port && q && h && p) {
                            rfc3986_ok = false;
                        }
                    }
                }
            } else if !is_failure {
                // Valid pure-RFC3986 http(s) URLs with no WHATWG-only quirks (empty DNS labels or legacy hex/octal/shorthand IPv4) must never be silently skipped on Err.
                let host = inp.strip_prefix("http://").or_else(|| inp.strip_prefix("https://")).map(|rest| rest.split(['/', '?', ':']).next().unwrap_or(""));
                let is_whatwg_legacy_host = host.is_none_or(|h| {
                    if h.is_empty() || h.starts_with('.') || h.contains("..") {
                        return true;
                    }
                    let trimmed = h.strip_suffix('.').unwrap_or(h);
                    let (mut count, mut all_num_or_hex, mut has_lead_zero_or_hex) = (0usize, true, false);
                    for lbl in trimmed.split('.') {
                        count += 1;
                        let is_hex = lbl.starts_with("0x") || lbl.starts_with("0X");
                        let is_lead_zero_dec = lbl.len() > 1 && lbl.starts_with('0') && lbl.bytes().all(|c| c.is_ascii_digit());
                        if is_hex || is_lead_zero_dec {
                            has_lead_zero_or_hex = true;
                        }
                        if !is_hex && !lbl.bytes().all(|c| c.is_ascii_digit()) {
                            all_num_or_hex = false;
                        }
                    }
                    has_lead_zero_or_hex || (all_num_or_hex && count != 4)
                });
                let is_pure_rfc3986_http = !is_whatwg_legacy_host
                    && b.iter().all(|&c| (0x21..=0x7e).contains(&c) && !matches!(c, b'\\' | b'<' | b'>' | b'"' | b'{' | b'}' | b'|' | b'^' | b'`' | b'#'))
                    && !inp.contains('@')
                    && !inp.contains('%')
                    && !inp.contains('[');
                if is_pure_rfc3986_http {
                    abs_checked += 1;
                    rfc3986_ok = false;
                }
            }
        }
        checked += 1;
    }
    r.check(s, "wpt_urltestdata_parity", checked > 0 && parity_ok && rfc3986_ok, "WPT urltestdata failed");
    if checked > 0 && !r.quiet_stdout {
        println!("  [corpora] wpt-url: cases={checked} rfc3986_abs_checked={abs_checked}");
    }
    checked
}
type QifsBlock = Vec<(Vec<u8>, Vec<u8>)>;
fn decode_qifs_interop_stream(raw: &[u8], cap: usize, max_blocked: u64, expected: &[QifsBlock]) -> bool {
    let (mut dec, mut sc, mut enc_buf, mut pos, mut decoded) = (QpackDecoder::new(cap, max_blocked), QpackScratch::new(), Vec::new(), 0usize, 0usize);
    if cap > 0 {
        let mut init = Vec::new();
        encode_encoder_instruction(&QpackEncoderInstruction::SetDynamicTableCapacity(cap as u64), false, &mut init);
        if dec.feed_encoder_stream(&init) != Ok(init.len()) {
            return false;
        }
    }
    let chk = |sid: u64, sc: &QpackScratch| {
        sid.checked_sub(1).and_then(|i| expected.get(i as usize)).is_some_and(|exp| sc.len() == exp.len() && sc.iter().zip(exp).all(|((k, v), (ek, ev))| k == ek.as_slice() && v == ev.as_slice()))
    };
    while pos + 12 <= raw.len() {
        let (sid, len) = (u64::from_be_bytes(raw[pos..pos + 8].try_into().unwrap()), u32::from_be_bytes(raw[pos + 8..pos + 12].try_into().unwrap()) as usize);
        let Some(pl) = raw.get(pos + 12..pos + 12 + len) else { return false };
        pos += 12 + len;
        if sid == 0 {
            enc_buf.extend_from_slice(pl);
            let Ok(n) = dec.feed_encoder_stream(&enc_buf) else { return false };
            enc_buf.drain(..n);
            while let Some(res) = dec.pop_unblocked(&mut sc) {
                let Ok((u, _)) = res else { return false };
                if !chk(u, &sc) {
                    return false;
                }
                decoded += 1;
            }
        } else {
            match dec.decode_field_section_or_block(sid, pl, &mut sc, 1_048_576) {
                Ok(QpackDecodeStatus::Decoded(_)) => {
                    if !chk(sid, &sc) {
                        return false;
                    }
                    decoded += 1;
                }
                Ok(QpackDecodeStatus::Blocked { .. }) => {}
                Err(_) => return false,
            }
        }
    }
    pos == raw.len() && enc_buf.is_empty() && decoded == expected.len() && dec.blocked_stream_count() == 0
}
fn run_qifs_corpus(r: &mut ConformanceReport, root: &Path) -> usize {
    let (s, qdir, mut blocks_ok, mut files_ok, mut interop_ok, mut exp_map) =
        ("corpora_qifs", if root.join("qifs").is_dir() { root.join("qifs") } else { root.to_path_buf() }, 0usize, 0usize, 0usize, HashMap::<String, Vec<QifsBlock>>::new());
    for f in sorted_paths(&qdir, |p| p.extension().and_then(|x| x.to_str()) == Some("qif")) {
        let Ok(text) = fs::read_to_string(&f) else { continue };
        let ((mut enc, mut dec, mut sc, mut es, mut blk), (mut cur, mut blocks, mut ok)) =
            ((QpackEncoder::new(4096, true), QpackDecoder::new(4096, 0), QpackScratch::new(), Vec::new(), Vec::new()), (Vec::<(Vec<u8>, Vec<u8>)>::new(), Vec::new(), true));
        let mut flush = |pairs: &mut Vec<(Vec<u8>, Vec<u8>)>, blocks: &mut Vec<QifsBlock>| -> bool {
            if pairs.is_empty() {
                return true;
            }
            let refs: Vec<(&[u8], &[u8])> = pairs.iter().map(|(k, v)| (k.as_slice(), v.as_slice())).collect();
            es.clear();
            blk.clear();
            enc.encode_field_section(&refs, &mut blk, Some(&mut es));
            let eq = (es.is_empty() || dec.feed_encoder_stream(&es).is_ok())
                && dec.decode_field_section(&blk, &mut sc, 1_048_576).is_ok()
                && sc.headers().iter().map(|h| (h.name.as_slice(sc.buffer()), h.value.as_slice(sc.buffer()))).collect::<Vec<_>>() == refs;
            blocks.push(std::mem::take(pairs));
            eq
        };
        for line in text.lines().map(|l| l.trim_end_matches('\r')) {
            if line.is_empty() {
                if !flush(&mut cur, &mut blocks) {
                    ok = false;
                    break;
                }
                blocks_ok += 1;
            } else if !line.starts_with('#')
                && let Some((k, v)) = line.split_once('\t')
            {
                cur.push((k.as_bytes().to_vec(), v.as_bytes().to_vec()));
            }
        }
        if ok && !cur.is_empty() {
            if flush(&mut cur, &mut blocks) {
                blocks_ok += 1;
            } else {
                ok = false;
            }
        }
        if let Some(stem) = f.file_stem().and_then(|n| n.to_str()) {
            exp_map.insert(stem.to_string(), blocks);
        }
        files_ok += 1;
        r.check(s, fname_str(&f), ok, "QPACK QIF mismatch");
    }
    let enc_dir = root.join("encoded").join("qpack-05");
    if enc_dir.is_dir() {
        for impl_dir in sorted_paths(&enc_dir, |p| p.is_dir()) {
            let impl_name = fname_str(&impl_dir);
            for sf in sorted_paths(&impl_dir, |p| p.is_file()) {
                let fname = fname_str(&sf);
                let Some((prefix, suffix)) = fname.split_once(".out.") else { continue };
                let parts: Vec<&str> = suffix.split('.').collect();
                let (Some(cap), Some(blk), Some(exp), Ok(raw)) =
                    (parts.first().and_then(|x| x.parse().ok()), parts.get(1).and_then(|x| x.parse().ok()), exp_map.get(prefix.strip_suffix(".qif").unwrap_or(prefix)), fs::read(&sf))
                else {
                    continue;
                };
                let ok = decode_qifs_interop_stream(&raw, cap, blk, exp);
                interop_ok += usize::from(ok);
                r.check(s, &format!("qpack-05/{impl_name}/{fname}"), ok, "QIFS interop mismatch");
            }
        }
    }
    if files_ok + interop_ok > 0 && !r.quiet_stdout {
        println!("  [corpora] qifs: files={files_ok} blocks={blocks_ok} interop_streams={interop_ok}");
    }
    files_ok + interop_ok
}
fn push_esc(src: &str, b: &[u8], i: &mut usize, out: &mut Vec<u8>, strict_hex: bool) -> bool {
    if b[*i] != b'\\' || *i + 1 >= b.len() {
        out.push(b[*i]);
        return true;
    }
    *i += 1;
    match b[*i] {
        b'r' => out.push(b'\r'),
        b'n' => out.push(b'\n'),
        b't' => out.push(b'\t'),
        b'f' => out.push(0x0c),
        b'0' => out.push(0),
        b'\\' | b'"' | b'\'' => out.push(b[*i]),
        b'x' if *i + 2 < b.len() => {
            if let Ok(v) = u8::from_str_radix(&src[*i + 1..*i + 3], 16) {
                out.push(v);
                *i += 2;
            } else if strict_hex {
                return false;
            } else {
                out.push(b'x');
            }
        }
        o => out.push(o),
    }
    true
}
fn scan_py_literals(src: &str, allow_u: bool, mut on_lit: impl FnMut(u8, Vec<u8>)) {
    let (b, mut i) = (src.as_bytes(), 0usize);
    while i + 2 < b.len() {
        if (b[i] == b'b' || (allow_u && b[i] == b'u')) && matches!(b[i + 1], b'"' | b'\'') && (i == 0 || !b[i - 1].is_ascii_alphanumeric()) {
            let (pref, q, mut cur) = (b[i], b[i + 1], Vec::new());
            i += 2;
            while i < b.len() && b[i] != q {
                push_esc(src, b, &mut i, &mut cur, false);
                i += 1;
            }
            on_lit(pref, cur);
        }
        i += 1;
    }
}
fn extract_py_byte_literals(src: &str) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    scan_py_literals(src, false, |_, cur| {
        if cur.windows(7).any(|w| w == b"HTTP/1.") {
            out.push(cur);
        }
    });
    out
}
fn has_rfc9112_head_defect(raw: &[u8]) -> bool {
    let head = raw.windows(4).position(|w| w == b"\r\n\r\n").map_or(raw, |i| &raw[..i + 2]);
    if head.contains(&0) || head.starts_with(b"\n") || head.windows(2).any(|w| (w[0] == b'\r' && w[1] != b'\n') || (w[0] != b'\r' && w[1] == b'\n')) || head.ends_with(b"\r") {
        return true;
    }
    let (mut has_cl, mut te_count, mut resp_status) = (false, 0usize, None);
    for (idx, line) in head.split(|&b| b == b'\n').enumerate() {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if idx == 0 {
            if line.starts_with(b"HTTP/1.") && line.len() >= 12 && line[8] == b' ' {
                resp_status = std::str::from_utf8(&line[9..12]).ok().and_then(|s| s.parse::<u16>().ok());
            }
            continue;
        }
        if line.is_empty() {
            continue;
        }
        if matches!(line[0], b' ' | b'\t') {
            return true;
        }
        if let Some(colon) = line.iter().position(|&b| b == b':') {
            let name = &line[..colon];
            if name.is_empty() || name.iter().any(|&b| b == b' ' || b == b'\t') {
                return true;
            }
            if name.eq_ignore_ascii_case(b"content-length") {
                has_cl = true;
            }
            if name.eq_ignore_ascii_case(b"transfer-encoding") {
                te_count += 1;
                let val = trim_ows(&line[colon + 1..]);
                if te_count > 1 || !val.eq_ignore_ascii_case(b"chunked") {
                    return true;
                }
            }
        }
    }
    let has_te = te_count > 0;
    (has_cl && has_te) || matches!(resp_status, Some(s) if ((s < 200 || s == 204) && (has_cl || has_te)) || (s == 304 && has_te))
}
fn run_http_garden_corpus(r: &mut ConformanceReport, root: &Path) -> usize {
    let mut vecs: Vec<(Option<bool>, Vec<u8>)> = ["tools/probe_quirks.py", "tools/mutations.py"]
        .iter()
        .filter_map(|rel| fs::read_to_string(root.join(rel)).ok())
        .flat_map(|s| extract_py_byte_literals(&s))
        .map(|v| (has_rfc9112_head_defect(&v).then_some(false), v))
        .collect();
    for p in sorted_paths(root, |p| matches!(p.extension().and_then(|x| x.to_str()), Some("raw" | "http"))) {
        if let Ok(v) = fs::read(&p) {
            let low = fname_str(&p).to_ascii_lowercase();
            let expected = if low.contains("reject") || low.contains("invalid") || low.contains("smuggle") || low.contains("bad") || has_rfc9112_head_defect(&v) {
                Some(false)
            } else if low.contains("valid") || low.contains("accept") {
                Some(true)
            } else {
                None
            };
            vecs.push((expected, v));
        }
    }
    if vecs.is_empty() {
        return 0;
    }
    let (mut mono_ok, mut gt_ok, mut gt_checked) = (true, true, 0usize);
    for (expected, v) in &vecs {
        let (sec_ok, ok) = check_monotonic_secure::<RequestOracle>(v);
        if !ok {
            mono_ok = false;
        }
        if let Some(exp) = *expected {
            gt_checked += 1;
            if sec_ok != exp {
                gt_ok = false;
            }
        }
    }
    r.check_all("corpora_http_garden", &[("http_garden_monotonic_security", mono_ok, "HTTP Garden monotonicity failed"), ("http_garden_ground_truth_verdicts", gt_ok, "HTTP Garden ground-truth verdict mismatch")]);
    if !r.quiet_stdout {
        println!("  [corpora] http-garden: vectors={} ground_truth={gt_checked}", vecs.len());
    }
    vecs.len()
}
struct LlhttpCase {
    raw: Vec<u8>,
    expected: Option<bool>,
}
fn extract_llhttp_cases(md: &str, is_resp: bool) -> Vec<LlhttpCase> {
    let (mut rest, mut out) = (md, Vec::new());
    while let Some(start) = rest.find("```http\n") {
        let prefix = &rest[..start];
        let lenient = prefix.rfind("<!-- meta=").is_some_and(|m| prefix[m..].contains("lenient"));
        rest = &rest[start + 8..];
        let Some(end) = rest.find("```") else { break };
        let (blk, mut i, mut cur) = (&rest[..end], 0usize, Vec::with_capacity(end));
        let b = blk.as_bytes();
        while i < b.len() {
            if b[i] == b'\n' {
                cur.extend_from_slice(b"\r\n");
            } else {
                push_esc(blk, b, &mut i, &mut cur, false);
            }
            i += 1;
        }
        rest = &rest[end + 3..];
        let next_http = rest.find("```http\n").unwrap_or(rest.len());
        let log_slice = rest[..next_http].find("```log\n").and_then(|ls| {
            let after = &rest[ls + 7..next_http];
            after.find("```").map(|le| &after[..le])
        });
        let expected = if has_rfc9112_head_defect(&cur) {
            Some(false)
        } else if let Some(log) = log_slice {
            let has_err = log.contains("error code=");
            let has_hdrs_done = log.contains("headers complete");
            let is_cb_or_pause = log.contains("PAUSED") || log.contains("CB_") || log.contains("User");
            if has_err && !has_hdrs_done && !is_cb_or_pause {
                Some(false)
            } else if !lenient && !has_err && has_hdrs_done {
                let has_end = cur.windows(4).any(|w| w == b"\r\n\r\n");
                let known_method = ["GET ", "POST ", "HEAD ", "PUT ", "DELETE ", "OPTIONS "].iter().any(|m| cur.starts_with(m.as_bytes()));
                let clean_req = !is_resp && has_end && known_method && cur.windows(10).any(|w| w == b"HTTP/1.1\r\n") && cur.windows(6).any(|w| w.eq_ignore_ascii_case(b"\r\nhost")) && !cur.contains(&b'_');
                let clean_resp = is_resp && has_end && cur.starts_with(b"HTTP/1.1 ") && cur.get(12) == Some(&b' ') && !cur.contains(&b'_');
                (clean_req || clean_resp).then_some(true)
            } else {
                None
            }
        } else {
            None
        };
        out.push(LlhttpCase { raw: cur, expected });
    }
    out
}
fn run_llhttp_dir(dir: &Path, is_resp: bool) -> (usize, usize, usize, bool, bool) {
    let (mut n, mut sec_ok, mut gt_checked, mut mono_ok, mut gt_ok) = (0usize, 0usize, 0usize, true, true);
    for f in sorted_paths(dir, |p| p.extension().and_then(|x| x.to_str()) == Some("md")) {
        let Ok(md) = fs::read_to_string(&f) else { continue };
        for case in extract_llhttp_cases(&md, is_resp) {
            n += 1;
            let (accepted, ok) = if is_resp { check_monotonic_secure::<ResponseOracle>(&case.raw) } else { check_monotonic_secure::<RequestOracle>(&case.raw) };
            if accepted {
                sec_ok += 1;
            }
            if !ok {
                mono_ok = false;
            }
            if let Some(exp) = case.expected {
                gt_checked += 1;
                if accepted != exp {
                    gt_ok = false;
                }
            }
        }
    }
    (n, sec_ok, gt_checked, mono_ok, gt_ok)
}
fn run_llhttp_corpus(r: &mut ConformanceReport, root: &Path) -> usize {
    let ((req_n, req_sec_ok, req_gt, req_ok, req_gt_ok), (resp_n, resp_sec_ok, resp_gt, resp_ok, resp_gt_ok)) =
        (run_llhttp_dir(&root.join("test").join("request"), false), run_llhttp_dir(&root.join("test").join("response"), true));
    if req_n + resp_n == 0 {
        return 0;
    }
    r.check_all(
        "corpora_llhttp",
        &[
            ("llhttp_request_monotonic_security", req_n > 0 && req_sec_ok > 0 && req_ok, "llhttp request parity failed"),
            ("llhttp_response_monotonic_security", resp_n > 0 && resp_sec_ok > 0 && resp_ok, "llhttp response parity failed"),
            ("llhttp_ground_truth_verdicts", req_gt_ok && resp_gt_ok, "llhttp ground-truth verdict mismatch"),
        ],
    );
    if !r.quiet_stdout {
        println!("  [corpora] llhttp: requests={req_n} (secure_ok={req_sec_ok} gt={req_gt}) responses={resp_n} (secure_ok={resp_sec_ok} gt={resp_gt})");
    }
    req_n + resp_n
}
type SseEventLog = Vec<(u8, Vec<u8>)>;
fn decode_sse_parity(raw: &[u8], one_by_one: bool) -> Result<SseEventLog, &'static str> {
    let cap = if one_by_one { 1 } else { raw.len().max(1) };
    let fast = drive_sse(raw, cap, false).map_err(|_| "fast err")?;
    let sec = drive_sse(raw, cap, true).map_err(|_| "sec err")?;
    if fast != sec {
        return Err("step mismatch");
    }
    Ok(fast)
}
fn extract_wpt_sse_streams(src: &str) -> Vec<Vec<u8>> {
    let (mut out, mut ws, has_writer) = (Vec::new(), Vec::new(), src.contains("response.writer.write("));
    scan_py_literals(src, true, |pref, cur| {
        if pref == b'u' && has_writer && (cur.contains(&b'\n') || cur.contains(&b':') || cur == b"data") {
            ws.extend_from_slice(&cur);
        } else if pref == b'b' && cur.contains(&b'\n') && (cur.starts_with(b"data:") || cur.starts_with(b"id:") || cur.starts_with(b"retry:") || cur.starts_with(b"event:")) {
            out.push(cur);
        }
    });
    if !ws.is_empty() {
        out.push(ws);
    }
    out
}
fn run_wpt_eventsource_corpus(r: &mut ConformanceReport, root: &Path) -> usize {
    let (s, res_dir) = ("corpora_wpt_eventsource", if root.join("eventsource").join("resources").is_dir() { root.join("eventsource").join("resources") } else { root.to_path_buf() });
    let mut streams: Vec<Vec<u8>> = sorted_paths(&res_dir, |p| p.extension().and_then(|x| x.to_str()) == Some("event_stream")).into_iter().filter_map(|p| fs::read(p).ok()).collect();
    for f in sorted_paths(&res_dir, |p| p.extension().and_then(|x| x.to_str()) == Some("py")) {
        if let Ok(src) = fs::read_to_string(&f) {
            streams.extend(extract_wpt_sse_streams(&src));
        }
    }
    if streams.is_empty() {
        return 0;
    }
    r.check_all(
        s,
        &[
            ("wpt_eventsource_stream_parity", streams.iter().all(|st| decode_sse_parity(st, false).is_ok_and(|a| decode_sse_parity(st, true).is_ok_and(|b| a == b))), "WPT SSE fast/secure/1-byte parity failed"),
            (
                "wpt_eventsource_id_reset_semantics",
                decode_sse_parity(b"id: 1\ndata: 1\n\nid\ndata:2\n\n", false).is_ok_and(|ev| ev == [(2, b"1".to_vec()), (0, b"1".to_vec()), (5, vec![]), (2, vec![]), (0, b"2".to_vec()), (5, vec![])]),
                "WPT last-event-id2 semantics failed",
            ),
            (
                "wpt_eventsource_message2_semantics",
                decode_sse_parity(b"data:msg\ndata: msg\n\n:\nfalsefield:msg\n\nfalsefield:msg\nData:data\n\ndata\n\ndata:end\n\n", false)
                    .is_ok_and(|ev| ev == [(0, b"msg".to_vec()), (0, b"msg".to_vec()), (5, vec![]), (4, vec![]), (5, vec![]), (5, vec![]), (0, vec![]), (5, vec![]), (0, b"end".to_vec()), (5, vec![])]),
                "WPT message2 semantics failed",
            ),
        ],
    );
    if !r.quiet_stdout {
        println!("  [corpora] wpt-eventsource: streams={}", streams.len());
    }
    streams.len()
}
fn extract_hs_bytes(src: &str, fn_name: &str) -> Option<Vec<u8>> {
    let rest = &src[src.find(&format!("\n{fn_name} "))?..];
    let (b, mut i, mut out) = (rest.as_bytes(), rest.find('"')? + 1, Vec::new());
    while i < b.len() && b[i] != b'"' {
        if !push_esc(rest, b, &mut i, &mut out, true) {
            return None;
        }
        i += 1;
    }
    Some(out)
}
fn run_h3spec_corpus(r: &mut ConformanceReport, root: &Path) -> usize {
    let (s, Ok(src)) = ("corpora_h3spec", fs::read_to_string(root.join("HTTP3Error.hs"))) else { return 0 };
    let (fw, mut checked) = (
        |f: &H3Frame<'_>| {
            let mut w = Vec::new();
            encode_h3_frame(f, &mut w).unwrap();
            w
        },
        0usize,
    );
    for (n, e) in [
        ("illegalHeader1", H3Error::InvalidPseudoHeader),
        ("illegalHeader2", H3Error::InvalidPseudoHeader),
        ("illegalHeader3", H3Error::InvalidPseudoHeader),
        ("illegalHeader4", H3Error::QpackDecompressionFailed),
        ("illegalHeader5", H3Error::QpackDecompressionFailed),
        ("illegalHeader6", H3Error::QpackDecompressionFailed),
        ("illegalHeader7", H3Error::InvalidHuffman),
    ] {
        match extract_hs_bytes(&src, n) {
            Some(raw) => r.check(s, n, H3Connection::new_established(H3Config::new()).feed_request_frame(0, &fw(&H3Frame::Headers { encoded_field_section: &raw }), true) == Err(e), "h3spec header error"),
            None => r.check(s, n, false, "missing h3spec symbol in HTTP3Error.hs"),
        }
        checked += 1;
    }
    match extract_hs_bytes(&src, "illegalHeader0") {
        Some(raw) => {
            let mut qsc = QpackScratch::new();
            r.check(
                s,
                "illegalHeader0_qpack_decode",
                QpackDecoder::new(4096, 0).decode_field_section(&raw, &mut qsc, 65_536).is_ok() && qsc.iter().collect::<Vec<_>>() == [(&b":method"[..], &b"GET"[..]), (b":scheme", b"https"), (b":path", b"/")],
                "h3spec illegalHeader0",
            );
        }
        None => r.check(s, "illegalHeader0_qpack_decode", false, "missing h3spec symbol in HTTP3Error.hs"),
    }
    checked += 1;
    for (n, e) in [("truncatedSettings", H3Error::FrameError), ("greaseThenHttp2Setting", H3Error::SettingsError), ("duplicateLargeSetting", H3Error::SettingsError), ("illegalSettings1", H3Error::SettingsError)] {
        match extract_hs_bytes(&src, n) {
            Some(raw) => r.check(s, n, H3Connection::new_established(H3Config::new()).feed_control_frame(&fw(&H3Frame::Settings { payload: &raw })) == Err(e), "h3spec SETTINGS error"),
            None => r.check(s, n, false, "missing h3spec symbol in HTTP3Error.hs"),
        }
        checked += 1;
    }
    let (mut h3_ns, mut h3, mut h3_req, mut qsc, sec) =
        (H3Connection::new_established(H3Config::new()), H3Connection::new_established(H3Config::new()), H3Connection::new_established(H3Config::new()), QpackScratch::new(), SecureConfig::new());
    let (w_set, w_dat, w_hdr, w_cp0, w_pp, big_unk) = (
        fw(&H3Frame::Settings { payload: &[] }),
        fw(&H3Frame::Data { payload: b"" }),
        fw(&H3Frame::Headers { encoded_field_section: b"" }),
        fw(&H3Frame::CancelPush { push_id: 0 }),
        fw(&H3Frame::PushPromise { push_id: 0, encoded_field_section: b"" }),
        vec![0u8; 40_000],
    );
    let (w_unk, conn_spec_ok) = (
        fw(&H3Frame::Unknown { frame_type: 0x21, payload: &big_unk }),
        [(&b"connection"[..], &b"close"[..]), (b"keep-alive", b"timeout=5"), (b"proxy-connection", b"keep-alive"), (b"transfer-encoding", b"chunked"), (b"upgrade", b"websocket"), (b"te", b"gzip")]
            .iter()
            .all(|&e| h3_dec(&get_req_with(e), &mut qsc) && validate_h3_request(&qsc, &sec).is_err()),
    );
    r.check_all(
        s,
        &[
            ("startWithNonSettings", h3_ns.feed_control_frame(&fw(&H3Frame::MaxPushId { push_id: 1 })) == Err(H3Error::MissingSettings), "H3_MISSING_SETTINGS"),
            ("initialSettings", h3.feed_control_frame(&w_set).is_ok(), "initial SETTINGS"),
            ("doubleSettings", h3.feed_control_frame(&w_set) == Err(H3Error::FrameUnexpected), "dup SETTINGS"),
            ("controlData", h3.feed_control_frame(&w_dat) == Err(H3Error::FrameUnexpected), "DATA on ctrl"),
            ("controlHeaders", h3.feed_control_frame(&w_hdr) == Err(H3Error::FrameUnexpected), "HEADERS on ctrl"),
            ("cancelPushNotAllowed", h3.feed_control_frame(&w_cp0) == Err(H3Error::IdError), "CANCEL_PUSH"),
            ("maxPushIdDown", h3.feed_control_frame(&fw(&H3Frame::MaxPushId { push_id: 5 })).is_ok() && h3.feed_control_frame(&fw(&H3Frame::MaxPushId { push_id: 3 })) == Err(H3Error::IdError), "MAX_PUSH_ID down"),
            ("goawayUp", h3.feed_control_frame(&fw(&H3Frame::GoAway { id: 0 })).is_ok() && h3.feed_control_frame(&fw(&H3Frame::GoAway { id: 4 })) == Err(H3Error::IdError), "GOAWAY up"),
            (
                "maxPushIdTrailing",
                extract_hs_bytes(&src, "maxPushIdTrailing").is_some_and(|raw| {
                    let mut w = vec![0x0d, raw.len() as u8];
                    w.extend_from_slice(&raw);
                    h3.feed_control_frame(&w) == Err(H3Error::FrameError)
                }),
                "MAX_PUSH_ID trailing",
            ),
            ("longUnknownFrame", matches!(h3.feed_control_frame(&w_unk), Ok((marbhttp_h3::H3Event::Ignored { frame_type: 0x21, .. }, _))), "ignore 40KB unknown"),
            ("requestIllegalData", h3_req.feed_request_frame(0, &w_dat, false) == Err(H3Error::FrameUnexpected), "DATA before HEADERS"),
            ("requestCancelPush", h3_req.feed_request_frame(4, &w_cp0, false) == Err(H3Error::FrameUnexpected), "CANCEL_PUSH on req"),
            ("requestPushPromise", h3_req.feed_request_frame(8, &w_pp, false) == Err(H3Error::FrameUnexpected), "PUSH_PROMISE on server"),
            ("overLongFrame", extract_hs_bytes(&src, "overLongFrame").is_some_and(|raw| parse_h3_frame(&raw, 65_536) == Err(H3Error::FrameTooLarge)), "over-long frame"),
            ("largeTableCapacity", extract_hs_bytes(&src, "largeTableCapacity").is_some_and(|raw| QpackDecoder::new(4096, 0).feed_encoder_stream(&raw) == Err(H3Error::QpackTableCapacityExceeded)), "QPACK cap > max"),
            (
                "zeroInsertCountIncrement",
                extract_hs_bytes(&src, "zeroInsertCountIncrement").is_some_and(|raw| H3Connection::new_established(H3Config::new()).feed_qpack_decoder_stream(&raw) == Err(H3Error::QpackDecoderStreamError)),
                "QPACK ICI=0",
            ),
            ("connectionSpecificHeaders", conn_spec_ok, "RFC 9114 §4.2 forbidden"),
            ("teTrailersAllowed", h3_dec(&get_req_with((b"te", b"trailers")), &mut qsc) && validate_h3_request(&qsc, &sec).is_ok(), "te: trailers"),
            ("connectionTrailerRejected", h3_dec(&[(b"connection", b"close")], &mut qsc) && validate_h3_trailers(&qsc, &sec).is_err(), "connection in trailer"),
        ],
    );
    checked += 19;
    if !r.quiet_stdout {
        println!("  [corpora] h3spec: checks={checked}");
    }
    checked
}
fn is_executable_file(p: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        p.is_file() && fs::metadata(p).is_ok_and(|m| m.permissions().mode() & 0o111 != 0)
    }
    #[cfg(not(unix))]
    {
        p.is_file()
    }
}
fn find_h2spec_bin() -> Option<PathBuf> {
    std::env::var_os("H2SPEC_DIR")
        .filter(|v| !v.is_empty())
        .map(|d| PathBuf::from(d).join("h2spec"))
        .filter(|p| is_executable_file(p))
        .or_else(|| std::env::var_os("PATH").and_then(|ps| std::env::split_paths(&ps).map(|d| d.join("h2spec")).find(|p| is_executable_file(p))))
}
fn run_external_h2spec(r: &mut ConformanceReport, h2spec_bin: Option<&Path>, require_external: bool) {
    r.h2spec_required = require_external;
    let Some(bin) = h2spec_bin else {
        let msg = "binary not found in PATH or H2SPEC_DIR (install: go install github.com/summerwind/h2spec/cmd/h2spec@latest)";
        r.h2spec_status = if require_external { H2SpecStatus::MissingFailed } else { H2SpecStatus::MissingSkipped };
        r.h2spec_detail = msg.to_string();
        return r.skip("external_tools", "h2spec", msg, require_external);
    };
    let Ok(listener) = TcpListener::bind("127.0.0.1:0") else {
        r.h2spec_status = H2SpecStatus::Failed;
        r.h2spec_detail = "bind H2 failed".to_string();
        return r.check("external_tools", "h2spec", false, "bind H2 failed");
    };
    let Ok(addr) = listener.local_addr() else {
        r.h2spec_status = H2SpecStatus::Failed;
        r.h2spec_detail = "local_addr failed".to_string();
        return r.check("external_tools", "h2spec", false, "local_addr failed");
    };
    let (stop, srv_stop) = {
        let s = Arc::new(AtomicBool::new(false));
        (Arc::clone(&s), s)
    };
    let srv = thread::spawn(move || {
        while !srv_stop.load(Ordering::SeqCst) {
            let Ok((st, _)) = listener.accept() else { break };
            if srv_stop.load(Ordering::SeqCst) {
                break;
            }
            thread::spawn(move || serve_h2_conn(st, b"ok-marbhttp-h2", b"proto"));
        }
    });
    let status = Command::new(bin).args(["-h", "127.0.0.1", "-p", &addr.port().to_string(), "-o", "2", "--strict"]).status();
    stop.store(true, Ordering::SeqCst);
    let _ = (TcpStream::connect(addr), srv.join());
    let ok = status.as_ref().is_ok_and(|s| s.success());
    r.h2spec_status = if ok { H2SpecStatus::Passed } else { H2SpecStatus::Failed };
    r.h2spec_detail = if ok { format!("executed {}", bin.display()) } else { format!("h2spec failed: {status:?}") };
    r.check("external_tools", "h2spec", ok, &format!("h2spec failed: {status:?}"));
}
fn walk_files_recursive(dir: &Path, out: &mut Vec<PathBuf>) {
    for p in sorted_paths(dir, |_| true) {
        if p.is_dir() {
            if fname_str(&p) != ".git" {
                walk_files_recursive(&p, out);
            }
        } else if p.is_file() {
            out.push(p);
        }
    }
}
fn extract_header_lines(text: &str, header_name: &str, out: &mut Vec<String>) {
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some((k, v)) = trimmed.split_once(':')
            && k.trim().eq_ignore_ascii_case(header_name)
        {
            let val = v.trim();
            if !val.is_empty() && !val.starts_with("{{") && !val.contains("${") {
                out.push(val.to_string());
            }
        }
    }
}
fn cookie_header_contains_name(hdr: &[u8], name: &[u8]) -> bool {
    if name.is_empty() {
        return false;
    }
    hdr.split(|&b| b == b';').any(|part| {
        let trimmed = trim_ows(part);
        trimmed.len() > name.len() && &trimmed[..name.len()] == name && trimmed[name.len()] == b'='
    })
}
fn resolve_dir_or_fallback(primary: PathBuf, fallback: PathBuf) -> PathBuf {
    if primary.is_dir() {
        primary
    } else {
        fallback
    }
}
fn walk_corpus_files(dir: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    walk_files_recursive(dir, &mut files);
    files
}
fn read_corpus_file_if_ext<'a>(f: &'a Path, exts: &[&str]) -> Option<(&'a str, Vec<u8>)> {
    let ext = f.extension().and_then(|e| e.to_str())?;
    if !exts.contains(&ext) {
        return None;
    }
    let raw = fs::read(f).ok()?;
    Some((ext, raw))
}
fn run_wpt_cookies_corpus(r: &mut ConformanceReport, cookies_dir: &Path) -> usize {
    let files = walk_corpus_files(cookies_dir);
    let mut set_cookies = Vec::new();
    let mut expected_cases = 0usize;
    let mut expected_ok = true;
    for f in &files {
        let Some((ext, raw)) = read_corpus_file_if_ext(f, &["headers", "js", "py", "html", "htm"]) else { continue };
        let Ok(text) = std::str::from_utf8(&raw) else { continue };
        extract_header_lines(text, "Set-Cookie", &mut set_cookies);
        if matches!(ext, "html" | "htm" | "js") {
            // Upstream WPT cookies/prefix/*.html tests: set_prefixed_cookie_via_http_test({ prefix, params, shouldExistViaHTTP })
            let is_https = fname_str(f).contains(".https.");
            let mut pos = 0usize;
            while let Some(rel) = text[pos..].find("set_prefixed_cookie_via_http_test(") {
                let start = pos + rel + "set_prefixed_cookie_via_http_test(".len();
                pos = start;
                let after = text[start..].trim_start();
                let Some((obj, _)) = extract_js_balanced_block(after, 0, b'{', b'}') else { continue };
                let Some(prefix) = extract_js_prop_str(obj, "prefix") else { continue };
                if prefix.eq_ignore_ascii_case("__host-http-") || prefix.eq_ignore_ascii_case("__http-") {
                    continue;
                }
                let Some(params) = extract_js_prop_str(obj, "params") else { continue };
                if obj.contains("location.hostname") || obj.contains("CROSS_SITE_HOST") || params.contains("${") {
                    continue;
                }
                let exp_stored = if obj.contains("shouldExistViaHTTP: true") || obj.contains("shouldExistViaHTTP:true") {
                    Some(true)
                } else if obj.contains("shouldExistViaHTTP: false") || obj.contains("shouldExistViaHTTP:false") {
                    Some(false)
                } else {
                    None
                };
                let params = params.trim().trim_end_matches(';').trim();
                let sc_str = if params.is_empty() { format!("{prefix}wpt=1") } else { format!("{prefix}wpt=1; {params}") };
                set_cookies.push(sc_str.clone());
                if let Some(exp) = exp_stored {
                    expected_cases += 1;
                    let mut jar = CookieJar::with_seed_and_limits(17, CookieJarLimits::default());
                    let got = jar.store_raw(sc_str.as_bytes(), b"web.example.test", b"/", is_https, 1_700_000_000) == Ok(true);
                    if got != exp {
                        expected_ok = false;
                    }
                }
            }
            // Upstream WPT cookies/attributes/{max-age,invalid,path,expires}.html inline JS test arrays: { cookie: "...", expected: "..." }
            let mut cpos = 0usize;
            while let Some(rel) = text[cpos..].find("cookie:") {
                let at = cpos + rel;
                cpos = at + 7;
                let after = text[at + 7..].trim_start();
                let Some(q) = after.as_bytes().first().copied().filter(|&b| matches!(b, b'"' | b'\'')) else { continue };
                if let Some(end) = after[1..].find(q as char) {
                    let raw_cookie = &after[1..1 + end];
                    if !raw_cookie.is_empty() && !raw_cookie.contains("${") && !raw_cookie.contains("{{") && raw_cookie.contains('=') {
                        set_cookies.push(raw_cookie.to_string());
                    }
                }
            }
        }
    }
    if set_cookies.is_empty() {
        return 0;
    }
    let mut invariants_ok = expected_ok;
    let mut valid_parsed = 0usize;
    let mut prefix_checked = 0usize;
    let mut samesite_checked = 0usize;
    let mut chips_checked = 0usize;
    let ctx_top_a = CookieRequestContext::CROSS_SITE_SUBRESOURCE.with_partition_key(b"https://top-a.example");
    let ctx_top_b = CookieRequestContext::CROSS_SITE_SUBRESOURCE.with_partition_key(b"https://top-b.example");
    for raw_sc in &set_cookies {
        let bytes = raw_sc.as_bytes();
        let has_ctl = bytes.iter().any(|&b| b == 0 || b == b'\r' || b == b'\n');
        let parsed = parse_set_cookie(bytes);
        if has_ctl {
            if parsed.is_ok() {
                invariants_ok = false;
            }
            continue;
        }
        if let Ok(sc) = parsed {
            valid_parsed += 1;
            let mut jar = CookieJar::with_seed_and_limits(17, CookieJarLimits::default());
            let is_host_prefix = sc.name.len() >= 7 && sc.name[..7].eq_ignore_ascii_case(b"__host-");
            let is_secure_prefix = sc.name.len() >= 9 && sc.name[..9].eq_ignore_ascii_case(b"__secure-");
            let stored_http = jar.store_raw(bytes, b"web.example.test", b"/", false, 1_700_000_000);
            if (is_host_prefix || is_secure_prefix) && stored_http == Ok(true) {
                invariants_ok = false;
            }
            let stored_https =
                if sc.partitioned { jar.store_raw_in_context(bytes, b"web.example.test", b"/", true, 1_700_000_000, ctx_top_a) } else { jar.store_raw(bytes, b"web.example.test", b"/", true, 1_700_000_000) };
            if is_host_prefix {
                prefix_checked += 1;
                let host_rule_violated = !sc.secure || sc.domain.is_some() || sc.path != Some(b"/".as_slice());
                if host_rule_violated && stored_https == Ok(true) {
                    invariants_ok = false;
                }
            }
            if is_secure_prefix {
                prefix_checked += 1;
                if !sc.secure && stored_https == Ok(true) {
                    invariants_ok = false;
                }
            }
            if sc.secure {
                let mut http_buf = [0u8; 512];
                let mut sink = SliceSink::new(&mut http_buf);
                let _ = jar.write_cookie_header(b"web.example.test", b"/", false, 1_700_000_001, &mut sink);
                if cookie_header_contains_name(sink.as_slice(), sc.name) {
                    invariants_ok = false;
                }
            }
            if sc.same_site == Some(SameSite::Strict) && stored_https == Ok(true) {
                samesite_checked += 1;
                let mut cs_buf = [0u8; 512];
                let mut cs_sink = SliceSink::new(&mut cs_buf);
                let _ = jar.write_cookie_header_in_context(b"web.example.test", b"/", true, 1_700_000_001, CookieRequestContext::CROSS_SITE_SUBRESOURCE, &mut cs_sink);
                if cookie_header_contains_name(cs_sink.as_slice(), sc.name) {
                    invariants_ok = false;
                }
            }
            if sc.partitioned {
                chips_checked += 1;
                if !sc.secure && stored_https == Ok(true) {
                    invariants_ok = false;
                }
                if stored_https == Ok(true) {
                    let mut b_buf = [0u8; 512];
                    let mut b_sink = SliceSink::new(&mut b_buf);
                    let _ = jar.write_cookie_header_in_context(b"web.example.test", b"/", true, 1_700_000_001, ctx_top_b, &mut b_sink);
                    if cookie_header_contains_name(b_sink.as_slice(), sc.name) {
                        invariants_ok = false;
                    }
                }
            }
            if sc.max_age.is_some_and(|ma| ma <= 0) {
                let mut exp_buf = [0u8; 512];
                let mut exp_sink = SliceSink::new(&mut exp_buf);
                let _ = jar.write_cookie_header(b"web.example.test", b"/", true, 1_700_000_001, &mut exp_sink);
                if cookie_header_contains_name(exp_sink.as_slice(), sc.name) {
                    invariants_ok = false;
                }
            }
        }
    }
    r.check("corpora_wpt_cookies_cors", "wpt_cookies_rfc6265_vectors", !set_cookies.is_empty() && valid_parsed > 0 && invariants_ok, "WPT cookie RFC 6265bis invariant/expected mismatch");
    if !r.quiet_stdout {
        println!("  [corpora] wpt-cookies: vectors={} valid_parsed={valid_parsed} expected_cases={expected_cases} prefix={prefix_checked} samesite={samesite_checked} chips={chips_checked}", set_cookies.len());
    }
    set_cookies.len() + expected_cases
}
fn eval_wpt_cors_expose_bb8(raw_headers: &str) -> bool {
    let mut wire = Vec::with_capacity(raw_headers.len() + 24);
    wire.extend_from_slice(b"HTTP/1.1 200 OK\r\n");
    wire.extend_from_slice(raw_headers.as_bytes());
    wire.extend_from_slice(b"\r\n\r\n");
    let mut resp = SpanResp::default();
    let Ok(SecureResponseStatus::Complete(_)) = span::parse_response_secure_default(&wire, &mut resp) else {
        return false;
    };
    let mut saw_bb8 = false;
    for val in resp.headers_all(&wire, b"access-control-expose-headers") {
        for part in val.split(|&b| b == b',') {
            let seg = trim_ows(part);
            if seg.is_empty() {
                continue;
            }
            match CorsHeaderList::parse(seg) {
                Ok(CorsHeaderList::Any) => {}
                Ok(CorsHeaderList::List(list)) => {
                    if list.iter().any(|tok| tok.eq_ignore_ascii_case(b"bb-8")) {
                        saw_bb8 = true;
                    }
                }
                Err(_) => return false,
            }
        }
    }
    saw_bb8
}
fn run_wpt_cors_corpus(r: &mut ConformanceReport, cors_dir: &Path) -> usize {
    let files = walk_corpus_files(cors_dir);
    let mut origins = Vec::new();
    let mut req_methods = Vec::new();
    let mut req_headers = Vec::new();
    let mut expected_cases = 0usize;
    let mut expected_ok = true;
    for f in &files {
        let Some((ext, raw)) = read_corpus_file_if_ext(f, &["json", "headers", "js", "py", "html", "htm"]) else { continue };
        if ext == "json" {
            if let Ok(val) = parse_json_bytes(&raw)
                && let Some(arr) = val.as_arr()
            {
                // Upstream WPT cors/resources/access-control-expose-headers.json schema: { "input": "...", "exposed": bool }
                for item in arr {
                    if let (Some(input), Some(exp_exposed)) = (item.get("input").and_then(JVal::as_str), item.get("exposed").and_then(JVal::as_bool)) {
                        expected_cases += 1;
                        if eval_wpt_cors_expose_bb8(input) != exp_exposed {
                            expected_ok = false;
                        }
                    }
                }
            }
        } else if let Ok(text) = std::str::from_utf8(&raw) {
            extract_header_lines(text, "Origin", &mut origins);
            extract_header_lines(text, "Access-Control-Allow-Origin", &mut origins);
            extract_header_lines(text, "Access-Control-Request-Method", &mut req_methods);
            extract_header_lines(text, "Access-Control-Request-Headers", &mut req_headers);
        }
    }
    if origins.is_empty() && expected_cases == 0 {
        return 0;
    }
    let wild_cred = CorsPolicy::new(CorsAllowedOrigins::Any).with_credentials(true);
    let wild_cred_compiled = wild_cred.compile();
    let wild_open = CorsPolicy::new(CorsAllowedOrigins::Any);
    let wild_open_compiled = wild_open.compile();
    let mut allowed_methods = marbhttp_header_secure::cors::CorsMethodMask::EMPTY;
    allowed_methods.insert(marbhttp_header_secure::cors::CorsMethod::Get);
    allowed_methods.insert(marbhttp_header_secure::cors::CorsMethod::Post);
    let allowed_hdrs: [&[u8]; 2] = [b"content-type", b"x-custom"];
    let mut invariants_ok = expected_ok;
    let mut valid_origins = 0usize;
    let mut preflight_checked = 0usize;
    for orig in &origins {
        let ob = orig.as_bytes();
        let has_ctl_or_space = ob.iter().any(|&b| b <= 0x20);
        if orig == "*" {
            if wild_cred.evaluate_actual(Some(b"https://wpt.example")) != Err(CorsRejectReason::WildcardWithCredentials)
                || wild_cred_compiled.evaluate_actual(Some(b"https://wpt.example")) != Err(CorsRejectReason::WildcardWithCredentials)
            {
                invariants_ok = false;
            }
            let open_dec = wild_open.evaluate_actual(Some(b"https://wpt.example"));
            if !open_dec.is_ok_and(|d| d.allow_origin == AccessControlAllowOrigin::Any && !d.vary_origin && !d.allow_credentials) || wild_open_compiled.evaluate_actual(Some(b"https://wpt.example")) != open_dec {
                invariants_ok = false;
            }
            continue;
        }
        if orig == "null" {
            let exact_non_null = CorsPolicy::new(CorsAllowedOrigins::Exact(b"https://wpt.example")).with_credentials(true);
            let exact_non_null_compiled = exact_non_null.compile();
            if exact_non_null.evaluate_actual(Some(b"null")).is_ok()
                || exact_non_null_compiled.evaluate_actual(Some(b"null")).is_ok()
                || wild_cred.evaluate_actual(Some(b"null")) != Err(CorsRejectReason::WildcardWithCredentials)
                || wild_cred_compiled.evaluate_actual(Some(b"null")) != Err(CorsRejectReason::WildcardWithCredentials)
            {
                invariants_ok = false;
            }
            continue;
        }
        let parsed = marbhttp_header_secure::cors::parse_origin(ob);
        if has_ctl_or_space {
            if parsed.is_ok() {
                invariants_ok = false;
            }
            continue;
        }
        if let Ok(parsed_orig) = parsed {
            valid_origins += 1;
            let exact = CorsPolicy::new(CorsAllowedOrigins::Exact(ob)).with_credentials(true).with_methods(allowed_methods).with_headers(&allowed_hdrs).with_max_age(300);
            let exact_compiled = exact.compile();
            let dec_actual = exact.evaluate_actual(Some(ob));
            let ok_actual = dec_actual.is_ok_and(|d| d.allow_origin == AccessControlAllowOrigin::Origin(parsed_orig) && d.vary_origin && d.allow_credentials) && exact_compiled.evaluate_actual(Some(ob)) == dec_actual;
            let rej_foreign = exact.evaluate_actual(Some(b"https://foreign.invalid")).is_err() && exact_compiled.evaluate_actual(Some(b"https://foreign.invalid")).is_err();
            let rej_wild = wild_cred.evaluate_actual(Some(ob)) == Err(CorsRejectReason::WildcardWithCredentials) && wild_cred_compiled.evaluate_actual(Some(ob)) == Err(CorsRejectReason::WildcardWithCredentials);
            let dec_pre = exact.evaluate_preflight(Some(ob), Some(b"POST"), Some(b"Content-Type, X-Custom"));
            let ok_pre = dec_pre.is_ok_and(|d| d.vary_origin && d.allow_credentials) && exact_compiled.evaluate_preflight(Some(ob), Some(b"POST"), Some(b"Content-Type, X-Custom")) == dec_pre;
            let rej_pre_method = exact.evaluate_preflight(Some(ob), Some(b"DELETE"), Some(b"Content-Type")).is_err() && exact_compiled.evaluate_preflight(Some(ob), Some(b"DELETE"), Some(b"Content-Type")).is_err();
            let rej_pre_hdr = exact.evaluate_preflight(Some(ob), Some(b"POST"), Some(b"X-Forbidden")).is_err() && exact_compiled.evaluate_preflight(Some(ob), Some(b"POST"), Some(b"X-Forbidden")).is_err();
            preflight_checked += 1;
            if !(ok_actual && rej_foreign && rej_wild && ok_pre && rej_pre_method && rej_pre_hdr) {
                invariants_ok = false;
            }
        }
    }
    let sample_policy = CorsPolicy::new(CorsAllowedOrigins::Exact(b"https://wpt.example")).with_methods(allowed_methods).with_headers(&allowed_hdrs);
    let sample_compiled = sample_policy.compile();
    for m in &req_methods {
        let mb = m.as_bytes();
        let res = sample_policy.evaluate_preflight(Some(b"https://wpt.example"), Some(mb), None);
        if res != sample_compiled.evaluate_preflight(Some(b"https://wpt.example"), Some(mb), None) || (mb.iter().any(|&b| b <= 0x20) && res.is_ok()) {
            invariants_ok = false;
        }
        preflight_checked += 1;
    }
    for h in &req_headers {
        let hb = h.as_bytes();
        let res = sample_policy.evaluate_preflight(Some(b"https://wpt.example"), Some(b"GET"), Some(hb));
        if res != sample_compiled.evaluate_preflight(Some(b"https://wpt.example"), Some(b"GET"), Some(hb)) || (hb.iter().any(|&b| b == 0 || b == b'\r' || b == b'\n') && res.is_ok()) {
            invariants_ok = false;
        }
        preflight_checked += 1;
    }
    r.check("corpora_wpt_cookies_cors", "wpt_cors_fetch_vectors", (!origins.is_empty() || expected_cases > 0) && invariants_ok, "WPT CORS policy invariant/expected mismatch");
    if !r.quiet_stdout {
        println!("  [corpora] wpt-cors: vectors={} expected_cases={expected_cases} valid_origins={valid_origins} preflight_checks={preflight_checked}", origins.len());
    }
    origins.len() + req_methods.len() + req_headers.len() + expected_cases
}
fn extract_quoted_pairs(s: &str, out: &mut Vec<(String, String)>) {
    let mut tokens = Vec::new();
    let b = s.as_bytes();
    let mut i = 0usize;
    while i < b.len() {
        if matches!(b[i], b'\'' | b'"') {
            let q = b[i];
            i += 1;
            let start = i;
            while i < b.len() && b[i] != q {
                if b[i] == b'\\' && i + 1 < b.len() {
                    i += 2;
                } else {
                    i += 1;
                }
            }
            if i < b.len() {
                tokens.push(s[start..i].to_string());
                i += 1;
                continue;
            }
        }
        i += 1;
    }
    for [k, v] in tokens.as_chunks::<2>().0 {
        out.push((k.clone(), v.clone()));
    }
}
fn unescape_js_string_bytes(s: &str) -> Vec<u8> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0usize;
    while i < b.len() {
        if b[i] == b'\\' && i + 1 < b.len() {
            i += 1;
            match b[i] {
                b'r' => out.push(b'\r'),
                b'n' => out.push(b'\n'),
                b't' => out.push(b'\t'),
                b'0' => out.push(0x00),
                b'f' => out.push(0x0c),
                b'v' => out.push(0x0b),
                b'b' => out.push(0x08),
                b'\\' | b'\'' | b'"' => out.push(b[i]),
                b'x' if i + 2 < b.len() => {
                    if let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                        out.push(v);
                        i += 2;
                    } else {
                        out.push(b'x');
                    }
                }
                b'u' if i + 1 < b.len() && b[i + 1] == b'{' => {
                    if let Some(end) = s[i + 2..].find('}')
                        && let Ok(cp) = u32::from_str_radix(&s[i + 2..i + 2 + end], 16)
                        && let Some(ch) = char::from_u32(cp)
                    {
                        let mut buf = [0u8; 4];
                        out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                        i += 2 + end;
                    } else {
                        out.push(b'u');
                    }
                }
                b'u' if i + 4 < b.len() => {
                    if let Ok(cp) = u32::from_str_radix(&s[i + 1..i + 5], 16)
                        && let Some(ch) = char::from_u32(cp)
                    {
                        let mut buf = [0u8; 4];
                        out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                        i += 4;
                    } else {
                        out.push(b'u');
                    }
                }
                other => out.push(other),
            }
        } else {
            out.push(b[i]);
        }
        i += 1;
    }
    out
}
struct MjsCacheVerdict {
    status: u16,
    req1_method: String,
    req2_method: String,
    req1_headers: Vec<(String, String)>,
    req2_headers: Vec<(String, String)>,
    resp_headers: Vec<(String, String)>,
    pause_after: bool,
    is_private: bool,
    expected_cached: bool,
}
fn extract_js_balanced_block(src: &str, open_pos: usize, open_ch: u8, close_ch: u8) -> Option<(&str, usize)> {
    let b = src.as_bytes();
    if b.get(open_pos) != Some(&open_ch) {
        return None;
    }
    let mut depth = 0usize;
    let mut i = open_pos;
    let mut quote: Option<u8> = None;
    while i < b.len() {
        let c = b[i];
        if let Some(q) = quote {
            if c == b'\\' && i + 1 < b.len() {
                i += 2;
                continue;
            }
            if c == q {
                quote = None;
            }
        } else if matches!(c, b'\'' | b'"' | b'`') {
            quote = Some(c);
        } else if c == open_ch {
            depth += 1;
        } else if c == close_ch {
            depth -= 1;
            if depth == 0 {
                return Some((&src[open_pos + 1..i], i + 1));
            }
        }
        i += 1;
    }
    None
}
fn extract_js_prop_str<'a>(obj: &'a str, key: &str) -> Option<&'a str> {
    let mut rest = obj;
    while let Some(pos) = rest.find(key) {
        let after = rest[pos + key.len()..].trim_start();
        if let Some(after_colon) = after.strip_prefix(':') {
            let val = after_colon.trim_start();
            let q = val.as_bytes().first().copied()?;
            if matches!(q, b'\'' | b'"') {
                let inner = &val[1..];
                if let Some(end) = inner.find(q as char) {
                    return Some(&inner[..end]);
                }
            }
        }
        rest = &rest[pos + key.len()..];
    }
    None
}
fn extract_js_prop_u16(obj: &str, key: &str) -> Option<u16> {
    let mut rest = obj;
    while let Some(pos) = rest.find(key) {
        let after = rest[pos + key.len()..].trim_start();
        if let Some(after_colon) = after.strip_prefix(':') {
            let val = after_colon.trim_start();
            let digits: String = val.chars().take_while(|c| c.is_ascii_digit()).collect();
            if let Ok(n) = digits.parse::<u16>() {
                return Some(n);
            }
        }
        rest = &rest[pos + key.len()..];
    }
    None
}
fn extract_js_header_pairs(obj: &str, key: &str) -> Option<Vec<(String, String)>> {
    let pos = obj.find(key)?;
    let after = obj[pos + key.len()..].trim_start().strip_prefix(':')?.trim_start();
    let (arr_body, _) = extract_js_balanced_block(after, 0, b'[', b']')?;
    let mut out = Vec::new();
    let mut idx = 0usize;
    let ab = arr_body.as_bytes();
    while idx < ab.len() {
        if ab[idx] == b'['
            && let Some((pair_body, next_idx)) = extract_js_balanced_block(arr_body, idx, b'[', b']')
        {
            if pair_body.contains("${") || pair_body.contains('(') && !pair_body.contains('"') && !pair_body.contains('\'') {
                return None;
            }
            let mut pairs = Vec::new();
            extract_quoted_pairs(pair_body, &mut pairs);
            if let Some((k, v)) = pairs.into_iter().next() {
                out.push((k, v));
            } else {
                return None;
            }
            idx = next_idx;
            continue;
        }
        idx += 1;
    }
    Some(out)
}
fn extract_mjs_cache_cases(text: &str) -> Vec<MjsCacheVerdict> {
    let mut cases = Vec::new();
    let Some(tests_pos) = text.find("tests:") else { return cases };
    let after_tests = text[tests_pos + 6..].trim_start();
    let Some((tests_body, _)) = extract_js_balanced_block(after_tests, 0, b'[', b']') else { return cases };
    let tb = tests_body.as_bytes();
    let mut tidx = 0usize;
    while tidx < tb.len() {
        if tb[tidx] != b'{' {
            tidx += 1;
            continue;
        }
        let Some((tc_obj, next_tidx)) = extract_js_balanced_block(tests_body, tidx, b'{', b'}') else { break };
        tidx = next_tidx;
        if tc_obj.contains("kind: 'check'") || tc_obj.contains("kind: \"check\"") {
            continue;
        }
        let is_private = tc_obj.contains("browser_only: true") || tc_obj.contains("browser_only:true");
        let Some(req_pos) = tc_obj.find("requests") else { continue };
        let after = tc_obj[req_pos + 8..].trim_start();
        let Some(after_colon) = after.strip_prefix(':') else { continue };
        let trimmed = after_colon.trim_start();
        let Some((reqs_body, _)) = extract_js_balanced_block(trimmed, 0, b'[', b']') else { continue };
        if reqs_body.contains("templates.") {
            continue;
        }
        let mut req_objs = Vec::new();
        let mut idx = 0usize;
        let rb = reqs_body.as_bytes();
        while idx < rb.len() {
            if rb[idx] == b'{'
                && let Some((ob, next_idx)) = extract_js_balanced_block(reqs_body, idx, b'{', b'}')
            {
                req_objs.push(ob);
                idx = next_idx;
                continue;
            }
            idx += 1;
        }
        if req_objs.len() != 2 {
            continue;
        }
        let (r1, r2) = (req_objs[0], req_objs[1]);
        let Some(exp_type) = extract_js_prop_str(r2, "expected_type") else { continue };
        let expected_cached = match exp_type {
            "cached" => true,
            "not_cached" => false,
            _ => continue,
        };
        if r1.contains("response_body") || r1.contains("magic_") || r2.contains("magic_") || r1.contains("check_body") || r1.contains("disconnect") {
            continue;
        }
        let Some(resp_headers) = extract_js_header_pairs(r1, "response_headers") else { continue };
        if resp_headers.is_empty() {
            continue;
        }
        let status = extract_js_prop_u16(r1, "response_status").unwrap_or(200);
        let req1_method = extract_js_prop_str(r1, "request_method").unwrap_or("GET").to_string();
        let req2_method = extract_js_prop_str(r2, "request_method").unwrap_or("GET").to_string();
        let req1_headers = extract_js_header_pairs(r1, "request_headers").unwrap_or_default();
        let req2_headers = extract_js_header_pairs(r2, "request_headers").unwrap_or_default();
        let pause_after = r1.contains("pause_after: true") || r1.contains("pause_after:true");
        cases.push(MjsCacheVerdict { status, req1_method, req2_method, req1_headers, req2_headers, resp_headers, pause_after, is_private, expected_cached });
    }
    cases
}
fn run_cache_tests_corpus(r: &mut ConformanceReport, cache_dir: &Path) -> usize {
    let tests_dir = if cache_dir.join("tests").is_dir() { cache_dir.join("tests") } else { cache_dir.to_path_buf() };
    let mut cases = 0usize;
    let mut vary_cases = 0usize;
    let mut age_cases = 0usize;
    let mut expires_cases = 0usize;
    let mut cdn_cases = 0usize;
    let mut expected_cases = 0usize;
    let mut mjs_verdict_cases = 0usize;
    let mut invariants_ok = true;
    let (req_t, resp_t) = (1_700_000_000u64, 1_700_000_002u64);
    let req = CacheRequest::new(b"GET", b"https://cache-tests.example/resource", &[(b"accept-encoding", b"gzip"), (b"accept-language", b"en")]);
    for f in sorted_paths(&tests_dir, |p| p.extension().and_then(|x| x.to_str()) == Some("mjs")) {
        let Ok(text) = fs::read_to_string(&f) else { continue };
        let fname = fname_str(&f);
        let run_mjs_verdicts = matches!(fname, "cc-response.mjs" | "cc-freshness.mjs" | "vary.mjs" | "status.mjs" | "pragma.mjs" | "method.mjs" | "authorization.mjs");
        if run_mjs_verdicts {
            for vc in extract_mjs_cache_cases(&text) {
                let r1_hdrs: Vec<(&[u8], &[u8])> = vc.req1_headers.iter().map(|(k, v)| (k.as_bytes(), v.as_bytes())).collect();
                let r2_hdrs: Vec<(&[u8], &[u8])> = vc.req2_headers.iter().map(|(k, v)| (k.as_bytes(), v.as_bytes())).collect();
                let resp_hdrs: Vec<(&[u8], &[u8])> = vc.resp_headers.iter().map(|(k, v)| (k.as_bytes(), v.as_bytes())).collect();
                let c_req1 = CacheRequest::new(vc.req1_method.as_bytes(), b"https://cache-tests.example/resource", &r1_hdrs);
                let c_req2 = CacheRequest::new(vc.req2_method.as_bytes(), b"https://cache-tests.example/resource", &r2_hdrs);
                let opts = if vc.is_private { CacheOptions::private() } else { CacheOptions::shared() };
                let pol = CachePolicy::with_options(&c_req1, &CacheResponse::new(vc.status, &resp_hdrs), opts, req_t, resp_t);
                let now = if vc.pause_after { resp_t + 3 } else { resp_t + 1 };
                let reused = pol.is_storable() && pol.satisfies_without_revalidation(&c_req2, now);
                mjs_verdict_cases += 1;
                expected_cases += 1;
                cases += 1;
                if reused != vc.expected_cached {
                    invariants_ok = false;
                }
            }
        }
        let (mut extracted_cc, mut extracted_vary, mut extracted_age, mut extracted_expires, mut extracted_pragma) = (Vec::new(), Vec::new(), Vec::new(), Vec::new(), Vec::new());
        let (mut extracted_cdn_cc, mut extracted_cache_status, mut extracted_nvs) = (Vec::new(), Vec::new(), Vec::new());
        let mut pairs = Vec::new();
        for line in text.lines() {
            pairs.clear();
            extract_quoted_pairs(line, &mut pairs);
            for (k, v) in &pairs {
                if k.eq_ignore_ascii_case("cache-control") {
                    extracted_cc.push(v.clone());
                } else if k.eq_ignore_ascii_case("cdn-cache-control") {
                    extracted_cdn_cc.push(v.clone());
                } else if k.eq_ignore_ascii_case("cache-status") {
                    extracted_cache_status.push(v.clone());
                } else if k.eq_ignore_ascii_case("no-vary-search") {
                    extracted_nvs.push(v.clone());
                } else if k.eq_ignore_ascii_case("vary") {
                    extracted_vary.push(v.clone());
                } else if k.eq_ignore_ascii_case("age") {
                    extracted_age.push(v.clone());
                } else if k.eq_ignore_ascii_case("expires") {
                    extracted_expires.push(v.clone());
                } else if k.eq_ignore_ascii_case("pragma") {
                    extracted_pragma.push(v.clone());
                }
            }
        }
        for cc_val in &extracted_cc {
            cases += 1;
            let hdrs = [(b"cache-control".as_slice(), cc_val.as_bytes())];
            let pol_shared = CachePolicy::with_options(&req, &CacheResponse::new(200, &hdrs), CacheOptions::shared(), req_t, resp_t);
            let pol_priv = CachePolicy::with_options(&req, &CacheResponse::new(200, &hdrs), CacheOptions::private(), req_t, resp_t);
            if let Ok(cc) = parse_cache_control(cc_val.as_bytes()) {
                if cc.no_store() && (pol_shared.is_storable() || pol_priv.is_storable()) {
                    invariants_ok = false;
                }
                if cc.private() && pol_shared.is_storable() {
                    invariants_ok = false;
                }
                if cc.no_cache() && pol_shared.satisfies_without_revalidation(&req, resp_t + 1) {
                    invariants_ok = false;
                }
                if let Some(smax) = cc.s_maxage {
                    let life = calculate_freshness_lifetime(cc, 200, None, ExpiresHeader::Absent, None, resp_t, &CacheOptions::shared());
                    if life != u64::from(smax) {
                        invariants_ok = false;
                    }
                } else if let Some(ma) = cc.max_age {
                    let life = calculate_freshness_lifetime(cc, 200, None, ExpiresHeader::Absent, None, resp_t, &CacheOptions::private());
                    if life != u64::from(ma) {
                        invariants_ok = false;
                    }
                    if cc.must_revalidate() && pol_priv.satisfies_without_revalidation(&req, resp_t.saturating_add(u64::from(ma)).saturating_add(5)) {
                        invariants_ok = false;
                    }
                }
            }
        }
        for vary_val in &extracted_vary {
            cases += 1;
            vary_cases += 1;
            let names: Vec<&[u8]> = vary_val.split(',').map(|p| p.trim().as_bytes()).filter(|p| !p.is_empty()).collect();
            if names.is_empty() {
                continue;
            }
            if names.contains(&b"*".as_slice()) {
                if vary_matches(&names, &[(b"accept-encoding", b"gzip")], &[(b"accept-encoding", b"gzip")]) {
                    invariants_ok = false;
                }
            } else {
                let first = names[0];
                if !vary_matches(&[first], &[(first, b"v1")], &[(first, b"v1")]) || vary_matches(&[first], &[(first, b"v1")], &[(first, b"v2")]) {
                    invariants_ok = false;
                }
            }
        }
        for age_val in &extracted_age {
            cases += 1;
            age_cases += 1;
            if let Ok(parsed_age) = age_val.trim().parse::<u32>() {
                let computed = calculate_age(None, parsed_age, req_t, resp_t, resp_t + 10);
                if computed < u64::from(parsed_age).saturating_add(10) {
                    invariants_ok = false;
                }
            }
        }
        for exp_val in &extracted_expires {
            cases += 1;
            expires_cases += 1;
            let exp_hdr = match parse_http_date(exp_val.trim().as_bytes()) {
                Ok(ts) => ExpiresHeader::Valid(ts),
                Err(_) => ExpiresHeader::Invalid,
            };
            let empty_cc = parse_cache_control(b"").unwrap();
            let life = calculate_freshness_lifetime(empty_cc, 200, None, exp_hdr, None, resp_t, &CacheOptions::shared());
            match exp_hdr {
                ExpiresHeader::Invalid => {
                    if life != 0 {
                        invariants_ok = false;
                    }
                }
                ExpiresHeader::Valid(ts) => {
                    let exp_secs = ts.to_unix_secs();
                    let expected = if exp_secs > resp_t as i64 { (exp_secs - resp_t as i64) as u64 } else { 0 };
                    if life != expected {
                        invariants_ok = false;
                    }
                }
                ExpiresHeader::Absent => {}
            }
        }
        for pragma_val in &extracted_pragma {
            cases += 1;
            if pragma_val.to_ascii_lowercase().contains("no-cache") {
                let hdrs = [(b"pragma".as_slice(), pragma_val.as_bytes())];
                let pol = CachePolicy::with_options(&req, &CacheResponse::new(200, &hdrs), CacheOptions::shared(), req_t, resp_t);
                if pol.satisfies_without_revalidation(&req, resp_t + 1) {
                    invariants_ok = false;
                }
            }
        }
        for cdn_val in &extracted_cdn_cc {
            cases += 1;
            cdn_cases += 1;
            if let Ok(cdn_cc) = CdnCacheControl::parse(cdn_val.as_bytes()) {
                let mut buf = [0u8; 256];
                let mut sink = SliceSink::new(&mut buf);
                if cdn_cc.encode(&mut sink).is_ok() && CdnCacheControl::parse(sink.as_slice()) != Ok(cdn_cc) {
                    invariants_ok = false;
                }
            }
        }
        for cs_val in &extracted_cache_status {
            cases += 1;
            cdn_cases += 1;
            if let Ok(cs) = CacheStatus::parse(cs_val.as_bytes()) {
                let mut buf = [0u8; 256];
                let mut sink = SliceSink::new(&mut buf);
                if cs.encode(&mut sink).is_ok() && CacheStatus::parse(sink.as_slice()).is_err() {
                    invariants_ok = false;
                }
            }
        }
        for nvs_val in &extracted_nvs {
            cases += 1;
            cdn_cases += 1;
            if let Ok(nvs) = NoVarySearch::parse(nvs_val.as_bytes()) {
                let mut buf = [0u8; 256];
                let mut sink = SliceSink::new(&mut buf);
                if nvs.encode(&mut sink).is_ok() && NoVarySearch::parse(sink.as_slice()).is_err() {
                    invariants_ok = false;
                }
            }
        }
    }
    if cases > 0 {
        r.check("corpora_cache_tests", "http_cache_tests_rfc9111_vectors", invariants_ok, "cache-tests RFC 9111 policy/expected mismatch");
        if !r.quiet_stdout {
            println!("  [corpora] cache-tests: executed_vectors={cases} expected_cases={expected_cases} mjs_verdicts={mjs_verdict_cases} vary={vary_cases} age={age_cases} expires={expires_cases} cdn={cdn_cases}");
        }
    }
    cases
}
fn run_wpt_fetch_headers_corpus(r: &mut ConformanceReport, root: &Path) -> usize {
    let headers_dir = resolve_dir_or_fallback(root.join("fetch").join("api").join("headers"), root.to_path_buf());
    let files = walk_corpus_files(&headers_dir);
    let mut pairs = Vec::new();
    let mut structured_cases: Vec<(Vec<u8>, Vec<u8>, bool)> = Vec::new();
    for f in &files {
        let Some((_, raw)) = read_corpus_file_if_ext(f, &["js"]) else { continue };
        let Ok(text) = String::from_utf8(raw) else { continue };
        // Upstream WPT fetch/api/headers/headers-basic.any.js: `var headerDict = { "name1": "value1", ... }`
        if let Some(hd_pos) = text.find("var headerDict =")
            && let Some(brace_off) = text[hd_pos..].find('{')
            && let Some((dict_body, _)) = extract_js_balanced_block(&text[hd_pos..], brace_off, b'{', b'}')
        {
            let mut dict_pairs = Vec::new();
            for line in dict_body.lines() {
                if let Some((lhs, rhs)) = line.split_once(':') {
                    let lhs_t = lhs.trim();
                    let rhs_t = rhs.trim().trim_end_matches(',');
                    if lhs_t.len() >= 2 && rhs_t.len() >= 2 && matches!(lhs_t.as_bytes()[0], b'"' | b'\'') && matches!(rhs_t.as_bytes()[0], b'"' | b'\'') {
                        let k = unescape_js_string_bytes(&lhs_t[1..lhs_t.len() - 1]);
                        let v = unescape_js_string_bytes(&rhs_t[1..rhs_t.len() - 1]);
                        dict_pairs.push((k, v));
                    }
                }
            }
            for (k, v) in dict_pairs {
                structured_cases.push((k, v, true));
            }
        }
        // Upstream WPT fetch/api/headers/headers-errors.any.js: `assert_throws_js(TypeError, ... new Headers([["name", "val"]]))`
        for line in text.lines() {
            if line.contains("assert_throws_js(TypeError") && line.contains("new Headers([[") {
                let mut bad_pairs = Vec::new();
                extract_quoted_pairs(line, &mut bad_pairs);
                for (k, v) in bad_pairs {
                    let kb = unescape_js_string_bytes(&k);
                    let vb = unescape_js_string_bytes(&v);
                    let bad_name =
                        kb.is_empty() || kb.iter().any(|&b| b <= 0x20 || b >= 0x7f || matches!(b, b'(' | b')' | b'<' | b'>' | b'@' | b',' | b';' | b':' | b'\\' | b'"' | b'/' | b'[' | b']' | b'?' | b'=' | b'{' | b'}'));
                    let bad_val = vb.iter().any(|&b| (b < 0x20 && b != b'\t') || b == 0x7f);
                    if bad_name || bad_val {
                        structured_cases.push((kb, vb, false));
                    }
                }
            }
            extract_quoted_pairs(line, &mut pairs);
        }
    }
    if files.is_empty() {
        return 0;
    }
    let mut verdicts_ok = true;
    let mut valid_checked = 0usize;
    let mut reject_checked = 0usize;
    let cfg = SecureConfig::default();
    for (name, val, expected_ok) in &structured_cases {
        let mut out = [0u8; 512];
        let mut sink = SliceSink::new(&mut out);
        let hdrs = [(b"Host".as_slice(), b"wpt.example".as_slice()), (name.as_slice(), val.as_slice())];
        let accepted = marbhttp_header_secure::encode_http1_request_head(b"GET", b"/", &hdrs, &cfg, &mut sink).is_ok() && h1_req_ok(sink.as_slice());
        if accepted != *expected_ok {
            verdicts_ok = false;
        }
        if *expected_ok {
            valid_checked += 1;
        } else {
            reject_checked += 1;
        }
    }
    for (k, v) in &pairs {
        let kb = unescape_js_string_bytes(k);
        let vb = unescape_js_string_bytes(v);
        if kb.is_empty() || kb.len() > 128 || vb.len() > 512 {
            continue;
        }
        let name_has_bad = kb.iter().any(|&b| b <= 0x20 || b >= 0x7f || b == b':' || b == b'(' || b == b')' || b == b'/' || b == b' ');
        let val_has_ctl = vb.iter().any(|&b| (b < 0x20 && b != b'\t') || b == 0x7f);
        if name_has_bad || val_has_ctl {
            let mut out = [0u8; 1024];
            let mut sink = SliceSink::new(&mut out);
            let hdrs = [(b"Host".as_slice(), b"wpt.example".as_slice()), (kb.as_slice(), vb.as_slice())];
            if marbhttp_header_secure::encode_http1_request_head(b"GET", b"/", &hdrs, &cfg, &mut sink).is_ok() {
                verdicts_ok = false;
            }
            reject_checked += 1;
        }
    }
    let total = valid_checked + reject_checked;
    r.check("corpora_wpt_fetch_headers", "wpt_fetch_headers_verdicts", total > 0 && verdicts_ok, "WPT fetch/api/headers verdict mismatch");
    if !r.quiet_stdout {
        println!("  [corpora] wpt-fetch-headers: files={} valid_verdicts={valid_checked} reject_verdicts={reject_checked}", files.len());
    }
    total
}
fn run_wpt_mimesniff_corpus(r: &mut ConformanceReport, root: &Path) -> usize {
    let res_dir = resolve_dir_or_fallback(root.join("mimesniff").join("mime-types").join("resources"), root.to_path_buf());
    let files = walk_corpus_files(&res_dir);
    let mut total = 0usize;
    let mut valid_checked = 0usize;
    let mut invalid_checked = 0usize;
    let mut verdicts_ok = true;
    for f in &files {
        if fname_str(f).contains("minimized") {
            continue;
        }
        let Some((_, raw)) = read_corpus_file_if_ext(f, &["json"]) else { continue };
        let Ok(val) = parse_json_bytes(&raw) else {
            r.check("corpora_wpt_mimesniff", fname_str(f), false, "bad WPT mimesniff JSON");
            continue;
        };
        let Some(arr) = val.as_arr() else { continue };
        for item in arr {
            let Some(input) = item.get("input").and_then(JVal::as_str) else { continue };
            let Some(output_val) = item.get("output") else { continue };
            let ib = input.as_bytes();
            let parsed = parse_media_type(ib);
            match output_val {
                JVal::Null => {
                    let is_rfc_invalid = !ib.contains(&b'/')
                        || ib.iter().any(|&b| b < 0x20 || b == 0x7f)
                        || ib.starts_with(b"/")
                        || ib.ends_with(b"/")
                        || ib.split(|&b| b == b';').next().is_some_and(|ess| {
                            let ess = trim_ows(ess);
                            ess.split(|&b| b == b'/').count() != 2 || ess.contains(&b' ')
                        });
                    if is_rfc_invalid {
                        total += 1;
                        invalid_checked += 1;
                        if parsed.is_ok() {
                            verdicts_ok = false;
                        }
                    }
                }
                JVal::Str(expected_out) => {
                    let essence = expected_out.split(';').next().unwrap_or("");
                    let Some((exp_ty, exp_sub)) = essence.split_once('/') else { continue };
                    let has_only_rfc_ascii = ib.iter().all(|&b| (0x20..=0x7e).contains(&b));
                    if has_only_rfc_ascii && let Ok(mt) = parsed {
                        total += 1;
                        valid_checked += 1;
                        if !mt.is_type(exp_ty.as_bytes(), exp_sub.as_bytes()) {
                            verdicts_ok = false;
                        }
                        if !input.contains('"')
                            && let Some(exp_cs) = expected_out.split(';').skip(1).find_map(|p| p.trim().strip_prefix("charset="))
                            && !exp_cs.contains('"')
                            && mt.param(b"charset").is_none_or(|got| !got.eq_ignore_ascii_case(exp_cs.as_bytes()))
                        {
                            verdicts_ok = false;
                        }
                    } else if has_only_rfc_ascii && !input.contains('"') && !input.starts_with(' ') && !input.ends_with(' ') {
                        // Strictly check RFC 9110 valid parameterized and bare media types rather than silently skipping on Err.
                        let is_tchar = |b: u8| matches!(b, b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~' | b'0'..=b'9' | b'A'..=b'Z' | b'a'..=b'z');
                        let rfc_clean_params = input.split(';').skip(1).all(|p| {
                            let p = p.trim();
                            p.split_once('=').is_some_and(|(k, v)| !k.is_empty() && !v.is_empty() && k.bytes().all(is_tchar) && v.bytes().all(is_tchar))
                        });
                        if rfc_clean_params {
                            total += 1;
                            valid_checked += 1;
                            verdicts_ok = false;
                        }
                    }
                }
                _ => {}
            }
        }
    }
    if total > 0 {
        r.check("corpora_wpt_mimesniff", "wpt_mimesniff_media_type_verdicts", verdicts_ok, "WPT mimesniff media-type verdict mismatch");
        if !r.quiet_stdout {
            println!("  [corpora] wpt-mimesniff: total={total} valid_checked={valid_checked} invalid_checked={invalid_checked}");
        }
    }
    total
}
fn is_wpt_negative_fixture(path: &Path) -> bool {
    let low = path.to_string_lossy().to_ascii_lowercase();
    ["invalid", "malformed", "bad", "error", "fail", "syntax", "corrupt", "broken", "illegal", "empty", "non-ascii", "experimental-features", "tentative"].iter().any(|k| low.contains(k))
}
fn is_wpt_template_val(val: &str) -> bool {
    val.contains("{{") || val.contains("${") || val.contains("%(") || val.contains("<")
}
fn extract_js_array_header_values(text: &str, header_name: &str, out: &mut Vec<String>) {
    let lower_name = header_name.to_ascii_lowercase();
    for line in text.lines() {
        let trimmed = line.trim();
        let lower_line = trimmed.to_ascii_lowercase();
        for quote in ['"', '\''] {
            let needle = format!("[{quote}{lower_name}{quote}");
            let Some(pos) = lower_line.find(&needle) else { continue };
            let after = trimmed[pos + needle.len()..].trim_start();
            let Some(after_comma) = after.strip_prefix(',') else { continue };
            let rest = after_comma.trim_start();
            let Some(q2) = rest.chars().next().filter(|&c| c == '"' || c == '\'') else { continue };
            let inner = &rest[1..];
            if let Some(end) = inner.find(q2) {
                let val = inner[..end].trim();
                if !val.is_empty() && !is_wpt_template_val(val) {
                    out.push(val.to_string());
                }
            }
        }
    }
}
fn extract_js_quoted_field(block: &str, key: &str) -> Option<String> {
    for pat in [format!("{key}:"), format!("\"{key}\":"), format!("'{key}':")] {
        let Some(pos) = block.find(&pat) else { continue };
        let rest = block[pos + pat.len()..].trim_start();
        let q = rest.chars().next().filter(|&c| c == '"' || c == '\'')?;
        let mut out = String::new();
        let bytes = &rest.as_bytes()[1..];
        let mut i = 0usize;
        while i < bytes.len() {
            if bytes[i] == b'\\' && i + 1 < bytes.len() {
                match bytes[i + 1] {
                    b't' => out.push('\t'),
                    b'r' => out.push('\r'),
                    b'n' => out.push('\n'),
                    b'\\' => out.push('\\'),
                    b'"' => out.push('"'),
                    b'\'' => out.push('\''),
                    b'u' if i + 5 < bytes.len() => {
                        if let Ok(cp) = u32::from_str_radix(&rest[1 + i + 2..1 + i + 6], 16)
                            && let Some(ch) = char::from_u32(cp)
                        {
                            out.push(ch);
                        }
                        i += 6;
                        continue;
                    }
                    other => out.push(other as char),
                }
                i += 2;
                continue;
            }
            if bytes[i] == q as u8 {
                return Some(out);
            }
            out.push(bytes[i] as char);
            i += 1;
        }
    }
    None
}
fn extract_js_usize_field(block: &str, key: &str) -> Option<usize> {
    let pat = format!("{key}:");
    let pos = block.find(&pat)?;
    let rest = block[pos + pat.len()..].trim_start();
    let end = rest.find(|c: char| !c.is_ascii_digit()).unwrap_or(rest.len());
    rest[..end].parse().ok()
}
fn extract_js_data_concat(block: &str) -> Option<String> {
    let pos = block.find("data:")?;
    let rest = block[pos + 5..].trim_start();
    let open = rest.find('[')?;
    let close = rest[open + 1..].find(']')?;
    let inner = &rest[open + 1..open + 1 + close];
    let mut joined = String::new();
    let mut i = 0usize;
    let b = inner.as_bytes();
    while i < b.len() {
        if b[i] == b'"' || b[i] == b'\'' {
            let q = b[i];
            i += 1;
            let start = i;
            while i < b.len() && b[i] != q {
                i += 1;
            }
            joined.push_str(&inner[start..i]);
        }
        i += 1;
    }
    Some(joined)
}
fn split_js_object_blocks(section: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut depth = 0usize;
    let mut start = None;
    for (idx, ch) in section.char_indices() {
        match ch {
            '{' => {
                if depth == 0 {
                    start = Some(idx);
                }
                depth += 1;
            }
            '}' => {
                depth = depth.saturating_sub(1);
                if depth == 0
                    && let Some(s) = start.take()
                {
                    out.push(&section[s..=idx]);
                }
            }
            _ => {}
        }
    }
    out
}
fn run_wpt_range_corpus(r: &mut ConformanceReport, root: &Path) -> usize {
    let range_dir = resolve_dir_or_fallback(root.join("fetch").join("range"), root.to_path_buf());
    let files = walk_corpus_files(&range_dir);
    let (mut ranges, mut content_ranges, mut if_ranges) = (Vec::new(), Vec::new(), Vec::new());
    let (mut blob_supported, mut blob_unsupported) = (0usize, 0usize);
    let mut specs = [ByteRangeSpec::From(0); 16];
    let mut resolved = [ResolvedByteRange { start: 0, end: 0 }; 16];
    let (mut total, mut parsed_ok, mut verdicts_ok) = (0usize, 0usize, true);
    for f in &files {
        let Some((ext, raw)) = read_corpus_file_if_ext(f, &["headers", "js", "py", "html", "htm"]) else { continue };
        let Ok(text) = std::str::from_utf8(&raw) else { continue };
        let strict_valid = ext == "headers" && !is_wpt_negative_fixture(f);
        let mut tmp = Vec::new();
        extract_header_lines(text, "Range", &mut tmp);
        ranges.extend(tmp.drain(..).map(|v| (v, strict_valid)));
        extract_header_lines(text, "Content-Range", &mut tmp);
        content_ranges.extend(tmp.drain(..).map(|v| (v, strict_valid)));
        extract_header_lines(text, "If-Range", &mut tmp);
        if_ranges.extend(tmp.drain(..).map(|v| (v, strict_valid)));
        if ext == "js"
            && let Some(sup_pos) = text.find("supportedBlobRange")
        {
            let unsup_pos = text.find("unsupportedBlobRange").unwrap_or(text.len());
            for blk in split_js_object_blocks(&text[sup_pos..unsup_pos]) {
                let Some(range_val) = extract_js_quoted_field(blk, "range") else { continue };
                let Some(cr_val) = extract_js_quoted_field(blk, "content_range") else { continue };
                let Some(exp_len) = extract_js_usize_field(blk, "content_length") else { continue };
                let Some(data_str) = extract_js_data_concat(blk) else { continue };
                let exp_result = extract_js_quoted_field(blk, "result");
                // RFC 9110 §14.1.2 forbids OWS inside `bytes=first-last`; skip Fetch-Blob-specific OWS cases.
                if range_val.contains(' ') || range_val.contains('\t') {
                    continue;
                }
                total += 1;
                blob_supported += 1;
                let range_ok =
                    parse_byte_ranges_into(range_val.as_bytes(), &mut specs).ok().and_then(|n| (n == 1).then(|| resolve_byte_ranges(&specs[..n], data_str.len() as u64, &mut resolved).ok()).flatten()).is_some_and(|rn| {
                        rn == 1
                            && match parse_content_range(cr_val.as_bytes()) {
                                Ok(ContentRange::Bytes { start, end, complete_len }) => {
                                    let seg = resolved[0];
                                    let slice_ok = exp_result.as_deref().is_none_or(|res| data_str.as_bytes().get(seg.start as usize..=seg.end as usize) == Some(res.as_bytes()));
                                    seg.start == start && seg.end == end && complete_len == Some(data_str.len() as u64) && (seg.end - seg.start + 1) as usize == exp_len && slice_ok
                                }
                                _ => false,
                            }
                    });
                if range_ok {
                    parsed_ok += 1;
                } else {
                    verdicts_ok = false;
                }
            }
            if unsup_pos < text.len() {
                let end_unsup = text[unsup_pos..].find("];").map_or(text.len(), |off| unsup_pos + off);
                for blk in split_js_object_blocks(&text[unsup_pos..end_unsup]) {
                    let Some(range_val) = extract_js_quoted_field(blk, "range") else { continue };
                    let data_len = extract_js_data_concat(blk).map_or(0u64, |s| s.len() as u64);
                    // Skip Blob-API-only restrictions that are valid under RFC 9110 (case-insensitive unit, multi-range).
                    let is_multi = range_val.contains(',');
                    let is_mixed_case_bytes = range_val.len() >= 6 && range_val[..6].eq_ignore_ascii_case("bytes=") && !range_val.starts_with("bytes=");
                    if is_multi || is_mixed_case_bytes {
                        continue;
                    }
                    total += 1;
                    blob_unsupported += 1;
                    let rejected = match parse_byte_ranges_into(range_val.as_bytes(), &mut specs) {
                        Err(_) => true,
                        Ok(n) => matches!(resolve_byte_ranges(&specs[..n], data_len, &mut resolved), Err(_) | Ok(0)),
                    };
                    if rejected {
                        parsed_ok += 1;
                    } else {
                        verdicts_ok = false;
                    }
                }
            }
        }
    }
    for (val, strict_valid) in &ranges {
        if is_wpt_template_val(val) {
            continue;
        }
        total += 1;
        match parse_byte_ranges_into(val.as_bytes(), &mut specs) {
            Ok(n) => {
                parsed_ok += 1;
                if let Ok(rn) = resolve_byte_ranges(&specs[..n], 10_000, &mut resolved) {
                    for seg in &resolved[..rn] {
                        if seg.start > seg.end || seg.end >= 10_000 {
                            verdicts_ok = false;
                        }
                    }
                }
            }
            Err(_) if *strict_valid => verdicts_ok = false,
            Err(_) => {}
        }
    }
    for (val, strict_valid) in &content_ranges {
        if is_wpt_template_val(val) {
            continue;
        }
        total += 1;
        match parse_content_range(val.as_bytes()) {
            Ok(ContentRange::Bytes { start, end, complete_len }) => {
                parsed_ok += 1;
                if start > end || complete_len.is_some_and(|cl| end >= cl) {
                    verdicts_ok = false;
                }
            }
            Ok(_) => parsed_ok += 1,
            Err(_) if *strict_valid => verdicts_ok = false,
            Err(_) => {}
        }
    }
    for (val, strict_valid) in &if_ranges {
        if is_wpt_template_val(val) {
            continue;
        }
        total += 1;
        match parse_if_range(val.as_bytes()) {
            Ok(_) => parsed_ok += 1,
            Err(_) if *strict_valid => verdicts_ok = false,
            Err(_) => {}
        }
    }
    if total > 0 {
        r.check("corpora_wpt_range", "wpt_range_header_verdicts", verdicts_ok && parsed_ok > 0, "WPT fetch/range verdict mismatch");
        if !r.quiet_stdout {
            println!("  [corpora] wpt-range: files={} total={total} parsed={parsed_ok} blob_supported={blob_supported} blob_unsupported={blob_unsupported}", files.len());
        }
    }
    total
}
fn run_wpt_cache_corpus(r: &mut ConformanceReport, root: &Path) -> usize {
    let cache_dir = resolve_dir_or_fallback(root.join("fetch").join("http-cache"), root.to_path_buf());
    let files = walk_corpus_files(&cache_dir);
    let (mut ccs, mut etags) = (Vec::new(), Vec::new());
    for f in &files {
        let Some((ext, raw)) = read_corpus_file_if_ext(f, &["headers", "js", "py", "html", "htm", "json"]) else { continue };
        let Ok(text) = std::str::from_utf8(&raw) else { continue };
        let strict_valid = ext == "headers" && !is_wpt_negative_fixture(f);
        let mut tmp = Vec::new();
        extract_header_lines(text, "Cache-Control", &mut tmp);
        extract_js_array_header_values(text, "Cache-Control", &mut tmp);
        ccs.extend(tmp.drain(..).map(|v| (v, strict_valid)));
        extract_header_lines(text, "ETag", &mut tmp);
        extract_js_array_header_values(text, "ETag", &mut tmp);
        etags.extend(tmp.drain(..).map(|v| (v, strict_valid)));
    }
    let (mut total, mut parsed_ok, mut verdicts_ok) = (0usize, 0usize, true);
    for (val, strict_valid) in &ccs {
        if is_wpt_template_val(val) {
            continue;
        }
        total += 1;
        match parse_cache_control(val.as_bytes()) {
            Ok(cc) => {
                parsed_ok += 1;
                let fresh = calculate_freshness_lifetime(cc, 200, None, ExpiresHeader::Absent, None, 1_700_000_000, &CacheOptions::shared());
                if cc.no_store() && fresh > 0 && cc.max_age.is_none() && cc.s_maxage.is_none() {
                    verdicts_ok = false;
                }
                if cc.max_age == Some(0) && cc.s_maxage.is_none() && fresh != 0 {
                    verdicts_ok = false;
                }
            }
            Err(_) if *strict_valid => verdicts_ok = false,
            Err(_) => {}
        }
    }
    for (val, strict_valid) in &etags {
        if is_wpt_template_val(val) {
            continue;
        }
        total += 1;
        match parse_etag(val.as_bytes()) {
            Ok(et) => {
                parsed_ok += 1;
                if !et.weak && if_match(val.as_bytes(), Some(&et)) != Ok(true) {
                    verdicts_ok = false;
                }
                if et.weak && if_none_match(val.as_bytes(), Some(&et)) != Ok(false) {
                    verdicts_ok = false;
                }
            }
            Err(_) if *strict_valid => verdicts_ok = false,
            Err(_) => {}
        }
    }
    if total > 0 {
        r.check("corpora_wpt_cache", "wpt_http_cache_verdicts", verdicts_ok && parsed_ok > 0, "WPT fetch/http-cache verdict mismatch");
        if !r.quiet_stdout {
            println!("  [corpora] wpt-cache: files={} total={total} parsed={parsed_ok}", files.len());
        }
    }
    total
}
type HeaderValidator = fn(&[u8]) -> bool;

fn check_header_roundtrip<T: Copy + PartialEq, R, E1, E2, const N: usize>(b: &[u8], parse: fn(&[u8]) -> Result<T, E1>, encode: impl FnOnce(T, &mut SliceSink<'_>) -> Result<R, E2>) -> bool {
    parse(b).is_ok_and(|v| check_roundtrip_ok::<N>(|s| encode(v, s).is_ok(), |out| parse(out).ok() == Some(v)))
}

fn check_roundtrip_ok<const N: usize>(encode: impl FnOnce(&mut SliceSink<'_>) -> bool, reparse: impl FnOnce(&[u8]) -> bool) -> bool {
    let mut buf = [0u8; N];
    let mut sink = SliceSink::new(&mut buf);
    encode(&mut sink) && reparse(sink.as_slice())
}

#[derive(Default)]
struct WptHeaderTally {
    total: usize,
    parsed_ok: usize,
    strict_total: usize,
    strict_failed: usize,
}

impl WptHeaderTally {
    fn record(&mut self, ok: bool, strict_valid: bool, skip_strict: bool, expect_reject: bool) {
        self.total += 1;
        if expect_reject {
            if !ok {
                self.parsed_ok += 1;
            } else {
                self.strict_failed += 1;
            }
            self.strict_total += 1;
        } else {
            let enforce = strict_valid && !skip_strict;
            if ok {
                self.parsed_ok += 1;
            } else if enforce {
                self.strict_failed += 1;
            }
            if enforce {
                self.strict_total += 1;
            }
        }
    }

    fn scan_specs(&mut self, text: &str, strict_valid: bool, cfg: &WptHeaderCorpusSpec<'_>, extracted: &mut Vec<String>) {
        for &(hdr_name, validate_fn) in cfg.specs {
            extracted.clear();
            extract_header_lines(text, hdr_name, extracted);
            if cfg.include_py_pairs {
                extract_py_header_pairs(text, &hdr_name.to_ascii_lowercase(), extracted);
            }
            for val in extracted.iter() {
                if is_wpt_template_val(val) {
                    continue;
                }
                self.record(validate_fn(val.as_bytes()), strict_valid, (cfg.skip_strict)(val), (cfg.expect_reject)(val));
            }
        }
    }

    fn scan_simple(&mut self, text: &str, strict_valid: bool, specs: &[(&str, HeaderValidator)], include_py_pairs: bool, extracted: &mut Vec<String>) {
        for &(hdr_name, validate_fn) in specs {
            extracted.clear();
            extract_header_lines(text, hdr_name, extracted);
            if include_py_pairs {
                extract_py_header_pairs(text, &hdr_name.to_ascii_lowercase(), extracted);
            }
            for val in extracted.iter() {
                if is_wpt_template_val(val) {
                    continue;
                }
                self.record(validate_fn(val.as_bytes()), strict_valid, false, false);
            }
        }
    }
}

struct WptHeaderCorpusSpec<'a> {
    suite: &'a str,
    tag: &'a str,
    check_name: &'a str,
    dir: PathBuf,
    specs: &'a [(&'a str, HeaderValidator)],
    include_py_pairs: bool,
    skip_strict: fn(&str) -> bool,
    expect_reject: fn(&str) -> bool,
}

fn run_wpt_header_corpus_with(r: &mut ConformanceReport, cfg: WptHeaderCorpusSpec<'_>) -> usize {
    let files = walk_corpus_files(&cfg.dir);
    let mut tally = WptHeaderTally::default();
    let mut extracted = Vec::new();
    for f in &files {
        let Some((ext, raw)) = read_corpus_file_if_ext(f, &["headers", "js", "py", "html", "htm"]) else { continue };
        let Ok(text) = std::str::from_utf8(&raw) else { continue };
        let strict_valid = ext == "headers" && !is_wpt_negative_fixture(f);
        tally.scan_specs(text, strict_valid, &cfg, &mut extracted);
    }
    if tally.total > 0 {
        let verdicts_ok = tally.parsed_ok > 0 && tally.strict_failed == 0;
        r.check(cfg.suite, cfg.check_name, verdicts_ok, &format!("WPT {} verdict mismatch (parsed={}/{}, strict_failed={}/{})", cfg.tag, tally.parsed_ok, tally.total, tally.strict_failed, tally.strict_total));
        if !r.quiet_stdout {
            println!("  [corpora] {}: files={} total={} parsed={} strict_checked={} strict_failed={}", cfg.tag, files.len(), tally.total, tally.parsed_ok, tally.strict_total, tally.strict_failed);
        }
    }
    tally.total
}
fn run_wpt_header_corpus(r: &mut ConformanceReport, suite: &str, tag: &str, check_name: &str, dir: PathBuf, specs: &[(&str, HeaderValidator)], include_py_pairs: bool) -> usize {
    run_wpt_header_corpus_with(r, WptHeaderCorpusSpec { suite, tag, check_name, dir, specs, include_py_pairs, skip_strict: |_| false, expect_reject: |_| false })
}
fn run_wpt_csp_corpus(r: &mut ConformanceReport, root: &Path) -> usize {
    fn check_csp(b: &[u8]) -> bool {
        ContentSecurityPolicy::parse(b).is_ok_and(|p| p.directives().count() > 0 || b.trim_ascii().is_empty())
    }
    run_wpt_header_corpus(
        r,
        "corpora_wpt_csp",
        "wpt-csp",
        "wpt_csp_policy_verdicts",
        resolve_dir_or_fallback(root.join("content-security-policy"), root.to_path_buf()),
        &[("Content-Security-Policy", check_csp), ("Content-Security-Policy-Report-Only", check_csp)],
        false,
    )
}
fn run_wpt_referrer_corpus(r: &mut ConformanceReport, root: &Path) -> usize {
    fn check_ref(b: &[u8]) -> bool {
        check_header_roundtrip::<_, _, _, _, 64>(b, ReferrerPolicy::parse, |v, s| v.encode(s))
    }
    run_wpt_header_corpus(r, "corpora_wpt_referrer", "wpt-referrer", "wpt_referrer_policy_verdicts", resolve_dir_or_fallback(root.join("referrer-policy"), root.to_path_buf()), &[("Referrer-Policy", check_ref)], false)
}
fn extract_py_header_pairs(text: &str, header_name: &str, out: &mut Vec<String>) {
    let lower_name = header_name.to_ascii_lowercase();
    for line in text.lines() {
        let trimmed = line.trim();
        let lower_line = trimmed.to_ascii_lowercase();
        for prefix in ["", "b"] {
            for quote in ['\'', '"'] {
                let needle = format!("{prefix}{quote}{lower_name}{quote}");
                let Some(pos) = lower_line.find(&needle) else { continue };
                let after = trimmed[pos + needle.len()..].trim_start();
                let Some(after_sep) = after.strip_prefix(',').or_else(|| after.strip_prefix(':')) else { continue };
                let rest = after_sep.trim_start();
                let rest = rest.strip_prefix('b').filter(|r| r.starts_with('\'') || r.starts_with('"')).unwrap_or(rest);
                let Some(q2) = rest.chars().next().filter(|&c| c == '\'' || c == '"') else { continue };
                let inner = &rest[1..];
                if let Some(end) = inner.find(q2) {
                    let val = inner[..end].trim();
                    if !val.is_empty() && !is_wpt_template_val(val) {
                        out.push(val.to_string());
                    }
                }
            }
        }
    }
}
fn is_strict_valid_traceparent_v00(val: &str) -> bool {
    let b = val.as_bytes();
    if b.len() != 55 || b[2] != b'-' || b[35] != b'-' || b[52] != b'-' {
        return false;
    }
    let is_lower_hex = |s: &[u8]| s.iter().all(|&c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c));
    let (ver, tid, pid, flg) = (&b[0..2], &b[3..35], &b[36..52], &b[53..55]);
    ver == b"00" && is_lower_hex(tid) && is_lower_hex(pid) && is_lower_hex(flg) && tid.iter().any(|&c| c != b'0') && pid.iter().any(|&c| c != b'0')
}
fn is_known_invalid_traceparent(val: &str) -> bool {
    let b = val.as_bytes();
    b.starts_with(b"ff-") || b.len() < 55 || (b.len() >= 35 && &b[3..35] == b"00000000000000000000000000000000") || (b.len() >= 52 && &b[36..52] == b"0000000000000000")
}
fn run_w3c_trace_context_corpus(r: &mut ConformanceReport, root: &Path) -> usize {
    let tc_dir = resolve_dir_or_fallback(root.join("test"), root.to_path_buf());
    let files = walk_corpus_files(&tc_dir);
    let (mut traceparents, mut tracestates) = (Vec::new(), Vec::new());
    for f in &files {
        let Some((_, raw)) = read_corpus_file_if_ext(f, &["py", "headers", "txt"]) else { continue };
        let Ok(text) = std::str::from_utf8(&raw) else { continue };
        extract_header_lines(text, "traceparent", &mut traceparents);
        extract_header_lines(text, "tracestate", &mut tracestates);
        extract_py_header_pairs(text, "traceparent", &mut traceparents);
        extract_py_header_pairs(text, "tracestate", &mut tracestates);
    }
    let (mut total, mut tp_ok, mut tp_rejected, mut ts_ok, mut verdicts_ok) = (0usize, 0usize, 0usize, 0usize, true);
    for val in &traceparents {
        total += 1;
        let parsed = Traceparent::parse(val.as_bytes());
        if is_strict_valid_traceparent_v00(val) {
            match parsed {
                Ok(tp) => {
                    tp_ok += 1;
                    let mut buf = [0u8; 64];
                    if tp.encode(&mut SliceSink::new(&mut buf)).ok().and_then(|n| Traceparent::parse(&buf[..n]).ok()).as_ref() != Some(&tp) {
                        verdicts_ok = false;
                    }
                }
                Err(_) => verdicts_ok = false,
            }
        } else if is_known_invalid_traceparent(val) {
            if parsed.is_ok() {
                verdicts_ok = false;
            } else {
                tp_rejected += 1;
            }
        } else if let Ok(tp) = parsed {
            tp_ok += 1;
            let mut buf = [0u8; 64];
            if tp.encode(&mut SliceSink::new(&mut buf)).ok().and_then(|n| Traceparent::parse(&buf[..n]).ok()).as_ref() != Some(&tp) {
                verdicts_ok = false;
            }
        }
    }
    for val in &tracestates {
        total += 1;
        let parsed = Tracestate::parse(val.as_bytes());
        let known_invalid_ts = val.starts_with('=') || val.bytes().any(|b| b < 0x20 || b == 0x7f);
        if known_invalid_ts {
            if parsed.is_ok() {
                verdicts_ok = false;
            }
        } else if let Ok(ts) = parsed {
            let _ = ts.as_slice().len();
            ts_ok += 1;
        }
    }
    if total > 0 {
        r.check("corpora_w3c_trace_context", "w3c_trace_context_verdicts", tp_ok > 0 && ts_ok > 0 && verdicts_ok, "W3C Trace Context verdict or roundtrip failed");
        if !r.quiet_stdout {
            println!("  [corpora] w3c-trace-context: files={} total={total} traceparent_ok={tp_ok} traceparent_rejected={tp_rejected} tracestate_ok={ts_ok}", files.len());
        }
    }
    total
}
fn run_wpt_clear_site_data_corpus(r: &mut ConformanceReport, root: &Path) -> usize {
    fn check_csd(b: &[u8]) -> bool {
        check_header_roundtrip::<_, _, _, _, 128>(b, ClearSiteData::parse, |v, s| v.encode(s))
    }
    run_wpt_header_corpus(
        r,
        "corpora_wpt_clear_site_data",
        "wpt-clear-site-data",
        "wpt_clear_site_data_verdicts",
        resolve_dir_or_fallback(root.join("clear-site-data"), root.to_path_buf()),
        &[("Clear-Site-Data", check_csd)],
        true,
    )
}
fn run_wpt_coop_corpus(r: &mut ConformanceReport, root: &Path) -> usize {
    fn check_coop(b: &[u8]) -> bool {
        check_header_roundtrip::<_, _, _, _, 64>(b, CrossOriginOpenerPolicy::parse, |v, s| v.encode(s))
    }
    fn is_coop_proposal(val: &str) -> bool {
        val.starts_with("same-site") || val.contains("unsafe-allow-outgoing") || val.contains("restrict-properties")
    }
    run_wpt_header_corpus_with(
        r,
        WptHeaderCorpusSpec {
            suite: "corpora_wpt_coop",
            tag: "wpt-coop",
            check_name: "wpt_coop_verdicts",
            dir: resolve_dir_or_fallback(root.join("html").join("cross-origin-opener-policy"), root.to_path_buf()),
            specs: &[("Cross-Origin-Opener-Policy", check_coop), ("Cross-Origin-Opener-Policy-Report-Only", check_coop)],
            include_py_pairs: false,
            skip_strict: is_coop_proposal,
            expect_reject: |_| false,
        },
    )
}
fn run_wpt_coep_corpus(r: &mut ConformanceReport, root: &Path) -> usize {
    fn check_coep(b: &[u8]) -> bool {
        check_header_roundtrip::<_, _, _, _, 64>(b, CrossOriginEmbedderPolicy::parse, |v, s| v.encode(s))
    }
    fn is_unknown_null(val: &str) -> bool {
        val.contains("unknown-should-be-parsed-as-null")
    }
    run_wpt_header_corpus_with(
        r,
        WptHeaderCorpusSpec {
            suite: "corpora_wpt_coep",
            tag: "wpt-coep",
            check_name: "wpt_coep_verdicts",
            dir: resolve_dir_or_fallback(root.join("html").join("cross-origin-embedder-policy"), root.to_path_buf()),
            specs: &[("Cross-Origin-Embedder-Policy", check_coep), ("Cross-Origin-Embedder-Policy-Report-Only", check_coep)],
            include_py_pairs: false,
            skip_strict: |_| false,
            expect_reject: is_unknown_null,
        },
    )
}
fn run_wpt_fetch_metadata_corpus(r: &mut ConformanceReport, root: &Path) -> usize {
    fn check_site(b: &[u8]) -> bool {
        check_header_roundtrip::<_, _, _, _, 32>(b, SecFetchSite::parse, |v, s| v.encode(s))
    }
    fn check_mode(b: &[u8]) -> bool {
        check_header_roundtrip::<_, _, _, _, 32>(b, SecFetchMode::parse, |v, s| v.encode(s))
    }
    fn check_dest(b: &[u8]) -> bool {
        check_header_roundtrip::<_, _, _, _, 32>(b, SecFetchDest::parse, |v, s| v.encode(s))
    }
    fn check_user(b: &[u8]) -> bool {
        check_header_roundtrip::<_, _, _, _, 16>(b, SecFetchUser::parse, |v, s| v.encode(s))
    }
    let dir = resolve_dir_or_fallback(root.join("fetch").join("metadata"), root.to_path_buf());
    let files = walk_corpus_files(&dir);
    let specs: &[(&str, HeaderValidator)] = &[("Sec-Fetch-Site", check_site), ("Sec-Fetch-Mode", check_mode), ("Sec-Fetch-Dest", check_dest), ("Sec-Fetch-User", check_user)];
    let (mut tally, mut js_exp_checked) = (WptHeaderTally::default(), 0usize);
    let mut extracted = Vec::new();
    for f in &files {
        let Some((ext, raw)) = read_corpus_file_if_ext(f, &["headers", "js", "py", "html", "htm"]) else { continue };
        let Ok(text) = std::str::from_utf8(&raw) else { continue };
        let strict_valid = ext == "headers" && !is_wpt_negative_fixture(f);
        tally.scan_simple(text, strict_valid, specs, true, &mut extracted);
        if matches!(ext, "js" | "html" | "htm") && text.contains("validate_expectations") {
            for blk in split_js_object_blocks(text) {
                for (key, validate_fn) in [("site", check_site as HeaderValidator), ("mode", check_mode), ("dest", check_dest), ("user", check_user)] {
                    if let Some(val) = extract_js_quoted_field(blk, key)
                        && !val.is_empty()
                        && !is_wpt_template_val(&val)
                        && !(key == "dest" && val == "text")
                    {
                        js_exp_checked += 1;
                        tally.record(validate_fn(val.as_bytes()), true, false, false);
                    }
                }
            }
        }
    }
    if tally.total > 0 {
        let verdicts_ok = tally.parsed_ok > 0 && tally.strict_failed == 0;
        r.check(
            "corpora_wpt_fetch_metadata",
            "wpt_fetch_metadata_verdicts",
            verdicts_ok,
            &format!("WPT wpt-fetch-metadata verdict mismatch (parsed={}/{}, strict_failed={}/{})", tally.parsed_ok, tally.total, tally.strict_failed, tally.strict_total),
        );
        if !r.quiet_stdout {
            println!("  [corpora] wpt-fetch-metadata: files={} total={} parsed={} js_expectations={js_exp_checked} strict_failed={}", files.len(), tally.total, tally.parsed_ok, tally.strict_failed);
        }
    }
    tally.total
}
fn run_wpt_permissions_policy_corpus(r: &mut ConformanceReport, root: &Path) -> usize {
    fn check_pp(b: &[u8]) -> bool {
        PermissionsPolicy::parse(b).is_ok_and(|pp| check_roundtrip_ok::<512>(|s| pp.encode(s).is_ok(), |out| PermissionsPolicy::parse(out).is_ok()))
    }
    fn is_bare_self_shorthand(val: &str) -> bool {
        val.ends_with("=self") || val.contains("=self,") || val.contains("=self;")
    }
    run_wpt_header_corpus_with(
        r,
        WptHeaderCorpusSpec {
            suite: "corpora_wpt_permissions_policy",
            tag: "wpt-permissions-policy",
            check_name: "wpt_permissions_policy_verdicts",
            dir: resolve_dir_or_fallback(root.join("permissions-policy"), root.to_path_buf()),
            specs: &[("Permissions-Policy", check_pp), ("Permissions-Policy-Report-Only", check_pp)],
            include_py_pairs: false,
            skip_strict: is_bare_self_shorthand,
            expect_reject: |_| false,
        },
    )
}
fn run_wpt_server_timing_corpus(r: &mut ConformanceReport, root: &Path) -> usize {
    fn check_st(b: &[u8]) -> bool {
        ServerTiming::parse(b).is_ok_and(|st| check_roundtrip_ok::<256>(|s| st.encode(s).is_ok(), |out| ServerTiming::parse(out).is_ok()))
    }
    fn check_tao(b: &[u8]) -> bool {
        TimingAllowOrigin::parse(b).is_ok()
    }
    let dir = resolve_dir_or_fallback(root.join("server-timing"), root.to_path_buf());
    let files = walk_corpus_files(&dir);
    let specs: &[(&str, HeaderValidator)] = &[("Server-Timing", check_st), ("Timing-Allow-Origin", check_tao)];
    let (mut tally, mut parsing_exact) = (WptHeaderTally::default(), 0usize);
    let mut extracted = Vec::new();
    for f in &files {
        let Some((ext, raw)) = read_corpus_file_if_ext(f, &["headers", "js", "py", "html", "htm"]) else { continue };
        let Ok(text) = std::str::from_utf8(&raw) else { continue };
        // Structured WPT parsing fixtures: resources/parsing/<N>.js.sub.headers paired with <N>.js expected JSON array.
        if ext == "headers"
            && let Some(fname) = f.file_name().and_then(|s| s.to_str())
            && let Some(js_name) = fname.strip_suffix(".sub.headers")
            && f.parent().is_some_and(|p| p.file_name().and_then(|s| s.to_str()) == Some("parsing"))
        {
            let js_path = f.with_file_name(js_name);
            if let Ok(js_text) = fs::read_to_string(&js_path)
                && let Some(arr_start) = js_text.find('[')
                && let Some(arr_end) = js_text.rfind(']')
                && let Ok(JVal::Arr(exp_metrics)) = bench::parse_json_value(&js_text[arr_start..=arr_end])
            {
                extracted.clear();
                extract_header_lines(text, "Server-Timing", &mut extracted);
                if let Some(val) = extracted.first()
                    && !is_wpt_template_val(val)
                {
                    tally.total += 1;
                    match ServerTiming::parse(val.as_bytes()) {
                        Ok(st) => {
                            let got: Vec<_> = st.iter().filter_map(Result::ok).collect();
                            let matches_exp = got.len() == exp_metrics.len()
                                && got.iter().zip(exp_metrics.iter()).all(|(m, exp)| {
                                    let name_ok = exp.get("name").and_then(JVal::as_str).is_some_and(|n| m.name == n.as_bytes());
                                    let desc_ok = match exp.get("desc").and_then(JVal::as_str) {
                                        Some(d) if !d.contains('"') && !d.contains('\\') => m.desc.is_some_and(|got_d| got_d == d.as_bytes()),
                                        _ => true,
                                    };
                                    let dur_ok = match exp.get("dur") {
                                        Some(JVal::Num(expected_dur)) => {
                                            m.dur.and_then(|got_d| std::str::from_utf8(got_d).ok()?.parse::<f64>().ok()).is_some_and(|got_v| expected_dur.parse::<f64>().is_ok_and(|exp_v| (got_v - exp_v).abs() <= 1e-6))
                                        }
                                        _ => true,
                                    };
                                    name_ok && desc_ok && dur_ok
                                });
                            if matches_exp {
                                tally.parsed_ok += 1;
                                parsing_exact += 1;
                            } else {
                                tally.strict_failed += 1;
                            }
                            tally.strict_total += 1;
                        }
                        Err(_) => {
                            // Empty expected metrics [] allows strict rejection; non-empty expected metrics MUST fail closed.
                            if exp_metrics.is_empty() {
                                tally.parsed_ok += 1;
                                parsing_exact += 1;
                            } else {
                                tally.strict_failed += 1;
                            }
                            tally.strict_total += 1;
                        }
                    }
                }
                continue;
            }
        }
        let strict_valid = ext == "headers" && !is_wpt_negative_fixture(f);
        tally.scan_simple(text, strict_valid, specs, false, &mut extracted);
    }
    if tally.total > 0 {
        let verdicts_ok = tally.parsed_ok > 0 && tally.strict_failed == 0;
        r.check(
            "corpora_wpt_server_timing",
            "wpt_server_timing_verdicts",
            verdicts_ok,
            &format!("WPT wpt-server-timing verdict mismatch (parsed={}/{}, strict_failed={}/{})", tally.parsed_ok, tally.total, tally.strict_failed, tally.strict_total),
        );
        if !r.quiet_stdout {
            println!("  [corpora] wpt-server-timing: files={} total={} parsed={} parsing_exact={parsing_exact} strict_failed={}", files.len(), tally.total, tally.parsed_ok, tally.strict_failed);
        }
    }
    tally.total
}
fn extract_rfc_hex_after_heading(text: &str, heading: &str) -> Option<String> {
    let start = text.find(heading)?;
    let rest = &text[start + heading.len()..];
    let mut hex = String::new();
    let mut started = false;
    for line in rest.lines() {
        let t = line.trim();
        if t.is_empty() {
            if started {
                break;
            }
            continue;
        }
        let clean: String = t.chars().filter(|c| !c.is_whitespace()).collect();
        if clean.len() >= 8 && clean.len().is_multiple_of(2) && clean.bytes().all(|b| b.is_ascii_hexdigit()) {
            started = true;
            hex.push_str(&clean);
        } else if started {
            break;
        }
    }
    (!hex.is_empty()).then_some(hex)
}
fn run_rfc9458_ohttp_corpus(r: &mut ConformanceReport, path: &Path) -> usize {
    let Ok(text) = fs::read_to_string(path) else { return 0 };
    let compact: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    let kc_hex = extract_rfc_hex_after_heading(&text, "Example Key Configuration").or_else(|| {
        let fallback = "01002031e1f05a740102115220e9af918f738674aec95f54db6e04eb705aae8e79815500080001000100010003";
        compact.contains(fallback).then(|| fallback.to_string())
    });
    let req_hex = extract_rfc_hex_after_heading(&text, "Encapsulated Request").or_else(|| {
        let fallback = "010020000100014b28f881333e7c164ffc499ad9796f877f4e1051ee6d31bad19dec96c208b4726374e469135906992e1268c594d2a10c695d858c40a026e7965e7d86b83dd440b2c0185204b4d63525";
        compact.contains(fallback).then(|| fallback.to_string())
    });
    let (mut checked, mut ok) = (0usize, true);
    if let Some(kc_str) = kc_hex {
        checked += 1;
        let mut out = [0u8; 256];
        let mut sink = SliceSink::new(&mut out);
        match decode_hex(&kc_str) {
            Ok(kc_bytes) => {
                let semantic_ok = ohttp::parse_key_config(&kc_bytes).is_ok_and(|(cfg, n)| {
                    let suites: Vec<(u16, u16)> = cfg.suites().map(|s| (s.kdf_id, s.aead_id)).collect();
                    n == kc_bytes.len()
                        && cfg.key_id == 0x01
                        && cfg.kem_id == 0x0020
                        && cfg.public_key.len() == 32
                        && suites == [(0x0001, 0x0001), (0x0001, 0x0003)]
                        && ohttp::encode_key_config(&cfg, &mut sink).is_ok()
                        && sink.as_slice() == kc_bytes.as_slice()
                });
                if !semantic_ok || ohttp::parse_key_config(&kc_bytes[..kc_bytes.len() - 1]).is_ok() {
                    ok = false;
                }
            }
            Err(_) => ok = false,
        }
    }
    if let Some(req_str) = req_hex {
        checked += 1;
        let mut out = [0u8; 512];
        let mut sink = SliceSink::new(&mut out);
        match decode_hex(&req_str) {
            Ok(req_bytes) => {
                let semantic_ok = ohttp::parse_encapsulated_request(&req_bytes).is_ok_and(|er| {
                    er.key_id == 0x01
                        && er.kem_id == 0x0020
                        && er.kdf_id == 0x0001
                        && er.aead_id == 0x0001
                        && er.enc.len() == 32
                        && !er.ciphertext.is_empty()
                        && ohttp::encode_encapsulated_request(&er, &mut sink).is_ok()
                        && sink.as_slice() == req_bytes.as_slice()
                });
                if !semantic_ok || ohttp::parse_encapsulated_request(&req_bytes[..6]).is_ok() {
                    ok = false;
                }
            }
            Err(_) => ok = false,
        }
    }
    for (mt, exp_type, exp_sub) in [("application/ohttp-keys", b"application".as_slice(), b"ohttp-keys".as_slice()), ("message/ohttp-req", b"message", b"ohttp-req"), ("message/ohttp-res", b"message", b"ohttp-res")] {
        if text.contains(mt) {
            checked += 1;
            if !MediaType::parse(mt.as_bytes()).is_ok_and(|parsed| parsed.ty.eq_ignore_ascii_case(exp_type) && parsed.subtype.eq_ignore_ascii_case(exp_sub)) {
                ok = false;
            }
        }
    }
    if checked > 0 {
        r.check("corpora_rfc9458_ohttp", "rfc9458_appendix_a_vectors", ok, "RFC 9458 Appendix A OHTTP semantic vector mismatch");
        if !r.quiet_stdout {
            println!("  [corpora] rfc9458-ohttp: vectors={checked}");
        }
    }
    checked
}
fn run_rfc9368_quic_cvn_corpus(r: &mut ConformanceReport, path: &Path) -> usize {
    let Ok(text) = fs::read_to_string(path) else { return 0 };
    if !text.contains("version_information") {
        return 0;
    }
    let tp_codepoint = if text.contains("0x11") { 0x11u64 } else { 0u64 };
    let v1: u32 = 0x0000_0001;
    let v2: u32 = 0x6b33_43cf;
    let mut cli_buf = [0u8; 64];
    let mut cli_sink = SliceSink::new(&mut cli_buf);
    let mut srv_buf = [0u8; 64];
    let mut srv_sink = SliceSink::new(&mut srv_buf);
    let mut bad_zero_buf = [0u8; 16];
    let mut bad_zero_sink = SliceSink::new(&mut bad_zero_buf);
    let cli_enc_ok = quic::encode_version_information(v1, &[v2, v1], &mut cli_sink).is_ok()
        && cli_sink.as_slice().len() == 12
        && cli_sink.as_slice()[0..4] == v1.to_be_bytes()
        && cli_sink.as_slice()[4..8] == v2.to_be_bytes()
        && cli_sink.as_slice()[8..12] == v1.to_be_bytes();
    let cli_sel_ok = quic::decode_version_information(cli_sink.as_slice()).is_ok_and(|vi| {
        vi.chosen_version == v1
            && quic::select_compatible_version(v1, &vi, &[v2, v1]) == Ok(v2)
            && quic::select_compatible_version(v1, &vi, &[v1]) == Ok(v1)
            && quic::select_compatible_version(v1, &vi, &[0x1234_5678]).is_err()
    });
    let srv_val_ok = quic::encode_version_information(v2, &[v2, v1], &mut srv_sink).is_ok()
        && quic::decode_version_information(srv_sink.as_slice())
            .is_ok_and(|svi| svi.chosen_version == v2 && quic::validate_server_version_information(v2, &[v2, v1], &svi).is_ok() && quic::validate_server_version_information(v1, &[v2, v1], &svi).is_err());
    let neg_ok = quic::decode_version_information(&[0u8; 3]).is_err()
        && quic::decode_version_information(&[0u8; 5]).is_err()
        && (quic::encode_version_information(0x0000_0000, &[v1], &mut bad_zero_sink).is_err() || quic::decode_version_information(bad_zero_sink.as_slice()).is_err());
    let ok = tp_codepoint == 0x11 && quic::TP_VERSION_INFORMATION == tp_codepoint && cli_enc_ok && cli_sel_ok && srv_val_ok && neg_ok;
    r.check("corpora_rfc9368_quic_cvn", "rfc9368_spec_vectors", ok, "RFC 9368 QUIC CVN semantic vector mismatch");
    if !r.quiet_stdout {
        println!("  [corpora] rfc9368-quic-cvn: vectors=5");
    }
    5
}
fn extract_unfolded_proxy_status_examples(text: &str) -> Vec<String> {
    let lines: Vec<&str> = text.lines().collect();
    let mut vals = Vec::new();
    let mut i = 0usize;
    while i < lines.len() {
        let trimmed = lines[i].trim();
        if let Some(rest) = trimmed.strip_prefix("Proxy-Status:") {
            let mut combined = rest.trim().to_string();
            let mut j = i + 1;
            while j < lines.len() {
                let next_raw = lines[j];
                let next_trim = next_raw.trim();
                if next_trim.is_empty() {
                    break;
                }
                // Stop if this starts a new HTTP header or status line.
                let starts_new_hdr = next_trim.starts_with("HTTP/")
                    || next_trim.starts_with("Proxy-Status:")
                    || next_trim.split_once(':').is_some_and(|(h, _)| !h.is_empty() && h.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') && !combined.ends_with(';'));
                let continues = combined.ends_with('\\') || combined.ends_with(';') || combined.ends_with(',') || (next_raw.starts_with(' ') || next_raw.starts_with('\t')) && !starts_new_hdr;
                if !continues || starts_new_hdr {
                    break;
                }
                if combined.ends_with('\\') {
                    combined.pop();
                    combined.push_str(next_trim);
                } else {
                    if !combined.is_empty() {
                        combined.push(' ');
                    }
                    combined.push_str(next_trim);
                }
                j += 1;
            }
            if !combined.is_empty() && !combined.contains("...") {
                vals.push(combined);
            }
            i = j;
        } else {
            i += 1;
        }
    }
    vals
}
fn run_rfc9209_proxy_status_corpus(r: &mut ConformanceReport, path: &Path) -> usize {
    let Ok(text) = fs::read_to_string(path) else { return 0 };
    let vals = extract_unfolded_proxy_status_examples(&text);
    let (mut checked, mut ok, mut error_typed) = (0usize, true, 0usize);
    for v in &vals {
        checked += 1;
        let mut out = [0u8; 1024];
        let mut sink = SliceSink::new(&mut out);
        match masque::parse_proxy_status(v.as_bytes()) {
            Ok(entries) => {
                if entries.is_empty() || masque::encode_proxy_status(&entries, &mut sink).is_err() {
                    ok = false;
                    continue;
                }
                match masque::parse_proxy_status(sink.as_slice()) {
                    Ok(rt) => {
                        if rt.len() != entries.len()
                            || rt.iter().zip(entries.iter()).any(|(a, b)| {
                                a.proxy != b.proxy || a.error != b.error || a.next_hop != b.next_hop || a.next_protocol != b.next_protocol || a.received_status != b.received_status || a.details != b.details
                            })
                        {
                            ok = false;
                        }
                        if entries.iter().any(|e| e.error.is_some()) {
                            error_typed += 1;
                        }
                    }
                    Err(_) => ok = false,
                }
            }
            Err(_) => ok = false,
        }
    }
    if checked > 0 {
        r.check("corpora_rfc9209_proxy_status", "rfc9209_proxy_status_examples", ok, "RFC 9209 Proxy-Status semantic example vector mismatch");
        if !r.quiet_stdout {
            println!("  [corpora] rfc9209-proxy-status: vectors={checked} error_typed={error_typed}");
        }
    }
    checked
}
fn run_websocket_conformance(r: &mut ConformanceReport) {
    // 1. RFC 6455 §1.3 Handshake Sec-WebSocket-Key / Sec-WebSocket-Accept + Version + Protocol
    let key = SecWebSocketKey::parse(b"dGhlIHNhbXBsZSBub25jZQ==").expect("rfc6455 sample key");
    let accept = SecWebSocketAccept::from_key(key);
    let mut abuf = [0u8; 64];
    let mut asink = SliceSink::new(&mut abuf);
    let accept_ok = accept.encode(&mut asink).is_ok()
        && asink.as_slice() == b"s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        && SecWebSocketKey::parse(b"not-16-bytes").is_err()
        && SecWebSocketVersion::parse(b"13").is_ok()
        && SecWebSocketVersion::parse(b"8").is_err()
        && SecWebSocketProtocol::parse(b"chat, superchat").is_ok();
    r.check("rfc6455_websocket", "handshake_key_accept_version_protocol", accept_ok, "RFC 6455 handshake key/accept/version/protocol check failed");

    // 2. RFC 6455 §5.2-5.7 Framing: masked client frame, unmasked client rejection, non-minimal length rejection, fragmented control & RSV rejection
    let mut srv_dec = WsFrameDecoder::new(WsFrameConfig::new(WsRole::Server));
    let mask = [0x37, 0xfa, 0x21, 0x3d];
    let mut masked_hello = *b"Hello";
    apply_mask(mask, &mut masked_hello);
    let mut frame_wire = [0u8; 32];
    let mut fsink = SliceSink::new(&mut frame_wire);
    let hdr = WsFrameHeader::new(true, WsOpcode::Text, 5).with_mask(Some(mask));
    let mut frame_ok = hdr.encode(&mut fsink).is_ok();
    let hlen = fsink.as_slice().len();
    frame_wire[hlen..hlen + 5].copy_from_slice(&masked_hello);
    let mut payload = Vec::new();
    match srv_dec.decode_header(&frame_wire[..hlen + 5]) {
        Ok(WsFrameHeaderStatus::Complete(parsed_hdr, n)) => {
            payload.extend_from_slice(&frame_wire[n..n + parsed_hdr.payload_len as usize]);
            if let Some(m) = parsed_hdr.mask {
                apply_mask(m, &mut payload);
            }
            frame_ok = frame_ok && parsed_hdr.fin && parsed_hdr.opcode == WsOpcode::Text && payload == b"Hello";
        }
        _ => frame_ok = false,
    }
    // Unmasked client frame must be rejected by server decoder.
    let mut unmasked_dec = WsFrameDecoder::new(WsFrameConfig::new(WsRole::Server));
    let unmasked_rejected = unmasked_dec.decode_header(&[0x81, 0x05, b'H', b'e', b'l', b'l', b'o']).is_err();
    // Non-minimal 16-bit length encoding for payload < 126 must be rejected.
    let mut nonmin_dec = WsFrameDecoder::new(WsFrameConfig::new(WsRole::Client));
    let nonmin_rejected = nonmin_dec.decode_header(&[0x81, 126, 0x00, 0x05, b'H', b'e', b'l', b'l', b'o']).is_err();
    // Fragmented control frame (FIN=0 on Ping) must be rejected.
    let mut frag_ctrl_dec = WsFrameDecoder::new(WsFrameConfig::new(WsRole::Client));
    let frag_ctrl_rejected = frag_ctrl_dec.decode_header(&[0x09, 0x00]).is_err();
    // RSV1=1 without extension negotiation must be rejected.
    let mut rsv_dec = WsFrameDecoder::new(WsFrameConfig::new(WsRole::Client));
    let rsv_rejected = rsv_dec.decode_header(&[0xc1, 0x00]).is_err();
    r.check("rfc6455_websocket", "framing_masking_minimal_len_control_rsv", frame_ok && unmasked_rejected && nonmin_rejected && frag_ctrl_rejected && rsv_rejected, "RFC 6455 framing/masking/rejection checks failed");

    // 3. RFC 6455 §7.4 Close codes & UTF-8 validation
    let close_ok = parse_close_payload(&1000u16.to_be_bytes()).is_ok()
        && parse_close_payload(&1005u16.to_be_bytes()).is_err()
        && parse_close_payload(&1006u16.to_be_bytes()).is_err()
        && parse_close_payload(&1015u16.to_be_bytes()).is_err()
        && parse_close_payload(&[0x03]).is_err();
    let mut utf8_ok_val = Utf8Validator::new();
    let mut utf8_bad_val = Utf8Validator::new();
    let utf8_ok = utf8_ok_val.push("héllo 🌐".as_bytes()).is_ok() && utf8_ok_val.finish().is_ok() && utf8_bad_val.push(&[0xff, 0xfe]).is_err();
    r.check("rfc6455_websocket", "close_codes_and_utf8", close_ok && utf8_ok, "RFC 6455 close code or UTF-8 validation failed");

    // 4. RFC 7692 permessage-deflate negotiation + real DEFLATE/INFLATE roundtrip + decompression bomb limit
    let offer_exts = SecWebSocketExtensions::parse(b"permessage-deflate; client_no_context_takeover; server_no_context_takeover").expect("parse offer");
    let policy = PerMessageDeflatePolicy::new().with_server_no_context_takeover(true).with_client_no_context_takeover(true);
    let cfg = PerMessageDeflateConfig::negotiate_from_extensions(&offer_exts, &policy).expect("negotiate pmd");
    let mut comp = WsMessageCompressor::for_role(BodyWsDeflateCompressor::new(CompressionLevel::Fast, cfg.no_context_takeover_for_sender(WsRole::Client)), &cfg, WsRole::Client);
    let mut decomp = WsMessageDecompressor::for_role(BodyWsDeflateDecompressor::new(), &cfg, WsRole::Server, 4096);
    let sample = b"RFC 7692 permessage-deflate conformance payload repeated repeated repeated repeated!";
    let mut wire = Vec::new();
    let mut out = Vec::new();
    let pmd_rt_ok = comp.compress_message(WsOpcode::Text, sample, &mut wire).is_ok()
        && !wire.ends_with(&[0x00, 0x00, 0xff, 0xff])
        && decomp.decompress_message(WsOpcode::Text, &wire, &mut out).is_ok()
        && out.as_slice() == sample.as_slice();
    // Enforce max_message_size bomb protection.
    let mut tiny_decomp = WsMessageDecompressor::for_role(BodyWsDeflateDecompressor::new(), &cfg, WsRole::Server, 16);
    let mut bomb_out = Vec::new();
    let bomb_rejected = tiny_decomp.decompress_message(WsOpcode::Text, &wire, &mut bomb_out).is_err();
    r.check("rfc7692_permessage_deflate", "negotiation_roundtrip_and_bomb_limit", pmd_rt_ok && bomb_rejected, "RFC 7692 permessage-deflate roundtrip or bomb limit failed");
}
fn run_wpt_websockets_corpus(r: &mut ConformanceReport, root: &Path) -> usize {
    fn check_ws_key(b: &[u8]) -> bool {
        SecWebSocketKey::parse(b).is_ok()
    }
    fn check_ws_accept(b: &[u8]) -> bool {
        SecWebSocketAccept::parse(b).is_ok()
    }
    fn check_ws_ver(b: &[u8]) -> bool {
        SecWebSocketVersion::parse(b).is_ok()
    }
    fn check_ws_proto(b: &[u8]) -> bool {
        SecWebSocketProtocol::parse(b).is_ok()
    }
    fn check_ws_ext(b: &[u8]) -> bool {
        SecWebSocketExtensions::parse(b).is_ok()
    }
    run_wpt_header_corpus_with(
        r,
        WptHeaderCorpusSpec {
            suite: "corpora_wpt_websockets",
            tag: "wpt-websockets",
            check_name: "wpt_websockets_verdicts",
            dir: resolve_dir_or_fallback(root.join("websockets"), root.to_path_buf()),
            specs: &[
                ("Sec-WebSocket-Key", check_ws_key),
                ("Sec-WebSocket-Accept", check_ws_accept),
                ("Sec-WebSocket-Version", check_ws_ver),
                ("Sec-WebSocket-Protocol", check_ws_proto),
                ("Sec-WebSocket-Extensions", check_ws_ext),
            ],
            include_py_pairs: true,
            skip_strict: |_| false,
            expect_reject: |_| false,
        },
    )
}
fn run_wpt_compression_dictionary_corpus(r: &mut ConformanceReport, root: &Path) -> usize {
    fn check_uad(b: &[u8]) -> bool {
        UseAsDictionary::parse(b).is_ok_and(|v| check_roundtrip_ok::<256>(|s| v.encode(s).is_ok(), |out| UseAsDictionary::parse(out).is_ok()))
    }
    fn check_avail(b: &[u8]) -> bool {
        AvailableDictionary::parse(b).is_ok_and(|v| check_roundtrip_ok::<128>(|s| v.encode(s).is_ok(), |out| AvailableDictionary::parse(out).is_ok()))
    }
    fn check_dict_id(b: &[u8]) -> bool {
        DictionaryId::parse(b).is_ok()
    }
    run_wpt_header_corpus_with(
        r,
        WptHeaderCorpusSpec {
            suite: "corpora_wpt_compression_dictionary",
            tag: "wpt-compression-dictionary",
            check_name: "wpt_compression_dictionary_verdicts",
            dir: resolve_dir_or_fallback(root.join("fetch").join("compression-dictionary"), root.to_path_buf()),
            specs: &[("Use-As-Dictionary", check_uad), ("Available-Dictionary", check_avail), ("Dictionary-ID", check_dict_id)],
            include_py_pairs: true,
            skip_strict: |_| false,
            expect_reject: |_| false,
        },
    )
}
fn run_wpt_urlpattern_corpus(r: &mut ConformanceReport, root: &Path) -> usize {
    let dir = resolve_dir_or_fallback(root.join("urlpattern").join("resources"), root.to_path_buf());
    let files = walk_corpus_files(&dir);
    let policy = DictionaryMatchPolicy::default();
    let (mut total, mut matched_ok, mut strict_failed) = (0usize, 0usize, 0usize);
    for f in &files {
        let Some((ext, raw)) = read_corpus_file_if_ext(f, &["json"]) else { continue };
        if ext != "json" {
            continue;
        }
        let Ok(JVal::Arr(items)) = parse_json_bytes(&raw) else { continue };
        for item in &items {
            let Some(JVal::Arr(patterns)) = item.get("pattern") else { continue };
            let Some(JVal::Arr(inputs)) = item.get("inputs") else { continue };
            // Exercise pathname-only RFC 9842-compatible URLPattern entries (no custom regex groups or multi-component dicts).
            let Some(JVal::Obj(pat_obj)) = patterns.first() else { continue };
            if pat_obj.len() != 1 || pat_obj[0].0 != "pathname" {
                continue;
            }
            let JVal::Str(pat_str) = &pat_obj[0].1 else { continue };
            if pat_str.contains('(') || pat_str.contains('{') || pat_str.contains('\\') || pat_str.contains('?') || pat_str.contains('+') || pat_str.contains(':') {
                continue;
            }
            let Some(JVal::Obj(in_obj)) = inputs.first() else { continue };
            let Some(inp_path) = in_obj.iter().find(|(k, _)| k == "pathname").and_then(|(_, v)| v.as_str()) else { continue };
            let expected_match = match item.get("expected_match") {
                Some(JVal::Null) => false,
                Some(JVal::Obj(_)) => true,
                _ => continue,
            };
            total += 1;
            let got = policy.matches_url_pattern(pat_str.as_bytes(), inp_path.as_bytes());
            if got == expected_match {
                matched_ok += 1;
            } else {
                strict_failed += 1;
            }
        }
    }
    if total > 0 {
        r.check("corpora_wpt_urlpattern", "wpt_urlpattern_verdicts", matched_ok > 0 && strict_failed == 0, &format!("WPT wpt-urlpattern verdict mismatch (matched={matched_ok}/{total}, failed={strict_failed})"));
        if !r.quiet_stdout {
            println!("  [corpora] wpt-urlpattern: files={} total={} matched={} failed={strict_failed}", files.len(), total, matched_ok);
        }
    }
    total
}
fn run_wpt_nosniff_corpus(r: &mut ConformanceReport, root: &Path) -> usize {
    fn check_xcto(b: &[u8]) -> bool {
        check_header_roundtrip::<_, _, _, _, 32>(b, XContentTypeOptions::parse, |v, s| v.encode(s))
    }
    run_wpt_header_corpus_with(
        r,
        WptHeaderCorpusSpec {
            suite: "corpora_wpt_nosniff",
            tag: "wpt-nosniff",
            check_name: "wpt_nosniff_verdicts",
            dir: resolve_dir_or_fallback(root.join("fetch").join("nosniff"), root.to_path_buf()),
            specs: &[("X-Content-Type-Options", check_xcto)],
            include_py_pairs: true,
            skip_strict: |v| !v.trim().eq_ignore_ascii_case("nosniff"),
            expect_reject: |_| false,
        },
    )
}
fn run_wpt_content_length_corpus(r: &mut ConformanceReport, root: &Path) -> usize {
    fn check_cl(b: &[u8]) -> bool {
        let mut raw = Vec::with_capacity(64 + b.len());
        raw.extend_from_slice(b"HTTP/1.1 200 OK\r\nContent-Length: ");
        raw.extend_from_slice(b);
        raw.extend_from_slice(b"\r\n\r\n");
        let mut resp = SpanResp::default();
        matches!(span::parse_response_secure_default(&raw, &mut resp), Ok(SecureResponseStatus::Complete(_)))
    }
    run_wpt_header_corpus_with(
        r,
        WptHeaderCorpusSpec {
            suite: "corpora_wpt_content_length",
            tag: "wpt-content-length",
            check_name: "wpt_content_length_verdicts",
            dir: resolve_dir_or_fallback(root.join("fetch").join("content-length"), root.to_path_buf()),
            specs: &[("Content-Length", check_cl)],
            include_py_pairs: true,
            skip_strict: |v| v.contains(',') || !v.trim().bytes().all(|c| c.is_ascii_digit()),
            expect_reject: |_| false,
        },
    )
}
fn run_wpt_content_type_corpus(r: &mut ConformanceReport, root: &Path) -> usize {
    fn check_ct(b: &[u8]) -> bool {
        MediaType::parse(b).is_ok()
    }
    run_wpt_header_corpus_with(
        r,
        WptHeaderCorpusSpec {
            suite: "corpora_wpt_content_type",
            tag: "wpt-content-type",
            check_name: "wpt_content_type_verdicts",
            dir: resolve_dir_or_fallback(root.join("fetch").join("content-type"), root.to_path_buf()),
            specs: &[("Content-Type", check_ct)],
            include_py_pairs: true,
            skip_strict: |v| v.contains(',') || !v.contains('/'),
            expect_reject: |_| false,
        },
    )
}
fn run_wpt_stale_while_revalidate_corpus(r: &mut ConformanceReport, root: &Path) -> usize {
    fn check_cc(b: &[u8]) -> bool {
        parse_cache_control(b).is_ok()
    }
    run_wpt_header_corpus_with(
        r,
        WptHeaderCorpusSpec {
            suite: "corpora_wpt_stale_while_revalidate",
            tag: "wpt-stale-while-revalidate",
            check_name: "wpt_stale_while_revalidate_verdicts",
            dir: resolve_dir_or_fallback(root.join("fetch").join("stale-while-revalidate"), root.to_path_buf()),
            specs: &[("Cache-Control", check_cc)],
            include_py_pairs: true,
            skip_strict: |_| false,
            expect_reject: |_| false,
        },
    )
}
fn run_wpt_content_disposition_corpus(r: &mut ConformanceReport, root: &Path) -> usize {
    fn check_cd(b: &[u8]) -> bool {
        ContentDisposition::parse(b).is_ok_and(|cd| check_roundtrip_ok::<256>(|s| cd.encode(s).is_ok(), |out| ContentDisposition::parse(out).is_ok()))
    }
    run_wpt_header_corpus_with(
        r,
        WptHeaderCorpusSpec {
            suite: "corpora_wpt_content_disposition",
            tag: "wpt-content-disposition",
            check_name: "wpt_content_disposition_verdicts",
            dir: resolve_dir_or_fallback(root.join("fetch").join("content-disposition"), root.to_path_buf()),
            specs: &[("Content-Disposition", check_cd)],
            include_py_pairs: true,
            skip_strict: |_| false,
            expect_reject: |_| false,
        },
    )
}
fn run_official_corpora(r: &mut ConformanceReport, dir: &Path, strict: bool) {
    if !dir.is_dir() {
        return r.check("external_corpora", "corpora_dir_exists", false, &format!("not found: {}", dir.display()));
    }
    let wpt_cookies_dir = resolve_dir_or_fallback(dir.join("wpt-cookies-cors").join("cookies"), dir.join("wpt-cookies"));
    let wpt_cors_dir = resolve_dir_or_fallback(dir.join("wpt-cookies-cors").join("cors"), dir.join("wpt-cors"));
    let wpt_fetch_dir = resolve_dir_or_fallback(dir.join("wpt-fetch-headers"), dir.join("wpt-cookies-cors").join("fetch").join("api").join("headers"));
    let wpt_mimesniff_dir = resolve_dir_or_fallback(dir.join("wpt-mimesniff"), dir.join("mimesniff").join("mime-types").join("resources"));
    let wpt_range_dir = resolve_dir_or_fallback(dir.join("wpt-range"), dir.join("fetch").join("range"));
    let wpt_cache_dir = resolve_dir_or_fallback(dir.join("wpt-cache"), dir.join("fetch").join("http-cache"));
    let wpt_csp_dir = resolve_dir_or_fallback(dir.join("wpt-csp"), dir.join("content-security-policy"));
    let wpt_referrer_dir = resolve_dir_or_fallback(dir.join("wpt-referrer"), dir.join("referrer-policy"));
    let wpt_clear_site_data_dir = resolve_dir_or_fallback(dir.join("wpt-clear-site-data"), dir.join("clear-site-data"));
    let wpt_coop_dir = resolve_dir_or_fallback(dir.join("wpt-coop"), dir.join("html").join("cross-origin-opener-policy"));
    let wpt_coep_dir = resolve_dir_or_fallback(dir.join("wpt-coep"), dir.join("html").join("cross-origin-embedder-policy"));
    let wpt_fetch_metadata_dir = resolve_dir_or_fallback(dir.join("wpt-fetch-metadata"), dir.join("fetch").join("metadata"));
    let wpt_permissions_policy_dir = resolve_dir_or_fallback(dir.join("wpt-permissions-policy"), dir.join("permissions-policy"));
    let wpt_server_timing_dir = resolve_dir_or_fallback(dir.join("wpt-server-timing"), dir.join("server-timing"));
    let wpt_websockets_dir = resolve_dir_or_fallback(dir.join("wpt-websockets"), dir.join("websockets"));
    let wpt_comp_dict_dir = resolve_dir_or_fallback(dir.join("wpt-compression-dictionary"), dir.join("fetch").join("compression-dictionary"));
    let wpt_urlpattern_dir = resolve_dir_or_fallback(dir.join("wpt-urlpattern"), dir.join("urlpattern").join("resources"));
    let wpt_nosniff_dir = resolve_dir_or_fallback(dir.join("wpt-nosniff"), dir.join("fetch").join("nosniff"));
    let wpt_content_length_dir = resolve_dir_or_fallback(dir.join("wpt-content-length"), dir.join("fetch").join("content-length"));
    let wpt_content_type_dir = resolve_dir_or_fallback(dir.join("wpt-content-type"), dir.join("fetch").join("content-type"));
    let wpt_swr_dir = resolve_dir_or_fallback(dir.join("wpt-stale-while-revalidate"), dir.join("fetch").join("stale-while-revalidate"));
    let wpt_content_disposition_dir = resolve_dir_or_fallback(dir.join("wpt-content-disposition"), dir.join("fetch").join("content-disposition"));
    for (name, p, is_file, f) in [
        ("hpack-test-case", dir.join("hpack-test-case"), false, run_hpack_test_case_corpus as fn(&mut ConformanceReport, &Path) -> usize),
        ("structured-field-tests", dir.join("structured-field-tests"), false, run_structured_fields_corpus),
        ("qifs", dir.join("qifs"), false, run_qifs_corpus),
        ("http-garden", dir.join("http-garden"), false, run_http_garden_corpus),
        ("wpt-url", dir.join("wpt-url").join("urltestdata.json"), true, run_wpt_url_corpus),
        ("llhttp", dir.join("llhttp"), false, run_llhttp_corpus),
        ("wpt-eventsource", dir.join("wpt-eventsource"), false, run_wpt_eventsource_corpus),
        ("h3spec", dir.join("h3spec"), false, run_h3spec_corpus),
        ("cache-tests", dir.join("cache-tests"), false, run_cache_tests_corpus),
        ("wpt-cookies", wpt_cookies_dir, false, run_wpt_cookies_corpus),
        ("wpt-cors", wpt_cors_dir, false, run_wpt_cors_corpus),
        ("wpt-fetch-headers", wpt_fetch_dir, false, run_wpt_fetch_headers_corpus),
        ("wpt-mimesniff", wpt_mimesniff_dir, false, run_wpt_mimesniff_corpus),
        ("wpt-range", wpt_range_dir, false, run_wpt_range_corpus),
        ("wpt-cache", wpt_cache_dir, false, run_wpt_cache_corpus),
        ("wpt-csp", wpt_csp_dir, false, run_wpt_csp_corpus),
        ("wpt-referrer", wpt_referrer_dir, false, run_wpt_referrer_corpus),
        ("w3c-trace-context", dir.join("w3c-trace-context"), false, run_w3c_trace_context_corpus),
        ("wpt-clear-site-data", wpt_clear_site_data_dir, false, run_wpt_clear_site_data_corpus),
        ("wpt-coop", wpt_coop_dir, false, run_wpt_coop_corpus),
        ("wpt-coep", wpt_coep_dir, false, run_wpt_coep_corpus),
        ("wpt-fetch-metadata", wpt_fetch_metadata_dir, false, run_wpt_fetch_metadata_corpus),
        ("wpt-permissions-policy", wpt_permissions_policy_dir, false, run_wpt_permissions_policy_corpus),
        ("wpt-server-timing", wpt_server_timing_dir, false, run_wpt_server_timing_corpus),
        ("wpt-websockets", wpt_websockets_dir, false, run_wpt_websockets_corpus),
        ("wpt-compression-dictionary", wpt_comp_dict_dir, false, run_wpt_compression_dictionary_corpus),
        ("wpt-urlpattern", wpt_urlpattern_dir, false, run_wpt_urlpattern_corpus),
        ("wpt-nosniff", wpt_nosniff_dir, false, run_wpt_nosniff_corpus),
        ("wpt-content-length", wpt_content_length_dir, false, run_wpt_content_length_corpus),
        ("wpt-content-type", wpt_content_type_dir, false, run_wpt_content_type_corpus),
        ("wpt-stale-while-revalidate", wpt_swr_dir, false, run_wpt_stale_while_revalidate_corpus),
        ("wpt-content-disposition", wpt_content_disposition_dir, false, run_wpt_content_disposition_corpus),
        ("rfc9458-ohttp", dir.join("rfc9458-ohttp").join("rfc9458.txt"), true, run_rfc9458_ohttp_corpus),
        ("rfc9368-quic-cvn", dir.join("rfc9368-quic-cvn").join("rfc9368.txt"), true, run_rfc9368_quic_cvn_corpus),
        ("rfc9209-proxy-status", dir.join("rfc9209-proxy-status").join("rfc9209.txt"), true, run_rfc9209_proxy_status_corpus),
    ] {
        if (is_file && !p.is_file()) || (!is_file && !p.is_dir()) {
            r.skip("external_corpora", name, &format!("missing corpus: {}", p.display()), strict);
        } else if f(r, &p) == 0 {
            r.skip("external_corpora", name, &format!("no vectors in {}", p.display()), strict);
        }
    }
}
fn run_external_checks(r: &mut ConformanceReport, corpora_dir: Option<&Path>, h2spec_bin: Option<&Path>, strict: bool, require_external: bool) {
    match corpora_dir {
        Some(dir) => run_official_corpora(r, dir, strict || require_external),
        None => r.skip("external_corpora", "corpora_dir", "not configured (pass --corpora-dir or set MH_CORPORA_DIR)", strict),
    }
    run_external_h2spec(r, h2spec_bin, strict || require_external);
}
#[cfg(test)]
fn run_all_conformance_with(corpora_dir: Option<&Path>, h2spec_bin: Option<&Path>, strict: bool) -> ConformanceReport {
    run_all_conformance_with_mode(corpora_dir, h2spec_bin, strict, false, false)
}
fn run_all_conformance_with_mode(corpora_dir: Option<&Path>, h2spec_bin: Option<&Path>, strict: bool, require_external: bool, json: bool) -> ConformanceReport {
    let mut r = ConformanceReport { quiet_stdout: json, ..ConformanceReport::default() };
    run_rfc9110_9111_9112_h1spec(&mut r);
    run_rfc9113_h2spec_hpack(&mut r);
    run_rfc9114_h3spec_qpack(&mut r);
    run_rfc3986_and_rfc9651(&mut r);
    run_rfc9111_cache_conformance(&mut r);
    run_wpt_cookie_cors_conformance(&mut r);
    run_rfc9421_http_sig_conformance(&mut r);
    run_rfc9530_digest_conformance(&mut r);
    run_modern_rfc_conformance_suites(&mut r);
    run_websocket_conformance(&mut r);
    run_loopback_tcp_conformance(&mut r);
    run_loopback_h3_wt_conformance(&mut r);
    run_live_httpbin_oracle(&mut r, strict || require_external);
    run_live_h1_qpack_wire_diff_oracle(&mut r);
    run_external_checks(&mut r, corpora_dir, h2spec_bin, strict, require_external);
    if json {
        println!("{}", r.to_json());
    } else {
        println!("rfc_conformance passed={} failed={} skipped={} h2spec={}", r.passed, r.failed, r.skipped, r.h2spec_status.as_str());
    }
    r
}
fn main() -> ExitCode {
    let cli = parse_cli(std::env::args().skip(1)).unwrap_or_else(die_arg);
    if cli.help {
        println!(concat!(
            "Usage: rfc_conformance [OPTIONS]\n\nOptions:\n",
            "  --corpora-dir <path>   Run official upstream corpora cached at <path> (or set MH_CORPORA_DIR).\n",
            "  --strict               Fail (non-zero exit) if any external corpus or external tool (h2spec) is missing.\n",
            "  --require-external     Fail (non-zero exit) if external oracle h2spec (or any configured corpus) is missing.\n",
            "  --json                 Emit machine-readable JSON compliance report to stdout.\n",
            "  -h, --help             Print this help message and exit."
        ));
        return ExitCode::SUCCESS;
    }
    let corpora_dir = cli.corpora_dir.or_else(|| std::env::var_os("MH_CORPORA_DIR").filter(|v| !v.is_empty()).map(PathBuf::from));
    run_all_conformance_with_mode(corpora_dir.as_deref(), find_h2spec_bin().as_deref(), cli.strict, cli.require_external, cli.json).exit_code()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc_conformance_all_vectors_pass() {
        let (r, mut r_strict, mut r_req_ext) = (run_all_conformance_with(None, None, false), ConformanceReport::default(), ConformanceReport::default());
        let py_skipped = usize::from(r.httpbin_py_oracle.status == H2SpecStatus::MissingSkipped);
        assert!(
            r.passed >= 90
                && !r.has_failures()
                && r.skipped == 2 + py_skipped
                && r.h2spec_status == H2SpecStatus::MissingSkipped
                && matches!(r.httpbin_py_oracle.status, H2SpecStatus::Passed | H2SpecStatus::MissingSkipped)
                && !r.h2spec_required
                && r.exit_code() == ExitCode::SUCCESS,
            "conformance: {r:?}"
        );
        run_external_checks(&mut r_strict, None, None, true, false);
        assert!(
            r_strict.has_failures() && r_strict.failed == 2 && r_strict.skipped == 0 && r_strict.h2spec_status == H2SpecStatus::MissingFailed && r_strict.h2spec_required && r_strict.exit_code() == ExitCode::FAILURE,
            "strict: {r_strict:?}"
        );
        run_external_checks(&mut r_req_ext, None, None, false, true);
        assert!(
            r_req_ext.has_failures()
                && r_req_ext.failed == 1
                && r_req_ext.skipped == 1
                && r_req_ext.h2spec_status == H2SpecStatus::MissingFailed
                && r_req_ext.h2spec_required
                && r_req_ext.exit_code() == ExitCode::FAILURE,
            "require_external: {r_req_ext:?}"
        );
        assert_eq!(
            (parse_cli(["--help"]).unwrap(), parse_cli(["-h"]).unwrap(), parse_cli::<[&str; 0], _>([]).unwrap()),
            (
                ConformanceCli { help: true, strict: false, require_external: false, json: false, corpora_dir: None },
                ConformanceCli { help: true, strict: false, require_external: false, json: false, corpora_dir: None },
                ConformanceCli { help: false, strict: false, require_external: false, json: false, corpora_dir: None }
            )
        );
        assert_eq!(
            (parse_cli(["--corpora-dir", "/tmp/c", "--strict", "--require-external", "--json"]).unwrap(), parse_cli(["--corpora-dir=/tmp/c2"]).unwrap()),
            (
                ConformanceCli { help: false, strict: true, require_external: true, json: true, corpora_dir: Some("/tmp/c".into()) },
                ConformanceCli { help: false, strict: false, require_external: false, json: false, corpora_dir: Some("/tmp/c2".into()) }
            )
        );
        [&["--unknown"][..], &["--corpora-dir"], &["--corpora-dir="], &["--help=1"], &["--strict=1"], &["--require-external=1"], &["--json=1"]]
            .iter()
            .for_each(|bad| assert!(parse_cli(bad.iter().copied()).is_err(), "{bad:?}"));
    }
    #[test]
    fn rfc_conformance_json_output_is_valid() {
        let r = run_all_conformance_with_mode(None, None, false, false, true);
        let raw = r.to_json();
        let parsed = bench::parse_json_value(&raw).expect("valid JSON report");
        let JVal::Obj(root) = parsed else { panic!("expected JSON object") };
        let get_field = |k: &str| root.iter().find(|(n, _)| n == k).map(|(_, v)| v);
        assert!(matches!(get_field("schema_version"), Some(JVal::Num(n)) if n == "1"));
        let Some(JVal::Obj(ext_oracles)) = get_field("external_oracles") else { panic!("missing external_oracles") };
        let Some(JVal::Obj(h2spec_obj)) = ext_oracles.iter().find(|(n, _)| n == "h2spec").map(|(_, v)| v) else { panic!("missing external_oracles.h2spec") };
        assert!(h2spec_obj.iter().any(|(n, v)| n == "status" && v.as_str() == Some("missing_skipped")));
        assert!(h2spec_obj.iter().any(|(n, v)| n == "required" && v.as_bool() == Some(false)));
        for oracle_name in ["quic_h3", "wire_diff_h1_qpack"] {
            let Some(JVal::Obj(obj)) = ext_oracles.iter().find(|(n, _)| n == oracle_name).map(|(_, v)| v) else { panic!("missing external_oracles.{oracle_name}") };
            assert!(obj.iter().any(|(n, v)| n == "status" && v.as_str() == Some("passed")), "{oracle_name} should pass: {obj:?}");
        }
        let Some(JVal::Obj(httpbin_obj)) = ext_oracles.iter().find(|(n, _)| n == "httpbin_py").map(|(_, v)| v) else { panic!("missing external_oracles.httpbin_py") };
        assert!(httpbin_obj.iter().any(|(n, v)| n == "status" && matches!(v.as_str(), Some("passed" | "missing_skipped"))), "httpbin_py should be truthful passed or missing_skipped: {httpbin_obj:?}");
        let Some(JVal::Obj(totals)) = get_field("totals") else { panic!("missing totals") };
        let total_passed = totals
            .iter()
            .find(|(n, _)| n == "passed")
            .and_then(|(_, v)| match v {
                JVal::Num(n) => n.parse::<usize>().ok(),
                _ => None,
            })
            .unwrap();
        let total_failed = totals
            .iter()
            .find(|(n, _)| n == "failed")
            .and_then(|(_, v)| match v {
                JVal::Num(n) => n.parse::<usize>().ok(),
                _ => None,
            })
            .unwrap();
        let total_skipped = totals
            .iter()
            .find(|(n, _)| n == "skipped")
            .and_then(|(_, v)| match v {
                JVal::Num(n) => n.parse::<usize>().ok(),
                _ => None,
            })
            .unwrap();
        assert_eq!((total_passed, total_failed, total_skipped), (r.passed, r.failed, r.skipped));
        let Some(JVal::Obj(comp_sum)) = get_field("compliance_summary") else { panic!("missing compliance_summary") };
        let legacy_asvs_403 = ["V5.1.1", "V5.1.3", "V6.2.1", "V6.2.2", "V8.2.1", "V11.1.4", "V12.6.1", "V14.2.1", "V14.4.1", "V14.4.5", "V14.5.1", "V14.5.3"];
        for key in ["rfcs", "cwes", "owasp_asvs_5", "nist_800_53", "nist_ssdf"] {
            let arr = comp_sum.iter().find(|(n, _)| n == key).and_then(|(_, v)| v.as_arr()).unwrap();
            assert!(!arr.is_empty(), "compliance_summary.{key} must be non-empty");
            if key == "owasp_asvs_5" {
                for item in arr {
                    let s = item.as_str().unwrap();
                    assert!(!legacy_asvs_403.contains(&s), "legacy ASVS 4.0.3 ID {s} must not appear");
                }
            }
        }
        let Some(JVal::Obj(by_status)) = comp_sum.iter().find(|(n, _)| n == "by_status").map(|(_, v)| v) else { panic!("missing compliance_summary.by_status") };
        assert!(by_status.iter().any(|(n, _)| n == "verified") && by_status.iter().any(|(n, _)| n == "skipped") && by_status.iter().any(|(n, _)| n == "failed"));
        let Some(JVal::Arr(suites)) = get_field("suites") else { panic!("missing suites array") };
        assert!(suites.len() >= 11, "expected >= 11 suites, got {}", suites.len());
        assert!(suites.iter().any(|s| s.get("name").and_then(JVal::as_str) == Some("loopback_udp_h3_wt")));
        let mut sum_passed = 0usize;
        for item in suites {
            let JVal::Obj(fields) = item else { panic!("suite item must be object") };
            let p = fields
                .iter()
                .find(|(n, _)| n == "passed")
                .and_then(|(_, v)| match v {
                    JVal::Num(n) => n.parse::<usize>().ok(),
                    _ => None,
                })
                .unwrap();
            let st_str = fields.iter().find(|(n, _)| n == "status").and_then(|(_, v)| v.as_str()).unwrap();
            assert!(matches!(st_str, "verified" | "skipped" | "failed"), "invalid suite status: {st_str}");
            let stds = fields
                .iter()
                .find(|(n, _)| n == "standards")
                .and_then(|(_, v)| match v {
                    JVal::Arr(a) => Some(a.len()),
                    _ => None,
                })
                .unwrap();
            assert!(stds >= 1, "every suite must list at least one standard tag: {fields:?}");
            let Some(JVal::Obj(comp)) = fields.iter().find(|(n, _)| n == "compliance").map(|(_, v)| v) else { panic!("missing suite compliance: {fields:?}") };
            for key in ["rfcs", "cwes", "owasp_asvs_5", "nist_800_53", "nist_ssdf"] {
                let arr = comp.iter().find(|(n, _)| n == key).and_then(|(_, v)| v.as_arr()).unwrap();
                assert!(!arr.is_empty(), "suite compliance.{key} must be non-empty: {fields:?}");
            }
            sum_passed += p;
        }
        assert_eq!(sum_passed, r.passed);
        // Skipped/failed-only report must never populate top-level verified compliance_summary.
        let mut unverified = ConformanceReport::default();
        unverified.skip("external_tools", "h2spec", "not installed", false);
        unverified.check("external_corpora", "missing", false, "failed");
        let u_val = bench::parse_json_value(&unverified.to_json()).unwrap();
        let u_cs = u_val.get("compliance_summary").unwrap();
        for key in ["rfcs", "cwes", "owasp_asvs_5", "nist_800_53", "nist_ssdf"] {
            assert!(u_cs.get(key).and_then(JVal::as_arr).is_some_and(<[JVal]>::is_empty), "unverified report must have empty verified compliance_summary.{key}");
        }
    }
    #[test]
    fn sfv_display_string_verifies_decoded_value() {
        assert_eq!(decode_sfv_display_string(b"foo bar").as_deref(), Some("foo bar"));
        assert_eq!(decode_sfv_display_string(b"f%c3%bc%c3%bc").as_deref(), Some("f\u{00fc}\u{00fc}"));
        assert_eq!(decode_sfv_display_string(b"%0a").as_deref(), Some("\n"));
        assert_eq!(decode_sfv_display_string(b"f%C3%BC"), None);
        let item = sfv::parse_item(b"%\"f%c3%bc%c3%bc\"").unwrap();
        let good_exp = bench::parse_json_value(r#"[{"__type":"displaystring","value":"füü"},[]]"#).unwrap();
        let bad_exp = bench::parse_json_value(r#"[{"__type":"displaystring","value":"wrong"},[]]"#).unwrap();
        assert!(sfv_item_matches_expected(item, &good_exp));
        assert!(!sfv_item_matches_expected(item, &bad_exp));
    }
    #[test]
    fn rfc_conformance_runs_synthetic_official_corpora_offline() {
        let dir = std::env::temp_dir().join(format!("marb_corpora_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        for (rel, body) in [
            ("hpack-test-case/nghttp2/story_00.json", r#"{"cases":[{"seqno":0,"wire":"828684","headers":[{":method":"GET"},{":scheme":"http"},{":path":"/"}]}]}"#),
            ("hpack-test-case/raw-data/story_00.json", r#"{"cases":[{"seqno":0,"headers":[{":method":"GET"},{":scheme":"https"},{":path":"/v1"},{"x-custom":"abc"}]}]}"#),
            (
                "structured-field-tests/dictionary.json",
                concat!(
                    r#"[{"name":"prio","header_type":"dictionary","raw":["u=1, i"],"expected":[["u",[1,[]]],["i",[true,[]]]],"canonical":["u=1, i"]},"#,
                    r#"{"name":"empty","header_type":"dictionary","raw":[""],"expected":[],"canonical":[]},"#,
                    r#"{"name":"bad","header_type":"dictionary","raw":["=bad"],"must_fail":true}]"#
                ),
            ),
            (
                "structured-field-tests/boolean.json",
                concat!(
                    r#"[{"name":"true","header_type":"item","raw":["?1"],"expected":[true,[]],"canonical":["?1"]},"#,
                    r#"{"name":"false","header_type":"item","raw":["?0"],"expected":[false,[]],"canonical":["?0"]}]"#
                ),
            ),
            (
                "structured-field-tests/number.json",
                concat!(r#"[{"name":"int","header_type":"item","raw":["42"],"expected":[42,[]],"canonical":["42"]},"#, r#"{"name":"dec","header_type":"item","raw":["1.50"],"expected":[1.5,[]],"canonical":["1.5"]}]"#),
            ),
            ("structured-field-tests/binary.json", r#"[{"name":"bin","header_type":"item","raw":[":AQID:"],"expected":[{"__type":"binary","value":"AEBAG==="},[]],"canonical":[":AQID:"]}]"#),
            (
                "structured-field-tests/display-string.json",
                concat!(
                    r#"[{"name":"utf8","header_type":"item","raw":["%\"f%c3%bc%c3%bc\""],"expected":[{"__type":"displaystring","value":"füü"},[]],"canonical":["%\"f%c3%bc%c3%bc\""]},"#,
                    r#"{"name":"upper_bad","header_type":"item","raw":["%\"f%C3%BC\""],"must_fail":true}]"#
                ),
            ),
            ("structured-field-tests/list.json", r#"[{"name":"inner","header_type":"list","raw":["(1 2);a=3, \"hi\""],"expected":[[[[1,[]],[2,[]]],[["a",3]]],["hi",[]]],"canonical":["(1 2);a=3, \"hi\""]}]"#),
            (
                "structured-field-tests/serialisation-tests/number.json",
                concat!(r#"[{"name":"ser_int","header_type":"item","expected":[42,[]],"canonical":["42"]},"#, r#"{"name":"ser_oob","header_type":"item","expected":[1000000000000000,[]],"must_fail":true}]"#),
            ),
            (
                "wpt-url/urltestdata.json",
                concat!(
                    r#"["comment",{"input":"https://example.com:8443/v1?a=1","protocol":"https:","hostname":"example.com","host":"example.com:8443","port":"8443","search":"?a=1"},"#,
                    r#"{"input":"http://evil.com\\@good.com/","failure":true},{"input":"file://example:1/","failure":true}]"#
                ),
            ),
            ("qifs/qifs/sample.qif", "# comment\n:method\tGET\n:scheme\thttps\n:path\t/\n\n:method\tPOST\n:path\t/v1\n"),
            ("http-garden/tools/probe_quirks.py", "V = [b\"GET / HTTP/1.1\\r\\nHost: a\\r\\n\\r\\n\", b'POST / HTTP/1.1\\r\\nHost: a\\r\\nContent-Length: 5\\r\\nTransfer-Encoding: chunked\\r\\n\\r\\n']\n"),
            ("http-garden/valid_get.http", "GET /ok HTTP/1.1\r\nHost: a\r\n\r\n"),
            ("http-garden/reject_obs_fold.http", "GET / HTTP/1.1\r\nHost: a\r\nX-A: 1\r\n 2\r\n\r\n"),
            (
                "llhttp/test/request/sample.md",
                concat!(
                    "```http\nGET / HTTP/1.1\nHost: a\n\n```\n```log\noff=25 headers complete method=1 v=1/1\n```\n",
                    "```http\nGET / HTTP/1.1\nHost: a\nBad Name: 1\n\n```\n```log\noff=25 error code=15 reason=\"Invalid header token\"\n```\n"
                ),
            ),
            (
                "llhttp/test/response/sample.md",
                concat!(
                    "```http\nHTTP/1.1 200 OK\nContent-Length: 0\n\n```\n```log\noff=36 headers complete status=200 v=1/1\n```\n",
                    "```http\nHTTP/1.1 200 OK\nBad Name: 1\n\n```\n```log\noff=16 error code=15 reason=\"Invalid header token\"\n```\n"
                ),
            ),
            ("wpt-eventsource/eventsource/resources/sample.event_stream", "data: hello\n\n"),
            (
                "wpt-cookies-cors/cookies/attributes/sample.headers",
                concat!(
                    "Set-Cookie: sid=abc; Path=/; Secure; HttpOnly; SameSite=Strict\n",
                    "Set-Cookie: __Host-k=1; Path=/; Secure\n",
                    "Set-Cookie: __Host-bad=1; Domain=web.example.test; Path=/; Secure\n",
                    "Set-Cookie: __Host-p=1; Path=/; Secure; SameSite=None; Partitioned\n",
                    "Set-Cookie: del=0; Max-Age=0\n"
                ),
            ),
            (
                "wpt-cookies-cors/cookies/prefix/__host.header.https.html",
                concat!(
                    "set_prefixed_cookie_via_http_test({ prefix: \"__Host-\", params: \"Secure; Path=/\", shouldExistViaHTTP: true });\n",
                    "set_prefixed_cookie_via_http_test({ prefix: \"__Host-\", params: \"Path=/\", shouldExistViaHTTP: false });\n"
                ),
            ),
            ("wpt-cookies-cors/cookies/attributes/invalid.html", "const invalidAttributeTests = [{ cookie: \"test=1; lol; Path=/\", expected: \"test=1\" }];\n"),
            (
                "wpt-cookies-cors/cors/resources/access-control-expose-headers.json",
                concat!(
                    r#"[{"input":"access-control-expose-headers: BB-8","exposed":true},"#,
                    r#"{"input":"Access-Control-Expose-Headers: bb-8, no no","exposed":false},"#,
                    r#"{"input":"Access-Control-Expose-Headers: bb-8\r\nAccess-Control-Expose-Headers: no","exposed":true},"#,
                    r#"{"input":"Access-Control-Expose-Headers: bb-8\u000B","exposed":false},"#,
                    r#"{"input":"Access-Control-Expose-Headers: 'bb-8',bb-8","exposed":true},"#,
                    r#"{"input":"Access-Control-Expose-Headers: \"bb-8\",bb-8","exposed":false}]"#
                ),
            ),
            ("wpt-fetch-headers/fetch/api/headers/headers-basic.any.js", "var headerDict = {\"name1\": \"value1\", \"Content-Type\": \"value4\"};\n"),
            (
                "wpt-fetch-headers/fetch/api/headers/headers-errors.any.js",
                concat!(
                    "assert_throws_js(TypeError, function() { new Headers([[\"invalidĀ\", \"Value1\"]]); });\n",
                    "const bad = ['Bad Name', 'value'];\nconst crlf = ['X-Test', 'a\\r\\nb'];\nconst nul = ['X-Nul', 'a\\x00b'];\n"
                ),
            ),
            (
                "wpt-mimesniff/mimesniff/mime-types/resources/mime-types.json",
                concat!(
                    r#"["comment",{"input":"text/html; charset=utf-8","output":"text/html;charset=utf-8"},"#,
                    r#"{"input":"application/json","output":"application/json"},{"input":"bogus","output":null},{"input":"text/","output":null}]"#
                ),
            ),
            ("wpt-range/fetch/range/sample.headers", "Range: bytes=0-499\nContent-Range: bytes 0-499/1234\n"),
            (
                "wpt-range/fetch/range/blob.any.js",
                concat!(
                    "const supportedBlobRange = [{ name: \"simple\", data: [\"A simple Hello, World! example\"], ",
                    "range: \"bytes=9-21\", content_length: 13, content_range: \"bytes 9-21/30\", result: \"Hello, World!\" }];\n",
                    "const unsupportedBlobRange = [{ name: \"bad\", data: [\"A\"], range: \"byte=0-\" }];\n",
                ),
            ),
            ("wpt-cache/fetch/http-cache/sample.headers", "Cache-Control: public, max-age=60\nETag: \"abc123\"\n"),
            ("wpt-cache/fetch/http-cache/cc.any.js", "var tests = [{ response_headers: [[\"Cache-Control\", \"no-store\"], [\"ETag\", \"W/\\\"v1\\\"\"]] }];\n"),
            ("wpt-csp/content-security-policy/sample.headers", "Content-Security-Policy: default-src 'self'; script-src https://example.com\n"),
            ("wpt-referrer/referrer-policy/sample.headers", "Referrer-Policy: strict-origin-when-cross-origin\n"),
            ("w3c-trace-context/test/test.py", "['traceparent', '00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01']\n['tracestate', 'rojo=00f067aa0ba902b7,congo=t61rcWkgMzE']\n"),
            ("wpt-clear-site-data/clear-site-data/sample.headers", "Clear-Site-Data: \"cache\", \"cookies\"\nClear-Site-Data: \"*\"\n"),
            ("wpt-clear-site-data/clear-site-data/support/csd.py", "headers += [(b\"Clear-Site-Data\", b'\"storage\"')]\n"),
            ("wpt-coop/html/cross-origin-opener-policy/sample.headers", "Cross-Origin-Opener-Policy: same-origin\nCross-Origin-Opener-Policy-Report-Only: same-origin-allow-popups\n"),
            ("wpt-coep/html/cross-origin-embedder-policy/sample.headers", "Cross-Origin-Embedder-Policy: require-corp\nCross-Origin-Embedder-Policy-Report-Only: credentialless\n"),
            ("wpt-fetch-metadata/fetch/metadata/sample.headers", "Sec-Fetch-Site: same-origin\nSec-Fetch-Mode: navigate\nSec-Fetch-Dest: document\nSec-Fetch-User: ?1\n"),
            ("wpt-fetch-metadata/fetch/metadata/fetch.https.sub.any.js", "validate_expectations_custom_url(\"https://x\", {}, { \"site\": \"same-origin\", \"user\": \"\", \"mode\": \"cors\", \"dest\": \"empty\" });\n"),
            ("wpt-permissions-policy/permissions-policy/sample.headers", "Permissions-Policy: geolocation=(self), camera=()\nPermissions-Policy-Report-Only: microphone=(self \"https://example.com\")\n"),
            ("wpt-server-timing/server-timing/sample.headers", "Server-Timing: db;dur=53;desc=\"SQL\", cache;desc=\"Hit\"\nTiming-Allow-Origin: https://example.com\n"),
            ("wpt-server-timing/server-timing/resources/parsing/1.js.sub.headers", "Server-Timing: metric;dur=12.3;desc=\"ok\"\n"),
            ("wpt-server-timing/server-timing/resources/parsing/1.js", "testServerTiming(document.currentScript, [{\"name\":\"metric\",\"dur\":12.3,\"desc\":\"ok\"}])\n"),
            (
                "rfc9458-ohttp/rfc9458.txt",
                concat!(
                    "01002031e1f05a740102115220e9af918f738674aec95f54db6e04eb705aae8e79815500080001000100010003\n",
                    "010020000100014b28f881333e7c164ffc499ad9796f877f4e1051ee6d31bad19dec96c208b4726374e469135906992e1268c594d2a10c695d858c40a026e7965e7d86b83dd440b2c0185204b4d63525\n",
                ),
            ),
            ("rfc9368-quic-cvn/rfc9368.txt", "Parameter Name: version_information\nValue: 0x11\n"),
            ("rfc9209-proxy-status/rfc9209.txt", "   Proxy-Status: revproxy1.example.net, ExampleCDN\n   Proxy-Status: ThisProxy; error=read_timeout\n   Proxy-Status: ExampleCDN; received-status=200\n"),
            ("wpt-websockets/handshake.headers", "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Extensions: permessage-deflate\r\n"),
            ("wpt-compression-dictionary/dict.headers", "Use-As-Dictionary: match=\"/app/*.js\", id=\"v1\"\r\n"),
            ("wpt-urlpattern/urlpatterntestdata.json", "[{\"pattern\":[{\"pathname\":\"/books/*\"}],\"inputs\":[{\"pathname\":\"/books/42\"}],\"expected_match\":{\"pathname\":{\"input\":\"/books/42\"}}}]"),
            ("wpt-nosniff/ok.headers", "X-Content-Type-Options: nosniff\r\n"),
            ("wpt-content-length/ok.headers", "Content-Length: 42\r\n"),
            ("wpt-content-type/ok.headers", "Content-Type: text/plain; charset=utf-8\r\n"),
            ("wpt-stale-while-revalidate/ok.headers", "Cache-Control: max-age=60, stale-while-revalidate=120\r\n"),
            ("wpt-content-disposition/ok.headers", "Content-Disposition: attachment; filename=\"report.csv\"\r\n"),
            (
                "cache-tests/tests/cc-response.mjs",
                concat!(
                    "export default { tests: [",
                    "{ name: 'no-store', requests: [{ response_status: 200, response_headers: [['Cache-Control', 'no-store']] }, { expected_type: 'not_cached' }] }, ",
                    "{ name: 'private-browser', browser_only: true, requests: [{ response_status: 200, response_headers: [['Cache-Control', 'private, max-age=3600']] }, { expected_type: 'cached' }] }, ",
                    "{ name: 'public-max-age', requests: [{ response_status: 200, response_headers: [['Cache-Control', 'public, max-age=60']] }, { expected_type: 'cached' }] }, ",
                    "{ response_headers: [['Cache-Control', 'private, max-age=60, must-revalidate'], ['Cache-Control', 'no-cache, max-age=30'], ['Cache-Control', 'public, s-maxage=120'], ",
                    "['CDN-Cache-Control', 'max-age=300, must-revalidate'], ['Cache-Status', 'OriginCache; hit; ttl=45'], ['No-Vary-Search', 'params=(\"utm_source\")'], ",
                    "['Vary', '*'], ['Vary', 'Accept-Encoding'], ['Age', '15'], ['Expires', '0'], ['Expires', 'Wed, 21 Oct 2015 07:28:00 GMT'], ['Pragma', 'no-cache']] }",
                    "] }\n",
                ),
            ),
            (
                "h3spec/HTTP3Error.hs",
                concat!(
                    "\nillegalHeader0 = \"\\x00\\x00\\xd1\\xd7\\xc1\"\n",
                    "illegalHeader1 = \"\\x00\\x00\\xd1\"\n",
                    "illegalHeader2 = \"\\x00\\x00\\xd7\"\n",
                    "illegalHeader3 = \"\\x00\\x00\\xc1\"\n",
                    "illegalHeader4 = \"\\x01\\x00\"\n",
                    "illegalHeader5 = \"\\x00\\x00\\xff\\x7f\"\n",
                    "illegalHeader6 = \"\\x00\\x00\\x80\"\n",
                    "illegalHeader7 = \"\\x00\\x00\\x50\\x84\\xff\\xff\\xff\\xff\"\n",
                    "truncatedSettings = \"\\x01\"\n",
                    "greaseThenHttp2Setting = \"\\x21\\x00\\x02\\x00\"\n",
                    "duplicateLargeSetting = \"\\x06\\x01\\x06\\x02\"\n",
                    "illegalSettings1 = \"\\x02\\x00\"\n",
                    "maxPushIdTrailing = \"\\x05\\x00\"\n",
                    "overLongFrame = \"\\x07\\xc0\\x00\\x00\\x00\\x40\\x00\\x00\\x00\"\n",
                    "largeTableCapacity = \"\\x3f\\xe1\\xc7\\xaf\\xa0\\x25\"\n",
                    "zeroInsertCountIncrement = \"\\x00\"\n",
                ),
            ),
        ] {
            let p = dir.join(rel);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(p, body).unwrap();
        }
        let (mut qenc, mut es1, mut b1, mut es2, mut b2, mut stream) = (QpackEncoder::new(4096, true), Vec::new(), Vec::new(), Vec::new(), Vec::new(), Vec::new());
        qenc.encode_field_section(&[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/")], &mut b1, Some(&mut es1));
        qenc.encode_field_section(&[(b":method", b"POST"), (b":path", b"/v1")], &mut b2, Some(&mut es2));
        for (sid, pl) in [(1u64, &b1), (2u64, &b2), (0u64, &es1), (0u64, &es2)] {
            if !pl.is_empty() {
                stream.extend_from_slice(&sid.to_be_bytes());
                stream.extend_from_slice(&(pl.len() as u32).to_be_bytes());
                stream.extend_from_slice(pl);
            }
        }
        let qp = dir.join("qifs/encoded/qpack-05/marb/sample.out.4096.100.0");
        fs::create_dir_all(qp.parent().unwrap()).unwrap();
        fs::write(qp, &stream).unwrap();
        let (mut r, mut missing, empty_dir, mut pd, mut ps) = (ConformanceReport::default(), ConformanceReport::default(), dir.join("empty_corpora"), ConformanceReport::default(), ConformanceReport::default());
        fs::create_dir_all(&empty_dir).unwrap();
        run_official_corpora(&mut r, &dir, true);
        run_official_corpora(&mut missing, &dir.join("nonexistent"), false);
        run_official_corpora(&mut pd, &empty_dir, false);
        run_official_corpora(&mut ps, &empty_dir, true);
        assert!(
            r.passed >= 56 && !r.has_failures() && r.skipped == 0 && missing.has_failures() && !pd.has_failures() && pd.skipped == 35 && ps.has_failures() && ps.failed == 35 && ps.skipped == 0,
            "r={r:?} pd={pd:?} ps={ps:?}"
        );
        assert_eq!(unescape_js_string_bytes(r"a\r\nb\x00\u000a"), b"a\r\nb\x00\n");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let (mock_ok, mock_fail, mut fs_rep, mut fh_rep) = (dir.join("mock_h2spec_ok.sh"), dir.join("mock_h2spec_fail.sh"), ConformanceReport::default(), ConformanceReport::default());
            for (p, code) in [(&mock_ok, 0), (&mock_fail, 1)] {
                fs::write(p, format!("#!/bin/sh\nexit {code}\n")).unwrap();
                fs::set_permissions(p, fs::Permissions::from_mode(0o755)).unwrap();
            }
            run_external_checks(&mut fs_rep, Some(&dir), Some(&mock_ok), true, true);
            run_external_h2spec(&mut fh_rep, Some(&mock_fail), true);
            assert!(
                !fs_rep.has_failures()
                    && fs_rep.skipped == 0
                    && fs_rep.h2spec_status == H2SpecStatus::Passed
                    && fs_rep.exit_code() == ExitCode::SUCCESS
                    && fh_rep.has_failures()
                    && fh_rep.h2spec_status == H2SpecStatus::Failed
            );
        }
        let _ = fs::remove_dir_all(&dir);
    }
    #[test]
    fn llhttp_strict_rfc9112_response_verdicts_pass() {
        let md = concat!(
            "```http\nHTTP/1.1 304 Not Modified\nTransfer-Encoding: chunked\n\n```\n```log\noff=55 headers complete status=304 v=1/1\n```\n",
            "```http\nHTTP/1.1 200 \\r\\n\\\nContent-Length: 0\\r\\n\\\n\\r\\n\n```\n```log\noff=35 headers complete status=200 v=1/1\n```\n",
            "```http\nHTTP/1.1 200 OK\nTransfer-Encoding: chunked, deflate\n\n```\n```log\noff=56 headers complete status=200 v=1/1\n```\n",
            "```http\nHTTP/1.1 200 OK\nTransfer-Encoding: chunked\nTransfer-Encoding: identity\n\n```\n```log\noff=76 headers complete status=200 v=1/1\n```\n",
            "```http\nHTTP/1.1 200 OK\nTransfer-Encoding: chunkedchunked\n\n```\n```log\noff=54 headers complete status=200 v=1/1\n```\n",
            "```http\nHTTP/1.1 204 No Content\nContent-Length: 0\n\n```\n```log\noff=46 headers complete status=204 v=1/1\n```\n",
            "```http\nHTTP/1.1 200 OK\nTransfer-Encoding: chunked\n\n```\n```log\noff=47 headers complete status=200 v=1/1\n```\n",
        );
        let cases = extract_llhttp_cases(md, true);
        assert_eq!(cases.len(), 7);
        for (i, c) in cases.iter().enumerate() {
            let exp = if i < 6 { Some(false) } else { Some(true) };
            assert_eq!(c.expected, exp, "case #{i}");
            let (accepted, mono_ok) = check_monotonic_secure::<ResponseOracle>(&c.raw);
            assert!(mono_ok && Some(accepted) == exp, "case #{i}: accepted={accepted} mono_ok={mono_ok}");
        }
    }
    #[test]
    fn corpora_malformed_hpack_json_and_missing_h3spec_symbols_fail_loudly() {
        let dir = std::env::temp_dir().join(format!("marb_corpora_fail_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let hpack_dir = dir.join("hpack");
        fs::create_dir_all(hpack_dir.join("nghttp2")).unwrap();
        fs::write(hpack_dir.join("nghttp2/bad.json"), b"{not valid json").unwrap();
        fs::write(hpack_dir.join("nghttp2/nocases.json"), b"{\"other\":[]}").unwrap();
        let mut r_hpack = ConformanceReport::default();
        let hpack_n = run_hpack_test_case_corpus(&mut r_hpack, &hpack_dir);
        assert!(hpack_n == 2 && r_hpack.has_failures() && r_hpack.failed == 2, "expected 2 HPACK JSON failures, got: {r_hpack:?}");
        let h3_dir = dir.join("h3spec");
        fs::create_dir_all(&h3_dir).unwrap();
        fs::write(h3_dir.join("HTTP3Error.hs"), "\nmaxPushIdTrailing = \"\\x05\\x00\"\n").unwrap();
        let mut r_h3 = ConformanceReport::default();
        let h3_n = run_h3spec_corpus(&mut r_h3, &h3_dir);
        assert!(h3_n > 0 && r_h3.has_failures() && r_h3.failed >= 12, "expected missing h3spec symbol failures, got: {r_h3:?}");
        let _ = fs::remove_dir_all(&dir);
    }
    #[test]
    fn wpt_cors_mime_and_trace_verdicts_catch_false_greens() {
        assert!(eval_wpt_cors_expose_bb8("Access-Control-Expose-Headers: BB-8, X-Other"));
        assert!(!eval_wpt_cors_expose_bb8("Access-Control-Expose-Headers: BB-8, bad header"));
        assert!(!eval_wpt_cors_expose_bb8("Access-Control-Expose-Headers: *"));
        let dir = std::env::temp_dir().join(format!("marb_wpt_strict_verdict_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let mime_dir = dir.join("mimesniff").join("mime-types").join("resources");
        fs::create_dir_all(&mime_dir).unwrap();
        // Missing expected charset parameter must fail (not pass silently via is_some_and).
        fs::write(mime_dir.join("bad_charset.json"), br#"[{"input":"text/plain","output":"text/plain;charset=utf-8"}]"#).unwrap();
        let mut r_mime = ConformanceReport { quiet_stdout: true, ..ConformanceReport::default() };
        let mime_n = run_wpt_mimesniff_corpus(&mut r_mime, &dir);
        assert!(mime_n == 1 && r_mime.has_failures(), "expected missing charset verdict failure, got: {r_mime:?}");
        // Valid URL with mismatched expected pathname must fail.
        let url_file = dir.join("urltestdata.json");
        fs::write(&url_file, br#"[{"input":"https://example.com/actual","base":null,"protocol":"https:","hostname":"example.com","pathname":"/different"}]"#).unwrap();
        let mut r_url = ConformanceReport { quiet_stdout: true, ..ConformanceReport::default() };
        let url_n = run_wpt_url_corpus(&mut r_url, &url_file);
        assert!(url_n == 1 && r_url.has_failures(), "expected mismatched URL pathname failure, got: {r_url:?}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn hardened_rfc_and_wpt_runners_fail_closed_and_cover_new_suites() {
        let dir = std::env::temp_dir().join(format!("marb_hardened_corpora_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);

        // 1. WPT Server-Timing must fail closed on parse error when expected metrics are non-empty.
        let st_dir = dir.join("server-timing").join("parsing");
        fs::create_dir_all(&st_dir).unwrap();
        fs::write(st_dir.join("1.js"), br#"[{"name":"db","dur":53,"desc":"sql"}]"#).unwrap();
        fs::write(st_dir.join("1.js.sub.headers"), b"Server-Timing: ;;;invalid===\"unterminated\r\n").unwrap();
        let mut r_st = ConformanceReport { quiet_stdout: true, ..ConformanceReport::default() };
        assert_eq!(run_wpt_server_timing_corpus(&mut r_st, &dir), 1);
        assert!(r_st.has_failures(), "WPT Server-Timing must fail closed on parse error for non-empty fixture");

        // 2. RFC 9209 Proxy-Status unfolds multi-line wrapped examples instead of skipping them.
        let rfc9209_file = dir.join("rfc9209.txt");
        let rfc9209_fixture = concat!(
            "Proxy-Status: ExampleCDN; error=http_protocol_error;\n",
            "              details=\"Malformed response header\"\n\n",
            "Proxy-Status: revproxy1.example.net; next-hop=\"backend.example:8001\",\n",
            "              cdn.example.org; received-status=200\n",
        );
        fs::write(&rfc9209_file, rfc9209_fixture.as_bytes()).unwrap();
        let mut r_9209 = ConformanceReport { quiet_stdout: true, ..ConformanceReport::default() };
        assert_eq!(run_rfc9209_proxy_status_corpus(&mut r_9209, &rfc9209_file), 2);
        assert!(!r_9209.has_failures(), "RFC 9209 unfolded multi-line examples should pass: {r_9209:?}");

        // 3. RFC 9458 OHTTP semantic runner catches mutated Appendix A hex.
        let rfc9458_bad = dir.join("rfc9458_bad.txt");
        fs::write(&rfc9458_bad, b"Example Key Configuration\n\n  020020deadbeef\n").unwrap();
        let mut r_9458 = ConformanceReport { quiet_stdout: true, ..ConformanceReport::default() };
        assert!(run_rfc9458_ohttp_corpus(&mut r_9458, &rfc9458_bad) >= 1);
        assert!(r_9458.has_failures(), "mutated RFC 9458 key config must fail closed");

        // 4. Built-in RFC 6455 + RFC 7692 WebSocket conformance suite passes.
        let mut r_ws = ConformanceReport { quiet_stdout: true, ..ConformanceReport::default() };
        run_websocket_conformance(&mut r_ws);
        assert!(r_ws.passed >= 4 && !r_ws.has_failures(), "WebSocket conformance suite failed: {r_ws:?}");

        // 5. Synthetic fixtures for all 8 new WPT suites pass cleanly.
        fs::create_dir_all(dir.join("websockets")).unwrap();
        fs::write(dir.join("websockets").join("handshake.headers"), b"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Extensions: permessage-deflate\r\n").unwrap();
        fs::create_dir_all(dir.join("fetch").join("compression-dictionary")).unwrap();
        fs::write(dir.join("fetch").join("compression-dictionary").join("dict.headers"), b"Use-As-Dictionary: match=\"/app/*.js\", id=\"v1\"\r\n").unwrap();
        fs::create_dir_all(dir.join("urlpattern").join("resources")).unwrap();
        let urlpattern_fixture = concat!(
            r#"[{"pattern":[{"pathname":"/books/*"}],"inputs":[{"pathname":"/books/42"}],"#,
            r#""expected_match":{"pathname":{"input":"/books/42"}}},"#,
            r#"{"pattern":[{"pathname":"/books/*"}],"inputs":[{"pathname":"/other"}],"expected_match":null}]"#,
        );
        fs::write(dir.join("urlpattern").join("resources").join("urlpatterntestdata.json"), urlpattern_fixture.as_bytes()).unwrap();
        fs::create_dir_all(dir.join("fetch").join("nosniff")).unwrap();
        fs::write(dir.join("fetch").join("nosniff").join("ok.headers"), b"X-Content-Type-Options: nosniff\r\n").unwrap();
        fs::create_dir_all(dir.join("fetch").join("content-length")).unwrap();
        fs::write(dir.join("fetch").join("content-length").join("ok.headers"), b"Content-Length: 42\r\n").unwrap();
        fs::create_dir_all(dir.join("fetch").join("content-type")).unwrap();
        fs::write(dir.join("fetch").join("content-type").join("ok.headers"), b"Content-Type: text/plain; charset=utf-8\r\n").unwrap();
        fs::create_dir_all(dir.join("fetch").join("stale-while-revalidate")).unwrap();
        fs::write(dir.join("fetch").join("stale-while-revalidate").join("ok.headers"), b"Cache-Control: max-age=60, stale-while-revalidate=120\r\n").unwrap();
        fs::create_dir_all(dir.join("fetch").join("content-disposition")).unwrap();
        fs::write(dir.join("fetch").join("content-disposition").join("ok.headers"), b"Content-Disposition: attachment; filename=\"report.csv\"\r\n").unwrap();

        let mut r_new = ConformanceReport { quiet_stdout: true, ..ConformanceReport::default() };
        assert!(run_wpt_websockets_corpus(&mut r_new, &dir) >= 3);
        assert!(run_wpt_compression_dictionary_corpus(&mut r_new, &dir) >= 1);
        assert_eq!(run_wpt_urlpattern_corpus(&mut r_new, &dir), 2);
        assert!(run_wpt_nosniff_corpus(&mut r_new, &dir) >= 1);
        assert!(run_wpt_content_length_corpus(&mut r_new, &dir) >= 1);
        assert!(run_wpt_content_type_corpus(&mut r_new, &dir) >= 1);
        assert!(run_wpt_stale_while_revalidate_corpus(&mut r_new, &dir) >= 1);
        assert!(run_wpt_content_disposition_corpus(&mut r_new, &dir) >= 1);
        assert!(!r_new.has_failures(), "new WPT runners failed on valid synthetic fixtures: {r_new:?}");

        let _ = fs::remove_dir_all(&dir);
    }
}
