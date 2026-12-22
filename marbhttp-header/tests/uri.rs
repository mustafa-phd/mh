use marbhttp_header::{Error, Request, Status, EMPTY_HEADER};

const NUM_OF_HEADERS: usize = 4;

macro_rules! uri_tests {
    (err: $(($name:ident, $buf:literal, $err:expr)),* $(,)?) => {
        $(
            #[test]
            fn $name() {
                let mut headers = [EMPTY_HEADER; NUM_OF_HEADERS];
                let mut req = Request::new(&mut headers[..]);
                assert_eq!(req.parse($buf), Err($err));
            }
        )*
    };
    ($(($name:ident, $path:literal, $host:literal)),* $(,)?) => {
        $(
            #[test]
            fn $name() {
                let buf = concat!("GET ", $path, " HTTP/1.1\r\nHost: ", $host, "\r\n\r\n").as_bytes();
                let mut headers = [EMPTY_HEADER; NUM_OF_HEADERS];
                let mut req = Request::new(&mut headers[..]);
                let status = req.parse(buf);
                assert_eq!(status, Ok(Status::Complete(buf.len())));
                assert_eq!(req.method.unwrap(), "GET");
                assert_eq!(req.path.unwrap(), $path);
                assert_eq!(req.version.unwrap(), 1);
                assert_eq!(req.headers.len(), 1);
                assert_eq!(req.headers[0].name, "Host");
                assert_eq!(req.headers[0].value, $host.as_bytes());
            }
        )*
    };
}

uri_tests! {
    (urltest_001, "/bar;par?b", "foo"),
    (urltest_002, "/x", "test"),
    (urltest_003, "/x", "test"),
    (urltest_004, "/foo/foo.com", "example.org"),
    (urltest_005, "/foo/:foo.com", "example.org"),
    (urltest_006, "/foo/foo.com", "example.org"),
    (urltest_008, "/%20b%20?%20d%20", "f"),
    (urltest_010, "/c", "f"),
    (urltest_011, "/c", "f"),
    (urltest_012, "/c", "f"),
    (urltest_013, "/c", "f"),
    (urltest_014, "/c", "f"),
    (urltest_015, "/foo/bar", "example.org"),
    (urltest_016, "/foo/bar", "example.org"),
    (urltest_017, "/foo/:foo.com/", "example.org"),
    (urltest_018, "/foo/:foo.com/", "example.org"),
    (urltest_019, "/foo/:", "example.org"),
    (urltest_020, "/foo/:a", "example.org"),
    (urltest_021, "/foo/:/", "example.org"),
    (urltest_022, "/foo/:/", "example.org"),
    (urltest_023, "/foo/:", "example.org"),
    (urltest_024, "/foo/bar", "example.org"),
    (urltest_025, "/foo/bar", "example.org"),
    (urltest_026, "/foo/bar", "example.org"),
    (urltest_027, "/foo/bar", "example.org"),
    (urltest_028, "/foo/bar", "example.org"),
    (urltest_029, "/foo/:23", "example.org"),
    (urltest_030, "/:23", "example.org"),
    (urltest_031, "/foo/::", "example.org"),
    (urltest_032, "/foo/::23", "example.org"),
    (urltest_033, "/d", "c"),
    (urltest_034, "/foo/:@c:29", "example.org"),
    (urltest_035, "//@", "foo.com"),
    (urltest_036, "/b:c/d@foo.com/", "a"),
    (urltest_037, "/bar.com/", ""),
    (urltest_038, "///////", ""),
    (urltest_039, "///////bar.com/", ""),
    (urltest_040, "//://///", ""),
    (urltest_041, "/foo", ""),
    (urltest_042, "/bar", "foo"),
    (urltest_043, "/path;a??e", "foo"),
    (urltest_044, "/abcd?efgh?ijkl", "foo"),
    (urltest_045, "/abcd", "foo"),
    (urltest_046, "/foo/[61:24:74]:98", "example.org"),
    (urltest_047, "/foo/[61:27]/:foo", "example.org"),
    (urltest_048, "/example.com/", "example.org"),
    (urltest_049, "/example.com/", ""),
    (urltest_050, "/example.com/", ""),
    (urltest_051, "/example.com/", ""),
    (urltest_052, "/example.com/", ""),
    (urltest_053, "/example.com/", ""),
    (urltest_054, "/example.com/", ""),
    (urltest_055, "/foo/example.com/", "example.org"),
    (urltest_056, "example.com/", ""),
    (urltest_057, "example.com/", ""),
    (urltest_058, "example.com/", ""),
    (urltest_059, "example.com/", ""),
    (urltest_060, "example.com/", ""),
    (urltest_061, "/a/b/c", "example.org"),
    (urltest_062, "/a/%20/c", "example.org"),
    (urltest_063, "/a%2fc", "example.org"),
    (urltest_064, "/a/%2f/c", "example.org"),
    (urltest_065, "/foo/bar", "example.org"),
    (urltest_066, "text/html,test", ""),
    (urltest_067, "1234567890", ""),
    (urltest_068, "/c:/foo/bar.html", ""),
    (urltest_069, "/c:////foo/bar.html", ""),
    (urltest_070, "/C:/foo/bar", ""),
    (urltest_071, "/C:/foo/bar", ""),
    (urltest_072, "/C:/foo/bar", ""),
    (urltest_073, "/file", "server"),
    (urltest_074, "/file", "server"),
    (urltest_075, "/file", "server"),
    (urltest_076, "/foo/bar.txt", ""),
    (urltest_077, "/home/me", ""),
    (urltest_078, "/test", ""),
    (urltest_079, "/test", ""),
    (urltest_080, "/tmp/mock/test", ""),
    (urltest_081, "/tmp/mock/test", ""),
    (urltest_082, "/foo", "example.com"),
    (urltest_083, "/.foo", "example.com"),
    (urltest_084, "/foo/", "example.com"),
    (urltest_085, "/foo/", "example.com"),
    (urltest_086, "/foo/", "example.com"),
    (urltest_087, "/foo/", "example.com"),
    (urltest_088, "/foo/..bar", "example.com"),
    (urltest_089, "/foo/ton", "example.com"),
    (urltest_090, "/a", "example.com"),
    (urltest_091, "/ton", "example.com"),
    (urltest_092, "/foo/", "example.com"),
    (urltest_093, "/foo/%2e%2", "example.com"),
    (urltest_094, "/%2e.bar", "example.com"),
    (urltest_095, "//", "example.com"),
    (urltest_096, "/foo/", "example.com"),
    (urltest_097, "/foo/bar/", "example.com"),
    (urltest_098, "/foo", "example.com"),
    (urltest_099, "/%20foo", "example.com"),
    (urltest_100, "/foo%", "example.com"),
    (urltest_101, "/foo%2", "example.com"),
    (urltest_102, "/foo%2zbar", "example.com"),
    (urltest_103, "/foo%2%C3%82%C2%A9zbar", "example.com"),
    (urltest_104, "/foo%41%7a", "example.com"),
    (urltest_105, "/foo%C2%91%91", "example.com"),
    (urltest_106, "/foo%00%51", "example.com"),
    (urltest_107, "/(%28:%3A%29)", "example.com"),
    (urltest_108, "/%3A%3a%3C%3c", "example.com"),
    (urltest_109, "/foobar", "example.com"),
    (urltest_110, "//foo//bar", "example.com"),
    (urltest_111, "/%7Ffp3%3Eju%3Dduvgw%3Dd", "example.com"),
    (urltest_112, "/@asdf%40", "example.com"),
    (urltest_113, "/%E4%BD%A0%E5%A5%BD%E4%BD%A0%E5%A5%BD", "example.com"),
    (urltest_114, "/%E2%80%A5/foo", "example.com"),
    (urltest_115, "/%EF%BB%BF/foo", "example.com"),
    (urltest_116, "/%E2%80%AE/foo/%E2%80%AD/bar", "example.com"),
    (urltest_117, "/foo?bar=baz", "www.google.com"),
    (urltest_118, "/foo?bar=baz", "www.google.com"),
    (urltest_119, "test", ""),
    (urltest_120, "/foo%2Ehtml", "www"),
    (urltest_121, "/foo/html", "www"),
    (urltest_122, "/foo", "www.google.com"),
    (urltest_123, "/example.com/", ""),
    (urltest_124, "/example.com/", ""),
    (urltest_125, "/example.com/", ""),
    (urltest_126, "/example.com/", ""),
    (urltest_127, "/example.com/", ""),
    (urltest_128, "/example.com/", ""),
    (urltest_129, "example.com/", ""),
    (urltest_130, "example.com/", ""),
    (urltest_131, "example.com/", ""),
    (urltest_132, "example.com/", ""),
    (urltest_133, "example.com/", ""),
    (urltest_134, "/test.txt", "www.example.com"),
    (urltest_135, "/test.txt", "www.example.com"),
    (urltest_136, "/test.txt", "www.example.com"),
    (urltest_137, "/test.txt", "www.example.com"),
    (urltest_138, "/aaa/test.txt", "www.example.com"),
    (urltest_139, "/test.txt", "www.example.com"),
    (urltest_140, "/%E4%B8%AD/test.txt", "www.example.com"),
    (urltest_141, "/...", ""),
    (urltest_142, "/a", ""),
    (urltest_143, "/%EF%BF%BD?%EF%BF%BD", "x"),
    (urltest_144, "/bar", "example.com"),
    (urltest_145, "test", ""),
    (urltest_146, "x@x.com", ""),
    (urltest_147, ",", ""),
    (urltest_148, "blank", ""),
    (urltest_149, "test?test", ""),
    (urltest_150, "/%60%7B%7D?`{}", "h"),
    (urltest_151, "/?%27", "host"),
    (urltest_152, "/?'", "host"),
    (urltest_153, "/some/path", "example.org"),
    (urltest_154, "/smth", "example.org"),
    (urltest_155, "/some/path", "example.org"),
    (urltest_156, "/pa/i", ""),
    (urltest_157, "/i", "ho"),
    (urltest_158, "/pa/i", ""),
    (urltest_159, "/i", ""),
    (urltest_160, "/i", "ho"),
    (urltest_161, "/i", ""),
    (urltest_162, "/i", ""),
    (urltest_163, "/i", "ho"),
    (urltest_164, "/i", ""),
    (urltest_165, "/pa/pa?i", ""),
    (urltest_166, "/pa?i", "ho"),
    (urltest_167, "/pa/pa?i", ""),
    (urltest_168, "sd", ""),
    (urltest_169, "sd/sd", ""),
    (urltest_170, "/pa/pa", ""),
    (urltest_171, "/pa", "ho"),
    (urltest_172, "/pa/pa", ""),
    (urltest_173, "/x", "%C3%B1"),
    (urltest_175, ":a@example.net", ""),
    (urltest_176, "%NBD", ""),
    (urltest_177, "%1G", ""),
    (urltest_178, "/relative_import.html", "127.0.0.1"),
    (urltest_179, "/?foo=%7B%22abc%22", "facebook.com"),
    (urltest_180, "/jqueryui@1.2.3", "localhost"),
    (urltest_181, "/path?query", "host"),
    (urltest_182, "/foo/bar?a=b&c=d", "example.org"),
    (urltest_183, "/foo/bar??a=b&c=d", "example.org"),
    (urltest_184, "/foo/bar", "example.org"),
    (urltest_185, "/baz?qux", "foo.bar"),
    (urltest_186, "/baz?qux", "foo.bar"),
    (urltest_187, "/baz?qux", "foo.bar"),
    (urltest_188, "/baz?qux", "foo.bar"),
    (urltest_189, "/baz?qux", "foo.bar"),
    (urltest_190, "/C%3A/", ""),
    (urltest_191, "/C%7C/", ""),
    (urltest_192, "/C:/Users/Domenic/Dropbox/GitHub/tmpvar/jsdom/test/level2/html/files/pix/submit.gif", ""),
    (urltest_193, "/C:/", ""),
    (urltest_194, "/C:/", ""),
    (urltest_195, "/d:", ""),
    (urltest_196, "/d:/", ""),
    (urltest_197, "/test?test", ""),
    (urltest_198, "/test?test", ""),
    (urltest_199, "/test?x", ""),
    (urltest_200, "/test?x", ""),
    (urltest_201, "/test?test", ""),
    (urltest_202, "/test?test", ""),
    (urltest_203, "/?fox", ""),
    (urltest_204, "/localhost//cat", ""),
    (urltest_205, "/localhost//cat", ""),
    (urltest_206, "/mouse", ""),
    (urltest_207, "/pig", ""),
    (urltest_208, "/pig", ""),
    (urltest_209, "/pig", ""),
    (urltest_210, "/localhost//pig", "lion"),
    (urltest_211, "/rooibos", "tea"),
    (urltest_212, "/?chai", "tea"),
    (urltest_213, "/C:", ""),
    (urltest_214, "/C:", ""),
    (urltest_215, "/C:", ""),
    (urltest_216, "/C:/", ""),
    (urltest_217, "/C:/", ""),
    (urltest_218, "/C:/", ""),
    (urltest_219, "/dir/C", "host"),
    (urltest_220, "/dir/C|a", "host"),
    (urltest_221, "/c:/foo/bar", ""),
    (urltest_222, "/c:/foo/bar", ""),
    (urltest_223, "/c:/foo/bar", ""),
    (urltest_224, "/c:/foo/bar", ""),
    (urltest_225, "/C:/", ""),
    (urltest_226, "/C:/", ""),
    (urltest_227, "/C:/", ""),
    (urltest_228, "/C:/", ""),
    (urltest_229, "/C:/", ""),
    (urltest_230, "/?q=v", ""),
    (urltest_231, "?x", "%C3%B1"),
    (urltest_232, "?x", "%C3%B1"),
    (urltest_233, "//", ""),
    (urltest_234, "//x/", ""),
    (urltest_235, "/someconfig;mode=netascii", "foobar.com"),
    (urltest_236, "/Index.ut2", "10.10.10.10"),
    (urltest_237, "/0?baz=bam&qux=baz", "somehost"),
    (urltest_238, "/sup", "host"),
    (urltest_239, "/foo/bar.git", "github.com"),
    (urltest_240, "/channel?passwd", "myserver.com"),
    (urltest_241, "/foo.bar.org?type=TXT", "fw.example.org"),
    (urltest_242, "/ou=People,o=JNDITutorial", "localhost"),
    (urltest_243, "/foo/bar", "github.com"),
    (urltest_244, "ietf:rfc:2648", ""),
    (urltest_245, "joe@example.org,2001:foo/bar", ""),
    (urltest_246, "/path", "H%4fSt"),
    (urltest_247, "https://example.com:443/", ""),
    (urltest_248, "d3958f5c-0777-0845-9dcf-2cb28783acaf", ""),
    (urltest_249, "/test?%22", "example.org"),
    (urltest_250, "/test", "example.org"),
    (urltest_251, "/test?%3C", "example.org"),
    (urltest_252, "/test?%3E", "example.org"),
    (urltest_253, "/test?%E2%8C%A3", "example.org"),
    (urltest_254, "/test?%23%23", "example.org"),
    (urltest_255, "/test?%GH", "example.org"),
    (urltest_256, "/test?a", "example.org"),
    (urltest_257, "/test?a", "example.org"),
    (urltest_258, "/test-a-colon-slash.html", ""),
    (urltest_259, "/test-a-colon-slash-slash.html", ""),
    (urltest_260, "/test-a-colon-slash-b.html", ""),
    (urltest_261, "/test-a-colon-slash-slash-b.html", "b"),
    (urltest_262, "/test?a", "example.org"),
}

uri_tests! {
    err:
    (urltest_007, b"GET  foo.com HTTP/1.1\r\nHost: \r\n\r\n", Error::Token),
    (urltest_009, b"GET x x HTTP/1.1\r\nHost: \r\n\r\n", Error::Version),
}

#[test]
fn urltest_174() {
    let buf = b"GET \\.\\./ HTTP/1.1\r\n\r\n";
    let mut headers = [EMPTY_HEADER; NUM_OF_HEADERS];
    let mut req = Request::new(&mut headers[..]);
    assert_eq!(req.parse(buf), Ok(Status::Complete(buf.len())));
    assert_eq!(req.method.unwrap(), "GET");
    assert_eq!(req.path.unwrap(), "\\.\\./");
    assert_eq!(req.version.unwrap(), 1);
    assert_eq!(req.headers.len(), 0);
}

#[test]
fn urltest_nvidia() {
    let buf = b"GET /nvidia_web_services/controller.gfeclientcontent.php/com.nvidia.services.GFEClientContent.getShieldReady/{\"gcV\":\"2.2.2.0\",\"dID\":\"1341\",\"osC\":\"6.20\",\"is6\":\"1\",\"lg\":\"1033\",\"GFPV\":\"389.08\",\"isO\":\"1\",\"sM\":\"16777216\"} HTTP/1.0\r\nHost: gfwsl.geforce.com\r\n\r\n";
    let mut headers = [EMPTY_HEADER; NUM_OF_HEADERS];
    let mut req = Request::new(&mut headers[..]);
    assert_eq!(req.parse(buf), Ok(Status::Complete(buf.len())));
    assert_eq!(req.method.unwrap(), "GET");
    assert_eq!(req.path.unwrap(), "/nvidia_web_services/controller.gfeclientcontent.php/com.nvidia.services.GFEClientContent.getShieldReady/{\"gcV\":\"2.2.2.0\",\"dID\":\"1341\",\"osC\":\"6.20\",\"is6\":\"1\",\"lg\":\"1033\",\"GFPV\":\"389.08\",\"isO\":\"1\",\"sM\":\"16777216\"}");
    assert_eq!(req.version.unwrap(), 0);
    assert_eq!(req.headers.len(), 1);
    assert_eq!(req.headers[0].name, "Host");
    assert_eq!(req.headers[0].value, b"gfwsl.geforce.com");
}
