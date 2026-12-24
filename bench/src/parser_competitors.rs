use std::hint::black_box;

use chumsky::prelude::*;
use pest::Parser as _;
use pest_derive::Parser;

use crate::{is_tchar, items};

#[derive(Parser)]
#[grammar = "http1_request.pest"]
struct Http1PestParser;

items! {
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct ParsedRequest<'a> { pub method: &'a [u8], pub target: &'a [u8], pub version: u8, pub header_count: usize, pub consumed: usize }

    #[inline] const fn is_target(b: u8) -> bool { b >= 0x21 && b <= 0x7e }
    #[inline] const fn is_ows(b: u8) -> bool { b == b' ' || b == b'\t' }
    #[inline] const fn is_not_crlf(b: u8) -> bool { b != b'\r' && b != b'\n' }
    #[inline] const fn is_userinfo(b: u8) -> bool { !matches!(b, b'@' | b'/' | b'?' | b'#' | b' ' | b'\r' | b'\n') }
    #[inline] const fn is_ipv6(b: u8) -> bool { b != b']' && b != b'\r' && b != b'\n' }
    #[inline] const fn is_reg_host(b: u8) -> bool { !matches!(b, b'/' | b'?' | b'#' | b':' | b'@' | b' ' | b'\r' | b'\n') }
    #[inline] const fn is_scheme(b: u8) -> bool { b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.') }
    #[inline] const fn is_path(b: u8) -> bool { !matches!(b, b'?' | b'#' | b' ' | b'\r' | b'\n') }
    #[inline] const fn is_query(b: u8) -> bool { !matches!(b, b'#' | b' ' | b'\r' | b'\n') }
    #[inline] fn score_req(r: Option<ParsedRequest<'_>>) -> usize { r.map_or(0, |r| { let _ = black_box((r.method, r.target, r.version)); r.consumed + r.header_count }) }
    #[inline] fn parse_u64_opt(d: Option<&[u8]>) -> Option<u64> { d.and_then(|b| std::str::from_utf8(b).ok()?.parse::<u64>().ok()) }

    // 1. nom 8 (zero-copy byte combinators, zero heap allocations)
    pub fn parse_nom(input: &[u8]) -> Option<ParsedRequest<'_>> {
        use nom::{branch::alt, bytes::complete::{tag, take_while, take_while1}, combinator::value, error::ErrorKind, multi::fold_many0, IResult, Parser as _};
        type NomErr<'a> = (&'a [u8], ErrorKind);
        fn hdr(i: &[u8]) -> IResult<&[u8], (&[u8], &[u8]), NomErr<'_>> {
            let (i, name) = take_while1(is_tchar).parse(i)?;
            let (i, _) = tag(&b":"[..]).parse(i)?;
            let (i, _) = take_while(is_ows).parse(i)?;
            let (i, val) = take_while(is_not_crlf).parse(i)?;
            let (i, _) = tag(&b"\r\n"[..]).parse(i)?;
            Ok((i, (name, val)))
        }
        (|| -> IResult<&[u8], ParsedRequest<'_>, NomErr<'_>> {
            let (i, method) = take_while1(is_tchar).parse(input)?;
            let (i, _) = tag(&b" "[..]).parse(i)?;
            let (i, target) = take_while1(is_target).parse(i)?;
            let (i, _) = tag(&b" HTTP/1."[..]).parse(i)?;
            let (i, version) = alt((value(0u8, tag(&b"0"[..])), value(1u8, tag(&b"1"[..])))).parse(i)?;
            let (i, _) = tag(&b"\r\n"[..]).parse(i)?;
            let (i, header_count) = fold_many0(hdr, || 0usize, |acc, p| { let _ = black_box(p); acc + 1 }).parse(i)?;
            let (rest, _) = tag(&b"\r\n"[..]).parse(i)?;
            Ok((rest, ParsedRequest { method, target, version, header_count, consumed: input.len() - rest.len() }))
        })().ok().map(|(_, p)| p)
    }
    #[inline] pub fn bench_nom(input: &[u8]) -> usize { score_req(parse_nom(input)) }

    #[inline] pub fn parse_nom_uri(input: &[u8]) -> usize {
        use nom::{bytes::complete::{tag, take_while, take_while1}, combinator::opt, error::{Error, ErrorKind}, IResult, Parser as _};
        type Auth<'a> = (&'a [u8], Option<&'a [u8]>);
        fn auth(i: &[u8]) -> IResult<&[u8], Auth<'_>> {
            let (i, _) = opt((take_while1(is_userinfo), tag(&b"@"[..]))).parse(i)?;
            let (i, host) = if i.first() == Some(&b'[') {
                let (i, _) = tag(&b"["[..]).parse(i)?;
                let (i, h) = take_while1(is_ipv6).parse(i)?;
                let (i, _) = tag(&b"]"[..]).parse(i)?;
                (i, h)
            } else { take_while1(is_reg_host).parse(i)? };
            let (i, port) = opt((tag(&b":"[..]), take_while1(|b: u8| b.is_ascii_digit()))).parse(i)?;
            Ok((i, (host, port.map(|(_, p)| p))))
        }
        let eof = |i| if i == b"" { Ok((i, input.len())) } else { Err(nom::Err::Error(Error::new(i, ErrorKind::Eof))) };
        (|| -> IResult<&[u8], usize> {
            if input == b"*" { return Ok((&[][..], 1)); }
            if input.first() == Some(&b'/') {
                let (i, path) = take_while1(is_path).parse(input)?;
                let (i, query) = opt((tag(&b"?"[..]), take_while(is_query))).parse(i)?;
                let _ = black_box((path, query));
                return eof(i);
            }
            if let Ok((i, (scheme, _))) = (take_while1::<_, _, Error<&[u8]>>(is_scheme), tag::<_, _, Error<&[u8]>>(&b"://"[..])).parse(input) {
                let (i, a) = auth(i)?;
                let (i, path) = take_while(is_path).parse(i)?;
                let (i, query) = opt((tag(&b"?"[..]), take_while(is_query))).parse(i)?;
                let _ = black_box((scheme, a, path, query));
                return eof(i);
            }
            let (i, a) = auth(input)?;
            let _ = black_box(a);
            eof(i)
        })().map_or(0, |(_, n)| n)
    }

    #[inline] pub fn parse_nom_range(input: &[u8]) -> usize {
        use nom::{bytes::complete::{tag, take_while, take_while1}, combinator::opt, error::{Error, ErrorKind}, IResult, Parser as _};
        (|| -> IResult<&[u8], usize> {
            let (mut i, mut count) = (tag(&b"bytes="[..]).parse(input)?.0, 0usize);
            loop {
                let (next, s) = opt(take_while1(|b: u8| b.is_ascii_digit())).parse(i)?;
                let (next, _) = tag(&b"-"[..]).parse(next)?;
                let (next, e) = opt(take_while1(|b: u8| b.is_ascii_digit())).parse(next)?;
                if s.is_none() && e.is_none() { return Err(nom::Err::Error(Error::new(next, ErrorKind::Digit))); }
                let _ = black_box((parse_u64_opt(s), parse_u64_opt(e)));
                count += 1;
                let (next, _) = take_while(is_ows).parse(next)?;
                if let Ok((after, _)) = tag::<_, _, Error<&[u8]>>(&b","[..]).parse(next) { i = take_while(is_ows).parse(after)?.0; }
                else if !next.is_empty() { return Err(nom::Err::Error(Error::new(next, ErrorKind::Eof))); }
                else { break; }
            }
            Ok((i, count))
        })().map_or(0, |(_, n)| n)
    }

    // 2. winnow 1.0 (zero-copy byte combinators, zero heap allocations)
    pub fn parse_winnow(input: &[u8]) -> Option<ParsedRequest<'_>> {
        use winnow::{combinator::{alt, repeat}, error::EmptyError, token::{literal, take_while}, ModalResult, Parser as _};
        fn hdr<'a>(i: &mut &'a [u8]) -> ModalResult<(&'a [u8], &'a [u8]), EmptyError> {
            let name = take_while(1.., is_tchar).parse_next(i)?;
            let _ = (literal(b":").parse_next(i)?, take_while(0.., is_ows).parse_next(i)?);
            let val = take_while(0.., is_not_crlf).parse_next(i)?;
            let _ = literal(b"\r\n").parse_next(i)?;
            Ok((name, val))
        }
        let mut s = input;
        (|| -> ModalResult<ParsedRequest<'_>, EmptyError> {
            let method = take_while(1.., is_tchar).parse_next(&mut s)?;
            let _ = literal(b" ").parse_next(&mut s)?;
            let target = take_while(1.., is_target).parse_next(&mut s)?;
            let _ = literal(b" HTTP/1.").parse_next(&mut s)?;
            let version = alt((literal(b"0").value(0u8), literal(b"1").value(1u8))).parse_next(&mut s)?;
            let _ = literal(b"\r\n").parse_next(&mut s)?;
            let header_count: usize = repeat(0.., hdr).fold(|| 0usize, |acc, p| { let _ = black_box(p); acc + 1 }).parse_next(&mut s)?;
            let _ = literal(b"\r\n").parse_next(&mut s)?;
            Ok(ParsedRequest { method, target, version, header_count, consumed: input.len() - s.len() })
        })().ok()
    }
    #[inline] pub fn bench_winnow(input: &[u8]) -> usize { score_req(parse_winnow(input)) }

    #[inline] pub fn parse_winnow_uri(mut input: &[u8]) -> usize {
        use winnow::{combinator::opt, error::EmptyError, token::{literal, take_while}, Parser as _};
        fn auth<'a>(i: &mut &'a [u8]) -> Result<(&'a [u8], Option<&'a [u8]>), EmptyError> {
            let _ = opt((take_while(1.., is_userinfo), literal(b"@".as_slice()))).parse_next(i)?;
            let host = if i.first() == Some(&b'[') {
                literal(b"[".as_slice()).parse_next(i)?;
                let h = take_while(1.., is_ipv6).parse_next(i)?;
                literal(b"]".as_slice()).parse_next(i)?;
                h
            } else { take_while(1.., is_reg_host).parse_next(i)? };
            let port = opt((literal(b":".as_slice()), take_while(1.., |b: u8| b.is_ascii_digit()))).parse_next(i)?;
            Ok((host, port.map(|(_, p)| p)))
        }
        let full = input.len();
        let eof = |i: &[u8]| if i.is_empty() { Ok(full) } else { Err(EmptyError) };
        (|| -> Result<usize, EmptyError> {
            if input == b"*" { return Ok(1); }
            if input.first() == Some(&b'/') {
                let path = take_while(1.., is_path).parse_next(&mut input)?;
                let query = opt((literal(b"?".as_slice()), take_while(0.., is_query))).parse_next(&mut input)?;
                let _ = black_box((path, query));
                return eof(input);
            }
            let mut probe = input;
            if let Ok((scheme, _)) = (take_while::<_, _, EmptyError>(1.., is_scheme), literal(b"://".as_slice())).parse_next(&mut probe) {
                input = probe;
                let a = auth(&mut input)?;
                let path = take_while(0.., is_path).parse_next(&mut input)?;
                let query = opt((literal(b"?".as_slice()), take_while(0.., is_query))).parse_next(&mut input)?;
                let _ = black_box((scheme, a, path, query));
                return eof(input);
            }
            let _ = black_box(auth(&mut input)?);
            eof(input)
        })().unwrap_or(0)
    }

    #[inline] pub fn parse_winnow_range(mut input: &[u8]) -> usize {
        use winnow::{combinator::opt, error::EmptyError, token::{literal, take_while}, Parser as _};
        (|| -> Result<usize, EmptyError> {
            literal(b"bytes=".as_slice()).parse_next(&mut input)?;
            let mut count = 0usize;
            loop {
                let s = opt(take_while(1.., |b: u8| b.is_ascii_digit())).parse_next(&mut input)?;
                literal(b"-".as_slice()).parse_next(&mut input)?;
                let e = opt(take_while(1.., |b: u8| b.is_ascii_digit())).parse_next(&mut input)?;
                if s.is_none() && e.is_none() { return Err(EmptyError); }
                let _ = black_box((parse_u64_opt(s), parse_u64_opt(e)));
                count += 1;
                take_while(0.., is_ows).parse_next(&mut input)?;
                if literal::<_, _, EmptyError>(b",".as_slice()).parse_next(&mut input).is_ok() { take_while(0.., is_ows).parse_next(&mut input)?; }
                else if !input.is_empty() { return Err(EmptyError); }
                else { break; }
            }
            Ok(count)
        })().unwrap_or(0)
    }

    // 3. pest 2.9 (PEG grammar parser)
    pub fn parse_pest(input: &[u8]) -> Option<ParsedRequest<'_>> {
        let req = Http1PestParser::parse(Rule::request, std::str::from_utf8(input).ok()?).ok()?.next()?;
        let (consumed, mut method, mut target, mut version, mut header_count) = (req.as_span().end(), &b""[..], &b""[..], 0u8, 0usize);
        for inner in req.into_inner() {
            match inner.as_rule() {
                Rule::request_line => for part in inner.into_inner() {
                    match part.as_rule() {
                        Rule::method => method = part.as_str().as_bytes(),
                        Rule::target => target = part.as_str().as_bytes(),
                        Rule::version => version = u8::from(part.as_str() == "1"),
                        _ => {}
                    }
                },
                Rule::header => { let _ = black_box(inner.as_span()); header_count += 1; }
                _ => {}
            }
        }
        Some(ParsedRequest { method, target, version, header_count, consumed })
    }
    #[inline] pub fn bench_pest(input: &[u8]) -> usize { score_req(parse_pest(input)) }
    #[inline] pub fn parse_pest_uri(input: &[u8]) -> usize {
        std::str::from_utf8(input).ok().and_then(|t| Http1PestParser::parse(Rule::uri_ref, t).ok()?.next()).map_or(0, |pair| {
            for inner in pair.into_inner() { let _ = black_box((inner.as_rule(), inner.as_str().as_bytes())); }
            input.len()
        })
    }
    #[inline] pub fn parse_pest_range(input: &[u8]) -> usize {
        std::str::from_utf8(input).ok().and_then(|t| Http1PestParser::parse(Rule::range_header, t).ok()?.next()).map_or(0, |h| {
            let mut count = 0usize;
            for spec in h.into_inner().filter(|i| i.as_rule() == Rule::range_spec) {
                let is_suffix = spec.as_str().starts_with('-');
                let mut nums = spec.into_inner().filter(|i| i.as_rule() == Rule::digits).map(|d| d.as_str().parse::<u64>().ok());
                let (s, e) = if is_suffix { (None, nums.next().flatten()) } else { (nums.next().flatten(), nums.next().flatten()) };
                let _ = black_box((s, e));
                count += 1;
            }
            count
        })
    }

    // 4. chumsky 0.12 (zero-copy byte-slice combinators, pre-built parser)
    pub fn chumsky_http1_parser<'a>() -> impl Parser<'a, &'a [u8], ParsedRequest<'a>, extra::Err<EmptyErr>> {
        let method = any().filter(|&b: &u8| is_tchar(b)).repeated().at_least(1).to_slice();
        let target = any().filter(|&b: &u8| is_target(b)).repeated().at_least(1).to_slice();
        let version = just(b" HTTP/1.").ignore_then(choice((just(b'0').to(0u8), just(b'1').to(1u8))));
        let hdr = any().filter(|&b: &u8| is_tchar(b)).repeated().at_least(1).to_slice().then_ignore(just(b':')).then_ignore(any().filter(|&b: &u8| is_ows(b)).repeated()).then(any().filter(|&b: &u8| is_not_crlf(b)).repeated().to_slice()).then_ignore(just(b"\r\n")).map(|p| { let _ = black_box(p); });
        method.then_ignore(just(b' ')).then(target).then(version).then_ignore(just(b"\r\n")).then(hdr.repeated().count()).then_ignore(just(b"\r\n")).map_with(|(((method, target), version), header_count), ex| {
            let span: SimpleSpan = ex.span();
            ParsedRequest { method, target, version, header_count, consumed: span.end }
        })
    }
    #[inline] pub fn parse_chumsky_with<'a, P: Parser<'a, &'a [u8], ParsedRequest<'a>, extra::Err<EmptyErr>>>(p: &P, input: &'a [u8]) -> Option<ParsedRequest<'a>> { p.parse(input).into_output() }
    #[inline] pub fn bench_chumsky_with<'a, P: Parser<'a, &'a [u8], ParsedRequest<'a>, extra::Err<EmptyErr>>>(p: &P, input: &'a [u8]) -> usize { score_req(parse_chumsky_with(p, input)) }
    #[inline] pub fn parse_chumsky_usize_with<'a, P: Parser<'a, &'a [u8], usize, extra::Err<EmptyErr>>>(p: &P, input: &'a [u8]) -> usize { p.parse(input).into_output().unwrap_or(0) }

    pub fn chumsky_uri_parser<'a>() -> impl Parser<'a, &'a [u8], usize, extra::Err<EmptyErr>> {
        let userinfo = any().filter(|&b: &u8| is_userinfo(b)).repeated().at_least(1).to_slice().then_ignore(just(b'@'));
        let ipv6 = just(b'[').ignore_then(any().filter(|&b: &u8| is_ipv6(b)).repeated().at_least(1).to_slice()).then_ignore(just(b']'));
        let reg_host = any().filter(|&b: &u8| is_reg_host(b)).repeated().at_least(1).to_slice();
        let port = just(b':').ignore_then(any().filter(|b: &u8| b.is_ascii_digit()).repeated().at_least(1).to_slice());
        let authority = userinfo.or_not().then(ipv6.or(reg_host)).then(port.or_not()).map_with(|((u, h), p), ex| {
            let _ = black_box((u, h, p));
            let span: SimpleSpan = ex.span();
            span.end - span.start
        });
        let scheme = any().filter(|&b: &u8| is_scheme(b)).repeated().at_least(1).to_slice();
        let path = any().filter(|&b: &u8| is_path(b)).repeated().to_slice();
        let query = just(b'?').ignore_then(any().filter(|&b: &u8| is_query(b)).repeated().to_slice());
        let abs = scheme.then_ignore(just(b"://")).then(authority).then(path).then(query.or_not()).map_with(|(((sc, a), pa), q), ex| {
            let _ = black_box((sc, a, pa, q));
            let span: SimpleSpan = ex.span();
            span.end - span.start
        });
        let origin = just(b'/').ignore_then(path).then(query.or_not()).map_with(|(pa, q), ex| {
            let _ = black_box((pa, q));
            let span: SimpleSpan = ex.span();
            span.end - span.start
        });
        let star = just(b"*").map(|s| { let _ = black_box(s); 1usize });
        abs.or(origin).or(star).or(authority).then_ignore(end())
    }

    pub fn chumsky_range_parser<'a>() -> impl Parser<'a, &'a [u8], usize, extra::Err<EmptyErr>> {
        let digits = any().filter(|b: &u8| b.is_ascii_digit()).repeated().at_least(1).to_slice();
        let ows = any().filter(|&b: &u8| is_ows(b)).repeated();
        let spec = digits.then_ignore(just(b'-')).then(digits.or_not()).map(|(s, e)| { let _ = black_box((parse_u64_opt(Some(s)), parse_u64_opt(e))); 1usize }).or(just(b'-').ignore_then(digits).map(|e| { let _ = black_box((None::<u64>, parse_u64_opt(Some(e)))); 1usize }));
        let sep = ows.then_ignore(just(b',')).then_ignore(ows);
        just(b"bytes=").ignore_then(spec.then(sep.ignore_then(spec).repeated().count())).then_ignore(end()).map(|(first, rest)| first + rest)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::build_http_request_payloads;
    items! {
        #[test] fn all_parser_combinators_match_marbhttp_on_all_benchmark_payloads() {
            let (payloads, cp) = (build_http_request_payloads("med", true), chumsky_http1_parser());
            for (label, buf) in &payloads {
                let mut r = marbhttp_header::span::Request::default();
                let consumed = marbhttp_header::span::parse_request(buf, &mut r).unwrap_or_else(|e| panic!("marbhttp failed on {label}: {e:?}"));
                let exp = ParsedRequest { method: r.method_slice(buf), target: r.path_slice(buf), version: r.version, header_count: r.count, consumed };
                assert_eq!((parse_nom(buf), parse_winnow(buf), parse_pest(buf), parse_chumsky_with(&cp, buf)), (Some(exp), Some(exp), Some(exp), Some(exp)), "{label}");
                let score = consumed + r.count;
                assert_eq!((bench_nom(buf), bench_winnow(buf), bench_pest(buf), bench_chumsky_with(&cp, buf)), (score, score, score, score), "{label}");
            }
        }
        #[test] fn all_parser_combinators_reject_malformed_requests() {
            let cp = chumsky_http1_parser();
            let bads: &[&[u8]] = &[
                b"", b"GET / HTTP/1.1\r\nHost: example.com\r\n", b"GET / HTTP/2.0\r\nHost: example.com\r\n\r\n",
                b"G T / HTTP/1.1\r\nHost: example.com\r\n\r\n", b"GET / HTTP/1.1\r\nBad Header: val\r\n\r\n", b"GET / HTTP/1.1\r\nMissingColon\r\n\r\n",
            ];
            for &bad in bads {
                assert_eq!((parse_nom(bad), parse_winnow(bad), parse_pest(bad), parse_chumsky_with(&cp, bad)), (None, None, None, None), "{:?}", String::from_utf8_lossy(bad));
            }
        }
        #[test] fn all_parser_combinators_match_marbhttp_on_uri_cases() {
            let cu = chumsky_uri_parser();
            for &uri in &[&b"/v1/items/42?sort=desc&limit=50"[..], b"https://api.example.com:8443/v1/items?a=1&b=2", b"http://[2001:db8::1]:8080/health?check=full", b"cdn.example.com:443", b"*"] {
                assert!(marbhttp_header_secure::uri::parse_target_bytes(uri).is_ok());
                assert_eq!((parse_nom_uri(uri), parse_winnow_uri(uri), parse_pest_uri(uri), parse_chumsky_usize_with(&cu, uri)), (uri.len(), uri.len(), uri.len(), uri.len()));
            }
        }
        #[test] fn all_parser_combinators_match_marbhttp_on_range_header() {
            let (cr, val) = (chumsky_range_parser(), b"bytes=0-499, 500-999, 1000-1499");
            let mut specs = [marbhttp_header::range::ByteRangeSpec::From(0); 8];
            let exp = marbhttp_header::range::parse_byte_ranges_into(val, &mut specs).unwrap();
            assert_eq!((exp, parse_nom_range(val), parse_winnow_range(val), parse_pest_range(val), parse_chumsky_usize_with(&cr, val)), (3, 3, 3, 3, 3));
        }
    }
}
