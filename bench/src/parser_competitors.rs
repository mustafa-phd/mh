use std::hint::black_box;

use chumsky::prelude::*;
use pest::Parser as _;
use pest_derive::Parser;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParsedRequest<'a> {
    pub method: &'a [u8],
    pub target: &'a [u8],
    pub version: u8,
    pub header_count: usize,
    pub consumed: usize,
}

#[inline]
const fn is_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~')
}

#[inline]
const fn is_target_byte(b: u8) -> bool {
    b >= 0x21 && b <= 0x7e
}

#[inline]
const fn is_ows(b: u8) -> bool {
    b == b' ' || b == b'\t'
}

#[inline]
const fn is_not_crlf(b: u8) -> bool {
    b != b'\r' && b != b'\n'
}

// ---------------------------------------------------------------------------
// 1. nom 8 (zero-copy byte combinators, zero heap allocations)
// ---------------------------------------------------------------------------

pub fn parse_nom(input: &[u8]) -> Option<ParsedRequest<'_>> {
    use nom::branch::alt;
    use nom::bytes::complete::{tag, take_while, take_while1};
    use nom::combinator::value;
    use nom::error::ErrorKind;
    use nom::multi::fold_many0;
    use nom::{IResult, Parser as _};

    type NomErr<'a> = (&'a [u8], ErrorKind);

    fn header_line(i: &[u8]) -> IResult<&[u8], (&[u8], &[u8]), NomErr<'_>> {
        let (i, name) = take_while1(is_tchar).parse(i)?;
        let (i, _) = tag(&b":"[..]).parse(i)?;
        let (i, _) = take_while(is_ows).parse(i)?;
        let (i, val) = take_while(is_not_crlf).parse(i)?;
        let (i, _) = tag(&b"\r\n"[..]).parse(i)?;
        Ok((i, (name, val)))
    }

    let res: IResult<&[u8], ParsedRequest<'_>, NomErr<'_>> = (|| {
        let (i, method) = take_while1(is_tchar).parse(input)?;
        let (i, _) = tag(&b" "[..]).parse(i)?;
        let (i, target) = take_while1(is_target_byte).parse(i)?;
        let (i, _) = tag(&b" HTTP/1."[..]).parse(i)?;
        let (i, version) = alt((value(0u8, tag(&b"0"[..])), value(1u8, tag(&b"1"[..])))).parse(i)?;
        let (i, _) = tag(&b"\r\n"[..]).parse(i)?;
        let (i, header_count) = fold_many0(
            header_line,
            || 0usize,
            |acc, pair| {
                let _ = black_box(pair);
                acc + 1
            },
        )
        .parse(i)?;
        let (rest, _) = tag(&b"\r\n"[..]).parse(i)?;
        Ok((rest, ParsedRequest { method, target, version, header_count, consumed: input.len() - rest.len() }))
    })();

    res.ok().map(|(_, parsed)| parsed)
}

#[inline]
pub fn bench_nom(input: &[u8]) -> usize {
    parse_nom(input).map_or(0, |r| {
        let _ = black_box((r.method, r.target, r.version));
        r.consumed + r.header_count
    })
}

// ---------------------------------------------------------------------------
// 2. winnow 1.0 (zero-copy byte combinators, zero heap allocations)
// ---------------------------------------------------------------------------

pub fn parse_winnow(input: &[u8]) -> Option<ParsedRequest<'_>> {
    use winnow::combinator::{alt, repeat};
    use winnow::error::EmptyError;
    use winnow::token::{literal, take_while};
    use winnow::{ModalResult, Parser as _};

    fn header_line<'a>(i: &mut &'a [u8]) -> ModalResult<(&'a [u8], &'a [u8]), EmptyError> {
        let name = take_while(1.., is_tchar).parse_next(i)?;
        let _ = literal(b":").parse_next(i)?;
        let _ = take_while(0.., is_ows).parse_next(i)?;
        let val = take_while(0.., is_not_crlf).parse_next(i)?;
        let _ = literal(b"\r\n").parse_next(i)?;
        Ok((name, val))
    }

    let mut slice = input;
    let res: ModalResult<ParsedRequest<'_>, EmptyError> = (|| {
        let method = take_while(1.., is_tchar).parse_next(&mut slice)?;
        let _ = literal(b" ").parse_next(&mut slice)?;
        let target = take_while(1.., is_target_byte).parse_next(&mut slice)?;
        let _ = literal(b" HTTP/1.").parse_next(&mut slice)?;
        let version = alt((literal(b"0").value(0u8), literal(b"1").value(1u8))).parse_next(&mut slice)?;
        let _ = literal(b"\r\n").parse_next(&mut slice)?;
        let header_count: usize = repeat(0.., header_line)
            .fold(
                || 0usize,
                |acc, pair| {
                    let _ = black_box(pair);
                    acc + 1
                },
            )
            .parse_next(&mut slice)?;
        let _ = literal(b"\r\n").parse_next(&mut slice)?;
        Ok(ParsedRequest { method, target, version, header_count, consumed: input.len() - slice.len() })
    })();

    res.ok()
}

#[inline]
pub fn bench_winnow(input: &[u8]) -> usize {
    parse_winnow(input).map_or(0, |r| {
        let _ = black_box((r.method, r.target, r.version));
        r.consumed + r.header_count
    })
}

// ---------------------------------------------------------------------------
// 3. pest 2.9 (PEG grammar parser)
// ---------------------------------------------------------------------------

#[derive(Parser)]
#[grammar = "http1_request.pest"]
struct Http1PestParser;

pub fn parse_pest(input: &[u8]) -> Option<ParsedRequest<'_>> {
    let text = std::str::from_utf8(input).ok()?;
    let mut pairs = Http1PestParser::parse(Rule::request, text).ok()?;
    let req_pair = pairs.next()?;
    let consumed = req_pair.as_span().end();

    let mut method: &[u8] = b"";
    let mut target: &[u8] = b"";
    let mut version: u8 = 0;
    let mut header_count: usize = 0;

    for inner in req_pair.into_inner() {
        match inner.as_rule() {
            Rule::request_line => {
                for part in inner.into_inner() {
                    match part.as_rule() {
                        Rule::method => method = part.as_str().as_bytes(),
                        Rule::target => target = part.as_str().as_bytes(),
                        Rule::version => version = if part.as_str() == "1" { 1 } else { 0 },
                        _ => {}
                    }
                }
            }
            Rule::header => {
                let _ = black_box(inner.as_span());
                header_count += 1;
            }
            _ => {}
        }
    }

    Some(ParsedRequest { method, target, version, header_count, consumed })
}

#[inline]
pub fn bench_pest(input: &[u8]) -> usize {
    parse_pest(input).map_or(0, |r| {
        let _ = black_box((r.method, r.target, r.version));
        r.consumed + r.header_count
    })
}

// ---------------------------------------------------------------------------
// 4. chumsky 0.12 (zero-copy byte-slice combinators, pre-built parser)
// ---------------------------------------------------------------------------

pub fn chumsky_http1_parser<'a>() -> impl Parser<'a, &'a [u8], ParsedRequest<'a>, extra::Err<EmptyErr>> {
    let method = any().filter(|&b: &u8| is_tchar(b)).repeated().at_least(1).to_slice();
    let target = any().filter(|&b: &u8| is_target_byte(b)).repeated().at_least(1).to_slice();
    let version = just(b" HTTP/1.").ignore_then(choice((just(b'0').to(0u8), just(b'1').to(1u8))));

    let header_name = any().filter(|&b: &u8| is_tchar(b)).repeated().at_least(1).to_slice();
    let header_ows = any().filter(|&b: &u8| is_ows(b)).repeated();
    let header_val = any().filter(|&b: &u8| is_not_crlf(b)).repeated().to_slice();
    let header = header_name.then_ignore(just(b':')).then_ignore(header_ows).then(header_val).then_ignore(just(b"\r\n")).map(|pair| {
        let _ = black_box(pair);
    });

    method.then_ignore(just(b' ')).then(target).then(version).then_ignore(just(b"\r\n")).then(header.repeated().count()).then_ignore(just(b"\r\n")).map_with(|(((method, target), version), header_count), extra| {
        let span: SimpleSpan = extra.span();
        ParsedRequest { method, target, version, header_count, consumed: span.end }
    })
}

#[inline]
pub fn parse_chumsky_with<'a, P>(parser: &P, input: &'a [u8]) -> Option<ParsedRequest<'a>>
where
    P: Parser<'a, &'a [u8], ParsedRequest<'a>, extra::Err<EmptyErr>>,
{
    parser.parse(input).into_output()
}

pub fn parse_chumsky(input: &[u8]) -> Option<ParsedRequest<'_>> {
    let parser = chumsky_http1_parser();
    parse_chumsky_with(&parser, input)
}

#[inline]
pub fn bench_chumsky_with<'a, P>(parser: &P, input: &'a [u8]) -> usize
where
    P: Parser<'a, &'a [u8], ParsedRequest<'a>, extra::Err<EmptyErr>>,
{
    parse_chumsky_with(parser, input).map_or(0, |r| {
        let _ = black_box((r.method, r.target, r.version));
        r.consumed + r.header_count
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::build_http_request_payloads;

    #[test]
    fn all_parser_combinators_match_marbhttp_on_all_benchmark_payloads() {
        let payloads = build_http_request_payloads("med", true);
        let chumsky_parser = chumsky_http1_parser();

        for (label, buf) in &payloads {
            let mut marb_req = marbhttp_header::span::Request::default();
            let consumed = marbhttp_header::span::parse_request(buf, &mut marb_req).unwrap_or_else(|e| panic!("marbhttp failed on {label}: {e:?}"));
            let expected = ParsedRequest { method: marb_req.method_slice(buf), target: marb_req.path_slice(buf), version: marb_req.version, header_count: marb_req.count, consumed };

            let nom_res = parse_nom(buf).unwrap_or_else(|| panic!("nom failed on {label}"));
            let winnow_res = parse_winnow(buf).unwrap_or_else(|| panic!("winnow failed on {label}"));
            let pest_res = parse_pest(buf).unwrap_or_else(|| panic!("pest failed on {label}"));
            let chumsky_res = parse_chumsky_with(&chumsky_parser, buf).unwrap_or_else(|| panic!("chumsky failed on {label}"));

            assert_eq!(nom_res, expected, "nom mismatch on {label}");
            assert_eq!(winnow_res, expected, "winnow mismatch on {label}");
            assert_eq!(pest_res, expected, "pest mismatch on {label}");
            assert_eq!(chumsky_res, expected, "chumsky mismatch on {label}");

            let expected_score = consumed + marb_req.count;
            assert_eq!(bench_nom(buf), expected_score, "bench_nom score on {label}");
            assert_eq!(bench_winnow(buf), expected_score, "bench_winnow score on {label}");
            assert_eq!(bench_pest(buf), expected_score, "bench_pest score on {label}");
            assert_eq!(bench_chumsky_with(&chumsky_parser, buf), expected_score, "bench_chumsky score on {label}");
        }
    }

    #[test]
    fn all_parser_combinators_reject_malformed_requests() {
        let chumsky_parser = chumsky_http1_parser();
        let invalid_cases: &[&[u8]] = &[
            b"",
            b"GET / HTTP/1.1\r\nHost: example.com\r\n",     // missing final CRLF
            b"GET / HTTP/2.0\r\nHost: example.com\r\n\r\n", // unsupported HTTP version
            b"G T / HTTP/1.1\r\nHost: example.com\r\n\r\n", // space in method
            b"GET / HTTP/1.1\r\nBad Header: val\r\n\r\n",   // space in header name
            b"GET / HTTP/1.1\r\nMissingColon\r\n\r\n",      // missing colon
        ];

        for &bad in invalid_cases {
            assert!(parse_nom(bad).is_none(), "nom unexpectedly accepted {:?}", String::from_utf8_lossy(bad));
            assert!(parse_winnow(bad).is_none(), "winnow unexpectedly accepted {:?}", String::from_utf8_lossy(bad));
            assert!(parse_pest(bad).is_none(), "pest unexpectedly accepted {:?}", String::from_utf8_lossy(bad));
            assert!(parse_chumsky_with(&chumsky_parser, bad).is_none(), "chumsky unexpectedly accepted {:?}", String::from_utf8_lossy(bad));
        }
    }
}
