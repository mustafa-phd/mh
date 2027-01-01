use crate::is_tchar;
use chumsky::prelude::*;
use pest::Parser as _;
use pest_derive::Parser;
use std::hint::black_box;

#[derive(Parser)]
#[grammar = "http1_request.pest"]
struct Http1PestParser;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParsedRequest<'a> {
    pub method: &'a [u8],
    pub target: &'a [u8],
    pub version: u8,
    pub header_count: usize,
    pub consumed: usize,
}
type HeaderSlicePair<'a> = (&'a [u8], &'a [u8]);
type ParsedRequestWithHeaders<'a> = (ParsedRequest<'a>, Vec<HeaderSlicePair<'a>>);
#[inline]
const fn is_target(b: u8) -> bool {
    b >= 0x21 && b <= 0x7e
}
#[inline]
const fn is_ows(b: u8) -> bool {
    b == b' ' || b == b'\t'
}
#[inline]
fn trim_trailing_ows(mut v: &[u8]) -> &[u8] {
    while let Some(&last) = v.last() {
        if is_ows(last) {
            v = &v[..v.len() - 1];
        } else {
            break;
        }
    }
    v
}
#[inline]
const fn is_not_crlf(b: u8) -> bool {
    b != b'\r' && b != b'\n'
}
#[inline]
const fn is_userinfo(b: u8) -> bool {
    !matches!(b, b'@' | b'/' | b'?' | b'#' | b' ' | b'\r' | b'\n')
}
#[inline]
const fn is_ipv6(b: u8) -> bool {
    b != b']' && b != b'\r' && b != b'\n'
}
#[inline]
const fn is_reg_host(b: u8) -> bool {
    !matches!(b, b'/' | b'?' | b'#' | b':' | b'@' | b' ' | b'\r' | b'\n')
}
#[inline]
const fn is_scheme(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.')
}
#[inline]
const fn is_path(b: u8) -> bool {
    !matches!(b, b'?' | b'#' | b' ' | b'\r' | b'\n')
}
#[inline]
const fn is_query(b: u8) -> bool {
    !matches!(b, b'#' | b' ' | b'\r' | b'\n')
}
#[inline]
fn score_req(r: Option<ParsedRequest<'_>>) -> usize {
    r.map_or(0, |r| {
        let _ = black_box((r.method, r.target, r.version));
        r.consumed + r.header_count
    })
}
#[inline]
fn parse_u64_opt(d: Option<&[u8]>) -> Option<u64> {
    d.and_then(|b| std::str::from_utf8(b).ok()?.parse::<u64>().ok())
}
mod nom_impl {
    use super::{is_ipv6, is_not_crlf, is_ows, is_path, is_query, is_reg_host, is_scheme, is_target, is_tchar, is_userinfo, parse_u64_opt, score_req, trim_trailing_ows, ParsedRequest};
    use nom::{
        branch::alt,
        bytes::complete::{tag, take_while, take_while1},
        combinator::{opt, value},
        error::{Error, ErrorKind},
        multi::fold_many0,
        IResult, Parser as _,
    };
    use std::hint::black_box;

    type E<'a> = (&'a [u8], ErrorKind);

    pub(super) fn parse_nom(input: &[u8]) -> Option<ParsedRequest<'_>> {
        fn hdr(i: &[u8]) -> IResult<&[u8], (&[u8], &[u8]), E<'_>> {
            let (i, (n, _, _, v, _)) = (take_while1(is_tchar), tag(&b":"[..]), take_while(is_ows), take_while(is_not_crlf), tag(&b"\r\n"[..])).parse(i)?;
            Ok((i, (n, v)))
        }
        (|| -> IResult<&[u8], ParsedRequest<'_>, E<'_>> {
            let (i, (method, _, target, _, version, _)) =
                (take_while1(is_tchar), tag(&b" "[..]), take_while1(is_target), tag(&b" HTTP/1."[..]), alt((value(0u8, tag(&b"0"[..])), value(1u8, tag(&b"1"[..])))), tag(&b"\r\n"[..])).parse(input)?;
            let (i, header_count) = fold_many0(
                hdr,
                || 0usize,
                |acc, p| {
                    let _ = black_box(p);
                    acc + 1
                },
            )
            .parse(i)?;
            let (rest, _) = tag(&b"\r\n"[..]).parse(i)?;
            Ok((rest, ParsedRequest { method, target, version, header_count, consumed: input.len() - rest.len() }))
        })()
        .ok()
        .map(|(_, p)| p)
    }

    pub(super) fn parse_nom_with_headers(input: &[u8]) -> Option<super::ParsedRequestWithHeaders<'_>> {
        fn hdr(i: &[u8]) -> IResult<&[u8], super::HeaderSlicePair<'_>, E<'_>> {
            let (i, (n, _, _, v, _)) = (take_while1(is_tchar), tag(&b":"[..]), take_while(is_ows), take_while(is_not_crlf), tag(&b"\r\n"[..])).parse(i)?;
            Ok((i, (n, trim_trailing_ows(v))))
        }
        (|| -> IResult<&[u8], super::ParsedRequestWithHeaders<'_>, E<'_>> {
            let (i, (method, _, target, _, version, _)) =
                (take_while1(is_tchar), tag(&b" "[..]), take_while1(is_target), tag(&b" HTTP/1."[..]), alt((value(0u8, tag(&b"0"[..])), value(1u8, tag(&b"1"[..])))), tag(&b"\r\n"[..])).parse(input)?;
            let (i, headers) = fold_many0(hdr, Vec::new, |mut acc, p| {
                acc.push(p);
                acc
            })
            .parse(i)?;
            let (rest, _) = tag(&b"\r\n"[..]).parse(i)?;
            let header_count = headers.len();
            Ok((rest, (ParsedRequest { method, target, version, header_count, consumed: input.len() - rest.len() }, headers)))
        })()
        .ok()
        .map(|(_, p)| p)
    }

    #[inline]
    pub fn bench_nom(input: &[u8]) -> usize {
        score_req(parse_nom(input))
    }

    #[inline]
    pub fn parse_nom_uri(input: &[u8]) -> usize {
        type HostPort<'a> = (&'a [u8], Option<&'a [u8]>);
        fn auth(i: &[u8]) -> IResult<&[u8], HostPort<'_>> {
            let (i, _) = opt((take_while1(is_userinfo), tag(&b"@"[..]))).parse(i)?;
            let (i, h) = if i.first() == Some(&b'[') { (tag(&b"["[..]), take_while1(is_ipv6), tag(&b"]"[..])).parse(i).map(|(r, (_, h, _))| (r, h))? } else { take_while1(is_reg_host).parse(i)? };
            let (i, p) = opt((tag(&b":"[..]), take_while1(|b: u8| b.is_ascii_digit()))).parse(i)?;
            Ok((i, (h, p.map(|(_, p)| p))))
        }
        let eof = |i| if i == b"" { Ok((i, input.len())) } else { Err(nom::Err::Error(Error::new(i, ErrorKind::Eof))) };
        (|| -> IResult<&[u8], usize> {
            if input == b"*" {
                return Ok((&[][..], 1));
            }
            if input.first() == Some(&b'/') {
                let (i, pq) = (take_while1(is_path), opt((tag(&b"?"[..]), take_while(is_query)))).parse(input)?;
                let _ = black_box(pq);
                return eof(i);
            }
            if let Ok((i, (sc, _))) = (take_while1::<_, _, Error<&[u8]>>(is_scheme), tag::<_, _, Error<&[u8]>>(&b"://"[..])).parse(input) {
                let (i, apq) = (auth, take_while(is_path), opt((tag(&b"?"[..]), take_while(is_query)))).parse(i)?;
                let _ = black_box((sc, apq));
                return eof(i);
            }
            let (i, a) = auth(input)?;
            let _ = black_box(a);
            eof(i)
        })()
        .map_or(0, |(_, n)| n)
    }

    #[inline]
    pub fn parse_nom_range(input: &[u8]) -> usize {
        (|| -> IResult<&[u8], usize> {
            let (mut i, mut count) = (tag(&b"bytes="[..]).parse(input)?.0, 0usize);
            loop {
                let (n, (s, _, e)) = (opt(take_while1(|b: u8| b.is_ascii_digit())), tag(&b"-"[..]), opt(take_while1(|b: u8| b.is_ascii_digit()))).parse(i)?;
                if s.is_none() && e.is_none() {
                    return Err(nom::Err::Error(Error::new(n, ErrorKind::Digit)));
                }
                let _ = black_box((parse_u64_opt(s), parse_u64_opt(e)));
                count += 1;
                let (n, _) = take_while(is_ows).parse(n)?;
                if let Ok((a, _)) = tag::<_, _, Error<&[u8]>>(&b","[..]).parse(n) {
                    i = take_while(is_ows).parse(a)?.0;
                } else if !n.is_empty() {
                    return Err(nom::Err::Error(Error::new(n, ErrorKind::Eof)));
                } else {
                    break;
                }
            }
            Ok((i, count))
        })()
        .map_or(0, |(_, n)| n)
    }
}
pub use nom_impl::{bench_nom, parse_nom_range, parse_nom_uri};

mod winnow_impl {
    use super::{is_ipv6, is_not_crlf, is_ows, is_path, is_query, is_reg_host, is_scheme, is_target, is_tchar, is_userinfo, parse_u64_opt, score_req, trim_trailing_ows, ParsedRequest};
    use std::hint::black_box;
    use winnow::{
        combinator::{alt, opt, repeat},
        error::EmptyError,
        token::{literal, take_while},
        ModalResult, Parser as _,
    };

    pub(super) fn parse_winnow(input: &[u8]) -> Option<ParsedRequest<'_>> {
        fn hdr<'a>(i: &mut &'a [u8]) -> ModalResult<(&'a [u8], &'a [u8]), EmptyError> {
            let (n, _, _, v, _) = (take_while(1.., is_tchar), literal(b":"), take_while(0.., is_ows), take_while(0.., is_not_crlf), literal(b"\r\n")).parse_next(i)?;
            Ok((n, v))
        }
        let mut s = input;
        (|| -> ModalResult<ParsedRequest<'_>, EmptyError> {
            let (method, _, target, _, version, _) =
                (take_while(1.., is_tchar), literal(b" "), take_while(1.., is_target), literal(b" HTTP/1."), alt((literal(b"0").value(0u8), literal(b"1").value(1u8))), literal(b"\r\n")).parse_next(&mut s)?;
            let header_count: usize = repeat(0.., hdr)
                .fold(
                    || 0usize,
                    |acc, p| {
                        let _ = black_box(p);
                        acc + 1
                    },
                )
                .parse_next(&mut s)?;
            let _ = literal(b"\r\n").parse_next(&mut s)?;
            Ok(ParsedRequest { method, target, version, header_count, consumed: input.len() - s.len() })
        })()
        .ok()
    }

    pub(super) fn parse_winnow_with_headers(input: &[u8]) -> Option<super::ParsedRequestWithHeaders<'_>> {
        fn hdr<'a>(i: &mut &'a [u8]) -> ModalResult<super::HeaderSlicePair<'a>, EmptyError> {
            let (n, _, _, v, _) = (take_while(1.., is_tchar), literal(b":"), take_while(0.., is_ows), take_while(0.., is_not_crlf), literal(b"\r\n")).parse_next(i)?;
            Ok((n, trim_trailing_ows(v)))
        }
        let mut s = input;
        (|| -> ModalResult<super::ParsedRequestWithHeaders<'_>, EmptyError> {
            let (method, _, target, _, version, _) =
                (take_while(1.., is_tchar), literal(b" "), take_while(1.., is_target), literal(b" HTTP/1."), alt((literal(b"0").value(0u8), literal(b"1").value(1u8))), literal(b"\r\n")).parse_next(&mut s)?;
            let headers: Vec<(&[u8], &[u8])> = repeat(0.., hdr).parse_next(&mut s)?;
            let _ = literal(b"\r\n").parse_next(&mut s)?;
            let header_count = headers.len();
            Ok((ParsedRequest { method, target, version, header_count, consumed: input.len() - s.len() }, headers))
        })()
        .ok()
    }

    #[inline]
    pub fn bench_winnow(input: &[u8]) -> usize {
        score_req(parse_winnow(input))
    }

    #[inline]
    pub fn parse_winnow_uri(mut input: &[u8]) -> usize {
        fn auth<'a>(i: &mut &'a [u8]) -> Result<(&'a [u8], Option<&'a [u8]>), EmptyError> {
            let _ = opt((take_while(1.., is_userinfo), literal(b"@".as_slice()))).parse_next(i)?;
            let h = if i.first() == Some(&b'[') { (literal(b"[".as_slice()), take_while(1.., is_ipv6), literal(b"]".as_slice())).parse_next(i)?.1 } else { take_while(1.., is_reg_host).parse_next(i)? };
            let p = opt((literal(b":".as_slice()), take_while(1.., |b: u8| b.is_ascii_digit()))).parse_next(i)?;
            Ok((h, p.map(|(_, p)| p)))
        }
        let (full, eof) = (input.len(), |i: &[u8], full| if i.is_empty() { Ok(full) } else { Err(EmptyError) });
        (|| -> Result<usize, EmptyError> {
            if input == b"*" {
                return Ok(1);
            }
            if input.first() == Some(&b'/') {
                let pq = (take_while(1.., is_path), opt((literal(b"?".as_slice()), take_while(0.., is_query)))).parse_next(&mut input)?;
                let _ = black_box(pq);
                return eof(input, full);
            }
            let mut probe = input;
            if let Ok((sc, _)) = (take_while::<_, _, EmptyError>(1.., is_scheme), literal(b"://".as_slice())).parse_next(&mut probe) {
                input = probe;
                let apq = (auth, take_while(0.., is_path), opt((literal(b"?".as_slice()), take_while(0.., is_query)))).parse_next(&mut input)?;
                let _ = black_box((sc, apq));
                return eof(input, full);
            }
            let _ = black_box(auth(&mut input)?);
            eof(input, full)
        })()
        .unwrap_or(0)
    }

    #[inline]
    pub fn parse_winnow_range(mut input: &[u8]) -> usize {
        (|| -> Result<usize, EmptyError> {
            literal(b"bytes=".as_slice()).parse_next(&mut input)?;
            let mut count = 0usize;
            loop {
                let (s, _, e) = (opt(take_while(1.., |b: u8| b.is_ascii_digit())), literal(b"-".as_slice()), opt(take_while(1.., |b: u8| b.is_ascii_digit()))).parse_next(&mut input)?;
                if s.is_none() && e.is_none() {
                    return Err(EmptyError);
                }
                let _ = black_box((parse_u64_opt(s), parse_u64_opt(e)));
                count += 1;
                take_while(0.., is_ows).parse_next(&mut input)?;
                if literal::<_, _, EmptyError>(b",".as_slice()).parse_next(&mut input).is_ok() {
                    take_while(0.., is_ows).parse_next(&mut input)?;
                } else if !input.is_empty() {
                    return Err(EmptyError);
                } else {
                    break;
                }
            }
            Ok(count)
        })()
        .unwrap_or(0)
    }
}
pub use winnow_impl::{bench_winnow, parse_winnow_range, parse_winnow_uri};
fn parse_pest(input: &[u8]) -> Option<ParsedRequest<'_>> {
    let req = Http1PestParser::parse(Rule::request, std::str::from_utf8(input).ok()?).ok()?.next()?;
    let (consumed, mut method, mut target, mut version, mut header_count) = (req.as_span().end(), &b""[..], &b""[..], 0u8, 0usize);
    for inner in req.into_inner() {
        match inner.as_rule() {
            Rule::request_line => {
                for p in inner.into_inner() {
                    match p.as_rule() {
                        Rule::method => method = p.as_str().as_bytes(),
                        Rule::target => target = p.as_str().as_bytes(),
                        Rule::version => version = u8::from(p.as_str() == "1"),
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
fn parse_pest_with_headers(input: &[u8]) -> Option<ParsedRequestWithHeaders<'_>> {
    let req = Http1PestParser::parse(Rule::request, std::str::from_utf8(input).ok()?).ok()?.next()?;
    let (consumed, mut method, mut target, mut version, mut headers) = (req.as_span().end(), &b""[..], &b""[..], 0u8, Vec::new());
    for inner in req.into_inner() {
        match inner.as_rule() {
            Rule::request_line => {
                for p in inner.into_inner() {
                    match p.as_rule() {
                        Rule::method => method = p.as_str().as_bytes(),
                        Rule::target => target = p.as_str().as_bytes(),
                        Rule::version => version = u8::from(p.as_str() == "1"),
                        _ => {}
                    }
                }
            }
            Rule::header => {
                let (mut name, mut val) = (&b""[..], &b""[..]);
                for p in inner.into_inner() {
                    match p.as_rule() {
                        Rule::header_name => name = p.as_str().as_bytes(),
                        Rule::header_value => val = trim_trailing_ows(p.as_str().as_bytes()),
                        _ => {}
                    }
                }
                headers.push((name, val));
            }
            _ => {}
        }
    }
    let header_count = headers.len();
    Some((ParsedRequest { method, target, version, header_count, consumed }, headers))
}
#[inline]
pub fn bench_pest(input: &[u8]) -> usize {
    score_req(parse_pest(input))
}
#[inline]
pub fn parse_pest_uri(input: &[u8]) -> usize {
    std::str::from_utf8(input).ok().and_then(|t| Http1PestParser::parse(Rule::uri_ref, t).ok()?.next()).map_or(0, |p| {
        for i in p.into_inner() {
            let _ = black_box((i.as_rule(), i.as_str().as_bytes()));
        }
        input.len()
    })
}
#[inline]
pub fn parse_pest_range(input: &[u8]) -> usize {
    std::str::from_utf8(input).ok().and_then(|t| Http1PestParser::parse(Rule::range_header, t).ok()?.next()).map_or(0, |h| {
        h.into_inner()
            .filter(|i| i.as_rule() == Rule::range_spec)
            .map(|sp| {
                let sfx = sp.as_str().starts_with('-');
                let mut ns = sp.into_inner().filter(|i| i.as_rule() == Rule::digits).map(|d| d.as_str().parse::<u64>().ok());
                let _ = black_box(if sfx { (None, ns.next().flatten()) } else { (ns.next().flatten(), ns.next().flatten()) });
                1
            })
            .sum()
    })
}
macro_rules! cf1 {
    ($p:expr) => {
        any().filter(|&b: &u8| ($p)(b)).repeated().at_least(1).to_slice()
    };
}
macro_rules! cf0 {
    ($p:expr) => {
        any().filter(|&b: &u8| ($p)(b)).repeated().to_slice()
    };
}
fn chumsky_http1_req_parser<'a>() -> impl Parser<'a, &'a [u8], ParsedRequest<'a>, extra::Err<EmptyErr>> {
    let (method, target, version) = (cf1!(is_tchar), cf1!(is_target), just(b" HTTP/1.").ignore_then(choice((just(b'0').to(0u8), just(b'1').to(1u8)))));
    let hdr = cf1!(is_tchar).then_ignore(just(b':')).then_ignore(any().filter(|&b: &u8| is_ows(b)).repeated()).then(cf0!(is_not_crlf)).then_ignore(just(b"\r\n")).map(|p| {
        let _ = black_box(p);
    });
    method.then_ignore(just(b' ')).then(target).then(version).then_ignore(just(b"\r\n")).then(hdr.repeated().count()).then_ignore(just(b"\r\n")).map_with(|(((method, target), version), header_count), ex| {
        let span: SimpleSpan = ex.span();
        ParsedRequest { method, target, version, header_count, consumed: span.end }
    })
}
fn chumsky_http1_req_headers_parser<'a>() -> impl Parser<'a, &'a [u8], ParsedRequestWithHeaders<'a>, extra::Err<EmptyErr>> {
    let (method, target, version) = (cf1!(is_tchar), cf1!(is_target), just(b" HTTP/1.").ignore_then(choice((just(b'0').to(0u8), just(b'1').to(1u8)))));
    let hdr = cf1!(is_tchar).then_ignore(just(b':')).then_ignore(any().filter(|&b: &u8| is_ows(b)).repeated()).then(cf0!(is_not_crlf)).then_ignore(just(b"\r\n")).map(|(n, v)| (n, trim_trailing_ows(v)));
    method.then_ignore(just(b' ')).then(target).then(version).then_ignore(just(b"\r\n")).then(hdr.repeated().collect::<Vec<_>>()).then_ignore(just(b"\r\n")).map_with(|(((method, target), version), headers), ex| {
        let span: SimpleSpan = ex.span();
        let header_count = headers.len();
        (ParsedRequest { method, target, version, header_count, consumed: span.end }, headers)
    })
}
pub fn chumsky_http1_parser<'a>() -> impl Parser<'a, &'a [u8], usize, extra::Err<EmptyErr>> {
    chumsky_http1_req_parser().map(|r| score_req(Some(r)))
}
#[cfg(test)]
#[inline]
fn parse_chumsky_with<'a, P: Parser<'a, &'a [u8], ParsedRequest<'a>, extra::Err<EmptyErr>>>(p: &P, input: &'a [u8]) -> Option<ParsedRequest<'a>> {
    p.parse(input).into_output()
}
pub fn verify_combinator_request_parity(head: &[u8], expected: ParsedRequest<'_>, expected_headers: &[(&[u8], &[u8])]) -> Result<(), String> {
    let cp_req = chumsky_http1_req_headers_parser();
    let expected_pair = (expected, expected_headers.to_vec());
    let nom_res = nom_impl::parse_nom_with_headers(head);
    if nom_res.as_ref() != Some(&expected_pair) {
        return Err(format!("nom request parity mismatch: got {nom_res:?}, expected {expected_pair:?}"));
    }
    let winnow_res = winnow_impl::parse_winnow_with_headers(head);
    if winnow_res.as_ref() != Some(&expected_pair) {
        return Err(format!("winnow request parity mismatch: got {winnow_res:?}, expected {expected_pair:?}"));
    }
    let chumsky_res = cp_req.parse(head).into_output();
    if chumsky_res.as_ref() != Some(&expected_pair) {
        return Err(format!("chumsky request parity mismatch: got {chumsky_res:?}, expected {expected_pair:?}"));
    }
    if std::str::from_utf8(head).is_ok() {
        let pest_res = parse_pest_with_headers(head);
        if pest_res.as_ref() != Some(&expected_pair) {
            return Err(format!("pest request parity mismatch: got {pest_res:?}, expected {expected_pair:?}"));
        }
    }
    Ok(())
}
pub fn verify_combinator_uri_parity(input: &[u8]) -> Result<(), String> {
    let cu = chumsky_uri_parser();
    let expected = input.len();
    let nom_res = parse_nom_uri(input);
    if nom_res != expected {
        return Err(format!("nom uri parity mismatch: got {nom_res}, expected {expected} for {:?}", String::from_utf8_lossy(input)));
    }
    let winnow_res = parse_winnow_uri(input);
    if winnow_res != expected {
        return Err(format!("winnow uri parity mismatch: got {winnow_res}, expected {expected} for {:?}", String::from_utf8_lossy(input)));
    }
    let chumsky_res = parse_chumsky_usize_with(&cu, input);
    if chumsky_res != expected {
        return Err(format!("chumsky uri parity mismatch: got {chumsky_res}, expected {expected} for {:?}", String::from_utf8_lossy(input)));
    }
    if std::str::from_utf8(input).is_ok() {
        let pest_res = parse_pest_uri(input);
        if pest_res != expected {
            return Err(format!("pest uri parity mismatch: got {pest_res}, expected {expected} for {:?}", String::from_utf8_lossy(input)));
        }
    }
    Ok(())
}
pub fn verify_combinator_range_parity(input: &[u8], expected_count: usize) -> Result<(), String> {
    let cr = chumsky_range_parser();
    let nom_res = parse_nom_range(input);
    if nom_res != expected_count {
        return Err(format!("nom range parity mismatch: got {nom_res}, expected {expected_count} for {:?}", String::from_utf8_lossy(input)));
    }
    let winnow_res = parse_winnow_range(input);
    if winnow_res != expected_count {
        return Err(format!("winnow range parity mismatch: got {winnow_res}, expected {expected_count} for {:?}", String::from_utf8_lossy(input)));
    }
    let chumsky_res = parse_chumsky_usize_with(&cr, input);
    if chumsky_res != expected_count {
        return Err(format!("chumsky range parity mismatch: got {chumsky_res}, expected {expected_count} for {:?}", String::from_utf8_lossy(input)));
    }
    if std::str::from_utf8(input).is_ok() {
        let pest_res = parse_pest_range(input);
        if pest_res != expected_count {
            return Err(format!("pest range parity mismatch: got {pest_res}, expected {expected_count} for {:?}", String::from_utf8_lossy(input)));
        }
    }
    Ok(())
}
#[inline]
pub fn parse_chumsky_usize_with<'a, P: Parser<'a, &'a [u8], usize, extra::Err<EmptyErr>>>(p: &P, input: &'a [u8]) -> usize {
    p.parse(input).into_output().unwrap_or(0)
}
#[inline]
fn span_len<T>(v: T, span: SimpleSpan) -> usize {
    let _ = black_box(v);
    span.end - span.start
}
pub fn chumsky_uri_parser<'a>() -> impl Parser<'a, &'a [u8], usize, extra::Err<EmptyErr>> {
    let (userinfo, ipv6, reg_host, port) =
        (cf1!(is_userinfo).then_ignore(just(b'@')), just(b'[').ignore_then(cf1!(is_ipv6)).then_ignore(just(b']')), cf1!(is_reg_host), just(b':').ignore_then(cf1!(|b: u8| b.is_ascii_digit())));
    let authority = userinfo.or_not().then(ipv6.or(reg_host)).then(port.or_not()).map_with(|v, ex| span_len(v, ex.span()));
    let (scheme, path, query) = (cf1!(is_scheme), cf0!(is_path), just(b'?').ignore_then(cf0!(is_query)));
    let abs = scheme.then_ignore(just(b"://")).then(authority).then(path).then(query.or_not()).map_with(|v, ex| span_len(v, ex.span()));
    let origin = just(b'/').ignore_then(path).then(query.or_not()).map_with(|v, ex| span_len(v, ex.span()));
    abs.or(origin)
        .or(just(b"*").map(|s| {
            let _ = black_box(s);
            1usize
        }))
        .or(authority)
        .then_ignore(end())
}
pub fn chumsky_range_parser<'a>() -> impl Parser<'a, &'a [u8], usize, extra::Err<EmptyErr>> {
    fn score_range(s: Option<&[u8]>, e: Option<&[u8]>) -> usize {
        let _ = black_box((parse_u64_opt(s), parse_u64_opt(e)));
        1
    }
    let (digits, ows) = (cf1!(|b: u8| b.is_ascii_digit()), any().filter(|&b: &u8| is_ows(b)).repeated());
    let spec = digits.then_ignore(just(b'-')).then(digits.or_not()).map(|(s, e)| score_range(Some(s), e)).or(just(b'-').ignore_then(digits).map(|e| score_range(None, Some(e))));
    just(b"bytes=").ignore_then(spec.then(ows.then_ignore(just(b',')).then_ignore(ows).ignore_then(spec).repeated().count())).then_ignore(end()).map(|(first, rest)| first + rest)
}

#[cfg(test)]
mod tests {
    use super::{nom_impl::parse_nom, winnow_impl::parse_winnow, *};
    use crate::build_http_request_payloads;

    #[test]
    fn all_parser_combinators_match_marbhttp_on_all_benchmark_payloads() {
        let (payloads, cp_req, cp) = (build_http_request_payloads("med", true), chumsky_http1_req_parser(), chumsky_http1_parser());
        for (label, buf) in &payloads {
            let mut r = marbhttp_header::span::Request::default();
            let consumed = marbhttp_header::span::parse_request(buf, &mut r).unwrap_or_else(|e| panic!("marbhttp failed on {label}: {e:?}"));
            let (exp, score) = (ParsedRequest { method: r.method_slice(buf), target: r.path_slice(buf), version: r.version, header_count: r.count, consumed }, consumed + r.count);
            let exp_hdrs: Vec<(&[u8], &[u8])> = r.headers_slice().iter().map(|h| (h.name.as_slice(buf), trim_trailing_ows(h.value.as_slice(buf)))).collect();
            verify_combinator_request_parity(&buf[..consumed], exp, &exp_hdrs).unwrap_or_else(|e| panic!("{label}: {e}"));
            assert_eq!((parse_nom(buf), parse_winnow(buf), parse_pest(buf), parse_chumsky_with(&cp_req, buf)), (Some(exp), Some(exp), Some(exp), Some(exp)), "{label}");
            assert_eq!((bench_nom(buf), bench_winnow(buf), bench_pest(buf), parse_chumsky_usize_with(&cp, buf)), (score, score, score, score), "{label}");
        }
    }
    #[test]
    fn all_parser_combinators_reject_malformed_requests() {
        let cp_req = chumsky_http1_req_parser();
        for &bad in &[
            &b""[..],
            b"GET / HTTP/1.1\r\nHost: example.com\r\n",
            b"GET / HTTP/2.0\r\nHost: example.com\r\n\r\n",
            b"G T / HTTP/1.1\r\nHost: example.com\r\n\r\n",
            b"GET / HTTP/1.1\r\nBad Header: val\r\n\r\n",
            b"GET / HTTP/1.1\r\nMissingColon\r\n\r\n",
        ] {
            assert_eq!((parse_nom(bad), parse_winnow(bad), parse_pest(bad), parse_chumsky_with(&cp_req, bad)), (None, None, None, None), "{:?}", String::from_utf8_lossy(bad));
        }
    }
    #[test]
    fn all_parser_combinators_match_marbhttp_on_uri_cases() {
        let cu = chumsky_uri_parser();
        for &uri in &[&b"/v1/items/42?sort=desc&limit=50"[..], b"https://api.example.com:8443/v1/items?a=1&b=2", b"http://[2001:db8::1]:8080/health?check=full", b"cdn.example.com:443", b"*"] {
            assert!(marbhttp_header_secure::uri::parse_target_bytes(uri).is_ok());
            assert_eq!((parse_nom_uri(uri), parse_winnow_uri(uri), parse_pest_uri(uri), parse_chumsky_usize_with(&cu, uri)), (uri.len(), uri.len(), uri.len(), uri.len()));
        }
    }
    #[test]
    fn all_parser_combinators_match_marbhttp_on_range_header() {
        let (cr, val, mut specs) = (chumsky_range_parser(), b"bytes=0-499, 500-999, 1000-1499", [marbhttp_header::range::ByteRangeSpec::From(0); 8]);
        assert_eq!((marbhttp_header::range::parse_byte_ranges_into(val, &mut specs).unwrap(), parse_nom_range(val), parse_winnow_range(val), parse_pest_range(val), parse_chumsky_usize_with(&cr, val)), (3, 3, 3, 3, 3));
    }
}
